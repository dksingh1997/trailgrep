"""The short text summary of a report run, for sinks that carry a message and no file.

    text = summary.message(body, run, document, files, links(app, run))

A chat channel, a webhook or a pager gets the title, the period, one headline number
for every section, the file names, and where the output is: a link when the server
knows its public URL, otherwise the path to ask the API for.

A run that was sent can hold less than its report asks for: a part kept its limit of
rows, or a part was left out. The message says so in a line of its own above the
sections (`rows_left_out`, `parts_left_out`), which is never among the lines that are
dropped when the list of sections is shortened.

Everything here is plain text. The sink that sends it escapes it for its own markup, so
a section title or a value that holds markup stays text.
"""

from typing import Any, Dict, List, Mapping, Optional, Sequence

__all__ = ["headline", "links", "message", "number", "rows_said", "rows_left_out",
           "parts_left_out", "not_complete", "MAX_MESSAGE_CHARS"]

#: Chat tools cut long messages; the section list is shortened to stay under this.
MAX_MESSAGE_CHARS = 3000
_STATES = (("collected", "with evidence"), ("empty", "with no data"),
           ("partial", "partial"), ("not_collected", "not collected"), ("error", "failed"))


def _cut(value: Any, limit: int = 120) -> str:
    text = " ".join(str(value).split())
    return text if len(text) <= limit else text[:limit - 1] + "\u2026"


def number(value: Any) -> str:
    """A value as a person reads it: `12,345`, `0.25`, or the text itself."""
    if isinstance(value, bool) or value is None:
        return "no value" if value is None else str(value).lower()
    if isinstance(value, int):
        return format(value, ",")
    if isinstance(value, float):
        if value == int(value) and abs(value) < 1e15:
            return format(int(value), ",")
        return ("%.2f" % value).rstrip("0").rstrip(".")
    return _cut(value, 80)


def _plural(count: int, word: str) -> str:
    return "%s %s%s" % (format(count, ","), word, "" if count == 1 else "s")


def _returned(table: Mapping[str, Any]) -> int:
    """How many rows the query of a block returned: the rows it kept, or `total_rows`
    where the section's limit left some out."""
    rows = len(table.get("rows") or [])
    total = table.get("total_rows")
    if isinstance(total, int) and not isinstance(total, bool) and total > rows:
        return total
    return rows


def _at_least(table: Mapping[str, Any]) -> bool:
    return table.get("at_least") is True and _returned(table) > len(table.get("rows") or [])


def rows_said(kept: Any, returned: Any, at_least: Any = False) -> str:
    """`2 of 8 rows`, or `2 of at least 8 rows` when the second number is a lower
    bound. The same words in every place that says how much of a result a part holds."""
    return "%s of %s%s" % (format(int(kept or 0), ","), "at least " if at_least else "",
                           _plural(int(returned or 0), "row"))


def _listed(value: Any) -> int:
    return len(value) if isinstance(value, (list, tuple)) else 0


def rows_left_out(run: Mapping[str, Any]) -> str:
    """`1 part keeps the rows up to its limit` for a run with parts that keep fewer rows
    than their query returned (`cut` on the run), else "". The words are read from the
    run record, so that every place that says it agrees with the record."""
    count = _listed(run.get("cut"))
    if not count:
        return ""
    return "1 part keeps the rows up to its limit" if count == 1 \
        else "%s parts keep the rows up to their limit" % format(count, ",")


def parts_left_out(run: Mapping[str, Any]) -> str:
    """`1 part was left out of this run` for a run with parts that were left out on
    purpose (`skipped` on the run), else ""."""
    count = _listed(run.get("skipped"))
    if not count:
        return ""
    return "1 part was left out of this run" if count == 1 \
        else "%s parts were left out of this run" % format(count, ",")


def not_complete(run: Mapping[str, Any]) -> str:
    """What a run that was kept or sent holds less of than its report asks for, in one
    line, or "" for a run that holds all of it."""
    return "; ".join(words for words in (rows_left_out(run), parts_left_out(run)) if words)


def _incomplete(block: Mapping[str, Any]) -> bool:
    meta = block.get("meta")
    return block.get("status") == "ok" and (
        isinstance(block.get("incomplete"), Mapping)
        or (isinstance(meta, Mapping) and bool(meta.get("partial")
                                               or meta.get("unacknowledged"))))


def headline(section: Mapping[str, Any]) -> str:
    """One line for a section: its title and the number that matters most. A section
    that keeps fewer rows than its query returned says how many of how many, and one
    whose query did not read every matching event says that it is incomplete."""
    title = _cut(section.get("title") or section.get("id") or "Section")
    if section.get("status") == "skipped":
        return "%s: left out (%s)" % (title, _cut(section.get("note") or "no reason given",
                                                  160))
    if section.get("status") != "ok":
        error = section.get("error") or {}
        return "%s: failed (%s)" % (title, _cut(error.get("message") or "no reason given"))
    evidence = section.get("evidence")
    if isinstance(evidence, Mapping):
        counts = evidence.get("summary") or {}
        parts = [_plural(int(counts.get("items") or 0), "evidence item")]
        parts += ["%s %s" % (format(int(counts.get(key) or 0), ","), words)
                  for key, words in _STATES if counts.get(key)]
        # An item over its limit holds the first of its rows: the pack counts it as
        # collected, and a message that left it at that would give it as whole.
        over = sum(1 for control in evidence.get("controls") or []
                   if isinstance(control, Mapping) for item in control.get("items") or []
                   if isinstance(item, Mapping) and item.get("truncated") is True)
        if over:
            parts.append("%s with rows left out" % format(over, ","))
        return "%s: %s" % (title, ", ".join(parts))
    blocks = [block for block in section.get("blocks") or [] if isinstance(block, Mapping)]
    failed = sum(1 for block in blocks if block.get("status") != "ok")
    rows = sum(len((block.get("table") or {}).get("rows") or []) for block in blocks)
    returned = sum(_returned(block.get("table") or {}) for block in blocks)
    bound = any(_at_least(block.get("table") or {}) for block in blocks)
    partial = sum(1 for block in blocks if _incomplete(block))
    if section.get("source") == "dashboard":
        text = "%s, %s" % (_plural(len(blocks), "panel"),
                           rows_said(rows, returned, bound) if returned > rows
                           else _plural(rows, "row"))
    elif len(blocks) == 1 and blocks[0].get("kind") == "stat" and not failed:
        data = blocks[0].get("data") or {}
        text = number(data.get("value"))
        if data.get("at_least") is True:
            text = "at least " + text       # the events that were read, and more match
        cut = blocks[0].get("cut")
        several = data.get("total_rows")
        if isinstance(several, int) and not isinstance(several, bool) and several > 1:
            # The number is the first row's of a result with several rows. Where the
            # section kept its limit of them, the line says that as well.
            text += " (the first row, %s kept)" % rows_said(rows, returned, bound) \
                if returned > rows else " (the first of %s)" % _plural(several, "row")
        elif returned > rows and isinstance(cut, Mapping) and cut.get("figure") is True:
            # The number was worked out from the rows the section kept. (A count of
            # events is the engine's own, whatever the limit, and says nothing here.)
            text += " (from the first %s)" % rows_said(rows, returned, bound)
    else:
        text = _plural(rows, "row") if rows else "no rows"
        if returned > rows:
            # The section kept its limit of rows and the query returned more.
            text = rows_said(rows, returned, bound)
    if failed:
        text += ", %s failed" % _plural(failed, "part")
    if partial:
        text += ", incomplete (the query did not read every matching event)"
    return "%s: %s" % (title, text)


def links(app: Any, run: Mapping[str, Any]) -> Dict[str, Optional[str]]:
    """Where a run's output is: `page` and `download` are full URLs when the server
    knows its public URL, and `path` is always the API path of the download."""
    path = "/v1/reports/%s/runs/%s/download" % (run.get("report_id"), run.get("id"))
    config = getattr(app, "config", None)
    base = config.get("public_url") if hasattr(config, "get") else None
    base = str(base).rstrip("/") if isinstance(base, str) and base.strip() else None
    if base is None or not base.lower().startswith(("https://", "http://")):
        return {"page": None, "download": None, "path": path}
    return {"page": "%s/dashboards/reports/%s" % (base, run.get("report_id")),
            "download": base + path, "path": path}


def _size(count: int) -> str:
    if count < 1024:
        return "%d bytes" % count
    if count < 1024 * 1024:
        return "%.1f kB" % (count / 1024.0)
    return "%.1f MB" % (count / (1024.0 * 1024.0))


def message(body: Mapping[str, Any], run: Mapping[str, Any],
            document: Optional[Mapping[str, Any]], files: Sequence[Mapping[str, Any]],
            where: Mapping[str, Optional[str]]) -> str:
    """The summary text: period, who it ran as, what the run does not hold, a line per
    section, the files, and where to get them."""
    period = run.get("period") or {}
    head = []  # type: List[str]
    if body.get("description"):
        head.append(_cut(body["description"], 300))
    head.append("Period: %s to %s (UTC)" % (period.get("start"), period.get("end")))
    head.append("Run as: %s" % (run.get("ran_as") or "system"))
    # Said here and not only in the line of a section: those lines are the first to go
    # when the message is too long.
    if rows_left_out(run):
        head.append("Not every row is in this report: %s." % rows_left_out(run))
    if parts_left_out(run):
        head.append("Not every part is in this report: %s." % parts_left_out(run))
    names = ", ".join("%s (%s)" % (item["name"], _size(len(item["data"])))
                      for item in list(files)[:5])
    if len(files) > 5:
        names += " and %d more" % (len(files) - 5)
    tail = ["%s: %s" % ("File" if len(files) == 1 else "Files", names)] if files else []
    if where.get("download"):
        tail.append("Download (sign in first): %s" % where["download"])
    else:
        tail.append("Download it in Trailgrep under Dashboards, Reports, %s, run %s, or from "
                    "the API at %s." % (_cut(body.get("name") or "this report", 80),
                                       run.get("id"), where.get("path")))
    sections = [headline(section) for section in (document or {}).get("sections") or []]
    room = MAX_MESSAGE_CHARS - sum(len(line) + 1 for line in head + tail) - 40
    shown = []  # type: List[str]
    for line in sections:
        if len(line) + 1 > room:
            break
        shown.append(line)
        room -= len(line) + 1
    if len(shown) < len(sections):
        shown.append("and %s" % _plural(len(sections) - len(shown), "more section"))
    return "\n".join(head + [""] + shown + [""] + tail)
