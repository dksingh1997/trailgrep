"""Evidence as files: a self-contained HTML page, JSON, or tables for CSV.

    page(evidence)        bytes of one HTML file, no script, nothing fetched
    to_json(evidence)     bytes, keys sorted
    fragment(evidence)    the HTML body alone, for a scheduled report that includes a pack
    tables(evidence)      [(title, columns, rows)], for CSV

Rendering reads only the evidence: the same evidence gives the same bytes. Every value
is escaped. The statement that this is evidence and not a verdict is printed first, and
each item says in words whether it was collected, found nothing, was made from part of
the events, was not collected or failed, so an empty table is never mistaken for a
clean result and a table made from part of the events is never mistaken for a whole one.
"""

import json
from typing import Any, List, Mapping, Optional, Tuple

from trailgrep.reports.render import PRINT_HELP, STYLE, esc, page_style, table

__all__ = ["page", "fragment", "to_json", "tables", "STATE_WORDS"]

STATE_WORDS = {"collected": "Collected", "empty": "No rows", "partial": "Partial",
               "not_collected": "Not collected", "error": "Could not be run"}
#: The states printed as a warning: the item does not hold what it asks for.
_BAD = ("partial", "not_collected", "error")
_ROWS = 200
#: What a table says of an item made from part of the events: the words a report uses
#: for a part of its own (`trailgrep.reports.runner`).
_PARTIAL, _UNVERIFIED = "partial_result", "unverified_publication"


def _left_out(item: Mapping[str, Any]) -> Optional[Tuple[int, int, bool]]:
    """`(rows kept, rows there were, the second is a lower bound)` for an item whose
    limit left rows out, or None. The second number is a lower bound when the item was
    made from part of the events, or does not say how many rows it had."""
    if item.get("truncated") is not True:
        return None
    rows = len(item.get("rows") or [])
    total = item.get("total_rows")
    known = isinstance(total, int) and not isinstance(total, bool) and total > rows
    return rows, total if known else rows + 1, not known or item.get("status") == "partial"


def _state(status: Any) -> str:
    return '<span class="state%s">%s</span>' % (
        " bad" if status in _BAD else "", esc(STATE_WORDS.get(status, status)))


def _item(item: Mapping[str, Any]) -> str:
    badge = _state(item.get("status"))
    if item.get("status") == "empty" and item.get("coverage") == "not_connected":
        # no logs, which is not the same as no events
        badge += '<span class="state bad">Source not connected</span>'
    out = ["<h4>%s%s</h4>" % (esc(item.get("title")), badge)]
    if item.get("why"):
        out.append('<p class="note">%s</p>' % esc(item["why"]))
    if item.get("query"):
        out.append('<p class="query">%s</p>' % esc(" ".join(str(item["query"]).split())))
    if item.get("status") in ("not_collected", "error"):
        out.append('<p class="error">%s</p>' % esc(item.get("note") or ""))
        return "".join(out)
    partial = item.get("status") == "partial"
    if partial:
        # Above the rows, and in the colour of a failure: the rows are a lower bound,
        # and no rows does not mean that nothing matches.
        out.append('<p class="error">%s</p>' % esc(item.get("note") or STATE_WORDS["partial"]))
    if item.get("rows"):
        # The page prints `_ROWS` rows at most. Under them it says how many rows there
        # were and how many the other formats hold, which is the item's limit at most.
        cut = _left_out(item)
        out.append(table(item.get("columns") or [], item["rows"], _ROWS,
                         cut[1] if cut else None, len(item["rows"]), bool(cut and cut[2])))
    if item.get("note") and not partial:
        out.append('<p class="note">%s</p>' % esc(item["note"]))
    return "".join(out)


def _overview(evidence: Mapping[str, Any]) -> str:
    rows = []
    for control in evidence.get("controls") or []:
        counts = control.get("summary") or {}
        rows.append([control.get("id"), control.get("title"), counts.get("collected", 0),
                     counts.get("empty", 0), counts.get("partial", 0),
                     counts.get("not_collected", 0), counts.get("error", 0)])
    return table(["control", "title", "collected", "no_rows", "partial", "not_collected",
                  "could_not_run"], rows, len(rows) or 1)


def fragment(evidence: Mapping[str, Any]) -> str:
    """The evidence as HTML without a page around it."""
    pack = evidence.get("pack") or {}
    period = evidence.get("period") or {}
    total = evidence.get("summary") or {}
    out = ['<p class="statement">%s</p>' % esc(evidence.get("statement") or ""),
           '<p class="meta">%s, version %s &middot; Period: %s to %s (UTC) &middot; '
           'Collected as %s</p>' % (esc(pack.get("framework")), esc(pack.get("version")),
                                    esc(period.get("start")), esc(period.get("end")),
                                    esc(evidence.get("collected_by"))),
           "<p>%s</p>" % esc(pack.get("summary") or ""),
           '<p class="note">%d evidence items for %d controls: %d collected, %d with no rows'
           '%s, %d partial, %d not collected, %d that could not be run. A partial item was '
           'made from part of the events. These counts describe the evidence, not whether '
           'a control is met.</p>'
           % (total.get("items", 0), total.get("controls", 0), total.get("collected", 0),
              total.get("empty", 0),
              " (%d of them because no source for them is connected)" % total["no_source"]
              if total.get("no_source") else "",
              total.get("partial", 0), total.get("not_collected", 0), total.get("error", 0)),
           _overview(evidence)]
    for control in evidence.get("controls") or []:
        out.append('<div class="control"><h3>%s &nbsp; %s</h3><p>%s</p>'
                   % (esc(control.get("id")), esc(control.get("title")),
                      esc(control.get("description"))))
        out.extend(_item(item) for item in control.get("items") or [])
        out.append("</div>")
    return "".join(out)


def page(evidence: Mapping[str, Any]) -> bytes:
    """The evidence as one HTML file."""
    pack = evidence.get("pack") or {}
    title = "Evidence report: %s" % (pack.get("title") or "")
    out = ['<!DOCTYPE html><html lang="en"><head><meta charset="utf-8">',
           '<meta name="viewport" content="width=device-width,initial-scale=1">',
           "<title>%s</title><style>%s%s</style></head>"
           "<body><main><header><h1>%s</h1>"
           % (esc(title), STYLE, page_style("%s, generated %s"
                                            % (title, evidence.get("generated_at"))),
              esc(title)),
           '<p class="meta">Generated: %s</p>%s</header><section>'
           % (esc(evidence.get("generated_at")), PRINT_HELP),
           fragment(evidence),
           "</section><footer>Generated by Trailgrep. Evidence to support an audit, not an "
           "audit result.</footer></main></body></html>\n"]
    return "".join(out).encode("utf-8")


def to_json(evidence: Mapping[str, Any]) -> bytes:
    return (json.dumps(evidence, sort_keys=True, indent=1, ensure_ascii=False,
                       default=str) + "\n").encode("utf-8")


def tables(evidence: Mapping[str, Any]) -> List[Tuple[str, List[Any], List[List[Any]]]]:
    """An index table (one row per evidence item, with its state and note) followed by
    one table per item that has rows.

    A table of rows is read on its own, so two kinds of item get one more table, named
    after the item. An item whose limit left rows out is followed by `... rows left
    out`: how many rows it keeps and how many there were (`rows_returned`, or
    `rows_returned_at_least` where that number is a lower bound). An item made from
    part of the events is followed by `... incomplete`, with the reason, whether it has
    rows or not: no table of rows is then not "nothing found"."""
    pack = evidence.get("pack") or {}
    index = []  # type: List[List[Any]]
    found = []  # type: List[Tuple[str, List[Any], List[List[Any]]]]
    for control in evidence.get("controls") or []:
        for item in control.get("items") or []:
            index.append([control.get("id"), control.get("title"), item.get("id"),
                          item.get("title"), item.get("type"),
                          STATE_WORDS.get(item.get("status"), item.get("status")),
                          len(item.get("rows") or []), item.get("coverage") or "",
                          item.get("note") or ""])
            name = "%s %s %s" % (pack.get("id"), control.get("id"), item.get("id"))
            if item.get("rows"):
                found.append((name, list(item.get("columns") or []),
                              [list(row) for row in item["rows"]]))
            cut = _left_out(item)
            if cut is not None:
                found.append(("%s rows left out" % name,
                              ["rows_kept", "rows_returned_at_least", "rows_left_out_at_least"]
                              if cut[2] else ["rows_kept", "rows_returned", "rows_left_out"],
                              [[cut[0], cut[1], cut[1] - cut[0]]]))
            if item.get("status") == "partial":
                meta = item.get("meta") if isinstance(item.get("meta"), Mapping) else {}
                found.append(("%s incomplete" % name, ["incomplete", "reason"],
                              [[_UNVERIFIED if meta.get("unacknowledged") else _PARTIAL,
                                item.get("note") or STATE_WORDS["partial"]]]))
    first = ("%s evidence index" % (pack.get("id") or "pack"),
             ["control", "control_title", "evidence", "evidence_title", "type", "state",
              "rows", "sources", "note"], index)
    return [first] + found
