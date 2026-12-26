"""A case as a document for the post-incident report: Markdown or JSON.

    text = export_markdown(case_view)       # str, ends with one newline
    text = export_json(case_view)           # str, sorted keys, ends with one newline

`case_view` is what `CaseManager.view(record)` returns. The output depends only on the
case itself: no export time, no record version, keys and sections in a fixed order. The
same case always exports to the same bytes, so two exports can be compared with `diff`.

Nothing in a case can change the structure of the Markdown document or run in the
program that renders it. A title, an alert, a note or a pinned event may hold text that
came from an attacker (a user agent, a file name, the subject of a phishing mail), and a
report is opened in tools that render Markdown and the HTML inside it. So every value is
written as plain text:

- `<`, `>` and `&` are written as `&lt;`, `&gt;` and `&amp;`, so no value is HTML;
- the characters Markdown reads as markup (backslash, backtick, `*`, `_`, `{`, `}`,
  `[`, `]`, `#`, `~`, `$`, `|`) get a backslash, so no value is a heading, a link, an
  image, emphasis, code or a table cell boundary;
- a value at the start of a line cannot begin a list, a quote or a rule;
- control characters and the characters that reorder text on screen are shown as
  `<U+202E>`, so what is read is what is there;
- a one-line value (a title, a name, a table cell) is put on one line.

The summary, the resolution and the notes are printed as they were written, line for
line, by the same rules: Markdown typed into a note shows as the characters typed. Pinned
events and queries go into fenced blocks whose fence is longer than any run of backticks
inside, and names in code spans are fenced the same way.

A pinned event is printed with its SHA-256 (`evidence.py`): the digest recorded when it
was pinned, checked against the copy being printed.
"""

import json
import re
from typing import Any, Dict, List

from .evidence import event_sha256
from .timeline import moment

__all__ = ["export_markdown", "export_json", "export_document", "FORMAT"]

FORMAT = "trailgrep.case/v1"
_CASE_FIELDS = ("id", "title", "description", "status", "severity", "owner", "tags",
                "resolution", "opened_at", "opened_by", "resolved_at", "merged_from",
                "merged_into")
_TICKS = re.compile(r"`+")
_LINE_ENDS = re.compile(r"\r\n|\r|\n")
#: What Markdown, and the dialects reports are rendered with, read as markup.
_MARKUP = re.compile(r"[\\`*_{}\[\]#~$|]")
#: Controls (but not tab and line feed, which are handled as space and line ends), the
#: marks that change the direction of text, the Unicode line and paragraph separators
#: and the byte order mark.
_UNSEEN = re.compile("[\x00-\x08\x0b-\x1f\x7f-\x9f\u061c\u200e\u200f\u202a-\u202e"
                     "\u2028\u2029\u2066-\u2069\ufeff]")
#: What begins a list item, a rule, a setext underline or a definition at a line start.
_LINE_START = re.compile(r"([-+=:])|(\d{1,9})([.)])")


def export_document(view: Dict[str, Any]) -> Dict[str, Any]:
    """The JSON form: the case, its alerts in short form, notes, tasks, pins, timeline."""
    return {
        "format": FORMAT,
        "case": {name: view.get(name) for name in _CASE_FIELDS},
        "alerts": _alerts(view),
        "notes": list(view.get("notes") or []),
        "tasks": list(view.get("tasks") or []),
        "pins": list(view.get("pins") or []),
        "timeline": list(view.get("timeline") or []),
    }


def _alerts(view: Dict[str, Any]) -> List[Dict[str, Any]]:
    """The linked alerts in the order they fired; alerts with no known time come last."""
    def key(alert: Dict[str, Any]) -> Any:
        at = moment(alert.get("time"))
        return (0, at[0], str(alert.get("id"))) if at else (1, 0.0, str(alert.get("id")))
    return sorted(view.get("alerts") or [], key=key)


def _when(text: Any) -> str:
    """A stored time as RFC 3339 with milliseconds; the text itself when it is no time."""
    at = moment(text)
    return at[1] if at else str(text)


def export_json(view: Dict[str, Any]) -> str:
    return json.dumps(export_document(view), sort_keys=True, indent=2, ensure_ascii=False,
                      default=str) + "\n"


# ---------------------------------------------------------------- values as plain text


def _shown(match: Any) -> str:
    return "<U+%04X>" % ord(match.group())


def _inert(text: str) -> str:
    """Text in which no character means anything to Markdown or to HTML."""
    text = _UNSEEN.sub(_shown, text)
    text = text.replace("&", "&amp;").replace("<", "&lt;").replace(">", "&gt;")
    return _MARKUP.sub(lambda match: "\\" + match.group(), text)


def _first(text: str) -> str:
    """Escaped text that is safe as the first thing on a line."""
    match = _LINE_START.match(text)
    if match is None:
        return text
    if match.group(1):
        return "\\" + text
    return match.group(2) + "\\" + text[match.end(2):]


def _inline(value: Any) -> str:
    """A one-line value as plain text, for the middle of a line."""
    text = "" if value is None else str(value)
    return _inert(" ".join(text.split()))


def _lead(value: Any) -> str:
    """A one-line value as plain text, for the start of a line or of a list item."""
    return _first(_inline(value))


def _cell(value: Any) -> str:
    """Text for one table cell: one line, the column separator escaped with the rest."""
    return _inline(value)


def _prose(value: Any) -> List[str]:
    """Free text (a note, the summary, the resolution) as it was written: every line of
    it one line of the document, its indentation kept, nothing in it markup."""
    lines = _LINE_ENDS.split(str(value))
    while lines and not lines[0].strip():
        lines.pop(0)
    while lines and not lines[-1].strip():
        lines.pop()
    out = []  # type: List[str]
    for line in lines:
        line = line.rstrip()
        body = line.lstrip(" \t")
        if not body.strip():
            out.append("")
            continue
        indent = line[:len(line) - len(body)].replace("\t", "    ")
        # Spaces at a line start would make a code block; these keep the look without it.
        out.append("&nbsp;" * len(indent) + _first(_inert(body)))
    # Two spaces at a line end keep the line break where the writer put it.
    return [line + "  " if line and index + 1 < len(out) and out[index + 1] else line
            for index, line in enumerate(out)]


def _code(value: Any) -> str:
    """Inline code that survives backticks inside the text."""
    text = _UNSEEN.sub(_shown, " ".join(str(value).split()))
    longest = max([len(run) for run in _TICKS.findall(text)] or [0])
    fence = "`" * (longest + 1)
    pad = " " if text.startswith("`") or text.endswith("`") else ""
    return "%s%s%s%s%s" % (fence, pad, text, pad, fence)


def _code_cell(value: Any) -> str:
    """Inline code inside a table cell, where a pipe is a column separator even in code."""
    if value is None or value == "":
        return ""
    return _code(value).replace("|", "\\|")


def _block(text: str, language: str = "") -> List[str]:
    """A fenced block whose fence is longer than any run of backticks inside. Every kind
    of line end in the text ends a line here, so no line of it escapes the indentation
    the block is given."""
    text = _UNSEEN.sub(_shown, "\n".join(_LINE_ENDS.split(text)))
    longest = max([len(run) for run in _TICKS.findall(text)] or [0])
    fence = "`" * max(3, longest + 1)
    return [fence + language] + text.split("\n") + [fence]


def _event_json(event: Any) -> str:
    """A pinned event as indented JSON. The characters that hide or reorder text are
    written as JSON escapes, which name the same characters."""
    text = json.dumps(event, sort_keys=True, indent=2, ensure_ascii=False, default=str)
    return _UNSEEN.sub(lambda match: "\\u%04x" % ord(match.group()), text)


def _indent(lines: List[str], prefix: str = "   ") -> List[str]:
    return [(prefix + line) if line else "" for line in lines]


def _table(header: List[str], rows: List[List[Any]]) -> List[str]:
    """A table. A cell is plain text, or a `_Raw` that was made safe by its maker."""
    lines = ["| " + " | ".join(header) + " |", "|" + "---|" * len(header)]
    lines.extend("| " + " | ".join(cell if isinstance(cell, _Raw) else _cell(cell)
                                   for cell in row) + " |" for row in rows)
    return lines


class _Raw(str):
    """Markdown that is already safe to place in a table cell (a code span)."""


def _ids(values: Any) -> _Raw:
    return _Raw(", ".join(_code_cell(value) for value in values or [] if value))


def _digest_line(pin: Dict[str, Any], event: Any) -> str:
    """What the export says about the integrity of a pinned event."""
    now = event_sha256(event)
    recorded = pin.get("sha256")
    if not isinstance(recorded, str) or not recorded:
        return ("SHA-256 of this copy: %s (computed for this export; none was recorded "
                "when the event was pinned)." % _code(now))
    if recorded == now:
        return "SHA-256 %s, recorded when the event was pinned; this copy matches it." \
            % _code(recorded)
    return ("SHA-256 %s was recorded when the event was pinned. THIS COPY DOES NOT MATCH "
            "IT: it hashes to %s, so it was changed after it was pinned."
            % (_code(recorded), _code(now)))


def export_markdown(view: Dict[str, Any]) -> str:
    out = ["# %s" % (_inline(view.get("title")) or "Case"), ""]
    facts = [["Case", _ids([view.get("id")])], ["Status", view.get("status")],
             ["Severity", view.get("severity")], ["Owner", view.get("owner") or "unassigned"],
             ["Opened", "%s by %s" % (_when(view.get("opened_at")), view.get("opened_by"))]]
    if view.get("resolved_at"):
        facts.append(["Resolved", _when(view["resolved_at"])])
    if view.get("tags"):
        facts.append(["Tags", ", ".join(str(tag) for tag in view["tags"])])
    if view.get("merged_from"):
        facts.append(["Merged from", _ids(view["merged_from"])])
    if view.get("merged_into"):
        facts.append(["Merged into", _ids([view["merged_into"]])])
    out += _table(["Field", "Value"], facts) + [""]
    if str(view.get("description") or "").strip():
        out += ["## Summary", ""] + _prose(view["description"]) + [""]
    if str(view.get("resolution") or "").strip():
        out += ["## Resolution", ""] + _prose(view["resolution"]) + [""]

    out += ["## Timeline", ""]
    timeline = view.get("timeline") or []
    if timeline:
        out += _table(["Time (UTC)", "What happened", "Who"],
                      [[entry.get("at"), entry.get("text"), entry.get("actor")]
                       for entry in timeline])
    else:
        out.append("Nothing is recorded.")
    out.append("")

    out += ["## Alerts", ""]
    alerts = _alerts(view)
    if alerts:
        out += _table(["Time (UTC)", "Severity", "Alert", "Rule", "Status", "Id"],
                      [[_when(alert.get("time")) if alert.get("time") else None,
                        alert.get("severity"),
                        alert.get("title") or ("no longer exists" if alert.get("missing")
                                               else None),
                        _Raw(_code_cell(alert.get("rule_id"))), alert.get("status"),
                        _Raw(_code_cell(alert.get("id")))]
                       for alert in alerts])
    else:
        out.append("No alerts are linked.")
    out.append("")

    out += ["## Evidence", ""]
    pins = view.get("pins") or []
    if not pins:
        out += ["Nothing is pinned.", ""]
    for number, pin in enumerate(pins, 1):
        if pin.get("kind") == "event":
            event = pin.get("event") or {}
            origin = pin.get("origin") or {}
            head = "%d. Event at %s" % (number, _inline(_when(event["_time"]))
                                        if event.get("_time") else "an unknown time")
            if event.get("_type"):
                head += ", source %s" % _code(event["_type"])
            where = [("index", "index"), ("file", "file"), ("query", "found with")]
            head += "".join(", %s %s" % (label, _code(origin[key]))
                            for key, label in where if origin.get(key))
            out.append(head)
            out.append("   Pinned %s by %s." % (_inline(_when(pin.get("at"))),
                                                _inline(pin.get("pinned_by"))))
            if pin.get("note"):
                out.append("   %s" % _lead(pin["note"]))
            out.append("   %s" % _digest_line(pin, event))
            out.append("")
            out += _indent(_block(_event_json(event), "json"))
        elif pin.get("hidden"):
            out.append("%d. A saved query, hidden by your role." % number)
            out.append("   Pinned %s by %s. It is not shared with the person who made this "
                       "export, or it no longer exists, so its name and text are left out."
                       % (_inline(_when(pin.get("at"))), _inline(pin.get("pinned_by"))))
        else:
            label = pin.get("title") or ("Saved query" if pin.get("kind") == "saved_query"
                                         else "Query")
            out.append("%d. %s" % (number, _lead(label)))
            span = ""
            if pin.get("start") or pin.get("end"):
                span = " Time range: %s to %s." % (_inline(pin.get("start") or "the beginning"),
                                                 _inline(pin.get("end") or "now"))
            out.append("   Pinned %s by %s.%s" % (_inline(_when(pin.get("at"))),
                                                  _inline(pin.get("pinned_by")), span))
            if pin.get("note"):
                out.append("   %s" % _lead(pin["note"]))
            out.append("")
            out += _indent(_block(str(pin.get("query") or "")))
        out.append("")

    out += ["## Tasks", ""]
    tasks = view.get("tasks") or []
    if not tasks:
        out.append("There are no tasks.")
    for task in tasks:
        line = "- [%s] %s" % ("x" if task.get("done") else " ", _inline(task.get("text")))
        facts = []
        if task.get("assignee"):
            facts.append("assigned to %s" % _inline(task["assignee"]))
        if task.get("done") and task.get("done_at"):
            facts.append("done %s by %s" % (_inline(_when(task["done_at"])),
                                            _inline(task.get("done_by"))))
        if facts:
            line += " (%s)" % ", ".join(facts)
        out.append(line)
    out.append("")

    out += ["## Notes", ""]
    notes = view.get("notes") or []
    if not notes:
        out += ["There are no notes.", ""]
    for note in notes:
        head = "### %s, %s" % (_inline(note.get("author")), _inline(_when(note.get("at"))))
        if note.get("edited_at"):
            head += " (edited %s by %s)" % (_inline(_when(note["edited_at"])),
                                            _inline(note.get("edited_by")))
        out += [head, ""] + _prose(note.get("text") or "") + [""]
    while out and out[-1] == "":
        out.pop()
    return "\n".join(out) + "\n"
