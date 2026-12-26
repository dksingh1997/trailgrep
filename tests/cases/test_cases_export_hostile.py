"""The Markdown export with hostile text in every position.

A case holds text that may come from an attacker: an alert title built from a user
agent, a pinned event, a file name pasted into a note. The report is opened in programs
that render Markdown and the HTML inside it, so no value may add a heading, a table
cell, a link, an image, code or HTML to the document, or get out of the block it is
printed in.

There is no Markdown renderer in the standard library, so the checks read the document
the way CommonMark and GitHub's dialect do, as far as it matters here: fenced blocks
first, then per line backslash escapes, code spans and character references. What is
left after that must hold none of the characters Markdown or HTML act on.
"""

import json
import re
import string

from trailgrep.api import Router
from trailgrep.api.routes import cases as routes
from trailgrep.api.testing import FakeApp, call
from trailgrep.cases import event_sha256, export_json, export_markdown
from trailgrep.cases import service as case_service

NOW = 1797854400.0   # 2026-12-21T12:00:00Z

#: One line with everything in it: a table pipe, code, emphasis, a link that runs
#: script, an image that calls home, raw HTML, a character reference, strikethrough, a
#: heading mark, an attribute list, maths, a backslash, and two characters that hide
#: what is written (a right-to-left override and a bell).
HOSTILE = ("a|b `c` ``d`` *e* _f_ [g](javascript:alert(1)) ![h](http://attacker.example/x.png) "
           "<script>alert(1)</script> <img src=x onerror=alert(2)> &lt;b&gt; ~~i~~ # j "
           "{: onclick=alert(3)} $k$ \\ \u202edetrevni\x07 end")
#: The same in the 64 characters a tag may have.
SHORT = "POS-tag a|b `c` <b>x</b> [g](javascript:1) *e* # ~~"
ACTIVE = set("`*_{}[]#~$|<>")
ENTITIES = {"amp": "&", "lt": "<", "gt": ">", "nbsp": "\u00a0"}


def tagged(name, text=HOSTILE):
    """A hostile value that can be found again: it starts with the name of its position."""
    return "POS-%s %s" % (name, text)


def shown(text):
    """What a reader should see for a one-line value: the value on one line, with the
    characters that cannot be seen named."""
    text = " ".join(text.split())
    return re.sub("[\x00-\x08\x0b-\x1f\x7f-\x9f\u202a-\u202e\u2066-\u2069]",
                  lambda match: "<U+%04X>" % ord(match.group()), text)


# -- reading the document as a renderer does ---------------------------------------------


def split_blocks(text):
    """`(lines outside fenced blocks, [lines of each fenced block])`. A fence opens with
    three or more backticks indented at most three spaces, and only a run at least as
    long closes it."""
    outside, blocks, fence = [], [], None
    for line in text.split("\n"):
        if fence is None:
            opened = re.match(r"^ {0,3}(`{3,})[^`]*$", line)
            if opened:
                fence = len(opened.group(1))
                blocks.append([])
            else:
                outside.append(line)
        elif re.match(r"^ {0,3}`{%d,}\s*$" % fence, line):
            fence = None
        else:
            blocks[-1].append(line)
    assert fence is None, "a fenced block is still open at the end of the document"
    return outside, blocks


def read_inline(text):
    """`(plain text a reader sees, characters left that Markdown or HTML act on, code
    spans, the source outside code spans)` for one line or one table cell."""
    seen, active, spans, rest = [], [], [], []
    at = 0
    while at < len(text):
        char = text[at]
        if char == "\\" and at + 1 < len(text) and text[at + 1] in string.punctuation:
            seen.append(text[at + 1])
            rest.append(text[at:at + 2])
            at += 2
            continue
        if char == "`":
            end = at
            while end < len(text) and text[end] == "`":
                end += 1
            size = end - at
            close, look = -1, end
            while look < len(text):
                if text[look] != "`":
                    look += 1
                    continue
                stop = look
                while stop < len(text) and text[stop] == "`":
                    stop += 1
                if stop - look == size:
                    close = look
                    break
                look = stop
            if close < 0:
                active.append("`" * size)
                seen.append("`" * size)
                rest.append("`" * size)
                at = end
                continue
            spans.append(text[end:close])
            seen.append(text[end:close].strip(" ") if text[end:close].strip(" ") else "")
            at = close + size
            continue
        if char == "&":
            named = re.match(r"&(amp|lt|gt|nbsp);", text[at:])
            assert named, "a bare & in %r" % text
            seen.append(ENTITIES[named.group(1)])
            rest.append(named.group())
            at += named.end()
            continue
        if char in ACTIVE:
            active.append(char)
        seen.append(char)
        rest.append(char)
        at += 1
    return "".join(seen), active, spans, "".join(rest)


def outside_code(text):
    """The source of the document outside fenced blocks and outside code spans: the part
    a renderer reads as Markdown and HTML."""
    return "\n".join(read_inline(line)[3] for line in split_blocks(text)[0])


def cells_of(line):
    """The cells of a table row. A pipe splits cells unless a backslash is before it,
    also inside code; then the backslash is dropped."""
    assert line.startswith("| ") and line.endswith(" |"), line
    parts = re.split(r"(?<!\\)\|", line)
    assert parts[0] == "" and parts[-1] == ""
    return [part.strip().replace("\\|", "|") for part in parts[1:-1]]


def starts_a_block(line):
    """True when an unescaped character at the start of the line would begin a list
    item, a quote, a heading, a rule, a table or a fence."""
    return bool(re.match(r"^\s*([-+*=>#|:]|\d+[.)]|`{3}|~{3}| {4}|\t)", line))


def check_document(text, columns):
    """Read the whole document. Returns `(what each line outside blocks shows, blocks)`.

    Every line outside a fenced block is one of the kinds the export writes; a line of
    any kind holds no active character outside its own structure."""
    assert "\r" not in text and "\u202e" not in text and "\x07" not in text
    outside, blocks = split_blocks(text)
    lines = []
    table = None
    for line in outside:
        if not line:
            table = None
            continue
        if re.match(r"^\|(---\|)+$", line):
            assert table is not None and line.count("---|") == table
            continue
        if line.startswith("|"):
            cells = cells_of(line)
            if table is None:
                table = len(cells)
                assert table in columns, line
            assert len(cells) == table, "a row with %d cells in a table of %d: %r" % (
                len(cells), table, line)
            for cell in cells:
                plain, active = read_inline(cell)[:2]
                assert [char for char in active if char != "|"] == [], (cell, active)
                lines.append(("cell", plain))
            continue
        table = None
        kind, body = "text", line
        heading = re.match(r"^(#{1,3}) (.*)$", line)
        task = re.match(r"^- \[[ x]\] (.*)$", line)
        item = re.match(r"^\d+\. (.*)$", line)
        inside = re.match(r"^   (\S.*)$", line)
        if heading:
            kind, body = "h%d" % len(heading.group(1)), heading.group(2)
        elif task:
            kind, body = "task", task.group(1)
        elif item:
            kind, body = "item", item.group(1)
            assert not starts_a_block(body), line
        elif inside:
            kind, body = "inside", inside.group(1)
            assert not starts_a_block(body), line
        else:
            assert not starts_a_block(line), "this line would start a block: %r" % line
        plain, active = read_inline(body.rstrip(" "))[:2]
        assert active == [], (line, active)
        lines.append((kind, plain))
    return lines, blocks


def find(lines, tag, kind=None):
    """The one line that shows the value tagged `tag`."""
    found = [(line_kind, plain) for line_kind, plain in lines
             if "POS-%s " % tag in plain and (kind is None or line_kind == kind)]
    assert len(found) == 1, (tag, kind, found)
    return found[0]


# -- a case with a hostile value in every position ---------------------------------------


EVENT = {"_time": tagged("event-time"), "_type": tagged("event-type"), "_id": "ev1",
         tagged("event-key"): tagged("event-value"),
         "fence": "``` ```` ````` ~~~",
         "lines": "one\ntwo\r\n# three\r```\rfour",
         "html": "</code></pre><script>alert(1)</script>",
         "hidden": "\u202e\u2066x\x7f"}
QUERY = ("ecs.user.name=alice | count\n```\n# ESCAPED-heading\r## ESCAPED-two\r\n"
         "<script>ESCAPED-script</script>\n````\n| ESCAPED | table |\n|---|---|\n"
         "~~~\n[ESCAPED-link](javascript:alert(1))")
PROSE = "\n".join([
    tagged("prose-first"),
    "# FORGED-heading",
    "## Evidence",
    "- FORGED-bullet",
    "+ FORGED-plus",
    "* FORGED-star",
    "1. FORGED-number",
    "2) FORGED-paren",
    "> FORGED-quote",
    "===",
    "---",
    "***",
    "___",
    "```",
    "FORGED-fence",
    "```",
    "~~~",
    "    FORGED-indented <b>code</b>",
    "\tFORGED-tab",
    "| FORGED | table |",
    "|---|---|",
    "<div onclick=alert(1)>FORGED-html",
    "[FORGED-ref]: http://attacker.example/",
    ": FORGED-definition",
    "",
    "",
    "last line with a trailing backslash \\",
])


def hostile_view():
    """A case view (what `CaseManager.view` returns) built by hand, so that fields the
    manager would refuse to make hostile are hostile as well."""
    return {
        "id": tagged("case-id"), "title": tagged("title"), "status": tagged("status"),
        "severity": tagged("severity"), "owner": tagged("owner"),
        "opened_at": "2026-12-21T12:00:00.000000Z", "opened_by": tagged("opened-by"),
        "resolved_at": tagged("resolved-at"), "tags": [tagged("tag-1"), tagged("tag-2")],
        "merged_from": [tagged("merged-from")], "merged_into": tagged("merged-into"),
        "description": PROSE.replace("prose-first", "description"),
        "resolution": PROSE.replace("prose-first", "resolution"),
        "timeline": [{"at": tagged("timeline-at"), "text": tagged("timeline-text"),
                      "actor": tagged("timeline-actor")}],
        "alerts": [{"id": tagged("alert-id"), "title": tagged("alert-title"),
                    "severity": tagged("alert-severity"), "rule_id": tagged("alert-rule"),
                    "status": tagged("alert-status"), "time": tagged("alert-time")}],
        "pins": [
            {"id": "pin_1", "kind": "event", "event": EVENT, "sha256": event_sha256(EVENT),
             "origin": {"index": tagged("origin-index"), "file": tagged("origin-file"),
                        "query": tagged("origin-query")},
             "note": tagged("event-pin-note"), "at": tagged("event-pin-at"),
             "pinned_by": tagged("event-pin-by")},
            {"id": "pin_2", "kind": "query", "title": tagged("query-pin-title"),
             "query": QUERY, "start": tagged("query-pin-start"), "end": tagged("query-pin-end"),
             "note": "- " + tagged("query-pin-note"), "at": "2026-12-21T12:04:00.000000Z",
             "pinned_by": tagged("query-pin-by")},
            {"id": "pin_3", "kind": "saved_query", "title": "1. " + tagged("saved-pin-title"),
             "query": "x=1", "note": "=== " + tagged("saved-pin-note"),
             "at": "2026-12-21T12:05:00.000000Z", "pinned_by": "ana"},
        ],
        "tasks": [{"id": "task_1", "text": tagged("task-text"), "done": True,
                   "assignee": tagged("task-assignee"), "done_at": tagged("task-done-at"),
                   "done_by": tagged("task-done-by")}],
        "notes": [{"id": "note_1", "author": tagged("note-author"), "at": tagged("note-at"),
                   "edited_at": tagged("note-edited-at"), "edited_by": tagged("note-edited-by"),
                   "text": PROSE.replace("prose-first", "note")}],
    }


def test_hostile_text_in_every_position_changes_nothing_but_the_words():
    text = export_markdown(hostile_view())
    lines, blocks = check_document(text, columns=(2, 3, 6))

    # The headings are the ones the export writes: the title, the seven sections and one
    # per note. Nothing in a value became a heading.
    headings = [(kind, plain) for kind, plain in lines if kind.startswith("h")]
    assert [kind for kind, _ in headings] == ["h1", "h2", "h2", "h2", "h2", "h2", "h2", "h2",
                                              "h3"]
    assert [plain for kind, plain in headings if kind == "h2"] == [
        "Summary", "Resolution", "Timeline", "Alerts", "Evidence", "Tasks", "Notes"]
    assert headings[0][1] == shown(tagged("title"))

    # Every one-line value is shown as it was written, in the line kind it belongs to.
    for tag, kind in (("status", "cell"), ("severity", "cell"), ("owner", "cell"),
                      ("timeline-at", "cell"), ("timeline-text", "cell"),
                      ("timeline-actor", "cell"), ("alert-title", "cell"),
                      ("alert-severity", "cell"), ("alert-status", "cell"),
                      ("alert-time", "cell"), ("resolved-at", "cell"),
                      ("case-id", "cell"), ("merged-from", "cell"), ("merged-into", "cell"),
                      ("alert-id", "cell"), ("alert-rule", "cell")):
        assert find(lines, tag, kind)[1] == shown(tagged(tag)), tag
    assert find(lines, "opened-by", "cell")[1] == (
        "2026-12-21T12:00:00.000Z by " + shown(tagged("opened-by")))
    assert find(lines, "tag-1", "cell")[1] == "%s, %s" % (shown(tagged("tag-1")),
                                                         shown(tagged("tag-2")))
    assert find(lines, "task-text", "task")[1] == "%s (assigned to %s, done %s by %s)" % (
        shown(tagged("task-text")), shown(tagged("task-assignee")),
        shown(tagged("task-done-at")), shown(tagged("task-done-by")))
    assert find(lines, "note-author", "h3")[1] == "%s, %s (edited %s by %s)" % (
        shown(tagged("note-author")), shown(tagged("note-at")),
        shown(tagged("note-edited-at")), shown(tagged("note-edited-by")))

    # Evidence: three list items, their facts on indented lines, their content in blocks.
    items = [plain for kind, plain in lines if kind == "item"]
    assert len(items) == 3
    assert items[0] == "Event at %s, source %s, index %s, file %s, found with %s" % tuple(
        shown(tagged(tag)) for tag in ("event-time", "event-type", "origin-index",
                                       "origin-file", "origin-query"))
    assert items[1] == shown(tagged("query-pin-title"))
    assert items[2] == "1. " + shown(tagged("saved-pin-title"))
    assert find(lines, "event-pin-by", "inside")[1] == "Pinned %s by %s." % (
        shown(tagged("event-pin-at")), shown(tagged("event-pin-by")))
    assert find(lines, "event-pin-note", "inside")[1] == shown(tagged("event-pin-note"))
    assert find(lines, "query-pin-by", "inside")[1] == (
        "Pinned 2026-12-21T12:04:00.000Z by %s. Time range: %s to %s." % (
            shown(tagged("query-pin-by")), shown(tagged("query-pin-start")),
            shown(tagged("query-pin-end"))))
    assert find(lines, "query-pin-note", "inside")[1] == "- " + shown(tagged("query-pin-note"))
    assert find(lines, "saved-pin-note", "inside")[1] == "=== " + shown(tagged("saved-pin-note"))

    # The pinned event and the two queries are the three fenced blocks, whole.
    assert len(blocks) == 3
    event_lines, query_lines, saved_lines = blocks
    assert all(line == "" or line.startswith("   ") for block in blocks for line in block)
    printed = json.loads("\n".join(line[3:] for line in event_lines))
    assert printed == EVENT                       # the same event, character for character
    assert "\\u202e\\u2066x\\u007f" in "\n".join(event_lines)
    assert [line[3:] for line in query_lines] == [
        "ecs.user.name=alice | count", "```", "# ESCAPED-heading", "## ESCAPED-two",
        "<script>ESCAPED-script</script>", "````", "| ESCAPED | table |", "|---|---|", "~~~",
        "[ESCAPED-link](javascript:alert(1))"]
    assert [line[3:] for line in saved_lines] == ["x=1"]
    outside = "\n".join(split_blocks(text)[0])
    assert "ESCAPED" not in outside and "FORGED-fence" in outside

    # Raw HTML and live links appear nowhere outside code.
    markdown = re.sub(r"(?m)^- \[[ x]\] ", "", outside_code(text))   # the task boxes are mine
    assert "<" not in markdown and ">" not in markdown
    assert re.search(r"(?<!\\)(?:\\\\)*[\[\]`]", markdown) is None   # none without a backslash
    assert "&lt;script&gt;alert(1)&lt;/script&gt;" in markdown
    assert "\\[g\\](javascript:alert(1))" in markdown


def test_free_text_is_printed_line_for_line_and_stays_text():
    text = export_markdown(hostile_view())
    lines, _ = check_document(text, columns=(2, 3, 6))
    plain = [shown_line for kind, shown_line in lines if kind == "text"]
    wanted = [shown(tagged("note")), "# FORGED-heading", "## Evidence", "- FORGED-bullet",
              "+ FORGED-plus", "* FORGED-star", "1. FORGED-number", "2) FORGED-paren",
              "> FORGED-quote", "===", "---", "***", "___", "```", "FORGED-fence", "```", "~~~",
              "\u00a0\u00a0\u00a0\u00a0FORGED-indented <b>code</b>",
              "\u00a0\u00a0\u00a0\u00a0FORGED-tab", "| FORGED | table |", "|---|---|",
              "<div onclick=alert(1)>FORGED-html", "[FORGED-ref]: http://attacker.example/",
              ": FORGED-definition", "last line with a trailing backslash \\"]
    # The same lines three times: summary, resolution and the note.
    for name in ("description", "resolution", "note"):
        start = plain.index(shown(tagged(name)))
        assert plain[start + 1:start + len(wanted)] == wanted[1:], name
    # Line breaks are kept: every line that is followed by another ends in two spaces.
    raw = text.split("\n")
    first = raw.index([line for line in raw if "POS-note " in line and "FORGED" not in line
                       and not line.startswith("#")][0])
    assert raw[first].endswith("  ") and raw[first + 1] == "\\# FORGED-heading  "
    assert raw[first + 3] == "\\- FORGED-bullet  " and raw[first + 6] == "1\\. FORGED-number  "
    assert raw[first + 8] == "&gt; FORGED-quote  " and raw[first + 9] == "\\===  "
    assert raw[first + 17] == "&nbsp;&nbsp;&nbsp;&nbsp;FORGED-indented &lt;b&gt;code&lt;/b&gt;  "
    assert raw[first + 23] == "\\: FORGED-definition" and raw[first + 24] == ""
    assert raw[first + 26] == "last line with a trailing backslash \\\\"


def test_the_sha256_of_a_pinned_event_is_printed_and_checked():
    view = hostile_view()
    digest = event_sha256(EVENT)
    text = export_markdown(view)
    assert ("   SHA-256 `%s`, recorded when the event was pinned; this copy matches it."
            % digest) in text.split("\n")
    # A copy that was changed after it was pinned no longer matches, and the export says so.
    changed = hostile_view()
    changed["pins"][0]["event"] = dict(EVENT, html="edited")
    text = export_markdown(changed)
    line = [line for line in text.split("\n") if "SHA-256" in line][0]
    assert "THIS COPY DOES NOT MATCH IT" in line and "`%s`" % digest in line
    assert "`%s`" % event_sha256(changed["pins"][0]["event"]) in line
    # A pin made before digests were kept gets one computed now, and is told apart.
    old = hostile_view()
    del old["pins"][0]["sha256"]
    line = [line for line in export_markdown(old).split("\n") if "SHA-256" in line][0]
    assert line == ("   SHA-256 of this copy: `%s` (computed for this export; none was "
                    "recorded when the event was pinned)." % digest)
    check_document(export_markdown(changed), columns=(2, 3, 6))


def test_code_spans_hold_backticks_and_pipes():
    view = hostile_view()
    view["alerts"][0]["rule_id"] = "rule`with``ticks|and|pipes"
    view["pins"][0]["origin"] = {"query": "``` | `x`", "index": "`"}
    text = export_markdown(view)
    lines, _ = check_document(text, columns=(2, 3, 6))
    assert ("cell", "rule`with``ticks|and|pipes") in lines
    row = [line for line in text.split("\n") if "rule`with" in line][0]
    assert "```rule`with``ticks\\|and\\|pipes```" in row
    head = [plain for kind, plain in lines if kind == "item"][0]
    assert head.endswith("index `, found with ``` | `x`")


def test_an_export_through_the_routes_is_safe_in_both_formats():
    app = FakeApp(now=lambda: NOW)
    app.services["cases"] = case_service.create(app)
    router = Router()
    routes.register(router)
    alert = app.store.create("alerts", {"rule_id": tagged("rule"), "title": tagged("alert"),
                                        "severity": "high", "time": "2026-12-21T11:00:00.000Z"})
    made = call(app, router, "POST", "/v1/cases", {
        "title": tagged("title"), "description": PROSE, "owner": tagged("owner"),
        "tags": [SHORT], "alerts": [alert.id]}).json_body()
    base = "/v1/cases/" + made["id"]
    assert call(app, router, "POST", base + "/notes", {"text": PROSE}).status == 201
    assert call(app, router, "POST", base + "/tasks",
                {"text": tagged("task"), "assignee": tagged("assignee")}).status == 201
    assert call(app, router, "POST", base + "/pins",
                {"event": EVENT, "note": tagged("pin-note"),
                 "origin": {"index": "main", "query": tagged("origin-query")}}).status == 201
    assert call(app, router, "POST", base + "/pins",
                {"query": QUERY, "title": tagged("query-title"), "start": "-7d"}).status == 201
    assert call(app, router, "PATCH", base, {"status": "resolved",
                                             "resolution": PROSE}).status == 200

    exported = call(app, router, "GET", base + "/export").json_body()
    assert exported["format"] == "markdown" and exported["filename"] == made["id"] + ".md"
    lines, blocks = check_document(exported["content"], columns=(2, 3, 6))
    assert len(blocks) == 2 and json.loads("\n".join(line[3:] for line in blocks[0])) == EVENT
    assert [kind for kind, _ in lines if kind.startswith("h")] == [
        "h1", "h2", "h2", "h2", "h2", "h2", "h2", "h2", "h3"]
    assert find(lines, "title", "h1")[1] == shown(tagged("title"))
    assert exported["content"] == call(app, router, "GET", base + "/export?format=md"
                                       ).json_body()["content"]
    # The timeline says what happened in the words of the values; it stays one row each.
    assert len([1 for kind, plain in lines if kind == "cell" and "POS-alert " in plain]) == 2

    as_json = call(app, router, "GET", base + "/export?format=json").json_body()
    assert as_json["format"] == "json" and as_json["filename"] == made["id"] + ".json"
    document = json.loads(as_json["content"])
    assert document["case"]["title"] == tagged("title")
    assert document["case"]["description"] == PROSE and document["case"]["resolution"] == PROSE
    assert document["notes"][0]["text"] == PROSE
    assert document["pins"][0]["event"] == EVENT
    assert document["pins"][0]["sha256"] == event_sha256(EVENT)
    assert document["pins"][1]["query"] == QUERY
    assert document["alerts"][0]["title"] == tagged("alert")
    view = app.services["cases"].view(app.services["cases"].get(made["id"]))
    assert as_json["content"] == export_json(view)

    download = call(app, router, "GET", base + "/export?format=json&download=true")
    assert download.status == 200
    headers = dict(download.headers)
    assert headers["Content-Disposition"] == 'attachment; filename="%s.json"' % made["id"]
    assert json.loads(download.body.decode("utf-8")) == document
    assert call(app, router, "GET", base + "/export?format=html").status == 400
