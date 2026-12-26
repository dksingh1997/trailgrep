"""Reads the sink documentation pages and computes what their examples must show.

The pages under `docs/site/detections/` follow a few conventions so that a test can check
every example against the code:

- A `yaml` block with top-level `type` and `config` is a sink. It must validate.
- A `yaml` block with a top-level `alert` is part of a detection rule. Its templates must
  parse and render for the sink it is about.
- A `text` block whose first line is a request line (`POST https://...`) is a request as
  it goes on the wire. It is computed from the nearest sink or `alert` block above it,
  with the sample detection, the sample rule and a fixed clock, and with secrets hidden.
- A `text` block that directly follows an `alert` block (and is not a request) is that
  alert as plain text: title, body, then the fields the block sets.
- A `text` block whose first line starts with `template` shows one template as each
  destination receives it, one destination per line.
- A table with a `Template` (or `Example`) column and a `Result` column is rendered row
  by row against the sample detection. `Link template` and `JSON template` columns are
  rendered in URL mode and JSON mode.

`fill_placeholders` writes the computed parts into a page while it is being authored; the
test then keeps the page and the code from drifting apart.
"""

import copy
import json
import os
import re
from urllib.parse import parse_qsl

import yaml

from trailgrep.sinks import (deliver, get_sink_type, list_sink_types, render_json, render_plain,
                          render_preview, render_url, sample_detection, sample_rule,
                          validate_sink)
from trailgrep.sinks.delivery import DeliveryState
from trailgrep.sinks.model import Response
from trailgrep.sinks.redact import Redactor
from trailgrep.sinks.render import build_context
from trailgrep.sinks.richtext import RichText
from trailgrep.sinks.template import render_segments
from sinks_fakes import BASE_URL, NOW, FakeClock

ROOT = os.path.dirname(os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
DOCS = os.path.join(ROOT, "docs", "site", "detections")
SINK_PAGES = os.path.join(DOCS, "sinks")
OVERVIEW = os.path.join(DOCS, "sinks.md")
FORMATTING = os.path.join(DOCS, "alert-formatting.md")
STATUS_PREFIX = "> **Note** Status: tested here only against"
REQUEST_LINE = re.compile(r"^[A-Z]+ [a-z0-9+]+://")
EMPTY = "(empty)"
REFUSED = "(refused)"
ZWSP_MARK = "[ZWSP]"
HOSTILE_FIELD = "userAgent"
DESTINATIONS = ("slack", "email", "github", "teams", "jira", "plain")

_FENCE = re.compile(r"^(`{3,})\s*([A-Za-z0-9_+-]*)\s*$")
_CODE = re.compile(r"^`(.*)`$")


class Block(object):
    """One fenced block of a page: language tag, text, and the line it starts on."""

    def __init__(self, lang, text, line):
        self.lang, self.text, self.line = lang, text, line
        self._data = None
        self._loaded = False

    @property
    def data(self):
        """The block as YAML or JSON, or None when it is neither."""
        if not self._loaded:
            self._loaded = True
            try:
                if self.lang == "yaml":
                    self._data = yaml.safe_load(self.text)
                elif self.lang == "json":
                    self._data = json.loads(self.text)
            except (yaml.YAMLError, ValueError):
                self._data = None
        return self._data

    @property
    def is_sink(self):
        return self.lang == "yaml" and isinstance(self.data, dict) \
            and "type" in self.data and "config" in self.data

    @property
    def is_alert(self):
        return self.lang == "yaml" and isinstance(self.data, dict) \
            and isinstance(self.data.get("alert"), dict)

    @property
    def is_request(self):
        return self.lang == "text" and REQUEST_LINE.match(self.text) is not None

    @property
    def is_destinations(self):
        return self.lang == "text" and self.text.startswith("template ")


class Page(object):
    def __init__(self, path, text=None):
        self.path = path
        self.name = os.path.relpath(path, ROOT)
        if text is None:
            with open(path, encoding="utf-8") as handle:
                text = handle.read()
        self.text = text
        self.lines = self.text.split("\n")
        self.meta, self.body_start = self._front_matter()
        self.blocks, self.prose = self._scan()

    def _front_matter(self):
        if not self.lines or self.lines[0].strip() != "---":
            return None, 0
        for index in range(1, len(self.lines)):
            if self.lines[index].strip() == "---":
                return yaml.safe_load("\n".join(self.lines[1:index])), index + 1
        return None, 0

    def _scan(self):
        blocks, prose, fence, lang, first, buffer = [], [], None, "", 0, []
        for index in range(self.body_start, len(self.lines)):
            line = self.lines[index]
            match = _FENCE.match(line)
            if fence is None:
                if match:
                    fence, lang, first, buffer = match.group(1), match.group(2), index + 2, []
                else:
                    prose.append((index + 1, line))
            elif match and not match.group(2) and len(match.group(1)) >= len(fence):
                blocks.append(Block(lang, "\n".join(buffer), first))
                fence = None
            else:
                buffer.append(line)
        assert fence is None, "%s: a code fence is never closed" % self.name
        return blocks, prose

    @property
    def sink_type(self):
        """For a page under `sinks/`, the sink type it documents."""
        return os.path.basename(self.path)[:-3]

    def tables(self):
        """Every table as (header cells, rows of cells, first line number)."""
        found, index = [], 0
        while index < len(self.prose) - 1:
            number, line = self.prose[index]
            ruler = self.prose[index + 1][1]
            if line.startswith("|") and re.match(r"^\|[\s:|-]+\|\s*$", ruler):
                header, rows = cells(line), []
                index += 2
                while index < len(self.prose) and self.prose[index][1].startswith("|"):
                    rows.append(cells(self.prose[index][1]))
                    index += 1
                found.append((header, rows, number))
            else:
                index += 1
        return found

    def section(self, heading):
        """The blocks under one `## heading`, up to the next heading of that level."""
        start = end = None
        for number, line in self.prose:
            if line.strip() == "## " + heading:
                start = number
            elif start is not None and end is None and line.startswith("## "):
                end = number
        assert start is not None, "%s has no '## %s' section" % (self.name, heading)
        return [block for block in self.blocks
                if block.line > start and (end is None or block.line < end)]


def cells(line):
    """Split one table row. A pipe inside inline code does not end a cell."""
    out, current, in_code = [], [], False
    text = line.strip()
    text = text[1:] if text.startswith("|") else text
    position = 0
    while position < len(text):
        char = text[position]
        if char == "\\" and text[position + 1:position + 2] == "|":
            current.append("|")
            position += 2
            continue
        if char == "`":
            in_code = not in_code
        if char == "|" and not in_code:
            out.append("".join(current).strip())
            current = []
        else:
            current.append(char)
        position += 1
    if "".join(current).strip():
        out.append("".join(current).strip())
    return out


def code(cell):
    """The text inside a cell that is one inline code span."""
    match = _CODE.match(cell.strip())
    assert match, "expected inline code, found %r" % cell
    return match.group(1)


def sink_page_paths():
    return sorted(os.path.join(SINK_PAGES, name) for name in os.listdir(SINK_PAGES)
                  if name.endswith(".md"))


def all_page_paths():
    return [OVERVIEW, FORMATTING] + sink_page_paths()


# --------------------------------------------------------------------------- computed parts


def docs_context(detection=None):
    """The names the documentation's template examples are rendered against."""
    return build_context(detection if detection is not None else sample_detection(),
                         sample_rule(), {"name": "secops-slack", "type": "slack"}, BASE_URL)


def render_example(template, engine="auto"):
    return render_plain(template, docs_context(), engine) or EMPTY


def render_link_example(template):
    return render_url(template, docs_context()) or REFUSED


def render_json_example(template):
    return render_json(template, docs_context())


def fresh_detection():
    """The sample detection before its rule rendered a title and fields into it, so an
    example that changes the rule's `title` or `fields` shows its own text."""
    record = sample_detection()
    record.pop("title", None)
    record.pop("fields", None)
    return record


def alert_text(alert):
    """An `alert` block as plain text: title, body, then the fields the block sets."""
    shown = render_preview(rule_with(alert), fresh_detection(), "email")
    assert shown["ok"], shown.get("error")
    parts = [shown["title"], shown["body_plain"]]
    if alert.get("fields"):
        parts.append("\n".join("%s: %s" % (item["label"], item["value"])
                               for item in shown["fields"]))
    return "\n\n".join(part for part in parts if part)


def destination_text(template, value=None):
    """One body template as each destination receives it. `value`, when given, is put in
    the sample event's `userAgent` field first. A zero-width space is shown as a mark."""
    record = sample_detection()
    if value is not None:
        record["samples"][0][HOSTILE_FIELD] = value
    rich = RichText.from_segments(render_segments(template, docs_context(record)))
    paragraph = rich.to_adf()["content"][0]["content"]
    out = {"slack": rich.to_slack(), "email": rich.to_html(), "github": rich.to_markdown(),
           "teams": rich.to_teams(), "plain": rich.to_plain(),
           "jira": json.dumps(paragraph, separators=(",", ":"), ensure_ascii=False)}
    return {name: text.replace("\u200b", ZWSP_MARK) for name, text in out.items()}


def destination_lines(block_text):
    """Recompute a destination block from its `template` (and `value`) lines."""
    given = {}
    for line in block_text.split("\n"):
        parts = line.split(None, 1)
        if len(parts) == 2 and parts[0] in ("template", "value"):
            given[parts[0]] = parts[1]
    assert "template" in given, "a destination block starts with a template line"
    sent = destination_text(given["template"], given.get("value"))
    lines = ["%-10s%s" % (name, given[name]) for name in ("template", "value") if name in given]
    lines.extend("%-10s%s" % (name, sent[name]) for name in DESTINATIONS)
    return "\n".join(lines)


def alert_above(page, block):
    """The `alert` block that a plain-text block directly follows, or None."""
    index = page.blocks.index(block)
    if index and page.blocks[index - 1].is_alert:
        return page.blocks[index - 1].data["alert"]
    return None


def rule_with(alert):
    """The sample rule with a documented `alert` block in place of its own, so a page
    shows everything that shapes the text of its example."""
    record = copy.deepcopy(sample_rule())
    record["alert"] = copy.deepcopy(alert)
    return record


def capture(sink, rule=None, detection=None, action="trigger"):
    """Deliver once through the real engine with a fixed clock and return what the
    transport was handed, plus the delivery result and the log."""
    seen, log, clock = [], [], FakeClock()

    def transport(request):
        seen.append(request)
        return Response(200, {}, b'{"ok":true}')

    result = deliver(detection if detection is not None else sample_detection(), sink,
                     transport, clock.sleep, clock.now, action=action,
                     rule=rule if rule is not None else sample_rule(),
                     state=DeliveryState(), log=log, rng=lambda: 1.0, base_url=BASE_URL)
    assert result.status == "delivered", "%s: %s" % (result.reason, result.error)
    return seen[0], result, log


def pretty(value, indent=0, width=96):
    """JSON that reads well on a docs page: a value that fits on the line stays on one
    line, anything longer is opened up one level."""
    flat = json.dumps(value, ensure_ascii=False)
    if len(flat) + indent <= width or not isinstance(value, (dict, list)) or not value:
        return flat
    pad = " " * (indent + 2)
    if isinstance(value, dict):
        parts = ["%s%s: %s" % (pad, json.dumps(key, ensure_ascii=False),
                               pretty(item, indent + 2, width)) for key, item in value.items()]
        return "{\n%s\n%s}" % (",\n".join(parts), " " * indent)
    parts = [pad + pretty(item, indent + 2, width) for item in value]
    return "[\n%s\n%s]" % (",\n".join(parts), " " * indent)


def mail_text(raw):
    """An email as the page shows it: its headers and its plain-text part. The HTML part
    carries the same content and is left out to keep the page readable."""
    import email
    from email import policy

    message = email.message_from_bytes(raw, policy=policy.default)
    # Header values come from a plain parse, so they read exactly as they were sent.
    lines = ["%s: %s" % (name, " ".join(str(value).split()))
             for name, value in email.message_from_bytes(raw).items()
             if name.lower() not in ("mime-version", "content-type")]
    lines.append("")
    plain = message.get_body(preferencelist=("plain",)).get_content()
    lines.append(plain.replace("\r\n", "\n").rstrip("\n"))
    return "\n".join(lines)


def request_text(sink, rule=None, detection=None, action="trigger"):
    """One request as the documentation shows it: request line, headers, blank line and
    body, with every secret hidden the way a delivery record hides it."""
    kind = get_sink_type(sink["type"])
    settings = validate_sink(sink)
    request, _result, _log = capture(sink, rule, detection, action)
    redactor = Redactor(kind.secrets(settings))
    if kind.secret_url:
        redactor.add(request.url)
    lines = ["%s %s" % (request.method, redactor.url(request.url, secret=kind.secret_url))]
    if request.kind == "smtp":
        lines.append(redactor.text(mail_text(request.body)))
        return "\n".join(line.rstrip() for line in lines)
    lines.extend("%s: %s" % pair for pair in redactor.headers(request.headers).items())
    lines.append("")
    body = request.body.decode("utf-8").replace("\r\n", "\n")
    form = "x-www-form-urlencoded" in request.headers.get("Content-Type", "")
    try:
        parsed = json.loads(body)
    except ValueError:
        parsed = None
    if isinstance(parsed, (dict, list)) and not form:
        lines.append(pretty(redactor.value(parsed)))
    elif form:
        for name, value in parse_qsl(body, keep_blank_values=True):
            try:
                value = pretty(redactor.value(json.loads(value))) \
                    if value[:1] == "{" else redactor.text(value)
            except ValueError:
                value = redactor.text(value)
            lines.append("%s=%s" % (name, value))
    else:
        lines.append(redactor.text(body).rstrip("\n"))
    return "\n".join(line.rstrip() for line in lines)


def source_for_request(page, block):
    """The sink, rule and detection a request block is computed from: the nearest sink or
    `alert` block above it. An `alert` block names its sink type under `alert.sinks`;
    without one it is for the nearest sink block above it."""
    above = [other for other in page.blocks
             if other.line < block.line and (other.is_sink or other.is_alert)]
    assert above, "%s:%d: a request block needs a sink or alert block above it" % (
        page.name, block.line)
    origin = above[-1]
    if origin.is_sink:
        return dict(origin.data), sample_rule(), sample_detection()
    names = list((origin.data["alert"].get("sinks") or {}).keys())
    sinks = [other for other in page.blocks if other.is_sink and other.line < block.line]
    for candidate in reversed(sinks):
        if not names or candidate.data["type"] in names or candidate.data.get("name") in names:
            return dict(candidate.data), rule_with(origin.data["alert"]), fresh_detection()
    kind = get_sink_type(names[0] if names else page.sink_type)
    sink = {"name": kind.name, "type": kind.name, "config": kind.example_config()}
    return sink, rule_with(origin.data["alert"]), fresh_detection()


def fields_table(sink_type):
    rows = ["| Field | Type | Required | Secret | Description |", "|---|---|---|---|---|"]
    for field in get_sink_type(sink_type).schema()["fields"]:
        text = field["help"]
        if "default" in field and field["default"] not in (None, ""):
            text += " Default: `%s`." % json.dumps(field["default"]).strip('"')
        if field.get("choices"):
            text += " One of: %s." % ", ".join("`%s`" % item for item in field["choices"])
        rows.append("| `%s` | %s | %s | %s | %s |" % (
            field["name"], field["type"], "yes" if field["required"] else "no",
            "yes" if field["secret"] else "no", text.replace("|", "\\|")))
    return "\n".join(rows)


def types_table():
    rows = ["| Type | Sends | Resolve |", "|---|---|---|"]
    for kind in list_sink_types():
        rows.append("| [`%s`](sinks/%s.md) | %s | %s |" % (
            kind.name, kind.name, kind.summary, "yes" if kind.supports_resolve else "no"))
    return "\n".join(rows)


def log_record_json():
    sink = {"id": "snk_01", "name": "oncall", "type": "pagerduty",
            "config": get_sink_type("pagerduty").example_config()}
    _request, _result, log = capture(sink)
    return pretty(log[0])


def sample_json():
    return pretty(sample_detection())


BLOCK_TOKENS = ("@@SENT@@", "@@TEXT@@", "@@DEST@@")


def fill_placeholders(path):
    """Replace the authoring placeholders in one page with computed text. Returns how
    many were replaced. A page with no placeholder is left untouched."""
    with open(path, encoding="utf-8") as handle:
        text = handle.read()
    count = 0
    simple = {"@@TYPES@@": types_table, "@@LOG@@": log_record_json, "@@SAMPLE@@": sample_json,
              "@@FIELDS@@": lambda: fields_table(os.path.basename(path)[:-3])}
    for token, compute in simple.items():
        if token in text:
            count += text.count(token)
            text = text.replace(token, compute())
    while True:
        hits = sorted((text.find(token), token) for token in BLOCK_TOKENS if token in text)
        if not hits:
            break
        token = hits[0][1]
        page = Page(path, text)
        block = [item for item in page.blocks if token in item.text][0]
        if token == "@@SENT@@":
            value = request_text(*source_for_request(page, block))
        elif token == "@@TEXT@@":
            value = alert_text(alert_above(page, block))
        else:
            value = destination_lines(block.text).split("\n", block.text.count("\n"))[-1]
        text = text.replace(token, value, 1)
        count += 1
    if count:
        with open(path, "w", encoding="utf-8") as handle:
            handle.write(text)
    return count
