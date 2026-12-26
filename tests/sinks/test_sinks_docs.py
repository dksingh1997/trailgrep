"""The sink documentation is checked against the code.

Every sink in a page validates, every template parses and renders, and every request,
table row and output shown on a page is computed again here and compared. A page that
drifts from the code fails a test. `sinks_docs_lib` describes the page conventions.
"""

import contextlib
import io
import json
import os
import re

import pytest

import sinks_docs_lib as lib
from trailgrep.sinks import (check_alert_templates, deliver, flush_due, get_sink_type,
                          list_sink_types, render_preview, sample_detection, send_test,
                          validate_sink, validate_template)
from trailgrep.sinks.delivery import SINK_OPTIONS, DeliveryState
from trailgrep.sinks.model import Response
from trailgrep.sinks.render import DEFAULT_BODY, DEFAULT_TITLE
from sinks_fakes import BASE_URL, FakeClock

PAGES = [lib.Page(path) for path in lib.all_page_paths()]
SINK_PAGES = [page for page in PAGES if os.path.dirname(page.path) == lib.SINK_PAGES]
OVERVIEW = [page for page in PAGES if page.path == lib.OVERVIEW][0]
FORMATTING = [page for page in PAGES if page.path == lib.FORMATTING][0]
TYPES = sorted(kind.name for kind in list_sink_types())
FENCES = {"yaml", "bash", "json", "python", "text", "query"}

_SPAN = re.compile(r"(`+)(.+?)\1")
_LINK = re.compile(r"\[[^\]]*\]\(([^)\s]+)\)")


def page_id(page):
    return os.path.basename(page.path)


def each(pages, pick):
    """(page, block) pairs as pytest parameters, named by file and line."""
    return [pytest.param(page, block, id="%s:%d" % (page_id(page), block.line))
            for page in pages for block in page.blocks if pick(block)]


def no_code(line):
    """A prose line without its inline code spans."""
    return _SPAN.sub("", line)


def slug(heading):
    """The anchor the site builder gives a heading."""
    return re.sub(r"[^a-z0-9]+", "-", heading.replace("`", "").lower()).strip("-")


def anchors(page):
    return {slug(line.lstrip("#").strip()) for _number, line in page.prose
            if re.match(r"^#{1,4} ", line)}


# ------------------------------------------------------------------------- shape of the pages


def test_every_sink_type_has_a_page_and_every_page_a_sink_type():
    assert sorted(page.sink_type for page in SINK_PAGES) == TYPES
    assert not os.path.exists(os.path.join(lib.SINK_PAGES, "index.md"))  # sinks.md is the index


@pytest.mark.parametrize("page", PAGES, ids=page_id)
def test_front_matter(page):
    assert isinstance(page.meta, dict), "%s needs front matter" % page.name
    assert set(page.meta) == {"title", "description", "order"}
    assert isinstance(page.meta["title"], str) and page.meta["title"].strip()
    description = page.meta["description"]
    assert isinstance(description, str) and description.endswith(".")
    assert description.count(". ") == 0, "the description is one sentence"
    assert isinstance(page.meta["order"], int)


def test_page_order_is_unique_within_a_directory():
    assert len({page.meta["order"] for page in SINK_PAGES}) == len(SINK_PAGES)
    assert FORMATTING.meta["order"] != OVERVIEW.meta["order"]


@pytest.mark.parametrize("page", SINK_PAGES, ids=page_id)
def test_sink_page_states_how_it_was_tested(page):
    status = [line for _number, line in page.prose if line.startswith(lib.STATUS_PREFIX)]
    assert len(status) == 1, "%s needs exactly one status line" % page.name
    assert "not against" in status[0] and "live" in status[0]
    first_heading = [line for _number, line in page.prose if line.startswith("# ")][0]
    assert first_heading == "# " + page.meta["title"]


@pytest.mark.parametrize("page", [OVERVIEW, FORMATTING], ids=page_id)
def test_overview_pages_state_what_was_not_run(page):
    assert "live service" in page.text
    assert [line for _number, line in page.prose if line.startswith("> **Note**")]


@pytest.mark.parametrize("page", PAGES, ids=page_id)
def test_only_the_markdown_subset_of_the_style_guide(page):
    assert page.blocks, "%s shows no example" % page.name
    for block in page.blocks:
        assert block.lang in FENCES, "%s:%d: fence tag %r" % (page.name, block.line, block.lang)
        assert block.text.strip(), "%s:%d: empty block" % (page.name, block.line)
    for number, line in page.prose:
        where = "%s:%d" % (page.name, number)
        bare = no_code(line)
        assert "`" not in bare, "%s: an inline code span is not closed" % where
        assert not re.search(r"<[A-Za-z/!]", bare), "%s: raw HTML" % where
        assert "![" not in bare, "%s: images are not allowed" % where
        assert not re.match(r"^#{5,} ", line), "%s: heading deeper than four levels" % where
        assert not re.match(r"^\s+(?:[-*]|\d+\.) +(?:[-*]|\d+\.) ", line), where
        assert not re.match(r"^ {4,}(?:[-*]|\d+\.) ", line), "%s: list nested too deep" % where
        assert "\t" not in line, "%s: tab character" % where
        assert "@@" not in line, "%s: a placeholder was left in the page" % where
    assert "@@" not in page.text


@pytest.mark.parametrize("page", PAGES, ids=page_id)
def test_relative_links_point_at_pages_and_headings_that_exist(page):
    seen = 0
    for number, line in page.prose:
        for target in _LINK.findall(no_code(line)):
            if re.match(r"^[a-z][a-z0-9+.-]*:", target):
                continue                                    # a link with a scheme
            seen += 1
            where = "%s:%d: %s" % (page.name, number, target)
            assert not target.startswith("/"), "%s: links are relative" % where
            path, _hash, anchor = target.partition("#")
            other = page
            if path:
                assert path.endswith(".md"), "%s: link to the .md file" % where
                full = os.path.normpath(os.path.join(os.path.dirname(page.path), path))
                assert os.path.isfile(full), "%s: no such page" % where
                other = lib.Page(full)
            if anchor:
                assert anchor in anchors(other), "%s: no such heading" % where
    assert seen, "%s links to no other page" % page.name


def test_pages_use_synthetic_data_only():
    allowed = re.compile(r"^(?:198\.51\.100\.\d+|203\.0\.113\.\d+|0\.84|3\.14159)$")
    for page in PAGES:
        for address in re.findall(r"\b\d{1,3}\.\d{1,3}\.\d{1,3}\.\d{1,3}\b", page.text):
            if address in ("169.254.169.254",):             # named as a refused address
                continue
            assert allowed.match(address), "%s: %s is not a documentation address" % (
                page.name, address)
        for account in re.findall(r"\b\d{12}\b", page.text):
            # The documentation account, or the zeros at the end of a placeholder UUID.
            assert account in ("111122223333", "000000000000"), "%s: %s" % (page.name, account)
        for host in re.findall(r"https?://([A-Za-z0-9.-]+)", page.text):
            host = host.rstrip(".")
            assert host in PUBLIC_HOSTS or host.endswith((".example.com", ".example.net")), \
                "%s: host %s" % (page.name, host)


# The documentation domains, and the public endpoints of the destinations themselves.
PUBLIC_HOSTS = ("example.com", "example.net", "HOST", "hooks.slack.com", "slack.com",
                "events.pagerduty.com", "example.atlassian.net", "api.github.com",
                "api.opsgenie.com", "sns.us-east-1.amazonaws.com", "example-tenant.tines.com",
                "hooks.torq.io", "prod-00.westus.logic.azure.com", "adaptivecards.io")


# ------------------------------------------------------------------------- sinks and rules


@pytest.mark.parametrize("page, block", each(PAGES, lambda block: block.is_sink))
def test_every_sink_shown_validates(page, block):
    sink = dict(block.data)
    settings = validate_sink(sink)
    assert set(sink) <= set(SINK_OPTIONS)
    assert isinstance(sink.get("name"), str) and sink["name"]
    if page in SINK_PAGES:
        assert sink["type"] == page.sink_type
    public = get_sink_type(sink["type"]).public_config(settings)
    json.dumps(public)                                       # what the API returns is JSON


@pytest.mark.parametrize("page", SINK_PAGES, ids=page_id)
def test_sink_page_starts_with_a_working_sink_and_its_request(page):
    kinds = ["sink" if block.is_sink else "request" if block.is_request else block.lang
             for block in page.blocks]
    assert "sink" in kinds and "request" in kinds
    assert kinds.index("sink") < kinds.index("request")
    assert lib.fields_table(page.sink_type) in page.text, \
        "%s: the Fields table differs from the schema" % page.name
    assert [block for block in page.section("What is sent") if block.is_request]


def preview_types(page, alert):
    """The sink types an `alert` block is rendered for: the page's own type, plus every
    type or sink name it has an override for."""
    found = [page.sink_type] if page in SINK_PAGES else ["slack", "email"]
    named = {block.data["name"]: block.data["type"] for block in page.blocks if block.is_sink}
    for key in (alert.get("sinks") or {}):
        kind = key if key in TYPES else named.get(key)
        assert kind, "%s: override for %r, which is neither a sink type nor a sink shown " \
                     "on the page" % (page.name, key)
        if kind not in found:
            found.append(kind)
    return found


@pytest.mark.parametrize("page, block", each(PAGES, lambda block: block.is_alert))
def test_every_alert_block_parses_and_renders(page, block):
    alert = block.data["alert"]
    assert check_alert_templates(alert) == []
    for kind in preview_types(page, alert):
        named = [other.data["name"] for other in page.blocks
                 if other.is_sink and other.data["type"] == kind]
        shown = render_preview(lib.rule_with(alert), lib.fresh_detection(), kind,
                               sink_name=named[0] if named else None)
        assert shown["ok"], "%s:%d: %s" % (page.name, block.line, shown.get("error"))
        assert shown["title"] and shown["body_plain"]
        json.dumps(shown)


@pytest.mark.parametrize("page, block", each(PAGES, lambda block: block.is_request))
def test_every_request_shown_is_the_request_that_is_built(page, block):
    sink, rule, detection = lib.source_for_request(page, block)
    assert block.text == lib.request_text(sink, rule, detection), \
        "%s:%d differs from what the sink sends" % (page.name, block.line)


@pytest.mark.parametrize("page, block", each(PAGES, lambda block: block.is_request))
def test_no_secret_is_printed_in_a_request(page, block):
    sink, _rule, _detection = lib.source_for_request(page, block)
    kind = get_sink_type(sink["type"])
    for secret in kind.secrets(validate_sink(sink)):
        assert str(secret) not in block.text
    if kind.secret_url:
        assert "[redacted]" in block.text.split("\n")[0]


def follows_alert(page):
    return lambda block: (block.lang == "text" and not block.is_request
                          and not block.is_destinations
                          and lib.alert_above(page, block) is not None)


@pytest.mark.parametrize("page, block", [
    item for page in PAGES for item in each([page], follows_alert(page))])
def test_plain_text_after_an_alert_block_is_that_alert(page, block):
    assert block.text == lib.alert_text(lib.alert_above(page, block))


@pytest.mark.parametrize("page, block", each(PAGES, lambda block: block.is_destinations))
def test_destination_lines_are_what_each_destination_receives(page, block):
    assert block.text == lib.destination_lines(block.text)


@pytest.mark.parametrize("page, block", each(PAGES, lambda block: block.lang == "json"))
def test_json_blocks_are_json(page, block):
    assert block.data is not None, "%s:%d is not valid JSON" % (page.name, block.line)


def run_python(block):
    out = io.StringIO()
    with contextlib.redirect_stdout(out):
        exec(compile(block.text, "<docs>", "exec"), {"__name__": "__docs__"})  # noqa: S102
    return out.getvalue()


@pytest.mark.parametrize("page, block", each(PAGES, lambda block: block.lang == "python"))
def test_python_examples_run_and_print_what_the_page_shows(page, block):
    printed = run_python(block)
    following = page.blocks[page.blocks.index(block) + 1:][:1]
    if printed:
        assert following and following[0].lang == "text", \
            "%s:%d prints, so its output must follow" % (page.name, block.line)
        assert printed.rstrip("\n") == following[0].text


@pytest.mark.parametrize("page", PAGES, ids=page_id)
def test_placeholders_in_prose_parse(page):
    for number, line in page.prose:
        for _ticks, span in _SPAN.findall(line):
            span = span.replace("\\|", "|")
            if span.startswith("{{") and span.endswith("}}") and span.count("{{") == 1:
                validate_template(span)


# ------------------------------------------------------------------------- the overview page


def table_with(page, *columns):
    found = [(header, rows, line) for header, rows, line in page.tables()
             if all(column in header for column in columns)]
    assert found, "%s has no table with the columns %s" % (page.name, ", ".join(columns))
    return found


def test_overview_lists_every_sink_type():
    assert lib.types_table() in OVERVIEW.text
    for kind in list_sink_types():
        assert kind.summary.endswith(".")


def test_overview_documents_every_sink_option():
    header, rows, _line = table_with(OVERVIEW, "Option", "Default", "Meaning")[0]
    documented = {lib.code(row[0]) for row in rows}
    assert documented | {"created_at", "updated_at"} == set(SINK_OPTIONS)
    for row in rows:
        assert len(row) == len(header) or (len(row) == 2 and not row[1].startswith("`")), row


def test_overview_delivery_record_is_a_real_record():
    block = [item for item in OVERVIEW.section("Delivery records") if item.lang == "json"][0]
    assert block.text == lib.log_record_json()
    record = block.data
    described = set()
    for _header, rows, _line in table_with(OVERVIEW, "Key", "Meaning"):
        for row in rows:
            described.update(re.findall(r"`([a-z_]+)`", row[0]))
    assert {"status", "will_retry", "attempt", "max_attempts", "http_status", "latency_ms",
            "error", "response_snippet", "request", "delivery_id"} <= described
    assert described - {"retry_in_seconds", "template_errors"} <= set(record)
    assert record["status"] == "delivered" and record["will_retry"] is False
    assert "0123456789abcdef0123456789abcdef" not in block.text


def plain_part(request):
    """The plain-text part of an email request: what follows the headers."""
    return lib.mail_text(request.body).split("\n\n", 1)[1]


class Mailbox(object):
    """Delivers to an email sink through the real engine and keeps what was sent."""

    def __init__(self, **options):
        self.sink = {"id": "snk_docs", "name": "docs-email", "type": "email",
                     "config": get_sink_type("email").example_config()}
        self.sink.update(options)
        self.sent, self.clock, self.state = [], FakeClock(), DeliveryState()
        self.options = {"sleep": self.clock.sleep, "now": self.clock.now, "state": self.state,
                        "rng": lambda: 1.0, "base_url": BASE_URL}

    def transport(self, request):
        self.sent.append(request)
        return Response(250, {}, b"2.0.0 OK")

    def deliver(self, detection):
        return deliver(detection, self.sink, self.transport, **self.options)

    def flush(self, seconds):
        self.clock.advance(seconds)
        return flush_due([self.sink], self.transport, **self.options)


def alert(number, severity, title, rule_id):
    record = sample_detection()
    record.update({"detection_id": "d_docs_%02d" % number, "severity": severity, "title": title,
                   "rule_id": rule_id, "dedup_key": "%s:%02d" % (rule_id, number)})
    return record


SIGN_IN = ("medium", "Console sign-in without MFA for bob", "aws.console.sign-in-without-mfa")
ROOT = ("critical", "Root account used from 203.0.113.9", "aws.root.account-used")
OPEN_GROUP = ("low", "Security group opened to the internet", "aws.ec2.security-group-open")


def section_text_blocks(page, heading):
    return [block for block in page.section(heading)
            if block.lang == "text" and not block.is_request]


def test_overview_digest_text_is_what_the_documented_sink_sends():
    sink = [block.data for block in OVERVIEW.section("Digests") if block.is_sink][0]
    options = {key: value for key, value in sink.items() if key.startswith("digest_")}
    assert options == {"digest_seconds": 300, "digest_bypass_severity": "critical"}
    box = Mailbox(**options)
    assert box.deliver(sample_detection()).status == "queued"
    assert box.deliver(alert(1, *SIGN_IN)).status == "queued"
    assert box.deliver(alert(2, *OPEN_GROUP)).status == "queued"
    assert box.deliver(alert(3, *ROOT)).status == "delivered"      # at or above the bypass
    assert len(box.sent) == 1 and box.flush(299) == []
    results = box.flush(1)
    assert [result.status for result in results] == ["delivered"] and len(box.sent) == 2
    shown = section_text_blocks(OVERVIEW, "Digests")[0].text
    assert plain_part(box.sent[1]).startswith(shown + "\n")
    assert "3 Trailgrep alerts" in shown and "CRITICAL" not in shown


def test_overview_rate_limit_summary_is_what_a_limited_sink_sends():
    sink = [block.data for block in OVERVIEW.section("Rate limits") if block.is_sink][0]
    limit = sink["rate_limit_per_minute"]
    box = Mailbox(rate_limit_per_minute=limit)
    for number in range(limit):
        assert box.deliver(alert(number, "high", "Alert %d" % number, "docs.rule")).ok
    assert box.deliver(alert(limit, *ROOT)).status == "rate_limited"
    assert box.deliver(alert(limit + 1, *OPEN_GROUP)).status == "rate_limited"
    assert len(box.sent) == limit
    results = box.flush(60)
    assert [result.status for result in results] == ["delivered"] and len(box.sent) == limit + 1
    shown = section_text_blocks(OVERVIEW, "Rate limits")[0].text
    assert plain_part(box.sent[-1]).startswith(shown + "\n")


def test_overview_test_alert_text_is_what_send_test_sends():
    box = Mailbox(enabled=False, min_severity="critical")     # a test ignores both
    result = send_test(box.sink, box.transport, **box.options)
    assert result.status == "delivered" and len(box.sent) == 1
    shown = section_text_blocks(OVERVIEW, "Test alerts")[0].text
    assert plain_part(box.sent[0]).startswith(shown + "\n")
    assert shown.startswith("[TEST] ")


def test_overview_names_every_status_and_reason_the_engine_reports():
    header, rows, _line = table_with(OVERVIEW, "Status", "Reasons")[0]
    statuses = {lib.code(row[0]) for row in rows}
    assert statuses == {"skipped", "queued", "rate_limited", "circuit_open", "duplicate", "failed"}
    source = open(os.path.join(lib.ROOT, "src", "trailgrep", "sinks", "delivery.py"),
                  encoding="utf-8").read()
    source += open(os.path.join(lib.ROOT, "src", "trailgrep", "sinks", "errors.py"),
                   encoding="utf-8").read()
    for row in rows:
        for reason in re.findall(r"`([a-z_]+)`", row[1]):
            assert '"%s"' % reason in source, "the engine never reports %r" % reason
    assert header == ["Status", "Reasons"]


# ------------------------------------------------------------------------- alert formatting


def example_rows(page, column, needs_engine=False):
    """(template, result) pairs of every table with `column` and `Result`."""
    out = []
    for header, rows, line in page.tables():
        if column not in header or "Result" not in header:
            continue
        if ("Query function" in header) != needs_engine:
            continue
        for offset, row in enumerate(rows):
            assert len(row) == len(header), "%s:%d: %r" % (page.name, line + 2 + offset, row)
            result = row[header.index("Result")]
            result = result if result in ("(empty)", "(refused)") else lib.code(result)
            out.append(pytest.param(lib.code(row[header.index(column)]), result,
                                    id="%s:%d" % (page_id(page), line + 2 + offset)))
    return out


PLAIN_ROWS = example_rows(FORMATTING, "Template") + example_rows(FORMATTING, "Example")


@pytest.mark.parametrize("template, result", PLAIN_ROWS)
def test_formatting_examples_render_as_shown(template, result):
    assert lib.render_example(template) == result


@pytest.mark.parametrize("template, result", PLAIN_ROWS)
def test_formatting_examples_render_the_same_without_the_query_engine(template, result):
    assert lib.render_example(template, None) == result


@pytest.mark.parametrize("template, result", example_rows(FORMATTING, "Example", True))
def test_formatting_query_function_examples_render_as_shown(template, result):
    pytest.importorskip("trailgrep.query.parser")
    pytest.importorskip("trailgrep.query.expr")
    assert lib.render_example(template) == result


@pytest.mark.parametrize("template, result", example_rows(FORMATTING, "Link template"))
def test_formatting_link_examples_render_as_shown(template, result):
    assert lib.render_link_example(template) == result


@pytest.mark.parametrize("template, result", example_rows(FORMATTING, "JSON template"))
def test_formatting_json_examples_render_as_shown(template, result):
    assert lib.render_json_example(template) == result
    json.loads(result)


def test_formatting_has_enough_examples_of_each_kind():
    assert len(PLAIN_ROWS) >= 60
    assert len(example_rows(FORMATTING, "Example", True)) >= 6
    assert len(example_rows(FORMATTING, "Link template")) >= 5
    assert len(example_rows(FORMATTING, "JSON template")) >= 4


def test_formatting_documents_every_filter_and_name():
    from trailgrep.sinks.render import RESERVED
    from trailgrep.sinks.tmpl_filters import FILTERS

    header, rows, _line = table_with(FORMATTING, "Filter", "What it does")[0]
    documented = set()
    for row in rows:
        documented.update(name.split("(")[0] for name in re.findall(r"`([^`]+)`", row[0]))
        documented.update(re.findall(r"`(count)` is the same filter", row[1]))
    assert documented == set(FILTERS)
    header, rows, _line = table_with(FORMATTING, "Name", "Holds")[0]
    names = set()
    for row in rows:
        names.update(re.findall(r"`([a-z_]+)`", row[0] + " " + row[1]))
    assert set(RESERVED) - {"action"} <= names | {"action"}
    assert "action" in names


def test_formatting_sample_alert_is_the_sample_detection():
    block = [item for item in FORMATTING.section("The sample alert") if item.lang == "json"][0]
    assert block.text == lib.sample_json() and block.data == sample_detection()


def test_formatting_defaults_are_described_as_they_are():
    shown = section_text_blocks(FORMATTING, "Defaults")[0].text
    title, body = shown.split("\n\n", 1)
    assert title == lib.render_example(DEFAULT_TITLE.replace("title | default(rule.name)",
                                                             "rule.name"))
    assert lib.render_example(DEFAULT_BODY).replace("`", "") == body


def test_formatting_hostile_value_reaches_no_destination_as_markup():
    block = [item for item in FORMATTING.section("Escaping") if item.is_destinations][0]
    lines = dict(line.split(None, 1) for line in block.text.split("\n"))
    value = lines["value"]
    assert "<!channel>" in value and "@here" in value and "|click>" in value
    assert "<" not in lines["slack"] and "@here" not in lines["slack"]
    assert "*urgent*" not in lines["slack"]
    assert "<!" not in lines["email"] and "<https" not in lines["email"]
    assert "<" not in lines["github"] and "@here" not in lines["github"]
    assert "*urgent*" not in lines["github"] and "*urgent*" not in lines["teams"]
    nodes = json.loads(lines["jira"])
    assert nodes[-1] == {"type": "text", "text": " " + value}      # one text node, no marks
    assert lines["plain"] == "Agent: " + value
    assert lib.ZWSP_MARK in lines["slack"] and lib.ZWSP_MARK in lines["github"]
    assert "\u200b" not in FORMATTING.text


def test_formatting_headings_other_pages_link_to():
    assert {"escaping", "customize-pagerduty-fields", "the-sample-alert", "links",
            "text-formatting", "defaults", "per-sink-overrides"} <= anchors(FORMATTING)
    assert {"security", "digests"} <= anchors(OVERVIEW)
    webhook = [page for page in SINK_PAGES if page.sink_type == "webhook"][0]
    assert {"verify-the-signature", "what-is-sent", "change-the-body"} <= anchors(webhook)


def test_formatting_limits_match_the_code():
    from trailgrep.sinks import template

    limits = "\n".join(line for _number, line in FORMATTING.prose)
    limits = limits[limits.index("\n## Limits"):]
    assert template.MAX_TEMPLATE_CHARS == 64 * 1024 and "64 KB" in limits
    assert template.MAX_OUTPUT_CHARS == 200 * 1024 and "200 KB" in limits
    assert "`%s`" % template.TRUNCATED_MARK in limits
    assert template.MAX_LOOP_ITEMS == 500 and "500 items" in limits
    assert template.MAX_DEPTH == 24 and "24 levels" in limits
