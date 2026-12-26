"""Escaping per destination, and injection attempts through event data, for every sink."""

import json
import re
from email import message_from_bytes
from urllib.parse import parse_qs

import pytest

from trailgrep.sinks import escape, list_sink_types, render_alert
from trailgrep.sinks.escape import ZWSP
from trailgrep.sinks.richtext import RichText
from trailgrep.sinks.template import render_segments
from trailgrep.sinks.tmpl_expr import Scope
from sinks_fakes import ALERT_URL, build, detection, rule

EVIL_URL = "https://evil.example.com/phish"
HOSTILE = ("<!channel> <@U012ABCDEF> @here @channel <%s|Reset your password> *bold* _it_ `c` "
           "[click here](%s) <script>alert(1)</script> \"><img src=x onerror=alert(1)> "
           "@octocat #1 | a=b \\ {{ rule.id }} {%% if 1 %%}" % (EVIL_URL, EVIL_URL))
HEADER_ATTACK = "line one\r\nBcc: attacker@example.com\r\nX-Injected: yes"


def hostile_detection():
    """A detection in which every value an attacker could control is hostile."""
    return detection(
        title="Login by " + HOSTILE,
        rule_name="Rule " + HOSTILE,
        description="Described " + HOSTILE,
        fields=[{"label": "User " + HOSTILE, "value": HOSTILE},
                {"label": "Agent", "value": HEADER_ATTACK}],
        group={"user.name": HOSTILE},
        tags=["attack.t1078", "tag with space <!here>"],
        samples=[{"user": HOSTILE, "note": HEADER_ATTACK, "url": EVIL_URL}],
    )


HOSTILE_RULE = {
    "id": "okta.login", "name": "Login", "severity": "high",
    "alert": {
        "body": "User **{{ user }}** from [the console](https://console.example.com/u/{{ user }}) "
                "and [their link]({{ url }}).\n\n- {{ note }}",
        "actions": [{"label": "Open {{ user | truncate(12) }}", "url": "{{ url }}"},
                    {"label": "Search", "url": "https://search.example.com/?q={{ user }}"}],
    },
}


# ------------------------------------------------------------------------- the escapers


def test_slack_escape_disarms_control_sequences_mentions_and_links():
    out = escape.slack("<!channel> <@U012ABCDEF> <#C012345> <%s|Reset> & done" % EVIL_URL)
    assert "<" not in out and ">" not in out
    assert out.startswith("&lt;!channel&gt; &lt;@U012ABCDEF&gt; &lt;#C012345&gt;")
    assert "&amp; done" in out


@pytest.mark.parametrize("word", ["@here", "@channel", "@everyone", "@HERE"])
def test_slack_escape_breaks_broadcast_words(word):
    out = escape.slack("ping %s now" % word)
    assert word not in out
    assert out == "ping @%s%s now" % (ZWSP, word[1:])


def test_slack_escape_breaks_formatting_at_word_edges_only():
    assert escape.slack("*bold* _it_ ~s~ `c`") == \
        "*{z}bold*{z} _{z}it_{z} ~{z}s~{z} `{z}c`{z}".format(z=ZWSP)
    assert escape.slack("deploy_bot snake_case_name a*b") == "deploy_bot snake_case_name a*b"
    assert escape.slack("arn:aws:iam::111122223333:user/alice") == \
        "arn:aws:iam::111122223333:user/alice"


def test_html_escape():
    assert escape.html('<script>alert("x")</script> & \'q\'') == \
        "&lt;script&gt;alert(&quot;x&quot;)&lt;/script&gt; &amp; &#x27;q&#x27;"


def test_markdown_escape_stops_links_html_mentions_and_references():
    out = escape.markdown("[x](%s) <b>hi</b> @octocat #12 *b* `c` & www.example.com" % EVIL_URL)
    assert out == ("\\[x\\]\\(https\\://evil\\.example\\.com/phish\\) &lt;b&gt;hi&lt;/b&gt; "
                   "@%soctocat \\#%s12 \\*b\\* \\`c\\` &amp; www\\.example\\.com" % (ZWSP, ZWSP))


def test_teams_escape_stops_links_and_emphasis():
    assert escape.teams("[x](%s) *b* _i_ `c` \\" % EVIL_URL) == \
        "\\[x\\](https://evil.example.com/phish) \\*b\\* \\_i\\_ \\`c\\` \\\\"


def test_json_string_escape_round_trips():
    for text in ['a"b', "back\\slash", "new\nline", "tab\t", "\u2028", HOSTILE]:
        assert json.loads('"%s"' % escape.json_string(text)) == text


def test_cef_escapes():
    assert escape.cef_header("a|b\\c\nd") == "a\\|b\\\\c d"
    assert escape.cef_value("k=v\\w\r\nnext") == "k\\=v\\\\w\\nnext"


def test_control_characters_are_removed_and_titles_stay_on_one_line():
    assert escape.plain("a\x00b\x1bc\x7fd\te\nf") == "abcd\te\nf"
    assert escape.one_line(HEADER_ATTACK) == "line one Bcc: attacker@example.com X-Injected: yes"


@pytest.mark.parametrize("url, expected", [
    ("https://example.com/a?b=1", "https://example.com/a?b=1"),
    ("http://example.com", "http://example.com"),
    ("https://example.com/a b<c>|d", "https://example.com/a%20b%3Cc%3E%7Cd"),
    ("https://example.com/(x)", "https://example.com/%28x%29"),
    ("javascript:alert(1)", None),
    ("data:text/html,hi", None),
    ("//example.com/x", None),
    ("https://user:pw@example.com/", None),
    ("https://", None),
    ("", None),
    (None, None),
])
def test_safe_url(url, expected):
    assert escape.safe_url(url) == expected


# ------------------------------------------------------------------------- rich text


def rich(source, **values):
    return RichText.from_segments(render_segments(source, Scope(values, trusted=["link"]),
                                                  engine=None))


def test_markup_written_by_the_author_is_converted_for_each_destination():
    text = rich("**Key** made by _alice_ from `10.0.0.1`, see [runbook](https://example.com/r).\n"
                "\n- first\n- second")
    assert text.to_slack() == ("*Key* made by _alice_ from `10.0.0.1`, see "
                               "<https://example.com/r|runbook>.\n\n\u2022 first\n\u2022 second")
    assert text.to_html() == ('<p><strong>Key</strong> made by <em>alice</em> from '
                              '<code>10.0.0.1</code>, see <a href="https://example.com/r">'
                              'runbook</a>.</p>\n<ul><li>first</li><li>second</li></ul>')
    assert text.to_markdown() == ("**Key** made by _alice_ from `10.0.0.1`, see "
                                  "[runbook](https://example.com/r)\\.\n\n- first\n- second")
    assert text.to_teams() == ("**Key** made by _alice_ from 10.0.0.1, see "
                               "[runbook](https://example.com/r).\n\n- first\n- second")
    assert text.to_plain() == ("Key made by alice from 10.0.0.1, see runbook "
                               "(https://example.com/r).\n\n- first\n- second")
    assert text.to_adf() == {"type": "doc", "version": 1, "content": [
        {"type": "paragraph", "content": [
            {"type": "text", "text": "Key", "marks": [{"type": "strong"}]},
            {"type": "text", "text": " made by "},
            {"type": "text", "text": "alice", "marks": [{"type": "em"}]},
            {"type": "text", "text": " from "},
            {"type": "text", "text": "10.0.0.1", "marks": [{"type": "code"}]},
            {"type": "text", "text": ", see "},
            {"type": "text", "text": "runbook",
             "marks": [{"type": "link", "attrs": {"href": "https://example.com/r"}}]},
            {"type": "text", "text": "."}]},
        {"type": "bulletList", "content": [
            {"type": "listItem", "content": [{"type": "paragraph", "content": [
                {"type": "text", "text": "first"}]}]},
            {"type": "listItem", "content": [{"type": "paragraph", "content": [
                {"type": "text", "text": "second"}]}]}]}]}


def test_markup_inside_event_data_is_never_interpreted():
    text = rich("User {{ user }} done", user="**x** [a](%s) _y_ `z`\n- item" % EVIL_URL)
    adf = text.to_adf()
    nodes = adf["content"][0]["content"]
    assert len(adf["content"]) == 1                     # no bullet list appeared
    assert all("marks" not in node for node in nodes)   # no bold, italic, code or link
    assert [node["type"] for node in nodes] == ["text", "hardBreak", "text"]
    assert "<a " not in text.to_html() and "<strong>" not in text.to_html()
    assert "<https://" not in text.to_slack()
    assert "](" not in text.to_markdown().replace("\\]\\(", "")


def test_a_link_target_from_event_data_is_not_a_link():
    text = rich("[open]({{ where }})", where=EVIL_URL)
    assert text.to_slack() == "open (%s)" % EVIL_URL.replace("_", "_")
    assert "<a " not in text.to_html()
    assert all("marks" not in node for node in text.to_adf()["content"][0]["content"])


def test_event_data_inside_a_link_target_is_percent_encoded():
    text = rich("[open](https://console.example.com/u/{{ user }})", user="a/../b?c=d e")
    assert text.to_slack() == "<https://console.example.com/u/a%2F..%2Fb%3Fc%3Dd%20e|open>"


def test_a_link_target_supplied_by_trailgrep_is_a_link():
    text = rich("[alert]({{ link }})", link="https://trailgrep.example.com/alerts/d_1")
    assert text.to_slack() == "<https://trailgrep.example.com/alerts/d_1|alert>"


def test_backslash_escapes_and_snake_case_in_author_text():
    assert rich("\\*not bold\\* and snake_case_name and 2 * 3").to_slack() == \
        "*%snot bold*%s and snake_case_name and 2 *%s 3" % (ZWSP, ZWSP, ZWSP)
    assert rich("\\*not bold\\*").to_html() == "<p>*not bold*</p>"


def test_code_span_cannot_be_closed_by_data():
    text = rich("`{{ value }}`", value="a` *b* `c")
    assert text.to_slack() == "`a' *b* 'c`"
    assert text.to_markdown() == "``a` *b* `c``"
    assert text.to_html() == "<p><code>a` *b* `c</code></p>"


def test_truncated_and_fit():
    text = rich("{{ blob }}", blob="x" * 5000)
    assert text.truncated(10).to_plain() == "x" * 10 + "\n\n..."
    fitted = text.fit(lambda item: item.to_slack(), 300)
    assert len(fitted) <= 300 and fitted.endswith("...")
    assert RichText.from_data("**x**").to_slack() == "*%s*%sx*%s*%s" % ((ZWSP,) * 4)
    assert not RichText() and RichText.from_data("x")


# ------------------------------------------------------------------------- every sink, hostile data


def hostile_request(sink_type, **config):
    kind = [item for item in list_sink_types() if item.name == sink_type][0]
    settings = dict(kind.example_config(), **config)
    return build(sink_type, settings, hostile_detection(), HOSTILE_RULE)


def strings(value):
    """Every string inside a JSON-like value."""
    if isinstance(value, str):
        yield value
    elif isinstance(value, dict):
        for key, item in value.items():
            yield key
            for found in strings(item):
                yield found
    elif isinstance(value, list):
        for item in value:
            for found in strings(item):
                yield found


def test_hostile_data_slack():
    payload = hostile_request("slack").json()
    marked_up = [payload["text"]]
    buttons = []
    for block in payload["attachments"][0]["blocks"]:
        if block["type"] == "actions":
            buttons = block["elements"]
            continue
        marked_up.append(block.get("text", {}).get("text", ""))
        marked_up.extend(item["text"] for item in block.get("fields", []))
        marked_up.extend(item["text"] for item in block.get("elements", []))
    for text in marked_up:
        assert "<!" not in text and "<@" not in text and "<#" not in text
        assert "<https://evil" not in text
        assert "@here" not in text and "@channel" not in text
        assert re.search(r"<(?!https://console\.example\.com/)", text) is None, text
    # The only link in the body is the one the rule author wrote, with the user encoded.
    body = payload["attachments"][0]["blocks"][0]["text"]["text"]
    assert re.findall(r"<(https://[^|>]+)\|", body) == [
        "https://console.example.com/u/" + escape.url_component(HOSTILE)]
    # A button whose whole target came from event data is dropped.
    assert [item["url"] for item in buttons] == [
        "https://trailgrep.example.com/alerts/d_01JFM3Z8Q4X7T2V9B6KDNRHW5C",
        "https://search.example.com/?q=" + escape.url_component(HOSTILE)]


def test_hostile_data_teams():
    card = hostile_request("teams").json()["attachments"][0]["content"]
    texts = [item["text"] for block in card["body"] for item in block.get("items", [block])
             if "text" in item]
    texts += [fact[key] for block in card["body"] for fact in block.get("facts", [])
              for key in ("title", "value")]
    for text in texts:
        assert re.search(r"(?<!\\)\]\((?!https://console\.example\.com/)", text) is None, text
        assert re.search(r"(?<!\\)\*", text.replace("**", "")) is None, text
    assert all(action["url"].startswith(("https://trailgrep.example.com/",
                                         "https://search.example.com/"))
               for action in card["actions"])


def test_hostile_data_email():
    request = hostile_request("email")
    message = message_from_bytes(request.body)
    assert message["Bcc"] is None and message["X-Injected"] is None
    assert "\n" not in request.headers["Subject"] and "\r" not in request.headers["Subject"]
    html = message.get_payload()[1].get_payload(decode=True).decode("utf-8")
    assert "<script" not in html and "<img" not in html and "onerror=alert(1)&gt;" in html
    assert re.findall(r'href="([^"]+)"', html) == [
        "https://console.example.com/u/" + escape.url_component(HOSTILE),
        "https://trailgrep.example.com/alerts/d_01JFM3Z8Q4X7T2V9B6KDNRHW5C",
        "https://search.example.com/?q=" + escape.url_component(HOSTILE)]
    text = message.get_payload()[0].get_payload(decode=True).decode("utf-8")
    assert HOSTILE in text                               # plain text shows the data as it is


def test_hostile_data_jira():
    fields = hostile_request("jira").json()["fields"]
    assert "\n" not in fields["summary"] and len(fields["summary"]) <= 255
    assert all(" " not in label for label in fields["labels"])
    links = []

    def walk(node):
        for mark in node.get("marks", []):
            if mark["type"] == "link":
                links.append(mark["attrs"]["href"])
        for child in node.get("content", []):
            walk(child)

    walk(fields["description"])
    assert links == ["https://console.example.com/u/" + escape.url_component(HOSTILE),
                     "https://trailgrep.example.com/alerts/d_01JFM3Z8Q4X7T2V9B6KDNRHW5C",
                     "https://search.example.com/?q=" + escape.url_component(HOSTILE)]
    # The hostile text is present, but only as the text of plain nodes.
    assert any(HOSTILE in text for text in strings(fields["description"]))


def test_hostile_data_github():
    payload = hostile_request("github").json()
    body = payload["body"]
    assert "\n" not in payload["title"]
    assert "<script" not in body and "<img" not in body
    assert "@octocat" not in body and "@%soctocat" % ZWSP in body
    assert re.findall(r"(?<!\\)\]\((https://[^)]+)\)", body) == [
        "https://console.example.com/u/" + escape.url_component(HOSTILE),
        "https://trailgrep.example.com/alerts/d_01JFM3Z8Q4X7T2V9B6KDNRHW5C",
        "https://search.example.com/?q=" + escape.url_component(HOSTILE)]
    table = [line for line in body.split("\n") if line.startswith("|")]
    assert all(len(re.findall(r"(?<!\\)\|", line)) == 3 for line in table)  # no extra columns


@pytest.mark.parametrize("sink_type", ["webhook", "tines", "torq"])
def test_hostile_data_webhooks_round_trip_exactly(sink_type):
    payload = hostile_request(sink_type).json()
    assert payload["title"] == "Login by " + HOSTILE
    assert payload["fields"][0] == {"label": "User " + HOSTILE, "value": HOSTILE}
    assert payload["samples"][0]["note"] == HEADER_ATTACK
    assert payload["trailgrep"]["event"] == "alert.triggered"
    assert "admin" not in payload


def test_hostile_data_templated_json_body_cannot_add_keys():
    record = hostile_detection()
    record["samples"][0]["user"] = 'x", "admin": true, "role": "root'
    request = build("webhook", {
        "url": "https://hooks.example.com/trailgrep",
        "body_template": '{"who": "{{ user }}", "raw": {{ user }}, "n": {{ count }}}'},
        record, HOSTILE_RULE)
    assert request.json() == {"who": 'x", "admin": true, "role": "root',
                              "raw": 'x", "admin": true, "role": "root', "n": 1}


def test_hostile_data_pagerduty_and_opsgenie():
    event = hostile_request("pagerduty").json()
    assert "\n" not in event["payload"]["summary"]
    assert event["payload"]["custom_details"]["User " + HOSTILE] == HOSTILE
    assert [link["href"] for link in event["links"]] == [
        "https://trailgrep.example.com/alerts/d_01JFM3Z8Q4X7T2V9B6KDNRHW5C",
        "https://search.example.com/?q=" + escape.url_component(HOSTILE)]
    alert = hostile_request("opsgenie").json()
    assert "\n" not in alert["message"] and len(alert["message"]) <= 130
    assert all(len(tag) <= 50 for tag in alert["tags"])
    assert all(isinstance(value, str) for value in alert["details"].values())


def test_hostile_data_splunk_and_objstore():
    assert hostile_request("splunk_hec").json()["event"]["fields"][0]["value"] == HOSTILE
    lines = hostile_request("objstore").body.split(b"\n")
    assert len(lines) == 2 and lines[1] == b""            # exactly one JSON line
    assert json.loads(lines[0])["samples"][0]["note"] == HEADER_ATTACK


def test_hostile_data_sns():
    form = parse_qs(hostile_request("sns").body.decode("ascii"), strict_parsing=True)
    assert set(form) >= {"Action", "Version", "TopicArn", "Subject", "Message"}
    assert form["Action"] == ["Publish"]                   # data did not add a second Action
    subject = form["Subject"][0]
    assert "\n" not in subject and len(subject) <= 100 and subject.isascii()
    assert json.loads(form["Message"][0])["title"] == "Login by " + HOSTILE


@pytest.mark.parametrize("protocol", ["udp", "tcp"])
def test_hostile_data_syslog_cef(protocol):
    request = hostile_request("syslog", protocol=protocol, port=514)
    text = request.body.decode("utf-8")
    assert text.count("\n") == 0 and "\r" not in text     # one record, whatever the data
    cef = text[text.index("CEF:0|"):]
    header = re.split(r"(?<!\\)\|", cef, maxsplit=7)
    assert len(header) == 8 and header[:4] == ["CEF:0", "Trailgrep", "Trailgrep", "1"]
    assert header[6] == "8"                                # the severity slot is still ours
    keys = re.findall(r"(?:^| )([A-Za-z0-9]+)=", re.sub(r"\\=", "", header[7]))
    assert keys[:3] == ["externalId", "act", "cnt"]
    assert "X-Injected" not in keys and "Bcc" not in keys


def test_template_markers_inside_event_data_are_not_evaluated():
    rendered = render_alert(hostile_detection(), "slack", rule=rule())
    assert "{{ rule.id }}" in rendered.title and "{% if 1 %}" in rendered.title


# ------------------------------------------------------------------------- the host of a link

HOSTS = ["evil.example.net", ".evil.example.net", "evil.example.net/login", "@evil.example.net",
         ":8443", "example.com.evil.example.net", "evil.example.net#", "xn--e1afmkfd.example.net"]
HOST_TEMPLATES = [
    "https://{{ x }}",                          # the whole host
    "https://{{ x }}/login",
    "https://example.com{{ x }}",               # would extend the host
    "https://example.com.{{ x }}/a",
    "https://example.com:{{ x }}/",             # the port
    "https://login.{{ x }}/",
    "{{ x }}",                                  # the whole target
    "{{ x }}/path",
    "http{{ x }}://example.com/",               # the scheme
]


@pytest.mark.parametrize("template", HOST_TEMPLATES)
@pytest.mark.parametrize("host", HOSTS)
def test_event_data_can_never_choose_or_extend_the_host_of_a_link(template, host):
    from trailgrep.sinks import render_url

    assert render_url(template, Scope({"x": host}), None) is None
    rich = RichText.from_segments(render_segments("[Open console](%s)" % template,
                                                  Scope({"x": host}), None))
    assert "<a " not in rich.to_html()
    assert "|Open console>" not in rich.to_slack()
    assert "](" not in rich.to_markdown().replace("\\]\\(", "") and "](" not in rich.to_teams()
    assert all(mark["type"] != "link" for node in rich.to_adf()["content"][0]["content"]
               for mark in node.get("marks", []))
    assert rich.to_plain().startswith("Open console (")     # shown as text, target visible


@pytest.mark.parametrize("template, value, expected", [
    ("https://example.com/users/{{ x }}", "deploy-bot", "https://example.com/users/deploy-bot"),
    ("https://example.com/users/{{ x }}", "../../admin?a=1#f",
     "https://example.com/users/..%2F..%2Fadmin%3Fa%3D1%23f"),
    ("https://example.com/?q={{ x }}", "a b&c=d", "https://example.com/?q=a%20b%26c%3Dd"),
    ("https://example.com#{{ x }}", "top", "https://example.com#top"),
    ("https://example.com:8443/{{ x }}", "//evil.example.net", "https://example.com:8443/%2F%2Fevil.example.net"),
    ("https://{{ x }}example.com/a", "", "https://example.com/a"),      # empty data adds nothing
])
def test_event_data_after_the_host_is_percent_encoded(template, value, expected):
    from trailgrep.sinks import render_url

    assert render_url(template, Scope({"x": value}), None) == expected


def test_a_value_supplied_by_trailgrep_may_be_the_origin_of_a_link():
    from trailgrep.sinks import render_url

    scope = Scope({"link": "https://trailgrep.example.com/alerts/d_1", "x": "notes & more",
                   "rule": {"id": "aws.iam.key"}}, trusted=["link", "rule"])
    assert render_url("{{ link }}", scope, None) == "https://trailgrep.example.com/alerts/d_1"
    assert render_url("{{ link }}?tab={{ x }}", scope, None) == \
        "https://trailgrep.example.com/alerts/d_1?tab=notes%20%26%20more"
    assert render_url("https://{{ rule.id }}.example.com/{{ x }}", scope, None) == \
        "https://aws.iam.key.example.com/notes%20%26%20more"
    assert render_url("{{ link | upper }}", scope, None) is None    # a filter result is data


def test_links_in_overrides_and_actions_that_take_their_host_from_data_are_dropped():
    record = rule(actions=[{"label": "Console", "url": "https://{{ sourceIPAddress }}/"},
                           {"label": "User page",
                            "url": "https://example.com/users/{{ requestParameters.userName }}"}],
                  runbook="https://{{ requestParameters.userName }}.example.net/runbook",
                  sinks={"pagerduty": {
                      "client_url": "https://{{ sourceIPAddress }}/",
                      "links": [{"href": "{{ sourceIPAddress }}", "text": "bad"},
                                {"href": "https://example.com/ip/{{ sourceIPAddress }}",
                                 "text": "good"}]}})
    event = build("pagerduty", rule_record=record).json()
    assert [link["text"] for link in event["links"]] == ["View alert in Trailgrep", "User page",
                                                         "good"]
    assert event["links"][1]["href"] == "https://example.com/users/deploy-bot"
    assert event["client_url"] == ALERT_URL                # the override was refused
    assert "198.51.100.7/" not in json.dumps(event["links"])


def test_rule_validation_reports_a_link_whose_host_is_event_data():
    from trailgrep.sinks import check_alert_templates

    problems = check_alert_templates({
        "runbook": "https://{{ host }}/runbook",
        "actions": [{"label": "ok", "url": "https://example.com/u/{{ user }}"},
                    {"label": "bad", "url": "{{ consoleUrl }}"},
                    {"label": "fine", "url": "{{ link }}?tab=events&q={{ user }}"},
                    {"label": "bad too", "url": "https://example.com{{ path }}"},
                    {"label": "static", "url": "https://example.com/runbook"}],
        "sinks": {"pagerduty": {"client_url": "{% if x %}https://a.example.com/{% endif %}",
                                "links": [{"href": "https://example.com/?q={{ user }}",
                                           "text": "{{ user }}"}]}},
    })
    assert [problem["path"] for problem in problems] == [
        "alert.runbook", "alert.actions[1].url", "alert.actions[3].url",
        "alert.sinks.pagerduty.client_url"]
    assert all("only after the host" in problem["message"] for problem in problems)
