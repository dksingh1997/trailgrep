"""The alert template language: placeholders, filters, conditionals, loops, expressions."""

import json

import pytest

from trailgrep.sinks import (TemplateError, build_context, check_alert_templates, render_json,
                          render_plain, render_url, sample_detection, sample_rule,
                          validate_template)
from trailgrep.sinks.template import MAX_LOOP_ITEMS, render_segments
from trailgrep.sinks.tmpl_expr import MISSING, Row, Scope, evaluate, to_text

CONTEXT = {
    "severity": "critical",
    "count": 7,
    "rule": {"id": "aws.iam.key", "name": "Key created", "severity": "critical"},
    "group": {"userIdentity.arn": "arn:aws:iam::111122223333:user/alice"},
    "rows": [{"user": "alice", "ip": "198.51.100.7"}, {"user": "bob", "ip": "203.0.113.9"}],
    "tags": ["attack.persistence", "attack.t1098.001"],
    "sourceIPAddress": "198.51.100.7",
    "detail-type": "AWS API Call",
    "when": "2026-12-20T10:05:00.000Z",
    "big": "x" * 500,
    "empty": "",
    "zero": 0,
    "nothing": None,
}


def scope():
    return Scope(dict(CONTEXT), trusted=["rule"])


def plain(source, engine=None):
    return render_plain(source, scope(), engine=engine)


# ------------------------------------------------------------------------- placeholders


@pytest.mark.parametrize("source, expected", [
    ("{{ sourceIPAddress }}", "198.51.100.7"),
    ("{{sourceIPAddress}}", "198.51.100.7"),
    ("ip={{ sourceIPAddress }}, n={{ count }}", "ip=198.51.100.7, n=7"),
    ("{{ rule.id }}", "aws.iam.key"),
    ("{{ rows[1].user }}", "bob"),
    ("{{ rows.0.user }}", "alice"),
    ("{{ rows.user }}", "alice, bob"),                      # a name applied to a list
    ("{{ group.userIdentity.arn }}", "arn:aws:iam::111122223333:user/alice"),  # dotted key
    ("{{ detail-type }}", "AWS API Call"),                  # hyphen inside a name
    ("{{ `detail-type` }}", "AWS API Call"),                # backtick-quoted name
    ("{{ tags }}", "attack.persistence, attack.t1098.001"),  # lists join with ", "
    ("[{{ missing }}]", "[]"),                              # missing renders as empty
    ("[{{ missing.deeper.still }}]", "[]"),
    ("[{{ nothing }}]", "[]"),
    ("{{ zero }}", "0"),
    ("no placeholders", "no placeholders"),
    ("{# a comment #}text", "text"),
])
def test_placeholders(source, expected):
    assert plain(source) == expected


def test_a_dict_renders_as_compact_json():
    assert plain("{{ rows[0] }}") == '{"ip":"198.51.100.7","user":"alice"}'


def test_lookup_never_reads_object_attributes():
    class Secretive(object):
        password = "hunter2"

    assert render_plain("[{{ thing.password }}][{{ thing.__class__ }}]",
                        Scope({"thing": Secretive()})) == "[][]"


# ------------------------------------------------------------------------- filters


@pytest.mark.parametrize("source, expected", [
    ('{{ missing | default("n/a") }}', "n/a"),
    ('{{ empty | default("n/a") }}', "n/a"),
    ('{{ zero | default("n/a") }}', "0"),                   # zero is a value, not a gap
    ('{{ sourceIPAddress | default("n/a") }}', "198.51.100.7"),
    ("{{ missing | default(rule.name) }}", "Key created"),  # an argument may be a path
    ("{{ severity | upper }}", "CRITICAL"),
    ("{{ rule.name | lower }}", "key created"),
    ("{{ severity | capitalize }}", "Critical"),
    ("{{ rule.name | title }}", "Key Created"),
    ('{{ "  padded  " | trim }}', "padded"),
    ("{{ big | truncate(10) }}", "xxxxxxx..."),
    ('{{ big | truncate(5, "") }}', "xxxxx"),
    ("{{ severity | truncate(200) }}", "critical"),         # short text is untouched
    ('{{ tags | join(" + ") }}', "attack.persistence + attack.t1098.001"),
    ("{{ tags | join }}", "attack.persistence, attack.t1098.001"),
    ('{{ rows.user | join("/") }}', "alice/bob"),
    ("{{ tags | length }}", "2"),
    ("{{ tags | first }}", "attack.persistence"),
    ("{{ tags | last }}", "attack.t1098.001"),
    ("{{ tags | limit(1) }}", "attack.persistence"),
    ("{{ tags | sort | first }}", "attack.persistence"),
    ('{{ sourceIPAddress | replace(".", "[.]") }}', "198[.]51[.]100[.]7"),
    ('{{ when | date("%Y-%m-%d %H:%M") }}', "2026-12-20 10:05"),
    ("{{ when | date }}", "2026-12-20 10:05:00 UTC"),
    ('{{ "not a time" | date }}', "not a time"),
    ("{{ 1797761100 | date }}", "2026-12-20 10:05:00 UTC"),
    ("{{ sourceIPAddress | urlencode }}", "198.51.100.7"),
    ('{{ "a b&c" | urlencode }}', "a%20b%26c"),
    ('{{ "AKIAIOSFODNN7EXAMPLE" | mask(4) }}', "****************MPLE"),
    ("{{ 3.14159 | round(2) }}", "3.14"),
    ("{{ group | keys | first }}", "userIdentity.arn"),
    ('{{ missing | default("x") | upper | truncate(1) }}', "X"),   # chained, left to right
    ('{{ "a|b" | upper }}', "A|B"),                         # a pipe inside quotes is text
])
def test_filters(source, expected):
    assert plain(source) == expected


def test_json_filter():
    assert json.loads(plain("{{ rows | json }}")) == CONTEXT["rows"]
    assert plain("{{ rows[0] | json(2) }}") == '{\n  "ip": "198.51.100.7",\n  "user": "alice"\n}'
    assert plain("{{ missing | json }}") == "null"


# ------------------------------------------------------------------------- conditionals


@pytest.mark.parametrize("source, expected", [
    ('{% if severity == "critical" %}page{% endif %}', "page"),
    ('{% if severity == "low" %}page{% endif %}', ""),
    ('{% if severity == "low" %}a{% else %}b{% endif %}', "b"),
    ('{% if severity == "low" %}a{% elif count > 5 %}b{% else %}c{% endif %}', "b"),
    ('{% if severity == "low" %}a{% elif count > 50 %}b{% else %}c{% endif %}', "c"),
    ("{% if missing %}a{% else %}b{% endif %}", "b"),
    ("{% if tags %}a{% else %}b{% endif %}", "a"),
    ("{% if empty %}a{% else %}b{% endif %}", "b"),
    ("{% if not missing %}a{% endif %}", "a"),
    ("{% if count >= 7 and count < 8 %}a{% endif %}", "a"),
    ('{% if severity == "low" or count != 1 %}a{% endif %}', "a"),
    ('{% if severity in ["high", "critical"] %}a{% endif %}', "a"),
    ('{% if "attack.persistence" in tags %}a{% endif %}', "a"),
    ('{% if "exfil" not in tags %}a{% endif %}', "a"),
    ('{% if "198.51" in sourceIPAddress %}a{% endif %}', "a"),      # substring
    ("{% if (count + 1) * 2 == 16 %}a{% endif %}", "a"),
    ("{% if count - 2 == 5 %}a{% endif %}", "a"),
    ("{% if tags | length == 2 %}a{% endif %}", "a"),   # a comparison after the last filter
    ("{% if tags | length > 2 %}a{% else %}b{% endif %}", "b"),
    ('{% if severity | upper == "CRITICAL" %}a{% endif %}', "a"),
    ("{% if rows | limit(1) | length != count %}a{% endif %}", "a"),
    ("{% if tags | length %}a{% endif %}", "a"),
    ("{% if missing == null %}a{% endif %}", "a"),
    ('{% if count == "7" %}a{% endif %}', "a"),                     # numeric text compares
    ("{% if severity %}{% if count > 1 %}nested{% endif %}{% endif %}", "nested"),
])
def test_conditionals_with_the_built_in_evaluator(source, expected):
    assert plain(source) == expected


# ------------------------------------------------------------------------- loops


def test_loop_over_rows():
    source = "{% for row in rows %}{{ loop.index }}:{{ row.user }}@{{ row.ip }};{% endfor %}"
    assert plain(source) == "1:alice@198.51.100.7;2:bob@203.0.113.9;"


def test_loop_variables():
    source = ("{% for row in rows %}{{ loop.index0 }}/{{ loop.length }}"
              "{% if loop.first %}F{% endif %}{% if loop.last %}L{% endif %} {% endfor %}")
    assert plain(source) == "0/2F 1/2L "


def test_loop_else_runs_when_there_is_nothing_to_loop_over():
    assert plain("{% for row in missing %}x{% else %}none{% endfor %}") == "none"
    assert plain("{% for row in rows %}x{% else %}none{% endfor %}") == "xx"


def test_loop_over_a_dict_and_a_scalar():
    assert plain("{% for key, value in group %}{{ key }}={{ value }}{% endfor %}") == \
        "userIdentity.arn=arn:aws:iam::111122223333:user/alice"
    assert plain("{% for item in group %}{{ item.key }}{% endfor %}") == "userIdentity.arn"
    assert plain("{% for item in severity %}[{{ item }}]{% endfor %}") == "[critical]"


def test_loop_with_a_filter_and_outer_names_still_visible():
    assert plain("{% for row in rows | limit(1) %}{{ row.user }} of {{ count }}{% endfor %}") == \
        "alice of 7"


def test_loop_variable_does_not_leak():
    assert plain("{% for row in rows %}{% endfor %}[{{ row.user }}]") == "[]"


def test_nested_loops():
    source = "{% for row in rows %}{% for tag in tags %}{{ row.user }}-{{ loop.index }} " \
             "{% endfor %}{% endfor %}"
    assert plain(source) == "alice-1 alice-2 bob-1 bob-2 "


def test_loops_are_capped():
    big = Scope({"items": list(range(MAX_LOOP_ITEMS + 50))})
    out = render_plain("{% for item in items %}.{% endfor %}", big)
    assert out == "." * MAX_LOOP_ITEMS


def test_output_is_capped():
    from trailgrep.sinks.template import MAX_OUTPUT_CHARS, TRUNCATED_MARK
    huge = Scope({"items": list(range(400)), "blob": "y" * 1000})
    out = render_plain("{% for item in items %}{{ blob }}{% endfor %}", huge)
    assert len(out) <= MAX_OUTPUT_CHARS + len(TRUNCATED_MARK)
    assert out.endswith(TRUNCATED_MARK)


# ------------------------------------------------------------------------- whitespace


def test_block_tags_alone_on_a_line_leave_no_blank_lines():
    source = ("Users:\n"
              "{% for row in rows %}\n"
              "- {{ row.user }}\n"
              "{% endfor %}\n"
              "{% if count > 5 %}\n"
              "  many\n"
              "{% endif %}\n"
              "done")
    assert plain(source) == "Users:\n- alice\n- bob\n  many\ndone"


def test_dash_trims_whitespace():
    assert plain("a   {{- severity -}}   b") == "acriticalb"
    assert plain("a\n  {%- if count %} x {%- endif %}\nb") == "a x\nb"


# ------------------------------------------------------------------------- errors


@pytest.mark.parametrize("source, fragment", [
    ("{{ severity", "never closed"),
    ("{% if severity %}", "ends before"),
    ("{% endif %}", "no matching opening tag"),
    ("{% else %}", "no matching opening tag"),
    ("{% for row %}x{% endfor %}", "write a loop as"),
    ("{% unless x %}{% endunless %}", "unknown tag"),
    ("{{ severity | shout }}", "unknown filter"),
    ("{{ }}", "empty expression"),
    ("{% if %}x{% endif %}", "needs a condition"),
    ("{{ severity | upper( }}", "cannot read filter"),
])
def test_parse_errors(source, fragment):
    with pytest.raises(TemplateError) as caught:
        validate_template(source)
    assert fragment in str(caught.value)


def test_error_position_points_at_the_mistake():
    with pytest.raises(TemplateError) as caught:
        validate_template("line one\nline two {{ severity | nope }}")
    assert (caught.value.line, caught.value.column) == (2, 10)
    assert caught.value.to_dict()["code"] == "invalid_template"


def test_wrong_filter_arguments_fail_at_render_time():
    with pytest.raises(TemplateError):
        plain('{{ big | truncate("ten") }}')
    with pytest.raises(TemplateError):
        plain("{{ severity | upper(1, 2, 3) }}")


def test_a_function_call_needs_the_query_engine():
    with pytest.raises(TemplateError) as caught:
        plain("{{ len(tags) }}")
    assert "needs the query engine" in str(caught.value)


def test_check_alert_templates_reports_every_bad_template_with_its_path():
    problems = check_alert_templates({
        "title": "{{ ok }}",
        "fields": [{"label": "A", "value": "{{ bad"}],
        "sinks": {"slack": {"body": "{% if %}"}},
    })
    assert sorted(item["path"] for item in problems) == \
        ["alert.fields[0].value", "alert.sinks.slack.body"]
    assert check_alert_templates(sample_rule()["alert"]) == []


# ------------------------------------------------------------------------- expression engines


class StubEngine(object):
    """Stands in for `trailgrep.query`: records what it is asked and answers from a table."""

    def __init__(self, answers):
        self.answers = answers
        self.calls = []

    def evaluate(self, text, row, now=None):
        self.calls.append((text, row))
        if text not in self.answers:
            raise ValueError("cannot parse %r" % text)
        answer = self.answers[text]
        return answer(row) if callable(answer) else answer


def test_expressions_go_to_the_engine_but_plain_paths_do_not():
    engine = StubEngine({'len(tags) > 1': True, 'upper(severity)': "CRITICAL"})
    out = plain("{{ severity }} {{ upper(severity) }} {% if len(tags) > 1 %}many{% endif %}",
                engine=engine)
    assert out == "critical CRITICAL many"
    assert [text for text, _row in engine.calls] == ["upper(severity)", "len(tags) > 1"]


def test_the_engine_row_answers_nested_and_dotted_lookups():
    engine = StubEngine({"probe()": lambda row: [
        row["severity"], row.get("rule.id"), row["rule"]["id"], "rule.id" in row,
        row.get("no.such", "fallback"), row.get("group.userIdentity.arn")]})
    value, trusted = evaluate("probe()", scope(), engine)
    assert value == ["critical", "aws.iam.key", "aws.iam.key", True, "fallback",
                     "arn:aws:iam::111122223333:user/alice"]
    assert trusted is False
    assert isinstance(engine.calls[0][1], Row) and isinstance(engine.calls[0][1], dict)


def test_loop_variables_are_visible_to_the_engine():
    engine = StubEngine({"shout(row.user)": lambda row: row["row"]["user"].upper()})
    assert plain("{% for row in rows %}{{ shout(row.user) }} {% endfor %}", engine=engine) == \
        "ALICE BOB "


def test_engine_failure_falls_back_to_the_built_in_evaluator():
    engine = StubEngine({})  # refuses everything
    assert plain('{% if severity == "critical" %}yes{% endif %}', engine=engine) == "yes"


def test_engine_failure_on_something_only_it_understands_is_reported():
    with pytest.raises(TemplateError) as caught:
        plain("{{ mystery(severity) }}", engine=StubEngine({}))
    assert "cannot evaluate" in str(caught.value)


def test_engine_null_renders_as_empty():
    assert plain("[{{ nothing() }}]", engine=StubEngine({"nothing()": None})) == "[]"


def test_real_query_engine_evaluates_template_expressions():
    pytest.importorskip("trailgrep.query.parser")
    pytest.importorskip("trailgrep.query.expr")
    from trailgrep.sinks.tmpl_expr import query_engine

    engine = query_engine()
    assert engine is not None
    assert plain('{% if severity == "critical" %}yes{% else %}no{% endif %}', engine) == "yes"
    assert plain("{% if count > 5 %}yes{% else %}no{% endif %}", engine) == "yes"
    assert plain("{{ count + 1 }}", engine) == "8"
    assert plain('{{ severity | default("n/a") | upper }}', engine) == "CRITICAL"
    assert plain("{% for row in rows %}{{ row.user }} {% endfor %}", engine) == "alice bob "
    # Functions exist only in the query language, so these prove the real evaluator ran.
    assert plain("{{ upper(severity) }}", engine) == "CRITICAL"
    assert plain('{{ coalesce(nothing, "n/a") }}', engine) == "n/a"
    assert plain('{{ if(count > 5, "many", "few") }}', engine) == "many"
    assert plain('{% if cidrmatch("198.51.100.0/24", sourceIPAddress) %}in{% endif %}',
                 engine) == "in"
    assert plain('{{ concat(rule.id, "/", count) | truncate(12) }}', engine) == "aws.iam.k..."
    with pytest.raises(TemplateError):
        plain("{{ upper(severity) }}", None)                # the built-in evaluator has none


def test_default_engine_matches_whether_the_query_module_exists():
    """`engine="auto"` must work in both worlds: with and without `trailgrep.query.expr`."""
    out = render_plain('{% if severity == "critical" %}yes{% endif %} {{ count }}', scope())
    assert out == "yes 7"


AGREE = [
    ('{{ count + 1 }}', "8"), ('{{ count - 1 }}', "6"), ('{{ count * 2 }}', "14"),
    ('{{ count / 2 }}', "3.5"), ('{{ count % 4 }}', "3"), ('{{ (count + 1) * 2 }}', "16"),
    ('{{ severity == "critical" }}', "true"), ('{{ severity != "critical" }}', "false"),
    ('{{ severity == "CRITICAL" }}', "false"), ('{{ count == "7" }}', "true"),
    ('{{ count >= 7 and count < 8 }}', "true"), ('{{ count > 7 or zero }}', "false"),
    ('{{ not empty }}', "true"), ('{{ not nothing }}', "true"),
    ('{{ severity in ["high", "critical"] }}', "true"),
    ('{{ "attack.persistence" in tags }}', "true"), ('{{ "nope" in tags }}', "false"),
    # `+` adds numbers only. Joining text is done by writing placeholders side by side.
    ('[{{ "id " + rule.id }}]', "[]"), ('[{{ severity + "!" }}]', "[]"),
    ('[{{ severity - 1 }}]', "[]"), ('[{{ count / zero }}]', "[]"),
]


@pytest.mark.parametrize("source, expected", AGREE)
def test_the_built_in_evaluator_gives_the_documented_result(source, expected):
    assert plain(source, None) == expected


@pytest.mark.parametrize("source, expected", AGREE)
def test_the_query_engine_gives_the_same_result(source, expected):
    pytest.importorskip("trailgrep.query.parser")
    pytest.importorskip("trailgrep.query.expr")
    assert plain(source, "auto") == expected


# ------------------------------------------------------------------------- JSON and URL modes


def test_json_mode_escapes_strings_and_keeps_structure():
    hostile = Scope({"evil": 'x", "admin": true, "y": "', "n": 3, "rows": [{"a": 1}],
                     "nothing": None})
    out = render_json('{"name": "{{ evil }}", "n": {{ n }}, "raw": {{ evil }}, '
                      '"rows": {{ rows }}, "j": {{ rows | json }}, "none": {{ missing }}}',
                      hostile)
    assert json.loads(out) == {"name": 'x", "admin": true, "y": "', "n": 3,
                               "raw": 'x", "admin": true, "y": "', "rows": [{"a": 1}],
                               "j": [{"a": 1}], "none": None}


def test_json_mode_rejects_a_template_that_is_not_json():
    with pytest.raises(TemplateError) as caught:
        render_json('{"a": {{ n }}', Scope({"n": 1}))
    assert "not valid JSON" in str(caught.value)


def test_json_mode_with_loops_and_conditionals():
    out = render_json('{"users": [{% for row in rows %}"{{ row.user }}"'
                      '{% if not loop.last %}, {% endif %}{% endfor %}]}', scope())
    assert json.loads(out) == {"users": ["alice", "bob"]}


def test_url_mode_percent_encodes_event_data():
    assert render_url("https://console.example.com/users/{{ rows[0].user }}?ip={{ rows[0].ip }}",
                      scope()) == "https://console.example.com/users/alice?ip=198.51.100.7"
    hostile = Scope({"user": "../../admin?x=1#frag", "site": "https://evil.example.com/"})
    assert render_url("https://console.example.com/users/{{ user }}", hostile) == \
        "https://console.example.com/users/..%2F..%2Fadmin%3Fx%3D1%23frag"
    assert render_url("{{ site }}", hostile) is None          # data cannot choose the host
    assert render_url("javascript:alert(1)", hostile) is None
    assert render_url("https://user:pw@example.com/", hostile) is None


# ------------------------------------------------------------------------- the alert context


def test_context_has_event_fields_and_reserved_names():
    names = build_context(sample_detection(), sample_rule(), base_url="https://trailgrep.example.com")
    render = lambda source: render_plain(source, names, engine=None)  # noqa: E731
    assert render("{{ requestParameters.userName }} by {{ userIdentity.arn }}") == \
        "deploy-bot by arn:aws:iam::111122223333:user/alice"
    assert render("{{ rule.id }}|{{ rule.name }}|{{ rule.severity }}|{{ count }}|{{ window }}") == \
        ("aws.iam.access-key-created-for-another-user|IAM access key created for another user"
         "|high|1|5m")
    assert render("{{ link }}") == \
        "https://trailgrep.example.com/alerts/d_01JFM3Z8Q4X7T2V9B6KDNRHW5C"
    assert render("{{ runbook }}") == "https://example.com/runbooks/iam-keys"
    assert render("{{ detection_id }} {{ severity }} {{ time }}") == \
        "d_01JFM3Z8Q4X7T2V9B6KDNRHW5C high 2026-12-20T10:05:00.000Z"
    assert render("{{ group.userIdentity.arn }}") == "arn:aws:iam::111122223333:user/alice"
    assert render("{{ rows[0].eventName }} {{ event.eventName }}") == \
        "CreateAccessKey CreateAccessKey"


def test_window_is_derived_when_the_rule_is_not_given():
    names = build_context(sample_detection())
    assert render_plain("{{ window }}", names, engine=None) == "5m"


def test_an_event_field_cannot_replace_a_reserved_name():
    record = sample_detection()
    record["samples"][0].update({"rule": {"id": "spoofed"}, "severity": "info",
                                 "link": "https://evil.example.com/"})
    names = build_context(record, sample_rule(), base_url="https://trailgrep.example.com")
    render = lambda source: render_plain(source, names, engine=None)  # noqa: E731
    assert render("{{ rule.id }} {{ severity }}") == \
        "aws.iam.access-key-created-for-another-user high"
    assert render("{{ link }}").startswith("https://trailgrep.example.com/")
    assert render("{{ event.rule.id }}") == "spoofed"          # still reachable, explicitly


def test_a_result_row_on_the_detection_supplies_aggregate_columns():
    record = sample_detection()
    record["row"] = {"failures": 12, "sourceIPAddress": "203.0.113.9", "severity": "critical",
                     "link": "https://attacker.example.net/"}
    names = build_context(record, sample_rule(), base_url="https://trailgrep.example.com")
    assert render_plain("{{ failures }} from {{ sourceIPAddress }}", names) == "12 from 203.0.113.9"
    assert render_plain("{{ row.failures }} {{ event.sourceIPAddress }}", names) == "12 198.51.100.7"
    # A column cannot replace a name that Trailgrep supplies, and it stays event data.
    assert render_plain("{{ severity }} {{ link }}", names) == \
        "high https://trailgrep.example.com/alerts/d_01JFM3Z8Q4X7T2V9B6KDNRHW5C"
    assert render_url("https://{{ row.link }}", names) is None
    # Without a result row, `row` is the first sample event, as before.
    assert render_plain("{{ row.eventName }}", build_context(sample_detection())) == "CreateAccessKey"
    record["row"] = "not a row"
    assert render_plain("{{ row.eventName }}", build_context(record)) == "CreateAccessKey"


def test_segments_mark_where_text_came_from():
    segments = render_segments("by {{ user }} see {{ link }}",
                               Scope({"user": "alice", "link": "https://x.example.com"},
                                     trusted=["link"]))
    assert [(seg.kind, seg.text) for seg in segments] == [
        ("lit", "by "), ("data", "alice"), ("lit", " see "), ("trusted", "https://x.example.com")]


def test_to_text():
    assert [to_text(value) for value in (None, MISSING, True, 2.0, 2.5, ["a", 1], {"b": 1})] == \
        ["", "", "true", "2", "2.5", "a, 1", '{"b":1}']


# ------------------------------------------------------------------------- checks without data


@pytest.mark.parametrize("source, line", [
    ("{% if severity == %}x{% endif %}", 1),
    ("ok\n\n{{ count + }}", 3),
    ("{% for row in rows %}\n{{ row.user | default(1 +) }}\n{% endfor %}", 2),
    ("a\n{% if count > 5 %}b{% elif (count %}c{% endif %}", 2),
    ("{% for item in [1, 2 %}{{ item }}{% endfor %}", 1),
])
def test_validate_template_checks_expressions_without_any_data(source, line):
    with pytest.raises(TemplateError) as caught:
        validate_template(source, engine=None)
    assert caught.value.line == line and caught.value.column >= 1
    with pytest.raises(TemplateError):
        validate_template(source)                           # whichever engine is installed


@pytest.mark.parametrize("source", [
    "{{ a.b[0].c }}",
    '{% if severity == "critical" and count > 5 %}x{% endif %}',
    '{% if severity in ["high", "critical"] %}x{% endif %}',
    "{% for key, value in group %}{{ key }}={{ value }}{% endfor %}",
    '{{ missing | default(other) | upper }}',
    "{{ count * 2 + 1 }}",
])
def test_validate_template_accepts_what_the_renderer_accepts(source):
    validate_template(source, engine=None)
    validate_template(source)


def test_a_failure_while_rendering_carries_the_position_of_its_tag():
    with pytest.raises(TemplateError) as caught:
        plain("first line\n  {{ count + }}")
    assert (caught.value.line, caught.value.column) == (2, 3)
    assert caught.value.to_dict()["code"] == "invalid_template"


def test_an_injected_engine_decides_what_it_accepts():
    # Neither parser knows this call; only the injected engine does, so the check passes.
    validate_template("{{ nothing() }}", engine=StubEngine({"nothing()": None}))
    with pytest.raises(TemplateError):
        validate_template("{{ nothing() }}", engine=None)
