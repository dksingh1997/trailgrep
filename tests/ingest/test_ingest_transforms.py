import json
from types import SimpleNamespace

import pytest

from trailgrep.ingest.transforms import (
    STEP_TYPES,
    TransformError,
    apply_steps,
    compile_steps,
    get_path,
    load_lookup_table,
    make_time_extractor,
    parse_timestamp,
    pop_path,
    set_path,
    split_path,
)

METADATA = {"rule_id": "r1", "rule": "Test rule", "index": "main", "key": "logs/a.json.gz"}


def run(steps, event, source=None, on_error=None, **options):
    """Compile steps and run them over one event."""
    return apply_steps(compile_steps(steps, source, **options), event, METADATA, on_error)


# -- field paths -----------------------------------------------------------------------


def test_paths_read_write_and_remove_nested_values():
    event = {"a": {"b": {"c": 1}}, "x": "top", "user.name": "dotted key"}
    assert get_path(event, split_path("a.b.c")) == 1
    assert get_path(event, split_path("x")) == "top"
    assert get_path(event, split_path("a.missing.c")) is None
    assert get_path(event, split_path("x.y"), "default") == "default"
    assert get_path(event, split_path("user.name")) == "dotted key"
    set_path(event, split_path("a.b.d"), 2)
    set_path(event, split_path("new.deep.value"), 3)
    set_path(event, split_path("x.y"), 4)  # a scalar on the way is replaced by an object
    assert event["a"] == {"b": {"c": 1, "d": 2}}
    assert event["new"] == {"deep": {"value": 3}} and event["x"] == {"y": 4}
    assert pop_path(event, split_path("a.b.c")) == 1
    assert pop_path(event, split_path("a.b.c"), "gone") == "gone"
    assert pop_path(event, split_path("user.name")) == "dotted key"
    assert pop_path(event, split_path("x.y.z")) is None
    assert event == {"a": {"b": {"d": 2}}, "x": {"y": 4}, "new": {"deep": {"value": 3}}}


@pytest.mark.parametrize("path", ["", ".", "a..b", ".a", "a.", None, 5])
def test_bad_paths_are_refused(path):
    with pytest.raises(TransformError):
        split_path(path)


# -- timestamps ------------------------------------------------------------------------


@pytest.mark.parametrize("value,expected", [
    ("2026-12-20T10:00:01Z", "2026-12-20T10:00:01.000Z"),                 # RFC 3339
    ("2026-12-20T10:00:01.123456Z", "2026-12-20T10:00:01.123Z"),
    ("2026-12-20T15:30:01.5+05:30", "2026-12-20T10:00:01.500Z"),
    ("2026-12-20 10:00:01", "2026-12-20T10:00:01.000Z"),
    ("  2026-12-20T10:00:01Z  ", "2026-12-20T10:00:01.000Z"),
    ("Sun, 20 Dec 2026 10:00:01 GMT", "2026-12-20T10:00:01.000Z"),        # RFC 2822
    ("Sun, 20 Dec 2026 12:00:01 +0200", "2026-12-20T10:00:01.000Z"),
    ("20 Dec 2026 10:00:01 -0000", "2026-12-20T10:00:01.000Z"),
    (1797760801, "2026-12-20T10:00:01.000Z"),                            # epoch seconds
    (1797760801.25, "2026-12-20T10:00:01.250Z"),
    (1797760801123, "2026-12-20T10:00:01.123Z"),                         # milliseconds
    (1797760801123456, "2026-12-20T10:00:01.123Z"),                      # microseconds
    (1797760801123456789, "2026-12-20T10:00:01.123Z"),                   # nanoseconds
    ("1797760801", "2026-12-20T10:00:01.000Z"),                          # epoch as text
    ("1797760801123", "2026-12-20T10:00:01.123Z"),
    ("1797760801.5", "2026-12-20T10:00:01.500Z"),
])
def test_parse_timestamp_formats(value, expected):
    assert parse_timestamp(value) == expected


@pytest.mark.parametrize("value", [
    None, True, False, "", "   ", "now", "-5m", "+1h", "yesterday", "hello world", "2026-12-20",
    "12 monkeys", [1797760801], {"t": 1}, float("nan"), float("inf"), 1e30,
])
def test_parse_timestamp_rejects_what_is_not_a_time(value):
    assert parse_timestamp(value) is None


def test_extractor_tries_fields_in_order():
    extract = make_time_extractor(["event.time", "ts", "fallback"])
    first = {"event": {"time": "2026-12-20T10:00:01Z"}, "ts": 1}
    assert extract(first) == "2026-12-20T10:00:01.000Z"
    assert extract({"event": {"time": "garbage"}, "ts": 1797760801}) == "2026-12-20T10:00:01.000Z"
    assert extract({"event": "not an object", "ts": None,
                    "fallback": "1797760802"}) == "2026-12-20T10:00:02.000Z"
    assert extract({"ts": True}) is None
    assert extract({"ts": ["2026-12-20T10:00:01Z"]}) is None
    assert extract({}) is None


def test_extractor_gives_the_same_answer_for_repeated_and_many_values():
    extract = make_time_extractor(["t"])
    for _ in range(3):
        assert extract({"t": "2026-12-20T10:00:01Z"}) == "2026-12-20T10:00:01.000Z"
        assert extract({"t": "nope"}) is None
    # More distinct values than the cache holds.
    for second in range(10000):
        assert extract({"t": 1797760800 + second}) == parse_timestamp(1797760800 + second)
    # 1 and True are equal as dict keys; a boolean must still not be read as a time.
    assert extract({"t": 1}) == "1970-01-01T00:00:01.000Z"
    assert extract({"t": True}) is None


def test_extractor_regex_picks_the_time_out_of_a_line():
    extract = make_time_extractor(["message"], regex=r"ts=(\S+)")
    line = "level=info ts=2026-12-20T10:00:01Z msg=ok"
    assert extract({"message": line}) == "2026-12-20T10:00:01.000Z"
    assert extract({"message": "level=info msg=no-time"}) is None
    numeric = make_time_extractor(["id"], regex=r"^(\d{10})")
    assert numeric({"id": 1797760801555}) == "2026-12-20T10:00:01.000Z"


@pytest.mark.parametrize("regex", ["no group", "(two) (groups)", "(unclosed"])
def test_extractor_regex_must_have_one_capture_group(regex):
    with pytest.raises(TransformError):
        make_time_extractor(["message"], regex=regex)


def test_extract_timestamp_step_sets_the_event_time():
    steps = [{"type": "extract_timestamp", "fields": ["time", "created"]}]
    assert run(steps, {"created": 1797760801})["_time"] == "2026-12-20T10:00:01.000Z"
    assert "_time" not in run(steps, {"time": "never"})
    one_field = [{"type": "extract_timestamp", "fields": "time"}]
    assert run(one_field, {"time": "2026-12-20T10:00:01Z"})["_time"] == "2026-12-20T10:00:01.000Z"


# -- the other steps -------------------------------------------------------------------


def test_add_field():
    plain = [{"type": "add_field", "field": "env", "value": "prod"}]
    assert run(plain, {"a": 1}) == {"a": 1, "env": "prod"}
    assert run([{"type": "add_field", "field": "cloud.account.name", "value": "payments"}],
               {"cloud": {"region": "us-east-1"}}) == {"cloud": {"region": "us-east-1",
                                                                "account": {"name": "payments"}}}
    keep = [{"type": "add_field", "field": "env", "value": "prod", "overwrite": False}]
    assert run(keep, {"env": "dev"}) == {"env": "dev"}
    assert run(keep, {}) == {"env": "prod"}
    null = [{"type": "add_field", "field": "env", "value": None}]
    assert run(null, {"env": "dev"}) == {"env": None}


def test_add_field_does_not_share_a_mutable_value_between_events():
    steps = compile_steps([{"type": "add_field", "field": "tags", "value": ["a"]}])
    first = apply_steps(steps, {}, METADATA)
    second = apply_steps(steps, {}, METADATA)
    first["tags"].append("changed")
    assert second["tags"] == ["a"]


def test_add_metadata():
    assert run([{"type": "add_metadata"}], {"a": 1}) == {"a": 1, "metadata": METADATA}
    event = run([{"type": "add_metadata", "field": "trailgrep.source"}], {})
    assert event == {"trailgrep": {"source": METADATA}}
    assert event["trailgrep"]["source"] is not METADATA


def test_parse_json_fields():
    steps = [{"type": "parse_json_fields", "fields": ["message", "detail.body", "absent"]}]
    event = run(steps, {"message": ' {"user": "alice", "n": [1, 2]}',
                        "detail": {"body": '[{"a": 1}]', "other": '{"left": "alone"}'},
                        "plain": "not json"})
    assert event == {"message": {"user": "alice", "n": [1, 2]},
                     "detail": {"body": [{"a": 1}], "other": '{"left": "alone"}'},
                     "plain": "not json"}
    # Text that is not a JSON object or array stays as it is.
    for text in ("just text", "{not json}", "123", '"quoted"', "", "true"):
        assert run(steps, {"message": text}) == {"message": text}
    assert run(steps, {"message": 5}) == {"message": 5}


@pytest.mark.parametrize("fields", [["message"], "*"])
def test_json_held_in_a_field_gives_null_for_what_is_not_a_json_number(fields):
    # The same rule as for the record itself: NaN, Infinity and a number too large for a
    # float are not JSON values, and one of them in an event breaks every answer it is in.
    steps = [{"type": "parse_json_fields", "fields": fields}]
    event = run(steps, {"message": '{"size": 1e999, "low": -1e999, "odd": NaN, '
                                   '"far": [Infinity, -Infinity], "fine": 1.5, "big": 1e308}'})
    assert event == {"message": {"size": None, "low": None, "odd": None, "far": [None, None],
                                 "fine": 1.5, "big": 1e308}}
    assert json.loads(json.dumps(event, allow_nan=False)) == event


def test_unroll_array_fans_out_and_later_steps_see_each_event():
    steps = [{"type": "unroll_array", "field": "records"},
             {"type": "add_field", "field": "unrolled", "value": True}]
    events = run(steps, {"batch": "b1", "shared": {"x": 1},
                         "records": [{"id": 1}, {"id": 2}, {"id": 3}]})
    assert events == [
        {"batch": "b1", "shared": {"x": 1}, "records": {"id": number}, "unrolled": True}
        for number in (1, 2, 3)]
    # The copies are independent of each other.
    events[0]["shared"]["x"] = 99
    assert events[1]["shared"] == {"x": 1} and events[2]["shared"] == {"x": 1}


def test_unroll_array_nested_field_and_values_that_are_not_arrays():
    steps = [{"type": "unroll_array", "field": "data.items"}]
    assert run(steps, {"data": {"items": ["a", "b"], "n": 2}}) == [
        {"data": {"n": 2, "items": "a"}}, {"data": {"n": 2, "items": "b"}}]
    assert run(steps, {"data": {"items": ["only"]}}) == [{"data": {"items": "only"}}]
    for event in ({"data": {"items": []}}, {"data": {"items": "text"}}, {"data": 5}, {}):
        assert run(steps, dict(event)) == event


def test_rename():
    steps = [{"type": "rename",
              "fields": {"src_ip": "source.ip", "user.id": "actor", "absent": "x"}}]
    assert run(steps, {"src_ip": "198.51.100.7", "user": {"id": "u1", "name": "alice"}}) == {
        "source": {"ip": "198.51.100.7"}, "user": {"name": "alice"}, "actor": "u1"}


def test_drop_fields():
    steps = [{"type": "drop_fields", "fields": ["debug", "request.body", "absent.deep"]}]
    assert run(steps, {"debug": {"x": 1}, "request": {"body": "...", "path": "/"}, "keep": 1}) == {
        "request": {"path": "/"}, "keep": 1}


def test_normalize_stores_the_source_mapping_under_ecs():
    source = SimpleNamespace(normalize=lambda event: {"event": {"action": event.get("eventName")}})
    assert run([{"type": "normalize"}], {"eventName": "GetObject"}, source) == {
        "eventName": "GetObject", "ecs": {"event": {"action": "GetObject"}}}
    empty = SimpleNamespace(normalize=lambda event: {})
    assert run([{"type": "normalize"}], {"a": 1}, empty) == {"a": 1}


def test_normalize_is_a_no_op_without_a_mapping():
    assert compile_steps([{"type": "normalize"}], SimpleNamespace(normalize=None)) == []
    assert compile_steps([{"type": "normalize"}], None) == []


def test_lookup_enrich(tmp_path):
    table = tmp_path / "assets.csv"
    table.write_text("ip,owner,team,notes\n"
                     "198.51.100.7,alice,payments,\n"
                     "198.51.100.8,bob,search,first row wins\n"
                     "198.51.100.8,carol,ignored,duplicate\n"
                     ",nobody,none,empty key\n", encoding="utf-8")
    steps = [{"type": "lookup_enrich", "path": str(table), "field": "client.ip", "target": "asset"}]
    assert run(steps, {"client": {"ip": "198.51.100.7"}}) == {
        "client": {"ip": "198.51.100.7"}, "asset": {"owner": "alice", "team": "payments"}}
    assert run(steps, {"client": {"ip": "198.51.100.8"}})["asset"] == {
        "owner": "bob", "team": "search", "notes": "first row wins"}
    for event in ({"client": {"ip": "203.0.113.1"}}, {"client": {"ip": ""}}, {"client": {}},
                  {"client": {"ip": ["198.51.100.7"]}}, {}):
        assert run(steps, dict(event)) == event


def test_lookup_enrich_by_another_column_and_numeric_values(tmp_path):
    table = tmp_path / "accounts.csv"
    table.write_text("name,account_id,tier\nprod,111122223333,gold\ndev,444455556666,bronze\n",
                     encoding="utf-8")
    assert load_lookup_table(str(table), "account_id") == {
        "111122223333": {"name": "prod", "tier": "gold"},
        "444455556666": {"name": "dev", "tier": "bronze"}}
    steps = [{"type": "lookup_enrich", "path": str(table), "field": "account",
              "column": "account_id", "target": "cloud.account"}]
    assert run(steps, {"account": 111122223333}) == {
        "account": 111122223333, "cloud": {"account": {"name": "prod", "tier": "gold"}}}
    # Each event gets its own copy of the row.
    steps = compile_steps(steps)
    first = apply_steps(steps, {"account": "444455556666"}, METADATA)
    first["cloud"]["account"]["tier"] = "changed"
    second = apply_steps(steps, {"account": "444455556666"}, METADATA)
    assert second["cloud"]["account"]["tier"] == "bronze"


def test_python_step_with_a_callable():
    def redact(event):
        event.pop("password", None)
        return event

    steps = [{"type": "python", "function": redact}]
    assert run(steps, {"user": "a", "password": "p"}, allow_python=True) == {"user": "a"}
    drop_debug = [{"type": "python",
                   "function": lambda e: None if e.get("level") == "debug" else e}]
    assert run(drop_debug, {"level": "debug"}, allow_python=True) is None
    assert run(drop_debug, {"level": "info"}, allow_python=True) == {"level": "info"}
    split = [{"type": "python", "function": lambda e: [{"part": 1}, {"part": 2}]},
             {"type": "add_field", "field": "seen", "value": 1}]
    assert run(split, {}, allow_python=True) == [{"part": 1, "seen": 1}, {"part": 2, "seen": 1}]


def test_python_step_by_module_and_function_name():
    steps = [{"type": "python", "function": "test_ingest_support:upper_message"}]
    assert run(steps, {"message": "hello"}, allow_python=True) == {"message": "HELLO"}


def test_python_step_must_return_an_event_a_list_or_none():
    for bad in ("text", 5, [1, 2], ({"a": 1},)):
        with pytest.raises(TransformError, match="must return"):
            run([{"type": "python", "function": lambda event, bad=bad: bad}], {},
                allow_python=True)


def test_a_dropped_event_skips_the_remaining_steps():
    calls = []
    steps = [{"type": "python", "function": lambda event: None},
             {"type": "python", "function": lambda event: calls.append(event) or event}]
    assert run(steps, {"a": 1}, allow_python=True) is None and calls == []


def test_a_failing_step_is_skipped_and_reported_when_asked():
    def explode(event):
        raise KeyError("boom")

    steps = [{"type": "add_field", "field": "before", "value": 1},
             {"type": "python", "function": explode},
             {"type": "add_field", "field": "after", "value": 2}]
    errors = []
    assert run(steps, {}, on_error=errors.append, allow_python=True) == {"before": 1, "after": 2}
    assert len(errors) == 1 and isinstance(errors[0], KeyError)
    with pytest.raises(KeyError):
        run(steps, {}, allow_python=True)


def test_steps_keep_events_json_serialisable(tmp_path):
    event = run([{"type": "add_metadata"},
                 {"type": "add_field", "field": "a.b", "value": {"c": [1, 2]}},
                 {"type": "extract_timestamp", "fields": ["t"]}], {"t": 1797760801})
    assert json.loads(json.dumps(event)) == event


# -- validation ------------------------------------------------------------------------


@pytest.mark.parametrize("step,message", [
    ("not a dict", "step 1 must be an object"),
    ({}, "unknown type None"),
    ({"type": "explode"}, "unknown type 'explode'"),
    ({"type": "add_field", "value": 1}, "missing 'field'"),
    ({"type": "add_field", "field": "x"}, "missing 'value'"),
    ({"type": "add_field", "field": "_time", "value": 1}, "reserved"),
    ({"type": "add_field", "field": "_all.x", "value": 1}, "reserved"),
    ({"type": "add_metadata", "field": "_meta"}, "reserved"),
    ({"type": "extract_timestamp"}, "'fields' must be a list"),
    ({"type": "extract_timestamp", "fields": []}, "'fields' must be a list"),
    ({"type": "extract_timestamp", "fields": ["t"], "regex": "nogroup"}, "one capture group"),
    ({"type": "parse_json_fields", "fields": "a..b"}, "invalid field name"),
    ({"type": "parse_json_fields"}, "must be a list"),
    ({"type": "unroll_array"}, "invalid field name"),
    ({"type": "rename", "fields": ["a", "b"]}, "must map old names to new names"),
    ({"type": "rename", "fields": {"a": "_id"}}, "reserved"),
    ({"type": "drop_fields", "fields": []}, "must be a list"),
    ({"type": "lookup_enrich", "field": "ip", "target": "x"}, "missing 'path'"),
    ({"type": "lookup_enrich", "path": "/no/such/table.csv", "field": "ip", "target": "x"},
     "cannot read lookup table"),
    ({"type": "python"}, "must be a callable"),
    ({"type": "python", "function": "no_colon"}, "package.module:function"),
    ({"type": "python", "function": "no_such_module_xyz:f"}, "cannot load"),
    ({"type": "python", "function": "json:no_such_function"}, "cannot load"),
])
def test_wrong_steps_are_refused_with_a_clear_message(step, message):
    with pytest.raises(TransformError, match=message):
        compile_steps([step], allow_python=True)


def test_errors_name_the_step_number_and_type():
    with pytest.raises(TransformError, match=r"step 2 \(rename\)"):
        compile_steps([{"type": "normalize"}, {"type": "rename", "fields": {}}])


def test_lookup_table_must_have_the_named_column(tmp_path):
    table = tmp_path / "t.csv"
    table.write_text("a,b\n1,2\n", encoding="utf-8")
    with pytest.raises(TransformError, match="no column 'zzz'"):
        load_lookup_table(str(table), "zzz")
    (tmp_path / "empty.csv").write_text("", encoding="utf-8")
    with pytest.raises(TransformError, match="no header"):
        load_lookup_table(str(tmp_path / "empty.csv"))


def test_every_documented_step_type_exists():
    assert set(STEP_TYPES) == {
        "add_field", "add_metadata", "extract_timestamp", "parse_json_fields", "unroll_array",
        "rename", "drop_fields", "normalize", "lookup_enrich", "python",
        "set", "filter", "drop", "redact", "hash", "parse_kv", "parse_regex", "parse_grok",
        "parse_csv", "parse_syslog", "parse_cef", "parse_leef", "parse_url", "parse_xml",
        "convert", "lowercase", "uppercase", "coalesce", "flatten", "truncate", "sample",
        "dedupe", "lookup", "geoip", "threat_intel", "script"}
    # The module's docstring is the list people read; every type must be named in it.
    import trailgrep.ingest.transforms as module
    for name in STEP_TYPES:
        assert "`%s`" % name in module.__doc__, name


# -- python steps are opt-in -----------------------------------------------------------


def test_python_steps_are_refused_unless_the_caller_allows_them():
    by_name = {"type": "python", "function": "test_ingest_support:upper_message"}
    by_callable = {"type": "python", "function": lambda event: event}
    for step in (by_name, by_callable):
        with pytest.raises(TransformError, match=r"step 1 \(python\).*allow_python=True"):
            compile_steps([step])
        with pytest.raises(TransformError, match="allow_python=True"):
            compile_steps([step], None, False)
        with pytest.raises(TransformError, match="allow_python=True"):
            compile_steps([{"type": "add_field", "field": "a", "value": 1}, step],
                          allow_python=False)
        assert len(compile_steps([step], allow_python=True)) == 1
    assert run([by_name], {"message": "hi"}, allow_python=True) == {"message": "HI"}


def test_a_refused_python_step_does_not_import_its_module(monkeypatch):
    import importlib
    seen = []
    real = importlib.import_module
    monkeypatch.setattr(importlib, "import_module",
                        lambda name, *rest: seen.append(name) or real(name, *rest))
    with pytest.raises(TransformError, match="allow_python=True"):
        compile_steps([{"type": "python", "function": "os:system"}])
    assert seen == []       # importing a module runs its code, so it must not happen


def test_no_other_step_type_can_name_python_code():
    # A function name where another step expects text is just text, never imported.
    for spec in ({"type": "add_field", "field": "f", "value": "os:system"},
                 {"type": "set", "field": "f", "expression": "\"os:system\""}):
        if spec["type"] == "set":
            pytest.importorskip("trailgrep.query.parser")
            pytest.importorskip("trailgrep.query.expr")
        assert run([spec], {}) == {"f": "os:system"}
    with pytest.raises(TransformError, match="unknown type"):
        compile_steps([{"type": "Python", "function": "os:system"}])
    with pytest.raises(TransformError, match="unknown type"):
        compile_steps([{"type": ["python"], "function": "os:system"}])


def test_preview_refuses_python_the_same_way():
    from trailgrep.ingest.transforms import preview_steps
    step = {"type": "python", "function": lambda event: None}
    with pytest.raises(TransformError, match="allow_python=True"):
        preview_steps([step], [{"a": 1}])
    report = preview_steps([step], [{"a": 1}], allow_python=True)
    assert report[0]["dropped"] is True
