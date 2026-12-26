"""The compute, reshape, privacy and sampling steps: normal, edge and malformed input."""

import hashlib
import hmac
import json

import pytest

from trailgrep.ingest.transforms import TransformError, apply_steps, compile_steps

pytest.importorskip("trailgrep.query.parser")
pytest.importorskip("trailgrep.query.expr")

METADATA = {"rule_id": "r1", "rule": "Test rule", "index": "main", "key": "logs/a.json.gz"}
KEY = "0123456789abcdef0123456789abcdef"


def run(steps, event, **options):
    if isinstance(steps, dict):
        steps = [steps]
    return apply_steps(compile_steps(steps, **options), event, METADATA)


def token(text, key=KEY):
    return hmac.new(key.encode(), text.encode(), hashlib.sha256).hexdigest()


# -- set -------------------------------------------------------------------------------


def test_set_computes_a_field_from_an_expression():
    step = {"type": "set", "field": "severity", "expression": 'if(status >= 500, "high", "low")'}
    assert run(step, {"status": 503}) == {"status": 503, "severity": "high"}
    assert run(step, {"status": "200"}) == {"status": "200", "severity": "low"}
    assert run(step, {}) == {"severity": "low"}                    # null >= 500 is false
    nested = {"type": "set", "field": "user.name", "expression": "lower(actor.email)"}
    assert run(nested, {"actor": {"email": "Alice@Example.com"}}) == {
        "actor": {"email": "Alice@Example.com"}, "user": {"name": "alice@example.com"}}


def test_set_several_fields_in_order():
    step = {"type": "set", "fields": {"total": "bytes_in + bytes_out", "big": "total > 100"}}
    assert run(step, {"bytes_in": 70, "bytes_out": 50}) == {
        "bytes_in": 70, "bytes_out": 50, "total": 120, "big": True}


def test_set_a_null_result_leaves_the_field_alone_unless_asked():
    step = {"type": "set", "field": "n", "expression": "tonumber(raw)"}
    assert run(step, {"raw": "abc", "n": "kept"}) == {"raw": "abc", "n": "kept"}
    assert run(step, {"raw": "abc"}) == {"raw": "abc"}
    assert run(dict(step, if_null="remove"), {"raw": "abc", "n": "old"}) == {"raw": "abc"}
    assert run(dict(step, if_null="set"), {"raw": "abc", "n": "old"}) == {"raw": "abc", "n": None}
    assert run(step, {"raw": "42"}) == {"raw": "42", "n": 42}


@pytest.mark.parametrize("event", [
    {}, {"a": None}, {"a": []}, {"a": {}}, {"a": [None, {"b": 1}]}, {"a": "x" * 10000},
    {"a": float("1e308")}, {"a": True}, {"a": -0.0}, {"a": {"b": {"c": [1, "2", None]}}},
    {"a": "\x00\ud800"}, {"a": 10 ** 30},
])
def test_set_never_raises_on_odd_event_data(event):
    steps = compile_steps([
        {"type": "set", "fields": {
            "o1": "a + 1", "o2": "lower(a)", "o3": "len(a) / (len(a) - len(a))",
            "o4": 'match(a, "^x+$")', "o5": "a.b.c * 2", "o6": 'replace(a, "x", "y")',
            "o7": "round(a / 3, 2)", "o8": 'substr(a, 2, 5)', "o9": "sha256(a)",
            "o10": 'split(a, ",")', "o11": 'json_extract(a, "b.c")', "o12": "cidrmatch(a, a)"}}])
    result = apply_steps(steps, json.loads(json.dumps(event)) if "\ud800" not in str(event)
                         else dict(event), METADATA)
    assert isinstance(result, dict)


def test_set_keeps_events_json_serialisable():
    event = run({"type": "set", "fields": {"parts": 'split(csv, ",")', "n": "mvcount(tags)",
                                           "first": "mvindex(tags, 0)", "ok": "isnull(nope)"}},
                {"csv": "a,b,c", "tags": ["x", "y"]})
    assert json.loads(json.dumps(event)) == event
    assert event["n"] == 2 and event["first"] == "x" and event["ok"] is True


@pytest.mark.parametrize("spec,message", [
    ({"type": "set"}, "missing 'field'"),
    ({"type": "set", "field": "x"}, "'expression': an expression must be text"),
    ({"type": "set", "field": "x", "expression": ""}, "'expression': an expression must be text"),
    ({"type": "set", "field": "x", "expression": "lower("}, "'expression': .*at character 7"),
    ({"type": "set", "field": "x", "expression": "nosuch(1)"}, "unknown function"),
    ({"type": "set", "field": "x", "expression": "lower(1, 2)"}, "'expression'"),
    ({"type": "set", "field": "x", "expression": "$limit + 1"}, "bindings exist only in queries"),
    ({"type": "set", "field": "x", "expression": 'match(a, "(")'},
     "regular expression '\\(' is not valid"),
    ({"type": "set", "field": "_time", "expression": "1"}, "reserved"),
    ({"type": "set", "field": "a..b", "expression": "1"}, "'field': invalid field name"),
    ({"type": "set", "field": "x", "expression": "1", "if_null": "explode"},
     "'if_null' must be one of skip, remove, set"),
    ({"type": "set", "fields": {}}, "'fields' must map field names to expressions"),
    ({"type": "set", "fields": {"a": "1"}, "field": "b", "expression": "2"}, "not both"),
    ({"type": "set", "fields": {"a": "1 +"}}, "'fields.a'"),
    ({"type": "set", "field": "x", "expression": "1", "feild": "y"}, "unknown option 'feild'"),
    ({"type": "set", "field": "x", "expression": "x" * 9000}, "longer than 8192 characters"),
])
def test_set_refuses_bad_options(spec, message):
    with pytest.raises(TransformError, match=r"step 1 \(set\): .*" + message):
        compile_steps([spec])


# -- filter and drop -------------------------------------------------------------------


def test_filter_keeps_what_is_true_and_drop_drops_what_is_true():
    keep = {"type": "filter", "expression": "status >= 400"}
    assert run(keep, {"status": 404}) == {"status": 404}
    assert run(keep, {"status": 200}) is None
    assert run(keep, {}) is None                                   # null is not true
    drop = {"type": "drop", "expression": 'level == "debug" or path:healthz'}
    assert run(drop, {"level": "debug"}) is None
    assert run(drop, {"level": "info", "path": "/healthz"}) is None
    assert run(drop, {"level": "info", "path": "/login"}) == {"level": "info", "path": "/login"}
    assert run(drop, {}) == {}


def test_filter_and_drop_keep_the_event_when_evaluation_fails():
    # A regular expression that comes from the event and does not compile.
    for kind in ("filter", "drop"):
        step = {"type": kind, "expression": "match(text, pattern)"}
        assert run(step, {"text": "abc", "pattern": "("}) == {"text": "abc", "pattern": "("}


@pytest.mark.parametrize("kind", ["filter", "drop"])
def test_filter_and_drop_refuse_bad_options(kind):
    for spec, message in (({"type": kind}, "'expression'"),
                          ({"type": kind, "expression": "a ==="}, "'expression'"),
                          ({"type": kind, "expression": "a", "x": 1}, "unknown option 'x'")):
        with pytest.raises(TransformError, match=r"step 1 \(%s\): .*%s" % (kind, message)):
            compile_steps([spec])


def test_when_runs_a_step_only_for_matching_events():
    step = {"type": "add_field", "field": "tier", "value": "prod",
            "when": 'account == "111122223333"'}
    assert run(step, {"account": "111122223333"}) == {"account": "111122223333", "tier": "prod"}
    assert run(step, {"account": "444455556666"}) == {"account": "444455556666"}
    assert run(step, {}) == {}
    lower = {"type": "lowercase", "fields": ["user"], "when": "isnull(keep_case)"}
    assert run(lower, {"user": "ALICE"}) == {"user": "alice"}
    assert run(lower, {"user": "ALICE", "keep_case": 1}) == {"user": "ALICE", "keep_case": 1}
    with pytest.raises(TransformError, match=r"step 1 \(add_field\): 'when'"):
        compile_steps([dict(step, when="account ==")])


# -- convert ---------------------------------------------------------------------------


@pytest.mark.parametrize("kind,value,expected", [
    ("int", "42", 42), ("int", " -7 ", -7), ("int", "42.9", 42), ("int", 42.9, 42),
    ("int", "0x1F", 31), ("int", True, 1), ("int", "1e3", 1000), ("int", "+5", 5),
    ("float", "1.5", 1.5), ("float", 3, 3.0), ("float", "-2e-3", -0.002), ("float", False, 0.0),
    ("number", "7", 7), ("number", "7.0", 7.0), ("number", "1e2", 100.0), ("number", 5, 5),
    ("bool", "true", True), ("bool", "No", False), ("bool", 1, True), ("bool", 0, False),
    ("bool", "ON", True), ("bool", " f ", False),
    ("string", 42, "42"), ("string", 1.5, "1.5"), ("string", True, "true"),
    ("string", {"b": 1, "a": [1, 2]}, '{"a":[1,2],"b":1}'), ("string", [1, "a"], '[1,"a"]'),
    ("timestamp", 1797760801, "2026-12-20T10:00:01.000Z"),
    ("timestamp", "2026-12-20T15:30:01.5+05:30", "2026-12-20T10:00:01.500Z"),
])
def test_convert(kind, value, expected):
    result = run({"type": "convert", "fields": {"v": kind}}, {"v": value})
    assert result == {"v": expected} and type(result["v"]) is type(expected)


@pytest.mark.parametrize("kind,value", [
    ("int", "abc"), ("int", ""), ("int", "1_000"), ("int", "nan"), ("int", "inf"),
    ("int", float("inf")), ("int", {"a": 1}), ("int", "9" * 30), ("int", 1e30),
    ("float", "1,5"), ("float", "NaN"), ("float", "-Infinity"), ("float", float("nan")),
    ("float", [1, "x"]), ("number", "ten"), ("number", float("inf")),
    ("bool", "maybe"), ("bool", 2), ("bool", ""), ("bool", {}),
    ("timestamp", "yesterday"), ("timestamp", True), ("timestamp", "2026-12-20"),
])
def test_convert_leaves_what_it_cannot_convert(kind, value):
    assert run({"type": "convert", "fields": {"v": kind}}, {"v": value}) == {"v": value} \
        or value != value                                            # NaN is never equal
    removed = run({"type": "convert", "fields": {"v": kind}, "on_error": "remove"}, {"v": value})
    assert removed == {}


def test_convert_lists_nested_fields_and_missing_values():
    step = {"type": "convert", "fields": {"http.status": "int", "ports": "int", "absent": "int",
                                          "none": "bool"}}
    assert run(step, {"http": {"status": "404"}, "ports": ["80", 443, "8080"], "none": None}) == {
        "http": {"status": 404}, "ports": [80, 443, 8080], "none": None}
    # One bad element leaves the whole list as it was.
    assert run(step, {"ports": ["80", "http"]}) == {"ports": ["80", "http"]}


@pytest.mark.parametrize("spec,message", [
    ({"type": "convert"}, "'fields' must map field names to types"),
    ({"type": "convert", "fields": ["a"]}, "'fields' must map field names to types"),
    ({"type": "convert", "fields": {"a": "integer"}}, "unknown type 'integer' for a"),
    ({"type": "convert", "fields": {"_id": "int"}}, "reserved"),
    ({"type": "convert", "fields": {"a": "int"}, "on_error": "raise"}, "'on_error' must be one"),
])
def test_convert_refuses_bad_options(spec, message):
    with pytest.raises(TransformError, match=r"step 1 \(convert\): .*" + message):
        compile_steps([spec])


# -- lowercase, uppercase, coalesce ----------------------------------------------------


def test_lowercase_and_uppercase():
    assert run({"type": "lowercase", "fields": ["user", "tags", "n", "absent", "o"]},
               {"user": "Alice@EXAMPLE.com", "tags": ["A", 1, "Bb"], "n": 5, "o": {"K": "V"}}) == {
        "user": "alice@example.com", "tags": ["a", 1, "bb"], "n": 5, "o": {"K": "V"}}
    assert run({"type": "uppercase", "fields": "method"}, {"method": "get"}) == {"method": "GET"}
    assert run({"type": "uppercase", "fields": ["a.b"]}, {"a": {"b": "straße"}}) == {
        "a": {"b": "STRASSE"}}
    for kind in ("lowercase", "uppercase"):
        with pytest.raises(TransformError, match=r"\(%s\): 'fields' must be a list" % kind):
            compile_steps([{"type": kind}])
        with pytest.raises(TransformError, match="unknown option 'field'"):
            compile_steps([{"type": kind, "fields": ["a"], "field": "a"}])


def test_coalesce_takes_the_first_field_with_a_value():
    step = {"type": "coalesce", "fields": ["actor.email", "actor.name", "user"], "target": "who"}
    assert run(step, {"actor": {"name": "alice"}, "user": "a"})["who"] == "alice"
    assert run(step, {"actor": {"email": "", "name": None}, "user": "bob"})["who"] == "bob"
    assert run(step, {"actor": {"email": [], "name": {}}}) == {"actor": {"email": [], "name": {}}}
    assert run(step, {"actor": {"email": 0}})["who"] == 0          # zero is a value
    assert run(step, {"actor": {"email": False}})["who"] is False
    with_default = dict(step, default="unknown")
    assert run(with_default, {})["who"] == "unknown"
    assert run(with_default, {"who": "already"})["who"] == "already"
    # The copy is independent of the source.
    event = run(step, {"actor": {"email": ["a", "b"]}})
    event["who"].append("c")
    assert event["actor"]["email"] == ["a", "b"]


@pytest.mark.parametrize("spec,message", [
    ({"type": "coalesce", "target": "x"}, "'fields' must be a list"),
    ({"type": "coalesce", "fields": ["a"]}, "missing 'target'"),
    ({"type": "coalesce", "fields": ["a"], "target": "_time"}, "reserved"),
    ({"type": "coalesce", "fields": ["a"], "target": "x", "default": {"a": 1}}, "'default'"),
])
def test_coalesce_refuses_bad_options(spec, message):
    with pytest.raises(TransformError, match=r"step 1 \(coalesce\): .*" + message):
        compile_steps([spec])


# -- flatten, truncate -----------------------------------------------------------------


def test_flatten_the_whole_event_or_one_field():
    event = {"a": {"b": {"c": 1}, "d": [1, {"e": 2}]}, "top": 2, "empty": {}, "a_top": "kept"}
    assert run({"type": "flatten"}, json.loads(json.dumps(event))) == {
        "top": 2, "empty": {}, "a_top": "kept", "a_b_c": 1, "a_d": [1, {"e": 2}]}
    assert run({"type": "flatten", "separator": "__", "depth": 1},
               {"a": {"b": {"c": 1}}}) == {"a__b": {"c": 1}}
    assert run({"type": "flatten", "field": "a"}, {"a": {"b": {"c": 1}, "d": 2}, "x": {"y": 1}}) \
        == {"a": {"b_c": 1, "d": 2}, "x": {"y": 1}}
    # A name that exists already wins over a flattened one.
    assert run({"type": "flatten"}, {"a": {"b": 1}, "a_b": "first"}) == {"a_b": "first"}
    for event in ({}, {"a": 1}, {"a": None}, {"a": []}):
        assert run({"type": "flatten"}, dict(event)) == event
        assert run({"type": "flatten", "field": "a"}, dict(event)) == event


@pytest.mark.parametrize("spec,message", [
    ({"type": "flatten", "separator": "."}, "may not contain a dot"),
    ({"type": "flatten", "separator": ""}, "'separator' must be text"),
    ({"type": "flatten", "depth": 0}, "'depth' must be at least 1"),
    ({"type": "flatten", "depth": "2"}, "'depth' must be a whole number"),
    ({"type": "flatten", "field": "_all"}, "reserved"),
])
def test_flatten_refuses_bad_options(spec, message):
    with pytest.raises(TransformError, match=r"step 1 \(flatten\): .*" + message):
        compile_steps([spec])


def test_truncate():
    step = {"type": "truncate", "fields": ["message", "nested.text", "absent", "n"],
            "max_chars": 10}
    event = {"message": "0123456789abcdef", "nested": {"text": "short"}, "n": 123456789012}
    assert run(step, event) == {"message": "0123456789", "nested": {"text": "short"},
                                "n": 123456789012}
    marked = {"type": "truncate", "fields": "*", "max_chars": 8, "suffix": "..."}
    assert run(marked, {"a": "0123456789", "b": {"c": ["0123456789", 5, {"d": "0123456789"}]},
                        "exact": "01234567"}) == {
        "a": "01234...", "b": {"c": ["01234...", 5, {"d": "01234..."}]}, "exact": "01234567"}
    assert run(marked, {"a": "日本語のテキストです"}) == {"a": "日本語のテ..."}


@pytest.mark.parametrize("spec,message", [
    ({"type": "truncate", "max_chars": 5}, "'fields' must be a list"),
    ({"type": "truncate", "fields": ["a"]}, "missing 'max_chars'"),
    ({"type": "truncate", "fields": ["a"], "max_chars": 0}, "'max_chars' must be at least 1"),
    ({"type": "truncate", "fields": ["a"], "max_chars": 2.5}, "'max_chars' must be a whole"),
    ({"type": "truncate", "fields": ["a"], "max_chars": True}, "'max_chars' must be a whole"),
    ({"type": "truncate", "fields": ["a"], "max_chars": 3, "suffix": "..."}, "shorter than"),
])
def test_truncate_refuses_bad_options(spec, message):
    with pytest.raises(TransformError, match=r"step 1 \(truncate\): .*" + message):
        compile_steps([spec])


# -- sample ----------------------------------------------------------------------------


def test_sample_keeps_about_the_asked_fraction():
    steps = compile_steps([{"type": "sample", "rate": 0.25, "seed": 7}])
    kept = sum(apply_steps(steps, {"n": n}, METADATA) is not None for n in range(20000))
    assert 4600 < kept < 5400
    everything = compile_steps([{"type": "sample", "rate": 1}])
    assert all(apply_steps(everything, {"n": n}, METADATA) for n in range(100))
    # The same seed gives the same choices.
    first = compile_steps([{"type": "sample", "rate": 0.5, "seed": 1}])
    second = compile_steps([{"type": "sample", "rate": 0.5, "seed": 1}])
    assert [apply_steps(first, {}, METADATA) is None for _ in range(50)] == \
        [apply_steps(second, {}, METADATA) is None for _ in range(50)]


def test_sample_by_key_keeps_or_drops_a_key_as_a_whole():
    steps = compile_steps([{"type": "sample", "rate": 0.3, "key": "session.id"}])
    decisions = {}
    for n in range(3000):
        session = "s%d" % (n % 300,)
        kept = apply_steps(steps, {"session": {"id": session}, "n": n}, METADATA) is not None
        assert decisions.setdefault(session, kept) == kept
    assert 60 < sum(decisions.values()) < 120          # about 30% of 300 sessions
    # Another step instance makes the same decisions: it depends only on the key.
    again = compile_steps([{"type": "sample", "rate": 0.3, "key": "session.id"}])
    for session, kept in decisions.items():
        assert (apply_steps(again, {"session": {"id": session}}, METADATA) is not None) == kept
    # Events without the key are sampled at random, never raised on.
    for event in ({}, {"session": None}, {"session": {"id": None}}, {"session": {"id": [1]}}):
        apply_steps(steps, event, METADATA)


def test_sample_always_keeps_what_keep_when_matches():
    steps = compile_steps([{"type": "sample", "rate": 0.01, "seed": 3,
                            "keep_when": "status >= 500"}])
    errors = [apply_steps(steps, {"status": 500, "n": n}, METADATA) for n in range(200)]
    assert all(event is not None for event in errors)
    ok = sum(apply_steps(steps, {"status": 200}, METADATA) is not None for _ in range(2000))
    assert ok < 80


@pytest.mark.parametrize("spec,message", [
    ({"type": "sample"}, "missing 'rate'"),
    ({"type": "sample", "rate": 0}, "'rate' must be above 0"),
    ({"type": "sample", "rate": 1.5}, "'rate' must be at most 1"),
    ({"type": "sample", "rate": -0.1}, "'rate' must be at least 0"),
    ({"type": "sample", "rate": "half"}, "'rate' must be a number"),
    ({"type": "sample", "rate": 0.5, "key": "a..b"}, "'key': invalid field name"),
    ({"type": "sample", "rate": 0.5, "seed": "x"}, "'seed' must be a whole number"),
    ({"type": "sample", "rate": 0.5, "keep_when": "("}, "'keep_when'"),
])
def test_sample_refuses_bad_options(spec, message):
    with pytest.raises(TransformError, match=r"step 1 \(sample\): .*" + message):
        compile_steps([spec])


# -- dedupe ----------------------------------------------------------------------------


def at(second, **fields):
    """An event whose time is 2026-12-20 10:00:00 UTC plus `second` seconds."""
    fields["_time"] = "2026-12-20T10:%02d:%02d.000Z" % (second // 60, second % 60)
    return fields


def test_dedupe_drops_the_same_key_within_the_window():
    steps = compile_steps([{"type": "dedupe", "fields": ["user", "action"], "window_seconds": 60}])

    def keep(event):
        return apply_steps(steps, event, METADATA) is not None

    assert keep(at(0, user="alice", action="login"))
    assert not keep(at(10, user="alice", action="login"))        # same key, 10 s later
    assert keep(at(10, user="alice", action="logout"))           # another key
    assert keep(at(10, user="bob", action="login"))
    assert not keep(at(59, user="alice", action="login"))        # still inside the window
    assert keep(at(60, user="alice", action="login"))            # the window has passed
    assert not keep(at(100, user="alice", action="login"))       # measured from the kept one
    assert keep(at(121, user="alice", action="login"))


def test_dedupe_out_of_order_events_and_missing_keys():
    steps = compile_steps([{"type": "dedupe", "fields": ["id"], "window_seconds": 30}])
    assert apply_steps(steps, at(100, id="a"), METADATA) is not None
    assert apply_steps(steps, at(80, id="a"), METADATA) is None      # 20 s earlier: duplicate
    assert apply_steps(steps, at(60, id="a"), METADATA) is not None  # 40 s earlier: not one
    # Events with no key field at all are never duplicates of each other.
    for _ in range(3):
        assert apply_steps(steps, at(100), METADATA) is not None
        assert apply_steps(steps, at(100, id=None), METADATA) is not None
    # Values of different types and shapes are different keys; none raises.
    for value in (1, "1", 1.0, True, [1], {"a": 1}, "", "\ud800"):
        apply_steps(steps, at(200, id=value), METADATA)
    assert apply_steps(steps, at(200, id=[1]), METADATA) is None
    assert apply_steps(steps, at(200, id={"a": 1}), METADATA) is None


def test_dedupe_memory_is_bounded():
    compiled = compile_steps([{"type": "dedupe", "fields": ["id"], "window_seconds": 3600,
                               "max_keys": 100}])
    for n in range(5000):
        assert apply_steps(compiled, at(0, id=n), METADATA) is not None
    assert len(compiled[0].seen) == 100
    # The 100 most recent keys are remembered, older ones were forgotten.
    assert apply_steps(compiled, at(1, id=4999), METADATA) is None
    assert apply_steps(compiled, at(1, id=0), METADATA) is not None
    assert len(compiled[0].seen) == 100
    assert all(len(key) == 16 for key in compiled[0].seen)     # digests, not the values


def test_dedupe_uses_another_time_field_or_the_clock():
    steps = compile_steps([{"type": "dedupe", "fields": ["id"], "window_seconds": 5,
                            "time_field": "ts"}])
    assert apply_steps(steps, {"id": 1, "ts": 1797760801}, METADATA) is not None
    assert apply_steps(steps, {"id": 1, "ts": 1797760803}, METADATA) is None
    assert apply_steps(steps, {"id": 1, "ts": "2026-12-20T10:00:07Z"}, METADATA) is not None
    # No usable time: the wall clock is used, so an immediate repeat is a duplicate.
    clock = compile_steps([{"type": "dedupe", "fields": ["id"], "window_seconds": 60}])
    assert apply_steps(clock, {"id": 1, "_time": "garbage"}, METADATA) is not None
    assert apply_steps(clock, {"id": 1}, METADATA) is None


@pytest.mark.parametrize("spec,message", [
    ({"type": "dedupe", "window_seconds": 5}, "'fields' must be a list"),
    ({"type": "dedupe", "fields": ["a"]}, "missing 'window_seconds'"),
    ({"type": "dedupe", "fields": ["a"], "window_seconds": 0}, "'window_seconds' must be at least"),
    ({"type": "dedupe", "fields": ["a"], "window_seconds": "1m"}, "'window_seconds' must be a"),
    ({"type": "dedupe", "fields": ["a"], "window_seconds": 5, "max_keys": 0}, "'max_keys' must"),
    ({"type": "dedupe", "fields": ["a"], "window_seconds": 5, "max_keys": 10 ** 9}, "'max_keys'"),
])
def test_dedupe_refuses_bad_options(spec, message):
    with pytest.raises(TransformError, match=r"step 1 \(dedupe\): .*" + message):
        compile_steps([spec])
