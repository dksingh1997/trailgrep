"""`preview_steps`: what each step did to each sample event."""

import copy
import json

import pytest

from trailgrep.enrich.tables import LookupTableStore
from trailgrep.ingest import transforms
from trailgrep.ingest.transforms import TransformError, preview_steps

pytest.importorskip("trailgrep.query.parser")
pytest.importorskip("trailgrep.query.expr")

METADATA = {"rule_id": "r1", "rule": "Test rule", "index": "main", "key": "logs/a.json.gz"}


# -- preview ---------------------------------------------------------------------------


def test_preview_reports_added_removed_and_changed_fields_per_step():
    steps = [
        {"type": "parse_kv", "field": "message", "remove_source": True},
        {"type": "convert", "fields": {"status": "int"}},
        {"type": "set", "field": "severity", "expression": 'if(status >= 500, "high", "low")'},
        {"type": "rename", "fields": {"user": "actor.name"}},
    ]
    sample = {"message": "user=alice status=503", "host": "web-1"}
    report = preview_steps(steps, [sample])
    assert len(report) == 1
    entry = report[0]
    assert entry["input"] == sample and entry["dropped"] is False
    assert entry["output"] == [{"host": "web-1", "status": 503, "severity": "high",
                                "actor": {"name": "alice"}}]
    assert [(step["step"], step["type"], step["events_in"], step["events_out"])
            for step in entry["steps"]] == [
        (1, "parse_kv", 1, 1), (2, "convert", 1, 1), (3, "set", 1, 1), (4, "rename", 1, 1)]
    assert entry["steps"][0]["changes"] == [{
        "event": 0, "added": {"user": "alice", "status": "503"},
        "removed": {"message": "user=alice status=503"}, "changed": {}}]
    assert entry["steps"][1]["changes"] == [{
        "event": 0, "added": {}, "removed": {},
        "changed": {"status": {"from": "503", "to": 503}}}]
    assert entry["steps"][2]["changes"][0]["added"] == {"severity": "high"}
    assert entry["steps"][3]["changes"] == [{
        "event": 0, "added": {"actor.name": "alice"}, "removed": {"user": "alice"},
        "changed": {}}]
    json.dumps(report)                                   # the report is plain JSON


def test_preview_reports_a_drop_and_lists_later_steps_without_changes():
    steps = [{"type": "drop", "expression": 'level == "debug"'},
             {"type": "add_field", "field": "seen", "value": True}]
    report = preview_steps(steps, [{"level": "debug"}, {"level": "info"}])
    dropped, kept = report
    assert dropped["dropped"] is True and dropped["output"] == []
    assert dropped["steps"][0] == {"step": 1, "type": "drop", "events_in": 1, "events_out": 0,
                                   "changes": [{"event": 0, "dropped": True}]}
    assert dropped["steps"][1] == {"step": 2, "type": "add_field", "events_in": 0,
                                   "events_out": 0, "changes": []}
    assert kept["dropped"] is False and kept["output"] == [{"level": "info", "seen": True}]
    assert kept["steps"][0]["changes"] == [{"event": 0, "added": {}, "removed": {}, "changed": {}}]


def test_preview_reports_a_fan_out_and_follows_every_child():
    steps = [{"type": "unroll_array", "field": "Records"},
             {"type": "set", "field": "double", "expression": "Records.n * 2"},
             {"type": "filter", "expression": "double > 2"}]
    report = preview_steps(steps, [{"owner": "111122223333", "Records": [{"n": 1}, {"n": 2}]}])
    entry = report[0]
    fan = entry["steps"][0]
    assert (fan["events_in"], fan["events_out"]) == (1, 2)
    assert fan["changes"] == [{"event": 0, "fanned_out": 2, "children": [
        {"added": {"Records.n": 1}, "removed": {"Records": [{"n": 1}, {"n": 2}]}, "changed": {}},
        {"added": {"Records.n": 2}, "removed": {"Records": [{"n": 1}, {"n": 2}]}, "changed": {}}]}]
    assert [change["added"] for change in entry["steps"][1]["changes"]] == [
        {"double": 2}, {"double": 4}]
    assert [change.get("dropped", False) for change in entry["steps"][2]["changes"]] == [
        True, False]
    assert entry["steps"][2]["events_out"] == 1
    assert entry["output"] == [{"owner": "111122223333", "Records": {"n": 2}, "double": 4}]
    assert entry["dropped"] is False


def test_preview_reports_a_step_that_raised_and_goes_on():
    def explode(event):
        raise RuntimeError("boom")

    steps = [{"type": "python", "function": explode},
             {"type": "add_field", "field": "after", "value": 1}]
    entry = preview_steps(steps, [{"a": 1}], allow_python=True)[0]
    assert entry["steps"][0]["changes"] == [{"event": 0, "error": "RuntimeError: boom"}]
    assert entry["steps"][0]["events_out"] == 1
    assert entry["output"] == [{"a": 1, "after": 1}]


def test_preview_marks_a_step_with_nothing_to_do_as_skipped():
    entry = preview_steps([{"type": "normalize"}, {"type": "add_field", "field": "a", "value": 1}],
                          [{"x": 1}])[0]
    assert entry["steps"][0] == {"step": 1, "type": "normalize", "events_in": 1, "events_out": 1,
                                 "changes": [], "skipped": True}
    assert entry["output"] == [{"x": 1, "a": 1}]


def test_preview_never_changes_the_samples_it_was_given():
    samples = [{"message": "a=1", "nested": {"list": [1, {"deep": "x"}]}},
               {"Records": [{"n": 1}, {"n": 2}]}]
    before = copy.deepcopy(samples)
    steps = [{"type": "parse_kv", "field": "message", "remove_source": True},
             {"type": "redact", "fields": ["nested"]},
             {"type": "unroll_array", "field": "Records"},
             {"type": "script", "source": "del nested\nx = 1"}]
    report = preview_steps(steps, samples)
    assert samples == before
    assert report[0]["input"] == before[0] and report[0]["input"] is not samples[0]
    # The values in the report are copies too: changing the output leaves `input` alone.
    report[0]["output"][0]["x"] = "changed"
    assert "x" not in report[0]["input"]


def test_preview_shows_the_type_change_of_an_equal_value():
    entry = preview_steps([{"type": "convert", "fields": {"n": "float", "flag": "int"}}],
                          [{"n": 1, "flag": True}])[0]
    assert entry["steps"][0]["changes"][0]["changed"] == {
        "n": {"from": 1, "to": 1.0}, "flag": {"from": True, "to": 1}}
    assert type(entry["steps"][0]["changes"][0]["changed"]["n"]["to"]) is float


def test_preview_renames_reserved_names_the_way_ingest_does():
    entry = preview_steps([{"type": "add_field", "field": "a", "value": 1}],
                          [{"_private": 1, "ok": 2}])[0]
    assert entry["input"] == {"_private": 1, "ok": 2}
    assert "_private" not in entry["output"][0] and entry["output"][0]["ok"] == 2


def test_preview_uses_the_metadata_it_is_given():
    steps = [{"type": "add_metadata", "include": ["index", "key"]}]
    assert preview_steps(steps, [{}])[0]["output"] == [
        {"metadata": {"index": "preview", "key": "preview/sample.json"}}]
    assert preview_steps(steps, [{}], metadata=METADATA)[0]["output"] == [
        {"metadata": {"index": "main", "key": "logs/a.json.gz"}}]


def test_preview_limits_and_argument_errors():
    steps = [{"type": "add_field", "field": "a", "value": 1}]
    assert len(preview_steps(steps, [{"n": n} for n in range(250)])) == 100
    assert preview_steps(steps, []) == []
    assert preview_steps([], [{"a": 1}]) == [
        {"input": {"a": 1}, "output": [{"a": 1}], "dropped": False, "steps": []}]
    for samples in ({"a": 1}, "text", None, 5):
        with pytest.raises(TransformError, match="sample events must be a list"):
            preview_steps(steps, samples)
    with pytest.raises(TransformError, match="a sample event must be an object, not list"):
        preview_steps(steps, [[1, 2]])
    with pytest.raises(TransformError, match=r"step 1 \(set\): 'expression'"):
        preview_steps([{"type": "set", "field": "a", "expression": "("}], [{}])
    with pytest.raises(TransformError, match=r"step 1 \(python\): python steps run arbitrary"):
        preview_steps([{"type": "python", "function": "os:getcwd"}], [{}])


def test_preview_takes_the_same_table_options_as_compile_steps(tmp_path):
    store = LookupTableStore(tmp_path / "tables")
    store.put("users", b"user,team\nalice,payments\n")
    steps = [{"type": "lookup", "table": "users", "field": "user", "target": "dir"}]
    entry = preview_steps(steps, [{"user": "alice"}], tables=store)[0]
    assert entry["steps"][0]["changes"][0]["added"] == {"dir.team": "payments"}
    path = tmp_path / "users.csv"
    path.write_bytes(b"user,team\nalice,payments\n")
    by_path = [{"type": "lookup", "path": str(path), "field": "user", "target": "dir"}]
    assert preview_steps(by_path, [{"user": "alice"}])[0]["output"][0]["dir"] == {
        "team": "payments"}
    with pytest.raises(TransformError, match="reading a file by path is not allowed here"):
        preview_steps(by_path, [{"user": "alice"}], allow_files=False)


# -- events nested deeper than Python can walk -----------------------------------------


def _deep(levels):
    root = {}
    node = root
    for _ in range(levels):
        node["a"] = {}
        node = node["a"]
    node["leaf"] = "Alice@Example.com"
    return root


@pytest.mark.parametrize("spec", [
    {"type": "flatten"},
    {"type": "redact", "patterns": ["email"]},
    {"type": "redact", "fields": ["a"], "mode": "hmac", "key": "0123456789abcdef"},
    {"type": "hash", "fields": ["a"]},
    {"type": "lowercase", "fields": ["a"]},
    {"type": "truncate", "fields": ["a"], "max_chars": 3},
    {"type": "convert", "fields": {"a": "string"}},
    {"type": "coalesce", "fields": ["absent", "a"], "target": "t"},
    {"type": "dedupe", "fields": ["a"], "window_seconds": 60},
    {"type": "rename", "fields": {"a": "b"}},
    {"type": "parse_json_fields", "fields": ["*"]},
    {"type": "set", "field": "x", "expression": "tostring(a)"},
    {"type": "set", "field": "x", "expression": "1", "when": "tostring(a) = 1"},
    {"type": "script", "source": "x = a\ny = tostring(a)\ndel a"},
    {"type": "unroll_array", "field": "a"},
    {"type": "add_metadata"},
])
def test_no_step_raises_on_an_event_nested_thousands_deep(spec):
    # json.loads refuses such text, so it takes a caller building the event in code to
    # get one this deep; the steps must still not bring the pipeline down.
    steps = transforms.compile_steps([spec])
    out = transforms.apply_steps(steps, _deep(5000), METADATA)
    assert out is None or isinstance(out, (dict, list))


def test_json_text_nested_too_deep_to_parse_is_left_as_text():
    text = "[" * 100000 + "]" * 100000
    for spec in ({"type": "parse_json_fields", "fields": ["m"]},
                 {"type": "parse_json_fields", "fields": ["*"]}):
        steps = transforms.compile_steps([spec])
        assert transforms.apply_steps(steps, {"m": text}, METADATA) == {"m": text}


def test_preview_says_so_when_a_sample_is_nested_too_deep():
    with pytest.raises(TransformError, match="nested too deeply to preview"):
        preview_steps([{"type": "flatten"}], [_deep(5000)])
    # A sample of ordinary depth is fine.
    assert preview_steps([{"type": "flatten"}], [_deep(20)])[0]["dropped"] is False


def test_the_module_lists_what_it_exports():
    for name in ("compile_steps", "apply_steps", "preview_steps", "TransformError", "split_path",
                 "get_path", "set_path", "pop_path", "parse_timestamp", "make_time_extractor",
                 "TIME_FIELD", "STEP_TYPES", "Step", "load_lookup_table"):
        assert hasattr(transforms, name), name
