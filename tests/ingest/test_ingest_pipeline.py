import gzip
import json
import re
from datetime import datetime, timedelta, timezone

import pytest

from trailgrep.core import all_values, event_id, to_rfc3339
from trailgrep.ingest.formats import FormatError
from trailgrep.ingest.pipeline import (
    CompiledRule,
    IndexRule,
    ObjectError,
    ObjectStats,
    compile_rule,
    process_object,
)
from trailgrep.ingest.transforms import TransformError
from trailgrep.objstore import LocalStore, ObjectInfo
from test_ingest_support import (
    cloudtrail_file,
    jsonl,
    put_object,
    sample_event,
    use_source,
    use_stub_source,
)

NOW = datetime(2026, 12, 24, 8, 30, 15, 250000, tzinfo=timezone.utc)
RFC3339_MS = re.compile(r"^\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}\.\d{3}Z$")
RESERVED = {"_time", "_type", "_id", "_file", "_ingest_time", "_all"}


def rule(**fields):
    values = dict(id="r1", name="Test rule", index="main", source_type="test:ingest")
    values.update(fields)
    return IndexRule(**values)


def process(tmp_path, data, key="logs/a.json", stats=None, **rule_fields):
    """Store `data` under `key` and return the events the rule makes of it."""
    info = put_object(tmp_path, key, data)
    return list(process_object(LocalStore(str(tmp_path)), info, rule(**rule_fields), NOW, stats))


# -- reserved fields -------------------------------------------------------------------


def test_every_reserved_field_is_set_as_the_spec_says(tmp_path, monkeypatch):
    use_source(monkeypatch, timestamp_paths=("eventTime",), default_format="cloudtrail",
               normalize=lambda event: {"event": {"action": event["eventName"]},
                                        "source": {"ip": event["sourceIPAddress"]}})
    records = [sample_event(number) for number in range(5)]
    key = "AWSLogs/111122223333/CloudTrail/us-east-1/2026/12/20/a.json.gz"
    events = process(tmp_path, cloudtrail_file(records), key)

    assert len(events) == 5
    for ordinal, (event, record) in enumerate(zip(events, records)):
        assert RESERVED <= set(event)
        assert event["_time"] == "2026-12-20T10:00:%02d.000Z" % ordinal
        assert event["_type"] == "test:ingest"
        assert event["_id"] == event_id(key, ordinal)
        assert re.match(r"^[0-9a-f]{16}$", event["_id"])
        assert event["_file"] == key
        assert event["_ingest_time"] == "2026-12-24T08:30:15.250Z"
        assert event["ecs"] == {"event": {"action": record["eventName"]},
                                "source": {"ip": record["sourceIPAddress"]}}
        # The source fields are untouched.
        for name, value in record.items():
            assert event[name] == value
        assert set(event) == set(record) | RESERVED | {"ecs"}
    assert len({event["_id"] for event in events}) == 5
    json.dumps(events)  # what goes to the engine must be plain JSON


def test_all_holds_every_leaf_except_the_bookkeeping_fields(tmp_path, monkeypatch):
    use_source(monkeypatch, timestamp_paths=("eventTime",),
               normalize=lambda event: {"user": {"name": "normalised-name"}})
    record = {"eventTime": "2026-12-20T10:00:01Z", "user": "alice", "count": 3, "ok": True,
              "nested": {"list": ["x", {"deep": 1.5}], "empty": None},
              "long": "k" * 450}
    event = process(tmp_path, jsonl([record]))[0]
    everything = event["_all"]
    without_all = {name: value for name, value in event.items() if name != "_all"}
    assert everything == all_values(without_all)
    for leaf in ("alice", "3", "true", "x", "1.5", "2026-12-20T10:00:01Z", "test:ingest",
                 "normalised-name", "k" * 450, "k" * 200, "k" * 50):
        assert leaf in everything
    # The value of 450 bytes is too long for a value column: its path is listed.
    assert event["_long"] == ["long"] and "long" not in everything
    # `_time`, `_id`, `_file` and `_ingest_time` are not searchable as bare terms.
    for name in ("_time", "_id", "_file", "_ingest_time"):
        assert event[name] not in everything
    assert all(isinstance(entry, str) for entry in everything)


def test_source_keys_starting_with_underscore_are_renamed(tmp_path, monkeypatch):
    use_source(monkeypatch, timestamp_paths=("src_time",))
    record = {"_time": "2026-12-20T10:00:01Z", "_id": "source-id", "_raw": "raw text",
              "_all": "source all", "_type": "source type", "plain": 1, "nested": {"_keep": 2}}
    event = process(tmp_path, jsonl([record]))[0]
    assert event["src_time"] == "2026-12-20T10:00:01Z"
    assert event["src_id"] == "source-id"
    assert event["src_raw"] == "raw text"
    assert event["src_all"] == "source all"
    assert event["src_type"] == "source type"
    assert event["nested"] == {"_keep": 2}  # only top-level names can collide
    assert event["_time"] == "2026-12-20T10:00:01.000Z"
    assert event["_id"] == event_id("logs/a.json", 0)
    assert event["_type"] == "test:ingest"
    assert isinstance(event["_all"], list) and "source all" in event["_all"]
    assert [name for name in event if name.startswith("_")] == [
        "_time", "_type", "_id", "_file", "_ingest_time", "_all"]


def test_ids_are_stable_across_reads_and_differ_between_objects(tmp_path):
    data = jsonl([sample_event(number) for number in range(20)])
    first = process(tmp_path, data, "logs/a.json")
    again = process(tmp_path, data, "logs/a.json")
    other = process(tmp_path, data, "logs/b.json")
    assert [e["_id"] for e in first] == [e["_id"] for e in again]
    assert len({e["_id"] for e in first}) == 20
    assert not {e["_id"] for e in first} & {e["_id"] for e in other}


def test_ingest_time_defaults_to_the_current_time(tmp_path):
    info = put_object(tmp_path, "a.json", jsonl([{"a": 1}]))
    before = datetime.now(timezone.utc) - timedelta(seconds=1)
    event = list(process_object(LocalStore(str(tmp_path)), info, rule()))[0]
    assert RFC3339_MS.match(event["_ingest_time"])
    assert to_rfc3339(before) <= event["_ingest_time"] <= to_rfc3339(datetime.now(timezone.utc))


# -- event time ------------------------------------------------------------------------


def test_time_comes_from_the_source_timestamp_paths_in_order(tmp_path, monkeypatch):
    use_source(monkeypatch, timestamp_paths=("time.created", "ts"))
    events = process(tmp_path, jsonl([
        {"time": {"created": "2026-12-20T10:00:01.123456Z"}, "ts": 1},
        {"time": {"created": "bad"}, "ts": 1797760802500},
        {"ts": "Sun, 20 Dec 2026 10:00:03 GMT"},
    ]))
    assert [e["_time"] for e in events] == ["2026-12-20T10:00:01.123Z", "2026-12-20T10:00:02.500Z",
                                            "2026-12-20T10:00:03.000Z"]


def test_time_falls_back_to_the_previous_event_then_to_the_object(tmp_path, monkeypatch):
    use_source(monkeypatch, timestamp_paths=("ts",))
    info = put_object(tmp_path, "a.json", jsonl([
        {"n": 0},                                  # nothing before it: the object's time
        {"n": 1, "ts": "2026-12-20T10:00:01Z"},
        {"n": 2},                                  # the previous event's time
        {"n": 3, "ts": "not a time"},              # the previous event's time again
        {"n": 4, "ts": "2026-12-20T10:00:09Z"},
        {"n": 5},
    ]))
    modified = datetime(2026, 12, 19, 23, 59, 58, 987000, tzinfo=timezone.utc)
    info = ObjectInfo(info.key, info.size, info.etag, modified)
    stats = ObjectStats()
    events = list(process_object(LocalStore(str(tmp_path)), info, rule(), NOW, stats))
    assert [e["_time"] for e in events] == [
        "2026-12-19T23:59:58.987Z",
        "2026-12-20T10:00:01.000Z",
        "2026-12-20T10:00:01.000Z",
        "2026-12-20T10:00:01.000Z",
        "2026-12-20T10:00:09.000Z",
        "2026-12-20T10:00:09.000Z",
    ]
    assert stats.time_fallbacks == 4
    assert all(RFC3339_MS.match(e["_time"]) for e in events)


def test_extract_timestamp_step_wins_over_the_source_paths(tmp_path, monkeypatch):
    use_source(monkeypatch, timestamp_paths=("source_time",))
    steps = [{"type": "extract_timestamp", "fields": ["message"], "regex": r"at=(\d+)"}]
    events = process(tmp_path, jsonl([
        {"message": "login at=1797760801", "source_time": "2026-01-01T00:00:00Z"},
        {"message": "no time here", "source_time": "2026-01-01T00:00:00Z"},
    ]), steps=steps)
    assert [e["_time"] for e in events] == ["2026-12-20T10:00:01.000Z", "2026-01-01T00:00:00.000Z"]


def test_text_lines_get_their_time_from_a_regex(tmp_path):
    data = (b"2026-12-20T10:00:01Z sshd accepted\n"
            b"continuation line without a time\n"
            b"2026-12-20T10:00:05Z sshd closed\n")
    steps = [{"type": "extract_timestamp", "fields": ["message"], "regex": r"^(\S+)"}]
    events = process(tmp_path, data, "app.log", format="text", steps=steps)
    assert [e["message"] for e in events] == ["2026-12-20T10:00:01Z sshd accepted",
                                              "continuation line without a time",
                                              "2026-12-20T10:00:05Z sshd closed"]
    assert [e["_time"] for e in events] == ["2026-12-20T10:00:01.000Z", "2026-12-20T10:00:01.000Z",
                                            "2026-12-20T10:00:05.000Z"]


# -- rules -----------------------------------------------------------------------------


def test_a_rule_takes_its_defaults_from_the_source_type(tmp_path, monkeypatch):
    use_source(monkeypatch, default_format="cloudtrail", default_compression="gzip",
               key_regex=r"/CloudTrail/.*\.json\.gz$", timestamp_paths=("eventTime",),
               normalize=lambda event: {"event": {"action": event["eventName"]}})
    plan = compile_rule(rule(prefix="AWSLogs/"))
    assert isinstance(plan, CompiledRule) and compile_rule(plan) is plan
    assert (plan.format, plan.compression) == ("cloudtrail", "gzip")
    assert plan.matches("AWSLogs/111122223333/CloudTrail/us-east-1/a.json.gz")
    assert not plan.matches("AWSLogs/111122223333/CloudTrail-Digest/us-east-1/a.json.gz")
    assert not plan.matches("other/111122223333/CloudTrail/us-east-1/a.json.gz")
    assert len(plan.steps) == 1  # normalize

    # What the rule says wins over the source type.
    own = compile_rule(rule(prefix="x/", key_regex=r"\.log$", format="jsonl", compression="none",
                            steps=[]))
    assert (own.format, own.compression, own.steps) == ("jsonl", "none", [])
    assert own.matches("x/app.log") and not own.matches("x/app.json")
    assert compile_rule(rule(key_regex="")).matches("anything/at/all")


def test_steps_none_normalises_and_an_empty_list_does_not(tmp_path, monkeypatch):
    use_source(monkeypatch, normalize=lambda event: {"user": {"name": event["user"]}})
    data = jsonl([{"user": "alice"}])
    assert process(tmp_path, data)[0]["ecs"] == {"user": {"name": "alice"}}
    assert "ecs" not in process(tmp_path, data, steps=[])[0]
    listed = process(tmp_path, data, steps=[{"type": "add_field", "field": "env", "value": "prod"},
                                            {"type": "normalize"}])[0]
    assert listed["env"] == "prod" and listed["ecs"] == {"user": {"name": "alice"}}
    assert "prod" in listed["_all"] and "alice" in listed["_all"]


def test_an_unknown_source_type_reads_anything_and_adds_nothing(tmp_path):
    plan = compile_rule(rule(source_type="nobody:knows-this"))
    assert (plan.format, plan.compression) == ("auto", "auto")
    assert (plan.steps, plan.extract_time) == ([], None)
    assert plan.matches("any/key")
    events = process(tmp_path, gzip.compress(jsonl([{"a": 1}, {"a": 2}])),
                     source_type="nobody:knows-this")
    assert [e["a"] for e in events] == [1, 2]
    assert {e["_type"] for e in events} == {"nobody:knows-this"}
    assert "ecs" not in events[0]


def test_the_registry_is_used_for_real_source_types(tmp_path):
    """`custom:json` ships with Trailgrep; skip if the sources package does not have it yet."""
    from trailgrep.sources import get_source
    source = get_source("custom:json")
    if source is None or not source.timestamp_paths:
        pytest.skip("custom:json is not registered")
    record = {source.timestamp_paths[0]: "2026-12-20T10:00:01Z", "message": "hello"}
    event = process(tmp_path, jsonl([record]), source_type="custom:json")[0]
    assert event["_time"] == "2026-12-20T10:00:01.000Z" and event["_type"] == "custom:json"


def test_a_wrong_rule_fails_when_compiled(monkeypatch):
    with pytest.raises(FormatError, match="unknown format"):
        compile_rule(rule(format="xml"))
    with pytest.raises(FormatError, match="unknown compression"):
        compile_rule(rule(compression="rar"))
    with pytest.raises(TransformError, match="step 1"):
        compile_rule(rule(steps=[{"type": "nope"}]))
    with pytest.raises(re.error):
        compile_rule(rule(key_regex="(unclosed"))


# -- steps inside the pipeline ---------------------------------------------------------


def test_steps_run_before_the_reserved_fields_are_added(tmp_path):
    steps = [
        {"type": "parse_json_fields", "fields": ["message"]},
        {"type": "unroll_array", "field": "message.items"},
        {"type": "rename", "fields": {"message.items": "item"}},
        {"type": "add_metadata", "field": "meta"},
        {"type": "extract_timestamp", "fields": ["item.at"]},
        {"type": "drop_fields", "fields": ["message"]},
    ]
    data = jsonl([
        {"message": json.dumps({"items": [{"at": "2026-12-20T10:00:01Z", "n": 1},
                                          {"at": "2026-12-20T10:00:02Z", "n": 2}]})},
        {"message": json.dumps({"items": [{"at": "2026-12-20T10:00:03Z", "n": 3}]})},
    ])
    stats = ObjectStats()
    events = process(tmp_path, data, "in/batch.json", stats, steps=steps)
    assert [e["item"]["n"] for e in events] == [1, 2, 3]
    assert [e["_time"] for e in events] == ["2026-12-20T10:00:01.000Z", "2026-12-20T10:00:02.000Z",
                                            "2026-12-20T10:00:03.000Z"]
    # Fanned-out events get their own ids, numbered in the order they are yielded.
    assert [e["_id"] for e in events] == [event_id("in/batch.json", n) for n in range(3)]
    assert events[0]["meta"] == {"rule_id": "r1", "rule": "Test rule", "index": "main",
                                 "key": "in/batch.json"}
    assert all("message" not in e for e in events)
    assert "Test rule" in events[0]["_all"]
    assert (stats.events, stats.bad_records, stats.step_errors) == (3, 0, 0)


def test_long_lists_the_paths_of_long_values_and_their_parents(tmp_path):
    record = {"short": "k" * 254, "at_limit": "k" * 255, "wide": "\u00e9" * 128,
              "narrow": "\u00e9" * 127, "n": 12345,
              "request": {"policy": {"document": "p" * 300}, "tags": ["a", "t" * 256]},
              "dotted.key": "d" * 255}
    event = process(tmp_path, jsonl([record]))[0]
    assert event["_long"] == ["at_limit", "dotted", "dotted.key", "request", "request.policy",
                              "request.policy.document", "request.tags", "wide"]
    plain = process(tmp_path, jsonl([{"a": "x" * 254, "b": {"c": 1}}]), "logs/b.json")[0]
    assert "_long" not in plain


def test_a_step_can_drop_events(tmp_path):
    steps = [{"type": "python", "function": lambda e: None if e["level"] == "debug" else e}]
    data = jsonl([{"level": "info", "n": 0}, {"level": "debug", "n": 1}, {"level": "warn", "n": 2}])
    events = process(tmp_path, data, steps=steps, trusted=True)
    assert [e["n"] for e in events] == [0, 2]
    assert [e["_id"] for e in events] == [event_id("logs/a.json", 0), event_id("logs/a.json", 1)]


def test_a_python_step_only_runs_for_a_trusted_rule(tmp_path):
    steps = [{"type": "python", "function": lambda e: e}]
    with pytest.raises(TransformError) as caught:
        process(tmp_path, jsonl([{"n": 0}]), steps=steps)
    assert "allow_python" in str(caught.value)
    assert rule().trusted is False


def test_a_failing_step_keeps_the_event_and_is_counted(tmp_path, monkeypatch):
    def normalize(event):
        return {"user": {"name": event["user"]["name"]}}  # raises when `user` is not an object

    use_source(monkeypatch, normalize=normalize)
    stats = ObjectStats()
    events = process(tmp_path, jsonl([{"user": {"name": "alice"}}, {"user": "bob"},
                                      {"user": {"name": "carol"}}]), stats=stats)
    assert [e.get("ecs") for e in events] == [{"user": {"name": "alice"}}, None,
                                              {"user": {"name": "carol"}}]
    assert events[1]["user"] == "bob" and RESERVED <= set(events[1])
    assert stats.step_errors == 1 and "TypeError" in stats.error


# -- bad input -------------------------------------------------------------------------


def test_bad_lines_are_counted_and_never_fatal(tmp_path):
    data = b'{"n": 0}\nnot json\n{"n": 1}\n[1, 2]\n{"n": 2\n{"n": 3}\n'
    stats = ObjectStats()
    events = process(tmp_path, data, stats=stats, format="jsonl")
    assert [e["n"] for e in events] == [0, 1, 3]
    assert (stats.events, stats.bad_records, stats.raw_bytes) == (3, 3, len(data))
    assert stats.error is None
    # Bad lines do not use up ids.
    assert [e["_id"] for e in events] == [event_id("logs/a.json", n) for n in range(3)]


def test_a_damaged_object_yields_what_it_can_then_raises(tmp_path):
    whole = gzip.compress(jsonl([sample_event(number) for number in range(400)]), compresslevel=1)
    info = put_object(tmp_path, "logs/cut.json.gz", whole[:len(whole) // 2])
    stats = ObjectStats()
    events = []
    with pytest.raises(ObjectError, match="logs/cut.json.gz"):
        for event in process_object(LocalStore(str(tmp_path)), info, rule(), NOW, stats):
            events.append(event)
    assert 0 < len(events) < 400
    assert [e["sequence"] for e in events] == list(range(len(events)))
    assert stats.events == len(events) and "EOFError" in stats.error


def test_a_missing_object_raises_object_error(tmp_path):
    info = ObjectInfo("logs/gone.json", 10, "etag", NOW)
    with pytest.raises(ObjectError, match="cannot open logs/gone.json"):
        list(process_object(LocalStore(str(tmp_path)), info, rule()))


def test_a_missing_optional_package_raises_object_error(tmp_path):
    try:
        import pyarrow  # noqa: F401
    except ImportError:
        info = put_object(tmp_path, "data/part-0.parquet", b"PAR1 not really parquet PAR1")
        with pytest.raises(ObjectError, match="pyarrow"):
            list(process_object(LocalStore(str(tmp_path)), info, rule()))
    else:
        pytest.skip("pyarrow is installed")


def test_an_abandoned_read_closes_the_object(tmp_path):
    info = put_object(tmp_path, "a.json", jsonl([{"n": number} for number in range(10)]))
    opened = []

    class Watching(LocalStore):
        def open(self, key):
            opened.append(LocalStore.open(self, key))
            return opened[-1]

    events = process_object(Watching(str(tmp_path)), info, rule())
    assert next(events)["n"] == 0
    assert not opened[0].closed
    events.close()
    assert opened[0].closed


def test_csv_and_empty_objects(tmp_path, monkeypatch):
    use_source(monkeypatch, timestamp_paths=("time",))
    events = process(tmp_path, b"time,user,action\n2026-12-20T10:00:01Z,alice,login\n",
                     "exports/a.csv", format="csv")
    assert len(events) == 1
    assert (events[0]["user"], events[0]["action"]) == ("alice", "login")
    assert events[0]["_time"] == "2026-12-20T10:00:01.000Z"
    # With `auto` the `.csv` in the key decides.
    assert process(tmp_path, b"time,n\n1797760801,7\n", "exports/b.csv.gz",
                   format="auto")[0]["n"] == "7"
    assert process(tmp_path, b"", "exports/empty.json") == []


# -- source hooks ----------------------------------------------------------------------


def split_flow_line(line):
    """`start account action bytes`; the header line and comments give no event."""
    if line.startswith("#") or line.startswith("start "):
        return None
    start, account, action, size = line.split()
    return {"start": int(start), "account": account, "action": action, "bytes": int(size)}


def test_a_source_parse_line_hook_makes_the_events_of_a_text_object(tmp_path, monkeypatch):
    use_stub_source(monkeypatch, default_format="text", parse_line=split_flow_line,
                    timestamp_paths=("start",),
                    normalize=lambda event: {"event": {"action": event["action"].lower()}})
    data = (b"start account action bytes\n"
            b"1797768000 111122223333 ACCEPT 840\n"
            b"# rotated\n"
            b"not a flow line\n"
            b"1797768060 111122223333 REJECT 60\n")
    stats = ObjectStats()
    events = process(tmp_path, data, "flow/a.log", stats, source_type="test:stub")
    assert [(event["start"], event["action"], event["bytes"]) for event in events] == [
        (1797768000, "ACCEPT", 840), (1797768060, "REJECT", 60)]
    # The header and the comment are no events; the line that does not parse is counted.
    assert (stats.events, stats.bad_records, stats.time_fallbacks) == (2, 1, 0)
    assert [event["_time"] for event in events] == [
        to_rfc3339(datetime.fromtimestamp(1797768000, timezone.utc)),
        to_rfc3339(datetime.fromtimestamp(1797768060, timezone.utc))]
    assert [event["_id"] for event in events] == [event_id("flow/a.log", 0),
                                                  event_id("flow/a.log", 1)]
    assert events[1]["ecs"] == {"event": {"action": "reject"}}
    assert "message" not in events[0] and "ACCEPT" in events[0]["_all"]
    # The hook is for text: the same source reading JSON lines is left alone.
    again = process(tmp_path, jsonl([{"start": 1797768000, "action": "ACCEPT"}]), "flow/b.json",
                    source_type="test:stub", format="jsonl")
    assert [event["action"] for event in again] == ["ACCEPT"]


def test_a_source_unwrap_hook_emits_the_elements_as_events(tmp_path, monkeypatch):
    use_stub_source(monkeypatch, default_format="json_concat", unwrap=("records", "value"),
                    timestamp_paths=("time",))
    records = [{"time": "2026-12-20T10:00:%02dZ" % number, "operationName": "op-%d" % number}
               for number in range(5)]
    data = (json.dumps({"records": records[:3]}) + json.dumps({"value": records[3:4], "n": 1})
            + json.dumps(records[4])).encode("utf-8")
    stats = ObjectStats()
    events = process(tmp_path, data, "azure/a.json", stats, source_type="test:stub")
    assert [event["operationName"] for event in events] == ["op-%d" % n for n in range(5)]
    assert [event["_time"] for event in events] == [
        "2026-12-20T10:00:%02d.000Z" % number for number in range(5)]
    assert [event["_id"] for event in events] == [event_id("azure/a.json", n) for n in range(5)]
    assert all("records" not in event and "value" not in event for event in events)
    assert (stats.events, stats.bad_records) == (5, 0)
    # Line-delimited and gzipped, with the rule choosing the format.
    lines = gzip.compress(jsonl([{"records": records[:2]}, {"records": records[2:]}]))
    events = process(tmp_path, lines, "azure/b.json.gz", source_type="test:stub", format="jsonl")
    assert [event["operationName"] for event in events] == ["op-%d" % n for n in range(5)]


def test_a_line_parser_is_made_anew_for_every_object(tmp_path, monkeypatch):
    class Headered(object):
        """Reads `#fields a b` once, then makes a record of each line with those names."""

        made = 0

        def __init__(self):
            type(self).made += 1
            self.names = None

        def __call__(self, line):
            if line.startswith("#fields "):
                self.names = line.split()[1:]
                return None
            return dict(zip(self.names, line.split()))  # raises without a header

    use_stub_source(monkeypatch, default_format="text", line_parser=Headered,
                    parse_line=lambda line: {"no": "header"})
    first = process(tmp_path, b"#fields user action\nalice login\n", "t/a.log",
                    source_type="test:stub")
    second = process(tmp_path, b"#fields host port\nweb-1 443\n", "t/b.log",
                     source_type="test:stub")
    assert [(e["user"], e["action"]) for e in first] == [("alice", "login")]
    assert [(e["host"], e["port"]) for e in second] == [("web-1", "443")]
    assert Headered.made == 2
    # A file without its header: the lines are counted as bad, not read with the last
    # file's names.
    stats = ObjectStats()
    assert process(tmp_path, b"bob logout\n", "t/c.log", stats, source_type="test:stub") == []
    assert stats.bad_records == 1


def test_a_line_inside_a_json_record_is_parsed_and_keeps_the_other_fields(tmp_path, monkeypatch):
    def parse(line):
        if line.startswith("#"):
            return None
        user, action = line.split()  # raises on anything else
        return {"user": user, "action": action}

    use_stub_source(monkeypatch, default_format="json_concat", unwrap=("logEvents",),
                    parse_line=parse)
    data = json.dumps({"logGroup": "/app/audit", "logEvents": [
        {"id": "1", "message": "alice login"},
        {"id": "2", "message": "free text that is not an audit line"},
        {"id": "3", "message": "# comment"},
        {"id": "4", "n": 7}]}).encode("utf-8")
    stats = ObjectStats()
    events = process(tmp_path, data, "cw/a.json", stats, source_type="test:stub")
    assert [e["id"] for e in events] == ["1", "2", "3", "4"]
    assert (events[0]["user"], events[0]["action"]) == ("alice", "login")
    assert "message" not in events[0]
    assert events[1]["message"] == "free text that is not an audit line"
    assert events[2]["message"] == "# comment" and events[3]["n"] == 7
    assert stats.bad_records == 0
    # A record that is only a line the parser skips gives no event.
    lines = process(tmp_path, jsonl([{"message": "# rotated"}, {"message": "bob logout"}]),
                    "cw/b.json", source_type="test:stub", format="jsonl")
    assert [(e["user"], e["action"]) for e in lines] == [("bob", "logout")]


def test_source_types_without_the_hook_fields_still_work(tmp_path, monkeypatch):
    source = use_source(monkeypatch, default_format="text")
    assert not hasattr(source, "parse_line") or source.parse_line is None
    plan = compile_rule(rule())
    assert plan.parse_line is None and plan.unwrap == ()
    events = process(tmp_path, b"one\ntwo\n", "app/a.log")
    assert [event["message"] for event in events] == ["one", "two"]
    wrapped = process(tmp_path, jsonl([{"records": [{"a": 1}]}]), "app/b.json", format="jsonl")
    assert wrapped[0]["records"] == [{"a": 1}]
    use_stub_source(monkeypatch, unwrap="records")
    assert compile_rule(rule(source_type="test:stub")).unwrap == ("records",)
