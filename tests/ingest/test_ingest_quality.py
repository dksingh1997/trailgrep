"""What the pipeline counts about events that are indexed and still wrong: a fallback
time, a normalisation that found nothing, a JSON document wrapped as text."""

import copy
import gzip
import json

import pytest

from trailgrep.engine.fake import FakeEngine
from trailgrep.ingest import IndexRule, IngestRunner, MemoryFileState, ObjectStats, process_object
from trailgrep.ingest.pipeline import (EXAMPLE_FIELDS, WRAPPED_CONFIRMED, compile_rule,
                                       safe_fields)
from trailgrep.objstore import LocalStore
from trailgrep.sources import get_source, list_sources, source_records

OKTA = get_source("okta:system").samples[0]
KEY = "in/events.ndjson.gz"


def rule(source_type, **fields):
    values = dict(id="r1", name="Rule", index="events", source_type=source_type, prefix="in/",
                  format="jsonl", compression="gzip", key_regex="")
    values.update(fields)
    return IndexRule(**values)


def read(tmp_path, source_type, records, **fields):
    """Run records through the pipeline as one object. Returns `(events, stats)`."""
    store = LocalStore(str(tmp_path))
    store.put(KEY, gzip.compress("\n".join(json.dumps(item) for item in records).encode("utf-8")))
    info = next(iter(store.list(KEY)))
    stats = ObjectStats()
    events = list(process_object(store, info, rule(source_type, **fields), stats=stats))
    return events, stats


def okta(number, **changes):
    record = copy.deepcopy(OKTA)
    record["uuid"] = "uuid-%d" % number
    record.update(changes)
    return record


def test_good_records_count_nothing(tmp_path):
    events, stats = read(tmp_path, "okta:system", [okta(number) for number in range(5)])
    assert stats.quality() == (5, 0, 0, 0) and stats.examples() == {}
    assert all(event["ecs"]["event"]["provider"] == "okta" for event in events)


def test_an_event_without_a_readable_time_is_counted_with_its_field_names(tmp_path):
    late = okta(3)
    del late["published"]
    events, stats = read(tmp_path, "okta:system", [okta(1), okta(2), late])
    assert stats.quality() == (3, 1, 0, 0)
    assert events[2]["_time"] == events[1]["_time"]          # the event before it
    fields = stats.examples()["time_fallbacks"]
    assert fields == sorted(fields) and len(fields) == EXAMPLE_FIELDS
    assert set(fields) < set(late) and "published" not in fields


def test_a_record_the_normalisation_finds_nothing_in_is_counted(tmp_path):
    # Not an Okta record. The normalisation still writes what is true of every Okta
    # event, so "empty" is the `ecs` of an empty record, not only a missing `ecs`.
    other = {"published": "2026-12-20T11:00:00Z", "level": "info", "msg": "started"}
    events, stats = read(tmp_path, "okta:system", [okta(1), other])
    assert events[1]["ecs"] == get_source("okta:system").normalize({})
    assert stats.quality() == (2, 0, 1, 0)
    assert stats.examples() == {"empty_ecs": ["level", "msg", "published"]}
    # A rule that does not normalize expects no `ecs`.
    _, plain = read(tmp_path, "okta:system", [okta(1), other],
                    steps=[{"type": "add_field", "field": "env", "value": "prod"}])
    assert plain.quality() == (2, 0, 0, 0)


@pytest.mark.parametrize("field", ["log", "message", "event"])
def test_a_document_wrapped_as_text_is_counted_as_wrapped_not_as_empty(tmp_path, field):
    wrapped = {field: json.dumps(okta(2)) + "\n", "stream": "stdout",
               "published": "2026-12-20T11:00:00Z"}
    _, stats = read(tmp_path, "okta:system", [okta(1), wrapped])
    assert stats.quality() == (2, 0, 0, 1)
    assert stats.examples() == {"wrapped_json": [field]}


def test_text_that_is_not_a_json_object_is_not_wrapped(tmp_path):
    records = [{"timestamp": "2026-12-20T11:00:00Z", "message": text} for text in (
        "user alice logged in", "{not json}", "[1, 2, 3]", "{}", '"{}"', " {", "", "{")]
    records.append({"timestamp": "2026-12-20T11:00:00Z", "message": {"already": "an object"}})
    records.append({"timestamp": "2026-12-20T11:00:00Z", "note": '{"a": 1}'})   # another field
    _, stats = read(tmp_path, "custom:json", records)
    assert stats.quality() == (len(records), 0, 0, 0)


def test_a_json_source_without_a_normalisation_is_checked_for_wrapping(tmp_path):
    records = [{"timestamp": "2026-12-20T11:00:00Z", "log": '{"user": "alice", "n": %d}' % n}
               for n in range(3)]
    _, stats = read(tmp_path, "custom:json", records)
    assert stats.quality() == (3, 0, 0, 3) and stats.examples() == {"wrapped_json": ["log"]}
    # A step that parses the field makes the event right, and it is not counted.
    events, parsed = read(tmp_path, "custom:json", records,
                          steps=[{"type": "parse_json_fields", "fields": ["log"]}])
    assert parsed.quality() == (3, 0, 0, 0) and events[0]["log"] == {"user": "alice", "n": 0}


def test_a_text_source_is_not_checked_for_wrapping(tmp_path):
    plan = compile_rule(rule("custom:text"))
    assert plan.reads_json is False and plan.expects_ecs is False
    lines = [{"message": '{"user": "alice"}'}]
    _, stats = read(tmp_path, "custom:text", lines)
    assert stats.wrapped_json == 0


def test_a_feed_that_is_wrapped_throughout_is_counted_without_parsing_all_of_it(tmp_path):
    good = '{"user": "alice"}'
    records = [{"timestamp": "2026-12-20T11:00:00Z", "log": good}] * WRAPPED_CONFIRMED
    # After that many the shape decides: this one looks like an object and is not one.
    records = records + [{"timestamp": "2026-12-20T11:00:00Z", "log": "{later}"}]
    _, stats = read(tmp_path, "custom:json", records)
    assert stats.wrapped_json == WRAPPED_CONFIRMED + 1


def test_safe_fields_are_names_only_and_only_plain_ones():
    names = ["user", "@timestamp", "actor.id", "x-request-id", "ecs", "_time",
             "bob@example.com", "has space", "a" * 25, "AKIAIOSFODNN7EXAMPLE-key-0001-0002",
             "caf\u00e9", "1st", 7, None, ""]
    assert safe_fields(names) == ["@timestamp", "actor.id", "user", "x-request-id"]
    assert safe_fields(["f%02d" % n for n in range(20)]) == ["f%02d" % n for n in range(6)]
    assert safe_fields(None) == [] and safe_fields(()) == []


def test_every_shipped_sample_is_read_as_right(tmp_path):
    """No source type's own sample may count as wrong: that would be a warning on a
    connection that works. Timestamps aside, which `custom:text` has none of."""
    wrong = []
    for source in list_sources():
        samples = [item for item in source.samples or [] if isinstance(item, dict)]
        assert samples, source.id
        _, stats = read(tmp_path / source.id.replace(":", "_"), source.id, samples)
        assert stats.events >= 1, source.id
        if stats.empty_ecs or stats.wrapped_json or (
                stats.time_fallbacks and source.id != "custom:text"):
            wrong.append((source.id, stats.quality(), stats.examples()))
        if source.normalize is not None:
            # What "found nothing" is compared with never raises and is never a sample.
            nothing = source.normalize({})
            for record in source_records(source, copy.deepcopy(samples)):
                assert source.normalize(record) not in ({}, None, nothing), source.id
    assert wrong == []


def test_the_result_of_an_object_carries_the_counts_of_what_it_read_this_time(tmp_path):
    store = LocalStore(str(tmp_path))
    late = okta(3)
    del late["published"]
    other = {"published": "2026-12-20T11:00:00Z", "level": "info"}
    wrapped = {"log": json.dumps(okta(5)), "published": "2026-12-20T11:00:00Z"}
    records = [okta(1), late, other, wrapped, okta(6), other]
    store.put(KEY, gzip.compress("\n".join(json.dumps(item) for item in records).encode("utf-8")))
    seen = []
    runner = IngestRunner(store, FakeEngine(), [rule("okta:system")], MemoryFileState())
    runner.on_object = seen.append
    runner.run_once()
    result = seen[0]
    assert (result.checked, result.time_fallbacks, result.empty_ecs, result.wrapped_json) == (
        6, 1, 2, 1)
    assert result.examples["empty_ecs"] == ["level", "published"]
    assert result.examples["wrapped_json"] == ["log"]
    assert result.examples["time_fallbacks"][:2] == ["actor", "authenticationContext"]

    # A resumed object counts only what this call read: the first four were sent before.
    from trailgrep.ingest.runner import ingest_object
    info = next(iter(store.list(KEY)))
    again = ingest_object(store, FakeEngine(), rule("okta:system"), info, skip=4)
    assert (again.checked, again.time_fallbacks, again.empty_ecs, again.wrapped_json) == (
        2, 0, 1, 0)
