"""Kinesis client and source against a fake stream that speaks the JSON protocol."""

import gzip
import json

import pytest
from fakes_aws import (
    KEYS,
    STREAM,
    T0,
    Clock,
    FakeKinesis,
    Sleeps,
    expired_iterator,
    throughput_exceeded,
)

from trailgrep.aws.http import Response, TransportError
from trailgrep.aws.jsonapi import AwsApiError
from trailgrep.aws.kinesis import (
    AggregatedRecordError,
    KinesisClient,
    KinesisSource,
    decode_record,
)
from trailgrep.streams.state import MemoryStreamState, SqliteStreamState

def make(state=None, shards=("shardId-000000000000",), **options):
    clock = Clock()
    service = FakeKinesis(clock)
    for shard_id in shards:
        service.add_shard(shard_id)
    client = KinesisClient(region="us-east-1", credentials=KEYS, transport=service,
                           sleep=Sleeps(), clock=clock, rand=lambda: 1.0,
                           environ={"HOME": "/nonexistent"})
    state = MemoryStreamState() if state is None else state
    source = KinesisSource(client, STREAM, state, clock=clock, **options)
    return source, service, clock, state


def drain(source, clock, commit=True, rounds=20):
    """Poll until quiet. Returns the events, in the order they were read."""
    events = []
    for _ in range(rounds):
        batches = source.poll()
        for batch in batches:
            events.extend(batch.events)
            if commit:
                source.commit(batch.positions)
        clock.now += 1.0
    return events


S0, S1, S2, S3 = ["shardId-00000000000%d" % n for n in range(4)]


# -- client --------------------------------------------------------------------------------


def test_list_shards_follows_next_token_without_repeating_the_stream_name():
    source, service, _, _ = make(shards=(S0, S1, S2))
    service.page_size = 2
    shards = source.client.list_shards(STREAM)
    assert [shard["ShardId"] for shard in shards] == [S0, S1, S2]
    assert service.calls == [("ListShards", {"StreamName": STREAM}),
                             ("ListShards", {"NextToken": "2"})]


def test_shard_iterator_and_get_records_decode_base64():
    source, service, _, _ = make()
    first = service.put(S0, {"n": 1})
    service.put(S0, b"\x00\xffbinary")
    client = source.client
    iterator = client.get_shard_iterator(STREAM, S0, "TRIM_HORIZON")
    assert service.calls[-1] == ("GetShardIterator", {
        "StreamName": STREAM, "ShardId": S0, "ShardIteratorType": "TRIM_HORIZON"})
    reply = client.get_records(iterator, limit=1)
    assert [record["Data"] for record in reply["Records"]] == [b'{"n": 1}']
    assert reply["MillisBehindLatest"] == 1000
    after = client.get_shard_iterator(STREAM, S0, "AFTER_SEQUENCE_NUMBER", sequence_number=first)
    assert service.calls[-1][1]["StartingSequenceNumber"] == first
    assert client.get_records(after)["Records"][0]["Data"] == b"\x00\xffbinary"
    client.get_shard_iterator(STREAM, S0, "AT_TIMESTAMP", timestamp=T0)
    assert service.calls[-1][1] == {"StreamName": STREAM, "ShardId": S0,
                                    "ShardIteratorType": "AT_TIMESTAMP", "Timestamp": T0}
    service.failures["GetRecords"] = [Response(400, {}, json.dumps({
        "__type": "ResourceNotFoundException", "message": "Stream trailgrep-logs not found"}).encode())]
    with pytest.raises(AwsApiError, match="ResourceNotFoundException"):
        client.get_records(iterator)


# -- record decoding -----------------------------------------------------------------------


def cloudwatch_payload(messages, message_type="DATA_MESSAGE"):
    return gzip.compress(json.dumps({
        "messageType": message_type, "owner": "111122223333",
        "logGroup": "/aws/eks/prod/cluster", "logStream": "kube-apiserver-audit-1a2b",
        "subscriptionFilters": ["trailgrep"],
        "logEvents": [{"id": "3650%d" % n, "timestamp": 1798113600000 + n, "message": m}
                      for n, m in enumerate(messages)]}).encode())


def test_cloudwatch_logs_subscription_payload_becomes_one_event_per_log_event():
    events = decode_record(cloudwatch_payload([
        '{"kind":"Event","verb":"delete","user":{"username":"alice"}}',
        "2 111122223333 eni-0a1b2c3d 198.51.100.7 203.0.113.9 443 49152 6 10 840 ACCEPT OK",
        '{"timestamp": "2026-12-24T12:00:00Z", "msg": "has its own timestamp"}']))
    envelope = {"logGroup": "/aws/eks/prod/cluster", "logStream": "kube-apiserver-audit-1a2b",
                "owner": "111122223333"}
    assert events[0] == {"kind": "Event", "verb": "delete", "user": {"username": "alice"},
                         "timestamp": 1798113600000,
                         "cloudwatch": dict(envelope, id="36500", timestamp=1798113600000)}
    assert events[1]["message"].startswith("2 111122223333 eni-0a1b2c3d")
    assert events[1]["cloudwatch"]["id"] == "36501"
    assert events[2]["timestamp"] == "2026-12-24T12:00:00Z"  # the log line's own value wins
    assert events[2]["cloudwatch"]["timestamp"] == 1798113600002
    assert decode_record(cloudwatch_payload([], "CONTROL_MESSAGE")) == []


def test_plain_records_json_lines_arrays_and_text():
    assert decode_record(b'{"a": 1}') == [{"a": 1}]
    assert decode_record(b'{"a": 1}\n{"a": 2}\n\n') == [{"a": 1}, {"a": 2}]
    assert decode_record(b'[{"a": 1}, "text", 7]') == [{"a": 1}, {"message": "text"},
                                                        {"message": "7"}]
    assert decode_record(gzip.compress(b'{"a": 1}\n{"a": 2}')) == [{"a": 1}, {"a": 2}]
    assert decode_record(b"<134>Dec 24 12:00:00 fw01 drop\nsecond line") == [
        {"message": "<134>Dec 24 12:00:00 fw01 drop"}, {"message": "second line"}]
    assert decode_record(b'{"broken": ') == [{"message": '{"broken":'}]
    assert decode_record(b"") == [] and decode_record(b"  \n") == []


def test_kpl_aggregated_records_are_refused_with_a_clear_message():
    aggregated = b"\xf3\x89\x9a\xc2" + b"\x0a\x03key\x1a\x08" + b"x" * 8 + b"0" * 16
    with pytest.raises(AggregatedRecordError, match="does not de-aggregate"):
        decode_record(aggregated)


# -- the source ----------------------------------------------------------------------------


def test_reads_from_the_oldest_record_and_resumes_after_the_committed_position():
    source, service, clock, state = make()
    for n in range(5):
        service.put(S0, {"n": n})
    assert [event["n"] for event in drain(source, clock)] == [0, 1, 2, 3, 4]
    last = service.shards[S0]["records"][-1][0]
    assert state.get("kinesis/trailgrep-logs/" + S0) == last
    service.put(S0, {"n": 5})
    # A new process with the same state continues after the committed record.
    restarted = KinesisSource(source.client, STREAM, state, clock=clock)
    assert [event["n"] for event in drain(restarted, clock)] == [5]
    opened = [payload for action, payload in service.calls if action == "GetShardIterator"]
    assert opened[-1]["ShardIteratorType"] == "AFTER_SEQUENCE_NUMBER"
    assert opened[-1]["StartingSequenceNumber"] == last


def test_records_read_but_not_committed_are_read_again_after_a_restart():
    source, service, clock, state = make(limit=2)
    for n in range(5):
        service.put(S0, {"n": n})
    first = source.poll()
    source.commit(first[0].positions)  # records 0 and 1 are stored
    clock.now += 1
    uncommitted = source.poll()        # records 2 and 3 are read, then the process dies
    assert [event["n"] for event in uncommitted[0].events] == [2, 3]
    restarted = KinesisSource(source.client, STREAM, state, clock=clock)
    assert [event["n"] for event in drain(restarted, clock)] == [2, 3, 4]


def test_latest_start_is_pinned_to_a_time_and_survives_a_restart():
    source, service, clock, state = make(start="LATEST", shards=(S0, S1))
    service.put(S0, {"old": True}, arrived=T0 - 60)
    service.shards[S1]["closed"] = True
    assert drain(source, clock, rounds=2) == []
    assert state.get("kinesis/trailgrep-logs/" + S0) == "AT_TIMESTAMP:%r" % T0
    assert state.get("kinesis/trailgrep-logs/" + S1) == "SHARD_END"  # closed before we started
    service.put(S0, {"new": True})
    # Restart before anything was committed: still only the new record, not the backlog.
    restarted = KinesisSource(source.client, STREAM, state, start="LATEST", clock=clock)
    assert drain(restarted, clock) == [{"new": True}]


def test_split_children_are_read_only_after_the_parent_is_finished():
    source, service, clock, state = make(limit=2)
    for n in range(3):
        service.put(S0, {"shard": 0, "n": n})
    service.split(S0, S1, S2)
    service.put(S1, {"shard": 1, "n": 0})
    service.put(S2, {"shard": 2, "n": 0})
    first = source.poll()
    assert [event["n"] for batch in first for event in batch.events] == [0, 1]
    assert all(event["shard"] == 0 for batch in first for event in batch.events)
    clock.now += 1
    events = drain(source, clock)
    assert [event["shard"] for event in events] == [0, 1, 2]
    assert state.get("kinesis/trailgrep-logs/" + S0) == "SHARD_END"
    # After a restart the finished parent is not read again; the children continue.
    service.put(S2, {"shard": 2, "n": 1})
    restarted = KinesisSource(source.client, STREAM, state, clock=clock)
    assert drain(restarted, clock) == [{"shard": 2, "n": 1}]
    assert not any(payload.get("ShardId") == S0 for action, payload in service.calls[-6:]
                   if action == "GetShardIterator")


def test_merge_child_waits_for_both_parents():
    source, service, clock, state = make(shards=(S0, S1), limit=1)
    service.put(S0, {"shard": 0, "n": 0})
    service.put(S1, {"shard": 1, "n": 0})
    service.put(S1, {"shard": 1, "n": 1})
    service.put(S1, {"shard": 1, "n": 2})
    service.merge(S0, S1, S2)
    service.put(S2, {"shard": 2, "n": 0})
    events = drain(source, clock)
    shards = [event["shard"] for event in events]
    assert sorted(shards) == [0, 1, 1, 1, 2]
    assert shards[-1] == 2  # the child came last, after the slower parent ended


def test_a_child_whose_parent_aged_out_is_read_at_once():
    source, service, clock, _ = make(shards=())
    service.add_shard(S1, parents=["shardId-000000000099"])  # the parent is no longer listed
    service.put(S1, {"n": 1})
    assert drain(source, clock) == [{"n": 1}]


def test_throughput_exceeded_backs_off_per_shard_and_recovers():
    source, service, clock, _ = make(shards=(S0, S1), idle_seconds=1.0)
    service.put(S0, {"shard": 0})
    service.put(S1, {"shard": 1})
    service.failures["GetRecords"] = [throughput_exceeded()]
    batches = source.poll()
    # Shard 0 was throttled; shard 1 was still read in the same round.
    assert [event for batch in batches for event in batch.events] == [{"shard": 1}]
    assert source._shards[S0].backoff == 1.0
    gets = lambda: len([c for c in service.calls if c[0] == "GetRecords"])  # noqa: E731
    before = gets()
    clock.now += 0.5
    source.poll()
    assert gets() == before  # neither shard is due yet
    clock.now += 0.6
    service.failures["GetRecords"] = [throughput_exceeded(), Response(503, {}, b"")]
    source.poll()  # shard 0 throttled again, shard 1 gets a 503
    assert source._shards[S0].backoff == 2.0 and source._shards[S1].backoff == 1.0
    clock.now += 2.1
    assert [event for batch in source.poll() for event in batch.events] == [{"shard": 0}]
    assert source._shards[S0].backoff == 0.0
    for _ in range(8):
        service.failures["GetRecords"] = [throughput_exceeded()]
        clock.now += 60
        source.poll()
    assert source._shards[S0].backoff == 30.0  # capped


def test_expired_iterator_and_timeouts_reopen_from_the_last_position():
    source, service, clock, _ = make(limit=2)
    for n in range(4):
        service.put(S0, {"n": n})
    assert [event["n"] for batch in source.poll() for event in batch.events] == [0, 1]
    clock.now += 1
    service.failures["GetRecords"] = [expired_iterator()]
    assert source.poll() == []
    assert [event["n"] for batch in source.poll() for event in batch.events] == [2, 3]
    opened = [payload for action, payload in service.calls if action == "GetShardIterator"]
    assert opened[-1]["ShardIteratorType"] == "AFTER_SEQUENCE_NUMBER"
    assert opened[-1]["StartingSequenceNumber"] == service.shards[S0]["records"][1][0]
    service.failures["GetRecords"] = [TransportError("POST https://kinesis.us-east-1."
                                                     "amazonaws.com/ failed: timed out")]
    clock.now += 1
    assert source.poll() == [] and source._shards[S0].backoff == 1.0
    service.failures["GetRecords"] = [Response(400, {}, json.dumps({
        "__type": "AccessDeniedException", "message": "not authorized"}).encode())]
    clock.now += 5
    with pytest.raises(AwsApiError, match="AccessDeniedException"):
        source.poll()


def test_kpl_records_stop_the_source_by_default_or_are_counted_when_told_to_skip():
    aggregated = b"\xf3\x89\x9a\xc2" + b"\x0a\x03key" + b"0" * 16
    source, service, clock, state = make()
    service.put(S0, {"n": 0})
    service.put(S0, aggregated)
    service.put(S0, {"n": 2})
    with pytest.raises(AggregatedRecordError):
        source.poll()
    with pytest.raises(AggregatedRecordError):
        source.poll()  # it does not advance past the record
    assert state.get("kinesis/trailgrep-logs/" + S0) is None
    skipping = KinesisSource(source.client, STREAM, state, on_aggregated="skip", clock=clock)
    assert [event["n"] for event in drain(skipping, clock)] == [0, 2]
    assert skipping.skipped_aggregated == 1


def test_corrupt_gzip_records_are_counted_and_do_not_block_the_shard(caplog):
    source, service, clock, _ = make()
    service.put(S0, gzip.compress(b'{"n": 0}')[:-6])
    service.put(S0, {"n": 1})
    assert drain(source, clock) == [{"n": 1}]
    assert source.undecodable == 1 and "skipped" in caplog.text


def test_checkpoints_are_durable_in_sqlite(tmp_path):
    path = str(tmp_path / "state" / "streams.sqlite")
    source, service, clock, state = make(state=SqliteStreamState(path))
    service.put(S0, {"n": 0})
    assert drain(source, clock) == [{"n": 0}]
    state.close()
    reopened = SqliteStreamState(path)
    assert dict(reopened.items("kinesis/")) == {
        "kinesis/trailgrep-logs/_started": "1",
        "kinesis/trailgrep-logs/" + S0: service.shards[S0]["records"][0][0]}
    service.put(S0, {"n": 1})
    restarted = KinesisSource(source.client, STREAM, reopened, clock=clock)
    assert drain(restarted, clock) == [{"n": 1}]


def test_bad_options_are_refused():
    with pytest.raises(ValueError, match="TRIM_HORIZON or LATEST"):
        make(start="EARLIEST")
    with pytest.raises(ValueError, match="error or skip"):
        make(on_aggregated="ignore")


def test_a_failing_shard_does_not_drop_what_other_shards_already_returned():
    first, second = "shardId-000000000000", "shardId-000000000001"
    source, service, clock, state = make(shards=(first, second))
    service.put(first, {"n": 0})
    service.put(second, b"\xf3\x89\x9a\xc2" + b"\x0a\x03key" + b"0" * 16)  # KPL-aggregated
    batches = source.poll()  # the first shard's batch is handed over, not lost
    assert [batch.events for batch in batches] == [[{"n": 0}]]
    source.commit(batches[0].positions)
    with pytest.raises(AggregatedRecordError):
        source.poll()  # the second shard's failure is reported now
    service.put(first, {"n": 1})
    clock.now += 5
    batches = source.poll()
    assert [batch.events for batch in batches] == [[{"n": 1}]]  # no gap and no repeat
    with pytest.raises(AggregatedRecordError):
        source.poll()
    assert state.get("kinesis/trailgrep-logs/" + second) is None  # that shard never advanced
