"""The Kafka consumer against fake brokers behind fake sockets. No network."""

import base64
import json
from datetime import datetime, timezone
from urllib.parse import parse_qs, urlsplit

import pytest
from fakes_kafka import FakeCluster, encode_batch, i32

from trailgrep.aws.sigv4 import Credentials, presign_url
from trailgrep.streams.kafka import KafkaSource, parse_bootstrap
from trailgrep.streams.kafka_conn import KafkaConnectionError, KafkaError
from trailgrep.streams.kafka_records import CorruptBatchError, UnsupportedCodecError
from trailgrep.streams.kafka_sasl import KafkaSecurity, SaslError
from trailgrep.streams.state import MemoryStreamState

BOOTSTRAP = "b-1.kafka.example.com:9092"
THREE = {1: ("b-1.kafka.example.com", 9092), 2: ("b-2.kafka.example.com", 9092),
         3: ("b-3.kafka.example.com", 9092)}


def events_of(n, count=1, **extra):
    return [json.dumps(dict({"n": n + i}, **extra)).encode() for i in range(count)]


def make(cluster=None, topics=("audit",), state=None, **options):
    cluster = cluster or FakeCluster()
    for topic in topics:
        if topic not in cluster.topics:
            cluster.create_topic(topic)
    state = MemoryStreamState() if state is None else state
    options.setdefault("max_wait_ms", 0)
    source = KafkaSource(options.pop("bootstrap", BOOTSTRAP), list(topics), state,
                         socket_factory=cluster.socket_factory, **options)
    return source, cluster, state


def read(source, rounds=6, commit=True):
    """Poll a few times. Returns the events in the order they were read."""
    events = []
    for _ in range(rounds):
        for batch in source.poll():
            events.extend(batch.events)
            if commit:
                source.commit(batch.positions)
    return events


def numbers(events):
    return [event["n"] for event in events]


# -- reading -------------------------------------------------------------------------------


def test_reads_from_the_earliest_offset_and_commits_the_next_one():
    source, cluster, state = make()
    cluster.append("audit", 0, events_of(0, 3))
    cluster.append("audit", 0, events_of(3, 2), codec=1)  # a gzip batch
    batches = source.poll()
    assert len(batches) == 1 and numbers(batches[0].events) == [0, 1, 2, 3, 4]
    assert batches[0].positions == {"kafka/default/audit/0": "5"}
    assert state.get("kafka/default/audit/0") is None  # nothing is committed by reading
    source.commit(batches[0].positions)
    assert state.get("kafka/default/audit/0") == "5"
    assert source.poll() == []
    assert cluster.names() == ["ApiVersions", "Metadata", "ListOffsets", "Fetch", "Fetch"]
    assert cluster.requests[2][2] == ("audit", 0, -2)  # the earliest offset was asked for
    assert cluster.requests[-1][2] == {("audit", 0): (5, 1024 * 1024)}
    assert source.high_watermarks[("audit", 0)] == 5
    source.close()


def test_a_restart_resumes_from_the_committed_offset_and_rereads_the_rest():
    source, cluster, state = make()
    cluster.append("audit", 0, events_of(0, 2))
    source.commit(source.poll()[0].positions)
    cluster.append("audit", 0, events_of(2, 2))
    assert numbers(read(source, rounds=1, commit=False)) == [2, 3]  # read, never committed
    restarted, _, _ = make(cluster, state=state)
    assert numbers(read(restarted)) == [2, 3]  # at least once
    assert "ListOffsets" not in cluster.names()[5:]  # the stored offset was used


def test_fetch_across_several_batches_with_a_small_partition_limit():
    source, cluster, _ = make(partition_max_bytes=300)
    for n in range(0, 40, 4):
        cluster.append("audit", 0, events_of(n, 4, pad="x" * 40), codec=n % 8 and 1)
    assert numbers(read(source, rounds=12)) == list(range(40))
    assert len(cluster.names("Fetch")) > 5  # it really took several fetches


def test_a_batch_cut_short_by_the_fetch_limit_is_fetched_again_with_more_room():
    source, cluster, _ = make(partition_max_bytes=200, max_bytes=4096)
    cluster.truncate = True
    cluster.append("audit", 0, events_of(0, 2))
    cluster.append("audit", 0, events_of(2, 10, pad="y" * 100))  # about 1.3 kB
    assert numbers(read(source, rounds=8)) == list(range(12))
    limits = [info[("audit", 0)][1] for _, name, info in cluster.requests if name == "Fetch"]
    assert limits[:5] == [200, 200, 400, 800, 1600]
    assert limits[-1] == 200  # back to normal once the big batch is through


def test_replies_arriving_in_small_pieces_are_reassembled():
    source, cluster, _ = make()
    cluster.recv_chunk = 7
    cluster.append("audit", 0, events_of(0, 20))
    assert numbers(read(source, rounds=2)) == list(range(20))


def test_a_stored_offset_inside_a_batch_skips_the_records_before_it():
    state = MemoryStreamState()
    state.put("kafka/default/audit/0", "3")
    source, cluster, _ = make(state=state)
    cluster.append("audit", 0, events_of(0, 5))
    assert numbers(read(source)) == [3, 4]


def test_tombstones_control_batches_and_compacted_gaps():
    source, cluster, state = make()
    cluster.append("audit", 0, [b'{"n": 0}', None, b'{"n": 2}'])
    cluster.append("audit", 0, [b"\x00\x00\x00\x01"], control=True, transactional=True)
    cluster.append("audit", 0, events_of(4, 2), offset_step=3)  # offsets 4 and 7
    assert numbers(read(source)) == [0, 2, 4, 5]
    assert state.get("kafka/default/audit/0") == "8"


def test_a_marker_only_fetch_still_moves_the_offset_forward():
    source, cluster, state = make()
    cluster.append("audit", 0, [b"\x00\x00\x00\x00"], control=True)
    batches = source.poll()
    assert [(batch.events, batch.positions) for batch in batches] == [
        ([], {"kafka/default/audit/0": "1"})]


def test_record_values_that_are_not_single_json_objects():
    source, cluster, _ = make()
    cluster.append("audit", 0, [b'{"a": 1}\n{"a": 2}', b"plain text line",
                                b'[{"a": 3}]', b""])
    assert read(source) == [{"a": 1}, {"a": 2}, {"message": "plain text line"}, {"a": 3}]


def test_latest_start_reads_only_new_records_and_is_pinned():
    source, cluster, state = make(start="latest")
    cluster.append("audit", 0, events_of(0, 3))
    assert read(source, rounds=1) == []
    assert state.get("kafka/default/audit/0") == "3"  # pinned before any record arrived
    assert ("audit", 0, -1) in [info for _, name, info in cluster.requests if name == "ListOffsets"]
    cluster.append("audit", 0, events_of(3, 1))
    restarted, _, _ = make(cluster, state=state, start="latest")
    assert numbers(read(restarted)) == [3]


def test_an_offset_that_fell_out_of_the_log_restarts_from_the_earliest(caplog):
    state = MemoryStreamState()
    state.put("kafka/default/audit/0", "2")
    source, cluster, _ = make(state=state)
    cluster.append("audit", 0, events_of(0, 5))
    cluster.append("audit", 0, events_of(5, 3))
    cluster.topics["audit"][0]["log"].pop(0)   # retention removed the first batch
    cluster.topics["audit"][0]["start"] = 5
    assert numbers(read(source)) == [5, 6, 7]
    assert "no longer in the log" in caplog.text
    assert state.get("kafka/default/audit/0") == "8"


# -- partitions and brokers ------------------------------------------------------------------


def test_partitions_are_fetched_from_their_leaders_one_request_per_broker():
    cluster = FakeCluster(dict(THREE))
    cluster.create_topic("audit", partitions=6)
    cluster.create_topic("dns", partitions=1, leaders={0: 2})
    source, _, state = make(cluster, topics=("audit", "dns"))
    for number in range(6):
        cluster.append("audit", number, events_of(number * 10, 2, p=number))
    cluster.append("dns", 0, events_of(100, 1))
    events = read(source, rounds=2)
    assert sorted(numbers(events)) == [0, 1, 10, 11, 20, 21, 30, 31, 40, 41, 50, 51, 100]
    first_round = [(node, sorted(info)) for node, name, info in cluster.requests
                   if name == "Fetch"][:3]
    assert first_round == [(1, [("audit", 0), ("audit", 3)]),
                           (2, [("audit", 1), ("audit", 4), ("dns", 0)]),
                           (3, [("audit", 2), ("audit", 5)])]
    assert dict(state.items("kafka/"))["kafka/default/dns/0"] == "1"
    assert cluster.connections == 3


def test_manual_assignment_reads_only_the_listed_partitions():
    cluster = FakeCluster(dict(THREE))
    cluster.create_topic("audit", partitions=3)
    for number in range(3):
        cluster.append("audit", number, events_of(number, 1))
    source, _, state = make(cluster, partitions={"audit": [0, 2]}, name="worker-a")
    assert sorted(numbers(read(source))) == [0, 2]
    assert sorted(dict(state.items())) == ["kafka/worker-a/audit/0", "kafka/worker-a/audit/2"]


def test_a_leader_change_refreshes_metadata_and_retries_without_loss_or_duplicates():
    cluster = FakeCluster(dict(THREE))
    cluster.create_topic("audit", partitions=1, leaders={0: 1})
    source, _, state = make(cluster)
    cluster.append("audit", 0, events_of(0, 2))
    assert numbers(read(source, rounds=1)) == [0, 1]
    cluster.topics["audit"][0]["leader"] = 2  # the leader moves
    cluster.append("audit", 0, events_of(2, 2))
    assert source.poll() == []  # broker 1 answers NOT_LEADER_OR_FOLLOWER
    assert numbers(read(source, rounds=2)) == [2, 3]
    calls = [(node, name) for node, name, _ in cluster.requests]
    assert calls[-5:] == [(1, "Fetch"), (1, "Metadata"), (2, "ApiVersions"), (2, "Fetch"),
                          (2, "Fetch")]
    assert state.get("kafka/default/audit/0") == "4"


@pytest.mark.parametrize("code", [3, 5, 9, 56, 74])
def test_other_stale_metadata_errors_are_retried_too(code):
    source, cluster, _ = make()
    cluster.append("audit", 0, events_of(0, 1))
    cluster.fetch_errors[("audit", 0)] = [code]
    assert source.poll() == []
    assert numbers(read(source, rounds=1)) == [0]
    assert cluster.names()[-2:] == ["Metadata", "Fetch"]


def test_a_dead_broker_is_dropped_and_its_partitions_follow_the_new_leader():
    cluster = FakeCluster(dict(THREE))
    cluster.create_topic("audit", partitions=2, leaders={0: 1, 1: 2})
    source, _, _ = make(cluster, bootstrap="b-1.kafka.example.com:9092,b-3.kafka.example.com:9092")
    cluster.append("audit", 0, events_of(0, 1))
    cluster.append("audit", 1, events_of(10, 1))
    assert sorted(numbers(read(source, rounds=1))) == [0, 10]
    cluster.down.add(1)                       # broker 1 dies...
    cluster.topics["audit"][0]["leader"] = 3  # ...and broker 3 takes over its partition
    cluster.append("audit", 0, events_of(1, 1))
    cluster.append("audit", 1, events_of(11, 1))
    assert numbers(read(source, rounds=1)) == [11]  # partition 1 was not held up
    assert sorted(numbers(read(source, rounds=2))) == [1]
    cluster.down.update([2, 3])
    with pytest.raises(KafkaConnectionError):
        read(source, rounds=2)
    cluster.down.clear()
    cluster.append("audit", 0, events_of(2, 1))
    assert numbers(read(source, rounds=2)) == [2]  # it reconnects by itself


def test_unknown_topics_and_brokers_that_are_too_old_are_clear_errors():
    source, cluster, _ = make()
    del cluster.topics["audit"]
    with pytest.raises(KafkaError, match="topic audit does not exist") as caught:
        source.poll()
    assert (caught.value.code, caught.value.name) == (3, "UNKNOWN_TOPIC_OR_PARTITION")
    old, cluster, _ = make()
    cluster.api_versions[1] = (0, 3)
    with pytest.raises(KafkaConnectionError, match="does not support Fetch version 4"):
        old.poll()
    denied, cluster, _ = make()
    cluster.append("audit", 0, events_of(0, 1))
    cluster.fetch_errors[("audit", 0)] = [29]
    assert denied.poll() == []
    with pytest.raises(KafkaError, match="TOPIC_AUTHORIZATION_FAILED"):
        denied.poll()


def test_bootstrap_strings():
    assert parse_bootstrap("a.example.com:9092, b.example.com:9093") == [
        ("a.example.com", 9092), ("b.example.com", 9093)]
    assert parse_bootstrap(["[2001:db8::1]:9092"]) == [("2001:db8::1", 9092)]
    for bad in ("", "no-port", "host:port"):
        with pytest.raises(ValueError):
            parse_bootstrap(bad)
    with pytest.raises(ValueError, match="earliest or latest"):
        make(start="beginning")
    with pytest.raises(ValueError, match="at least one topic"):
        make(topics=())


# -- batches that cannot be read -------------------------------------------------------------


def test_crc_mismatch_stops_that_partition_without_advancing_it():
    cluster = FakeCluster()
    cluster.create_topic("audit", partitions=2, leaders={0: 1, 1: 1})
    source, _, state = make(cluster)
    cluster.append("audit", 0, events_of(0, 2))
    damaged = bytearray(encode_batch(2, events_of(2, 2)))
    damaged[-2] ^= 0x40
    cluster.append_raw("audit", 0, bytes(damaged), count=2)
    cluster.append("audit", 1, events_of(10, 2))
    first = source.poll()
    # The good partition is delivered; the damaged one yields nothing, not half a fetch.
    assert [numbers(batch.events) for batch in first] == [[10, 11]]
    with pytest.raises(CorruptBatchError, match="offset 2 failed its CRC-32C check"):
        source.poll()
    for batch in first:
        source.commit(batch.positions)
    assert state.get("kafka/default/audit/0") is None
    # The broker's copy is repaired (say, a healthy replica takes over): reading resumes
    # from the start of the partition, so nothing before the damage was skipped.
    cluster.topics["audit"][0]["log"][1] = (2, 3, encode_batch(2, events_of(2, 2)))
    assert numbers(read(source, rounds=2)) == [0, 1, 2, 3]


def test_crc_check_can_be_switched_off():
    source, cluster, _ = make(verify_crc=False)
    damaged = bytearray(encode_batch(0, [b'{"n": 0, "pad": "aaaa"}']))
    damaged[-4] ^= 0x01
    cluster.append_raw("audit", 0, bytes(damaged))
    assert read(source) == [{"n": 0, "pad": "aaa`"}]  # delivered as damaged


@pytest.mark.parametrize("codec, name", [(2, "snappy"), (3, "lz4"), (4, "zstd")])
def test_unsupported_codec_is_reported_with_what_to_change(codec, name):
    source, cluster, state = make()
    cluster.append("audit", 0, events_of(0, 1), codec=codec, compressor=lambda raw: b"\x01" + raw)
    assert source.poll() == []
    for _ in range(2):  # reported at every attempt, never skipped
        with pytest.raises(UnsupportedCodecError) as caught:
            source.poll()
        assert name in str(caught.value) and "gzip or none" in str(caught.value)
        assert source.poll() == []
    assert state.get("kafka/default/audit/0") is None


# -- authentication --------------------------------------------------------------------------


def secured(mechanisms, **options):
    cluster = FakeCluster(mechanisms=mechanisms, users={"svc-trailgrep": "correct horse"})
    cluster.create_topic("audit")
    cluster.append("audit", 0, events_of(0, 1))
    source, _, _ = make(cluster, security=KafkaSecurity(tls=True, **options))
    return source, cluster


def test_sasl_plain_exchange():
    source, cluster = secured(["PLAIN"], mechanism="PLAIN", username="svc-trailgrep",
                              password="correct horse")
    assert numbers(read(source, rounds=1)) == [0]
    assert cluster.names()[:4] == ["ApiVersions", "SaslHandshake", "SaslAuthenticate", "Metadata"]
    assert cluster.requests[1][2] == "PLAIN" and cluster.requests[2][2] == 1


@pytest.mark.parametrize("mechanism", ["SCRAM-SHA-256", "SCRAM-SHA-512"])
def test_sasl_scram_exchange(mechanism):
    source, cluster = secured([mechanism], mechanism=mechanism, username="svc-trailgrep",
                              password="correct horse")
    assert numbers(read(source, rounds=1)) == [0]
    assert cluster.names()[:5] == ["ApiVersions", "SaslHandshake", "SaslAuthenticate",
                                   "SaslAuthenticate", "Metadata"]


def test_sasl_authenticate_version_0_is_used_for_old_brokers():
    source, cluster = secured(["PLAIN"], mechanism="PLAIN", username="svc-trailgrep",
                              password="correct horse")
    cluster.api_versions[36] = (0, 0)
    assert numbers(read(source, rounds=1)) == [0]
    assert cluster.requests[2][1:] == ("SaslAuthenticate", 0)


@pytest.mark.parametrize("mechanism", ["PLAIN", "SCRAM-SHA-256"])
def test_wrong_password_is_refused_and_never_shown(mechanism):
    source, cluster = secured([mechanism], mechanism=mechanism, username="svc-trailgrep",
                              password="wrong password")
    with pytest.raises(SaslError) as caught:
        source.poll()
    assert "SASL_AUTHENTICATION_FAILED" in str(caught.value)
    assert "wrong password" not in str(caught.value)
    assert "Metadata" not in cluster.names()


def test_a_server_that_does_not_know_the_password_is_not_trusted(monkeypatch):
    from fakes_kafka import ScramServer
    source, cluster = secured(["SCRAM-SHA-256"], mechanism="SCRAM-SHA-256",
                              username="svc-trailgrep", password="correct horse")
    genuine = ScramServer.finish

    def forged(self, message):  # accepts the client but cannot sign with the password
        return genuine(self, message) and b"v=AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA="

    monkeypatch.setattr(ScramServer, "finish", forged)
    with pytest.raises(SaslError, match="does not know the password"):
        source.poll()
    assert "Metadata" not in cluster.names()


def test_mechanism_not_offered_and_unauthenticated_clients():
    source, cluster = secured(["SCRAM-SHA-512"], mechanism="PLAIN", username="svc-trailgrep",
                              password="correct horse")
    with pytest.raises(SaslError, match="does not accept SASL mechanism PLAIN; it offers: "
                                        "SCRAM-SHA-512"):
        source.poll()
    cluster = FakeCluster(mechanisms=["PLAIN"])
    anonymous, _, _ = make(cluster)
    with pytest.raises(KafkaConnectionError, match="closed the connection"):
        anonymous.poll()


def test_oauthbearer_with_a_token_provider():
    source, cluster = secured(["OAUTHBEARER"], mechanism="OAUTHBEARER",
                              token_provider=lambda: "token-from-the-identity-provider")
    cluster.check_token = lambda token: token == "token-from-the-identity-provider"
    assert numbers(read(source, rounds=1)) == [0]
    assert cluster.requests[1][2] == "OAUTHBEARER"


def test_msk_iam_sends_a_signed_token_that_the_broker_can_verify():
    keys = Credentials("AKIAIOSFODNN7EXAMPLE", "wJalrXUtnFEMI/K7MDENG/bPxRfiCYEXAMPLEKEY")
    now = 1798113600.0

    def check(token):
        # What the service does: decode the URL, re-sign the request, compare signatures.
        url = base64.urlsafe_b64decode(token + "=" * (-len(token) % 4)).decode()
        query = parse_qs(urlsplit(url).query)
        when = datetime.strptime(query["X-Amz-Date"][0], "%Y%m%dT%H%M%SZ").replace(
            tzinfo=timezone.utc)
        again = presign_url("GET", "https://kafka.us-east-1.amazonaws.com/?Action="
                            "kafka-cluster%3AConnect", keys, "us-east-1", "kafka-cluster",
                            int(query["X-Amz-Expires"][0]), when)
        return (again.rsplit("X-Amz-Signature=", 1)[1] == query["X-Amz-Signature"][0]
                and when.timestamp() == now)

    source, cluster = secured(["OAUTHBEARER"], mechanism="AWS_MSK_IAM", region="us-east-1",
                              credentials=keys, clock=lambda: now)
    cluster.check_token = check
    cluster.session_lifetime_ms = 900000
    assert numbers(read(source, rounds=1)) == [0]
    assert cluster.requests[1][2] == "OAUTHBEARER"
    assert list(source._connections.values())[0].session_lifetime_ms == 900000
    assert keys.secret_key not in cluster.tokens_seen[0]
    wrong, cluster = secured(["OAUTHBEARER"], mechanism="AWS_MSK_IAM", region="us-east-1",
                             credentials=Credentials("AKIAIOSFODNN7EXAMPLE", "another-secret"),
                             clock=lambda: now)
    cluster.check_token = check
    with pytest.raises(SaslError, match="SASL_AUTHENTICATION_FAILED"):
        wrong.poll()


def test_reply_for_another_request_or_an_absurd_frame_drops_the_connection():
    source, cluster, _ = make()
    cluster.append("audit", 0, events_of(0, 1))
    assert numbers(read(source, rounds=1)) == [0]
    original = cluster.handle
    cluster.handle = lambda sock, frame: i32(12345) + original(sock, frame)[4:]
    with pytest.raises(KafkaConnectionError, match="answered a different request"):
        source.poll()
    cluster.handle = original
    for sock_reply in (b"\x7f\xff\xff\xff", b"\x00\x00\x00\x01"):
        connection = source._connection(("b-1.kafka.example.com", 9092))
        connection._socket.outbox = sock_reply
        connection._socket.sendall = lambda data: None
        with pytest.raises(KafkaConnectionError, match="reply frame"):
            connection.request(3, 4, b"")
        assert not connection.connected
    cluster.append("audit", 0, events_of(1, 1))
    assert numbers(read(source, rounds=2)) == [1]  # a fresh connection works again


def test_a_connection_signs_in_again_before_its_session_runs_out():
    now = [1798113600.0]
    tokens = []

    def provider():
        tokens.append("token-%d" % len(tokens))
        return tokens[-1]

    cluster = FakeCluster(mechanisms=["OAUTHBEARER"], users={})
    cluster.create_topic("audit")
    cluster.append("audit", 0, events_of(0, 1))
    cluster.check_token = lambda token: token.startswith("token-")
    cluster.session_lifetime_ms = 900000  # the broker ends the session after 15 minutes
    source, _, _ = make(cluster, clock=lambda: now[0], security=KafkaSecurity(
        tls=True, mechanism="OAUTHBEARER", token_provider=provider))
    assert numbers(read(source, rounds=1)) == [0]
    opened, signed_in = cluster.connections, len(tokens)
    assert signed_in >= 1

    now[0] += 600  # ten minutes: the session is still good
    assert read(source, rounds=1) == []
    assert (cluster.connections, len(tokens)) == (opened, signed_in)

    now[0] += 130  # past four fifths of the session
    cluster.append("audit", 0, events_of(1, 1))
    assert numbers(read(source, rounds=1)) == [1]  # same offset, nothing lost or repeated
    assert cluster.connections > opened and len(tokens) > signed_in
    assert tokens[-1] in cluster.tokens_seen
