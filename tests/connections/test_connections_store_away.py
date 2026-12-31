"""A bucket or folder that lists its files and cannot be read for a while.

A storage connection reads each new file up to three times, so that a damaged file does
not hold the connection for ever. A read that failed because of the store (an I/O error
of the disk, a bucket that answers 503 or refuses the request) was counted the same
way: three listings during which the store did not hand a file out used up the three
attempts of that file. When the store was back the file was intact, the listing showed
it, and nothing read it any more: not the live reader, and not a backfill either.

Now such a read is none of the attempts. The file stays one that is still to be read,
the run fails and says which file could not be read, the connection waits longer between
two tries, and the file is indexed when the store answers again. A file that cannot be
read for what it holds, and one that is not in the store any more, are given up after
three attempts as before.
"""

import errno
import gzip
import json
import os

import pytest

from connections_conftest import (ACCOUNT, AWS_ENVIRON, FakeAws, trail_records, write_trail,
                                  xml_error)
from trailgrep.connections import Clients, ConnectionsService
from trailgrep.objstore import LocalStore

ROLE = "arn:aws:iam::111122223333:role/trailgrep-log-access"
EXTERNAL_ID = "0123456789abcdef0123456789abcdef"
QUEUE = "https://sqs.us-east-1.amazonaws.com/111122223333/trailgrep-log-access-events"
PREFIX = "AWSLogs/%s/CloudTrail/us-east-1/2026/12/20/" % ACCOUNT


class AwayStore(LocalStore):
    """The folder of the connection on a disk that lists and cannot be read for a
    while (a network mount that answers errors, a bucket that answers 503 to a read).
    `only`: the keys whose reads fail; all of them when it is empty."""

    away = False
    refused = 0
    only = ()

    def open(self, key, *args, **kwargs):
        if AwayStore.away and (not AwayStore.only or key in AwayStore.only):
            AwayStore.refused += 1
            raise OSError(errno.EIO, "Input/output error", key)
        return LocalStore.open(self, key, *args, **kwargs)


@pytest.fixture
def away(svc):
    """The folder of every storage account is an `AwayStore`."""
    AwayStore.away, AwayStore.refused, AwayStore.only = False, 0, ()
    svc.clients.object_store_factory = lambda account: AwayStore(account["path"])
    yield AwayStore
    AwayStore.away, AwayStore.refused, AwayStore.only = False, 0, ()


def ids(app, index):
    return sorted(event["eventID"] for event in app.engine.events(index))


def health_of(api, connection_id):
    return api("GET", "/v1/connections/%s/health" % connection_id).json_body()


def connection(api, svc, clock, trail_draft):
    made = api("POST", "/v1/connections", dict(trail_draft, name="Trail"))
    assert made.status == 201, made.json_body()
    svc.tick(clock.advance(10))           # the first run: nothing there yet
    return made.json_body()


def test_files_listed_while_the_store_was_away_are_read_when_it_is_back(
        app, api, svc, clock, bucket, trail_draft, away):
    made = connection(api, svc, clock, trail_draft)
    records = trail_records(3, start_minute=5)
    wanted = sorted(record["eventID"] for record in records)
    write_trail(bucket, "20261220T1105Z_one", records)

    # The store cannot be read for a while. The connection says so and keeps trying.
    away.away = True
    for _ in range(4):                    # four ticks, 10 s apart
        svc.tick(clock.advance(10))
    assert away.refused >= 1 and ids(app, made["index"]) == []

    # The store is back. The file is as it was written, and the listing shows it.
    away.away = False
    for _ in range(4):
        svc.tick(clock.advance(1000))
    state = svc.state.get(made["id"])
    assert ids(app, made["index"]) == wanted, (
        "the store is back and the file is intact, but %d of its %d events are indexed; "
        "health says %r; failed_objects=%r last_error=%r"
        % (len(ids(app, made["index"])), len(wanted),
           health_of(api, made["id"]).get("status"), state.get("failed_objects"),
           state.get("last_error")))
    health = health_of(api, made["id"])
    assert health["status"] == "healthy" and health["errors"]["last_error"] is None
    assert health["quality"]["failed_objects_24h"] == 0   # no file was given up


def test_a_backfill_reads_the_files_the_live_reader_could_not_read(
        app, api, svc, clock, bucket, trail_draft, away):
    """What an operator does next: a backfill of the connection."""
    made = connection(api, svc, clock, trail_draft)
    records = trail_records(3, start_minute=5)
    wanted = sorted(record["eventID"] for record in records)
    write_trail(bucket, "20261220T1105Z_one", records)
    away.away = True
    for _ in range(4):                    # four ticks, 10 s apart
        svc.tick(clock.advance(10))
    away.away = False
    started = api("POST", "/v1/backfills", {"connection_id": made["id"]})
    assert started.status in (200, 201, 202), started.json_body()
    for _ in range(3):
        svc.tick(clock.advance(1000))
    done = api("GET", "/v1/backfills/%s" % started.json_body()["id"]).json_body()
    assert ids(app, made["index"]) == wanted, (
        "backfill %s read %r; %d of %d events are indexed"
        % (done.get("status"), done.get("progress") or done.get("summary"),
           len(ids(app, made["index"])), len(wanted)))
    for _ in range(2):                    # and the live reader does not read it again
        svc.tick(clock.advance(1000))
    assert ids(app, made["index"]) == wanted


def backfilled(api, svc, clock, connection_id):
    """A backfill of the connection, run to its end."""
    started = api("POST", "/v1/backfills", {"connection_id": connection_id})
    assert started.status in (200, 201, 202), started.json_body()
    for _ in range(3):
        svc.tick(clock.advance(1000))
    return api("GET", "/v1/backfills/%s" % started.json_body()["id"]).json_body()


def test_backfills_while_the_store_is_away_use_up_none_of_the_attempts(
        app, api, svc, clock, bucket, trail_draft, away):
    """An operator who sees the gap starts a backfill, and another, while the store
    still hands nothing out. Each read the store failed was one of the three attempts
    of the file: after three such backfills nothing read it any more."""
    made = connection(api, svc, clock, trail_draft)
    records = trail_records(3, start_minute=5)
    wanted = sorted(record["eventID"] for record in records)
    write_trail(bucket, "20261220T1105Z_one", records)
    away.away = True
    for _ in range(4):
        done = backfilled(api, svc, clock, made["id"])
        assert done["status"] == "done", done
        assert done["progress"]["objects_failed"] == 1    # said, every time
    assert ids(app, made["index"]) == []
    info, = [info for info in LocalStore(str(bucket)).list("")
             if "20261220T1105Z_one" in info.key]
    row = svc.file_state.get(made["index_rule_id"], info.key, info.etag)
    assert (row.status, row.attempts) == ("failed", 0)
    away.away = False
    done = backfilled(api, svc, clock, made["id"])
    assert ids(app, made["index"]) == wanted, (
        "backfill %s read %r; %d of %d events are indexed"
        % (done.get("status"), done.get("progress"), len(ids(app, made["index"])),
           len(wanted)))
    health = health_of(api, made["id"])
    assert health["status"] == "healthy" and health["quality"]["failed_objects_24h"] == 0


def test_the_connection_says_which_file_the_store_did_not_hand_out_and_waits_longer(
        app, api, svc, clock, bucket, trail_draft, away):
    made = connection(api, svc, clock, trail_draft)
    key = write_trail(bucket, "20261220T1105Z_one", trail_records(3, start_minute=5))
    away.away = True
    waits = []
    for _ in range(4):
        svc.tick(clock.advance(1000))
        state = svc.state.get(made["id"])
        waits.append(state["next_run_at"] - clock())
    assert waits == [10.0, 20.0, 40.0, 80.0]              # longer after every failure
    health = health_of(api, made["id"])
    error = health["errors"]["last_error"]
    assert health["status"] in ("delayed", "failing")
    assert key in error["message"] and "did not answer" in error["message"]
    assert "Input/output error" in error["message"]
    assert "Nothing is lost" in error["fix"]
    assert health["quality"]["failed_objects_24h"] == 0   # tried again, not given up
    assert health["failed_objects"] == 0                  # nor counted as a file that failed
    assert away.refused == 4                              # one read a run, no more


def test_a_store_that_is_away_for_many_runs_gives_no_file_up(
        app, api, svc, clock, bucket, trail_draft, away):
    made = connection(api, svc, clock, trail_draft)
    records = trail_records(4, start_minute=7)
    write_trail(bucket, "20261220T1107Z_long", records)
    away.away = True
    for _ in range(12):                   # four times as many reads as a file has attempts
        svc.tick(clock.advance(3600))
    assert away.refused == 12 and ids(app, made["index"]) == []
    away.away = False
    for _ in range(3):
        svc.tick(clock.advance(3600))
    assert ids(app, made["index"]) == sorted(record["eventID"] for record in records)
    assert health_of(api, made["id"])["status"] == "healthy"


def test_one_file_the_store_does_not_hand_out_neither_holds_nor_repeats_the_others(
        app, api, svc, clock, bucket, trail_draft, away):
    made = connection(api, svc, clock, trail_draft)
    stuck = trail_records(2, start_minute=11)
    fine = trail_records(3, start_minute=12)
    late = trail_records(2, start_minute=13)
    away.only = (write_trail(bucket, "20261220T1111Z_stuck", stuck),)
    write_trail(bucket, "20261220T1112Z_fine", fine)
    away.away = True
    svc.tick(clock.advance(1000))
    assert ids(app, made["index"]) == sorted(record["eventID"] for record in fine)
    # The store is not away: it handed the other file out. The run failed for the one
    # it did not hand out, and the next run comes at the usual time, not later.
    state = svc.state.get(made["id"])
    assert state["last_error"] and not state.get("next_run_at")
    write_trail(bucket, "20261220T1113Z_late", late)      # arrives while one is stuck
    svc.tick(clock.advance(1))
    assert ids(app, made["index"]) == sorted(
        record["eventID"] for record in fine + late)      # each once, the stuck one waits
    assert not svc.state.get(made["id"]).get("next_run_at")
    for _ in range(2):                    # nothing else comes: now the connection waits
        svc.tick(clock.advance(1000))
    state = svc.state.get(made["id"])
    assert state["next_run_at"] - clock() == 80.0 and state["consecutive_errors"] == 4
    assert ids(app, made["index"]) == sorted(record["eventID"] for record in fine + late)
    assert health_of(api, made["id"])["status"] == "failing"
    away.away = False
    for _ in range(2):
        svc.tick(clock.advance(1000))
    assert ids(app, made["index"]) == sorted(
        record["eventID"] for record in stuck + fine + late)
    assert health_of(api, made["id"])["status"] == "healthy"


def test_a_damaged_file_is_given_up_after_three_attempts_as_before(
        app, api, svc, clock, bucket, trail_draft, away):
    """What the file holds cannot be read: asking again gives the same. The reads the
    store failed in between are none of its attempts and do not start them again."""
    made = connection(api, svc, clock, trail_draft)
    key = write_trail(bucket, "20261220T1115Z_damaged", trail_records(2, start_minute=15))
    with open(os.path.join(str(bucket), key), "rb") as handle:
        whole = handle.read()
    with open(os.path.join(str(bucket), key), "wb") as handle:
        handle.write(whole[:-20])         # cut short: it cannot be read to its end
    rule = svc.worker.live(made["id"]).plan.rule.id

    def attempts():
        info = [info for info in LocalStore(str(bucket)).list(key)][0]
        return svc.file_state.get(rule, key, info.etag).attempts

    svc.tick(clock.advance(1000))
    svc.tick(clock.advance(1000))
    assert attempts() == 2 and health_of(api, made["id"])["errors"]["last_error"] is None
    away.away = True                      # the store fails for two runs in between
    svc.tick(clock.advance(1000))
    svc.tick(clock.advance(1000))
    assert attempts() == 2 and health_of(api, made["id"])["errors"]["last_error"]
    away.away = False
    for _ in range(3):
        svc.tick(clock.advance(1000))
    before_the_damage = ids(app, made["index"])           # sent once, as they always were
    assert attempts() == 3 and before_the_damage == ["event-15-0"]
    health = health_of(api, made["id"])
    assert health["errors"]["last_error"] is None
    assert health["quality"]["failed_objects_24h"] == 1 and health["status"] == "warning"
    assert health["failed_objects"] == 3                  # its three attempts, no more
    read = away.refused
    svc.tick(clock.advance(1000))
    assert attempts() == 3 and away.refused == read       # it is not read a fourth time
    assert ids(app, made["index"]) == before_the_damage


def test_a_file_removed_after_it_was_listed_is_not_a_store_that_failed(
        app, api, svc, clock, bucket, trail_draft):
    """The store says the file is not there: asking again gives the same, so the run
    goes on as before and the connection does not wait."""
    removed = []

    class Removing(LocalStore):
        def open(self, key, *args, **kwargs):
            if "_removed" in key:
                os.remove(os.path.join(self.root, key))
                removed.append(key)
            return LocalStore.open(self, key, *args, **kwargs)

    svc.clients.object_store_factory = lambda account: Removing(account["path"])
    made = connection(api, svc, clock, trail_draft)
    key = write_trail(bucket, "20261220T1117Z_removed", trail_records(2, start_minute=17))
    svc.tick(clock.advance(1000))
    state = svc.state.get(made["id"])
    assert removed == [key]
    assert state.get("last_error") is None and not state.get("next_run_at")
    assert ids(app, made["index"]) == []
    kept = trail_records(2, start_minute=18)
    write_trail(bucket, "20261220T1118Z_kept", kept)
    svc.tick(clock.advance(1000))
    assert ids(app, made["index"]) == sorted(record["eventID"] for record in kept)
    assert health_of(api, made["id"])["errors"]["last_error"] is None


def test_the_newest_file_of_a_new_connection_is_read_when_the_store_is_back(
        app, api, svc, clock, bucket, trail_draft, away):
    """The first run of a new connection reads the newest file that was already there.
    A store that did not hand it out then is asked again, not only once."""
    records = trail_records(3, start_minute=21)
    write_trail(bucket, "20261220T1121Z_already_there", records)
    made = api("POST", "/v1/connections", dict(trail_draft, name="Trail")).json_body()
    away.away = True
    for _ in range(4):
        svc.tick(clock.advance(1000))
    assert ids(app, made["index"]) == [] and away.refused == 4
    assert not svc.state.get(made["id"]).get("warm_started")
    away.away = False
    for _ in range(2):
        svc.tick(clock.advance(1000))
    assert ids(app, made["index"]) == sorted(record["eventID"] for record in records)
    assert svc.state.get(made["id"])["warm_started"] is True
    assert health_of(api, made["id"])["status"] == "healthy"


def test_the_store_away_on_the_run_after_a_restart_gives_no_file_up(
        app, api, svc, clock, bucket, trail_draft, away):
    """Two services on one data folder, one after the other: what the first could not
    read, the second reads."""
    made = connection(api, svc, clock, trail_draft)
    records = trail_records(3, start_minute=23)
    write_trail(bucket, "20261220T1123Z_restart", records)
    away.away = True
    for _ in range(3):
        svc.tick(clock.advance(1000))
    again = ConnectionsService(app, clients=svc.clients)
    app.services["connections"] = again
    for _ in range(3):
        again.tick(clock.advance(1000))
    assert ids(app, made["index"]) == []
    away.away = False
    for _ in range(2):
        again.tick(clock.advance(1000))
    assert ids(app, made["index"]) == sorted(record["eventID"] for record in records)


# -- a bucket with a notification queue ---------------------------------------------------


@pytest.fixture
def aws():
    return FakeAws()


@pytest.fixture
def aws_svc(app, clock, aws, tmp_path):
    clients = Clients(app.config, aws_transport=aws, clock=clock, sleep=lambda seconds: None,
                      environ=dict(AWS_ENVIRON, HOME=str(tmp_path)))
    service = ConnectionsService(app, clients=clients)
    app.services["connections"] = service
    return service


def announced(api, aws, name, records, receipt):
    key = "%s%s_CloudTrail_us-east-1_%s.json.gz" % (PREFIX, ACCOUNT, name)
    aws.objects[key] = gzip.compress(json.dumps({"Records": records}).encode("utf-8"))
    aws.notify(key, receipt)
    return key


def queue_connection(api):
    made = api("POST", "/v1/connections", {
        "source_type": "aws:cloudtrail", "method": "s3", "name": "Production CloudTrail",
        "prefix": "AWSLogs/", "storage_account": {
            "bucket": "logs-example", "region": "us-east-1", "role_arn": ROLE,
            "external_id": EXTERNAL_ID, "queue_url": QUEUE}})
    assert made.status == 201, made.json_body()
    return made.json_body()


def test_a_notification_stays_on_the_queue_until_its_file_can_be_read(
        app, api, aws_svc, aws, clock):
    svc = aws_svc
    made = queue_connection(api)
    svc.tick(clock.advance(10))
    records = trail_records(3, start_minute=31)
    key = announced(api, aws, "20261220T1131Z_new", records, "receipt-1")
    aws.fail["get"] = xml_error(500, "InternalError", "We encountered an internal error.")
    for _ in range(5):                    # more deliveries than a file has attempts
        svc.tick(clock.advance(1000))
        aws.hidden[:] = []                # the queue shows the message again
    assert ids(app, "aws-cloudtrail") == [] and "receipt-1" not in aws.deleted
    error = health_of(api, made["id"])["errors"]["last_error"]
    assert key in error["message"] and "did not answer" in error["message"]

    del aws.fail["get"]                   # the bucket answers again
    svc.tick(clock.advance(1000))
    assert ids(app, "aws-cloudtrail") == sorted(record["eventID"] for record in records)
    svc.tick(clock.advance(1000))         # deletes are sent with the next poll
    assert aws.deleted == ["receipt-1"] and aws.messages == []
    health = health_of(api, made["id"])
    assert health["status"] == "healthy" and health["quality"]["failed_objects_24h"] == 0
    assert health["failed_objects"] == 0                  # five deliveries, none counted


def test_a_notification_for_a_removed_file_is_given_up_after_three_attempts_as_before(
        app, api, aws_svc, aws, clock):
    """The file was removed from the bucket before it was read. The bucket says so, and
    no later delivery of the notification changes that: it must not come for ever."""
    svc = aws_svc
    made = queue_connection(api)
    svc.tick(clock.advance(10))
    key = announced(api, aws, "20261220T1133Z_removed", trail_records(2, start_minute=33),
                    "receipt-1")
    kept = trail_records(2, start_minute=34)
    record = dict(aws.messages[0])        # the notification, as it was sent
    del aws.objects[key]
    aws.messages[:] = [record]
    for _ in range(5):
        svc.tick(clock.advance(1000))
        aws.hidden[:] = []
    assert "receipt-1" in aws.deleted     # acknowledged: nothing is left to read
    health = health_of(api, made["id"])
    assert health["errors"]["last_error"] is None
    assert health["quality"]["failed_objects_24h"] == 1   # and said, as a file given up
    assert health["failed_objects"] == 3                  # each attempt, as before
    announced(api, aws, "20261220T1134Z_kept", kept, "receipt-2")
    svc.tick(clock.advance(1000))
    assert ids(app, "aws-cloudtrail") == sorted(record["eventID"] for record in kept)
