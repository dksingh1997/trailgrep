"""Retention of landed objects (`landed_retention_days`): what the sweep deletes, what it
can never delete, and what a backfill says once the objects are gone.

The clock of these tests is a number; the file system has its own. `age` gives an object
the modification time a store with the test's clock would have given it."""

import gzip
import json
import os
import uuid
from datetime import datetime, timezone

import pytest

from connections_conftest import trail_records, write_trail
from trailgrep.connections import landed
from trailgrep.ingest import object_key
from trailgrep.server.config import ConfigError, load_config
from trailgrep.store.records import new_id

DAY = 86400
INDEX = "custom-json"
PUSH = {"source_type": "custom:json", "method": "push", "name": "App logs"}
PULL = {"source_type": "okta:system", "method": "pull", "name": "Okta", "skip_checks": True,
        "config": {"domain": "example.okta.com", "api_token": "00secret-token-value"}}


def root_of(svc):
    return svc.clients.system_store().root


def landed_keys(svc):
    return sorted(info.key for info in svc.clients.system_store().list("collect/")
                  if landed.landed_hour(info.key))


def age(svc, keys, when):
    for key in keys:
        os.utime(os.path.join(root_of(svc), key), (when, when))


def every_file(folder):
    """Relative path to content of every file under a folder."""
    found = {}
    for where, _, names in os.walk(str(folder)):
        for name in names:
            path = os.path.join(where, name)
            with open(path, "rb") as handle:
                found[os.path.relpath(path, str(folder))] = handle.read()
    return found


def put(svc, key, when, lines=(b'{"note": "not an event of Trailgrep"}',)):
    """Write a file into the system store by hand, last modified at `when`."""
    path = os.path.join(root_of(svc), key)
    os.makedirs(os.path.dirname(path), exist_ok=True)
    with gzip.open(path, "wb") as handle:
        handle.write(b"\n".join(lines) + b"\n")
    os.utime(path, (when, when))
    return key


@pytest.fixture
def push(api):
    made = api("POST", "/v1/connections", PUSH).json_body()
    return made, made["receiver"]["token"], "/v1/collect/http/%s" % made["receiver"]["id"]


def send(api, svc, clock, push, count, label):
    """Push `count` events and run the tick that indexes them. Returns the new keys."""
    _, token, path = push
    before = set(landed_keys(svc))
    stamp = datetime.fromtimestamp(clock.now, timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")
    body = "\n".join(json.dumps({"timestamp": stamp, "user": "alice",
                                 "message": "%s %d" % (label, number)})
                     for number in range(count)).encode("utf-8")
    sent = api("POST", path, body=body, headers={"Authorization": "Bearer %s" % token})
    assert sent.status == 200 and sent.json_body()["accepted"] == count
    svc.tick(clock.advance(10))
    new = sorted(set(landed_keys(svc)) - before)
    assert new
    age(svc, new, clock.now)
    return new


def messages(app, index=INDEX):
    return sorted(event["message"] for event in app.engine.events(index))


# -- the layout ----------------------------------------------------------------------------


def test_only_the_layout_trailgrep_writes_is_a_landed_key():
    rule = new_id("cr")
    when = datetime(2026, 11, 3, 7, 59, 59, tzinfo=timezone.utc)
    key = object_key("collect/%s/" % rule, "okta:system", when)
    assert landed.landed_hour(key) == (
        "collect/%s/" % rule, "okta_system",
        datetime(2026, 11, 3, 7, tzinfo=timezone.utc).timestamp())
    name = str(uuid.uuid4())
    good = "collect/%s/okta_system/2026/11/03/07/%s.ndjson.gz" % (rule, name)
    assert landed.landed_hour(good)
    for other in (
            good[len("collect/"):],                                  # not under collect/
            "backup/" + good, "/" + good, good + ".bak", good[:-3],  # around it
            good.replace(".ndjson.gz", ".json.gz"),
            good.replace(rule, "cr_short"), good.replace(rule, rule.upper()),
            good.replace(rule, "ir_" + rule[3:]),                    # another kind of id
            good.replace(rule, rule[:-1] + "l"),                     # not in the alphabet
            good.replace(name, "notes"), good.replace(name, name.upper()),
            good.replace("/2026/11/03/07/", "/2026/13/03/07/"),      # no such month
            good.replace("/2026/11/03/07/", "/2026/11/31/07/"),      # no such day
            good.replace("/2026/11/03/07/", "/2026/11/03/24/"),      # no such hour
            good.replace("/2026/11/03/07/", "/2026/11/03/"),         # no hour folder
            good.replace("/okta_system/", "/"), good.replace("/okta_system/", "/a/b/"),
            "collect/%s/%s.ndjson.gz" % (rule, name), "collect/export.ndjson.gz", "", None):
        assert landed.landed_hour(other) is None, other


def test_a_setting_that_is_not_a_number_of_days_deletes_nothing(app, svc):
    for value, days in ((None, 0), (0, 0), ("", 0), ("0", 0), (True, 0), (-1, 0), (1.5, 0),
                        ("soon", 0), (40000, 0), (1, 1), ("30", 30), (36500, 36500)):
        app.config["landed_retention_days"] = value
        assert landed.retention_days(svc) == days, value
    del app.config["landed_retention_days"]
    assert landed.retention_days(svc) == 0


def test_the_setting_is_off_by_default_and_read_from_the_environment(tmp_path):
    base = {"data_dir": str(tmp_path)}
    assert load_config(env={}, overrides=base)["landed_retention_days"] == 0
    loaded = load_config(env={"TRAILGREP_LANDED_RETENTION_DAYS": "30"}, overrides=base)
    assert loaded["landed_retention_days"] == 30
    assert load_config(env={"TRAILGREP_LANDED_RETENTION_DAYS": "0"}, overrides=base)[
        "landed_retention_days"] == 0
    for wrong in ("-1", "soon", "1.5", "36501"):
        with pytest.raises(ConfigError) as caught:
            load_config(env={"TRAILGREP_LANDED_RETENTION_DAYS": wrong}, overrides=base)
        assert "TRAILGREP_LANDED_RETENTION_DAYS" in str(caught.value), wrong


# -- off and on ----------------------------------------------------------------------------


def test_retention_off_keeps_every_object(app, api, svc, push, clock):
    first = send(api, svc, clock, push, 3, "first")
    clock.advance(400 * DAY)
    second = send(api, svc, clock, push, 2, "second")
    for _ in range(3):
        svc.tick(clock.advance(3600))
    assert landed_keys(svc) == sorted(first + second)
    found = landed.sweep(svc)
    assert found["enabled"] is False and found["removed"] == 0 and found["seen"] == 0
    assert landed_keys(svc) == sorted(first + second)
    assert [row for row in app.audit_log if row["action"] == landed.AUDIT_ACTION] == []
    assert not [line for line in app.logs if "landed retention" in line]


def test_old_objects_go_and_new_ones_stay(app, api, svc, push, clock):
    made = push[0]
    app.config["landed_retention_days"] = 30
    old = send(api, svc, clock, push, 3, "old")
    received = clock.now
    clock.advance(20 * DAY)
    new = send(api, svc, clock, push, 2, "new")

    # Day 29: nothing is old enough. The tick is what runs the sweep, once an hour.
    clock.now = received + 29 * DAY
    svc.tick(clock.now)
    assert landed_keys(svc) == sorted(old + new)
    assert not [row for row in app.audit_log if row["action"] == landed.AUDIT_ACTION]

    # Day 31: the first object is deleted, the one from day 20 stays.
    clock.now = received + 31 * DAY
    svc.tick(clock.now)
    assert landed_keys(svc) == new
    prefix = "collect/%s/custom_json/" % made["collect_rule_id"]
    lines = [line for line in app.logs if "landed retention" in line]
    assert len(lines) == 1 and "deleted 1 object(s)" in lines[0] and prefix in lines[0]
    assert "(30 days)" in lines[0]
    audits = [row for row in app.audit_log if row["action"] == landed.AUDIT_ACTION]
    assert len(audits) == 1 and audits[0]["outcome"] == "success"
    assert audits[0]["actor"]["type"] == "system" and audits[0]["target"] == "landed_objects"
    detail = audits[0]["detail"]
    assert (detail["removed"], detail["failed"], detail["retention_days"]) == (1, 0, 30)
    assert detail["bytes"] > 0 and detail["prefixes_total"] == 1
    assert detail["prefixes"][0]["prefix"] == prefix and detail["prefixes"][0]["objects"] == 1

    # Not again within the hour, and a sweep with nothing to delete writes nothing.
    svc.tick(clock.advance(600))
    svc.tick(clock.advance(3600))
    assert len([row for row in app.audit_log if row["action"] == landed.AUDIT_ACTION]) == 1
    assert landed_keys(svc) == new

    # Day 51 of the second object.
    svc.tick(clock.advance(31 * DAY))
    assert landed_keys(svc) == []
    assert len([row for row in app.audit_log if row["action"] == landed.AUDIT_ACTION]) == 2
    # Everything that was indexed is still there.
    assert messages(app) == ["new 0", "new 1", "old 0", "old 1", "old 2"]


def test_both_the_key_and_the_modification_time_must_be_old(app, svc, clock):
    app.config["landed_retention_days"] = 30
    rule = "collect/%s/" % new_id("cr")
    long_ago = datetime.fromtimestamp(clock.now - 90 * DAY, timezone.utc)
    yesterday = datetime.fromtimestamp(clock.now - DAY, timezone.utc)
    # Restored from a backup yesterday: the key is old, the file is not.
    restored = put(svc, object_key(rule, "okta:system", long_ago), clock.now - DAY)
    # Received yesterday on a store whose clock is wrong: the file looks old, the key not.
    skewed = put(svc, object_key(rule, "okta:system", yesterday), clock.now - 90 * DAY)
    both = put(svc, object_key(rule, "okta:system", long_ago), clock.now - 90 * DAY)
    found = landed.sweep(svc)
    assert (found["seen"], found["removed"]) == (3, 1)
    assert landed_keys(svc) == sorted([restored, skewed])
    assert both not in landed_keys(svc)

    # The hour of the key must be over for the whole retention: an object received at
    # 11:01 goes 30 days after 12:00, not 30 days after 11:00.
    hour = (clock.now // 3600) * 3600
    received = datetime.fromtimestamp(hour - 30 * DAY - 3540, timezone.utc)
    edge = put(svc, object_key(rule, "okta:system", received), clock.now - 90 * DAY)
    assert landed.sweep(svc, hour - 1)["removed"] == 0
    assert edge in landed_keys(svc)
    assert landed.sweep(svc, hour)["removed"] == 1
    assert edge not in landed_keys(svc)


# -- what is never deleted ------------------------------------------------------------------


def test_customer_files_in_the_same_store_are_never_touched(app, api, svc, push, clock,
                                                            bucket):
    """One folder is the system store and, through a local storage account, the bucket
    of a bucket connection. Retention deletes the landed objects and nothing else."""
    app.config["landed_retention_days"] = 1
    made = push[0]
    rule = made["collect_rule_id"]
    landed_before = send(api, svc, clock, push, 3, "pushed")
    long_ago = clock.now - 900 * DAY
    name = str(uuid.uuid4())
    good = "collect/%s/custom_json/2024/06/01/10/%s.ndjson.gz" % (rule, name)

    # The customer's own files, in the same folder, all older than the retention.
    root = root_of(svc)
    trail = write_trail(root, "20261220T1115Z_theirs", trail_records(3, start_minute=10))
    os.utime(os.path.join(root, trail), (long_ago, long_ago))
    theirs = [
        trail,
        put(svc, "exports/2024/06/01/app.ndjson.gz", long_ago),
        put(svc, "backup/" + good, long_ago),                       # a copy, kept elsewhere
        put(svc, "collect/export.ndjson.gz", long_ago),             # under collect/, by hand
        put(svc, "collect/%s/custom_json/2024/06/01/10/notes.ndjson.gz" % rule, long_ago),
        put(svc, good.replace(".ndjson.gz", ".json.gz"), long_ago),
        put(svc, good + ".bak", long_ago),
        put(svc, good.replace("/2024/06/01/10/", "/2024/06/31/10/"), long_ago),
        put(svc, good.replace(rule, "cr_mine"), long_ago),
        put(svc, good.replace("/custom_json/", "/"), long_ago),
    ]
    # And files in a folder of its own, read by a second bucket connection.
    apart = write_trail(bucket, "20261220T1116Z_apart", trail_records(2, start_minute=20))
    os.utime(os.path.join(str(bucket), apart), (long_ago, long_ago))

    # Both folders are read by bucket connections, with a backfill of what is there.
    for folder, label in ((root, "Same folder"), (str(bucket), "Own folder")):
        created = api("POST", "/v1/connections", {
            "source_type": "aws:cloudtrail", "method": "s3", "name": label, "backfill": True,
            "storage_account": {"type": "local", "path": folder}, "prefix": "AWSLogs/"})
        assert created.status == 201, created.json_body()
    svc.tick(clock.advance(10))
    assert len(app.engine.events("aws-cloudtrail")) == 5
    # A landed object of Trailgrep's own, old in its key and in its time.
    ours = put(svc, good, long_ago, [b'{"message": "old"}'])
    age(svc, landed_before, long_ago)
    theirs_before = {key: data for key, data in every_file(root).items() if key in theirs}
    apart_before = every_file(bucket)
    assert len(theirs_before) == len(theirs) and apart_before

    found = landed.sweep(svc, clock.advance(3 * DAY))
    assert found["removed"] == len(landed_before) + 1 and found["failed"] == 0
    assert found["ignored"] == 7      # the seven look-alikes under collect/
    after = every_file(root)
    assert ours not in after and not set(landed_before) & set(after)
    assert {key: data for key, data in after.items() if key in theirs} == theirs_before
    assert every_file(bucket) == apart_before
    # What the sweep reports never names a file of the customer.
    said = json.dumps([row for row in app.audit_log if row["action"] == landed.AUDIT_ACTION]
                      ) + "\n".join(line for line in app.logs if "landed retention" in line)
    assert "AWSLogs" not in said and "exports/" not in said and "notes" not in said
    assert [item["prefix"] for item in found["prefixes"]] == [
        "collect/%s/custom_json/" % rule]
    # The bucket connections still read their files: a new one arrives and is indexed.
    write_trail(root, "20261223T1200Z_new", trail_records(1, start_minute=40))
    for _ in range(2):
        svc.tick(clock.advance(120))
    assert len(app.engine.events("aws-cloudtrail")) == 6


def test_an_object_that_is_not_indexed_yet_is_kept(app, api, svc, push, clock, engine,
                                                   transport):
    app.config["landed_retention_days"] = 7
    transport.quiet()
    pulled = api("POST", "/v1/connections", PULL).json_body()
    engine.down = True
    transport.add(200, [{"uuid": "uuid-1", "published": "2026-12-20T11:50:00.000Z",
                         "eventType": "user.session.start",
                         "actor": {"alternateId": "alice@example.com"}}])
    _, token, path = push
    sent = api("POST", path, body=b'{"message": "waiting"}',
               headers={"Authorization": "Bearer %s" % token})
    assert sent.status == 200
    svc.tick(clock.advance(10))
    waiting = landed_keys(svc)
    assert len(waiting) == 2 and app.engine.events(INDEX) == []
    assert svc.state.pending_count(push[0]["id"]) == 1
    assert len(svc.state.get(pulled["id"])["pending"]["keys"]) == 1
    age(svc, waiting, clock.now)

    # The engine stays down for a month. Both objects are older than the retention.
    found = landed.sweep(svc, clock.advance(30 * DAY))
    assert (found["seen"], found["removed"], found["kept_pending"]) == (2, 0, 2)
    assert landed_keys(svc) == waiting
    assert not [row for row in app.audit_log if row["action"] == landed.AUDIT_ACTION]

    # The engine comes back. The tick indexes the events first and sweeps after that,
    # so the objects go only once what they hold is searchable.
    engine.down = False
    svc.tick(clock.advance(120))
    assert messages(app) == ["waiting"]
    assert [event["uuid"] for event in app.engine.events("okta-system")] == ["uuid-1"]
    assert landed_keys(svc) == []
    audit = [row for row in app.audit_log if row["action"] == landed.AUDIT_ACTION]
    assert len(audit) == 1 and audit[0]["detail"]["removed"] == 2
    assert audit[0]["detail"]["kept_pending"] == 0


class Stubborn(object):
    """A store that refuses to delete some keys."""

    def __init__(self, inner, refuse):
        self.inner = inner
        self.refuse = set(refuse)
        self.tried = []

    def list(self, prefix=""):
        return self.inner.list(prefix)

    def delete(self, key):
        self.tried.append(key)
        if key in self.refuse:
            raise IOError("Access Denied for\n%s" % (key,))
        return self.inner.delete(key)

    def __getattr__(self, name):
        return getattr(self.inner, name)


def test_one_object_that_cannot_be_deleted_does_not_stop_the_sweep(app, svc, clock):
    app.config["landed_retention_days"] = 30
    rule = "collect/%s/" % new_id("cr")
    keys = sorted(
        put(svc, object_key(rule, "okta:system",
                            datetime.fromtimestamp(clock.now - (90 + day) * DAY, timezone.utc)),
            clock.now - 90 * DAY) for day in range(5))
    store = svc.clients.system_store()
    stubborn = svc.clients._system_store = Stubborn(store, [keys[1]])
    found = landed.sweep(svc)
    assert sorted(stubborn.tried) == keys                 # every one was tried
    assert (found["removed"], found["failed"], found["error"]) == (4, 1, None)
    assert landed_keys(svc) == [keys[1]]
    failures = [line for line in app.logs if "could not delete" in line]
    assert len(failures) == 1 and keys[1] in failures[0] and "\n" not in failures[0]
    audit = [row for row in app.audit_log if row["action"] == landed.AUDIT_ACTION][-1]
    assert audit["outcome"] == "failure"
    assert (audit["detail"]["removed"], audit["detail"]["failed"]) == (4, 1)

    # The next sweep tries the one that was left, and can delete it now.
    stubborn.refuse.clear()
    assert landed.sweep(svc)["removed"] == 1 and landed_keys(svc) == []


def test_a_store_that_cannot_be_listed_is_logged_and_the_tick_goes_on(app, svc, clock):
    app.config["landed_retention_days"] = 30

    class Broken(object):
        def list(self, prefix=""):
            raise IOError("the bucket is not reachable")

    real = svc.clients.system_store()
    svc.clients._system_store = Broken()
    found = landed.sweep(svc)
    assert found["removed"] == 0 and "not reachable" in found["error"]
    assert any("stopped early" in line for line in app.logs)
    svc.clients._system_store = real
    assert svc.tick(clock.advance(10))["ran"] == 0


# -- search and re-indexing after the objects are gone ----------------------------------------


def test_an_index_built_before_answers_after_the_objects_are_gone(app, api, svc, push, clock):
    app.config["landed_retention_days"] = 30
    made = push[0]
    send(api, svc, clock, push, 3, "kept in the index")
    before = app.query(None, "_index=%s user=alice | stats count() as events" % INDEX)
    assert before.rows == [[3]]

    svc.tick(clock.advance(31 * DAY))
    assert landed_keys(svc) == []
    found = app.query(None, "_index=%s user=alice | stats count() as events" % INDEX)
    assert found.rows == [[3]]
    one = app.query(None, '_index=%s message="kept in the index 1"' % INDEX)
    assert [event["message"] for event in one.events] == ["kept in the index 1"]
    assert one.events[0]["_type"] == "custom:json"
    # The connection goes on: no error from the missing objects, and new events arrive.
    health = api("GET", "/v1/connections/%s/health" % made["id"]).json_body()
    assert health["errors"]["last_error"] is None and health["pending_objects"] == 0
    send(api, svc, clock, push, 1, "later")
    assert len(app.engine.events(INDEX)) == 4


def test_a_reindex_after_deletion_says_that_the_objects_are_gone(app, api, svc, push, clock):
    app.config["landed_retention_days"] = 30
    made = push[0]
    prefix = "collect/%s/" % made["collect_rule_id"]
    send(api, svc, clock, push, 3, "first")
    send(api, svc, clock, push, 2, "second")
    svc.tick(clock.advance(31 * DAY))
    assert landed_keys(svc) == [] and len(app.engine.events(INDEX)) == 5

    # Backfilling the connection again: nothing to read, and the estimate says why.
    estimate = api("POST", "/v1/backfills/estimate", {"connection_id": made["id"]}).json_body()
    assert estimate["objects"] == 0
    gone = estimate["removed_by_retention"]
    assert (gone["prefix"], gone["objects"], gone["retention_days"]) == (prefix, 2, 30)
    assert gone["bytes"] > 0 and gone["newest"] and gone["last_removed_at"]
    assert estimate["summary"].startswith("0 objects")
    assert ("2 objects that Trailgrep had written under %s were deleted by retention"
            % prefix) in estimate["summary"]
    assert "cannot be read again" in estimate["summary"]

    # A new index over the same objects, the way files are read again on purpose: a
    # storage account for the folder of the object store and a rule for the prefix.
    account = api("POST", "/v1/storage-accounts", {
        "name": "Object store", "type": "local", "path": root_of(svc)}).json_body()
    rule = api("POST", "/v1/index-rules", {
        "name": "App logs again", "source_type": "custom:json", "index": "custom-json-2",
        "storage_account_id": account["id"], "prefix": prefix})
    assert rule.status == 201, rule.json_body()
    started = api("POST", "/v1/backfills", {"index_rule_id": rule.json_body()["id"]})
    assert started.status == 201, started.json_body()
    assert started.json_body()["estimate"]["removed_by_retention"]["objects"] == 2
    svc.tick(clock.advance(10))
    done = api("GET", "/v1/backfills/%s" % started.json_body()["id"]).json_body()
    assert done["status"] == "done"
    progress = done["progress"]
    assert (progress["objects_total"], progress["objects_done"], progress["events"]) == (0, 0, 0)
    assert progress["removed_by_retention"]["objects"] == 2
    assert "were deleted by retention" in progress["warning"]
    assert "cannot be read again" in progress["warning"]
    assert app.engine.events("custom-json-2") == []
    # The first index is as it was: nothing was read twice.
    assert len(app.engine.events(INDEX)) == 5

    # A rule over a prefix nothing was deleted from says nothing about retention.
    other = api("POST", "/v1/index-rules", {
        "name": "Elsewhere", "source_type": "custom:json", "index": "custom-json-3",
        "storage_account_id": account["id"], "prefix": "exports/"}).json_body()
    plain = api("POST", "/v1/backfills/estimate", {"index_rule_id": other["id"]}).json_body()
    assert "removed_by_retention" not in plain and "retention" not in plain["summary"]


def test_a_backfill_that_reads_what_is_left_names_what_is_gone(app, api, svc, push, clock):
    app.config["landed_retention_days"] = 30
    made = push[0]
    send(api, svc, clock, push, 3, "old")
    clock.advance(20 * DAY)
    send(api, svc, clock, push, 2, "new")
    svc.tick(clock.advance(12 * DAY))           # day 32 of the first, day 12 of the second
    assert len(landed_keys(svc)) == 1

    account = api("POST", "/v1/storage-accounts", {
        "name": "Object store", "type": "local", "path": root_of(svc)}).json_body()
    rule = api("POST", "/v1/index-rules", {
        "name": "App logs again", "source_type": "custom:json", "index": "custom-json-2",
        "storage_account_id": account["id"],
        "prefix": "collect/%s/" % made["collect_rule_id"]}).json_body()
    started = api("POST", "/v1/backfills", {"index_rule_id": rule["id"]}).json_body()
    assert started["estimate"]["objects"] == 1
    assert started["estimate"]["removed_by_retention"]["objects"] == 1
    svc.tick(clock.advance(10))
    done = api("GET", "/v1/backfills/%s" % started["id"]).json_body()
    assert done["status"] == "done" and done["progress"]["events"] == 2
    assert messages(app, "custom-json-2") == ["new 0", "new 1"]
    assert done["progress"]["warning"].startswith(
        "1 object that Trailgrep had written under collect/%s/ was deleted by retention"
        % made["collect_rule_id"])
