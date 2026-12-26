"""Pause and resume, rotate, change, delete, and what each role may do."""

import json

import pytest

from connections_conftest import trail_records, write_trail
from trailgrep.api import Request, dispatch

PULL = {"source_type": "okta:system", "method": "pull", "name": "Okta",
        "config": {"domain": "example.okta.com", "api_token": "old-token-0001"}}
PUSH = {"source_type": "custom:json", "method": "push", "name": "App logs"}
EVENT = {"uuid": "uuid-1", "published": "2026-12-20T11:50:00.000Z",
         "eventType": "user.session.start", "actor": {"alternateId": "alice@example.com"}}


def _pull(api, **more):
    created = api("POST", "/v1/connections", dict(PULL, skip_checks=True, **more))
    assert created.status == 201, created.json_body()
    return created.json_body()


def test_pause_stops_collection_and_resume_continues(app, api, svc, transport, clock):
    made = _pull(api)
    paused = api("POST", "/v1/connections/%s/pause" % made["id"])
    assert paused.status == 200
    body = paused.json_body()
    assert (body["state"], body["status"], body["health"]["status"]) == (
        "paused", "paused", "paused")
    assert "resume" in body["reason"] and body["reason"] == body["health"]["reason"]
    assert svc.store.get("collect_rules", made["collect_rule_id"]).body["enabled"] is False
    assert svc.store.get("index_rules", made["index_rule_id"]).body["enabled"] is False
    for _ in range(3):
        svc.tick(clock.advance(120))
    assert transport.requests == []            # the vendor was never asked
    assert api("POST", "/v1/connections/%s/pause" % made["id"]).json_body()[
        "state"] == "paused"                   # pausing twice is fine
    listed = api("GET", "/v1/connections?state=paused").json_body()
    assert [item["id"] for item in listed["items"]] == [made["id"]] and listed["total"] == 1
    assert api("GET", "/v1/connections?state=active").json_body()["items"] == []

    resumed = api("POST", "/v1/connections/%s/resume" % made["id"])
    assert (resumed.json_body()["state"], resumed.json_body()["status"]) == (
        "active", "waiting")
    assert svc.store.get("collect_rules", made["collect_rule_id"]).body["enabled"] is True
    transport.add(200, [EVENT])
    svc.tick(clock.advance(10))
    assert [event["uuid"] for event in app.engine.events("okta-system")] == ["uuid-1"]
    assert api("GET", "/v1/connections/%s" % made["id"]).json_body()["health"][
        "status"] == "healthy"


def test_a_paused_push_connection_refuses_events(api):
    made = api("POST", "/v1/connections", PUSH).json_body()
    token = made["receiver"]["token"]
    path = "/v1/collect/http/%s" % made["receiver"]["id"]
    api("POST", "/v1/connections/%s/pause" % made["id"])
    refused = api("POST", path, {"n": 1}, headers={"Authorization": "Bearer " + token})
    assert refused.status == 503 and refused.json_body()["error"]["code"] == "paused"
    assert "/resume" in refused.json_body()["error"]["message"]
    hec = api("POST", "/services/collector/event", body=b'{"event": {"n": 1}}',
              headers={"Authorization": "Splunk " + token})
    assert (hec.status, hec.json_body()) == (503, {"text": "Server is busy", "code": 9})
    api("POST", "/v1/connections/%s/resume" % made["id"])
    accepted = api("POST", path, {"n": 1}, headers={"Authorization": "Bearer " + token})
    assert accepted.status == 200 and accepted.json_body()["accepted"] == 1


def test_rotate_push_keeps_the_old_token_until_the_new_one_is_used(api):
    made = api("POST", "/v1/connections", PUSH).json_body()
    old = made["receiver"]["token"]
    path = "/v1/collect/http/%s" % made["receiver"]["id"]

    def send(token):
        return api("POST", path, {"n": 1}, headers={"Authorization": "Bearer " + token}).status

    rotated = api("POST", "/v1/connections/%s/rotate" % made["id"]).json_body()
    new = rotated["receiver"]["token"]
    assert new != old and rotated["receiver"]["rotation_pending"] is True
    assert rotated["rotated"] is True and rotated["secret"] == new
    assert rotated["credential"] == {"kind": "push_token", "expires_at": None,
                                     "last_rotated_at": "2026-12-20T12:00:00Z"}
    assert new in rotated["receiver"]["senders"]["curl"]["text"]
    assert "Both tokens work" in rotated["rotation"]
    assert send(old) == 200                 # the sender has not been changed yet
    assert send(new) == 200                 # the first event with the new token
    assert send(old) == 403                 # ... ends the old one
    assert send(new) == 200
    assert api("GET", "/v1/connections/%s" % made["id"]).json_body()["receiver"][
        "rotation_pending"] is False

    # A leaked token is dropped at once.
    revoked = api("POST", "/v1/connections/%s/rotate" % made["id"],
                  {"revoke_old": True}).json_body()
    assert send(new) == 403 and send(revoked["receiver"]["token"]) == 200


def test_rotate_pull_checks_the_new_credentials_before_dropping_the_old(
        app, api, svc, transport, clock):
    made = _pull(api, credential_expires_at="2026-12-25T00:00:00Z")
    url = "/v1/connections/%s/rotate" % made["id"]

    def stored():
        return svc.store.reveal("collect_rules", made["collect_rule_id"]).body["config"]

    transport.add(401, {"errorCode": "E0000011", "errorSummary": "Invalid token provided"})
    refused = api("POST", url, {"config": {"api_token": "bad-token-0002"}})
    assert refused.status == 422
    error = refused.json_body()["error"]
    assert error["code"] == "checks_failed" and "still uses the old ones" in error["message"]
    failed = [check for check in error["checks"] if not check["ok"]][0]
    assert failed["id"] == "read" and "HTTP 401" in failed["detail"] and failed["fix"]
    assert "bad-token-0002" not in refused.data().decode("utf-8")
    assert transport.requests[-1].headers["Authorization"] == "SSWS bad-token-0002"
    assert stored()["credentials"] == {"api_token": "old-token-0001"}

    transport.add(200, [])
    done = api("POST", url, {"config": {"api_token": "new-token-0003"},
                             "credential_expires_at": "2027-06-30T00:00:00Z"})
    assert done.status == 200, done.json_body()
    assert "new-token-0003" not in done.data().decode("utf-8")
    assert done.json_body()["credential_expires_at"] == "2027-06-30T00:00:00Z"
    assert done.json_body()["rotated"] is True and done.json_body()["credential"] == {
        "kind": "api_credentials", "expires_at": "2027-06-30T00:00:00Z",
        "last_rotated_at": "2026-12-20T12:00:00Z"}
    assert all(check["ok"] for check in done.json_body()["checks"])
    assert stored()["credentials"] == {"api_token": "new-token-0003"}
    assert stored()["domain"] == "example.okta.com"

    transport.add(200, [EVENT])
    svc.tick(clock.advance(10))
    assert transport.requests[-1].headers["Authorization"] == "SSWS new-token-0003"

    nothing = api("POST", url, {})
    assert nothing.status == 400 and "`config`" in nothing.json_body()["error"]["message"]


def test_rotate_storage_checks_access_first(api, svc, bucket, trail_draft, tmp_path):
    write_trail(bucket, "20261220T1115Z_a", trail_records(1))
    made = api("POST", "/v1/connections", dict(trail_draft, name="Trail")).json_body()
    url = "/v1/connections/%s/rotate" % made["id"]
    missing = api("POST", url, {"path": str(tmp_path / "nowhere")})
    assert missing.status == 422
    assert "There is no folder" in missing.json_body()["error"]["checks"][0]["detail"]
    assert svc.store.get("storage_accounts", made["storage_account_id"]).body[
        "path"] == str(bucket)
    other = tmp_path / "moved"
    other.mkdir()
    moved = api("POST", url, {"path": str(other)})
    assert moved.status == 200 and moved.json_body()["storage_account"]["path"] == str(other)
    assert api("POST", url, {}).status == 400


def test_update_changes_settings_and_refuses_what_cannot_change(api, svc):
    made = _pull(api)
    url = "/v1/connections/%s" % made["id"]
    changed = api("PUT", url, {
        "name": "Okta production", "expected_cadence": "15m", "interval": "5m",
        "transforms": [{"type": "drop_fields", "fields": ["debug"]}],
        "config": {"lookback_hours": 6}})
    assert changed.status == 200, changed.json_body()
    body = changed.json_body()
    assert body["name"] == "Okta production" and body["expected_cadence"] == "15m"
    assert body["interval"] == "5m" and body["config"]["lookback_hours"] == 6
    assert body["transforms"] == [{"type": "drop_fields", "fields": ["debug"]}]
    assert svc.store.get("index_rules", made["index_rule_id"]).body["name"] == "Okta production"
    kept = svc.store.reveal("collect_rules", made["collect_rule_id"]).body["config"]
    assert kept["credentials"] == {"api_token": "old-token-0001"}
    cleared = api("PUT", url, {"expected_cadence": None, "transforms": None}).json_body()
    assert cleared["expected_cadence"] is None and cleared["transforms"] == []

    for body, words in (
            ({"index": "other"}, "cannot be changed after a connection is created"),
            ({"method": "push"}, "cannot be changed after a connection is created"),
            ({"retention_days": 30}, "PATCH /v1/indexes/okta-system"),
            ({"status": "paused"}, "/pause"),
            ({"config": {"api_token": "sneaky-0004"}}, "/rotate"),
            ({"expected_cadence": "soon"}, "for example 5m"),
            ({"transforms": [{"type": "no_such_step"}]}, "transform step cannot be used"),
            ({"interval": "1s"}, "at least 10 seconds")):
        refused = api("PUT", url, body)
        assert refused.status == 400, body
        assert words in refused.json_body()["error"]["message"], body
    other = _pull(api, name="Second")
    clash = api("PUT", "/v1/connections/%s" % other["id"], {"name": "Okta production"})
    assert clash.status == 409 and "already exists" in clash.json_body()["error"]["message"]
    stale = api("PUT", url, {"name": "Again", "version": 1})
    assert stale.status == 409


def test_delete_asks_for_the_name(app, api, svc, bucket, trail_draft, clock):
    made = api("POST", "/v1/connections", dict(trail_draft, name="Trail")).json_body()
    write_trail(bucket, "20261220T1200Z_new", trail_records(2))
    svc.tick(clock.advance(10))
    url = "/v1/connections/%s" % made["id"]
    for body in (None, {}, {"name": "trail"}, {"name": "Other"}):
        refused = api("DELETE", url, body)
        assert refused.status == 400
        error = refused.json_body()["error"]
        # The refusal says exactly what to send, in words and as a value.
        assert error["expected"] == {"name": "Trail"} and error["field"] == "name"
        assert "DELETE %s with the JSON body {\"name\": \"Trail\"}" % url in error["message"]
        assert error["reason"] == ("confirmation_mismatch" if body else
                                   "confirmation_required")
    assert svc.store.count("connections") == 1

    deleted = api("DELETE", url, {"name": "Trail"})
    assert deleted.status == 200
    body = deleted.json_body()
    assert body["id"] == made["id"] and body["name"] == "Trail"
    assert body["deleted"] is True and body["kept"] == {
        "index": "aws-cloudtrail", "storage_account_id": made["storage_account_id"]}
    assert svc.store.count("connections") == 0 and svc.store.count("index_rules") == 0
    assert svc.store.count("storage_accounts") == 1
    assert len(app.engine.events("aws-cloudtrail")) == 2   # indexed events stay
    assert svc.state.get(made["id"]) == {}
    assert api("GET", url).status == 404
    gone = api("DELETE", url, {"name": "Trail"})
    assert gone.status == 404 and "GET /v1/connections" in gone.json_body()["error"]["message"]
    svc.tick(clock.advance(10))                            # nothing left to run


def test_create_refusals_say_what_to_do(api, bucket, trail_draft):
    cases = [
        ({"method": "s3"}, "not a source type Trailgrep knows"),
        ({"source_type": "aws:cloudtrail", "method": "pull", "name": "x"},
         "cannot be connected by `pull`. AWS CloudTrail has no API that Trailgrep can poll. "
         "Use s3 (files in a bucket or folder) instead: send \"method\": \"s3\"."),
        (dict(trail_draft), "Give the connection a `name`"),
        ({"source_type": "aws:cloudtrail", "name": "x"}, "send `storage_account_id`"),
        (dict(trail_draft, name="x", index="Bad Index"), "lowercase letter"),
        (dict(trail_draft, name="x", retention_days=0), "at least 1"),
        (dict(trail_draft, name="x", format="xml"), "`format` must be one of"),
        (dict(trail_draft, name="x", key_regex="("), "not a valid regular expression"),
        (dict(trail_draft, name="x", prefix="/AWSLogs"), "prefix"),
        (dict(trail_draft, name="x", storage_account={"type": "local", "path": "relative"}),
         "absolute folder"),
        (dict(trail_draft, name="x", storage_account={
            "bucket": "logs-example", "role_arn": "arn:aws:iam::111122223333:role/trailgrep"}),
         "external ID"),
        (dict(trail_draft, name="x", storage_account_id="sa_missing", storage_account=None),
         "no storage account"),
        (dict(PUSH, backfill=True), "Only an S3 connection can backfill"),
    ]
    for body, words in cases:
        refused = api("POST", "/v1/connections", body)
        assert refused.status in (400, 404), (body, refused.json_body())
        assert words in refused.json_body()["error"]["message"], (words, refused.json_body())
    api("POST", "/v1/connections", dict(trail_draft, name="Trail"))
    twice = api("POST", "/v1/connections", dict(trail_draft, name="Trail"))
    assert twice.status == 409 and "Choose another name" in twice.json_body()["error"]["message"]
    # A failing check stops create, unless the caller chooses to save anyway.
    nowhere = dict(trail_draft, name="Nowhere",
                   storage_account={"type": "local", "path": str(bucket) + "-missing"})
    failed = api("POST", "/v1/connections", nowhere)
    assert failed.status == 422 and failed.json_body()["error"]["checks"][0]["ok"] is False
    assert "skip_checks" in failed.json_body()["error"]["message"]
    assert api("POST", "/v1/connections", dict(nowhere, skip_checks=True)).status == 201


def test_a_folder_deep_in_a_tree_can_be_connected(api, svc, tmp_path, trail_draft):
    """A storage account that is given no name is named after its folder, and a name
    holds 128 characters. A folder with a longer path was refused with "name is not
    valid", about a name nobody had typed. (The unit tests met it where the temporary
    folder of the machine has a long path.)"""
    deep = tmp_path / ("d" * 70) / ("e" * 130) / "logs"
    deep.mkdir(parents=True)
    assert len(str(deep)) > 150
    write_trail(deep, "20261220T1115Z_a", trail_records(1))
    account = {"type": "local", "path": str(deep)}
    made = api("POST", "/v1/connections", dict(trail_draft, name="Deep", storage_account=account))
    assert made.status == 201, made.json_body()
    stored = svc.store.get("storage_accounts", made.json_body()["storage_account_id"]).body
    assert stored["path"] == str(deep), "the folder itself is kept whole"
    assert stored["name"] == "..." + str(deep)[-117:] and len(stored["name"]) == 120
    # A second folder whose path ends the same gets the next name, which fits too.
    twin = tmp_path / ("x" * 70) / ("e" * 130) / "logs"
    twin.mkdir(parents=True)
    write_trail(twin, "20261220T1115Z_a", trail_records(1))
    again = api("POST", "/v1/connections", dict(
        trail_draft, name="Deep too", storage_account={"type": "local", "path": str(twin)}))
    assert again.status == 201, again.json_body()
    other = svc.store.get("storage_accounts", again.json_body()["storage_account_id"]).body
    assert other["name"] == stored["name"] + " (2)" and other["path"] == str(twin)
    # A name somebody typed is theirs: one that is too long is still refused.
    long_name = dict(account, path=str(tmp_path), name="n" * 129)
    typed = api("POST", "/v1/connections", dict(trail_draft, name="Typed",
                                                storage_account=long_name))
    assert typed.status == 400 and typed.json_body()["error"]["field"] == "name"


WRITES = [("POST", "/v1/connections", PUSH), ("POST", "/v1/connections/test", PUSH),
          ("POST", "/v1/connections/discover", {}), ("POST", "/v1/connections/preview", PUSH),
          ("POST", "/v1/connections/estimate", {}), ("PUT", "/v1/connections/{id}", {}),
          ("DELETE", "/v1/connections/{id}", {"name": "App logs"}),
          ("POST", "/v1/connections/{id}/pause", None),
          ("POST", "/v1/connections/{id}/resume", None),
          ("POST", "/v1/connections/{id}/rotate", None),
          ("POST", "/v1/storage-accounts", {}), ("POST", "/v1/storage-accounts/link", {}),
          ("PUT", "/v1/storage-accounts/sa_x", {}), ("DELETE", "/v1/storage-accounts/sa_x", None),
          ("POST", "/v1/storage-accounts/sa_x/test", None),
          ("POST", "/v1/index-rules", {}), ("POST", "/v1/index-rules/preview", {}),
          ("PUT", "/v1/index-rules/ir_x", {}), ("DELETE", "/v1/index-rules/ir_x", None),
          ("POST", "/v1/collect-rules", {}), ("PUT", "/v1/collect-rules/cr_x", {}),
          ("DELETE", "/v1/collect-rules/cr_x", None), ("POST", "/v1/backfills", {}),
          ("POST", "/v1/backfills/estimate", {}), ("DELETE", "/v1/backfills/bf_x", None)]
READS = ["/v1/sources", "/v1/connections", "/v1/connections/{id}",
         "/v1/connections/{id}/health", "/v1/storage-accounts", "/v1/index-rules",
         "/v1/collect-rules", "/v1/backfills"]


def _principal(app, username, role):
    app.auth.create_user(username, "correct horse battery staple 42", roles=[role])
    _token, principal = app.auth.login(username, "correct horse battery staple 42")
    return principal


def test_a_reader_may_read_and_may_not_change(app, api, router, svc):
    made = api("POST", "/v1/connections", PUSH).json_body()
    reader = _principal(app, "reader@example.com", "reader")
    for path in READS:
        allowed = api("GET", path.format(id=made["id"]), principal=reader)
        assert allowed.status == 200, path
    for method, path, body in WRITES:
        refused = api(method, path.format(id=made["id"]), body, principal=reader)
        assert refused.status == 403, (method, path)
        assert refused.json_body()["error"]["needs"] == ["connections:write"]
    assert svc.store.count("connections") == 1
    assert svc.store.get("connections", made["id"]).body["status"] == "active"

    # A role without connections:read sees nothing here; push still needs only its token.
    sender = _principal(app, "sender@example.com", "ingest")
    for path in READS:
        refused = api("GET", path.format(id=made["id"]), principal=sender)
        assert refused.status == 403 and refused.json_body()["error"]["needs"] == [
            "connections:read"]

    # No caller at all: 401 on the API, while the receivers ask for their own token.
    for method, path in (("GET", "/v1/connections"), ("POST", "/v1/connections")):
        anonymous = dispatch(app, router, Request.build(method, path, json_body={}))
        assert anonymous.status == 401
    push = dispatch(app, router, Request.build(
        "POST", "/v1/collect/http/%s" % made["receiver"]["id"], json_body={"n": 1}))
    assert push.status == 401 and "receiver token" in json.loads(push.data())["error"]["message"]
    accepted = dispatch(app, router, Request.build(
        "POST", "/v1/collect/http/%s" % made["receiver"]["id"], json_body={"n": 1},
        headers={"Authorization": "Bearer " + made["receiver"]["token"]}))
    assert accepted.status == 200
    health = dispatch(app, router, Request.build("GET", "/services/collector/health"))
    assert health.status == 200


@pytest.mark.parametrize("path", ["/v1/connections/con_missing",
                                  "/v1/connections/con_missing/health",
                                  "/v1/storage-accounts/sa_missing",
                                  "/v1/index-rules/ir_missing", "/v1/collect-rules/cr_missing",
                                  "/v1/backfills/bf_missing"])
def test_unknown_ids_say_where_to_look(api, path):
    missing = api("GET", path)
    assert missing.status == 404
    message = missing.json_body()["error"]["message"]
    assert "There is no" in message and "lists them" in message
