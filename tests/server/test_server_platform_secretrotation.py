"""Rotating the key that encrypts stored secrets: `GET /v1/admin/secrets` says which key
each stored value is under, `POST /v1/admin/secrets/rotate` re-encrypts them with the
current key. Administrators only, audited, safe to repeat, and no key or secret ever in
a request or an answer."""

import json

from server_testlib import (PASSWORD, Client, Clock, audit_events, error_code,
                            error_message, make_app)

OLD_KEY = "old-test-key-0123456789abcdef-OLD"
NEW_KEY = "new-test-key-0123456789abcdef-NEW"
THIRD_KEY = "third-test-key-0123456789abcdef-3"
WEBHOOK = "https://hooks.example.com/services/T0/B0/inline-secret-value"
ANYWHERE = {"password_iterations": 1000, "setup_from_anywhere": True}


def start(tmp_path, env, clock=None):
    app = make_app(tmp_path, clock=clock or Clock(), env=env, auth_overrides=ANYWHERE)
    admin = Client(app)
    return app, admin


def seeded(tmp_path):
    """A data directory whose two secrets were stored under OLD_KEY, then a server
    started the way the docs say: the new key current, the old one beside it."""
    app, admin = start(tmp_path, {"TRAILGREP_SECRET_KEY": OLD_KEY})
    assert admin.setup(password=PASSWORD).status == 201
    app.store.create("sinks", {"name": "secops-slack", "type": "slack",
                               "config": {"webhook_url": WEBHOOK}}, actor="usr_test")
    app.store.create("sinks", {"name": "ops-webhook", "type": "webhook",
                               "config": {"url": "https://example.com/hook",
                                          "token": "env:TRAILGREP_SECRET_OPS_HOOK"}}, actor="usr_test")
    app.store.create("sso_connections", {"name": "okta", "issuer": "https://example.okta.com",
                                         "client_id": "0oa1example",
                                         "client_secret": "sso-client-secret-value"},
                     actor="usr_test")
    old_id = app.store.box.key_id
    app.close()
    app, admin = start(tmp_path, {"TRAILGREP_SECRET_KEY": NEW_KEY,
                                  "TRAILGREP_SECRET_KEY_OLD": OLD_KEY})
    assert admin.login("root@example.com").status == 200
    return app, admin, old_id


def stored_text(app):
    """Everything the two tables hold, as stored."""
    with app.store.transaction() as conn:
        rows = conn.execute("SELECT body FROM sinks").fetchall() + \
            conn.execute("SELECT body FROM sso_connections").fetchall()
    return "\n".join(row[0] for row in rows)


def test_status_says_which_key_each_stored_secret_is_under(tmp_path):
    app, admin, old_id = seeded(tmp_path)
    try:
        answer = admin.get("/v1/admin/secrets")
        assert answer.status == 200
        body = answer.json_body()
        new_id = app.store.box.key_id
        assert new_id != old_id
        assert body["key_set"] is True and body["key_id"] == new_id
        assert body["old_key_ids"] == [old_id]
        assert (body["values"], body["current"], body["old"], body["unreadable"]) == (2, 0, 2, 0)
        assert body["references"] == 1 and body["needs_rotation"] is True
        assert body["keys"] == [{"key_id": old_id, "values": 2, "state": "old"}]
        assert sorted((item["kind"], item["name"], item["path"], item["state"])
                      for item in body["items"]) == [
            ("sinks", "secops-slack", "config.webhook_url", "old"),
            ("sso_connections", "okta", "client_secret", "old")]
        assert all(item["key_id"] == old_id and item["id"] for item in body["items"])
        assert body["truncated"] is False
        # Fingerprints only: no key, no secret, no encrypted value.
        text = json.dumps(body)
        for secret in (OLD_KEY, NEW_KEY, "inline-secret-value", "sso-client-secret-value",
                       "enc:v1:", "TRAILGREP_SECRET_OPS_HOOK"):
            assert secret not in text
    finally:
        app.close()


def test_rotate_moves_every_value_to_the_current_key_and_they_still_read(tmp_path):
    app, admin, old_id = seeded(tmp_path)
    try:
        new_id = app.store.box.key_id
        assert "enc:v1:%s:" % old_id in stored_text(app)
        done = admin.post("/v1/admin/secrets/rotate", {})
        assert done.status == 200, done.json_body()
        assert done.json_body() == {
            "rotated": 2, "key_id": new_id, "old_key_ids": [old_id],
            "old_keys_still_needed": False,
            "status": {"values": 2, "current": 2, "old": 0, "unreadable": 0,
                       "references": 1, "needs_rotation": False}}
        text = stored_text(app)
        assert "enc:v1:%s:" % old_id not in text and text.count("enc:v1:%s:" % new_id) == 2
        after = admin.get("/v1/admin/secrets").json_body()
        assert after["items"] == [] and after["keys"] == [
            {"key_id": new_id, "values": 2, "state": "current"}]
        app.close()

        # The old key is removed, as the answer said it could be. Everything still reads.
        app, admin = start(tmp_path, {"TRAILGREP_SECRET_KEY": NEW_KEY})
        sink = app.store.list_all("sinks", {"name": "secops-slack"})[0]
        assert app.store.reveal("sinks", sink.id).body["config"]["webhook_url"] == WEBHOOK
    finally:
        app.close()


def test_rotating_again_changes_nothing_and_says_so(tmp_path):
    app, admin, _ = seeded(tmp_path)
    try:
        assert admin.post("/v1/admin/secrets/rotate", {}).json_body()["rotated"] == 2
        before = stored_text(app)
        again = admin.post("/v1/admin/secrets/rotate")          # no body at all
        assert again.status == 200 and again.json_body()["rotated"] == 0
        assert stored_text(app) == before
    finally:
        app.close()


def test_a_repeat_with_the_same_idempotency_key_is_answered_from_the_first(tmp_path):
    app, admin, _ = seeded(tmp_path)
    try:
        headers = {"Idempotency-Key": "rotate-2026-12-24"}
        first = admin.post("/v1/admin/secrets/rotate", {}, headers=headers)
        second = admin.post("/v1/admin/secrets/rotate", {}, headers=headers)
        assert first.json_body()["rotated"] == 2
        assert second.json_body() == first.json_body()           # not "0": the stored answer
        events = [event for event in audit_events(app) if event["action"] == "secrets.rotate"]
        assert len(events) == 1
    finally:
        app.close()


def test_every_rotation_is_in_the_audit_log_with_who_and_how_many(tmp_path):
    app, admin, _ = seeded(tmp_path)
    try:
        admin.post("/v1/admin/secrets/rotate", {})
        admin.post("/v1/admin/secrets/rotate", {})
        events = [event for event in audit_events(app) if event["action"] == "secrets.rotate"]
        assert [event["outcome"] for event in events] == ["success", "success"]
        assert sorted(event["detail"]["values"] for event in events) == [0, 2]
        for event in events:
            assert event["actor"]["id"].startswith("usr_")
            assert event["detail"]["key_id"] == app.store.box.key_id
            assert event["detail"].get("request_id")
        text = json.dumps(events)
        assert OLD_KEY not in text and NEW_KEY not in text and "inline-secret" not in text
    finally:
        app.close()


def test_only_an_administrator_may_look_or_rotate(tmp_path):
    app, admin, _ = seeded(tmp_path)
    try:
        app.auth.create_user("ann@example.com", password=PASSWORD, roles=["analyst"])
        ann = Client(app)
        assert ann.login("ann@example.com").status == 200
        for answer in (ann.get("/v1/admin/secrets"), ann.post("/v1/admin/secrets/rotate", {})):
            assert answer.status == 403
        assert Client(app).get("/v1/admin/secrets").status == 401
        assert Client(app).post("/v1/admin/secrets/rotate", {}).status == 401
        assert admin.get("/v1/admin/secrets").json_body()["old"] == 2    # nothing moved
        denied = [event for event in audit_events(app) if event["action"] == "access.denied"]
        assert any("/v1/admin/secrets/rotate" in json.dumps(event) for event in denied)
    finally:
        app.close()


def test_a_value_under_a_key_the_server_was_not_given_stops_the_rotation(tmp_path):
    app, admin, old_id = seeded(tmp_path)
    app.close()
    # Started with a third key and without the one the values are under.
    app, admin = start(tmp_path, {"TRAILGREP_SECRET_KEY": THIRD_KEY,
                                  "TRAILGREP_SECRET_KEY_OLD": NEW_KEY})
    try:
        assert admin.login("root@example.com").status == 200
        before = stored_text(app)
        status = admin.get("/v1/admin/secrets").json_body()
        assert status["unreadable"] == 2 and status["needs_rotation"] is False
        assert {item["state"] for item in status["items"]} == {"unreadable"}
        refused = admin.post("/v1/admin/secrets/rotate", {})
        assert refused.status == 409 and error_code(refused) == "old_key_missing"
        assert old_id in error_message(refused) and "Nothing was changed" in error_message(refused)
        assert "TRAILGREP_SECRET_KEY_OLD" in error_message(refused)
        assert stored_text(app) == before
        failed = [event for event in audit_events(app)
                  if event["action"] == "secrets.rotate" and event["outcome"] == "failure"]
        assert len(failed) == 1 and failed[0]["detail"]["missing_key_ids"] == [old_id]
    finally:
        app.close()


def test_without_a_key_there_is_nothing_to_rotate(tmp_path):
    app, admin = start(tmp_path, {})
    try:
        assert admin.setup(password=PASSWORD).status == 201
        status = admin.get("/v1/admin/secrets").json_body()
        assert status["key_set"] is False and status["key_id"] is None and status["values"] == 0
        refused = admin.post("/v1/admin/secrets/rotate", {})
        assert refused.status == 409 and error_code(refused) == "secret_key_missing"
    finally:
        app.close()


def test_the_list_of_waiting_values_can_be_cut_short(tmp_path):
    app, admin, _ = seeded(tmp_path)
    try:
        cut = admin.get("/v1/admin/secrets?limit=1").json_body()
        assert len(cut["items"]) == 1 and cut["truncated"] is True and cut["old"] == 2
        for bad in ("0", "abc", "5001"):
            answer = admin.get("/v1/admin/secrets?limit=%s" % bad)
            assert answer.status == 400 and error_code(answer) == "invalid_request"
    finally:
        app.close()


def test_a_body_larger_than_a_few_fields_is_refused(tmp_path):
    app, admin, _ = seeded(tmp_path)
    try:
        answer = admin.post("/v1/admin/secrets/rotate", {"new_key": "x" * 5000})
        assert answer.status == 413
        assert admin.get("/v1/admin/secrets").json_body()["old"] == 2
    finally:
        app.close()
