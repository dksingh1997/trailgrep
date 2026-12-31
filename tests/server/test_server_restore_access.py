"""Access that was taken away after a backup, and a restore of that backup.

`docs/site/admin/api-keys.md`, "Revoking": "A revoked key is deleted and stops working
on the next request." `docs/site/admin/audit.md`: "The audit log records every change
to the workspace, every sign-in and every refused request, with who did it and when."

`trailgrep restore` puts back the `trailgrep.db` of the backup, and with it every API
key, session, user and role as they were then. Before this was looked at, a key that was
revoked since (because it leaked), a session that an administrator ended and a user who
was deleted were valid again, the command named none of them, the status of the
restored server was `ok` and the audit log held no event for the restore.

The first four tests are the ones that showed it (the restore hunt's finding 2): three
that failed and the same steps without the restore, which passed. Each of the three
passes when the credential is refused after the restore, or when the operator is told:
by the restore command, or by a status that is not `ok`. The tests after them hold the
restore to what was decided: what took access away since the backup stays taken away.
"""

import sqlite3

from server_restorelib import (OPERATOR, OTHER_PASSWORD, PASSWORD, Caller, Clock, audit_log,
                               backup, cli, ok, restore, restored, search, start, status_of,
                               waiting)
from server_testlib import Client
from trailgrep.server import backup as engine

ANN = "ann@example.com"
SAYS = ("revoke", "api key", "session", "credential", "sign in", "sign-in")


def _server_with_ann(data, clock):
    """A server with a second administrator `ann`, her API key and her browser session.
    Returns `(app, the bootstrap caller, ann's user id, key id, key, browser)`."""
    app = start(data, clock)
    root = Caller(app)
    user = ok(root.post("/v1/users", {"username": ANN, "password": PASSWORD,
                                      "roles": ["admin"]}))
    made = ok(root.post("/v1/api-keys", {"name": "ci", "user_id": user["id"],
                                         "roles": ["admin"]}))
    browser = Client(app)
    assert browser.login(ANN, PASSWORD).status == 200
    assert Caller(app, made["key"]).get("/v1/me").status == 200
    assert browser.get("/v1/me").status == 200
    return app, root, user["id"], made["id"], made["key"], browser


def _told(said, status):
    """Whether the operator was told that credentials came back: the restore command
    says so, or the restored server's status is not `ok`. `said` is what the command
    printed, without the paths in it (the temp folder carries the name of the test)."""
    return any(word in said.lower() for word in SAYS) or status.get("status") != "ok"


def _restore(tmp_path, data, *flags):
    """`trailgrep restore --force` of the nightly backup; what it printed, with the
    temp folder written as `~`."""
    return restore(data, tmp_path / "night.tar.gz", *flags).replace(str(tmp_path), "~")


# ------------------------------------------------------------- what the hunt showed


def test_an_api_key_revoked_after_the_backup_does_not_work_after_a_restore(tmp_path):
    """What a user loses: the revocation of a leaked key. The key was revoked after the
    nightly backup, was refused from then on, and after a restore of that backup it
    read everything its owner may read again. Nothing said so."""
    data, clock = tmp_path / "data", Clock()
    app, root, user_id, key_id, key, _ = _server_with_ann(data, clock)
    backup(data, tmp_path / "night.tar.gz")
    assert root.delete("/v1/api-keys/%s" % key_id).status == 200      # it leaked
    assert Caller(app, key).get("/v1/me").status == 401
    clock.advance(5)
    app.services["sysindex"].tick()
    app.close()

    said = _restore(tmp_path, data)
    app = start(data, clock)
    try:
        answer = Caller(app, key).get("/v1/me")
        status = status_of(Caller(app))
        assert answer.status == 401 or _told(said, status), (
            "the API key was revoked after the backup and answered 401. After `trailgrep "
            "restore` it answers %d for GET /v1/me as %r with the roles %r. GET /v1/status "
            "says %r, and the restore command said:\n%s"
            % (answer.status, ((answer.json_body() or {}).get("user") or {}).get("username"),
               [role["name"] for role in (answer.json_body() or {}).get("roles") or []],
               status.get("status"), said))
    finally:
        app.close()


def test_a_deleted_user_and_an_ended_session_stay_out_after_a_restore(tmp_path):
    """The same for a person: an administrator ends the sessions of a colleague who
    left and deletes the account. After the restore the browser session that was ended
    was signed in again, and the password signed in again."""
    data, clock = tmp_path / "data", Clock()
    app, root, user_id, key_id, key, browser = _server_with_ann(data, clock)
    backup(data, tmp_path / "night.tar.gz")
    assert root.delete("/v1/users/%s/sessions" % user_id).status == 200
    assert browser.get("/v1/me").status == 401
    assert root.delete("/v1/users/%s" % user_id).status == 200
    assert Client(app).login(ANN, PASSWORD).status == 401
    app.close()

    said = _restore(tmp_path, data)
    app = start(data, clock)
    try:
        browser.app = app
        session = browser.get("/v1/me").status
        login = Client(app).login(ANN, PASSWORD).status
        status = status_of(Caller(app))
        assert (session == 401 and login == 401) or _told(said, status), (
            "the sessions of %s were ended and the user was deleted after the backup. "
            "After `trailgrep restore` the ended session answers %d for GET /v1/me and the "
            "password signs in with %d. GET /v1/status says %r, and the restore command "
            "said:\n%s" % (ANN, session, login, status.get("status"), said))
    finally:
        app.close()


def test_the_audit_log_says_that_the_workspace_was_restored(tmp_path):
    """The audit log after the restore: the revocation of the key, then the key in use,
    and no event between them that said why it was valid again. The restore replaced
    every user, role and key of the workspace and was not a change the log recorded."""
    data, clock = tmp_path / "data", Clock()
    app, root, user_id, key_id, key, _ = _server_with_ann(data, clock)
    backup(data, tmp_path / "night.tar.gz")
    assert root.delete("/v1/api-keys/%s" % key_id).status == 200
    clock.advance(5)
    app.services["sysindex"].tick()             # the revocation is in `_audit`
    app.close()

    restore(data, tmp_path / "night.tar.gz")
    app = start(data, clock)
    try:
        clock.advance(60)
        assert Caller(app, key).post("/v1/users", {
            "username": "eve@example.com", "password": PASSWORD,
            "roles": ["admin"]}).status in (201, 401)
        for _ in range(3):
            clock.advance(5)
            app.services["sysindex"].tick()
        events = search(Caller(app), "_index=_audit", start="-7d")
        actions = [event["action"] for event in reversed(events)]
        revoked = [event for event in events if event["action"] == "api_key.delete"]
        assert revoked, actions                      # the index kept the revocation
        about = [event for event in events
                 if "restore" in event["action"] or "restore" in str(event.get("detail"))]
        assert about, (
            "the audit log holds no event that says the workspace was restored from a "
            "backup. It reads, oldest first: %r. The key whose `api_key.delete` is in "
            "it made the last `user.create`." % (actions,))
    finally:
        app.close()


def test_control_a_revoked_key_stays_revoked_over_a_restart(tmp_path):
    """The same steps without the restore: the server is stopped and started on its own
    databases, and the key, the session and the password are all refused."""
    data, clock = tmp_path / "data", Clock()
    app, root, user_id, key_id, key, browser = _server_with_ann(data, clock)
    backup(data, tmp_path / "night.tar.gz")
    assert root.delete("/v1/api-keys/%s" % key_id).status == 200
    assert root.delete("/v1/users/%s/sessions" % user_id).status == 200
    assert root.delete("/v1/users/%s" % user_id).status == 200
    app.close()

    app = start(data, clock)
    try:
        browser.app = app
        assert Caller(app, key).get("/v1/me").status == 401
        assert browser.get("/v1/me").status == 401
        assert Client(app).login(ANN, PASSWORD).status == 401
    finally:
        app.close()


# ------------------------------------------------------------------ what was decided


def _open_parts(app):
    """The parts of the note of the restore that have not settled."""
    from trailgrep.server import restored as note
    found = note.pending(app.store)
    return found["open"] if found is not None else []


def _attention(caller):
    """The kinds of the items Home lists under "needs attention"."""
    return [item["kind"] for item in ok(caller.get("/v1/home"))["needs_attention"]["items"]]


def test_a_revoked_key_stays_revoked_and_the_command_names_it(tmp_path):
    data, clock = tmp_path / "data", Clock()
    app, root, user_id, key_id, key, _ = _server_with_ann(data, clock)
    backup(data, tmp_path / "night.tar.gz")
    assert root.delete("/v1/api-keys/%s" % key_id).status == 200
    later = ok(root.post("/v1/api-keys", {"name": "made-later", "user_id": user_id,
                                          "roles": ["admin"]}))
    app.close()

    said = _restore(tmp_path, data)
    assert "What took access away since the backup stays taken away (1):" in said
    assert "  API key ci (%s) of %s: revoked since the backup; it stays revoked." % (
        key_id, ANN) in said
    assert "To get these back, restore again with --credentials-as-of-backup." in said
    assert "Made since the backup and not in it, so gone: 1 API key." in said
    app = start(data, clock)
    try:
        assert Caller(app, key).get("/v1/me").status == 401
        assert Caller(app, later["key"]).get("/v1/me").status == 401   # not in the backup
        assert not app.store.exists("api_keys", key_id)
        # Nothing waits for an administrator: it was compared and carried over.
        status = status_of(Caller(app))
        assert "restore.access" not in status["reasons"], status["reasons"]
        assert "credentials" not in _open_parts(app)
        assert "restore_access" not in _attention(Caller(app))
        # The removal is a change of the store like any other, with who ran the restore.
        gone = [event for event in waiting(app, "api_key.delete")
                if event["resource"]["id"] == key_id]
        assert len(gone) == 1 and gone[0]["actor"]["id"] == "restore"
        assert gone[0]["actor"]["name"] == OPERATOR
        assert gone[0]["detail"]["reason"] == "restore: revoked since the backup"
    finally:
        app.close()


def test_a_deleted_user_stays_deleted_with_the_keys_and_the_password(tmp_path):
    data, clock = tmp_path / "data", Clock()
    app, root, user_id, key_id, key, browser = _server_with_ann(data, clock)
    backup(data, tmp_path / "night.tar.gz")
    assert root.delete("/v1/users/%s" % user_id).status == 200
    app.close()

    found = restored(data, tmp_path / "night.tar.gz")["access"]
    assert found["mode"] == "carried_over" and found["compared"] is True
    assert found["unsettled"] is False and found["carried_over"] == {"api_keys": 1, "users": 1}
    assert [(item["kind"], item["id"], item["change"]) for item in found["changes"]] == [
        ("api_keys", key_id, "revoked"), ("users", user_id, "deleted")]
    assert found["changes"][1]["text"] == (
        "User %s (%s): deleted since the backup; the account stays deleted." % (ANN, user_id))
    app = start(data, clock)
    try:
        browser.app = app
        assert Caller(app, key).get("/v1/me").status == 401
        assert browser.get("/v1/me").status == 401
        assert Client(app).login(ANN, PASSWORD).status == 401
        assert Caller(app).get("/v1/users/%s" % user_id).status == 404
        assert status_of(Caller(app))["status"] == "ok"
    finally:
        app.close()


def test_a_password_changed_and_a_role_taken_since_the_backup_stay_so(tmp_path):
    data, clock = tmp_path / "data", Clock()
    app, root, user_id, key_id, key, _ = _server_with_ann(data, clock)
    backup(data, tmp_path / "night.tar.gz")
    ok(root.patch("/v1/users/%s" % user_id, {"roles": ["reader"]}))
    ok(root.patch("/v1/users/%s" % user_id, {"password": OTHER_PASSWORD}))
    app.close()

    said = _restore(tmp_path, data)
    assert "lost the role admin since the backup; they stay taken away." in said
    assert "the password was changed since the backup; the one of the backup's time " \
           "stays out of use." in said
    assert PASSWORD not in said and OTHER_PASSWORD not in said
    app = start(data, clock)
    try:
        assert Client(app).login(ANN, PASSWORD).status == 401
        signed_in = Client(app)
        assert signed_in.login(ANN, OTHER_PASSWORD).status == 200
        # The role given since the backup is not in the backup; the one that was
        # taken is not given back. The restore only takes away.
        assert ok(Caller(app).get("/v1/users/%s" % user_id))["roles"] == []
        assert signed_in.post("/v1/users", {"username": "eve@example.com",
                                            "roles": ["admin"]}).status == 403
    finally:
        app.close()


def test_every_session_of_the_backup_is_ended_at_restore(tmp_path):
    """Also one that nobody ended: a restored store is older than what happened since,
    and a session of that time is no word about now."""
    data, clock = tmp_path / "data", Clock()
    app, root, user_id, key_id, key, browser = _server_with_ann(data, clock)
    backup(data, tmp_path / "night.tar.gz")
    app.close()

    said = _restore(tmp_path, data)
    assert "Every session of the backup was ended (1): people sign in again." in said
    assert "Nothing took access away since the backup" in said
    app = start(data, clock)
    try:
        browser.app = app
        assert browser.get("/v1/me").status == 401
        assert app.store.count("sessions") == 0
        assert Client(app).login(ANN, PASSWORD).status == 200       # the account is there
        assert Caller(app, key).get("/v1/me").status == 200         # and so is the key
        ended = waiting(app, "session.delete")
        assert len(ended) == 1 and ended[0]["actor"]["id"] == "restore"
    finally:
        app.close()


def test_the_flag_brings_back_what_was_taken_away_lists_it_and_waits(tmp_path):
    data, clock = tmp_path / "data", Clock()
    app, root, user_id, key_id, key, browser = _server_with_ann(data, clock)
    backup(data, tmp_path / "night.tar.gz")
    assert root.delete("/v1/users/%s" % user_id).status == 200
    app.close()

    said = _restore(tmp_path, data, "--credentials-as-of-backup")
    assert "Keys, users and roles are exactly as the backup has them" in said
    assert "(--credentials-as-of-backup): 2 API keys and 2 users." in said
    assert "What was taken away since the backup is back (2):" in said
    assert "  API key ci (%s) of %s: revoked since the backup; it works again." % (
        key_id, ANN) in said
    assert "  User %s (%s): deleted since the backup; the account is back." % (
        ANN, user_id) in said
    assert "trailgrep admin acknowledge-restore" in said
    app = start(data, clock)
    try:
        browser.app = app
        root = Caller(app)
        assert Caller(app, key).get("/v1/me").status == 200         # what was asked for
        assert Client(app).login(ANN, PASSWORD).status == 200
        assert browser.get("/v1/me").status == 401                  # sessions end always
        status = status_of(root)
        assert status["status"] == "degraded"
        assert "--credentials-as-of-backup" in status["reasons"]["restore.access"]
        assert "POST /v1/admin/restore/acknowledge" in status["reasons"]["restore.access"]
        assert "credentials" in _open_parts(app)
        assert "restore_access" in _attention(root)

        # Someone who may not change the settings may not end the wait.
        bo = ok(root.post("/v1/users", {"username": "bo@example.com", "roles": ["reader"]}))
        reader = ok(root.post("/v1/api-keys", {"name": "reads", "user_id": bo["id"],
                                               "roles": ["reader"]}))
        assert Caller(app, reader["key"]).post(
            "/v1/admin/restore/acknowledge", {}).status == 403
        assert "restore.access" in status_of(root)["reasons"]

        clock.advance(30)
        done = ok(root.post("/v1/admin/restore/acknowledge", {}))
        assert done["acknowledged"] is True
        assert done["restore"]["mode"] == "as_of_backup"
        assert done["restore"]["unsettled"] is False
        assert done["restore"]["brought_back"] == {"api_keys": 1, "users": 1}
        after = status_of(root)
        assert "restore.access" not in after["reasons"] and after["status"] == "ok"
        assert "credentials" not in _open_parts(app)
        assert "restore_access" not in _attention(root)
        again = ok(root.post("/v1/admin/restore/acknowledge", {}))
        assert again["acknowledged"] is False
        assert again["restore"]["acknowledged_at"] == done["restore"]["acknowledged_at"]
        said_so = waiting(app, "workspace.restore_acknowledged")
        assert [event["outcome"] for event in said_so] == ["success"]     # once
        assert said_so[0]["detail"]["mode"] == "as_of_backup"
    finally:
        app.close()


def test_a_restore_into_an_empty_directory_holds_the_keys_and_users_of_the_backup(tmp_path):
    """Nothing says what was revoked since the backup, so nothing of the backup signs in
    until an administrator has looked (`test_server_restore_held.py` has the rest)."""
    data, new, clock = tmp_path / "data", tmp_path / "new", Clock()
    app, root, user_id, key_id, key, _ = _server_with_ann(data, clock)
    backup(data, tmp_path / "night.tar.gz")
    assert root.delete("/v1/api-keys/%s" % key_id).status == 200
    app.close()

    said = restore(new, tmp_path / "night.tar.gz", force=False).replace(str(tmp_path), "~")
    assert "Keys, users and roles are as of the backup's time, " in said
    assert ": 2 API keys and 2 users." in said
    assert "The data directory held no store, so nothing says what was revoked or removed " \
           "since then. The keys and users of the backup are held: no API key, password, " \
           "single sign-on connection or SCIM token of the backup signs in until an " \
           "administrator releases them." in said
    assert "is valid again" not in said
    assert "then release them: trailgrep admin acknowledge-restore. Until then the status " \
           "of the server is degraded." in said
    app = start(new, clock)
    try:
        refused = Caller(app, key).get("/v1/me")       # nothing said it was revoked
        assert refused.status == 401
        assert refused.json_body()["error"]["code"] == "credentials_held"
        status = status_of(Caller(app))
        assert status["status"] == "degraded"
        assert "2 API keys and 2 users" in status["reasons"]["restore.access"]
        assert "are held" in status["reasons"]["restore.access"]
        assert "credentials" in _open_parts(app)
        assert "restore_access" in _attention(Caller(app))
    finally:
        app.close()

    code, out, err = cli("--data-dir", str(new), "admin", "acknowledge-restore")
    assert code == 0, err
    assert out.startswith("Acknowledged: the keys, users and roles of the backup made ")
    assert "Released, and no longer held: 1 API key and 2 users." in out
    code, out, err = cli("--data-dir", str(new), "admin", "acknowledge-restore")
    assert code == 0 and out.startswith("Nothing waits: "), (out, err)
    app = start(new, clock)
    try:
        assert "restore.access" not in status_of(Caller(app))["reasons"]
        assert "credentials" not in _open_parts(app)
        assert len(waiting(app, "workspace.restore_acknowledged")) == 1
        # Nobody took it away before the release, so it is what the backup has.
        assert Caller(app, key).get("/v1/me").status == 200
    finally:
        app.close()


def test_the_flag_into_an_empty_directory_takes_the_backup_as_it_is(tmp_path):
    """`--credentials-as-of-backup` is the word of the operator: nothing is held, and
    the server waits for somebody to look, as before there was a hold."""
    data, new, clock = tmp_path / "data", tmp_path / "new", Clock()
    app, root, user_id, key_id, key, _ = _server_with_ann(data, clock)
    backup(data, tmp_path / "night.tar.gz")
    assert root.delete("/v1/api-keys/%s" % key_id).status == 200
    app.close()

    said = restore(new, tmp_path / "night.tar.gz", "--credentials-as-of-backup",
                   force=False).replace(str(tmp_path), "~")
    assert "Keys, users and roles are exactly as the backup has them" in said
    assert "(--credentials-as-of-backup): 2 API keys and 2 users." in said
    assert "The data directory held no store, so what came back cannot be listed: an API " \
           "key that was revoked or a user that was removed after the backup is valid " \
           "again, as you asked." in said
    assert "held" not in said.replace("The data directory held no store", "")
    assert "acknowledge it: trailgrep admin acknowledge-restore. Until then the status " \
           "of the server is degraded." in said
    app = start(new, clock)
    try:
        assert Caller(app, key).get("/v1/me").status == 200     # as it was asked for
        assert Client(app).login(ANN, PASSWORD).status == 200
        status = status_of(Caller(app))
        assert status["status"] == "degraded"
        assert "--credentials-as-of-backup" in status["reasons"]["restore.access"]
        assert "are held" not in status["reasons"]["restore.access"]
        assert "credentials" in _open_parts(app)
        assert "restore_access" in _attention(Caller(app))
        # The key of the backup may say that it was looked at: it is not held.
        done = ok(Caller(app, key).post("/v1/admin/restore/acknowledge", {}))
        assert done["acknowledged"] is True and "released" not in done["restore"]
        assert done["restore"]["held"] is False
        assert status_of(Caller(app))["status"] == "ok"
        assert Caller(app, key).get("/v1/me").status == 200
    finally:
        app.close()


def test_a_store_of_another_workspace_takes_nothing_away(tmp_path):
    """The data directory holds a store that never had the keys of the backup. Taken at
    its word, every key and user of the backup would be removed. It is not compared, and
    so the keys and users of the backup are held like those of a restore into an empty
    data directory."""
    data, other, clock = tmp_path / "data", tmp_path / "other", Clock()
    app, root, user_id, key_id, key, _ = _server_with_ann(data, clock)
    backup(data, tmp_path / "night.tar.gz")
    app.close()
    app = start(other, clock)
    ok(Caller(app).post("/v1/users", {"username": "bo@example.com", "password": PASSWORD,
                                      "roles": ["reader"]}))
    app.close()

    found = restored(other, tmp_path / "night.tar.gz")["access"]
    assert found["mode"] == "not_compared" and found["compared"] is False
    assert found["why_not_compared"].startswith("The store that was there ")
    assert "workspace" in found["why_not_compared"]
    assert found["changes"] == [] and found["unsettled"] is True
    assert found["held"] is True
    assert found["counts"]["api_keys"] == 2 and found["counts"]["users"] == 2
    app = start(other, clock)
    try:
        # Nothing was removed on the word of the other store, and nothing signs in.
        assert app.store.exists("api_keys", key_id) and app.store.exists("users", user_id)
        assert Caller(app, key).get("/v1/me").status == 401
        assert Client(app).login(ANN, PASSWORD).status == 401
        assert status_of(Caller(app))["status"] == "degraded"
        ok(Caller(app).post("/v1/admin/restore/acknowledge", {}))
        assert Caller(app, key).get("/v1/me").status == 200
        assert Client(app).login(ANN, PASSWORD).status == 200
    finally:
        app.close()


def test_an_earlier_state_of_the_workspace_takes_nothing_away(tmp_path):
    """The store that is there was itself restored from Monday's backup. Tuesday's
    backup holds a key that was made on Tuesday: the store that is there lacks it
    because it never had it, not because somebody revoked it. So the key is not removed;
    it is held with the others, because that store says nothing of Tuesday."""
    data, clock = tmp_path / "data", Clock()
    app, root, user_id, key_id, key, _ = _server_with_ann(data, clock)
    backup(data, tmp_path / "monday.tar.gz", now=clock.now)
    clock.advance(86400)
    tuesday = ok(root.post("/v1/api-keys", {"name": "tuesday", "user_id": user_id,
                                            "roles": ["admin"]}))
    backup(data, tmp_path / "tuesday.tar.gz", now=clock.now)
    app.close()
    clock.advance(3600)
    first = restored(data, tmp_path / "monday.tar.gz", now=clock.now)["access"]
    assert first["mode"] == "carried_over" and first["made_since"] == {"api_keys": 1}
    assert first["held"] is False

    clock.advance(3600)
    found = restored(data, tmp_path / "tuesday.tar.gz", now=clock.now)["access"]
    assert found["mode"] == "not_compared" and found["changes"] == []
    assert "an earlier state of the workspace" in found["why_not_compared"]
    assert found["held"] is True
    app = start(data, clock)
    try:
        assert app.store.exists("api_keys", tuesday["id"])
        assert Caller(app, tuesday["key"]).get("/v1/me").status == 401
        assert "restore.access" in status_of(Caller(app))["reasons"]
        ok(Caller(app).post("/v1/admin/restore/acknowledge", {}))
        assert Caller(app, tuesday["key"]).get("/v1/me").status == 200
    finally:
        app.close()


def test_the_restore_is_one_audit_event_with_who_ran_it_and_what_it_did(tmp_path):
    data, clock = tmp_path / "data", Clock()
    app, root, user_id, key_id, key, _ = _server_with_ann(data, clock)
    made_at = clock.now
    backup(data, tmp_path / "night.tar.gz", now=made_at)
    assert root.delete("/v1/api-keys/%s" % key_id).status == 200
    app.close()

    clock.advance(600)
    restore(data, tmp_path / "night.tar.gz", now=clock.now)
    app = start(data, clock)
    try:
        events = waiting(app, "workspace.restored")
        assert len(events) == 1
        event = events[0]
        assert event["outcome"] == "success"
        assert event["actor"]["id"] == "restore" and event["actor"]["type"] == "system"
        assert event["actor"]["name"] == OPERATOR
        detail = event["detail"]
        assert detail["backup"] == "night.tar.gz" and detail["by"] == OPERATOR
        assert detail["mode"] == "carried_over"
        assert detail["credentials_as_of_backup"] is False
        assert detail["carried_over"] == {"api_keys": 1}
        assert detail["counts"]["api_keys"] == 1 and detail["counts"]["users"] == 2
        assert detail["sessions_ended"] == 1
        from trailgrep.store import timestamp
        assert detail["backup_made_at"] == engine.read_manifest(
            str(tmp_path / "night.tar.gz"))["created_at"]
        assert detail["restored_at"] == timestamp(clock.now)
        # A second start writes no second one, and the audit log shows it to a reader.
        app.close()
        app = start(data, clock)
        assert len(waiting(app, "workspace.restored")) == 1
        shown = audit_log(app, Caller(app), clock, "workspace.restored")
        assert len(shown) == 1 and shown[0]["detail"]["backup"] == "night.tar.gz"
    finally:
        app.close()


def test_a_database_that_is_not_a_store_is_restored_as_it_is(tmp_path):
    old = tmp_path / "old"
    old.mkdir()
    conn = sqlite3.connect(str(old / "trailgrep.db"))
    conn.execute("CREATE TABLE notes (text TEXT)")
    conn.execute("INSERT INTO notes VALUES ('kept')")
    conn.commit()
    conn.close()
    manifest = engine.backup(str(old), str(tmp_path / "old.tar.gz"))
    found = engine.restore(str(tmp_path / "old.tar.gz"), str(tmp_path / "new"))
    assert found["access"] is None and found["note"] is None
    assert engine._sha256(str(tmp_path / "new" / "trailgrep.db")) \
        == manifest["databases"][0]["sha256"]
