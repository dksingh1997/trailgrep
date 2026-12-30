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

from server_restorelib import (PASSWORD, Caller, Clock, backup, ok, restore, search,
                               start, status_of)
from server_testlib import Client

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
