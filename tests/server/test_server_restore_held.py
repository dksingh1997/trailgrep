"""A restore into a data directory that holds no store, and the credentials of the backup.

`docs/site/admin/api-keys.md`, "Revoking": "A revoked key is deleted and stops working
on the next request. There is no way to restore it."

`trailgrep restore` over the store of the workspace compares the backup with that store,
and what was taken away since the backup stays taken away
(`test_server_restore_access.py`). On a new machine or a wiped disk, which is what a
restore is usually for, there is no store to compare with, and nothing says which key
was revoked and which user was removed since the backup. Before this was looked at, the
command said so, the status was `degraded`, and meanwhile every credential of the
backup worked: a key that had been revoked because it leaked read everything its owner
may read, and nobody had decided that.

So the credentials of the backup are held: none of them signs in until an administrator
has looked through them and releases them (`trailgrep admin acknowledge-restore` on the
machine, or `POST /v1/admin/restore/acknowledge` by a caller who is not held). The
first test is the one that showed the fault; the others hold the restore to what was
decided. `tests/auth/test_auth_restore_held.py` has single sign-on and SCIM, and
`test_server_restore_held_processes.py` what two processes see.
"""

import json
import sqlite3

from server_restorelib import (ADMIN_KEY, ENV, OPERATOR, OTHER_PASSWORD, PASSWORD, SECRET_KEY,
                               Caller, Clock, backup, cli, ok, restore, restored, start,
                               status_of, waiting)
from server_testlib import Client
from trailgrep.auth import Auth
from trailgrep.server import backup as engine
from trailgrep.store import Store
from trailgrep.store.schema import MIGRATIONS

ANN = "ann@example.com"
BO = "bo@example.com"
CY = "cy@example.com"
HELD = "credentials_held"
REASON = "held since a restore"
ACKNOWLEDGE = "/v1/admin/restore/acknowledge"
#: The schema version of a store that a release from before restores were noted wrote.
OLDER_SCHEMA = 5


class _Workspace(object):
    """A server on `data` with a second administrator `ann`, her password, her API key
    and her browser session, whatever `more` adds with the key of the environment, and
    a nightly backup of all of it. The server still runs."""

    def __init__(self, tmp_path, clock, more=None):
        self.tmp_path, self.clock = tmp_path, clock
        self.app = start(tmp_path / "data", clock)
        self.root = Caller(self.app)
        user = ok(self.root.post("/v1/users", {"username": ANN, "password": PASSWORD,
                                               "roles": ["admin"]}))
        made = ok(self.root.post("/v1/api-keys", {"name": "ci", "user_id": user["id"],
                                                  "roles": ["admin"]}))
        self.user_id, self.key_id, self.key = user["id"], made["id"], made["key"]
        self.browser = Client(self.app)
        assert self.browser.login(ANN, PASSWORD).status == 200
        assert Caller(self.app, self.key).get("/v1/me").status == 200
        self.more = more(self.root) if more is not None else None
        self.backup = tmp_path / "night.tar.gz"
        backup(tmp_path / "data", self.backup)

    def moved(self, *flags, **options):
        """Stop the server, restore the backup into the empty folder `new` (a new
        machine) and start a server there. Returns `(what the command printed, the
        server)`."""
        self.app.close()
        new = self.tmp_path / "new"
        said = restore(new, self.backup, *flags, force=False).replace(
            str(self.tmp_path), "~")
        return said, start(new, self.clock, **options)


def _error(response):
    return (response.json_body() or {}).get("error") or {}


def _held(response, what=None):
    """The message of an answer that must be the refusal of a held credential."""
    error = _error(response)
    assert response.status == 401 and error.get("code") == HELD, (response.status, error)
    if what is not None:
        assert error["message"].startswith("This %s is held. The workspace was restored "
                                           "from a backup made " % what)
    return error["message"]


def _plain(response):
    """An answer that must be the 401 of before: no word of a hold or of a restore."""
    error = _error(response)
    assert response.status == 401 and error.get("code") != HELD, (response.status, error)
    assert "held" not in error.get("message", "") and "restore" not in error.get("message", "")


def _open_parts(app):
    from trailgrep.server import restored as note
    found = note.pending(app.store)
    return found["open"] if found is not None else []


def _attention(caller):
    return {item["kind"]: item
            for item in ok(caller.get("/v1/home"))["needs_attention"]["items"]}


def _health(caller):
    """The item health lists for a restore that is not settled, or None."""
    def look(value):
        if isinstance(value, dict):
            if value.get("kind") == "restore_unsettled":
                return value
            value = list(value.values())
        for item in value if isinstance(value, list) else []:
            found = look(item)
            if found is not None:
                return found
        return None
    return look(ok(caller.get("/v1/health?refresh=true")))


def _release(data_dir, env=None):
    """`trailgrep admin acknowledge-restore` on the machine; what it printed."""
    code, out, err = cli("--data-dir", str(data_dir), "admin", "acknowledge-restore", env=env)
    assert code == 0, (out, err)
    return out


# ---------------------------------------------------------------- what showed the fault


def test_a_key_revoked_after_the_backup_does_not_work_on_a_new_machine(tmp_path):
    """What a user loses: the revocation of a leaked key. The disk is gone, the nightly
    backup is restored on a new machine, and the key that was revoked after that
    backup reads everything its owner may read again, while the status says
    `degraded` and waits for somebody to look."""
    work = _Workspace(tmp_path, Clock())
    assert work.root.delete("/v1/api-keys/%s" % work.key_id).status == 200    # it leaked
    assert Caller(work.app, work.key).get("/v1/me").status == 401

    _, app = work.moved()
    try:
        answer = Caller(app, work.key).get("/v1/me")
        assert answer.status == 401, (
            "the API key was revoked after the backup and answered 401. After `trailgrep "
            "restore` into an empty data directory it answers %d for GET /v1/me as %r, "
            "and no administrator has released it: GET /v1/status says %r."
            % (answer.status, ((answer.json_body() or {}).get("user") or {}).get("username"),
               status_of(Caller(app)).get("status")))
    finally:
        app.close()


# ------------------------------------------------------------ what a held credential is told


def test_a_held_key_is_told_why_and_what_ends_it_on_every_route(tmp_path):
    work = _Workspace(tmp_path, Clock())
    _, app = work.moved()
    try:
        holder = Caller(app, work.key)
        message = _held(holder.get("/v1/me"), "API key")
        assert "nothing says what was revoked or removed after that backup" in message
        assert "`trailgrep admin acknowledge-restore` on the server" in message
        assert "POST /v1/admin/restore/acknowledge with the administrator key of the " \
               "environment (TRAILGREP_ADMIN_API_KEY)" in message
        # No other credential and nothing of the workspace is named to the holder.
        assert ANN not in message and work.key_id not in message
        for answer in (holder.get("/v1/status"), holder.get("/v1/api-keys"),
                       holder.post("/v1/query", {"query": "*", "start": "-1h"}),
                       holder.delete("/v1/users/%s" % work.user_id)):
            _held(answer, "API key")
        assert app.store.exists("users", work.user_id)

        # A key nobody has is told what it was told before.
        _plain(Caller(app, "tgk_" + "f" * 32).get("/v1/me"))
        # The refusals are where refused keys always were, with the reason.
        refused = [event["detail"] for event in waiting(app, "auth.api_key")
                   if event["outcome"] == "failure"]
        assert [item["reason"] for item in refused] == [REASON] * 5 + ["unknown"]
        assert refused[0]["key_id"] == work.key_id
    finally:
        app.close()


def test_a_password_and_a_browser_of_the_backup_wait_and_a_wrong_password_learns_nothing(
        tmp_path):
    work = _Workspace(tmp_path, Clock())
    _, app = work.moved()
    try:
        browser = Client(app)
        _held(browser.login(ANN, PASSWORD), "account")
        assert app.store.count("sessions") == 0
        _plain(Client(app).login(ANN, "not-her-password-77"))
        _plain(Client(app).login("nobody@example.com", PASSWORD))
        # The session of before the backup was ended by the restore, like every other.
        work.browser.app = app
        _plain(work.browser.get("/v1/me"))
        refused = [event["detail"] for event in waiting(app, "auth.login")
                   if event["outcome"] == "failure"]
        assert (refused[0]["username"], refused[0]["reason"]) == (ANN, REASON)
        assert [item["reason"] for item in refused[1:]] == ["wrong password", "unknown user"]

        ok(Caller(app).post(ACKNOWLEDGE, {}))
        assert browser.login(ANN, PASSWORD).status == 200
        assert browser.get("/v1/me").json_body()["user"]["username"] == ANN
    finally:
        app.close()


def test_a_service_account_and_a_user_without_a_password_are_held_through_their_keys(tmp_path):
    def more(root):
        robot = ok(root.post("/v1/service-accounts", {"name": "pipeline", "roles": ["reader"]}))
        its = ok(root.post("/v1/service-accounts/%s/keys" % robot["id"], {"name": "nightly"}))
        bo = ok(root.post("/v1/users", {"username": BO, "roles": ["reader"]}))
        his = ok(root.post("/v1/api-keys", {"name": "reads", "user_id": bo["id"],
                                            "roles": ["reader"]}))
        return its["key"], his["key"]

    work = _Workspace(tmp_path, Clock(), more)
    _, app = work.moved()
    try:
        for key in work.more:
            _held(Caller(app, key).get("/v1/me"), "API key")
        # He has no password: the sign-in page tells him what it tells a wrong one.
        _plain(Client(app).login(BO, PASSWORD))
        done = ok(Caller(app).post(ACKNOWLEDGE, {}))
        assert done["restore"]["released"] == {"api_keys": 3, "users": 4}
        for key in work.more:
            assert Caller(app, key).get("/v1/me").status == 200
    finally:
        app.close()


# ----------------------------------------------------------------- who is not held


def test_the_key_of_the_environment_works_looks_and_releases(tmp_path):
    clock = Clock()
    work = _Workspace(tmp_path, clock)
    _, app = work.moved()
    try:
        root = Caller(app)
        assert ok(root.get("/v1/me"))["user"]["username"] == "admin"
        # It sees what is held, to decide what should stay away.
        assert work.key_id in [item["id"] for item in ok(root.get("/v1/api-keys"))["items"]]
        assert ANN in [item["username"] for item in ok(root.get("/v1/users"))["items"]]

        # A held caller cannot release, and one who may not change settings cannot.
        _held(Caller(app, work.key).post(ACKNOWLEDGE, {}), "API key")
        bo = ok(root.post("/v1/users", {"username": BO, "roles": ["reader"]}))
        reader = ok(root.post("/v1/api-keys", {"name": "reads", "user_id": bo["id"],
                                               "roles": ["reader"]}))
        assert Caller(app, reader["key"]).post(ACKNOWLEDGE, {}).status == 403
        _held(Caller(app, work.key).get("/v1/me"))

        clock.advance(30)
        done = ok(root.post(ACKNOWLEDGE, {}))
        assert done["acknowledged"] is True
        found = done["restore"]
        assert found["mode"] == "not_compared" and found["unsettled"] is False
        assert found["held"] is False and found["acknowledged_by"] == "admin"
        # Ann's key, and ann and the administrator of the environment: what the backup
        # had, without the key of the environment and without what was made since.
        assert found["released"] == {"api_keys": 1, "users": 2}
        assert Caller(app, work.key).get("/v1/me").status == 200
        assert status_of(root)["status"] == "ok"

        again = ok(root.post(ACKNOWLEDGE, {}))
        assert again["acknowledged"] is False and again["restore"]["released"] == found["released"]
        said = waiting(app, "workspace.restore_acknowledged")
        assert [event["outcome"] for event in said] == ["success"]            # once
        assert said[0]["actor"]["name"] == "admin" and said[0]["actor"]["type"] == "api_key"
        assert said[0]["detail"]["released"] == {"api_keys": 1, "users": 2}
        assert said[0]["detail"]["mode"] == "not_compared"
    finally:
        app.close()


def test_what_the_administrator_makes_while_the_hold_stands_is_not_held(tmp_path):
    clock = Clock()
    work = _Workspace(tmp_path, clock)
    _, app = work.moved()
    try:
        root = Caller(app)
        cy = ok(root.post("/v1/users", {"username": CY, "password": PASSWORD,
                                        "roles": ["analyst"]}))
        made = ok(root.post("/v1/api-keys", {"name": "made-after", "user_id": cy["id"],
                                             "roles": ["analyst"]}))
        assert Caller(app, made["key"]).get("/v1/me").status == 200
        browser = Client(app)
        assert browser.login(CY, PASSWORD).status == 200
        assert browser.get("/v1/me").status == 200
        _held(Caller(app, work.key).get("/v1/me"))
        # A change of an account of the backup does not let it in: with a password
        # that the administrator set just now it still waits for the release.
        ok(root.patch("/v1/users/%s" % work.user_id, {"password": OTHER_PASSWORD}))
        _held(Client(app).login(ANN, OTHER_PASSWORD), "account")
    finally:
        app.close()

    # On the machine, with the data directory and no key: a key that is made now.
    code, out, err = cli("--data-dir", str(tmp_path / "new"), "--json", "keys", "create",
                         "--name", "recovery", "--role", "admin")
    assert code == 0, err
    recovery = json.loads(out)["key"]

    # A restart changes none of it: the hold is in the store.
    app = start(tmp_path / "new", clock)
    try:
        assert Caller(app, made["key"]).get("/v1/me").status == 200
        assert Caller(app, recovery).get("/v1/users").status == 200
        browser.app = app
        assert browser.get("/v1/me").status == 200
        _held(Caller(app, work.key).get("/v1/me"))
        _held(Client(app).login(ANN, OTHER_PASSWORD))
        assert "credentials" in _open_parts(app)
        # A key that is made now may release, like the key of the environment.
        done = ok(Caller(app, recovery).post(ACKNOWLEDGE, {}))
        assert done["restore"]["released"] == {"api_keys": 1, "users": 2}
        assert Caller(app, work.key).get("/v1/me").status == 200
        assert Client(app).login(ANN, OTHER_PASSWORD).status == 200
    finally:
        app.close()


def test_what_is_taken_away_before_the_release_stays_away_after_it(tmp_path):
    """The reason for the hold: the administrator removes what was revoked since the
    backup, and only then lets the rest in."""
    def more(root):
        cy = ok(root.post("/v1/users", {"username": CY, "password": PASSWORD,
                                        "roles": ["analyst"]}))
        key = ok(root.post("/v1/api-keys", {"name": "second", "user_id": cy["id"],
                                            "roles": ["analyst"]}))
        other = ok(root.post("/v1/api-keys", {"name": "other", "user_id": cy["id"],
                                              "roles": ["analyst"]}))
        return cy["id"], key, other

    clock = Clock()
    work = _Workspace(tmp_path, clock, more)
    cy, second, other = work.more
    _, app = work.moved()
    try:
        root = Caller(app)
        # With the key of the environment, through the API: the leaked key ...
        assert root.delete("/v1/api-keys/%s" % work.key_id).status == 200
        _plain(Caller(app, work.key).get("/v1/me"))
    finally:
        app.close()
    # ... and on the machine, with the data directory alone: another one.
    code, out, err = cli("--data-dir", str(tmp_path / "new"), "keys", "list")
    assert code == 0 and "second" in out and "other" in out and "ci" not in out.split(), err
    code, out, err = cli("--data-dir", str(tmp_path / "new"), "keys", "revoke", other["id"])
    assert code == 0, err
    app = start(tmp_path / "new", clock)
    try:
        root = Caller(app)
        _held(Caller(app, second["key"]).get("/v1/me"))
        # A user who left: the account, and with it the key and the password.
        assert root.delete("/v1/users/%s" % cy).status == 200
    finally:
        app.close()

    said = _release(tmp_path / "new")
    assert "Released, and no longer held: 2 users." in said
    app = start(tmp_path / "new", clock)
    try:
        for key in (work.key, second["key"], other["key"]):
            _plain(Caller(app, key).get("/v1/me"))
        _plain(Client(app).login(CY, PASSWORD))
        assert Client(app).login(ANN, PASSWORD).status == 200      # what was left
        assert status_of(Caller(app))["status"] == "ok"
    finally:
        app.close()


def test_first_run_setup_stays_closed_while_the_accounts_are_held(tmp_path):
    """Nobody of the backup can sign in, and still the workspace is not one without an
    administrator: setup would hand it to whoever reaches the server first."""
    clock = Clock()
    work = _Workspace(tmp_path, clock)
    # Also on a server that is given no key by its environment.
    _, app = work.moved(env={"TRAILGREP_SECRET_KEY": SECRET_KEY})
    try:
        anybody = Client(app)
        assert anybody.get("/v1/auth/status").json_body()["setup_required"] is False
        users = app.store.count("users")
        assert anybody.setup("eve@example.com", PASSWORD).status in (403, 409)
        assert app.store.count("users") == users
        # The key the environment of the old machine gave is a key of the backup here.
        _held(Caller(app, ADMIN_KEY).get("/v1/me"), "API key")
        _held(Caller(app, work.key).get("/v1/me"))
        assert anybody.get("/v1/auth/status").json_body()["setup_required"] is False
    finally:
        app.close()

    # The way in is the machine: the command needs the data directory and no key.
    said = _release(tmp_path / "new", env={"TRAILGREP_SECRET_KEY": SECRET_KEY,
                                           "USER": OPERATOR})
    assert "Released, and no longer held: 2 API keys and 2 users." in said
    app = start(tmp_path / "new", clock, env={"TRAILGREP_SECRET_KEY": SECRET_KEY})
    try:
        assert Caller(app, ADMIN_KEY).get("/v1/me").status == 200
        assert Caller(app, work.key).get("/v1/me").status == 200
        assert Client(app).get("/v1/auth/status").json_body()["setup_required"] is False
    finally:
        app.close()


# ------------------------------------------------------------------- what is said


def test_the_command_the_status_health_and_home_say_that_they_are_held_and_how_to_release(
        tmp_path):
    work = _Workspace(tmp_path, Clock())
    said, app = work.moved()
    assert "The data directory held no store, so nothing says what was revoked or removed " \
           "since then. The keys and users of the backup are held: no API key, password, " \
           "single sign-on connection or SCIM token of the backup signs in until an " \
           "administrator releases them." in said
    assert "Not held: the administrator key of the environment (TRAILGREP_ADMIN_API_KEY), " \
           "what is made after the restore, and the tokens of push receivers, which take " \
           "events as before. A receiver token that was replaced or removed after the " \
           "backup is accepted again: look through the connections." in said
    assert "take away what should stay away (trailgrep keys revoke, DELETE " \
           "/v1/users/{id}), then release them: trailgrep admin acknowledge-restore." in said
    assert "restore again with --force --credentials-as-of-backup." in said
    assert "valid again" not in said
    try:
        root = Caller(app)
        status = status_of(root)
        reason = status["reasons"]["restore.access"]
        assert status["status"] == "degraded"
        assert reason.startswith("This workspace was restored from a backup made ")
        assert "The data directory held no store, so nothing says what was revoked or " \
               "removed since then, and the keys and users of the backup (2 API keys and " \
               "2 users) are held: no API key, password, single sign-on connection or " \
               "SCIM token of the backup signs in. Not held: the administrator key of " \
               "the environment (TRAILGREP_ADMIN_API_KEY), what is made after the " \
               "restore, and the tokens of push receivers" in reason
        assert reason.endswith(
            "take away what should stay away, then release them: `trailgrep admin "
            "acknowledge-restore` on the server, or POST /v1/admin/restore/acknowledge "
            "with the administrator key of the environment (TRAILGREP_ADMIN_API_KEY).")

        listed = _attention(root)["restore_access"]
        assert listed["title"] == "The keys and users of a backup are held until you " \
                                  "release them"
        assert listed["detail"] == reason and listed["severity"] == "warning"

        health = _health(root)
        assert "credentials (keys, sessions and users revoked, ended or deleted since " \
               "the backup)" in health["detail"]
        assert health["detail"].endswith(
            " The keys and users of the backup are held: no API key, password, single "
            "sign-on connection or SCIM token of the backup signs in until an "
            "administrator has looked through them and released them: `trailgrep admin "
            "acknowledge-restore` on the server, or POST /v1/admin/restore/acknowledge "
            "with the administrator key of the environment (TRAILGREP_ADMIN_API_KEY).")

        ok(root.post(ACKNOWLEDGE, {}))
        after = status_of(root)
        assert "restore.access" not in after["reasons"] and after["status"] == "ok"
        assert "restore_access" not in _attention(root)
        assert "credentials" not in _open_parts(app)
        still = _health(root)
        assert still is None or "are held" not in still["detail"]
    finally:
        app.close()


def test_the_answer_of_the_command_says_what_is_held_and_up_to_where(tmp_path):
    work = _Workspace(tmp_path, Clock())
    work.app.close()
    found = restored(tmp_path / "new", work.backup, force=False)["access"]
    assert found["mode"] == "not_compared" and found["compared"] is False
    assert found["held"] is True and found["unsettled"] is True
    assert sorted(found["held_upto"]) == ["api_keys", "scim_tokens", "sso_connections",
                                          "users"]
    assert found["held_upto"]["api_keys"] >= 2 and found["held_upto"]["users"] >= 2
    assert found["held_upto"]["scim_tokens"] == 0
    assert found["why_not_compared"] == "The data directory held no store"
    # The audit event of the restore says it too, with who ran it.
    app = start(tmp_path / "new", work.clock)
    try:
        events = waiting(app, "workspace.restored")
        assert len(events) == 1 and events[0]["detail"]["held"] is True
        assert events[0]["actor"]["name"] == OPERATOR
    finally:
        app.close()


# ------------------------------------------------------------------ a second restore


def test_a_second_restore_over_the_held_store_is_held_too(tmp_path):
    """The store that is there says nothing of the time before its own restore: taken
    at its word, a restore over it would be the way around the hold."""
    def more(root):
        cy = ok(root.post("/v1/users", {"username": CY, "roles": ["analyst"]}))
        return ok(root.post("/v1/api-keys", {"name": "second", "user_id": cy["id"],
                                             "roles": ["analyst"]}))

    clock = Clock()
    work = _Workspace(tmp_path, clock, more)
    _, app = work.moved()
    try:
        # What the administrator took away while the first hold stood ...
        assert Caller(app).delete("/v1/api-keys/%s" % work.more["id"]).status == 200
    finally:
        app.close()

    new = tmp_path / "new"
    found = restored(new, work.backup)["access"]
    assert found["mode"] == "carried_over" and found["compared"] is True
    assert found["held"] is True and found["unsettled"] is True
    assert "its keys and users were held, and nobody had released them" in found["why_unsettled"]
    # ... stays taken away, as with every restore over a store.
    assert [(item["kind"], item["id"]) for item in found["changes"]] == [
        ("api_keys", work.more["id"])]
    said = restore(new, work.backup)
    assert "So the keys and users of this backup (2 API keys and 3 users) are held too: " \
           "no API key, password, single sign-on connection or SCIM token of the backup " \
           "signs in until an administrator releases them." in said
    assert "then release them: trailgrep admin acknowledge-restore." in said
    app = start(new, clock)
    try:
        _held(Caller(app, work.key).get("/v1/me"), "API key")
        _plain(Caller(app, work.more["key"]).get("/v1/me"))
        status = status_of(Caller(app))
        assert status["status"] == "degraded"
        assert "its keys and users were held, and nobody had released them" in \
            status["reasons"]["restore.access"]
        assert "are held" in status["reasons"]["restore.access"]
        done = ok(Caller(app).post(ACKNOWLEDGE, {}))
        assert done["restore"]["released"] == {"api_keys": 1, "users": 3}
        assert Caller(app, work.key).get("/v1/me").status == 200
        _plain(Caller(app, work.more["key"]).get("/v1/me"))
    finally:
        app.close()


def test_a_second_restore_with_the_flag_takes_the_backup_as_it_is(tmp_path):
    clock = Clock()
    work = _Workspace(tmp_path, clock)
    _, app = work.moved()
    app.close()
    new = tmp_path / "new"
    found = restored(new, work.backup, "--credentials-as-of-backup")["access"]
    assert found["mode"] == "as_of_backup" and found["held"] is False
    assert found["unsettled"] is True and "held_upto" not in found
    app = start(new, clock)
    try:
        assert Caller(app, work.key).get("/v1/me").status == 200
        assert Client(app).login(ANN, PASSWORD).status == 200
        reason = status_of(Caller(app))["reasons"]["restore.access"]
        assert "--credentials-as-of-backup" in reason and "are held" not in reason
    finally:
        app.close()


def test_control_a_restore_over_a_released_store_is_compared_and_holds_nothing(tmp_path):
    """Once somebody has released them, the store is the word of the workspace again:
    what is revoked in it from then on stays revoked, and nothing waits."""
    clock = Clock()
    work = _Workspace(tmp_path, clock)
    _, app = work.moved()
    try:
        ok(Caller(app).post(ACKNOWLEDGE, {}))
        bo = ok(Caller(app).post("/v1/users", {"username": BO, "roles": ["reader"]}))
        his = ok(Caller(app).post("/v1/api-keys", {"name": "reads", "user_id": bo["id"],
                                                   "roles": ["reader"]}))
    finally:
        app.close()
    new = tmp_path / "new"
    backup(new, tmp_path / "later.tar.gz")
    app = start(new, clock)
    try:
        assert Caller(app).delete("/v1/api-keys/%s" % his["id"]).status == 200
    finally:
        app.close()

    found = restored(new, tmp_path / "later.tar.gz")["access"]
    assert found["mode"] == "carried_over" and found["held"] is False
    assert found["unsettled"] is False and "held_upto" not in found
    app = start(new, clock)
    try:
        assert Caller(app, work.key).get("/v1/me").status == 200
        _plain(Caller(app, his["key"]).get("/v1/me"))
        assert status_of(Caller(app))["status"] == "ok"
    finally:
        app.close()


# ------------------------------------------------------------------- older releases


def _summary(data_dir):
    conn = sqlite3.connect(str(data_dir / "trailgrep.db"))
    try:
        return json.loads(conn.execute(
            "SELECT body FROM restore_access WHERE one = 1").fetchone()[0])
    finally:
        conn.close()


def _rewrite(data_dir, change):
    """Change the summary of the restore in the store file, as another build wrote it."""
    found = _summary(data_dir)
    change(found)
    conn = sqlite3.connect(str(data_dir / "trailgrep.db"))
    try:
        conn.execute("UPDATE restore_access SET body = ? WHERE one = 1", (json.dumps(found),))
        conn.commit()
    finally:
        conn.close()


def _before_holds(found):
    """The summary as the build before holds wrote it: no word of one."""
    for name in ("held", "held_upto"):
        found.pop(name, None)


def test_a_store_restored_by_the_build_before_holds_is_held_when_this_build_opens_it(
        tmp_path):
    """The upgrade: the build before this one restored the backup into an empty data
    directory, said `not_compared`, and let every credential in while it waited for an
    acknowledgement that nobody gave. This build is started on that data directory."""
    clock = Clock()
    work = _Workspace(tmp_path, clock)
    work.app.close()
    new = tmp_path / "new"
    restore(new, work.backup, force=False)
    _rewrite(new, _before_holds)
    app = start(new, clock)
    try:
        root = Caller(app)
        _held(Caller(app, work.key).get("/v1/me"), "API key")
        _held(Client(app).login(ANN, PASSWORD), "account")
        assert ok(root.get("/v1/me"))["user"]["username"] == "admin"
        assert "are held" in status_of(root)["reasons"]["restore.access"]
        # Nothing says where the backup ends in such a store, so what is made before
        # the release waits with it.
        bo = ok(root.post("/v1/users", {"username": BO, "roles": ["reader"]}))
        his = ok(root.post("/v1/api-keys", {"name": "reads", "user_id": bo["id"],
                                            "roles": ["reader"]}))
        _held(Caller(app, his["key"]).get("/v1/me"))
        done = ok(root.post(ACKNOWLEDGE, {}))
        assert done["restore"]["released"] == {"api_keys": 2, "users": 3}
        assert Caller(app, work.key).get("/v1/me").status == 200
        assert Caller(app, his["key"]).get("/v1/me").status == 200
    finally:
        app.close()


def test_what_the_build_before_let_in_on_somebodys_word_is_not_held_by_this_build(tmp_path):
    """Control for the upgrade: a restore that was asked for the backup's state, and one
    that was acknowledged, wait for nobody after it."""
    clock = Clock()
    work = _Workspace(tmp_path, clock)
    work.app.close()
    asked, done = tmp_path / "asked", tmp_path / "done"
    restore(asked, work.backup, "--credentials-as-of-backup", force=False)
    _rewrite(asked, _before_holds)
    restore(done, work.backup, force=False)
    _release(done)
    _rewrite(done, _before_holds)
    for data_dir, open_part in ((asked, True), (done, False)):
        app = start(data_dir, clock)
        try:
            assert Caller(app, work.key).get("/v1/me").status == 200
            assert Client(app).login(ANN, PASSWORD).status == 200
            assert ("credentials" in _open_parts(app)) is open_part
            assert "are held" not in status_of(Caller(app))["reasons"].get(
                "restore.access", "")
        finally:
            app.close()


def test_a_backup_with_the_schema_of_an_older_release_is_held_like_any_other(tmp_path):
    """The backup was written by a release whose store knows nothing of restores. What
    is held is decided when it is restored, by the build that restores it."""
    clock = Clock()
    old = tmp_path / "old"
    old.mkdir()
    store = Store(str(old / "trailgrep.db"), clock=clock, env=dict(ENV),
                  migrations=[step for step in MIGRATIONS if step.version <= OLDER_SCHEMA])
    try:
        auth = Auth(store, {"password_iterations": 1000})
        auth.bootstrap()
        ann = auth.create_user(ANN, PASSWORD, roles=["admin"])
        key, _ = auth.keys.create(ann.id, "ci")
        assert store.schema_version() == OLDER_SCHEMA
    finally:
        store.close()
    target = tmp_path / "old.tar.gz"
    assert engine.backup(str(old), str(target), now=clock())["store_schema_version"] \
        == OLDER_SCHEMA

    new = tmp_path / "new"
    found = restored(new, target, force=False)["access"]
    assert found["mode"] == "not_compared" and found["held"] is True
    app = start(new, clock)
    try:
        assert app.store.schema_version() == MIGRATIONS[-1].version
        _held(Caller(app, key).get("/v1/me"), "API key")
        _held(Client(app).login(ANN, PASSWORD), "account")
        done = ok(Caller(app).post(ACKNOWLEDGE, {}))
        assert done["restore"]["released"] == {"api_keys": 1, "users": 2}
        assert Caller(app, key).get("/v1/me").status == 200
    finally:
        app.close()
