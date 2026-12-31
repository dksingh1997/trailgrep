"""The token of a push receiver, and a restore that holds the credentials of the backup.

After `trailgrep restore` into a data directory without a store, the API keys, the
passwords, the single sign-on connections and the SCIM tokens of the backup are held
until an administrator releases them (`tests/server/test_server_restore_held.py`).

The token of a push receiver is not held, and this is the test of that decision. It
lets its holder write events into the one index of its connection and read nothing,
and the page on HTTP push says: "the sender must keep the events until an answer of
200". A receiver that refused every sender until somebody has looked through the API
keys would lose the events of every sender that does not keep them that long. The
price is said by the command and by the docs: a token that was replaced or removed
after the backup is accepted again, and the administrator looks through the
connections.

A whole server on a temp data directory with the built-in engine; no socket.
"""

from connections_whole_server import (Caller, Clock, backup, count, ok, push, push_connection,
                                      restore, runs, start)

INDEX = "app-audit"
NOT_HELD = ("Not held: the administrator key of the environment (TRAILGREP_ADMIN_API_KEY), "
            "what is made after the restore, and the tokens of push receivers, which take "
            "events as before. A receiver token that was replaced or removed after the "
            "backup is accepted again: look through the connections.")


def events(what, number):
    return [{"msg": "%s %d" % (what, n)} for n in range(number)]


def lose_the_databases(data):
    """What a machine is left with when the disk of its databases is gone and the
    events are elsewhere: the engine's folder, and no store."""
    lost = [path for path in data.iterdir()
            if path.is_file() and ".db" in path.name]
    assert "trailgrep.db" in [path.name for path in lost]
    for path in lost:
        path.unlink()


def test_a_push_receiver_takes_events_while_the_keys_of_the_backup_are_held(tmp_path):
    data, clock = tmp_path / "data", Clock()
    app = start(data, clock)
    receiver = push_connection(app)
    sender = ok(Caller(app).post("/v1/users", {"username": "shipper@example.com",
                                                "roles": ["ingest"]}))
    key = ok(Caller(app).post("/v1/api-keys", {"name": "shipper", "user_id": sender["id"],
                                               "roles": ["ingest"]}))["key"]
    push(app, receiver, events("before the backup", 3))
    runs(app, clock, 1)
    assert count(app, INDEX) == 3
    backup(data, tmp_path / "night.tar.gz")
    app.close()
    lose_the_databases(data)

    said = restore(data, tmp_path / "night.tar.gz")
    assert "The data directory held no store" in said and NOT_HELD in said
    app = start(data, clock)
    try:
        # The API key of the backup waits ...
        refused = Caller(app, key).get("/v1/me")
        assert refused.status == 401
        assert refused.json_body()["error"]["code"] == "credentials_held"
        # ... and the receiver answers its sender as before, and indexes what it took.
        push(app, receiver, events("after the restore", 4))
        runs(app, clock)
        assert count(app, INDEX) == 7
        # A token nobody was given is refused as before.
        push(app, dict(receiver, token=receiver["token"][:-4] + "0000"),
             events("from nobody", 1), expect=403)
        assert "push receivers" in ok(Caller(app).get("/v1/status"))["reasons"]["restore.access"]
    finally:
        app.close()


def test_a_receiver_token_replaced_after_the_backup_is_accepted_again_and_that_is_said(
        tmp_path):
    """The price of the decision, held to what the command says about it."""
    data, new, clock = tmp_path / "data", tmp_path / "new", Clock()
    app = start(data, clock)
    receiver = push_connection(app)
    backup(data, tmp_path / "night.tar.gz")
    rotated = ok(Caller(app).post("/v1/connections/%s/rotate" % receiver["id"],
                                  {"revoke_old": True}))
    push(app, receiver, events("with the old token", 1), expect=403)
    push(app, dict(receiver, token=rotated["secret"]), events("with the new token", 1))
    app.close()

    said = restore(new, tmp_path / "night.tar.gz", force=False)
    assert NOT_HELD in said
    app = start(new, clock)
    try:
        push(app, receiver, events("with the old token", 2))
        push(app, dict(receiver, token=rotated["secret"]), events("with the new token", 1),
             expect=403)
    finally:
        app.close()
