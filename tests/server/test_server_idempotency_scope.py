"""A response kept for an `Idempotency-Key` is replayed only under the data scope it was
made under. A stored answer can hold events (the panels of a dashboard that was run);
a retry after the caller's roles lost an index must not show them again."""

import json
import os
import sys

HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, os.path.join(os.path.dirname(HERE), "dashboards"))

import dashboards_sharelib as lib  # noqa: E402
from server_testlib import error_code, header  # noqa: E402

from trailgrep.api import Response  # noqa: E402
from trailgrep.server.idempotency import IdempotencyStore, fingerprint  # noqa: E402

KEY = {"Idempotency-Key": "run-1"}
SECRET = "zed@example.com"          # a value that only the index `other` holds


def _scope(admin, indexes):
    """Set the index patterns of the role `everything`, which the caller holds."""
    role = [item for item in admin.get("/v1/roles").json_body()["items"]
            if item["name"] == "everything"][0]
    changed = admin.put("/v1/roles/%s" % role["id"], {
        "name": "everything", "permissions": lib.RIGHTS,
        "data_scope": {"indexes": indexes}})
    assert changed.status == 200, changed.json_body()


def _text(response):
    return json.dumps(response.json_body())


def test_a_kept_response_is_not_replayed_under_another_data_scope(tmp_path):
    app, admin = lib.make(tmp_path)
    try:
        ann = lib.person(app, admin, "ann", "everything")
        made = lib.board(ann, panels=[
            {"title": "Other", "chart": "stat", "query": "_index=other | count"},
            {"title": "Who", "chart": "table",
             "query": "_index=other | stats count() by user.email"}])
        url = "/v1/dashboards/%s/run" % made["id"]

        first = ann.post(url, {}, headers=KEY)
        assert first.status == 200 and SECRET in _text(first)
        again = ann.post(url, {}, headers=KEY)                 # the same scope: replayed
        assert header(again, "idempotent-replayed") == "true"
        assert again.json_body() == first.json_body()

        _scope(admin, ["ma*"])                                 # `other` is closed now
        late = ann.post(url, {}, headers=KEY)
        assert late.status == 409, _text(late)
        assert error_code(late) == "idempotency_access_changed"
        assert not header(late, "idempotent-replayed")
        assert SECRET not in _text(late)
        assert len(app.idempotency) == 1                       # the key stays taken
        fresh = ann.post(url, {}, headers={"Idempotency-Key": "run-2"})
        assert fresh.status == 200 and SECRET not in _text(fresh)
        assert [panel["status"] for panel in fresh.json_body()["panels"]] == ["error"] * 2

        _scope(admin, ["*"])                                   # the scope it was made under
        back = ann.post(url, {}, headers=KEY)
        assert back.status == 200 and header(back, "idempotent-replayed") == "true"
        assert back.json_body() == first.json_body()
    finally:
        app.close()


def test_the_store_replays_only_under_the_mark_a_response_was_made_under():
    store = IdempotencyStore(clock=lambda: 1000.0)
    print_ = fingerprint("POST", "/v1/things", {}, b"{}")
    assert store.begin("user:u1", "k", print_, "scope:a").state == "new"
    assert store.finish("user:u1", "k", Response(201, b'{"id": 1}', "application/json", []))
    assert store.begin("user:u1", "k", print_, "scope:b").state == "changed"
    assert store.begin("user:u1", "k", print_, None).state == "changed"
    assert len(store) == 1                     # not dropped: a retry cannot run it again
    found = store.begin("user:u1", "k", print_, "scope:a")
    assert found.state == "replay" and found.response.status == 201
    # Another body under the key is still the caller's mistake, whatever the scope.
    other = fingerprint("POST", "/v1/things", {}, b'{"a": 1}')
    assert store.begin("user:u1", "k", other, "scope:b").state == "conflict"
