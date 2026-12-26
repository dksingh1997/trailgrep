"""`Idempotency-Key` on POST: the first response is kept for a day per caller and key
and replayed; the same key with another request is refused. Every request goes through
`App.handle`."""

import pytest
from server_testlib import (PASSWORD, Client, audit_events, error_code, error_message, header,
                            make_app)

from trailgrep.api import ApiError, Response
from trailgrep.server.idempotency import (BUSY_SECONDS, TTL_SECONDS, IdempotencyStore, check_key,
                                       fingerprint)

ROLE = {"name": "night-shift", "permissions": ["query:run"]}


def key(value):
    return {"Idempotency-Key": value}


def created(app, action):
    return [event for event in audit_events(app) if event["action"] == action]


# -- the store -----------------------------------------------------------------------------

def test_a_key_is_claimed_finished_and_replayed(clock):
    store = IdempotencyStore(clock=clock)
    print_ = fingerprint("POST", "/v1/roles", {}, b'{"name": "a"}')
    assert store.begin("user:usr_1", "k1", print_).state == "new"
    assert store.begin("user:usr_1", "k1", print_).state == "busy"
    kept = store.finish("user:usr_1", "k1", Response(201, b'{"id": "rol_1"}', "application/json", [
        ("Location", "/v1/roles/rol_1"), ("X-Request-Id", "req_first"),
        ("Set-Cookie", "trailgrep_session=secret")]))
    assert kept is True and len(store) == 1 and store.stored_bytes == len(b'{"id": "rol_1"}')

    again = store.begin("user:usr_1", "k1", print_)
    assert again.state == "replay"
    response = again.response
    assert response.status == 201 and response.data() == b'{"id": "rol_1"}'
    assert response.content_type == "application/json"
    names = [name for name, _ in response.headers]
    assert names == ["Location", "Idempotent-Replayed"]         # no cookie, no old request id

    other = fingerprint("POST", "/v1/roles", {}, b'{"name": "b"}')
    assert store.begin("user:usr_1", "k1", other).state == "conflict"
    assert store.begin("user:usr_2", "k1", other).state == "new"   # another caller's key


def test_what_is_the_same_request():
    base = fingerprint("POST", "/v1/roles", {"dry": ["1"]}, b"{}")
    assert base == fingerprint("post", "/v1/roles", {"dry": ["1"]}, b"{}")
    for other in (fingerprint("PUT", "/v1/roles", {"dry": ["1"]}, b"{}"),
                  fingerprint("POST", "/v1/roles/x", {"dry": ["1"]}, b"{}"),
                  fingerprint("POST", "/v1/roles", {}, b"{}"),
                  fingerprint("POST", "/v1/roles", {"dry": ["1"]}, b"{ }")):
        assert other != base


def test_failures_streams_and_large_responses_are_not_kept(clock):
    store = IdempotencyStore(clock=clock, max_response_bytes=10)
    print_ = fingerprint("POST", "/v1/x", {}, b"")
    for response in (Response(400, b"{}", "application/json"),
                     Response(500, b"{}", "application/json"),
                     Response(201, b"x" * 11, "application/json"),
                     Response.stream(iter([b"a", b"b"]), "text/plain")):
        assert store.begin("user:u", "k", print_).state == "new"
        assert store.finish("user:u", "k", response) is False
        assert len(store) == 0
    assert store.begin("user:u", "k", print_).state == "new"
    store.abandon("user:u", "k")
    assert len(store) == 0 and store.begin("user:u", "k", print_).state == "new"


def test_the_store_is_bounded_in_count_bytes_and_age(clock):
    store = IdempotencyStore(clock=clock, max_entries=3, max_total_bytes=25)
    print_ = fingerprint("POST", "/v1/x", {}, b"")
    for number in range(5):
        store.begin("user:u", "k%d" % number, print_)
        store.finish("user:u", "k%d" % number, Response(201, b"x" * 10, "application/json"))
        clock.advance(1)
    assert len(store) == 2 and store.stored_bytes == 20       # 25 bytes hold two of them
    assert store.begin("user:u", "k0", print_).state == "new"     # forgotten: runs again
    assert store.begin("user:u", "k4", print_).state == "replay"

    clock.advance(TTL_SECONDS - 2)
    assert store.begin("user:u", "k4", print_).state == "replay"
    clock.advance(2)
    assert store.begin("user:u", "k4", print_).state == "new"     # a day later it runs again


def test_a_request_that_never_finished_frees_its_key(clock):
    store = IdempotencyStore(clock=clock)
    print_ = fingerprint("POST", "/v1/x", {}, b"")
    assert store.begin("user:u", "k", print_).state == "new"
    clock.advance(BUSY_SECONDS - 1)
    assert store.begin("user:u", "k", print_).state == "busy"
    clock.advance(1)
    assert store.begin("user:u", "k", print_).state == "new"


def test_check_key():
    assert check_key(None) is None
    assert check_key("  7f3a-41 ") == "7f3a-41"
    for bad in ("", "   ", "two words", "x" * 256, "tab\there", "caf\u00e9"):
        with pytest.raises(ApiError) as caught:
            check_key(bad)
        assert caught.value.status == 400 and caught.value.code == "invalid_idempotency_key"


# -- through the app -----------------------------------------------------------------------

def test_a_repeated_create_returns_the_first_response_and_creates_one_thing(app, admin):
    first = admin.post("/v1/roles", ROLE, headers=key("create-role-1"))
    second = admin.post("/v1/roles", ROLE, headers=key("create-role-1"))
    assert first.status == second.status == 201
    assert second.json_body() == first.json_body()
    assert header(first, "idempotent-replayed") is None
    assert header(second, "idempotent-replayed") == "true"
    assert header(second, "x-request-id") != header(first, "x-request-id")
    assert header(second, "x-content-type-options") == "nosniff"      # fresh headers too

    assert app.store.count("roles", {"name": "night-shift"}) == 1
    assert len(created(app, "role.create")) == 1
    assert app.metrics.value("trailgrep_http_idempotent_replays_total") == 1
    # Without the key the second call is what it always was: a duplicate.
    assert admin.post("/v1/roles", ROLE).status == 409


def test_a_secret_shown_once_is_the_same_on_replay(app, admin):
    first = admin.post("/v1/api-keys", {"name": "ci"}, headers=key("mint-1")).json_body()
    second = admin.post("/v1/api-keys", {"name": "ci"}, headers=key("mint-1")).json_body()
    assert first["key"].startswith("tgk_") and second["key"] == first["key"]
    assert second["id"] == first["id"]
    assert admin.get("/v1/api-keys").json_body()["total"] == 1
    third = admin.post("/v1/api-keys", {"name": "ci"}, headers=key("mint-2")).json_body()
    assert third["key"] != first["key"]


def test_the_same_key_with_a_different_request_is_409(app, admin):
    assert admin.post("/v1/roles", ROLE, headers=key("k-1")).status == 201
    other = dict(ROLE, name="day-shift")
    refused = admin.post("/v1/roles", other, headers=key("k-1"))
    assert refused.status == 409 and error_code(refused) == "idempotency_key_reused"
    assert "different request" in error_message(refused)
    assert app.store.count("roles", {"name": "day-shift"}) == 0

    elsewhere = admin.post("/v1/api-keys", ROLE, headers=key("k-1"))        # another path
    assert elsewhere.status == 409 and error_code(elsewhere) == "idempotency_key_reused"
    with_query = admin.post("/v1/roles?dry=1", ROLE, headers=key("k-1"))
    assert with_query.status == 409
    assert admin.post("/v1/roles", other, headers=key("k-2")).status == 201


def test_keys_belong_to_the_caller(app, admin):
    api_key = admin.post("/v1/api-keys", {"name": "ops"}).json_body()["key"]
    with_key = Client(app, key=api_key)
    assert admin.post("/v1/roles", ROLE, headers=key("shared")).status == 201
    theirs = with_key.post("/v1/roles", dict(ROLE, name="day-shift"), headers=key("shared"))
    assert theirs.status == 201 and header(theirs, "idempotent-replayed") is None
    again = with_key.post("/v1/roles", dict(ROLE, name="day-shift"), headers=key("shared"))
    assert again.status == 201 and header(again, "idempotent-replayed") == "true"
    assert again.json_body()["name"] == "day-shift"


def test_a_failed_request_keeps_nothing_so_the_key_can_be_used_again(app, admin):
    bad = admin.post("/v1/roles", {"name": ""}, headers=key("retry-1"))
    assert 400 <= bad.status < 500
    assert len(app.idempotency) == 0
    good = admin.post("/v1/roles", ROLE, headers=key("retry-1"))
    assert good.status == 201 and header(good, "idempotent-replayed") is None


def test_a_stored_response_is_never_a_way_around_permissions(app, admin, member):
    assert admin.post("/v1/roles", {"name": "searcher", "permissions": ["query:run"]}).status == 201
    assert admin.post("/v1/roles", ROLE, headers=key("k-9")).status == 201
    ann = member("ann@example.com", "searcher")
    refused = ann.post("/v1/roles", ROLE, headers=key("k-9"))
    assert refused.status == 403 and header(refused, "idempotent-replayed") is None
    assert len(app.idempotency) == 1                      # ann's refusal claimed nothing

    anonymous = Client(app).post("/v1/roles", ROLE, headers=key("k-9"))
    assert anonymous.status == 401

    stale = Client(app)
    stale.cookies, stale.csrf = dict(admin.cookies), None  # the session without its CSRF token
    forged = stale.post("/v1/roles", ROLE, headers=key("k-9"), csrf=False)
    assert forged.status == 403 and header(forged, "idempotent-replayed") is None


def test_reads_sent_as_post_and_other_methods_ignore_the_header(app, admin):
    calls = []

    def run_query(app_, request):
        calls.append(request.json_object())
        return {"rows": len(calls)}
    app.router.post("/v1/query", run_query, permission="query:run")

    first = admin.post("/v1/query", {"query": "team=a"}, headers=key("q-1"))
    second = admin.post("/v1/query", {"query": "team=b"}, headers=key("q-1"))
    assert first.status == second.status == 200 and len(calls) == 2
    assert header(second, "idempotent-replayed") is None

    assert admin.get("/v1/roles", headers=key("q-1")).status == 200
    assert admin.get("/v1/roles", headers=key("q-1")).status == 200
    made = admin.post("/v1/roles", ROLE).json_body()
    changed = admin.put("/v1/roles/%s" % made["id"], dict(ROLE, description="x"),
                        headers=key("q-1"))
    assert changed.status == 200 and header(changed, "idempotent-replayed") is None
    assert len(app.idempotency) == 0


def test_a_key_that_is_not_usable_is_400(app, admin):
    for bad in ("two words", "x" * 300):
        refused = admin.post("/v1/roles", ROLE, headers=key(bad))
        assert refused.status == 400 and error_code(refused) == "invalid_idempotency_key"
    assert app.store.count("roles", {"name": "night-shift"}) == 0


def test_a_request_still_running_with_the_key_is_409_with_retry_after(app, admin):
    body_print = None

    def slow(app_, request):
        # While this handler runs, the same request arrives again.
        nonlocal body_print
        again = admin.post("/v1/gadgets", {"n": 1}, headers=key("slow-1"))
        body_print = (again.status, error_code(again), header(again, "retry-after"))
        return 201, {"ok": True}
    app.router.post("/v1/gadgets", slow, audit="gadget.create")

    done = admin.post("/v1/gadgets", {"n": 1}, headers=key("slow-1"))
    assert done.status == 201
    assert body_print == (409, "idempotency_in_progress", "1")
    replay = admin.post("/v1/gadgets", {"n": 1}, headers=key("slow-1"))
    assert replay.status == 201 and header(replay, "idempotent-replayed") == "true"


def test_a_handler_that_fails_frees_the_key(app, admin):
    state = {"fail": True}

    def flaky(app_, request):
        if state["fail"]:
            raise RuntimeError("the disk was full")
        return 201, {"ok": True}
    app.router.post("/v1/gadgets", flaky, audit="gadget.create")

    assert admin.post("/v1/gadgets", {}, headers=key("flaky-1")).status == 500
    assert len(app.idempotency) == 0
    state["fail"] = False
    retried = admin.post("/v1/gadgets", {}, headers=key("flaky-1"))
    assert retried.status == 201 and header(retried, "idempotent-replayed") is None


def test_a_response_is_replayed_for_a_day_then_the_request_runs_again(app, admin, clock):
    first = admin.post("/v1/api-keys", {"name": "ci"}, headers=key("daily")).json_body()
    clock.advance(TTL_SECONDS - 60)
    # The session would have ended by now; sign in again as the same user.
    fresh = Client(app)
    assert fresh.login("root@example.com", PASSWORD).status == 200
    replay = fresh.post("/v1/api-keys", {"name": "ci"}, headers=key("daily"))
    assert header(replay, "idempotent-replayed") == "true"
    assert replay.json_body()["key"] == first["key"]
    clock.advance(120)
    later = fresh.post("/v1/api-keys", {"name": "ci"}, headers=key("daily"))
    assert later.status == 201 and header(later, "idempotent-replayed") is None
    assert later.json_body()["key"] != first["key"]


def test_sign_in_ignores_the_header(tmp_path):
    app = make_app(tmp_path)
    try:
        client = Client(app)
        assert client.setup().status == 201
        for _ in range(2):
            answer = Client(app).post("/v1/auth/login", {
                "username": "root@example.com", "password": PASSWORD}, headers=key("login-1"))
            assert answer.status == 200 and header(answer, "idempotent-replayed") is None
        assert len(app.idempotency) == 0
    finally:
        app.close()
