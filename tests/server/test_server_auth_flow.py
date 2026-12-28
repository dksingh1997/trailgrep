"""Sign-in through `App.handle`: first-run setup, the session cookie, CSRF, API keys,
sign-out, and the 401, 403, 404 and 405 answers."""

from server_testlib import (ADMIN, PASSWORD, Client, actions, audit_events, error_code,
                            error_message, header, headers_named, make_app)

from trailgrep.api import Response


def test_status_says_setup_is_needed_until_the_first_admin_exists(app):
    visitor = Client(app)
    before = visitor.get("/v1/auth/status")
    assert before.status == 200
    assert before.json_body()["setup_required"] is True
    assert before.json_body()["password"] is True
    assert before.json_body()["sso"]["enabled"] is False

    made = visitor.setup(name="Root Admin", workspace="Example SOC")
    assert made.status == 201
    assert visitor.get("/v1/auth/status").json_body()["setup_required"] is False
    assert visitor.get("/v1/auth/status").json_body()["workspace"] == {"name": "Example SOC"}


def test_setup_creates_an_admin_and_signs_them_in(app):
    browser = Client(app)
    made = browser.setup(name="Root Admin", workspace="Example SOC")
    body = made.json_body()
    assert made.status == 201
    assert body["user"]["username"] == ADMIN
    assert body["user"]["name"] == "Root Admin"
    assert body["roles"] == [{"id": "admin", "name": "admin"}]
    assert body["workspace"]["name"] == "Example SOC"
    cookies = headers_named(made, "set-cookie")
    session = [value for value in cookies if value.startswith("trailgrep_session=pls_")]
    assert len(session) == 1 and "HttpOnly" in session[0] and "SameSite=Lax" in session[0]
    assert "Secure" not in session[0]  # the public URL of this test server is plain http
    assert any(value.startswith("trailgrep_csrf=%s" % body["csrf_token"]) for value in cookies)
    assert PASSWORD not in made.data().decode("utf-8")

    me = browser.get("/v1/me")
    assert me.status == 200
    assert me.json_body()["user"]["username"] == ADMIN
    assert me.json_body()["csrf_token"] == body["csrf_token"]
    assert "users:manage" in me.json_body()["permissions"]
    assert me.json_body()["session"]["expires_at"].startswith("2026-12-24T22:00:00")


def test_setup_works_only_once(app, admin):
    again = Client(app).setup("mallory@example.com")
    assert again.status == 409
    assert error_code(again) == "setup_done"
    assert app.store.count("users") == 1


def test_setup_refuses_a_weak_password_and_creates_nobody(app):
    refused = Client(app).setup(password="short")
    assert refused.status == 400
    assert app.store.count("users") == 0
    assert Client(app).get("/v1/auth/status").json_body()["setup_required"] is True


def test_setup_needs_a_username_and_a_password(app):
    refused = Client(app).post("/v1/auth/setup", {"username": "", "password": PASSWORD})
    assert refused.status == 400
    assert "username" in error_message(refused)


def test_login_sets_the_cookie_and_me_answers(app, admin):
    browser = Client(app)
    signed_in = browser.login(ADMIN)
    assert signed_in.status == 200
    assert signed_in.json_body()["csrf_token"] == browser.csrf
    assert browser.cookies["trailgrep_session"].startswith("pls_")
    me = browser.get("/v1/me")
    assert me.status == 200
    assert me.json_body()["user"]["auth"] == "password"
    assert me.request.source == "app"


def test_login_accepts_the_email_field_the_web_app_sends(app, admin):
    browser = Client(app)
    signed_in = browser.post("/v1/auth/login", {"email": ADMIN, "password": PASSWORD})
    assert signed_in.status == 200


def test_wrong_password_is_401_and_recorded(app, admin):
    browser = Client(app)
    refused = browser.login(ADMIN, "not the password 1")
    assert refused.status == 401
    assert "trailgrep_session" not in browser.cookies
    failures = [event for event in audit_events(app)
                if event["action"] == "auth.login" and event["outcome"] == "failure"]
    assert len(failures) == 1
    assert "not the password" not in str(failures[0])


def test_malformed_login_body_is_400(app, admin):
    refused = Client(app).post("/v1/auth/login", raw=b"{nope",
                               headers={"content-type": "application/json"})
    assert refused.status == 400


def test_a_cookie_write_without_the_csrf_header_is_refused(app, admin):
    body = {"username": "ann@example.com", "password": PASSWORD, "roles": ["analyst"]}
    missing = admin.post("/v1/users", body, csrf=False)
    assert missing.status == 403
    assert error_code(missing) == "csrf_failed"
    assert "X-CSRF-Token" in error_message(missing)
    wrong = admin.post("/v1/users", body, csrf="0" * 64)
    assert wrong.status == 403
    assert app.store.count("users") == 1

    denied = [event for event in audit_events(app) if event["action"] == "access.denied"]
    assert len(denied) == 2
    assert denied[0]["outcome"] == "denied"
    assert denied[0]["detail"]["reason"] == "missing or wrong CSRF token"
    assert denied[0]["detail"]["path"] == "/v1/users"
    assert denied[0]["detail"]["source"] == "app"

    allowed = admin.post("/v1/users", body)
    assert allowed.status == 201
    assert app.store.count("users") == 2


def test_a_cookie_read_needs_no_csrf_header(app, admin):
    assert admin.get("/v1/users", csrf=False).status == 200


def test_an_api_key_authenticates_and_needs_no_csrf_header(app, admin):
    made = admin.post("/v1/api-keys", {"name": "ci"})
    assert made.status == 201
    key = made.json_body()["key"]
    assert key.startswith("tgk_") and len(key) == 36
    listed = admin.get("/v1/api-keys").json_body()
    assert listed["total"] == 1
    assert "key" not in listed["items"][0] and key not in str(listed)
    assert listed["items"][0]["prefix"] == key[:8]

    script = Client(app, key=key)
    me = script.get("/v1/me")
    assert me.status == 200
    assert me.json_body()["user"]["auth"] == "api_key"
    assert "csrf_token" not in me.json_body()
    assert me.request.source == "api"
    created = script.post("/v1/users", {"username": "bot@example.com", "roles": ["reader"]})
    assert created.status == 201

    gone = admin.delete("/v1/api-keys/%s" % made.json_body()["id"])
    assert gone.status == 200 and gone.json_body()["deleted"] is True
    assert script.get("/v1/me").status == 401


def test_a_key_wins_over_a_cookie_and_a_bad_key_is_not_rescued_by_the_cookie(app, admin):
    refused = admin.get("/v1/me", headers={"Authorization": "Bearer tgk_" + "0" * 32})
    assert refused.status == 401


def test_the_bootstrap_admin_key_from_the_environment(tmp_path):
    key = "tgk_" + "ab" * 16
    app = make_app(tmp_path, env={"TRAILGREP_ADMIN_API_KEY": key})
    try:
        me = Client(app, key=key).get("/v1/me")
        assert me.status == 200
        assert "users:manage" in me.json_body()["permissions"]
        # The key's service user is not a person: nobody can sign in yet, so setup is
        # still to be done, and only someone who holds the key may do it.
        status = Client(app).get("/v1/auth/status").json_body()
        assert status["setup_required"] is True
        assert status["setup"]["needs_bootstrap_key"] is True
        refused = Client(app).setup()
        assert refused.status == 403 and error_code(refused) == "bootstrap_key_required"
        wrong = Client(app).setup(bootstrap_key="tgk_" + "cd" * 16)
        assert wrong.status == 403 and error_code(wrong) == "bootstrap_key_invalid"
        assert key not in refused.data().decode("utf-8")
        assert app.first_run is True
        made = Client(app).setup(bootstrap_key=key)
        assert made.status == 201
        assert app.first_run is False
        assert Client(app).get("/v1/auth/status").json_body()["setup_required"] is False
        assert Client(app).setup(bootstrap_key=key).status == 409
    finally:
        app.close()


def test_logout_needs_the_csrf_header_then_ends_the_session(app, admin):
    refused = admin.post("/v1/auth/logout", csrf=False)
    assert refused.status == 403 and error_code(refused) == "csrf_failed"
    assert admin.get("/v1/me").status == 200

    done = admin.post("/v1/auth/logout")
    assert done.status == 200
    assert "trailgrep_session" not in admin.cookies
    assert any(value.startswith("trailgrep_session=;") and "Max-Age=0" in value
               for value in headers_named(done, "set-cookie"))
    ended = [event for event in audit_events(app) if event["action"] == "session.delete"]
    assert len(ended) == 1 and ended[0]["actor"]["name"] == ADMIN


def test_logout_without_a_session_still_answers(app):
    assert Client(app).post("/v1/auth/logout").status == 200


def test_an_ended_session_is_401_and_recorded(app, admin):
    stale = Client(app)
    stale.cookies["trailgrep_session"] = admin.cookies["trailgrep_session"]
    admin.post("/v1/auth/logout")
    refused = stale.get("/v1/me")
    assert refused.status == 401
    assert header(refused, "www-authenticate") == 'Bearer realm="trailgrep"'
    assert "auth.session" in actions(app, "failure")


def test_a_session_expires_with_the_clock(app, admin, clock):
    assert admin.get("/v1/me").status == 200
    clock.advance(13 * 3600)
    assert admin.get("/v1/me").status == 401


def test_401_without_credentials(app, admin):
    refused = Client(app).get("/v1/users")
    assert refused.status == 401
    assert error_code(refused) == "unauthenticated"
    assert header(refused, "www-authenticate") == 'Bearer realm="trailgrep"'


def test_401_for_an_unknown_key_and_for_another_scheme(app, admin):
    assert Client(app, key="tgk_" + "0" * 32).get("/v1/me").status == 401
    basic = Client(app).get("/v1/me", headers={"Authorization": "Basic cm9vdDpyb290"})
    assert basic.status == 401


def test_403_when_the_role_lacks_the_permission(app, admin, member):
    reader = member("rita@example.com", "reader")
    refused = reader.post("/v1/users", {"username": "x@example.com", "roles": []})
    assert refused.status == 403
    assert error_code(refused) == "forbidden"
    assert "users:manage" in error_message(refused)
    assert app.store.count("users") == 2
    denied = [event for event in audit_events(app) if event["action"] == "access.denied"]
    assert len(denied) == 1
    assert denied[0]["actor"]["name"] == "rita@example.com"
    assert denied[0]["detail"]["permission"] == "users:manage"
    assert denied[0]["detail"]["path"] == "/v1/users"


def test_404_for_an_unknown_path_and_an_unknown_resource(app, admin):
    assert admin.get("/v1/nope").status == 404
    missing = admin.get("/v1/users/usr_missing")
    assert missing.status == 404 and error_code(missing) == "not_found"


def test_405_names_the_methods_that_work(app, admin):
    refused = admin.delete("/v1/me")
    assert refused.status == 405
    assert error_code(refused) == "method_not_allowed"
    assert "GET" in error_message(refused)


def test_head_is_answered_like_get(app, admin):
    assert admin.send("HEAD", "/v1/me").status == 200


def test_every_response_has_security_headers_and_a_request_id(app, admin):
    for response in (admin.get("/v1/me"), Client(app).get("/v1/me"), admin.get("/v1/nope"),
                     Client(app).get("/healthz")):
        assert header(response, "x-content-type-options") == "nosniff"
        assert header(response, "x-frame-options") == "DENY"
        assert "default-src 'none'" in header(response, "content-security-policy")
        assert header(response, "cache-control") == "no-store"
        assert header(response, "x-request-id").startswith("req_")
        assert header(response, "strict-transport-security") is None


def test_a_safe_request_id_is_echoed_and_an_unsafe_one_replaced(app, admin):
    kept = admin.get("/v1/me", headers={"X-Request-Id": "trace-42.a"})
    assert header(kept, "x-request-id") == "trace-42.a"
    replaced = admin.get("/v1/me", headers={"X-Request-Id": "bad id\r\nX-Evil: 1"})
    assert header(replaced, "x-request-id").startswith("req_")


def test_https_public_url_adds_hsts_and_secure_cookies(tmp_path):
    app = make_app(tmp_path, config={"public_url": "https://siem.example.com"})
    try:
        made = Client(app).setup()
        assert made.status == 201
        assert "max-age" in header(made, "strict-transport-security")
        assert all("Secure" in value for value in headers_named(made, "set-cookie"))
    finally:
        app.close()


def test_a_crashing_handler_is_a_500_without_a_traceback(app, admin, logs):
    def boom(app, request):
        raise RuntimeError("secret detail 4711")
    app.router.get("/v1/boom", boom)
    broken = admin.get("/v1/boom")
    assert broken.status == 500
    assert error_code(broken) == "internal_error"
    text = broken.data().decode("utf-8")
    assert "Traceback" not in text and "4711" not in text
    assert all("secret detail 4711" not in line for line in logs)
    assert any("RuntimeError" in line and "Traceback" in line and "boom:" in line for line in logs)
    assert header(broken, "x-request-id")


def test_a_disabled_user_is_signed_out_at_once(app, admin, member):
    ann = member("ann@example.com", "analyst")
    assert ann.get("/v1/me").status == 200
    disabled = admin.patch("/v1/users/%s" % ann.user_id, {"active": False})
    assert disabled.status == 200 and disabled.json_body()["status"] == "disabled"
    assert ann.get("/v1/me").status == 401
    assert Client(app).login("ann@example.com").status == 401


def test_permissions_catalogue_is_listed_for_any_signed_in_caller(app, admin, member):
    reader = member("rita@example.com", "reader")
    listed = reader.get("/v1/permissions")
    assert listed.status == 200
    assert listed.json_body()["total"] == len(listed.json_body()["items"]) > 10
    assert Client(app).get("/v1/permissions").status == 401


def test_handle_returns_a_response_object(app):
    assert isinstance(Client(app).get("/healthz"), Response)
