"""Two-step sign-in, sessions and the password policy through the whole server."""

import auth_flowlib as flow
import pytest
from auth_flowlib import PASSWORD, Client, code, cookie, error_code, error_message

from trailgrep.auth import Forbidden, Principal

ANN = "ann@example.com"


def require_mfa(app, admin, **more):
    """Turn `require_mfa` on as an administrator who already uses two-step sign-in."""
    secret, _ = flow.enroll(app, admin)
    value = dict({"require_mfa": True}, **more)
    changed = admin.put("/v1/settings/auth", {"value": value})
    assert changed.status == 200, changed.data()
    return secret


# --- the second step ------------------------------------------------------------------------


def test_sign_in_with_two_steps(app, admin, member):
    ann = member(ANN, "analyst")
    secret, codes = flow.enroll(app, ann)
    assert len(codes) == 10

    browser, first = flow.half_sign_in(app, ANN)
    assert first.status == 403 and error_code(first) == "mfa_required"
    body = first.json_body()
    assert body["mfa"]["step"] == "verify" and body["mfa"]["next"]["path"] == "/v1/auth/mfa/verify"
    assert body["mfa"]["methods"] == ["totp", "recovery_code"] and body["mfa"]["expires_in"] == 300
    half = cookie(first, "trailgrep_mfa")
    token = half.split(";")[0].split("=", 1)[1]
    assert token.startswith("plm_") and token not in first.data().decode("utf-8")
    assert "HttpOnly" in half and "SameSite=Strict" in half and "Path=/v1/auth/mfa" in half
    assert "Max-Age=300" in half
    assert cookie(first, "trailgrep_session") is None and "csrf_token" not in body

    done = browser.post("/v1/auth/mfa/verify", {"code": code(app, secret)})
    assert done.status == 200, done.data()
    assert done.json_body()["user"]["username"] == ANN
    session = cookie(done, "trailgrep_session")
    assert "HttpOnly" in session and "SameSite=Lax" in session and "Path=/" in session
    assert "Max-Age=0" in cookie(done, "trailgrep_mfa")            # the half-session is gone
    browser.csrf = done.json_body()["csrf_token"]
    assert browser.get("/v1/me").status == 200
    status = browser.get("/v1/auth/mfa").json_body()
    assert status["enabled"] and status["session_passed"] and status["recovery_codes_left"] == 10
    assert "secret" not in status
    assert [name for name in flow.actions(app) if name.startswith("auth.mfa_challenge")]


def test_the_half_session_can_do_nothing_but_submit_the_code(app, admin, member):
    ann = member(ANN, "analyst")
    secret, _ = flow.enroll(app, ann)
    browser, first = flow.half_sign_in(app, ANN)
    token = cookie(first, "trailgrep_mfa").split(";")[0].split("=", 1)[1]
    # sent the way a session or a key would be sent, on reads and on writes
    for attempt in (Client(app), Client(app, key=token)):
        if not attempt.key:
            attempt.cookies["trailgrep_session"] = token
        attempt.csrf = browser.csrf
        assert attempt.get("/v1/me").status == 401
        assert attempt.get("/v1/users").status == 401
        assert attempt.post("/v1/api-keys", {"name": "k"}).status == 401
        assert attempt.post("/v1/auth/password", {"current_password": PASSWORD,
                                                  "new_password": "another long phrase"}).status == 401
    # the browser itself, cookie jar and all
    assert browser.get("/v1/me").status == 401 and browser.get("/v1/auth/mfa").status == 401
    assert browser.post("/v1/auth/mfa/enroll", {"password": PASSWORD}).status == 401
    # it is for verifying, not for setting up a new authenticator
    assert browser.post("/v1/auth/mfa/setup").status == 401
    browser, _ = flow.half_sign_in(app, ANN)
    assert browser.post("/v1/auth/mfa/verify", {"code": code(app, secret)}).status == 200


def test_the_second_step_needs_the_csrf_token_and_the_same_site(app, admin, member):
    ann = member(ANN, "analyst")
    secret, _ = flow.enroll(app, ann)
    browser, _ = flow.half_sign_in(app, ANN)
    good = {"code": code(app, secret)}
    missing = browser.post("/v1/auth/mfa/verify", good, csrf=False)
    assert missing.status == 403 and error_code(missing) == "csrf_failed"
    wrong = browser.post("/v1/auth/mfa/verify", good, csrf="0" * 64)
    assert wrong.status == 403 and error_code(wrong) == "csrf_failed"
    for headers in ({"Origin": "https://evil.example.com"}, {"Sec-Fetch-Site": "cross-site"},
                    {"Origin": "null"}):
        elsewhere = browser.post("/v1/auth/mfa/verify", good, headers=headers)
        assert elsewhere.status == 403 and error_code(elsewhere) == "csrf_failed", headers
    assert "access.denied" in flow.actions(app, "denied")
    # none of that used the code or the half-session up
    assert browser.post("/v1/auth/mfa/verify", good).status == 200


def test_a_code_works_once_and_a_recovery_code_works_once(app, admin, member):
    ann = member(ANN, "analyst")
    secret, codes = flow.enroll(app, ann)
    browser, _ = flow.half_sign_in(app, ANN)
    used = code(app, secret)
    assert browser.post("/v1/auth/mfa/verify", {"code": used}).status == 200
    again, _ = flow.half_sign_in(app, ANN)
    replay = again.post("/v1/auth/mfa/verify", {"code": used})
    assert replay.status == 401 and "already used" in error_message(replay)
    assert cookie(replay, "trailgrep_session") is None
    assert again.post("/v1/auth/mfa/verify", {"code": codes[3]}).status == 200
    third, _ = flow.half_sign_in(app, ANN)
    assert third.post("/v1/auth/mfa/verify", {"code": codes[3]}).status == 401
    assert third.post("/v1/auth/mfa/verify", {"code": "1", "extra": True}).status == 400


def test_wrong_codes_end_the_half_session_and_lock_the_account(app, admin, member):
    ann = member(ANN, "analyst")
    secret, _ = flow.enroll(app, ann)
    browser, _ = flow.half_sign_in(app, ANN)
    last = None
    for _ in range(5):
        last = browser.post("/v1/auth/mfa/verify", {"code": "000000"})
        assert last.status == 401
    assert "Max-Age=0" in cookie(last, "trailgrep_mfa")             # start again
    locked = Client(app).login(ANN)
    assert locked.status == 429 and error_code(locked) == "account_locked"
    assert flow.header(locked, "Retry-After")
    assert "auth.lockout" in flow.actions(app)


# --- require_mfa ----------------------------------------------------------------------------


def test_when_required_a_user_without_it_enrolls_before_anything_else(app, admin, member):
    ann = member(ANN, "analyst")                  # a session that began with a password alone
    key = ann.post("/v1/api-keys", {"name": "ci", "roles": ["analyst"]}).json_body()["key"]
    require_mfa(app, admin)
    assert Client(app).get("/v1/auth/status").json_body()["mfa"]["required"] is True

    ended = ann.get("/v1/me")                     # that session no longer satisfies the rule
    assert ended.status == 401 and "two-step sign-in is now required" in error_message(ended)
    assert Client(app, key=key).get("/v1/me").status == 200      # API keys are not affected

    browser, first = flow.half_sign_in(app, ANN)
    assert first.status == 403 and error_code(first) == "mfa_enrollment_required"
    assert first.json_body()["mfa"]["step"] == "enroll"
    assert first.json_body()["mfa"]["next"]["path"] == "/v1/auth/mfa/setup"
    assert browser.get("/v1/me").status == 401
    assert browser.post("/v1/auth/mfa/verify", {"code": "123456"}).status == 401   # wrong step

    shown = browser.post("/v1/auth/mfa/setup")
    assert shown.status == 200 and shown.json_body()["otpauth_uri"].startswith("otpauth://totp/")
    assert flow.header(shown, "Cache-Control") == "no-store"
    secret = shown.json_body()["secret"]
    assert browser.post("/v1/auth/mfa/setup/confirm", {"code": "000000"}).status == 401
    done = browser.post("/v1/auth/mfa/setup/confirm", {"code": code(app, secret)})
    assert done.status == 200, done.data()
    assert len(done.json_body()["recovery_codes"]) == 10 and cookie(done, "trailgrep_session")
    browser.csrf = done.json_body()["csrf_token"]
    assert browser.get("/v1/me").status == 200

    # nobody turns it off while it is required, and a key needs a session that passed it
    app.clock.advance(30)
    refused = browser.post("/v1/auth/mfa/disable", {"code": code(app, secret)})
    assert refused.status == 403 and "requires two-step" in error_message(refused)
    assert browser.post("/v1/api-keys", {"name": "ci2", "roles": ["analyst"]}).status == 201


def test_creating_a_key_needs_a_session_that_passed_the_second_step(auth, clock):
    from auth_testlib import PASSWORD as SECRET

    from trailgrep.auth import totp
    user = auth.create_user(ANN, SECRET, roles=["analyst"])
    token, principal = auth.login(ANN, SECRET)
    assert auth.keys.create(user.id, "before", ["analyst"], actor=principal)  # nothing required
    shown = auth.mfa.begin_enrollment(user.id)
    auth.mfa.confirm_enrollment(user.id, totp.code_at(shown["secret"], totp.step_at(clock())))
    # the old session only knows the password: no new key from it
    with pytest.raises(Forbidden) as refused:
        auth.keys.create(user.id, "after", ["analyst"], actor=principal)
    assert "two-step" in refused.value.message
    assert any(event["action"] == "access.denied" for event in auth.store.drain_audit(5000))
    # what counts is how the stored session began, not what the caller's object claims
    claimed = Principal("user", user_id=user.id, username=ANN,
                        session_id=principal.session_id, via="sso")
    with pytest.raises(Forbidden):
        auth.keys.create(user.id, "claimed", ["analyst"], actor=claimed)
    # a session from single sign-on is exempt, and so is one that passed the second step
    _, session = auth.sessions.create(user.id, "sso", "198.51.100.9", "pytest")
    sso = Principal("user", user_id=user.id, username=ANN, session_id=session.id, via="sso")
    assert auth.keys.create(user.id, "from sso", ["analyst"], actor=sso)
    auth.sessions.mark_mfa_passed(principal.session_id)
    assert auth.keys.create(user.id, "after", ["analyst"], actor=principal)
    # existing keys go on working throughout
    key, _ = auth.keys.create(user.id, "still good", ["analyst"], actor=principal)
    assert auth.authenticate(authorization="Bearer " + key).user_id == user.id


def test_single_sign_on_sessions_are_exempt(app, admin, member):
    ident = flow.new_user(admin, ANN, "analyst")
    require_mfa(app, admin)
    token, record = app.auth.sessions.create(ident, "sso", "198.51.100.9", "pytest")
    browser = Client(app)
    browser.cookies["trailgrep_session"] = token
    me = browser.get("/v1/me")
    assert me.status == 200 and me.json_body()["user"]["username"] == ANN
    status = browser.get("/v1/auth/mfa").json_body()
    assert status["exempt"] is True and status["session_passed"] is True


def test_requiring_it_without_a_secret_key_is_refused(tmp_path, clock):
    plain = flow.make_app(tmp_path, clock=clock, env={})
    try:
        admin = Client(plain)
        assert admin.setup().status == 201
        refused = admin.put("/v1/settings/auth", {"value": {"require_mfa": True}})
        assert refused.status == 400 and "TRAILGREP_SECRET_KEY" in error_message(refused)
        unavailable = admin.post("/v1/auth/mfa/enroll", {"password": PASSWORD})
        assert unavailable.status == 503 and error_code(unavailable) == "mfa_unavailable"
        assert admin.get("/v1/me").status == 200
    finally:
        plain.close()


# --- an administrator resets a lost authenticator ------------------------------------------


def test_an_administrator_resets_a_users_mfa_and_it_is_audited(app, admin, member):
    ann = member(ANN, "analyst")
    secret, _ = flow.enroll(app, ann)
    path = "/v1/users/%s/mfa/reset" % ann.user_id
    assert ann.post(path, {"reason": "mine"}).status == 403                  # not users:manage
    unknown = admin.post(path, {"reason": "lost phone", "force": True})
    assert unknown.status == 400 and error_code(unknown) == "unknown_field"
    assert admin.post("/v1/users/usr_missing/mfa/reset", {}).status == 404
    done = admin.post(path, {"reason": "lost phone"})
    assert done.status == 200 and done.json_body()["reset"] is True
    assert done.json_body()["mfa"]["enabled"] is False
    assert ann.get("/v1/me").status == 401                                    # signed out
    events = [event for event in flow.audit_events(app) if event["action"] == "mfa.reset"]
    assert events and events[-1]["actor"]["name"] == flow.ADMIN
    assert events[-1]["detail"]["reason"] == "lost phone" and secret not in str(events)
    assert admin.post(path, {}).json_body()["reset"] is False                 # nothing left
    assert Client(app).login(ANN).status == 200                               # password alone


def test_enrolling_from_a_session_asks_for_the_password_and_ends_other_sessions(app, admin, member):
    ann = member(ANN, "analyst")
    other = Client(app)
    assert other.login(ANN).status == 200
    wrong = ann.post("/v1/auth/mfa/enroll", {"password": "not the password"})
    assert wrong.status == 401
    assert ann.post("/v1/auth/mfa/enroll", {"password": PASSWORD, "x": 1}).status == 400
    secret, _ = flow.enroll(app, ann)
    assert ann.get("/v1/me").status == 200 and other.get("/v1/me").status == 401
    again = ann.post("/v1/auth/mfa/enroll", {"password": PASSWORD})
    assert again.status == 400 and secret not in again.data().decode("utf-8")
    codes = ann.post("/v1/auth/mfa/recovery-codes", {"code": code(app, secret)})
    assert codes.status == 200 and len(codes.json_body()["recovery_codes"]) == 10
    app.clock.advance(30)
    assert ann.post("/v1/auth/mfa/disable", {"code": "000000"}).status == 401
    assert ann.post("/v1/auth/mfa/disable", {"code": code(app, secret)}).status == 200
    assert ann.get("/v1/auth/mfa").json_body()["enabled"] is False
    for action in ("mfa.enroll_start", "mfa.enroll", "mfa.disable"):
        assert action in flow.actions(app), action
    # an API key cannot manage two-step sign-in
    key = ann.post("/v1/api-keys", {"name": "ci", "roles": ["analyst"]}).json_body()["key"]
    assert Client(app, key=key).post("/v1/auth/mfa/enroll", {"password": PASSWORD}).status == 403
