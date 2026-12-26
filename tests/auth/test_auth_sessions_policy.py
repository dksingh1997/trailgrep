"""Sessions, the password policy and the demo flag of the sign-in page, through the whole
server (`App.handle`)."""

import auth_flowlib as flow
import pytest
from auth_flowlib import ADMIN, PASSWORD, Client, error_code, error_message

MARI = "marigold@example.com"
BOB = "bob@example.com"
NEW = "nine quiet lanterns drift"


def browser(app, username, ip="198.51.100.7", agent=None, password=PASSWORD):
    """Sign in from a given address with a given browser name."""
    client = Client(app, ip=ip)
    headers = {"User-Agent": agent} if agent else None
    done = client.post("/v1/auth/login", {"username": username, "password": password},
                       headers=headers)
    assert done.status == 200, done.data()
    client.csrf = done.json_body()["csrf_token"]
    return client


def settings(admin, **value):
    changed = admin.put("/v1/settings/auth", {"value": value})
    assert changed.status == 200, changed.data()


# --- sessions --------------------------------------------------------------------------------


def test_your_sessions_say_where_and_when_and_which_one_is_this(app, admin, member):
    member(BOB, "analyst")
    flow.new_user(admin, MARI, "analyst")
    laptop = browser(app, MARI, "203.0.113.9", "ExampleBrowser/1.0")
    flow.tick(app, 60)
    phone = browser(app, MARI, "203.0.113.77", "ExamplePhone/2.0")

    listed = laptop.get("/v1/sessions").json_body()
    assert listed["total"] == 2                      # her own only: not bob's, not the admin's
    assert {item["user"] for item in listed["items"]} == {MARI}
    by_ip = {item["ip"]: item for item in listed["items"]}
    assert set(by_ip) == {"203.0.113.9", "203.0.113.77"}
    here, there = by_ip["203.0.113.9"], by_ip["203.0.113.77"]
    assert here["current"] is True and there["current"] is False
    assert here["user_agent"] == "ExampleBrowser/1.0" and there["user_agent"] == "ExamplePhone/2.0"
    assert here["via"] == "password"
    assert here["started_at"] == "2026-12-20T12:00:00.000000Z"
    assert there["started_at"] == "2026-12-20T12:01:00.000000Z"
    assert here["last_seen_at"] == "2026-12-20T12:01:00.000000Z"     # this very request
    assert here["expires_at"] == "2026-12-21T00:00:00.000000Z"       # twelve hours
    assert set(here) == {"id", "user_id", "user", "via", "ip", "user_agent", "started_at",
                         "last_seen_at", "expires_at", "current"}
    # nothing that could be used to sign in is listed
    for secret in (laptop.cookies["trailgrep_session"], phone.cookies["trailgrep_session"]):
        assert secret not in laptop.get("/v1/sessions").data().decode("utf-8")
    assert phone.get("/v1/sessions").json_body()["total"] == 2


def test_end_one_session_or_all_the_others(app, admin, member):
    flow.new_user(admin, MARI, "analyst")
    one, two, three = [browser(app, MARI, "203.0.113.%d" % last) for last in (1, 2, 3)]
    listed = one.get("/v1/sessions").json_body()["items"]
    target = [item["id"] for item in listed if item["ip"] == "203.0.113.2"][0]
    assert one.delete("/v1/sessions/%s" % target).status == 200
    assert two.get("/v1/me").status == 401
    assert one.get("/v1/me").status == 200 and three.get("/v1/me").status == 200

    again = browser(app, MARI, "203.0.113.4")
    # a cookie session needs the CSRF header here like anywhere else
    assert one.post("/v1/auth/sessions/revoke-others", csrf=False).status == 403
    refused = one.post("/v1/auth/sessions/revoke-others", {"all": True})
    assert refused.status == 400 and error_code(refused) == "unknown_field"
    assert error_message(refused) == \
        "all is not a field of this request; this request takes no fields."
    ended = one.post("/v1/auth/sessions/revoke-others")
    assert ended.status == 200 and ended.json_body() == {"revoked": 2}
    assert three.get("/v1/me").status == 401 and again.get("/v1/me").status == 401
    assert one.get("/v1/me").status == 200
    assert [item["current"] for item in one.get("/v1/sessions").json_body()["items"]] == [True]
    assert one.post("/v1/auth/sessions/revoke-others").json_body() == {"revoked": 0}
    reasons = [event["detail"].get("reason") for event in flow.audit_events(app)
               if event["action"] == "session.delete"]
    assert reasons.count("signed out everywhere else") == 2

    # an API key has no session of its own to keep
    key = one.post("/v1/api-keys", {"name": "script"}).json_body()["key"]
    by_key = Client(app, key=key).post("/v1/auth/sessions/revoke-others")
    assert by_key.status == 403 and "API key" in error_message(by_key)
    assert one.get("/v1/me").status == 200


def test_changing_your_password_ends_your_other_sessions(app, admin, member):
    flow.new_user(admin, MARI, "analyst")
    here, there = browser(app, MARI, "203.0.113.1"), browser(app, MARI, "203.0.113.2")
    wrong = here.post("/v1/auth/password", {"current_password": "not this one at all",
                                            "new_password": NEW})
    assert wrong.status == 401 and error_message(wrong) == "the current password is not right"
    assert there.get("/v1/me").status == 200                 # nothing ended, nothing changed
    extra = here.post("/v1/auth/password", {"current_password": PASSWORD,
                                            "new_password": NEW, "confirm": NEW})
    assert extra.status == 400 and error_code(extra) == "unknown_field"
    assert here.post("/v1/auth/password", {"current_password": PASSWORD, "new_password": NEW},
                     csrf=False).status == 403

    done = here.post("/v1/auth/password", {"current_password": PASSWORD, "new_password": NEW})
    assert done.status == 200 and done.json_body() == {"ok": True, "sessions_ended": 1}
    assert flow.header(done, "cache-control") == "no-store"
    assert there.get("/v1/me").status == 401 and here.get("/v1/me").status == 200
    assert Client(app).login(MARI, PASSWORD).status == 401
    assert Client(app).login(MARI, NEW).status == 200
    changes = [event for event in flow.audit_events(app)
               if event["action"] == "auth.password_change"]
    assert [event["outcome"] for event in changes] == ["failure", "success"]
    assert changes[1]["detail"]["sessions_ended"] == 1
    assert PASSWORD not in str(changes) and NEW not in str(changes)

    # a key cannot change the password of the person it belongs to
    key = here.post("/v1/api-keys", {"name": "script"}).json_body()["key"]
    by_key = Client(app, key=key).post("/v1/auth/password", {
        "current_password": NEW, "new_password": "seven other quiet lanterns"})
    assert by_key.status == 403
    assert Client(app).login(MARI, NEW).status == 200


def test_the_idle_and_the_absolute_timeout_are_settings(app, admin, member):
    flow.new_user(admin, MARI, "analyst")
    refused = admin.put("/v1/settings/auth", {"value": {"session_idle_seconds": 900,
                                                        "session_ttl_seconds": 300}})
    assert refused.status == 400                    # idle cannot be longer than the lifetime
    old = browser(app, MARI)                        # started under the defaults: 1 h idle
    settings(admin, session_idle_seconds=300, session_ttl_seconds=900)

    # a shorter idle limit applies to sessions that are already open
    flow.tick(app, 200)
    assert old.get("/v1/me").status == 200          # used within the limit: the clock restarts
    flow.tick(app, 200)
    assert old.get("/v1/me").status == 200
    flow.tick(app, 301)
    assert old.get("/v1/me").status == 401          # left alone for longer than 300 s
    assert old.get("/v1/me").status == 401          # and it stays ended

    # however busy a session is, it ends at its absolute lifetime
    busy = browser(app, MARI)
    shown = busy.get("/v1/sessions").json_body()["items"][0]
    assert shown["started_at"] == "2026-12-20T12:11:41.000000Z"
    assert shown["expires_at"] == "2026-12-20T12:26:41.000000Z"      # 900 s later
    for _ in range(4):
        flow.tick(app, 200)
        assert busy.get("/v1/me").status == 200
    flow.tick(app, 101)                             # 901 s after it started
    assert busy.get("/v1/me").status == 401
    # the administrator's own session ended the same way; the limits are for everyone
    assert admin.get("/v1/me").status == 401
    reasons = [event["detail"].get("reason") for event in flow.audit_events(app)
               if event["action"] == "session.delete"]
    assert "idle" in reasons and "expired" in reasons


def test_an_administrator_lists_and_ends_a_users_sessions(app, admin, member):
    bob = member(BOB, "analyst")
    mari_id = flow.new_user(admin, MARI, "analyst")
    one, two = browser(app, MARI, "203.0.113.1"), browser(app, MARI, "203.0.113.2")

    assert bob.get("/v1/users/%s/sessions" % mari_id).status == 403      # needs users:read
    assert bob.delete("/v1/users/%s/sessions" % mari_id).status == 403   # needs users:manage
    assert one.get("/v1/me").status == 200
    listed = admin.get("/v1/users/%s/sessions" % mari_id).json_body()
    assert sorted(item["ip"] for item in listed["items"]) == ["203.0.113.1", "203.0.113.2"]
    assert all(item["user"] == MARI and item["current"] is False for item in listed["items"])
    assert listed["mfa"]["enabled"] is False and listed["mfa"]["recovery_codes_left"] == 0
    assert admin.get("/v1/users/usr_nobody/sessions").status == 404

    assert admin.delete("/v1/users/%s/sessions" % mari_id, csrf=False).status == 403
    ended = admin.delete("/v1/users/%s/sessions" % mari_id)
    assert ended.status == 200 and ended.json_body() == {"revoked": 2, "user_id": mari_id}
    assert one.get("/v1/me").status == 401 and two.get("/v1/me").status == 401
    assert bob.get("/v1/me").status == 200                               # only hers
    assert admin.get("/v1/users/%s/sessions" % mari_id).json_body()["items"] == []
    events = [event for event in flow.audit_events(app) if event["action"] == "session.delete"]
    assert len(events) == 2
    assert all(event["actor"]["name"] == ADMIN for event in events)
    assert {event["detail"]["reason"] for event in events} == {"revoked by an administrator"}

    # on your own account the session you are using is kept
    other = browser(app, ADMIN, "203.0.113.3")
    mine = admin.delete("/v1/users/%s/sessions" % admin.user_id)
    assert mine.json_body()["revoked"] == 1
    assert admin.get("/v1/me").status == 200 and other.get("/v1/me").status == 401
    assert Client(app).login(MARI).status == 200                         # she can sign in again


def test_a_key_shows_when_and_from_where_it_was_last_used(app, admin, member):
    made = admin.post("/v1/api-keys", {"name": "ci"}).json_body()
    assert made["last_used_at"] is None and made["last_used_ip"] is None

    def shown():
        return admin.get("/v1/api-keys").json_body()["items"][0]

    flow.tick(app, 3600)
    assert Client(app, key=made["key"], ip="203.0.113.44").get("/v1/me").status == 200
    assert shown()["last_used_at"] == "2026-12-20T13:00:00.000000Z"
    assert shown()["last_used_ip"] == "203.0.113.44"
    # a moment later from the same place: not written again (at most once a minute)
    flow.tick(app, 20)
    Client(app, key=made["key"], ip="203.0.113.44").get("/v1/me")
    assert shown()["last_used_at"] == "2026-12-20T13:00:00.000000Z"
    # from somewhere else: written at once, so a stolen key shows up
    Client(app, key=made["key"], ip="198.51.100.200").get("/v1/me")
    assert shown()["last_used_ip"] == "198.51.100.200"
    assert shown()["last_used_at"] == "2026-12-20T13:00:20.000000Z"
    flow.tick(app, 61)
    Client(app, key=made["key"], ip="198.51.100.200").get("/v1/me")
    assert shown()["last_used_at"] == "2026-12-20T13:01:21.000000Z"
    # a key that is refused is not "used"
    assert Client(app, key=made["key"][:-1] + "x", ip="203.0.113.99").get("/v1/me").status == 401
    assert shown()["last_used_ip"] == "198.51.100.200"


# --- the password policy ---------------------------------------------------------------------

WEAK = [
    ("short", "password must be at least 12 characters long; this one has 5. Several "
              "unrelated words make a long password that is easy to remember"),
    ("Marigold-is-my-flower", "password must not contain the user name (marigold); choose "
                              "something unrelated to it"),
    ("MARIGOLD@example.com", "password must not be the user name; choose something "
                             "unrelated to it"),
    ("password1234", "this password is on the list of commonly used passwords, which are "
                     "the first ones an attacker tries; choose one that is not a well-known "
                     "word, name or keyboard pattern"),
    ("aaaaaaaaaaaaaaaa", "password must use at least four different characters"),
]


@pytest.mark.parametrize("password,message", WEAK)
def test_a_weak_password_is_refused_with_what_to_fix(app, admin, password, message):
    # when an administrator creates the account
    created = admin.post("/v1/users", {"username": MARI, "password": password,
                                       "roles": ["analyst"]})
    assert created.status == 400 and error_code(created) == "weak_password"
    assert error_message(created) == message
    assert admin.get("/v1/users").json_body()["total"] == 1            # nobody was created
    # when an administrator sets it
    ident = flow.new_user(admin, MARI, "analyst")
    reset = admin.patch("/v1/users/%s" % ident, {"password": password})
    assert reset.status == 400 and error_message(reset) == message
    # and when the person changes it
    mari = browser(app, MARI)
    changed = mari.post("/v1/auth/password", {"current_password": PASSWORD,
                                              "new_password": password})
    assert changed.status == 400 and error_code(changed) == "weak_password"
    assert error_message(changed) == message
    assert Client(app).login(MARI).status == 200                       # the old one still works
    assert password not in str(flow.audit_events(app))


def test_no_rule_asks_for_digits_capitals_or_symbols(app, admin):
    for index, password in enumerate(["nine quiet lanterns drift", "ninequietlanternsdrift",
                                      "NINEQUIETLANTERNSDRIFT", "714-203-998-551-640"]):
        made = admin.post("/v1/users", {"username": "user%d@example.com" % index,
                                        "password": password, "roles": ["analyst"]})
        assert made.status == 201, (password, made.data())


def test_the_policy_is_a_setting_and_the_sign_in_page_shows_it(app, admin, member):
    visitor = Client(app)
    assert visitor.get("/v1/auth/status").json_body()["password_policy"] == {
        "min_length": 12, "max_length": 1024, "reject_common": True, "reject_username": True,
        "composition_rules": False}

    settings(admin, password_min_length=20, password_reject_common=False,
             password_reject_username=False)
    assert visitor.get("/v1/auth/status").json_body()["password_policy"] == {
        "min_length": 20, "max_length": 1024, "reject_common": False,
        "reject_username": False, "composition_rules": False}
    short = admin.post("/v1/users", {"username": MARI, "password": "nine quiet lanterns",
                                     "roles": ["analyst"]})
    assert short.status == 400
    assert error_message(short).startswith("password must be at least 20 characters long; "
                                           "this one has 19.")
    # with the two checks off, only the length counts (the exact user name is never allowed)
    assert admin.post("/v1/users", {"username": MARI, "password": "marigold likes long words",
                                    "roles": ["analyst"]}).status == 201
    assert admin.post("/v1/users", {"username": BOB, "password": "passwordpasswordpassword",
                                    "roles": ["analyst"]}).status == 201
    same = admin.post("/v1/users", {"username": "a-very-long-user-name@example.com",
                                    "password": "a-very-long-user-name@example.com",
                                    "roles": ["analyst"]})
    assert same.status == 400 and "must not be the user name" in error_message(same)
    # accounts made before keep their passwords: the policy is checked on a new password
    assert Client(app).login(ADMIN).status == 200
    for bad in ({"password_min_length": 4}, {"password_min_length": "long"},
                {"password_reject_common": "no"}):
        assert admin.put("/v1/settings/auth", {"value": bad}).status == 400, bad
