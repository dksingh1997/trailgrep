"""A sign-in is checked first and acted on afterwards. What happens to the account in
between must count: a new password, a lockout that began, an account that was disabled.

Every test stops one request at a chosen place (an event inside the password check, a
barrier that lets several requests read the account before any of them is counted, a
second store on the same database file) and lets the other change run entirely inside
that gap. Nothing sleeps, and nothing depends on which thread is faster."""

import threading

import auth_flowlib as flow
import pytest
from auth_flowlib import PASSWORD, Client, error_code

import trailgrep.auth.service as auth_service
from trailgrep.auth import AccountLocked, Auth, Unauthenticated
from trailgrep.auth.lockout import ATTEMPTS, name_hash
from trailgrep.store import BusyError, Store, ValidationError

NEW_PASSWORD = "copper-Lantern-quay-41"
OTHER_PASSWORD = "velvet-Harbour-moth-63"
WAIT = 30
FAST = {"password_iterations": 1000}   # as in conftest.py


def hold_after_the_check(monkeypatch, name):
    """Stop the thread called `name` at the moment its password was checked. Returns
    (checked, go): `checked` is set when it stands there, `go.set()` lets it go on."""
    real = auth_service.verify_password
    checked, go = threading.Event(), threading.Event()

    def verify(password, encoded):
        right = real(password, encoded)
        if threading.current_thread().name == name:
            checked.set()
            assert go.wait(WAIT)
        return right

    monkeypatch.setattr(auth_service, "verify_password", verify)
    return checked, go


def start(name, call):
    """Run `call` on a thread called `name`. Returns (thread, answers); the answer is
    under `result`, or what it raised under `error`."""
    answers = {}

    def run():
        try:
            answers["result"] = call()
        except Exception as err:  # noqa: BLE001 - the test looks at what it was
            answers["error"] = err

    thread = threading.Thread(name=name, target=run)
    thread.start()
    return thread, answers


def finish(thread):
    thread.join(WAIT)
    assert not thread.is_alive()


def sessions_of(app, user_id):
    return app.store.list_all("sessions", {"user_id": user_id})


def lock_of(app, user_id):
    state = app.store.get("users", user_id, private=True).body.get("auth_state") or {}
    return float(state.get("locked_until") or 0)


def lock_with_wrong_passwords(app, username, times=5):
    for number in range(times):
        wrong = Client(app, ip="203.0.113.%d" % (40 + number)).login(username, "not-it-%d" % number)
        assert wrong.status == 401, wrong.data()


# --- a new password ------------------------------------------------------------------------


@pytest.mark.parametrize("who_changes", ["the user", "an administrator"])
def test_a_sign_in_with_the_old_password_does_not_outlive_the_password_change(
        app, admin, member, monkeypatch, who_changes):
    """Ann changes her password because someone else knows it. That someone is signing
    in at that moment: the old password was checked, the session is not started yet."""
    ann = member("ann@example.com", "analyst")
    checked, go = hold_after_the_check(monkeypatch, "thief")
    thief = Client(app, ip="203.0.113.9")
    thread, answers = start("thief", lambda: thief.login("ann@example.com"))
    assert checked.wait(WAIT)

    if who_changes == "the user":
        changed = ann.post("/v1/auth/password", {"current_password": PASSWORD,
                                                 "new_password": NEW_PASSWORD})
        assert changed.status == 200, changed.data()
        assert changed.json_body()["sessions_ended"] == 0     # the thief had none yet
    else:
        changed = admin.patch("/v1/users/%s" % ann.user_id, {"password": NEW_PASSWORD})
        assert changed.status == 200, changed.data()
    go.set()
    finish(thread)

    assert answers["result"].status == 401, answers["result"].data()
    assert thief.get("/v1/me").status == 401
    kept = 1 if who_changes == "the user" else 0              # her own, or none at all
    assert len(sessions_of(app, ann.user_id)) == kept
    # it was a wrong password by the time it was acted on, and is counted as one
    state = app.store.get("users", ann.user_id, private=True).body["auth_state"]
    assert state["failed_attempts"] == 1
    assert Client(app, ip="203.0.113.10").login("ann@example.com").status == 401
    assert Client(app, ip="203.0.113.11").login("ann@example.com", NEW_PASSWORD).status == 200


def test_a_half_finished_sign_in_with_the_old_password_does_not_start_after_the_change(
        app, admin, member, monkeypatch):
    """With two-step sign-in the password step ends in a half-session. One that was
    checked against the old password must not begin after the change either."""
    ann = member("ann@example.com", "analyst")
    flow.enroll(app, ann)
    checked, go = hold_after_the_check(monkeypatch, "thief")
    thief = Client(app, ip="203.0.113.9")
    thread, answers = start("thief", lambda: thief.login("ann@example.com"))
    assert checked.wait(WAIT)

    changed = ann.post("/v1/auth/password", {"current_password": PASSWORD,
                                             "new_password": NEW_PASSWORD})
    assert changed.status == 200, changed.data()
    go.set()
    finish(thread)

    assert answers["result"].status == 401, answers["result"].data()
    assert app.store.list_all("mfa_challenges", {"user_id": ann.user_id}) == []
    assert "plm" not in "".join(thief.cookies.values())


def test_a_change_checked_against_the_old_password_does_not_replace_the_new_one(
        app, admin, member, monkeypatch):
    """Someone who knows Ann's password and is signed in as her sends a password change
    of their own while Ann changes it. Theirs was checked against the old password; it
    must not be the one that stays."""
    ann = member("ann@example.com", "analyst")
    thief = Client(app, ip="203.0.113.9")
    assert thief.login("ann@example.com").status == 200
    checked, go = hold_after_the_check(monkeypatch, "thief")
    thread, answers = start("thief", lambda: thief.post(
        "/v1/auth/password", {"current_password": PASSWORD, "new_password": OTHER_PASSWORD}))
    assert checked.wait(WAIT)

    changed = ann.post("/v1/auth/password", {"current_password": PASSWORD,
                                             "new_password": NEW_PASSWORD})
    assert changed.status == 200 and changed.json_body()["sessions_ended"] == 1
    go.set()
    finish(thread)

    assert answers["result"].status == 401, answers["result"].data()
    assert ann.get("/v1/me").status == 200                    # her session stayed
    assert Client(app, ip="203.0.113.10").login("ann@example.com", OTHER_PASSWORD).status == 401
    assert Client(app, ip="203.0.113.11").login("ann@example.com", NEW_PASSWORD).status == 200


def test_a_sign_in_does_not_put_an_older_password_back(auth, store, monkeypatch):
    """A sign-in writes the password hash again when the rounds were raised since it
    was made. It must not write the hash of a password that was replaced meanwhile."""
    ann = auth.create_user("ann@example.com", PASSWORD, roles=["analyst"])
    more_rounds = Auth(store, {"password_iterations": 2000})   # the setting was raised
    checked, go = hold_after_the_check(monkeypatch, "thief")
    thread, answers = start("thief", lambda: more_rounds.login("ann@example.com", PASSWORD))
    assert checked.wait(WAIT)

    auth.set_password(ann.id, NEW_PASSWORD)
    go.set()
    finish(thread)

    assert isinstance(answers.get("error"), Unauthenticated), answers
    assert store.list_all("sessions", {"user_id": ann.id}) == []
    with pytest.raises(Unauthenticated):
        auth.login("ann@example.com", PASSWORD)
    assert auth.login("ann@example.com", NEW_PASSWORD)[1].user_id == ann.id


def test_two_sign_ins_at_once_both_succeed_while_the_hash_is_written_again(
        auth, store, monkeypatch):
    """The other side of the check above: the hash changed under a sign-in because
    another sign-in with the same password wrote it again. That is not a new password."""
    ann = auth.create_user("ann@example.com", PASSWORD, roles=["analyst"])
    more_rounds = Auth(store, {"password_iterations": 2000})
    before = store.get("users", ann.id, private=True).body["password_hash"]
    checked, go = hold_after_the_check(monkeypatch, "first")
    thread, answers = start("first", lambda: more_rounds.login("ann@example.com", PASSWORD))
    assert checked.wait(WAIT)

    assert more_rounds.login("ann@example.com", PASSWORD)[1].user_id == ann.id
    assert store.get("users", ann.id, private=True).body["password_hash"] != before
    go.set()
    finish(thread)

    assert "error" not in answers, answers
    assert answers["result"][1].user_id == ann.id
    assert len(store.list_all("sessions", {"user_id": ann.id})) == 2
    assert not (store.get("users", ann.id, private=True).body.get("auth_state") or {})


# --- a lockout that began meanwhile ----------------------------------------------------------


def six_at_once(app, monkeypatch, username, last_password, hook="verify_password"):
    """Five wrong passwords and a sixth sign-in, all sent together: every one of them
    has read the account before any of them is counted, and the five are counted
    first. `hook` is where a sign-in spends its time: the password check, or for a name
    without an account the work done in its place. Returns the answer of the sixth and
    the answers of the five."""
    real = getattr(auth_service, hook)
    arrived = threading.Barrier(6)
    locked = threading.Event()

    def check(*args, **kwargs):
        arrived.wait(WAIT)                   # all six have read the account, unlocked
        if threading.current_thread().name == "sixth":
            assert locked.wait(WAIT)         # the five wrong ones were counted first
        return real(*args, **kwargs)

    monkeypatch.setattr(auth_service, hook, check)
    answers = {}

    def guess(name, password, ip):
        answers[name] = Client(app, ip=ip).login(username, password)

    wrong = [threading.Thread(name="wrong-%d" % number, target=guess,
                              args=("wrong-%d" % number, "not-the-password-%d" % number,
                                    "203.0.113.%d" % (20 + number)))
             for number in range(5)]
    sixth = threading.Thread(name="sixth", target=guess,
                             args=("sixth", last_password, "203.0.113.30"))
    for thread in wrong + [sixth]:
        thread.start()
    for thread in wrong:
        finish(thread)
    locked.set()
    finish(sixth)
    monkeypatch.setattr(auth_service, hook, real)
    return answers["sixth"], [answers["wrong-%d" % number] for number in range(5)]


def test_no_sign_in_is_accepted_while_the_lockout_lasts(app, admin, member, monkeypatch):
    """Six sign-ins arrive together: five wrong passwords (the threshold is 5) and one
    more guess, which happens to be right. The five lock the account; the sixth, which
    read the account before that, is answered like any sign-in during a lockout."""
    ann = member("ann@example.com", "analyst")
    assert app.auth.settings()["lockout_threshold"] == 5
    sixth, wrong = six_at_once(app, monkeypatch, "ann@example.com", PASSWORD)

    assert [answer.status for answer in wrong] == [401] * 5
    assert sixth.status == 429 and error_code(sixth) == "account_locked", sixth.data()
    assert lock_of(app, ann.user_id) > app.now()               # and the lockout is kept
    assert len(sessions_of(app, ann.user_id)) == 1             # the one she had before


@pytest.mark.parametrize("username", ["ann@example.com", "nobody@example.com"])
def test_a_wrong_password_that_arrives_late_does_not_lift_the_lockout(
        app, admin, member, monkeypatch, username):
    """Six wrong passwords together. The sixth is counted after the lockout began: it
    must not start a new count, which would drop the lockout, and it is answered 429
    like the next one. A name that belongs to nobody behaves the same."""
    ann = member("ann@example.com", "analyst")
    real = username == "ann@example.com"
    sixth, wrong = six_at_once(app, monkeypatch, username, "not-the-password-6",
                               "verify_password" if real else "burn")

    assert [answer.status for answer in wrong] == [401] * 5
    assert sixth.status == 429 and error_code(sixth) == "account_locked", sixth.data()
    if real:
        assert lock_of(app, ann.user_id) > app.now()
    else:
        kept = app.store.get_by_unique(ATTEMPTS, name_hash(username))
        assert kept.body["locked_until"] > app.now()
    after = Client(app, ip="203.0.113.31").login(username, PASSWORD)
    assert after.status == 429 and error_code(after) == "account_locked"


@pytest.mark.parametrize("what", ["a new password", "setting up the second step"])
def test_the_current_password_is_not_accepted_while_the_lockout_lasts(
        app, admin, member, monkeypatch, what):
    """The same for the password asked again from a session, before a change of the
    password or the set-up of an authenticator: a current password that was checked
    before the lockout began is refused, and nothing clears the lockout."""
    ann = member("ann@example.com", "analyst")
    checked, go = hold_after_the_check(monkeypatch, "late")
    if what == "a new password":
        send = lambda: ann.post("/v1/auth/password", {  # noqa: E731
            "current_password": PASSWORD, "new_password": NEW_PASSWORD})
    else:
        send = lambda: ann.post("/v1/auth/mfa/enroll", {"password": PASSWORD})  # noqa: E731
    thread, answers = start("late", send)
    assert checked.wait(WAIT)

    lock_with_wrong_passwords(app, "ann@example.com")
    assert lock_of(app, ann.user_id) > app.now()
    go.set()
    finish(thread)

    assert answers["result"].status == 429, answers["result"].data()
    assert error_code(answers["result"]) == "account_locked"
    assert lock_of(app, ann.user_id) > app.now()
    assert app.auth.mfa.status(ann.user_id)["pending"] is False
    app.clock.advance(901)                                     # the lockout ran out
    assert Client(app).login("ann@example.com", NEW_PASSWORD).status == 401
    assert Client(app).login("ann@example.com", PASSWORD).status == 200


def test_a_right_code_is_not_accepted_while_the_lockout_lasts(app, admin, member, monkeypatch):
    """The second step: the code is right, and the account locked between the look at
    the lockout and the look at the code."""
    ann = member("ann@example.com", "analyst")
    secret, _ = flow.enroll(app, ann)
    browser, half = flow.half_sign_in(app, "ann@example.com")
    assert half.status == 403
    real = app.auth.mfa._match
    reached, go = threading.Event(), threading.Event()

    def match(user_id, code):
        if threading.current_thread().name == "late":
            reached.set()
            assert go.wait(WAIT)
        return real(user_id, code)

    monkeypatch.setattr(app.auth.mfa, "_match", match)
    thread, answers = start("late", lambda: browser.post(
        "/v1/auth/mfa/verify", {"code": flow.code(app, secret)}))
    assert reached.wait(WAIT)

    lock_with_wrong_passwords(app, "ann@example.com")
    assert lock_of(app, ann.user_id) > app.now()
    go.set()
    finish(thread)

    assert answers["result"].status == 429, answers["result"].data()
    assert lock_of(app, ann.user_id) > app.now()
    assert len(sessions_of(app, ann.user_id)) == 1             # the one she enrolled from


# --- an account that was disabled meanwhile --------------------------------------------------


def test_a_sign_in_of_an_account_disabled_meanwhile_gets_no_session(
        app, admin, member, monkeypatch):
    ann = member("ann@example.com", "analyst")
    checked, go = hold_after_the_check(monkeypatch, "late")
    late = Client(app, ip="203.0.113.9")
    thread, answers = start("late", lambda: late.login("ann@example.com"))
    assert checked.wait(WAIT)

    assert admin.patch("/v1/users/%s" % ann.user_id, {"active": False}).status == 200
    go.set()
    finish(thread)

    assert answers["result"].status == 401, answers["result"].data()
    assert sessions_of(app, ann.user_id) == []
    assert admin.patch("/v1/users/%s" % ann.user_id, {"active": True}).status == 200
    assert late.get("/v1/me").status == 401


@pytest.mark.parametrize("what", ["a session", "a key"])
def test_another_process_cannot_disable_the_account_between_the_look_and_the_write(
        tmp_path, auth, store, clock, monkeypatch, what):
    """The last step: the account was read again and the session, or the key, is about
    to be written. Another server process on the same data directory disables the
    account right there. It has to wait its turn (here it does not wait: it is told the
    store is busy and has changed nothing), so there is never a session or a key of an
    account that was disabled before it was written."""
    ann = auth.create_user("ann@example.com", PASSWORD, roles=["analyst"])
    other_store = Store(str(tmp_path / "trailgrep.db"), clock=clock, busy_timeout=0,
                        env={"TRAILGREP_SECRET_KEY": "test-secret-key-for-unit-tests-only"})
    other = Auth(other_store, FAST)
    kind = "sessions" if what == "a session" else "api_keys"
    real = store.create
    seen = {}

    def create(wanted, body, *args, **kwargs):
        if wanted == kind and "disable" not in seen:
            try:
                other.disable_user(ann.id)
                seen["disable"] = "done"
            except BusyError:
                seen["disable"] = "busy"
        return real(wanted, body, *args, **kwargs)

    monkeypatch.setattr(store, "create", create)
    try:
        if what == "a session":
            auth.sessions.create(ann.id)
        else:
            auth.keys.create(ann.id, "laptop")
        made = True
    except (Unauthenticated, ValidationError):
        made = False
    finally:
        other_store.close()

    stored = store.list_all(kind, {"user_id": ann.id})
    active = store.get("users", ann.id).body["active"]
    assert (seen["disable"], made, len(stored), active) == ("busy", True, 1, True), (
        "%s was written for an account that another process disabled between the look "
        "at the account and the write: %r" % (what, (seen, made, len(stored), active)))


def test_what_a_refused_sign_in_leaves_in_the_audit_log(app, admin, member, monkeypatch):
    """A sign-in that met a lockout which began while it was checked is recorded as a
    failed sign-in with that reason, and not as a success."""
    member("ann@example.com", "analyst")
    sixth, _ = six_at_once(app, monkeypatch, "ann@example.com", PASSWORD)
    assert sixth.status == 429
    events = [event for event in flow.audit_events(app) if event["action"] == "auth.login"
              and event["actor"].get("ip") == "203.0.113.30"]
    assert [(event["outcome"], event["detail"]["reason"]) for event in events] \
        == [("failure", "locked")]
    with pytest.raises(AccountLocked):
        app.auth.login("ann@example.com", PASSWORD)
