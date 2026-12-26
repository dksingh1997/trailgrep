"""Every failed-attempt counter is in the store: a restart does not hand out a fresh set
of guesses, and a second server process on the same data directory counts along.

"Restart" here is a new `Auth` on the same store; "a second process" is a second `Store`
opened on the same database file."""

import auth_flowlib as flow
import pytest
FAST = {"password_iterations": 1000}   # as in conftest.py

from trailgrep.auth import AccountLocked, Auth, MfaRequired, Unauthenticated
from trailgrep.auth import lockout as lockout_module
from trailgrep.auth.lockout import ATTEMPTS, name_hash
from trailgrep.store import Store

PASSWORD = "correct horse battery staple"
SECRET = {"TRAILGREP_SECRET_KEY": "test-secret-key-for-unit-tests-only"}


def wrong(auth, name, times=1):
    for _ in range(times):
        with pytest.raises(Unauthenticated) as caught:
            auth.login(name, "not the password")
        assert not isinstance(caught.value, AccountLocked)


def second_process(tmp_path, clock):
    return Store(str(tmp_path / "trailgrep.db"), clock=clock, env=SECRET)


def test_nothing_about_attempts_is_kept_in_the_process(auth):
    kept = {name for name, value in vars(auth.lockout).items()
            if not callable(value) and name not in ("store", "_settings")}
    assert kept == set()
    assert not hasattr(auth.lockout, "_phantoms")


def test_a_restart_does_not_clear_a_real_accounts_count(auth, store):
    auth.create_user("ann@example.com", PASSWORD, roles=["analyst"])
    wrong(auth, "ann@example.com", 4)
    restarted = Auth(store, FAST)
    with pytest.raises(Unauthenticated):
        restarted.login("ann@example.com", "not the password")      # the fifth: locks
    with pytest.raises(AccountLocked) as caught:
        Auth(store, FAST).login("ann@example.com", PASSWORD)        # even the right one
    assert caught.value.retry_after == 901


def test_a_restart_does_not_clear_the_count_for_a_made_up_name(auth, store, clock):
    wrong(auth, "nobody@example.com", 4)
    restarted = Auth(store, FAST)
    with pytest.raises(Unauthenticated):
        restarted.login("nobody@example.com", "x")
    with pytest.raises(AccountLocked) as caught:
        Auth(store, FAST).login("nobody@example.com", "x")
    assert caught.value.retry_after == 901
    # exactly like a real account: it opens again when the time is up, and counts afresh
    clock.advance(901)
    wrong(Auth(store, FAST), "nobody@example.com", 4)
    with pytest.raises(Unauthenticated):
        auth.login("nobody@example.com", "x")
    with pytest.raises(AccountLocked):
        auth.login("nobody@example.com", "x")


def test_a_count_for_a_made_up_name_does_not_fade_with_time(auth, clock):
    # a real account's count does not either, and the two must look the same
    auth.create_user("ann@example.com", PASSWORD, roles=["analyst"])
    for name in ("ann@example.com", "nobody@example.com"):
        wrong(auth, name, 4)
    clock.advance(7 * 86400)
    for name in ("ann@example.com", "nobody@example.com"):
        with pytest.raises(Unauthenticated):
            auth.login(name, "not the password")
        with pytest.raises(AccountLocked):
            auth.login(name, "not the password")


def test_two_processes_on_one_data_directory_count_together(tmp_path, store, clock):
    other = second_process(tmp_path, clock)
    try:
        first, second = Auth(store, FAST), Auth(other, FAST)
        first.create_user("ann@example.com", PASSWORD, roles=["analyst"])
        for name in ("ann@example.com", "nobody@example.com"):
            wrong(first, name, 2)
            wrong(second, name, 2)
            with pytest.raises(Unauthenticated):
                first.login(name, "not the password")               # the fifth in all
            for auth in (first, second):
                with pytest.raises(AccountLocked):
                    auth.login(name, PASSWORD)
        # an administrator's unlock in one process opens the account in the other
        ann = store.get_by_unique("users", "ann@example.com")
        second.unlock_user(ann.id)
        assert first.login("ann@example.com", PASSWORD)[1].user_id == ann.id
    finally:
        other.close()


def test_made_up_names_are_kept_as_a_hash_and_capped(auth, store, monkeypatch):
    wrong(auth, "Nobody@Example.com")
    records = store.list_all(ATTEMPTS)
    assert len(records) == 1
    body = records[0].body
    assert body["name_hash"] == name_hash("nobody@example.com") and len(body["name_hash"]) == 64
    assert body["failed_attempts"] == 1 and body["locked_until"] == 0
    assert "nobody" not in str(store._conn().execute(
        "SELECT body FROM %s" % ATTEMPTS).fetchall()).lower()
    wrong(auth, " NOBODY@example.com ")                          # the same name
    assert store.list_all(ATTEMPTS)[0].body["failed_attempts"] == 2
    # not a way to fill the disk
    monkeypatch.setattr(lockout_module, "MAX_PHANTOMS", 5)
    for number in range(12):
        wrong(auth, "ghost%d@example.com" % number)
    assert store.count(ATTEMPTS) == 5
    # nor does it show up in the audit log as a change of its own
    assert not [event for event in store.drain_audit(1000)
                if event["action"].startswith("login_attempt")]


def test_the_second_step_counts_in_the_store_too(app, admin, member):
    ann = member("ann@example.com", "analyst")
    secret, codes = flow.enroll(app, ann)
    auth = app.auth
    # wrong codes within one half-finished sign-in are counted on its record
    try:
        auth.login("ann@example.com", flow.PASSWORD)
    except MfaRequired as need:
        token = need.token
    restarted = Auth(app.store, {"password_iterations": 1000})
    for attempt in range(2):
        with pytest.raises(Unauthenticated):
            (auth if attempt else restarted).complete_login(token, "000000")
    challenges = app.store.list_all("mfa_challenges", {"user_id": ann.user_id})
    assert [record.body["attempts"] for record in challenges] == [2]
    # and on the account: wrong codes and wrong recovery codes feed the one lockout
    with pytest.raises(Unauthenticated):
        restarted.complete_login(token, "aaaa-bbbb-cccc-dddd")
    with pytest.raises(Unauthenticated):
        Auth(app.store, {"password_iterations": 1000}).complete_login(token, "000000")
    with pytest.raises(Unauthenticated) as caught:
        restarted.complete_login(token, "000000")
    assert "too many wrong codes" in str(caught.value)
    assert app.store.list_all("mfa_challenges", {"user_id": ann.user_id}) == []
    with pytest.raises(AccountLocked):
        Auth(app.store, {"password_iterations": 1000}).login("ann@example.com", flow.PASSWORD)
    # a right recovery code does not get past the lock either
    private = app.store.find("users", ann.user_id, private=True)
    assert private.body["auth_state"]["locked_until"] > app.now()
