"""Password hashing, sign-in, lockout and the password policy."""

import hashlib
import inspect

import pytest
from auth_testlib import PASSWORD

from trailgrep.auth import (AccountLocked, Auth, Unauthenticated, WeakPassword, hash_password,
                         needs_rehash, verify_password)
from trailgrep.auth import config, passwords
from trailgrep.store import ValidationError


def test_hash_format_is_versioned_and_salted():
    first = hash_password(PASSWORD, iterations=1000)
    second = hash_password(PASSWORD, iterations=1000)
    algorithm, version, rounds, salt, digest = first.split("$")
    assert (algorithm, version, rounds) == ("pbkdf2_sha256", "v1", "1000")
    assert first != second  # a fresh salt for every hash
    assert PASSWORD not in first
    assert verify_password(PASSWORD, first) and verify_password(PASSWORD, second)


def test_default_is_at_least_600000_rounds_of_pbkdf2_sha256():
    assert passwords.DEFAULT_ITERATIONS >= 600000
    assert config.defaults()["password_iterations"] >= 600000
    encoded = hash_password(PASSWORD)
    _, _, rounds, salt, digest = encoded.split("$")
    assert int(rounds) >= 600000
    import base64
    expected = hashlib.pbkdf2_hmac("sha256", PASSWORD.encode(), base64.b64decode(salt),
                                   int(rounds), 32)
    assert base64.b64decode(digest) == expected
    assert verify_password(PASSWORD, encoded)
    assert not verify_password(PASSWORD + "x", encoded)


def test_verify_uses_a_constant_time_comparison():
    assert "hmac.compare_digest" in inspect.getsource(passwords.verify_password)


@pytest.mark.parametrize("stored", [
    "", None, 42, "plaintext", "pbkdf2_sha256$v1$1000$salt", "pbkdf2_sha256$v2$1000$AAAA$AAAA",
    "md5$v1$1000$AAAA$AAAA", "pbkdf2_sha256$v1$0$AAAA$" + "A" * 44,
    "pbkdf2_sha256$v1$-5$AAAA$" + "A" * 44, "pbkdf2_sha256$v1$99999999999$AAAA$" + "A" * 44,
    "pbkdf2_sha256$v1$1000$!!!$" + "A" * 44, "pbkdf2_sha256$v1$1000$AAAA$short",
])
def test_malformed_hashes_never_verify(stored):
    assert verify_password(PASSWORD, stored) is False
    assert needs_rehash(stored) is True


def test_bad_password_values_never_verify():
    encoded = hash_password(PASSWORD, iterations=1000)
    for bad in ("", None, 5, b"bytes", "x" * 2000):
        assert verify_password(bad, encoded) is False
    with pytest.raises(ValueError):
        hash_password("")
    with pytest.raises(ValueError):
        hash_password("x" * 2000)


def test_unicode_forms_of_one_password_match():
    encoded = hash_password("caf\u00e9-au-lait-please", iterations=1000)
    assert verify_password("cafe\u0301-au-lait-please", encoded)  # e + combining accent


def test_needs_rehash_when_rounds_were_raised():
    old = hash_password(PASSWORD, iterations=1000)
    assert needs_rehash(old, 600000) is True
    assert needs_rehash(old, 1000) is False
    assert needs_rehash(old, 500) is False


def test_password_policy(auth):
    for weak, reason in (("short", "at least 12"), ("aaaaaaaaaaaaaaaa", "different"),
                         ("alice@example.com", "user name")):
        with pytest.raises(WeakPassword, match=reason):
            auth.create_user("alice@example.com", weak)
    user = auth.create_user("alice@example.com", PASSWORD)
    with pytest.raises(WeakPassword):
        auth.set_password(user.id, "tiny")
    assert "password_hash" not in user.body


def test_login_success_returns_a_session_and_principal(auth, store):
    user = auth.create_user("alice@example.com", PASSWORD, roles=["analyst"])
    token, principal = auth.login("ALICE@example.com", PASSWORD, ip="198.51.100.7",
                                  user_agent="pytest")
    assert token.startswith("pls_")
    assert (principal.user_id, principal.kind, principal.via) == (user.id, "user", "password")
    assert auth.authenticate(session_token=token).user_id == user.id
    events = store.drain_audit()
    login = [event for event in events if event["action"] == "auth.login"][-1]
    assert login["outcome"] == "success" and login["actor"]["ip"] == "198.51.100.7"
    assert PASSWORD not in str(events) and token not in str(events)
    assert store.get("users", user.id).body["last_login_at"].startswith("2026-12-20")


def test_every_failed_login_looks_the_same(auth, store):
    auth.create_user("alice@example.com", PASSWORD)
    auth.create_user("sso-only@example.com")           # no password
    disabled = auth.create_user("gone@example.com", PASSWORD)
    auth.disable_user(disabled.id)
    messages = set()
    for username, password in (("alice@example.com", "wrong password here"),
                               ("nobody@example.com", PASSWORD),
                               ("sso-only@example.com", PASSWORD),
                               ("gone@example.com", PASSWORD),
                               (None, PASSWORD), ("alice@example.com", None),
                               ("alice@example.com", "")):
        with pytest.raises(Unauthenticated) as caught:
            auth.login(username, password)
        assert type(caught.value) is Unauthenticated and caught.value.status == 401
        messages.add(caught.value.message)
    assert messages == {"invalid user name or password"}
    reasons = [event["detail"]["reason"] for event in store.drain_audit()
               if event["action"] == "auth.login" and event["outcome"] == "failure"]
    assert reasons[:4] == ["wrong password", "unknown user", "user has no password",
                           "user is disabled"]


def test_unknown_user_costs_one_hash_too(auth, monkeypatch):
    calls = []
    real = passwords.verify_password
    monkeypatch.setattr(passwords, "verify_password",
                        lambda *args: calls.append(1) or real(*args))
    with pytest.raises(Unauthenticated):
        auth.login("nobody@example.com", PASSWORD)
    assert calls == [1]  # burn() verified against a dummy hash


def test_lockout_after_repeated_failures_and_release(auth, store, clock):
    user = auth.create_user("alice@example.com", PASSWORD)
    for _ in range(4):
        with pytest.raises(Unauthenticated):
            auth.login("alice@example.com", "wrong password here")
    assert auth.login("alice@example.com", PASSWORD)  # four failures are still fine
    for _ in range(5):
        with pytest.raises(Unauthenticated) as caught:
            auth.login("alice@example.com", "wrong password here")
        assert not isinstance(caught.value, AccountLocked)
    # Locked: even the right password is refused, with a retry hint.
    with pytest.raises(AccountLocked) as locked:
        auth.login("alice@example.com", PASSWORD)
    assert locked.value.status == 429 and 890 <= locked.value.retry_after <= 901
    clock.advance(899)
    with pytest.raises(AccountLocked):
        auth.login("alice@example.com", PASSWORD)
    clock.advance(2)
    assert auth.login("alice@example.com", PASSWORD)
    actions = [event["action"] for event in store.drain_audit()]
    assert "auth.lockout" in actions
    assert "auth_state" not in store.get("users", user.id).body  # private bookkeeping


def test_success_resets_the_failure_count(auth):
    auth.create_user("alice@example.com", PASSWORD)
    for _ in range(3):
        for _ in range(4):
            with pytest.raises(Unauthenticated):
                auth.login("alice@example.com", "wrong password here")
        auth.login("alice@example.com", PASSWORD)


def test_admin_can_unlock(auth, store):
    user = auth.create_user("alice@example.com", PASSWORD)
    for _ in range(5):
        with pytest.raises(Unauthenticated):
            auth.login("alice@example.com", "wrong password here")
    with pytest.raises(AccountLocked):
        auth.login("alice@example.com", PASSWORD)
    auth.unlock_user(user.id, actor="usr_admin")
    assert auth.login("alice@example.com", PASSWORD)


def test_lockout_settings_come_from_the_store(auth, store):
    store.set_setting("auth", {"lockout_threshold": 2, "lockout_seconds": 60})
    auth.create_user("alice@example.com", PASSWORD)
    for _ in range(2):
        with pytest.raises(Unauthenticated):
            auth.login("alice@example.com", "wrong password here")
    with pytest.raises(AccountLocked) as locked:
        auth.login("alice@example.com", PASSWORD)
    assert locked.value.retry_after <= 61


@pytest.mark.parametrize("value", [
    {"password_iterations": 1000}, {"password_iterations": 599999},
    {"password_min_length": 4}, {"lockout_threshold": 0}, {"lockout_threshold": "5"},
    {"session_ttl_seconds": 10}, {"session_idle_seconds": 999999999},
    {"session_ttl_seconds": 600, "session_idle_seconds": 3600},
    {"self_service_keys": "yes"}, {"no_such_setting": 1}, "not an object",
])
def test_weak_or_malformed_auth_settings_are_refused(store, value):
    with pytest.raises(ValidationError):
        store.set_setting("auth", value)
    assert store.get_setting("auth") is None


def test_old_hash_is_upgraded_on_sign_in(store):
    weak = Auth(store, {"password_iterations": 1000})
    user = weak.create_user("alice@example.com", PASSWORD)
    stronger = Auth(store, {"password_iterations": 2000})
    stronger.login("alice@example.com", PASSWORD)
    stored = store.get("users", user.id, private=True).body["password_hash"]
    assert stored.split("$")[2] == "2000" and verify_password(PASSWORD, stored)


def test_changing_the_password_ends_other_sessions(auth):
    user = auth.create_user("alice@example.com", PASSWORD)
    first, _ = auth.login("alice@example.com", PASSWORD)
    second, keep = auth.login("alice@example.com", PASSWORD)
    auth.set_password(user.id, "a brand new passphrase", keep_session=keep.session_id)
    with pytest.raises(Unauthenticated):
        auth.authenticate(session_token=first)
    assert auth.authenticate(session_token=second).user_id == user.id
    with pytest.raises(Unauthenticated):
        auth.login("alice@example.com", PASSWORD)
    assert auth.login("alice@example.com", "a brand new passphrase")


def test_password_sign_in_can_be_turned_off(auth, store):
    auth.create_user("alice@example.com", PASSWORD)
    store.set_setting("auth", {"password_login": False})
    with pytest.raises(Unauthenticated):
        auth.login("alice@example.com", PASSWORD)
