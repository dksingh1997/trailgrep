"""Sessions and API keys: format, hashed storage, expiry, revocation, last use."""

import hashlib
import json
import re
import sqlite3

import pytest
from auth_testlib import PASSWORD

from trailgrep.auth import AuthError, Unauthenticated
from trailgrep.auth.sessions import TOUCH_INTERVAL
from trailgrep.store import ValidationError


@pytest.fixture
def alice(auth):
    return auth.create_user("alice@example.com", PASSWORD, roles=["analyst", "reader"])


def _database_text(store):
    conn = sqlite3.connect(store.path)
    try:
        return json.dumps([conn.execute("SELECT * FROM %s" % table).fetchall()
                           for table in ("sessions", "api_keys", "audit_outbox", "users")])
    finally:
        conn.close()


# --- sessions ----------------------------------------------------------------------------

def test_session_token_is_256_random_bits_and_stored_only_as_a_hash(auth, store, alice):
    token, record = auth.sessions.create(alice.id, ip="198.51.100.7", user_agent="pytest")
    other, _ = auth.sessions.create(alice.id)
    assert re.match(r"^pls_[A-Za-z0-9_-]{43}$", token) and token != other  # 32 bytes, base64url
    assert "token_hash" not in record.body
    stored = store.get("sessions", record.id, private=True).body
    assert stored["token_hash"] == hashlib.sha256(token.encode()).hexdigest()
    assert token not in _database_text(store)
    assert token[4:] not in _database_text(store)


def test_session_authenticates_until_it_expires(auth, alice, clock):
    token, record = auth.sessions.create(alice.id)
    principal = auth.authenticate(session_token=token)
    assert (principal.user_id, principal.session_id, principal.username) == (
        alice.id, record.id, "alice@example.com")
    for _ in range(14):  # stay active, one request every 55 minutes, past 12 hours
        clock.advance(55 * 60)
        if clock.now < record.body["expires_at"]:
            auth.authenticate(session_token=token)
    with pytest.raises(Unauthenticated):
        auth.authenticate(session_token=token)  # absolute lifetime reached
    assert auth.store.find("sessions", record.id) is None


def test_session_idle_timeout(auth, alice, clock):
    token, _ = auth.sessions.create(alice.id)
    clock.advance(3600 - 1)
    auth.authenticate(session_token=token)  # still inside the idle limit; refreshes it
    clock.advance(3600 + TOUCH_INTERVAL + 1)
    with pytest.raises(Unauthenticated):
        auth.authenticate(session_token=token)


def test_session_lifetimes_come_from_settings(auth, store, alice, clock):
    store.set_setting("auth", {"session_ttl_seconds": 600, "session_idle_seconds": 120})
    token, record = auth.sessions.create(alice.id)
    assert record.body["expires_at"] == clock.now + 600
    clock.advance(121)
    with pytest.raises(Unauthenticated):
        auth.authenticate(session_token=token)


def test_revocation(auth, alice):
    first, record = auth.sessions.create(alice.id)
    second, _ = auth.sessions.create(alice.id)
    third, kept = auth.sessions.create(alice.id)
    assert auth.sessions.revoke(record.id, actor="usr_admin") is True
    assert auth.sessions.revoke(record.id) is False
    with pytest.raises(Unauthenticated):
        auth.authenticate(session_token=first)
    assert auth.sessions.revoke_all(alice.id, keep=kept.id) == 1
    with pytest.raises(Unauthenticated):
        auth.authenticate(session_token=second)
    assert auth.authenticate(session_token=third)
    assert auth.logout(third) is True and auth.logout(third) is False
    with pytest.raises(Unauthenticated):
        auth.authenticate(session_token=third)


@pytest.mark.parametrize("token", [
    None, "", "pls_", "pls_" + "A" * 42, "pls_" + "A" * 44, "tgk_" + "0" * 32,
    "pls_" + "A" * 43, "' OR 1=1 --", "pls_" + "!" * 43, 12345,
])
def test_unknown_and_malformed_session_tokens_are_refused(auth, alice, token):
    auth.sessions.create(alice.id)
    with pytest.raises(Unauthenticated):
        auth.sessions.authenticate(token)
    assert auth.logout(token) is False


def test_knowing_the_stored_hash_does_not_sign_you_in(auth, store, alice):
    _, record = auth.sessions.create(alice.id)
    stored_hash = store.get("sessions", record.id, private=True).body["token_hash"]
    for guess in (stored_hash, "pls_" + stored_hash[:43]):
        with pytest.raises(Unauthenticated):
            auth.authenticate(session_token=guess)


def test_disabled_or_deleted_user_loses_the_session(auth, alice):
    token, _ = auth.sessions.create(alice.id)
    other = auth.create_user("bob@example.com", PASSWORD)
    bob_token, _ = auth.sessions.create(other.id)
    auth.disable_user(alice.id)
    with pytest.raises(Unauthenticated):
        auth.authenticate(session_token=token)
    auth.enable_user(alice.id)
    with pytest.raises(Unauthenticated):  # enabling does not bring old sessions back
        auth.authenticate(session_token=token)
    auth.delete_user(other.id)
    with pytest.raises(Unauthenticated):
        auth.authenticate(session_token=bob_token)


def test_purge_removes_dead_sessions(auth, store, alice, clock):
    auth.sessions.create(alice.id)
    auth.sessions.create(alice.id)
    clock.advance(13 * 3600)
    live, _ = auth.sessions.create(alice.id)
    assert auth.sessions.purge() == 2
    assert store.count("sessions") == 1 and auth.authenticate(session_token=live)


def test_last_seen_is_written_at_most_every_few_seconds(auth, store, alice, clock):
    token, record = auth.sessions.create(alice.id)
    clock.advance(TOUCH_INTERVAL - 1)
    auth.authenticate(session_token=token)
    assert store.get("sessions", record.id).body["last_seen_at"] == record.body["last_seen_at"]
    clock.advance(2)
    auth.authenticate(session_token=token)
    after = store.get("sessions", record.id)
    assert after.body["last_seen_at"] == clock.now and after.version == 1


# --- API keys ------------------------------------------------------------------------------

def test_key_format_hash_and_prefix(auth, store, alice):
    key, record = auth.keys.create(alice.id, "notebook")
    assert re.match(r"^tgk_[0-9a-f]{32}$", key)
    assert record.body["prefix"] == key[:8] and "key_hash" not in record.body
    stored = store.get("api_keys", record.id, private=True).body
    assert stored["key_hash"] == hashlib.sha256(key.encode()).hexdigest()
    text = _database_text(store)
    assert key not in text and key[8:] not in text
    assert record.body["roles"] == ["analyst", "reader"]  # all of the owner's roles


def test_key_authenticates_through_the_bearer_header(auth, alice):
    key, record = auth.keys.create(alice.id, "notebook")
    for header in ("Bearer " + key, "bearer " + key, "  Bearer   " + key + " "):
        principal = auth.authenticate(authorization=header, ip="203.0.113.5")
        assert (principal.kind, principal.key_id, principal.user_id) == (
            "api_key", record.id, alice.id)
    for header in ("Basic " + key, key, "Bearer", "Bearer "):
        with pytest.raises(Unauthenticated):
            auth.authenticate(authorization=header)
    with pytest.raises(Unauthenticated):
        auth.authenticate()


@pytest.mark.parametrize("key", [
    None, "", "tgk_", "tgk_" + "0" * 31, "tgk_" + "0" * 33, "tgk_" + "G" * 32,
    "PLK_" + "0" * 32, "tgk_" + "A" * 32, "sk_" + "0" * 32, "tgk_" + "0" * 32,
])
def test_unknown_and_malformed_keys_are_refused_with_one_message(auth, store, alice, key):
    auth.keys.create(alice.id, "real")
    with pytest.raises(Unauthenticated) as caught:
        auth.keys.authenticate(key, ip="203.0.113.5")
    assert caught.value.message == "invalid or expired API key"
    failure = store.drain_audit()[-1]
    assert (failure["action"], failure["outcome"]) == ("auth.api_key", "failure")
    assert failure["actor"]["ip"] == "203.0.113.5"
    if isinstance(key, str) and len(key) > 8:
        assert key not in json.dumps(failure)  # only the display prefix is logged


def test_expired_key_is_refused(auth, alice, clock):
    key, record = auth.keys.create(alice.id, "short-lived", expires_in_days=1)
    assert record.body["expires_at"] == "2026-12-21T12:00:00.000000Z"
    clock.advance(86400 - 1)
    assert auth.keys.authenticate(key)
    clock.advance(1)
    with pytest.raises(Unauthenticated):
        auth.keys.authenticate(key)
    with pytest.raises(ValidationError):
        auth.keys.create(alice.id, "past", expires_at="2020-01-01T00:00:00Z")
    with pytest.raises(ValidationError):
        auth.keys.create(alice.id, "zero", expires_in_days=0)


def test_expiry_accepts_a_time_and_respects_the_configured_maximum(auth, store, alice, clock):
    _, record = auth.keys.create(alice.id, "dated", expires_at="2027-01-01T00:00:00Z")
    assert record.body["expires_at"] == "2027-01-01T00:00:00.000000Z"
    store.set_setting("auth", {"api_key_max_days": 30})
    _, capped = auth.keys.create(alice.id, "default")
    assert capped.body["expires_at"] == "2027-01-19T12:00:00.000000Z"
    with pytest.raises(ValidationError, match="at most 30 days"):
        auth.keys.create(alice.id, "too long", expires_in_days=31)


def test_last_used_is_tracked_without_changing_the_version(auth, store, alice, clock):
    key, record = auth.keys.create(alice.id, "notebook")
    assert "last_used_at" not in record.body
    auth.keys.authenticate(key, ip="203.0.113.5")
    used = store.get("api_keys", record.id)
    assert used.body["last_used_at"] == "2026-12-20T12:00:00.000000Z"
    assert used.body["last_used_ip"] == "203.0.113.5" and used.version == 1
    clock.advance(30)
    auth.keys.authenticate(key)
    assert store.get("api_keys", record.id).body["last_used_at"].endswith("12:00:00.000000Z")
    clock.advance(31)
    auth.keys.authenticate(key)
    assert store.get("api_keys", record.id).body["last_used_at"].endswith("12:01:01.000000Z")


def test_revoked_key_stops_working_at_once(auth, alice):
    key, record = auth.keys.create(alice.id, "notebook")
    other, _ = auth.keys.create(alice.id, "second")
    assert auth.keys.revoke(record.id, actor="usr_admin") is True
    assert auth.keys.revoke(record.id) is False
    with pytest.raises(Unauthenticated):
        auth.keys.authenticate(key)
    assert auth.keys.authenticate(other)
    assert auth.keys.revoke_all(alice.id) == 1
    with pytest.raises(Unauthenticated):
        auth.keys.authenticate(other)


def test_key_roles_must_be_a_subset_of_the_owners(auth, alice):
    _, record = auth.keys.create(alice.id, "narrow", roles=["reader"])
    assert record.body["roles"] == ["reader"]
    for roles in (["admin"], ["reader", "detection_engineer"], ["no-such-role"]):
        with pytest.raises(ValidationError, match="only carry roles its owner holds"):
            auth.keys.create(alice.id, "wide", roles=roles)
    _, empty = auth.keys.create(alice.id, "nothing", roles=[])
    assert empty.body["roles"] == []


def test_keys_for_missing_or_disabled_users_are_refused(auth, alice):
    from trailgrep.store import NotFoundError
    with pytest.raises(NotFoundError):
        auth.keys.create("usr_missing", "x")
    key, _ = auth.keys.create(alice.id, "notebook")
    auth.disable_user(alice.id)
    with pytest.raises(Unauthenticated):
        auth.keys.authenticate(key)       # disabling revoked it
    with pytest.raises(ValidationError):
        auth.keys.create(alice.id, "after")


def test_key_hash_cannot_be_set_or_read_through_the_store(auth, store, alice):
    _, record = auth.keys.create(alice.id, "notebook")
    with pytest.raises(ValidationError):
        store.update("api_keys", record.id, dict(record.body, key_hash="00" * 32))
    with pytest.raises(ValidationError):
        store.list("api_keys", {"key_hash": {"prefix": "a"}})
    assert all("key_hash" not in item.body for item in store.list("api_keys"))


# --- first run -----------------------------------------------------------------------------

def test_bootstrap_from_the_environment(auth, store):
    key = "tgk_" + "0123456789abcdef" * 2
    record = auth.bootstrap({"TRAILGREP_ADMIN_API_KEY": key})
    assert record.body["roles"] == ["admin"]
    principal = auth.authenticate(authorization="Bearer " + key)
    assert auth.access.allowed(principal, "users:manage")
    assert auth.bootstrap({"TRAILGREP_ADMIN_API_KEY": key}) is None  # already there
    assert auth.bootstrap({}) is None
    assert store.count("users") == 1 and store.count("api_keys") == 1
    assert key not in _database_text(store)


def test_bootstrap_rejects_a_weak_or_malformed_key(auth, store):
    for bad in ("admin", "tgk_short", "tgk_" + "Z" * 32):
        with pytest.raises(AuthError, match="TRAILGREP_ADMIN_API_KEY"):
            auth.bootstrap({"TRAILGREP_ADMIN_API_KEY": bad})
    assert store.count("users") == 0


def test_bootstrap_will_not_promote_an_existing_non_admin(auth):
    auth.create_user("admin", roles=["reader"])
    with pytest.raises(AuthError, match="without the admin role"):
        auth.bootstrap({"TRAILGREP_ADMIN_API_KEY": "tgk_" + "ab" * 16})


# --- while another writer has the database -------------------------------------------------

def _while_the_database_is_taken(store, work):
    """Run `work()` while another thread keeps the store's write lock."""
    import threading
    held, free = threading.Event(), threading.Event()

    def hold():
        with store.transaction():
            held.set()
            free.wait(30)

    thread = threading.Thread(target=hold)
    thread.start()
    try:
        assert held.wait(10)
        return work()
    finally:
        free.set()
        thread.join(30)


def test_a_session_is_accepted_while_another_writer_has_the_database(auth, store, alice,
                                                                     clock):
    """Noting when a session was last seen is not worth failing the request for: a long
    write elsewhere (loading the demo data) must not sign anybody out or answer 500."""
    import time
    token, record = auth.sessions.create(alice.id)
    auth.authenticate(session_token=token)           # the first check of a store sets it up
    clock.advance(TOUCH_INTERVAL + 5)
    began = time.monotonic()
    principal = _while_the_database_is_taken(
        store, lambda: auth.authenticate(session_token=token))
    assert time.monotonic() - began < 3              # it did not wait for the lock
    assert principal.user_id == alice.id and principal.session_id == record.id
    assert store.get("sessions", record.id).body["last_seen_at"] == record.body["last_seen_at"]
    # The next request, with the database free again, writes the note.
    auth.authenticate(session_token=token)
    assert store.get("sessions", record.id).body["last_seen_at"] == clock.now


def test_an_api_key_is_accepted_while_another_writer_has_the_database(auth, store, alice):
    import time
    key, record = auth.keys.create(alice.id, "notebook")
    began = time.monotonic()
    principal = _while_the_database_is_taken(
        store, lambda: auth.authenticate(authorization="Bearer " + key))
    assert time.monotonic() - began < 3
    assert principal.user_id == alice.id
    assert store.get("api_keys", record.id).body.get("last_used_at") is None
    auth.authenticate(authorization="Bearer " + key)
    assert store.get("api_keys", record.id).body["last_used_at"]
