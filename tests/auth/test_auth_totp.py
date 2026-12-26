"""TOTP (RFC 6238) and two-step sign-in in `trailgrep.auth`, without the HTTP layer."""

import base64
import json
import sqlite3
import urllib.parse

import pytest
from auth_testlib import PASSWORD

from trailgrep.auth import (AccountLocked, Auth, AuthError, Forbidden, MfaRequired,
                         MfaUnavailable, Principal, Unauthenticated, totp)
from trailgrep.auth import mfa as mfa_module
from trailgrep.store import Store, ValidationError

FAST = {"password_iterations": 1000}
# RFC 6238 appendix B: the SHA-1 rows. The secret is the ASCII text "12345678901234567890".
RFC_SECRET = base64.b32encode(b"12345678901234567890").decode("ascii")
RFC_VECTORS = [(59, "94287082"), (1111111109, "07081804"), (1111111111, "14050471"),
               (1234567890, "89005924"), (2000000000, "69279037"), (20000000000, "65353130")]


def code(store, secret, offset=0):
    return totp.code_at(secret, totp.step_at(store.now()) + offset)


def enrolled(auth, clock, username="alice@example.com"):
    """A user with two-step sign-in on. Returns (user, secret, recovery codes)."""
    user = auth.create_user(username, PASSWORD, roles=["analyst"])
    secret = auth.mfa.begin_enrollment(user.id)["secret"]
    codes = auth.mfa.confirm_enrollment(user.id, code(auth.store, secret))
    clock.advance(30)
    return user, secret, codes


def half(auth, username="alice@example.com", password=PASSWORD):
    """The password step: the MfaRequired that carries the half-session."""
    with pytest.raises(MfaRequired) as caught:
        auth.login(username, password, "198.51.100.7", "pytest")
    return caught.value


# --- the algorithm -------------------------------------------------------------------------


@pytest.mark.parametrize("moment,expected", RFC_VECTORS)
def test_codes_match_the_rfc_6238_test_vectors(moment, expected):
    assert totp.code_at(RFC_SECRET, totp.step_at(moment), digits=8) == expected


def test_a_code_is_good_for_one_step_either_side_and_no_further():
    secret = totp.new_secret()
    now = 1797768000.0
    step = totp.step_at(now)
    for offset in (-1, 0, 1):
        assert totp.matching_step(secret, totp.code_at(secret, step + offset), now) == step + offset
    for offset in (-3, -2, 2, 3):
        wrong = totp.code_at(secret, step + offset)
        if wrong not in [totp.code_at(secret, step + near) for near in (-1, 0, 1)]:
            assert totp.matching_step(secret, wrong, now) is None
    assert totp.matching_step(secret, "12345", now) is None          # not six digits
    assert totp.matching_step(secret, "abcdef", now) is None
    assert totp.matching_step(secret, None, now) is None
    assert totp.matching_step(secret, " %s " % totp.code_at(secret, step), now) == step


def test_secrets_are_long_random_and_the_uri_is_what_authenticator_apps_read():
    first, second = totp.new_secret(), totp.new_secret()
    assert first != second and len(base64.b32decode(first)) == 20          # 160 bits
    uri = totp.otpauth_uri(first, "alice@example.com")
    parsed = urllib.parse.urlsplit(uri)
    assert parsed.scheme == "otpauth" and parsed.netloc == "totp"
    assert urllib.parse.unquote(parsed.path) == "/Trailgrep:alice@example.com"
    assert dict(urllib.parse.parse_qsl(parsed.query)) == {
        "secret": first, "issuer": "Trailgrep", "algorithm": "SHA1", "digits": "6", "period": "30"}


def test_only_the_standard_library_does_the_cryptography():
    import trailgrep.auth.totp as module
    with open(module.__file__, encoding="utf-8") as handle:
        source = handle.read()
    imports = [line.split()[1].split(".")[0] for line in source.splitlines()
               if line.startswith("import ") or line.startswith("from ")]
    assert set(imports) <= {"base64", "hashlib", "hmac", "secrets", "struct", "time",
                            "typing", "urllib", "re"}
    assert "hmac.compare_digest" in source


# --- enrolment -----------------------------------------------------------------------------


def test_enrolment_shows_the_secret_once_and_needs_a_valid_code(auth, clock):
    user = auth.create_user("alice@example.com", PASSWORD, roles=["analyst"])
    shown = auth.mfa.begin_enrollment(user.id)
    assert shown["otpauth_uri"].startswith("otpauth://totp/Trailgrep%3Aalice%40example.com?")
    assert shown["secret"] in shown["otpauth_uri"]
    assert auth.mfa.status(user.id)["enabled"] is False and auth.mfa.status(user.id)["pending"]
    assert auth.mfa.requirement(auth.store.find("users", user.id)) is None   # not on yet

    with pytest.raises(Unauthenticated):
        auth.mfa.confirm_enrollment(user.id, "000000" if code(auth.store, shown["secret"])
                                    != "000000" else "111111")
    assert auth.mfa.status(user.id)["enabled"] is False

    codes = auth.mfa.confirm_enrollment(user.id, code(auth.store, shown["secret"]))
    status = auth.mfa.status(user.id)
    assert status["enabled"] and status["method"] == "totp" and not status["pending"]
    assert status["recovery_codes_left"] == 10 and len(set(codes)) == 10
    assert set(status) == {"enabled", "pending", "required", "method", "confirmed_at",
                           "last_used_at", "recovery_codes_left"}
    # it is on: asking for a new secret is refused, so an open session cannot swap it
    with pytest.raises(AuthError):
        auth.mfa.begin_enrollment(user.id)


def test_a_new_enrolment_replaces_a_pending_one(auth):
    user = auth.create_user("alice@example.com", PASSWORD, roles=["analyst"])
    first = auth.mfa.begin_enrollment(user.id)["secret"]
    second = auth.mfa.begin_enrollment(user.id)["secret"]
    assert first != second
    with pytest.raises(Unauthenticated):
        auth.mfa.confirm_enrollment(user.id, code(auth.store, first))
    assert len(auth.mfa.confirm_enrollment(user.id, code(auth.store, second))) == 10


def test_the_secret_is_encrypted_at_rest_and_never_read_back(auth, clock, tmp_path):
    user, secret, codes = enrolled(auth, clock)
    record = auth.store.get_by_unique("mfa_factors", user.id)
    assert record.body.get("secret") != secret                 # redacted on a read
    assert "recovery" not in record.body and "last_step" not in record.body
    # nothing in the database file holds the secret or a recovery code in the clear
    conn = sqlite3.connect(str(tmp_path / "trailgrep.db"))
    try:
        tables = [row[0] for row in conn.execute(
            "select name from sqlite_master where type = 'table'")]
        dump = "\n".join(json.dumps(row, default=str) for table in tables
                         for row in conn.execute("select * from \"%s\"" % table))
    finally:
        conn.close()
    assert "mfa_factors" in tables
    assert secret not in dump
    for item in codes:
        assert item not in dump and item.replace("-", "") not in dump
    # and no audit event carries it
    events = json.dumps(auth.store.drain_audit(5000), default=str)
    assert secret not in events and codes[0] not in events
    assert "mfa.enroll" in events


def test_without_a_secret_key_enrolment_is_refused_and_cannot_be_required(tmp_path, clock):
    store = Store(str(tmp_path / "nokey.db"), clock=clock, env={})
    try:
        plain = Auth(store, FAST)
        user = plain.create_user("alice@example.com", PASSWORD, roles=["analyst"])
        with pytest.raises(MfaUnavailable) as caught:
            plain.mfa.begin_enrollment(user.id)
        assert "TRAILGREP_SECRET_KEY" in caught.value.message and caught.value.status == 503
        with pytest.raises(ValidationError) as refused:
            store.set_setting("auth", {"require_mfa": True})
        assert "TRAILGREP_SECRET_KEY" in str(refused.value)
        store.set_setting("auth", {"require_mfa": False})          # anything else still saves
    finally:
        store.close()


# --- the second step ------------------------------------------------------------------------


def test_sign_in_needs_the_second_step_and_a_code_works_once(auth, clock):
    user, secret, _ = enrolled(auth, clock)
    pending = half(auth)
    assert pending.code == "mfa_required" and pending.status == 403
    assert pending.token.startswith("plm_") and pending.token not in json.dumps(pending.to_dict())
    assert pending.to_dict()["error"]["methods"] == ["totp", "recovery_code"]
    assert auth.store.list_all("sessions", {"user_id": user.id}) == []       # no session yet

    good = code(auth.store, secret)
    token, principal = auth.complete_login(pending.token, good, "198.51.100.7", "pytest")
    assert principal.user_id == user.id and auth.sessions.passed_mfa(principal.session_id)
    assert auth.authenticate(session_token=token).user_id == user.id
    # the half-session is used up, and so is the code
    with pytest.raises(Unauthenticated):
        auth.complete_login(pending.token, good)
    again = half(auth)
    with pytest.raises(Unauthenticated) as replay:
        auth.complete_login(again.token, good)
    assert "already used" in replay.value.message
    clock.advance(30)
    assert auth.complete_login(again.token, code(auth.store, secret))[1].user_id == user.id


def test_the_previous_and_next_step_are_accepted_but_never_an_older_one(auth, clock):
    _, secret, _ = enrolled(auth, clock)
    clock.advance(300)
    assert auth.complete_login(half(auth).token, code(auth.store, secret, -1))
    # the step before the one just used is now behind the mark
    with pytest.raises(Unauthenticated):
        auth.complete_login(half(auth).token, code(auth.store, secret, -2))
    assert auth.complete_login(half(auth).token, code(auth.store, secret, 1))
    # ...and after the next step was used, the current one is behind the mark too
    with pytest.raises(Unauthenticated):
        auth.complete_login(half(auth).token, code(auth.store, secret, 0))
    clock.advance(300)
    with pytest.raises(Unauthenticated):
        auth.complete_login(half(auth).token, code(auth.store, secret, 2))


def test_the_half_session_is_not_a_session_and_expires(auth, clock):
    user, secret, _ = enrolled(auth, clock)
    pending = half(auth)
    for attempt in (lambda: auth.authenticate(session_token=pending.token),
                    lambda: auth.authenticate(authorization="Bearer " + pending.token),
                    lambda: auth.sessions.authenticate(pending.token),
                    lambda: auth.keys.authenticate(pending.token)):
        with pytest.raises(Unauthenticated):
            attempt()
    # it is stored as a hash, like a session token
    stored = json.dumps([record.body for record in auth.store.list_all("mfa_challenges")])
    assert pending.token not in stored
    clock.advance(auth.settings()["mfa_challenge_seconds"] + 1)
    with pytest.raises(Unauthenticated) as late:
        auth.complete_login(pending.token, code(auth.store, secret))
    assert "start again" in late.value.message


def test_recovery_codes_work_once_each_and_are_stored_hashed(auth, clock):
    user, secret, codes = enrolled(auth, clock)
    assert all(len(item) == 19 and item.count("-") == 3 for item in codes)
    token, principal = auth.complete_login(half(auth).token, codes[0].upper())   # case, dashes
    assert auth.sessions.passed_mfa(principal.session_id)
    assert auth.mfa.status(user.id)["recovery_codes_left"] == 9
    with pytest.raises(Unauthenticated):
        auth.complete_login(half(auth).token, codes[0])
    assert auth.complete_login(half(auth).token, codes[1].replace("-", ""))
    assert auth.mfa.status(user.id)["recovery_codes_left"] == 8
    actions = [event["action"] for event in auth.store.drain_audit(5000)]
    assert actions.count("mfa.recovery_code_used") == 2
    # the stored form is a salted hash: the same code hashes differently for another user
    assert mfa_module.recovery_hash("a" * 32, codes[2]) != mfa_module.recovery_hash("b" * 32, codes[2])
    assert len(mfa_module.recovery_hash("a" * 32, codes[2])) == 64

    # new codes replace the old ones, and need a valid code
    session = Principal("user", user_id=user.id, username="alice@example.com",
                        session_id=principal.session_id, via="password")
    with pytest.raises(Unauthenticated):
        auth.mfa_recovery_codes(session, "000000")
    fresh = auth.mfa_recovery_codes(session, code(auth.store, secret))
    assert len(fresh) == 10 and not set(fresh) & set(codes)
    with pytest.raises(Unauthenticated):
        auth.complete_login(half(auth).token, codes[5])


def test_wrong_codes_count_as_failed_sign_ins_and_lock_the_account(auth, clock):
    user, secret, _ = enrolled(auth, clock)
    threshold = auth.settings()["lockout_threshold"]
    pending = half(auth)
    for number in range(threshold - 1):
        with pytest.raises(Unauthenticated) as wrong:
            auth.complete_login(pending.token, "000000")
        assert not isinstance(wrong.value, AccountLocked)
    # the right password does not wipe the count: one more wrong code locks the account
    pending = half(auth)
    with pytest.raises(Unauthenticated):
        auth.complete_login(pending.token, "000000")
    with pytest.raises(AccountLocked) as locked:
        auth.login("alice@example.com", PASSWORD)
    assert locked.value.status == 429 and locked.value.retry_after > 0
    # a locked account cannot finish a sign-in that was already half way, right code or not
    with pytest.raises(Unauthenticated):
        auth.complete_login(pending.token, code(auth.store, secret))
    events = auth.store.drain_audit(5000)
    assert any(event["action"] == "auth.lockout" for event in events)
    assert sum(1 for event in events
               if event["action"] == "auth.mfa" and event["outcome"] == "failure") == threshold
    clock.advance(auth.settings()["lockout_seconds"] + 1)
    assert auth.complete_login(half(auth).token, code(auth.store, secret))
    # a full sign-in clears the count
    assert not (auth.store.find("users", user.id, private=True).body.get("auth_state") or {})


def test_one_half_session_takes_only_a_few_wrong_codes(store, clock):
    auth = Auth(store, dict(FAST, mfa_challenge_attempts=2, lockout_threshold=10))
    user, secret, _ = enrolled(auth, clock)
    pending = half(auth)
    with pytest.raises(Unauthenticated) as first:
        auth.complete_login(pending.token, "000000")
    assert "start again" not in first.value.message
    with pytest.raises(Unauthenticated) as second:
        auth.complete_login(pending.token, "000000")
    assert "start again with your password" in second.value.message
    with pytest.raises(Unauthenticated):                     # used up: the right code too
        auth.complete_login(pending.token, code(auth.store, secret))
    assert auth.complete_login(half(auth).token, code(auth.store, secret))


def test_a_user_holds_only_a_few_half_sessions(auth, clock):
    user, secret, _ = enrolled(auth, clock)
    tokens = [half(auth).token for _ in range(mfa_module.MAX_CHALLENGES_PER_USER + 2)]
    assert len(auth.store.list_all("mfa_challenges", {"user_id": user.id})) \
        == mfa_module.MAX_CHALLENGES_PER_USER
    with pytest.raises(Unauthenticated):                     # the oldest was dropped
        auth.complete_login(tokens[0], code(auth.store, secret))
    assert auth.complete_login(tokens[-1], code(auth.store, secret))
