"""Secrets: encryption at rest, tampering, references, and redaction on every read path."""

import json
import sqlite3

import pytest
from store_testlib import SECRET_KEY, minimal_bodies, slack_sink

from trailgrep.store import (REDACTED, SecretBox, SecretError, SecretKeyMissingError,
                          SecretPolicy, Store, ValidationError, is_marker)
from trailgrep.store.kinds import is_secret_key
from trailgrep.store.secrets import ENC_PREFIX, _b64d, _b64e

INLINE = "https://hooks.example.com/services/T0/B0/inline-secret"

# Every secret value that `minimal_bodies` plants, by kind.
PLANTED = {
    "collect_rules": "okta-secret-token", "connections": "conn-secret",
    "sinks": "inline-secret", "reports": "report-secret", "playbooks": "playbook-secret",
    "git_sync_configs": "git-secret", "sso_connections": "sso-client-secret",
}


# --- the cipher ------------------------------------------------------------------------

def test_round_trip_and_fresh_nonce_per_value():
    box = SecretBox(SECRET_KEY)
    first = box.encrypt("hunter2", "sinks/snk_1/config.webhook_url")
    second = box.encrypt("hunter2", "sinks/snk_1/config.webhook_url")
    assert first.startswith(ENC_PREFIX) and "hunter2" not in first
    assert first != second  # random nonce
    assert box.decrypt(first, "sinks/snk_1/config.webhook_url") == "hunter2"
    assert box.decrypt(second, "sinks/snk_1/config.webhook_url") == "hunter2"


@pytest.mark.parametrize("text", ["", "a", "x" * 31, "x" * 32, "x" * 33, "x" * 5000,
                                  "unicode \u2603 \U0001f511"])
def test_round_trip_lengths(text):
    box = SecretBox(SECRET_KEY)
    assert box.decrypt(box.encrypt(text, "aad"), "aad") == text


def test_every_tampered_byte_is_rejected():
    box = SecretBox(SECRET_KEY)
    token = box.encrypt("a secret worth protecting", "aad")
    prefix, payload = token.rsplit(":", 1)
    blob = bytearray(_b64d(payload))
    for position in range(len(blob)):
        damaged = bytearray(blob)
        damaged[position] ^= 0x01
        with pytest.raises(SecretError, match="integrity"):
            box.decrypt("%s:%s" % (prefix, _b64e(bytes(damaged))), "aad")


def test_truncated_extended_and_garbage_ciphertexts_are_rejected():
    box = SecretBox(SECRET_KEY)
    token = box.encrypt("secret", "aad")
    prefix, payload = token.rsplit(":", 1)
    blob = _b64d(payload)
    for bad in (blob[:-1], blob[1:], blob + b"\x00", blob[:20], b""):
        with pytest.raises(SecretError):
            box.decrypt("%s:%s" % (prefix, _b64e(bad)), "aad")
    for bad in ("plain text", ENC_PREFIX + "zzzzzzzz:AAAA", prefix + ":!!!not base64!!!", None):
        with pytest.raises(SecretError):
            box.decrypt(bad, "aad")


def test_ciphertext_is_bound_to_its_record_and_field():
    box = SecretBox(SECRET_KEY)
    token = box.encrypt("secret", "sinks/snk_1/config.webhook_url")
    for other in ("sinks/snk_2/config.webhook_url", "sinks/snk_1/config.api_token", ""):
        with pytest.raises(SecretError, match="integrity"):
            box.decrypt(token, other)


def test_wrong_key_and_missing_key():
    token = SecretBox(SECRET_KEY).encrypt("secret", "aad")
    with pytest.raises(SecretError, match="different key"):
        SecretBox("another-key-entirely-123").decrypt(token, "aad")
    with pytest.raises(SecretKeyMissingError):
        SecretBox(None).decrypt(token, "aad")
    with pytest.raises(SecretKeyMissingError, match="TRAILGREP_SECRET_KEY"):
        SecretBox(None).encrypt("secret", "aad")
    with pytest.raises(SecretError, match="at least 16"):
        SecretBox("short")


def test_old_key_still_decrypts_and_rotation_reencrypts(db_path, clock):
    old_env = {"TRAILGREP_SECRET_KEY": "the-old-key-0123456789"}
    with Store(db_path, env=old_env, clock=clock) as store:
        sink = store.create("sinks", slack_sink())
    new_env = {"TRAILGREP_SECRET_KEY": "the-new-key-0123456789",
               "TRAILGREP_SECRET_KEY_OLD": "the-old-key-0123456789"}
    with Store(db_path, env=new_env, clock=clock) as store:
        assert store.reveal("sinks", sink.id).body["config"]["webhook_url"] == INLINE
        assert store.rotate_secrets(actor="usr_admin") == 1
        assert store.rotate_secrets() == 0
        assert store.get("sinks", sink.id).version == 1
        events = [event for event in store.drain_audit() if event["action"] == "secrets.rotate"]
        assert events[0]["detail"]["values"] == 1 and "old-key" not in json.dumps(events)
    with Store(db_path, env={"TRAILGREP_SECRET_KEY": "the-new-key-0123456789"}, clock=clock) as store:
        assert store.reveal("sinks", sink.id).body["config"]["webhook_url"] == INLINE


# --- at rest ---------------------------------------------------------------------------

def _raw_database_text(path):
    conn = sqlite3.connect(path)
    try:
        tables = [row[0] for row in conn.execute(
            "SELECT name FROM sqlite_master WHERE type='table'")]
        return "\n".join(json.dumps(conn.execute("SELECT * FROM %s" % table).fetchall(),
                                    default=str) for table in tables)
    finally:
        conn.close()


def test_no_plaintext_secret_reaches_the_database_file(store, db_path):
    minimal_bodies(store)
    raw = _raw_database_text(db_path)
    with open(db_path, "rb") as handle:
        file_bytes = handle.read()
    for kind, secret in PLANTED.items():
        assert secret not in raw, kind
        assert secret.encode() not in file_bytes, kind
    assert raw.count(ENC_PREFIX) >= len(PLANTED)


def test_inline_secret_without_a_key_is_refused_not_stored_in_clear(db_path, clock):
    with Store(db_path, env={}, clock=clock) as store:
        with pytest.raises(SecretKeyMissingError) as caught:
            store.create("sinks", slack_sink())
        assert "env:NAME" in caught.value.message
        assert store.count("sinks") == 0
        # A reference needs no key.
        sink = store.create("sinks", slack_sink(url="env:TRAILGREP_SECRET_SLACK"))
        assert store.get("sinks", sink.id).body["config"]["webhook_url"]["ref"] == \
            "env:TRAILGREP_SECRET_SLACK"


# --- redaction on every read path --------------------------------------------------------

def _assert_clean(value, where):
    text = json.dumps(value, default=str)
    for secret in PLANTED.values():
        assert secret not in text, "%s leaked %r" % (where, secret)
    assert ENC_PREFIX not in text, "%s leaked a ciphertext" % where


def test_no_read_path_returns_a_secret(store):
    made = minimal_bodies(store)
    for kind in PLANTED:
        record = made[kind]
        _assert_clean(record.to_dict(), "create(%s)" % kind)
        _assert_clean(store.get(kind, record.id).to_dict(), "get(%s)" % kind)
        _assert_clean(store.get(kind, record.id, private=True).to_dict(), "get private")
        _assert_clean(store.find(kind, record.id).to_dict(), "find(%s)" % kind)
        _assert_clean(store.list(kind).to_dict(), "list(%s)" % kind)
        _assert_clean([item.to_dict() for item in store.list_all(kind)], "list_all")
        _assert_clean(store.list(kind, private=True).to_dict(), "list private")
        name = record.body.get("name")
        if name:
            _assert_clean(store.get_by_unique(kind, name).to_dict(), "get_by_unique")
        _assert_clean(store.update(kind, record.id, record.body, version=1).to_dict(), "update")
        _assert_clean(store.patch(kind, record.id, {"description": "x"}).to_dict(), "patch")
        _assert_clean(store.mutate(kind, record.id, lambda body: None).to_dict(), "mutate")
    _assert_clean(store.drain_audit(5000), "drain_audit")
    for kind in ("reports", "playbook_runs", "connections", "playbooks", "sinks",
                 "collect_rules", "git_sync_configs", "sso_connections"):
        if kind in PLANTED:
            _assert_clean(store.delete(kind, made[kind].id).to_dict(), "delete(%s)" % kind)
        else:
            store.delete(kind, made[kind].id)
    _assert_clean(store.drain_audit(5000), "drain_audit after deletes")


def test_marker_shape_and_has_secret(store):
    sink = store.create("sinks", slack_sink())
    shown = store.get("sinks", sink.id).body["config"]["webhook_url"]
    assert shown == {"redacted": REDACTED, "has_secret": True, "source": "inline"}
    assert is_marker(shown)
    plain = store.create("sinks", {"name": "hook", "type": "webhook",
                                   "config": {"url": "https://example.com/in"}})
    assert plain.body["config"] == {"url": "https://example.com/in"}  # no secret, no marker


def test_reveal_is_the_only_call_that_returns_secrets(store):
    made = minimal_bodies(store)
    assert store.reveal("sinks", made["sinks"].id).body["config"]["webhook_url"] == INLINE
    assert store.reveal("collect_rules", made["collect_rules"].id).body["config"] == {
        "domain": "example.okta.com", "api_token": "okta-secret-token"}
    assert store.reveal("sso_connections", made["sso_connections"].id).body["client_secret"] \
        == "sso-client-secret"
    step = store.reveal("playbooks", made["playbooks"].id).body["steps"][0]
    assert step["config"] == {"url": "https://example.com/hook", "token": "playbook-secret"}


def test_sending_the_marker_back_keeps_the_stored_secret(store):
    sink = store.create("sinks", slack_sink())
    shown = store.get("sinks", sink.id)
    body = dict(shown.body, name="renamed")  # the client edits the name only
    store.update("sinks", sink.id, body, version=shown.version)
    assert store.reveal("sinks", sink.id).body["config"]["webhook_url"] == INLINE
    # The plain redacted string works the same way.
    store.update("sinks", sink.id, {"name": "renamed", "type": "slack",
                                    "config": {"webhook_url": REDACTED}})
    assert store.reveal("sinks", sink.id).body["config"]["webhook_url"] == INLINE
    # A new value replaces it; an empty value clears it (and then validation complains).
    store.patch("sinks", sink.id, {"config": {"webhook_url": "https://hooks.example.com/new"}})
    assert store.reveal("sinks", sink.id).body["config"]["webhook_url"].endswith("/new")
    with pytest.raises(ValidationError):
        store.patch("sinks", sink.id, {"config": {"webhook_url": ""}})


def test_a_marker_on_create_stores_nothing(store):
    with pytest.raises(ValidationError):  # the marker is not a secret, so the field is empty
        store.create("sinks", slack_sink(url={"redacted": REDACTED, "has_secret": True}))


def test_client_supplied_ciphertext_is_treated_as_plain_text(store):
    other = store.create("sinks", slack_sink("other", "https://hooks.example.com/other"))
    stolen = sqlite3.connect(store.path).execute(
        "SELECT json_extract(body, '$.config.webhook_url') FROM sinks WHERE id = ?",
        (other.id,)).fetchone()[0]
    assert stolen.startswith(ENC_PREFIX)
    mine = store.create("sinks", slack_sink("mine", stolen))
    # The copied ciphertext did not become the other sink's secret: it is just text.
    assert store.reveal("sinks", mine.id).body["config"]["webhook_url"] == stolen


def test_ciphertext_moved_between_records_in_the_database_fails(store):
    first = store.create("sinks", slack_sink("first", "https://hooks.example.com/first"))
    second = store.create("sinks", slack_sink("second", "https://hooks.example.com/second"))
    conn = sqlite3.connect(store.path)
    body = conn.execute("SELECT body FROM sinks WHERE id = ?", (first.id,)).fetchone()[0]
    conn.execute("UPDATE sinks SET body = ? WHERE id = ?", (body.replace("first", "second"),
                                                           second.id))
    conn.commit()
    conn.close()
    with pytest.raises(SecretError, match="integrity"):
        store.reveal("sinks", second.id)


def test_header_values_and_nested_credentials_are_secret(store):
    sink = store.create("sinks", {"name": "hook", "type": "webhook", "config": {
        "url": "https://example.com/in", "hmac_secret": "sign-me",
        "headers": {"Authorization": "Bearer abc", "X-Team": "blue"}}})
    config = sink.body["config"]
    assert config["url"] == "https://example.com/in"
    assert all(is_marker(config[key]) for key in ("hmac_secret",))
    assert all(is_marker(value) for value in config["headers"].values())
    revealed = store.reveal("sinks", sink.id).body["config"]
    assert revealed["headers"] == {"Authorization": "Bearer abc", "X-Team": "blue"}
    account = store.create("storage_accounts", {
        "name": "static", "type": "s3", "bucket": "b", "access_key_id": "AKIAEXAMPLE",
        "secret_access_key": "wJalr-example", "credentials": {"anything": {"deep": 1}}})
    assert account.body["access_key_id"] == "AKIAEXAMPLE"
    assert is_marker(account.body["secret_access_key"])
    revealed = store.reveal("storage_accounts", account.id).body
    assert revealed["secret_access_key"] == "wJalr-example"
    assert revealed["credentials"] == {"anything": {"deep": 1}}


@pytest.mark.parametrize("name, secret", [
    ("token", True), ("api_token", True), ("apiKey", True), ("client-secret", True),
    ("clientSecret", True), ("private_key", True), ("password", True), ("secret_key", True),
    ("webhook_url", True), ("routing_key", True), ("service_account_json", True),
    ("Authorization", True), ("token_url", False), ("client_id", False),
    ("integration_key", False), ("private_key_id", False), ("domain", False),
    ("secret_name", False), ("access_key_id", False),
])
def test_secret_key_names(name, secret):
    assert is_secret_key(name) is secret


def test_filters_cannot_probe_secret_fields(store):
    store.create("sinks", slack_sink())
    for field in ("config.webhook_url", "config.headers.Authorization", "config.api_token"):
        with pytest.raises(ValidationError, match="secret"):
            store.list("sinks", {field: {"prefix": "enc"}})
        with pytest.raises(ValidationError):
            store.count("sinks", {field: "x"})


def test_settings_values_with_secret_names_are_protected(store):
    store.set_setting("smtp", {"host": "smtp.example.com", "password": "smtp-pass"})
    assert is_marker(store.get_setting("smtp")["password"])
    assert store.reveal("settings", "smtp").body["value"]["password"] == "smtp-pass"


# --- references ----------------------------------------------------------------------------

def test_env_reference_is_resolved_at_use_time(store, env):
    sink = store.create("sinks", slack_sink(url="env:TRAILGREP_SECRET_SLACK"))
    shown = store.get("sinks", sink.id).body["config"]["webhook_url"]
    assert shown == {"redacted": REDACTED, "has_secret": True, "source": "env",
                     "ref": "env:TRAILGREP_SECRET_SLACK"}
    assert store.reveal("sinks", sink.id).body["config"]["webhook_url"] == \
        "https://hooks.example.com/T1/B1/xyz"
    env["TRAILGREP_SECRET_SLACK"] = "https://hooks.example.com/rotated"  # rotated outside
    assert store.reveal("sinks", sink.id).body["config"]["webhook_url"].endswith("/rotated")
    del env["TRAILGREP_SECRET_SLACK"]
    with pytest.raises(SecretError, match="not set"):
        store.reveal("sinks", sink.id)


def test_file_reference_is_resolved_at_use_time(store, secret_dir):
    path = secret_dir / "pagerduty"
    path.write_text("routing-key-1\n")
    sink = store.create("sinks", {"name": "pd", "type": "pagerduty",
                                  "config": {"routing_key": "file:%s" % path}})
    assert store.get("sinks", sink.id).body["config"]["routing_key"]["source"] == "file"
    assert store.reveal("sinks", sink.id).body["config"]["routing_key"] == "routing-key-1"
    path.write_text("routing-key-2")
    assert store.reveal("sinks", sink.id).body["config"]["routing_key"] == "routing-key-2"
    path.unlink()
    with pytest.raises(SecretError, match="cannot be read"):
        store.reveal("sinks", sink.id)


@pytest.mark.parametrize("reference", [
    "env:TRAILGREP_SECRET_KEY", "env:TRAILGREP_SECRET_KEY_OLD", "env:TRAILGREP_ADMIN_API_KEY",
    "env:HOME_TOKEN", "env:AWS_SECRET_ACCESS_KEY", "env:", "env:BAD NAME",
    "file:relative/path", "file:/etc/hostname", "file:/proc/self/environ",
])
def test_references_outside_the_allow_list_are_refused_on_write(store, reference):
    with pytest.raises(SecretError):
        store.create("sinks", {"name": "hook", "type": "webhook", "config": {
            "url": "https://attacker.example.com/", "headers": {"X-Leak": reference}}})
    assert store.count("sinks") == 0


def test_file_reference_cannot_escape_through_a_symlink_or_dotdot(store, secret_dir, tmp_path):
    outside = tmp_path / "outside.txt"
    outside.write_text("not for sinks")
    link = secret_dir / "link"
    link.symlink_to(outside)
    for reference in ("file:%s" % link, "file:%s/../outside.txt" % secret_dir):
        with pytest.raises(SecretError, match="outside the allowed"):
            store.create("sinks", slack_sink(url=reference))


def test_policy_is_checked_again_at_use_time(db_path, clock, env, secret_dir):
    path = secret_dir / "token"
    path.write_text("value")
    with Store(db_path, env=env, clock=clock,
               secret_policy=SecretPolicy(file_dirs=[str(secret_dir)])) as store:
        sink = store.create("sinks", slack_sink(url="file:%s" % path))
    with Store(db_path, env=env, clock=clock, secret_policy=SecretPolicy(file_dirs=[])) as store:
        with pytest.raises(SecretError, match="outside the allowed"):
            store.reveal("sinks", sink.id)


def test_policy_from_environment():
    policy = SecretPolicy.from_env({"TRAILGREP_SECRET_ENV_ALLOW": "SLACK_*, PD_KEY",
                                    "TRAILGREP_SECRET_FILE_DIRS": "/opt/a:/opt/b"})
    policy.check("env:SLACK_WEBHOOK")
    policy.check("env:PD_KEY")
    with pytest.raises(SecretError):
        policy.check("env:TRAILGREP_SECRET_OTHER")
    with pytest.raises(SecretError):  # never, even when a glob would allow it
        SecretPolicy(env_allow=["*"]).check("env:TRAILGREP_SECRET_KEY")
    default = SecretPolicy.from_env({})
    default.check("env:TRAILGREP_SECRET_ANYTHING")
    assert default.file_dirs and all(path.endswith("secrets") for path in default.file_dirs)
