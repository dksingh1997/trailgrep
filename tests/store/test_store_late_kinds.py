"""Kinds registered after a store was opened, the audit actor's key creator, and the
values other packages asked the validators to accept."""

import sqlite3

import pytest
from store_testlib import NOW

from trailgrep.store import KINDS, KindSpec, ValidationError, register
from trailgrep.store import validators
from trailgrep.store.kinds import ALIASES


@pytest.fixture
def late_kind():
    """A kind that no store opened before this fixture knows about."""
    name = "late_widgets"
    assert name not in KINDS
    yield name
    KINDS.pop(name, None)
    ALIASES.pop("late_widget", None)


def tables(db_path):
    conn = sqlite3.connect(db_path)
    try:
        return {row[0] for row in conn.execute(
            "SELECT name FROM sqlite_master WHERE type='table'")}
    finally:
        conn.close()


def test_a_kind_registered_after_the_store_opened_gets_its_table_on_first_write(
        store, db_path, late_kind):
    assert late_kind not in tables(db_path)
    register(KindSpec(late_kind, "lw", "late_widget", unique="name", indexed=("colour",)))
    assert late_kind not in tables(db_path), "registering alone writes nothing"
    made = store.create(late_kind, {"name": "first", "colour": "red"}, actor="usr_test")
    assert late_kind in tables(db_path)
    assert store.get(late_kind, made.id).body == {"name": "first", "colour": "red"}
    assert [item.id for item in store.list(late_kind, {"colour": "red"})] == [made.id]
    store.delete(late_kind, made.id)
    assert store.count(late_kind) == 0


def test_a_late_kind_can_be_read_before_anything_was_written(store, late_kind):
    register(KindSpec(late_kind, "lw", "late_widget", unique="name"))
    assert store.list(late_kind).items == []
    assert store.count(late_kind) == 0
    assert store.find(late_kind, "lw_missing") is None
    assert store.get_by_unique(late_kind, "nothing") is None
    assert store.exists(late_kind, "lw_missing") is False


def test_a_late_kind_inside_an_open_transaction_is_undone_with_it(store, db_path, late_kind):
    register(KindSpec(late_kind, "lw", "late_widget", unique="name"))
    with pytest.raises(RuntimeError):
        with store.transaction():
            store.create(late_kind, {"name": "gone"})
            raise RuntimeError("undo")
    assert store.count(late_kind) == 0
    assert store.create(late_kind, {"name": "kept"}).body == {"name": "kept"}


def test_rotating_secrets_reaches_a_late_kind_with_secrets(store, late_kind):
    register(KindSpec(late_kind, "lw", "late_widget", unique="name", secrets=("token",)))
    assert store.rotate_secrets() == 0          # no table yet: nothing to do, no error
    made = store.create(late_kind, {"name": "a", "token": "late-secret-value"})
    assert store.get(late_kind, made.id).body["token"] != "late-secret-value"
    assert store.reveal(late_kind, made.id).body["token"] == "late-secret-value"
    assert store.rotate_secrets() == 0          # already under the current key


def test_two_stores_on_one_file_both_see_the_late_kind(store, db_path, clock, env, late_kind):
    from trailgrep.store import Store
    other = Store(db_path, env=env, clock=clock)
    try:
        register(KindSpec(late_kind, "lw", "late_widget", unique="name"))
        made = store.create(late_kind, {"name": "shared"})
        assert other.get(late_kind, made.id).body == {"name": "shared"}
        assert other.create(late_kind, {"name": "second"}).body == {"name": "second"}
        assert store.count(late_kind) == 2
    finally:
        other.close()


def test_the_two_step_sign_in_kinds_work_on_a_store_opened_before_they_registered(store):
    # Creating a role imports trailgrep.auth lazily, which registers these two kinds.
    user = store.create("users", {"username": "alice@example.com", "roles": ["analyst"]})
    store.create("roles", {"name": "soc-emea", "permissions": ["query:run"]})
    assert {"mfa_factors", "mfa_challenges"} <= set(KINDS)
    factor = store.create("mfa_factors", {"user_id": user.id, "secret": "JBSWY3DPEHPK3PXP",
                                          "confirmed": True}, internal=True)
    challenge = store.create("mfa_challenges", {"user_id": user.id, "token_hash": "12" * 32,
                                                "expires_at": NOW + 300}, internal=True)
    assert store.get("mfa_factors", factor.id).body["secret"] != "JBSWY3DPEHPK3PXP"
    assert store.reveal("mfa_factors", factor.id).body["secret"] == "JBSWY3DPEHPK3PXP"
    assert "token_hash" not in store.get("mfa_challenges", challenge.id).body


# --- the audit actor -------------------------------------------------------------------

def test_the_audit_actor_shows_who_created_the_key_that_acted(store):
    actor = {"id": "usr_bob", "type": "api_key", "key_id": "key_1", "user_id": "usr_bob",
             "key_created_by": "usr_ann"}
    store.create("saved_queries", {"name": "a", "query": "*"}, actor=actor)
    assert store.drain_audit()[0]["actor"] == actor


def test_a_key_its_owner_made_shows_no_creator(store):
    class Mine:
        def audit_actor(self):
            return {"id": "usr_bob", "type": "api_key", "key_id": "key_1",
                    "key_created_by": None}

    store.record_audit(Mine(), "query.run")
    assert store.drain_audit()[0]["actor"] == {"id": "usr_bob", "type": "api_key",
                                               "key_id": "key_1"}


# --- values other packages need --------------------------------------------------------

def test_a_run_may_be_stored_as_expired(store):
    assert "expired" in validators.RUN_STATUSES
    playbook = store.create("playbooks", {"name": "Disable user", "steps": [
        {"action": "webhook", "config": {"url": "https://example.com/hook"}}]})
    run = store.create("playbook_runs", {"playbook_id": playbook.id, "status": "expired"})
    assert store.get("playbook_runs", run.id).body["status"] == "expired"
    with pytest.raises(ValidationError) as caught:
        store.create("playbook_runs", {"playbook_id": playbook.id, "status": "vanished"})
    assert "expired" in str(caught.value)


def test_a_report_may_deliver_to_a_sink(store):
    store.create("sinks", {"name": "secops-slack", "type": "slack",
                           "config": {"webhook_url": "https://hooks.example.com/T0/B0/x"}})
    dashboard = store.create("dashboards", {"name": "Overview", "panels": [
        {"title": "Events", "query": "* | timechart span=1h count()", "chart": "line"}]})
    report = store.create("reports", {"name": "Weekly", "schedule": "7d",
                                      "dashboard_id": dashboard.id,
                                      "delivery": {"type": "sink",
                                                   "sink_id": "secops-slack"}})
    assert store.get("reports", report.id).body["delivery"] == {"type": "sink",
                                                                "sink_id": "secops-slack"}
    for missing in ({"type": "sink"}, {"type": "sink", "sink_id": "  "},
                    {"type": "sink", "sink_id": 7}):
        with pytest.raises(ValidationError) as caught:
            store.create("reports", {"name": "Bad", "schedule": "7d",
                                     "dashboard_id": dashboard.id, "delivery": missing})
        assert caught.value.field == "delivery.sink_id"
    # The two older types are checked exactly as before.
    for kind in ("email", "objstore"):
        store.create("reports", {"name": "Old %s" % kind, "schedule": "7d",
                                 "dashboard_id": dashboard.id, "delivery": {"type": kind}})
    with pytest.raises(ValidationError) as caught:
        store.create("reports", {"name": "Worse", "schedule": "7d",
                                 "dashboard_id": dashboard.id,
                                 "delivery": {"type": "pigeon"}})
    assert "sink" in str(caught.value) and "email" in str(caught.value)


def test_a_resource_entity_can_be_annotated_tagged_and_watched(store):
    """`resource` (a secret, a bucket, a repository: `ecs.resource.name`) is an entity
    kind like the others: its notes, tags and watch flag are kept."""
    arn = "arn:aws:secretsmanager:us-east-1:111122223333:secret:payments/db-credentials"
    for value in ("payments/db-credentials", arn):
        record = store.create("entities", {
            "kind": "resource", "value": value, "watched": True, "tags": ["vault"],
            "notes": [{"text": "Holds the database password."}]})
        assert record.id == "resource:%s" % value
        kept = store.get("entities", record.id).body
        assert kept["kind"] == "resource" and kept["watched"] is True
        assert kept["tags"] == ["vault"] and kept["notes"][0]["text"].startswith("Holds")
    store.create("entities", {"kind": "ip", "value": "203.0.113.9"})
    assert sorted(item.body["value"]
                  for item in store.list_all("entities", {"kind": "resource"})) == [
        arn, "payments/db-credentials"]
    with pytest.raises(ValidationError) as caught:
        store.create("entities", {"kind": "planet", "value": "mars"})
    assert caught.value.field == "kind" and "resource" in str(caught.value)


def test_the_store_keeps_every_kind_of_entity_the_triage_code_knows():
    """Two lists name the entity kinds: the store's (what may be saved) and the entities
    package's (what is found in events). A kind in the second and not in the first can be
    read and never annotated, which is how `resource` went missing."""
    from trailgrep.entities import KINDS as found_in_events
    assert tuple(validators.ENTITY_KINDS) == tuple(found_in_events)
    assert validators.ENTITY_KINDS == ("user", "ip", "host", "access_key", "domain", "hash",
                                       "resource")
