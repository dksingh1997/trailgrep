"""Create, read, update, delete, list and validate, for every resource kind."""

import pytest
from store_testlib import NOW, minimal_bodies, slack_sink

from trailgrep.store import (DuplicateError, NotFoundError, UnknownKindError, ValidationError,
                          VersionConflictError, kind_names)

# The kinds the brief and the product spec name. A kind missing here is a bug.
REQUIRED_KINDS = [
    "sources", "storage_accounts", "index_rules", "collect_rules", "backfills", "rules",
    "alerts", "sinks", "lookup_tables", "saved_queries", "dashboards", "api_keys", "roles",
    "users", "groups", "sessions", "settings", "git_sync_configs", "connections", "cases",
    "rule_exceptions", "reports", "playbooks", "playbook_runs", "rule_packs", "entities",
]


def test_every_required_kind_is_registered():
    assert set(REQUIRED_KINDS) <= set(kind_names())


def test_one_record_of_every_kind_can_be_created_read_listed_and_deleted(store):
    made = minimal_bodies(store)
    assert set(made) == set(kind_names())
    for kind, record in made.items():
        assert record.kind == kind
        assert record.version == 1
        assert record.created_by == "usr_test"
        assert record.created_at == record.updated_at == "2026-12-20T12:00:00.000000Z"
        assert store.get(kind, record.id) == record
        assert [item.id for item in store.list(kind)] == [record.id]
    # Delete in an order that respects references between kinds.
    for kind in reversed(list(made)):
        store.delete(kind, made[kind].id)
        assert store.find(kind, made[kind].id) is None


def test_record_fields_and_to_dict(store):
    record = store.create("saved_queries", {"name": "Root", "query": "userIdentity.type=Root"},
                          actor="usr_1")
    assert set(record.to_dict()) == {"id", "kind", "body", "version", "created_at",
                                     "updated_at", "created_by"}
    assert record.id.startswith("sq_") and len(record.id) == 29
    assert record.body == {"name": "Root", "query": "userIdentity.type=Root"}


def test_ids_are_unique_and_sort_by_creation_time(store, clock):
    first = store.create("saved_queries", {"name": "a", "query": "*"})
    clock.advance(1)
    second = store.create("saved_queries", {"name": "b", "query": "*"})
    assert first.id != second.id and first.id < second.id


def test_update_bumps_version_and_keeps_created_fields(store, clock):
    record = store.create("saved_queries", {"name": "a", "query": "*"}, actor="usr_1")
    clock.advance(60)
    changed = store.update("saved_queries", record.id, {"name": "a", "query": "error"},
                           version=1, actor="usr_2")
    assert changed.version == 2
    assert changed.body["query"] == "error"
    assert changed.created_at == record.created_at and changed.created_by == "usr_1"
    assert changed.updated_at == "2026-12-20T12:01:00.000000Z"


def test_stale_version_fails_with_a_clear_error_and_changes_nothing(store):
    record = store.create("saved_queries", {"name": "a", "query": "*"})
    store.update("saved_queries", record.id, {"name": "a", "query": "one"}, version=1)
    with pytest.raises(VersionConflictError) as caught:
        store.update("saved_queries", record.id, {"name": "a", "query": "two"}, version=1)
    error = caught.value
    assert (error.expected, error.actual, error.status) == (1, 2, 409)
    assert "you sent version 1, the current version is 2" in error.message
    assert error.to_dict()["error"]["code"] == "version_conflict"
    assert store.get("saved_queries", record.id).body["query"] == "one"
    with pytest.raises(VersionConflictError):
        store.delete("saved_queries", record.id, version=1)
    with pytest.raises(VersionConflictError):
        store.patch("saved_queries", record.id, {"query": "three"}, version=1)
    assert store.get("saved_queries", record.id).version == 2


def test_version_must_be_an_integer(store):
    record = store.create("saved_queries", {"name": "a", "query": "*"})
    for bad in ("1", 1.0, True):
        with pytest.raises(ValidationError):
            store.update("saved_queries", record.id, {"name": "a", "query": "*"}, version=bad)


def test_update_without_version_is_last_writer_wins(store):
    record = store.create("saved_queries", {"name": "a", "query": "*"})
    assert store.update("saved_queries", record.id, {"name": "a", "query": "x"}).version == 2


def test_patch_merges_and_null_removes(store):
    record = store.create("alerts", {"rule_id": "r1", "status": "open", "severity": "low",
                                     "assignee": "bob"})
    patched = store.patch("alerts", record.id, {"status": "closed", "assignee": None,
                                                "resolution": "benign"}, version=1)
    assert patched.body == {"rule_id": "r1", "status": "closed", "severity": "low",
                            "resolution": "benign"}


def test_mutate_reads_and_writes_atomically(store):
    record = store.create("cases", {"title": "c", "notes": []})
    changed = store.mutate("cases", record.id,
                           lambda body: body["notes"].append({"text": "first"}))
    assert changed.body["notes"] == [{"text": "first"}] and changed.version == 2


def test_missing_records_raise_not_found(store):
    for call in (lambda: store.get("sinks", "snk_missing"),
                 lambda: store.update("sinks", "snk_missing", slack_sink()),
                 lambda: store.patch("sinks", "snk_missing", {}),
                 lambda: store.delete("sinks", "snk_missing"),
                 lambda: store.get("sinks", None)):
        with pytest.raises(NotFoundError) as caught:
            call()
        assert caught.value.status == 404
    assert store.find("sinks", "snk_missing") is None
    assert store.exists("sinks", "snk_missing") is False


def test_unknown_kind_is_refused(store):
    with pytest.raises(UnknownKindError):
        store.create("widgets", {"name": "x"})
    with pytest.raises(UnknownKindError):
        store.list("users; DROP TABLE users")


def test_kind_aliases_from_the_api_paths(store):
    record = store.create("saved-queries", {"name": "a", "query": "*"})
    assert store.get("saved_query", record.id).kind == "saved_queries"


def test_unique_names(store):
    store.create("sinks", slack_sink("secops"))
    with pytest.raises(DuplicateError) as caught:
        store.create("sinks", slack_sink("secops"))
    assert caught.value.status == 409 and "name 'secops'" in caught.value.message
    other = store.create("sinks", slack_sink("other"))
    with pytest.raises(DuplicateError):
        store.update("sinks", other.id, slack_sink("secops"))
    # Kinds without a unique name may repeat it.
    store.create("saved_queries", {"name": "same", "query": "*"})
    store.create("saved_queries", {"name": "same", "query": "*"})


def test_user_names_are_unique_without_regard_to_case(store):
    store.create("users", {"username": "Alice@Example.com"})
    with pytest.raises(DuplicateError):
        store.create("users", {"username": "alice@example.com"})
    assert store.get_by_unique("users", "ALICE@example.COM").body["username"] == "Alice@Example.com"
    assert store.get_by_unique("users", "nobody") is None


def test_get_by_name(store):
    sink = store.create("sinks", slack_sink("secops"))
    assert store.get_by_name("sinks", "secops").id == sink.id
    assert store.get_by_name("sinks", "") is None
    with pytest.raises(ValidationError):
        store.get_by_name("saved_queries", "x")


def test_caller_chosen_ids(store):
    rule = store.create("rules", {"id": "aws.root-login", "name": "Root login",
                                  "severity": "high", "query": "userIdentity.type=Root"})
    assert rule.id == "aws.root-login"
    with pytest.raises(DuplicateError):
        store.create("rules", {"id": "aws.root-login", "name": "Again", "severity": "low",
                               "query": "*"})
    with pytest.raises(ValidationError):
        store.update("rules", rule.id, {"id": "renamed", "name": "x", "severity": "low",
                                        "query": "*"})
    with pytest.raises(ValidationError):  # server-assigned ids cannot be chosen
        store.create("sinks", slack_sink(), id="snk_mine")
    entity = store.create("entities", {"kind": "user", "value": "alice@example.com"})
    assert entity.id == "user:alice@example.com"
    with pytest.raises(ValidationError):
        store.create("entities", {"kind": "user", "value": "bob"}, id="user:alice")


@pytest.mark.parametrize("kind, body, field", [
    ("sinks", {"name": "s", "type": "carrier-pigeon", "config": {}}, "type"),
    ("sinks", {"name": "s", "type": "slack", "config": {}}, "config"),
    ("sinks", {"name": "s", "type": "jira", "config": {"base_url": "https://j.example.com"}},
     "config.project"),
    ("sinks", {"name": " padded ", "type": "slack", "config": {"webhook_url": "x"}}, "name"),
    ("rules", {"id": "Bad Id", "name": "n", "severity": "high", "query": "*"}, "id"),
    ("rules", {"id": "r", "name": "n", "severity": "urgent", "query": "*"}, "severity"),
    ("rules", {"id": "r", "name": "n", "severity": "high"}, "query"),
    ("rules", {"id": "r", "name": "n", "severity": "high", "query": "*", "window": "5 minutes"},
     "window"),
    ("rules", {"id": "r", "name": "n", "severity": "high", "query": "*", "window": "1m",
               "every": "5m"}, "every"),
    ("rules", {"id": "r", "name": "n", "severity": "high", "query": "*", "window": "31d"},
     "window"),
    ("rules", {"id": "r", "name": "n", "severity": "high", "type": "correlation",
               "entity": "ecs.user.id", "within": "30m"}, "sequence"),
    ("alerts", {"rule_id": "r", "status": "snoozed"}, "status"),
    ("alerts", {"rule_id": "r", "status": "closed", "resolution": "meh"}, "resolution"),
    ("storage_accounts", {"name": "a", "type": "s3"}, "bucket"),
    ("storage_accounts", {"name": "a", "type": "s3", "bucket": "b", "role_arn": "nope"},
     "role_arn"),
    ("storage_accounts", {"name": "a", "type": "local", "path": "relative"}, "path"),
    ("index_rules", {"name": "a", "source_type": "x", "index": "_audit"}, "index"),
    ("index_rules", {"name": "a", "source_type": "x", "index": "main",
                     "storage_account_id": "sa_missing"}, "storage_account_id"),
    ("backfills", {"index_rule_id": "ir_missing"}, "index_rule_id"),
    ("lookup_tables", {"name": "t", "size_bytes": 200 * 1024 * 1024 + 1}, "size_bytes"),
    ("lookup_tables", {"name": "9lives"}, "name"),
    ("dashboards", {"name": "d", "panels": [{"title": "no query", "chart": "bar"}]},
     "panels.0.query"),
    ("users", {"username": "has space"}, "username"),
    ("users", {"username": "u", "email": "not-an-email"}, "email"),
    ("users", {"username": "u", "roles": "admin"}, "roles"),
    ("users", {"username": "u", "active": "yes"}, "active"),
    ("cases", {"title": "c", "status": "done"}, "status"),
    ("cases", {"title": "c", "tasks": [{"title": "t", "done": "no"}]}, "tasks.0.done"),
    ("cases", {"title": "c", "pins": [{"kind": "screenshot"}]}, "pins.0.kind"),
    ("entities", {"kind": "planet", "value": "mars"}, "kind"),
    ("rule_exceptions", {"rule_id": "missing", "filter": "a=b", "reason": "r"}, "rule_id"),
    ("playbooks", {"name": "p", "steps": []}, "steps"),
    ("playbook_runs", {"playbook_id": "pb_missing", "status": "running"}, "playbook_id"),
    ("connections", {"name": "c", "source_type": "x", "method": "carrier"}, "method"),
    ("reports", {"name": "r"}, "schedule"),
    ("settings", {"name": "Bad Name", "value": 1}, "name"),
    ("settings", {"name": "ok"}, "value"),
    ("sso_connections", {"name": "s", "type": "saml", "issuer": "https://i.example.com",
                         "client_id": "c"}, "type"),
    ("sso_connections", {"name": "s", "issuer": "http://i.example.com", "client_id": "c"},
     "issuer"),
    ("git_sync_configs", {"name": "g", "mode": "telepathy"}, "mode"),
    ("groups", {"name": "g", "members": ["a", "a"]}, "members"),
])
def test_validation_hooks_name_the_field(store, kind, body, field):
    with pytest.raises(ValidationError) as caught:
        store.create(kind, body)
    assert caught.value.field == field
    assert caught.value.status == 400
    assert store.count(kind) == 0


def test_rule_exception_refers_to_an_existing_rule_and_is_a_filter_only(store):
    store.create("rules", {"id": "r1", "name": "n", "severity": "low", "query": "*"})
    store.create("rule_exceptions", {"rule_id": "r1", "filter": "user=svc", "reason": "known"})
    with pytest.raises(ValidationError) as caught:
        store.create("rule_exceptions", {"rule_id": "r1", "filter": "user=svc | count",
                                         "reason": "x"})
    assert caught.value.field == "filter"
    store.create("rule_exceptions", {"rule_id": "r1", "filter": 'msg="a | b"', "reason": "quoted"})


def test_body_must_be_an_object(store):
    for bad in (None, [], "text", 3):
        with pytest.raises(ValidationError):
            store.create("saved_queries", bad)


def test_added_validation_hook_runs(store):
    from trailgrep.store import add_validator, kind_spec

    def no_shouting(body, ctx):
        if body["name"].isupper():
            raise ValidationError("name must not shout", field="name")

    add_validator("saved_queries", no_shouting)
    try:
        with pytest.raises(ValidationError, match="shout"):
            store.create("saved_queries", {"name": "LOUD", "query": "*"})
        store.create("saved_queries", {"name": "quiet", "query": "*"})
    finally:
        kind_spec("saved_queries").validators.remove(no_shouting)


def test_private_fields_cannot_be_set_or_read_through_the_normal_calls(store):
    with pytest.raises(ValidationError) as caught:
        store.create("users", {"username": "eve", "password_hash": "pbkdf2_sha256$..."})
    assert caught.value.field == "password_hash"
    user = store.create("users", {"username": "eve", "password_hash": "hash-1"}, internal=True)
    assert "password_hash" not in user.body
    assert "password_hash" not in store.get("users", user.id).body
    assert store.get("users", user.id, private=True).body["password_hash"] == "hash-1"
    # A normal update cannot set it, and does not lose it either.
    with pytest.raises(ValidationError):
        store.update("users", user.id, {"username": "eve", "password_hash": "attacker"})
    store.update("users", user.id, {"username": "eve", "display_name": "Eve"})
    store.patch("users", user.id, {"email": "eve@example.com"})
    assert store.get("users", user.id, private=True).body["password_hash"] == "hash-1"
    with pytest.raises(ValidationError):
        store.list("users", {"password_hash": {"prefix": "h"}})


def test_touch_sets_only_volatile_fields_without_version_or_audit(store):
    user = store.create("users", {"username": "alice"})
    key = store.create("api_keys", {"name": "k", "user_id": user.id, "key_hash": "ab" * 32,
                                    "prefix": "tgk_abcd"}, internal=True)
    store.ack_audit([event["id"] for event in store.drain_audit()])
    assert store.touch("api_keys", key.id, {"last_used_at": "2026-12-20T12:00:00.000000Z"})
    after = store.get("api_keys", key.id)
    assert after.version == 1 and after.body["last_used_at"].startswith("2026-12-20")
    assert store.drain_audit() == []
    with pytest.raises(ValidationError):
        store.touch("api_keys", key.id, {"roles": ["admin"]})
    assert store.touch("api_keys", "key_missing", {"last_used_at": "x"}) is False
    # An ordinary update keeps the volatile value instead of overwriting it with a stale one.
    store.update("api_keys", key.id, dict(after.body, name="renamed", last_used_at="stale"))
    assert store.get("api_keys", key.id).body["last_used_at"].startswith("2026-12-20")


def test_list_filters(store):
    for number, (status, severity) in enumerate([
            ("open", "high"), ("open", "low"), ("closed", "high"), ("acknowledged", "critical")]):
        store.create("alerts", {"rule_id": "r%d" % (number % 2), "status": status,
                                "severity": severity, "count": number})

    def ids(filters):
        return [item.body["count"] for item in store.list("alerts", filters)]

    assert ids({"status": "open"}) == [0, 1]
    assert ids({"status": "open", "severity": "high"}) == [0]
    assert ids({"severity": ["high", "critical"]}) == [0, 2, 3]
    assert ids({"severity": {"in": []}}) == []
    assert ids({"count": {"gte": 1, "lt": 3}}) == [1, 2]
    assert ids({"status": {"ne": "open"}}) == [2, 3]
    assert ids({"rule_id": {"prefix": "r1"}}) == [1, 3]
    assert ids({"assignee": None}) == [0, 1, 2, 3]
    assert ids({"assignee": {"exists": True}}) == []
    assert ids({"created_by": "system"}) == [0, 1, 2, 3]
    assert store.count("alerts", {"status": "open"}) == 2
    for bad in ({"status": {"like": "o%"}}, {"bad path!": 1}, {"status": {"eq": {"a": 1}}},
                {"x'); DROP TABLE alerts; --": 1}):
        with pytest.raises(ValidationError):
            store.list("alerts", bad)
    assert store.count("alerts") == 4


def test_list_filters_on_nested_and_boolean_fields(store):
    store.create("users", {"username": "a", "active": True, "sso": {"subject": "s-1"}})
    store.create("users", {"username": "b", "active": False})
    assert [u.body["username"] for u in store.list("users", {"active": False})] == ["b"]
    assert [u.body["username"] for u in store.list("users", {"sso.subject": "s-1"})] == ["a"]


def test_list_time_filter(store, clock):
    store.create("saved_queries", {"name": "old", "query": "*"})
    clock.advance(3600)
    store.create("saved_queries", {"name": "new", "query": "*"})
    recent = store.list("saved_queries", {"created_at": {"gte": "2026-12-20T12:30:00Z"}})
    assert [item.body["name"] for item in recent] == ["new"]


def test_pagination_walks_everything_once_in_both_orders(store):
    for number in range(25):
        store.create("saved_queries", {"name": "q%02d" % number, "query": "*"})
    for order, expected in (("asc", list(range(25))), ("desc", list(range(24, -1, -1)))):
        seen, cursor, pages = [], None, 0
        while True:
            page = store.list("saved_queries", limit=10, cursor=cursor, order=order)
            seen.extend(int(item.body["name"][1:]) for item in page)
            pages += 1
            cursor = page.next_cursor
            if cursor is None:
                break
        assert seen == expected and pages == 3
    assert store.list("saved_queries", limit=25).next_cursor is None


def test_pagination_is_stable_while_records_come_and_go(store):
    made = [store.create("saved_queries", {"name": "q%02d" % number, "query": "*"})
            for number in range(20)]
    first = store.list("saved_queries", limit=5)
    # Between page reads: delete one already seen, one not yet seen, update another, add new.
    store.delete("saved_queries", made[2].id)
    store.delete("saved_queries", made[7].id)
    store.update("saved_queries", made[9].id, {"name": "q09", "query": "changed"})
    store.create("saved_queries", {"name": "q99", "query": "*"})
    names = [item.body["name"] for item in first]
    cursor = first.next_cursor
    while cursor:
        page = store.list("saved_queries", limit=5, cursor=cursor)
        names.extend(item.body["name"] for item in page)
        cursor = page.next_cursor
    expected = ["q%02d" % number for number in range(20) if number != 7] + ["q99"]
    assert names == expected  # nothing twice, nothing that still exists skipped


def test_cursor_is_tied_to_its_listing(store):
    for number in range(5):
        store.create("alerts", {"rule_id": "r", "status": "open"})
    cursor = store.list("alerts", {"status": "open"}, limit=2).next_cursor
    assert len(store.list("alerts", {"status": "open"}, limit=2, cursor=cursor)) == 2
    for call in (lambda: store.list("alerts", {"status": "closed"}, cursor=cursor),
                 lambda: store.list("alerts", {"status": "open"}, cursor=cursor, order="desc"),
                 lambda: store.list("cases", cursor=cursor),
                 lambda: store.list("alerts", {"status": "open"}, cursor="not-a-cursor"),
                 lambda: store.list("alerts", {"status": "open"}, cursor="e30")):
        with pytest.raises(ValidationError):
            call()


def test_list_limit_rules(store):
    for bad in (0, -1, "10", True):
        with pytest.raises(ValidationError):
            store.list("alerts", limit=bad)
    with pytest.raises(ValidationError):
        store.list("alerts", order="sideways")
    assert len(store.list("alerts", limit=10 ** 9)) == 0


def test_settings_helpers(store):
    assert store.get_setting("workspace", {"name": "default"}) == {"name": "default"}
    store.set_setting("workspace", {"name": "Example"}, actor="usr_1")
    store.set_setting("workspace", {"name": "Example Corp"}, actor="usr_1")
    assert store.get_setting("workspace") == {"name": "Example Corp"}
    assert store.get("settings", "workspace").version == 2


def test_in_memory_store_works(clock):
    from trailgrep.store import Store
    with Store(":memory:", clock=clock, env={}) as memory:
        record = memory.create("saved_queries", {"name": "a", "query": "*"})
        assert memory.get("saved_queries", record.id).created_at.startswith("2026-12-20")
        assert NOW == memory.now()


@pytest.mark.parametrize("kind, body, field", [
    ("indexes", {"name": "prod\n"}, "name"),
    ("users", {"username": "alice\n"}, "username"),
    ("users", {"username": "alice", "email": "alice@example.com\n"}, "email"),
    ("roles", {"name": "soc\n"}, "name"),
    ("roles", {"name": "soc", "indexes": ["prod-*\n"]}, "indexes"),
    ("roles", {"name": "soc", "masked_fields": ["user.email\n"]}, "masked_fields"),
    ("sources", {"name": "trail\n", "type": "aws_cloudtrail"}, "name"),
])
def test_names_ending_in_a_line_break_are_refused(store, kind, body, field):
    with pytest.raises(ValidationError) as caught:
        store.create(kind, body)
    assert caught.value.field in (field, "id")  # kinds whose id is the name report `id`


def test_every_sink_type_of_the_sinks_package_can_be_stored(store):
    from trailgrep.sinks import list_sink_types

    names = [item.name for item in list_sink_types()]
    assert {"opsgenie", "splunk_hec", "sns", "github", "tines"} <= set(names)
    for item in list_sink_types():
        config = item.example_config()
        record = store.create("sinks", {"name": "sink-" + item.name, "type": item.name,
                                        "config": config})
        assert record.body["type"] == item.name
        needed = [field.name for field in item.fields if field.required]
        if needed:
            broken = dict(config)
            del broken[needed[0]]
            with pytest.raises(ValidationError) as caught:
                store.create("sinks", {"name": "broken-" + item.name, "type": item.name,
                                       "config": broken or {"x": 1}})
            assert caught.value.field == "config." + needed[0]
    assert store.count("sinks") == len(names)


def test_a_correlation_rule_is_checked_against_within_not_window(store):
    body = {"id": "corr.one", "name": "Two steps", "severity": "high", "type": "correlation",
            "entity": "ecs.user.name", "within": "30m", "every": "10m",
            "sequence": [{"rule": "a"}, {"rule": "b"}]}
    assert store.create("rules", body).id == "corr.one"
    with pytest.raises(ValidationError) as caught:
        store.create("rules", dict(body, id="corr.two", every="45m"))
    assert caught.value.field == "every" and "within" in str(caught.value)
