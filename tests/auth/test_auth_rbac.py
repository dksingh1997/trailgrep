"""Permissions, roles and authorization, with the ways someone might try to get around them."""

import pytest
from auth_testlib import PASSWORD

from trailgrep.auth import (BUILTIN_ROLES, CATALOGUE, PERMISSIONS, Forbidden, Principal,
                         UnknownPermission)
from trailgrep.auth import permissions as perms
from trailgrep.store import ValidationError

SPEC_PERMISSIONS = [  # docs/spec/product.md section 7
    "query:run", "alerts:write", "rules:write", "rules:promote", "connections:write",
    "sinks:write", "lookups:write", "cases:write", "dashboards:write", "users:manage",
    "keys:manage", "settings:write", "audit:read", "usage:read", "agents:use",
]
SPEC_ROLES = ["admin", "detection_engineer", "analyst", "reader", "ingest", "agent"]
ALL_NAMES = sorted(PERMISSIONS)


def user_with(auth, username, roles):
    user = auth.create_user(username, PASSWORD, roles=roles)
    token, principal = auth.login(username, PASSWORD)
    return user, principal


# --- the catalogue and the built-in roles ------------------------------------------------

def test_catalogue_has_the_spec_permissions_and_a_read_per_resource():
    assert set(SPEC_PERMISSIONS) <= set(PERMISSIONS)
    for name in PERMISSIONS:
        resource, action = name.split(":")
        assert resource and action and name == name.lower()
    for resource in ("alerts", "rules", "connections", "sinks", "lookups", "cases",
                     "dashboards", "users", "keys", "settings", "audit", "usage", "indexes",
                     "entities", "health"):
        assert "%s:read" % resource in PERMISSIONS
    assert len({item.name for item in CATALOGUE}) == len(CATALOGUE)
    assert all(item.description for item in CATALOGUE)
    assert [item["name"] for item in perms.catalogue()] == [item.name for item in CATALOGUE]


def test_builtin_roles_are_the_six_from_the_spec():
    assert list(BUILTIN_ROLES) == SPEC_ROLES
    for role in BUILTIN_ROLES.values():
        assert perms.role_problem(dict(role, name="copy-of-" + role["name"], builtin=False)) is None


@pytest.mark.parametrize("role, allowed, denied", [
    ("admin", ALL_NAMES, []),
    ("detection_engineer",
     ["query:run", "rules:write", "rules:promote", "lookups:write", "dashboards:write",
      "alerts:read", "sinks:read", "connections:read", "audit:read", "usage:read",
      "users:read", "settings:read"],
     ["alerts:write", "cases:write", "connections:write", "sinks:write", "users:manage",
      "keys:manage", "settings:write", "ingest:write"]),
    ("analyst",
     ["query:run", "alerts:read", "alerts:write", "cases:read", "cases:write",
      "entities:read", "dashboards:read", "dashboards:write", "rules:read", "agents:use"],
     ["rules:write", "rules:promote", "connections:write", "sinks:write", "lookups:write",
      "users:manage", "users:read", "keys:manage", "settings:write", "settings:read",
      "audit:read", "usage:read", "ingest:write"]),
    ("reader",
     ["query:run", "alerts:read", "cases:read", "rules:read", "dashboards:read",
      "indexes:read", "entities:read"],
     [name for name in ALL_NAMES if name.split(":")[1] in ("write", "manage", "promote", "use")]
     + ["audit:read", "usage:read", "users:read", "keys:read", "settings:read"]),
    ("ingest", ["ingest:write", "health:read"],
     [name for name in ALL_NAMES if name not in ("ingest:write", "health:read")]),
    ("agent", ["query:run", "alerts:read", "rules:read", "rules:write", "agents:use",
               "indexes:read"],
     ["rules:promote", "alerts:write", "cases:write", "cases:read", "sinks:read",
      "connections:read", "lookups:write", "dashboards:write", "users:read", "keys:manage",
      "settings:read", "audit:read", "usage:read", "ingest:write"]),
])
def test_builtin_role_meanings(auth, access, role, allowed, denied):
    _, principal = user_with(auth, "%s@example.com" % role, [role])
    for name in allowed:
        assert access.allowed(principal, name), "%s should allow %s" % (role, name)
    for name in denied:
        assert not access.allowed(principal, name), "%s should deny %s" % (role, name)
    assert set(access.permissions(principal)) >= set(allowed)
    assert not set(access.permissions(principal)) & set(denied)


def test_builtin_roles_cannot_be_redefined_changed_or_deleted(store, access):
    for name in SPEC_ROLES:
        with pytest.raises(ValidationError, match="built-in"):
            store.create("roles", {"name": name, "permissions": ["*"], "indexes": ["*"]})
        assert store.find("roles", name) is None
        assert access.role(name)["builtin"] is True
    with pytest.raises(ValidationError):
        store.create("roles", {"name": "mine", "builtin": True})
    # Editing the returned copy does not change the role.
    access.role("reader")["permissions"].append("users:manage")
    assert "users:manage" not in access.role("reader")["permissions"]


def test_custom_roles_combine_permissions(auth, store, access):
    store.create("roles", {"name": "sink-admin", "permissions": ["sinks:*"]})
    store.create("roles", {"name": "auditor", "permissions": ["*:read"], "indexes": []})
    _, principal = user_with(auth, "pat@example.com", ["sink-admin", "auditor"])
    assert access.allowed(principal, "sinks:write") and access.allowed(principal, "audit:read")
    assert not access.allowed(principal, "query:run")
    assert not access.allowed(principal, "rules:write")
    names = [role["name"] for role in access.list_roles()]
    assert names == SPEC_ROLES + ["sink-admin", "auditor"]


@pytest.mark.parametrize("body, field", [
    ({"name": "r", "permissions": ["rules:delete"]}, "permissions"),
    ({"name": "r", "permissions": ["everything"]}, "permissions"),
    ({"name": "r", "permissions": ["nope:*"]}, "permissions"),
    ({"name": "r", "permissions": "query:run"}, "permissions"),
    ({"name": "r", "permissions": [None]}, "permissions"),
    ({"name": "r", "indexes": ["_audit"]}, "indexes"),
    ({"name": "r", "indexes": ["_*"]}, "indexes"),
    ({"name": "r", "indexes": ["bad name"]}, "indexes"),
    ({"name": "r", "indexes": "prod"}, "indexes"),
    ({"name": "r", "restriction_filter": ""}, "restriction_filter"),
    ({"name": "r", "restriction_filter": "a=b | stats count()"}, "restriction_filter"),
    ({"name": "r", "restriction_filter": "_index=prod a=b"}, "restriction_filter"),
    ({"name": "r", "restriction_filter": "(a=b"}, "restriction_filter"),
    ({"name": "r", "restriction_filter": 'a="unclosed'}, "restriction_filter"),
    ({"name": "r", "restriction_filter": "user in $admins"}, "restriction_filter"),
    ({"name": "r", "restriction_filter": "a in {{ b=c }}"}, "restriction_filter"),
    ({"name": "r", "masked_fields": ["has space"]}, "masked_fields"),
    ({"name": "r", "masked_fields": ["a..b"]}, "masked_fields"),
    ({"name": "r", "masked_fields": "user.email"}, "masked_fields"),
    ({"name": "Bad Name"}, "name"),
])
def test_invalid_role_bodies_are_refused(store, body, field):
    with pytest.raises(ValidationError) as caught:
        store.create("roles", body)
    assert caught.value.field == field


def test_valid_restriction_filters_are_accepted(store):
    for number, text in enumerate([
            "ecs.cloud.region:eu-*", 'recipientAccountId=111122223333 or team="blue | green"',
            "not (env=prod and tier=1)", "`weird field`.x=1", "user.name=WORKSTATION$"]):
        store.create("roles", {"name": "r%d" % number, "restriction_filter": text})


# --- authorize ----------------------------------------------------------------------------

def test_authorize_returns_true_or_raises_and_allowed_never_raises(auth, access, store):
    _, analyst = user_with(auth, "ana@example.com", ["analyst"])
    assert access.authorize(analyst, "alerts:write") is True
    with pytest.raises(Forbidden) as caught:
        access.authorize(analyst, "rules:write")
    assert caught.value.status == 403 and caught.value.permission == "rules:write"
    assert access.allowed(analyst, "rules:write") is False


def test_denials_are_audited_but_allowed_checks_are_not(auth, access, store):
    _, analyst = user_with(auth, "ana@example.com", ["analyst"])
    store.ack_audit([event["id"] for event in store.drain_audit()])
    access.allowed(analyst, "rules:write")
    access.authorize(analyst, "alerts:write")
    assert store.drain_audit() == []
    with pytest.raises(Forbidden):
        access.authorize(analyst, "users:manage")
    with pytest.raises(Forbidden):
        access.authorize(analyst, "query:run", "_audit")
    events = store.drain_audit()
    assert [(e["action"], e["outcome"]) for e in events] == [("access.denied", "denied")] * 2
    assert events[0]["actor"]["id"] == analyst.user_id
    assert events[0]["detail"] == {"permission": "users:manage",
                                   "reason": "missing permission users:manage"}
    assert events[1]["detail"]["resource"] == "_audit"


@pytest.mark.parametrize("permission", [
    "rules:delete", "rules", "", "*", "*:*", "rules:*", "*:read", "admin", "RULES:WRITE",
    "rules:write ", "query:run:extra:parts:", None, 42, ["rules:write"], "nope:read:prod",
])
def test_unknown_permissions_are_denied_for_everyone_even_admin(auth, access, permission):
    _, admin = user_with(auth, "root@example.com", ["admin"])
    for principal in (admin, Principal.system()):
        assert access.allowed(principal, permission) is False
        with pytest.raises(UnknownPermission):
            access.authorize(principal, permission)


def test_things_that_are_not_principals_are_denied(access):
    class Lookalike:
        kind = "system"
        user_id = None

    for fake in (None, "admin", {"kind": "system"}, Lookalike(), 1):
        assert access.allowed(fake, "query:run") is False
        with pytest.raises(Forbidden):
            access.authorize(fake, "query:run")
        assert list(access.data_scope(fake)) == [[], [], []]


def test_forged_principal_for_a_missing_or_other_user_is_denied(auth, access):
    admin, _ = user_with(auth, "root@example.com", ["admin"])
    assert not access.allowed(Principal("user", user_id="usr_missing"), "query:run")
    assert not access.allowed(Principal("user"), "query:run")
    key, record = auth.keys.create(admin.id, "k")
    other = auth.create_user("eve@example.com", PASSWORD, roles=["reader"])
    # A key principal that claims a different owner than the key really has.
    forged = Principal("api_key", user_id=other.id, key_id=record.id)
    assert not access.allowed(forged, "query:run")
    assert not access.allowed(Principal("api_key", user_id=admin.id, key_id="key_missing"),
                              "query:run")
    assert not access.allowed(Principal("api_key", user_id=admin.id), "query:run")
    with pytest.raises(ValueError):
        Principal("superuser")


def test_role_removed_mid_session_stops_working_on_the_next_call(auth, access):
    user, principal = user_with(auth, "dana@example.com", ["detection_engineer"])
    assert access.allowed(principal, "rules:write")
    auth.set_roles(user.id, ["reader"], actor="usr_admin")
    assert not access.allowed(principal, "rules:write")  # same principal object, same session
    assert access.allowed(principal, "rules:read")
    auth.set_roles(user.id, [])
    assert access.permissions(principal) == [] and not access.allowed(principal, "query:run")


def test_deleted_or_edited_custom_role_takes_effect_at_once(auth, access, store):
    role = store.create("roles", {"name": "sink-admin", "permissions": ["sinks:write"]})
    _, principal = user_with(auth, "pat@example.com", ["sink-admin"])
    assert access.allowed(principal, "sinks:write")
    store.update("roles", "sink-admin", {"name": "sink-admin", "permissions": ["sinks:read"]},
                 version=role.version)
    assert not access.allowed(principal, "sinks:write") and access.allowed(principal, "sinks:read")
    store.delete("roles", "sink-admin")
    assert not access.allowed(principal, "sinks:read")
    assert access.role_names(principal) == []  # the dangling name grants nothing


def test_role_names_that_match_no_role_grant_nothing(auth, access, store):
    user = store.create("users", {"username": "ghost", "roles": ["admin2", "ADMIN", "*"]})
    assert access.permissions(Principal("user", user_id=user.id)) == []
    with pytest.raises(ValidationError, match="does not exist"):
        auth.set_roles(user.id, ["admin2"])
    with pytest.raises(ValidationError):
        auth.create_user("other", roles=["nope"])


def test_disabled_user_is_denied_even_with_an_old_principal(auth, access):
    user, principal = user_with(auth, "root@example.com", ["admin"])
    key, record = auth.keys.create(user.id, "k")
    key_principal = auth.authenticate(authorization="Bearer " + key)
    assert access.allowed(principal, "users:manage") and access.allowed(key_principal, "query:run")
    auth.disable_user(user.id)
    for stale in (principal, key_principal):
        assert not access.allowed(stale, "query:run")
        assert access.permissions(stale) == []
        assert not access.data_scope(stale)
        with pytest.raises(Forbidden):
            access.me(stale)


def test_expired_and_revoked_keys_are_denied_even_with_an_old_principal(auth, access, clock):
    user, _ = user_with(auth, "root@example.com", ["admin"])
    key, record = auth.keys.create(user.id, "short", expires_in_days=1)
    principal = auth.authenticate(authorization="Bearer " + key)
    assert access.allowed(principal, "users:manage")
    clock.advance(86400)
    assert not access.allowed(principal, "users:manage")
    key2, record2 = auth.keys.create(user.id, "second")
    principal2 = auth.authenticate(authorization="Bearer " + key2)
    auth.keys.revoke(record2.id)
    assert not access.allowed(principal2, "query:run")


def test_revoked_or_expired_session_is_denied_even_with_an_old_principal(auth, access, clock):
    user, principal = user_with(auth, "ana@example.com", ["analyst"])
    assert access.allowed(principal, "query:run")
    auth.sessions.revoke(principal.session_id)
    assert not access.allowed(principal, "query:run")
    _, later = auth.login("ana@example.com", PASSWORD)
    clock.advance(12 * 3600)
    assert not access.allowed(later, "query:run")


def test_api_key_carries_only_its_subset_and_follows_the_owner(auth, access):
    user, session = user_with(auth, "dana@example.com", ["detection_engineer", "analyst"])
    key, _ = auth.keys.create(user.id, "narrow", roles=["analyst"])
    principal = auth.authenticate(authorization="Bearer " + key)
    assert access.role_names(principal) == ["analyst"]
    assert access.allowed(principal, "alerts:write") and not access.allowed(principal, "rules:write")
    assert access.allowed(session, "rules:write")
    auth.set_roles(user.id, ["detection_engineer"])  # the owner loses analyst
    assert access.role_names(principal) == [] and not access.allowed(principal, "alerts:write")
    auth.set_roles(user.id, ["admin"])               # a new role does not flow into the key
    assert access.role_names(principal) == []


def test_editing_the_key_record_cannot_add_roles_the_owner_lacks(auth, access, store):
    user, _ = user_with(auth, "ray@example.com", ["reader"])
    key, record = auth.keys.create(user.id, "k")
    store.patch("api_keys", record.id, {"roles": ["reader", "admin"]})
    principal = auth.authenticate(authorization="Bearer " + key)
    assert access.role_names(principal) == ["reader"]
    assert not access.allowed(principal, "users:manage")


def test_group_to_role_mapping(auth, access, store):
    user, principal = user_with(auth, "gina@example.com", [])
    assert access.permissions(principal) == []
    group = store.create("groups", {"name": "secops", "members": [user.id],
                                    "roles": ["analyst"]})
    assert access.role_names(principal) == ["analyst"] and access.allowed(principal, "alerts:write")
    store.patch("groups", group.id, {"roles": ["reader", "no-such-role"]})
    assert access.role_names(principal) == ["reader"]
    store.patch("groups", group.id, {"members": []})
    assert access.permissions(principal) == []


def test_index_resource_checks_follow_the_data_scope(auth, access, store):
    store.create("roles", {"name": "prod-only", "permissions": ["query:run", "indexes:read"],
                           "indexes": ["prod-*"]})
    _, principal = user_with(auth, "pat@example.com", ["prod-only"])
    assert access.authorize(principal, "query:run", "prod-aws")
    assert access.authorize(principal, "indexes:read", "prod-aws")
    assert access.authorize(principal, "indexes:read:prod-okta")
    for index in ("dev", "prod", "_audit", "_usage", "_detections", "", "x", "prod-*", "*",
                  "prod-aws:x", "prod-aws\n", " prod-aws"):
        assert not access.allowed(principal, "query:run", index)
    assert not access.allowed(principal, "indexes:read:dev")
    assert not access.allowed(principal, "query:run", ["prod-aws"])


def test_builtin_indexes_need_their_permission_not_a_pattern(auth, access):
    _, reader = user_with(auth, "ray@example.com", ["reader"])
    _, engineer = user_with(auth, "dana@example.com", ["detection_engineer"])
    assert access.allowed(reader, "query:run", "main")
    assert access.allowed(reader, "query:run", "_detections")       # alerts:read
    assert not access.allowed(reader, "query:run", "_audit")        # no audit:read
    assert not access.allowed(reader, "query:run", "_usage")
    for index in ("_audit", "_usage", "_detections"):
        assert access.allowed(engineer, "query:run", index)
    assert not access.allowed(reader, "query:run", "_secret_new_index")


def test_rule_changes_need_promote_outside_staging(auth, access):
    _, agent = user_with(auth, "bot@example.com", ["agent"])
    _, engineer = user_with(auth, "dana@example.com", ["detection_engineer"])
    _, reader = user_with(auth, "ray@example.com", ["reader"])
    assert access.authorize_rule_change(agent, None, "staging")       # propose
    assert access.authorize_rule_change(agent, "staging", "staging")  # edit a draft
    assert access.authorize_rule_change(agent, "staging", None)       # delete a draft
    for old, new in ((None, "active"), ("staging", "active"), ("active", "active"),
                     ("active", "staging"), ("active", "paused"), ("paused", "staging"),
                     ("active", None), (None, "paused")):
        with pytest.raises(Forbidden) as caught:
            access.authorize_rule_change(agent, old, new)
        assert caught.value.permission == "rules:promote"
        assert access.authorize_rule_change(engineer, old, new)
    with pytest.raises(Forbidden):
        access.authorize_rule_change(reader, None, "staging")


def test_users_manage_their_own_keys_but_not_other_peoples(auth, access, store):
    ana, ana_session = user_with(auth, "ana@example.com", ["analyst"])
    bob, _ = user_with(auth, "bob@example.com", ["analyst"])
    _, admin = user_with(auth, "root@example.com", ["admin"])
    assert access.allowed(ana_session, "keys:manage", ana.id)
    assert access.allowed(ana_session, "keys:read", ana.id)
    assert not access.allowed(ana_session, "keys:manage", bob.id)
    assert not access.allowed(ana_session, "keys:read", bob.id)
    assert not access.allowed(ana_session, "keys:manage")            # not keys in general
    assert access.allowed(admin, "keys:manage", bob.id) and access.allowed(admin, "keys:manage")
    # An API key cannot mint more keys, even for its own owner.
    key, _ = auth.keys.create(ana.id, "k")
    key_principal = auth.authenticate(authorization="Bearer " + key)
    assert not access.allowed(key_principal, "keys:manage", ana.id)
    assert access.allowed(key_principal, "keys:read", ana.id)
    store.set_setting("auth", {"self_service_keys": False})
    assert not access.allowed(ana_session, "keys:manage", ana.id)


def test_system_principal_is_unscoped(access):
    system = Principal.system()
    assert access.allowed(system, "rules:promote") and access.allowed(system, "query:run", "_audit")
    scope = access.data_scope(system)
    assert scope.for_index("anything").unrestricted and scope.masked_fields == []
    assert system.audit_actor()["type"] == "system"


def test_me_response(auth, access, store):
    store.create("roles", {"name": "emea", "permissions": ["query:run"], "indexes": ["prod-*"],
                           "restriction_filter": "ecs.cloud.region:eu-*",
                           "masked_fields": ["user.email"]})
    user, principal = user_with(auth, "pat@example.com", ["emea"])
    me = access.me(principal)
    assert me["user"] == {"id": user.id, "username": "pat@example.com", "email": None,
                          "display_name": None, "type": "human", "source": "local"}
    assert me["roles"] == ["emea"] and me["permissions"] == ["query:run"]
    assert me["auth"]["kind"] == "user" and me["auth"]["via"] == "password"
    assert me["data_scope"] == {
        "indexes": ["prod-*"], "restriction_filters": ["ecs.cloud.region:eu-*"],
        "masked_fields": ["user.email"], "uniform": True,
        "grants": [{"role": "emea", "indexes": ["prod-*"],
                    "restriction_filter": "ecs.cloud.region:eu-*",
                    "masked_fields": ["user.email"]}]}
    admin_me = access.me(user_with(auth, "root@example.com", ["admin"])[1])
    assert admin_me["permissions"] == ALL_NAMES
    assert admin_me["data_scope"]["indexes"] == ["*", "_audit", "_usage", "_detections"]


def test_kind_permission_table_only_names_real_permissions_and_kinds():
    from trailgrep.store import kind_names
    for kind, (read, write) in perms.KIND_PERMISSIONS.items():
        assert kind in kind_names()
        assert read in PERMISSIONS and (write is None or write in PERMISSIONS)
    assert set(perms.ACTION_PERMISSIONS.values()) <= set(PERMISSIONS)
    # bookkeeping of sign-in itself: never read or written through a generic endpoint
    internal = {"sso_logins", "mfa_factors", "mfa_challenges", "login_attempts"}
    unmapped = set(kind_names()) - set(perms.KIND_PERMISSIONS) - internal
    assert unmapped == set()
    assert not internal & set(perms.KIND_PERMISSIONS)
