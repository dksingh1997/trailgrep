"""Data scope: index patterns, restriction filters and masked fields, and how roles combine."""

import itertools
import random
import re

import pytest
from auth_testlib import PASSWORD

from trailgrep.auth import DataScope, Grant, Principal
from trailgrep.auth import globs
from trailgrep.auth.scope import or_filters

EU = "ecs.cloud.region:eu-*"
US = "ecs.cloud.region:us-*"


def make_user(auth, store, username, roles):
    """Create custom roles from (name, indexes, filter, masks) tuples and a user holding them."""
    names = []
    for role in roles:
        if isinstance(role, str):
            names.append(role)
            continue
        name, indexes, restriction, masked = role
        body = {"name": name, "permissions": ["query:run"], "indexes": indexes}
        if restriction:
            body["restriction_filter"] = restriction
        if masked:
            body["masked_fields"] = masked
        if store.find("roles", name) is None:
            store.create("roles", body)
        names.append(name)
    user = auth.create_user(username, PASSWORD, roles=names)
    return Principal("user", user_id=user.id)


# --- the three parts, for one role ----------------------------------------------------------

def test_data_scope_returns_indexes_filters_and_masked_fields(auth, access, store):
    principal = make_user(auth, store, "pat", [("emea", ["prod-*", "audit-eu"], EU,
                                                ["user.email", "**.password"])])
    indexes, filters, masked = access.data_scope(principal)
    assert indexes == ["prod-*", "audit-eu"]
    assert filters == [EU]
    assert masked == ["**.password", "user.email"]
    scope = access.data_scope(principal)
    assert scope.uniform and scope.restriction_filter == EU
    assert scope.allows("prod-aws") and scope.allows("audit-eu")
    assert not scope.allows("dev") and not scope.allows("audit-eu-2") and not scope.allows("prod")


def test_no_roles_or_no_index_patterns_means_no_data(auth, access, store):
    nobody = make_user(auth, store, "nobody", [])
    ingest = make_user(auth, store, "shipper", ["ingest"])
    for principal in (nobody, ingest):
        scope = access.data_scope(principal)
        assert list(scope) == [[], [], []] and not scope
        assert not scope.for_index("main").allowed
        assert scope.for_index("main").is_masked("anything")
        assert not scope.for_index("main").may_reference("anything")
        assert scope.partition(["main", "prod"]) == []


# --- rule 1: index patterns union --------------------------------------------------------------

def test_index_patterns_union(auth, access, store):
    principal = make_user(auth, store, "pat", [("a", ["prod-*"], None, None),
                                               ("b", ["dev-*", "main"], None, None)])
    scope = access.data_scope(principal)
    assert scope.indexes == ["prod-*", "dev-*", "main"]
    for index in ("prod-aws", "dev-1", "main"):
        assert scope.allows(index) and scope.for_index(index).unrestricted
    assert not scope.allows("stage") and not scope.allows("main2")
    assert sorted(scope.resolve(["prod-x", "stage", "main"])) == ["main", "prod-x"]


# --- rule 2: an unrestricted grant wins, otherwise filters OR ----------------------------------

def test_restriction_filters_or_together_for_an_index(auth, access, store):
    principal = make_user(auth, store, "pat", [("eu", ["prod-*"], EU, None),
                                               ("us", ["prod-*"], US, None)])
    scope = access.data_scope(principal)
    assert scope.restriction_filters == [EU, US] and scope.uniform
    assert scope.restriction_filter == "(%s) or (%s)" % (EU, US)
    assert scope.for_index("prod-aws").restriction_filters == [EU, US]
    assert not scope.for_index("prod-aws").unrestricted


def test_an_unrestricted_grant_wins_for_that_index(auth, access, store):
    principal = make_user(auth, store, "pat", [("eu", ["prod-*"], EU, None),
                                               ("all-prod", ["prod-*"], None, None)])
    scope = access.data_scope(principal)
    assert scope.restriction_filters == [] and scope.restriction_filter is None
    assert scope.for_index("prod-aws").unrestricted


def test_a_grant_for_another_index_does_not_lift_a_restriction(auth, access, store):
    principal = make_user(auth, store, "pat", [("eu", ["prod-*"], EU, None),
                                               ("dev", ["dev-*"], None, None)])
    scope = access.data_scope(principal)
    assert scope.for_index("prod-aws").restriction_filters == [EU]
    assert scope.for_index("dev-1").unrestricted
    assert not scope.uniform
    # The flat view is the strict reading: the filter applies everywhere.
    assert scope.restriction_filters == ["(%s)" % EU]
    groups = scope.partition(["prod-aws", "prod-okta", "dev-1", "stage"])
    assert [(names, group.restriction_filter) for names, group in groups] == [
        (["prod-aws", "prod-okta"], EU), (["dev-1"], None)]


def test_same_filter_from_two_roles_appears_once(auth, access, store):
    principal = make_user(auth, store, "pat", [("eu", ["prod-*"], EU, None),
                                               ("eu2", ["prod-*"], EU, None)])
    assert access.data_scope(principal).restriction_filters == [EU]


def test_or_filters_parenthesizes_each_part():
    assert or_filters([]) is None
    assert or_filters(["a=1 or b=2"]) == "a=1 or b=2"
    assert or_filters(["a=1 or b=2", "c=3"]) == "(a=1 or b=2) or (c=3)"


# --- rule 3: masked only when every granting role masks it --------------------------------------

def test_field_is_masked_only_if_every_granting_role_masks_it(auth, access, store):
    principal = make_user(auth, store, "pat", [
        ("m1", ["prod-*"], None, ["user.email", "user.phone"]),
        ("m2", ["prod-*"], None, ["user.email", "src.ip"])])
    scope = access.data_scope(principal).for_index("prod-aws")
    assert scope.is_masked("user.email")
    assert not scope.is_masked("user.phone") and not scope.is_masked("src.ip")
    assert not scope.masks_exact
    assert scope.masked_fields == ["src.ip", "user.email", "user.phone"]  # the strict list
    assert not access.data_scope(principal).uniform


def test_a_role_without_masks_unmasks_the_index(auth, access, store):
    principal = make_user(auth, store, "pat", [("m1", ["prod-*"], None, ["user.email"]),
                                               ("open", ["prod-*"], None, None)])
    scope = access.data_scope(principal)
    assert scope.masked_fields == [] and not scope.for_index("prod-aws").is_masked("user.email")


def test_a_role_for_another_index_does_not_unmask(auth, access, store):
    principal = make_user(auth, store, "pat", [("m1", ["prod-*"], None, ["user.email"]),
                                               ("dev", ["dev-*"], None, None)])
    scope = access.data_scope(principal)
    assert scope.for_index("prod-aws").is_masked("user.email")
    assert not scope.for_index("dev-1").is_masked("user.email")
    assert scope.masked_fields == ["user.email"] and not scope.uniform  # strict flat view


def test_masks_with_different_globs_for_the_same_field(auth, access, store):
    principal = make_user(auth, store, "pat", [("m1", ["*"], None, ["user.*"]),
                                               ("m2", ["*"], None, ["**.email"])])
    scope = access.data_scope(principal).for_index("main")
    assert scope.is_masked("user.email")
    assert not scope.is_masked("user.name") and not scope.is_masked("actor.email")


def test_masking_an_object_masks_what_is_inside(auth, access, store):
    principal = make_user(auth, store, "pat", [("m", ["*"], None, ["user", "http.*.auth"])])
    scope = access.data_scope(principal).for_index("main")
    assert scope.is_masked("user") and scope.is_masked("user.email")
    assert scope.is_masked("user.address.city")
    assert scope.is_masked("http.request.auth.token")
    assert not scope.is_masked("username") and not scope.is_masked("http.request.method")


def test_mask_event_removes_masked_fields_nested_and_flat(auth, access, store):
    principal = make_user(auth, store, "pat", [("m", ["*"], None, ["user.email", "**.password",
                                                                  "tags"])])
    scope = access.data_scope(principal).for_index("main")
    event = {"user": {"email": "a@example.com", "name": "a", "password": "x"},
             "items": [{"password": "p", "id": 1}, {"id": 2}], "tags": ["a"],
             "user.email": "flat@example.com", "ok": True}
    assert scope.mask_event(event) == {"user": {"name": "a"}, "items": [{"id": 1}, {"id": 2}],
                                       "ok": True}
    assert event["user"]["email"] == "a@example.com"  # the input is not changed
    unmasked = DataScope([Grant("r", ["*"])]).for_index("main")
    assert unmasked.mask_event(event) is event


@pytest.mark.parametrize("field, allowed", [
    ("user.name", True), ("user.email", False), ("user.email.domain", False), ("user", True),
    ("**.email", False), ("user.*", False), ("*.email", False), ("us*.em*", False),
    ("src.*", True), ("**", False), ("actor.email", True), ("src.na*", True),
    ("secret", False), ("secret.inner.x", False), ("sec*", False), ("secret.*", False),
    ("*", False), ("*.name", False),  # `*` can be `secret`; `*.name` can be `secret.name`
])
def test_may_reference_refuses_fields_and_globs_that_reach_a_masked_field(field, allowed):
    scope = DataScope([Grant("r", ["*"], None, ["user.email", "secret"])]).for_index("main")
    assert scope.may_reference(field) is allowed


@pytest.mark.parametrize("field, allowed", [
    ("*", True), ("*.name", True), ("user", True), ("*.email", False), ("user.na**", True),
    ("user.**", False), ("**", False), ("u*.e*", False), ("user.email*", False),
    ("**.name", False),  # can be `user.email.name`, which is inside the masked field
])
def test_may_reference_with_one_leaf_mask(field, allowed):
    scope = DataScope([Grant("r", ["*"], None, ["user.email"])]).for_index("main")
    assert scope.may_reference(field) is allowed


def test_may_reference_follows_the_every_role_rule():
    scope = DataScope([Grant("a", ["*"], None, ["user.email", "x"]),
                       Grant("b", ["*"], None, ["user.email", "y"])]).for_index("main")
    assert not scope.may_reference("user.email") and not scope.may_reference("user.*")
    assert scope.may_reference("x") and scope.may_reference("y") and scope.may_reference("x*")


# --- built-in indexes ----------------------------------------------------------------------------

def test_builtin_indexes_come_from_permissions_never_from_patterns(auth, access, store):
    store.create("roles", {"name": "everything", "permissions": ["query:run"],
                           "indexes": ["*"]})
    store.create("roles", {"name": "auditor", "permissions": ["query:run", "audit:read"]})
    plain = make_user(auth, store, "plain", ["everything"])
    auditor = make_user(auth, store, "auditor", ["auditor"])
    scope = access.data_scope(plain)
    for index in ("_audit", "_usage", "_detections", "_anything"):
        assert not scope.allows(index)
    audit_scope = access.data_scope(auditor)
    assert audit_scope.indexes == ["_audit"] and audit_scope.allows("_audit")
    assert not audit_scope.allows("_usage") and not audit_scope.allows("main")


def test_restriction_and_masks_of_a_role_apply_to_its_builtin_indexes(auth, access, store):
    store.create("roles", {"name": "soc-eu", "permissions": ["query:run", "alerts:read"],
                           "indexes": ["prod-*"], "restriction_filter": EU,
                           "masked_fields": ["user.email"]})
    principal = make_user(auth, store, "pat", ["soc-eu"])
    detections = access.data_scope(principal).for_index("_detections")
    assert detections.allowed and detections.restriction_filters == [EU]
    assert detections.is_masked("user.email")


# --- adding a role ---------------------------------------------------------------------------------

def test_adding_a_role_never_hides_an_index_or_narrows_or_masks_more(auth, access, store):
    base = [("eu", ["prod-*"], EU, ["user.email"])]
    extras = [("us", ["prod-*"], US, ["user.email", "src.ip"]),
              ("dev", ["dev-*"], "team=blue", ["host.name"]),
              ("aws", ["prod-aws"], None, None),
              "reader", "ingest", "analyst"]
    before = access.data_scope(make_user(auth, store, "before", base))
    probes = ["prod-aws", "prod-okta", "dev-1", "main", "_detections", "_audit"]
    fields = ["user.email", "src.ip", "host.name", "message"]
    for number, extra in enumerate(extras):
        after = access.data_scope(make_user(auth, store, "after%d" % number, base + [extra]))
        for index in probes:
            old, new = before.for_index(index), after.for_index(index)
            if not old.allowed:
                continue
            assert new.allowed, "adding %r hid %s" % (extra, index)
            if old.unrestricted:
                assert new.unrestricted
            elif not new.unrestricted:
                assert set(old.restriction_filters) <= set(new.restriction_filters)
            for field in fields:
                if not old.is_masked(field):
                    assert not new.is_masked(field), "adding %r masked %s" % (extra, field)


def test_adding_a_role_never_unmasks_beyond_what_the_roles_together_allow(auth, access, store):
    masked_everywhere = ("m1", ["prod-*"], None, ["user.email", "card.number"])
    also_masks_email = ("m2", ["prod-*", "dev-*"], None, ["user.email"])
    other_index = ("m3", ["dev-*"], None, None)
    principal = make_user(auth, store, "pat", [masked_everywhere, also_masks_email, other_index])
    scope = access.data_scope(principal)
    prod = scope.for_index("prod-aws")
    # No role that grants prod-* shows user.email, so it stays masked there.
    assert prod.is_masked("user.email")
    # m2 shows card.number in prod-*, so it is visible: the roles together allow it.
    assert not prod.is_masked("card.number")
    # m3 grants dev-* with no masks, which unmasks dev-* only.
    assert not scope.for_index("dev-1").is_masked("user.email")
    # The flat view never shows more than that.
    assert "user.email" in scope.masked_fields


def test_a_restricted_role_added_to_an_unrestricted_one_changes_nothing(auth, access, store):
    alone = access.data_scope(make_user(auth, store, "a", ["analyst"]))
    both = access.data_scope(make_user(auth, store, "b", [
        "analyst", ("eu", ["prod-*"], EU, ["user.email"])]))
    for index in ("prod-aws", "main", "_detections"):
        assert both.for_index(index).unrestricted == alone.for_index(index).unrestricted is True
        assert not both.for_index(index).is_masked("user.email")
    assert both.restriction_filters == [] and both.masked_fields == [] and both.uniform


# --- globs -------------------------------------------------------------------------------------------

@pytest.mark.parametrize("pattern, name, expected", [
    ("*", "main", True), ("prod-*", "prod-aws", True), ("prod-*", "prod-", True),
    ("prod-*", "prod", False), ("prod-*", "xprod-aws", False), ("*-eu", "logs-eu", True),
    ("a*c*e", "abcde", True), ("a*c*e", "abde", False), ("main", "main", True),
    ("main", "main2", False), ("ma.n", "main", False), ("a.b", "a.b", True),
    ("*", "_audit", False), ("_*", "_audit", False), ("_audit", "_audit", False),
    ("prod-[ab]", "prod-a", False), ("prod-?", "prod-a", False), ("prod-*", "prod-a\nb", True),
])
def test_index_pattern_matching(pattern, name, expected):
    assert globs.index_matches(pattern, name) is expected


@pytest.mark.parametrize("glob, field, expected", [
    ("user.email", "user.email", True), ("user.email", "user.emails", False),
    ("user.*", "user.email", True), ("user.*", "user.address.city", False),
    ("user.**", "user.address.city", True), ("**.password", "a.b.password", True),
    ("**.password", "password", True), ("**password", "password", True),
    ("**.password", "xpassword", False), ("**.password", "a.xpassword", False),
    ("a.**.x", "a.x", True), ("a.**.x", "a.b.c.x", True), ("a.**.x", "x", False),
    ("a.**", "a.b", True), ("a.**", "a.b.c", True), ("a.**", "a", False), ("a.**", "ab.c", False),
    ("*.email", "user.email", True), ("*.email", "a.b.email", False), ("*", "a.b", False),
    ("**", "a.b", True), ("user.em*", "user.email", True), ("user.e.ail", "user.email", False),
])
def test_field_glob_matching(glob, field, expected):
    assert globs.field_matches(glob, field) is expected


# --- `**` reads as it does in the query language ----------------------------------------------

DEEP = ["**.password"]


def deep_scope(masks=DEEP):
    return DataScope([Grant("r", ["*"], None, masks)]).for_index("main")


def test_double_star_dot_name_hides_a_top_level_field():
    scope = deep_scope()
    assert scope.is_masked("password")
    assert scope.mask_event({"password": "hunter2", "user": "ana"}) == {"user": "ana"}
    # a flattened event, and an object of that name with what is inside it
    assert scope.mask_event({"password": {"hash": "x", "set_at": 1}, "n": 1}) == {"n": 1}
    assert scope.is_masked("password.hash")


def test_double_star_dot_name_hides_a_nested_field_at_any_depth():
    scope = deep_scope()
    for path in ("a.password", "a.b.password", "a.b.c.d.password"):
        assert scope.is_masked(path), path
    event = {"password": "1", "user": {"password": "2", "name": "ana",
                                       "old": [{"password": "3", "at": 1}]},
             "a.b.password": "4", "ok": True}
    assert scope.mask_event(event) == {"user": {"name": "ana", "old": [{"at": 1}]}, "ok": True}


def test_double_star_dot_name_leaves_a_different_leaf_name_alone():
    scope = deep_scope()
    for path in ("passwords", "password_hint", "xpassword", "a.xpassword", "a.password2",
                 "passwordless.enabled", "pass", "a.b"):
        assert not scope.is_masked(path), path
    event = {"password_hint": "pet", "xpassword": 1, "user": {"passwords": 2}}
    assert scope.mask_event(event) == event


@pytest.mark.parametrize("field", ["password", "password.hash", "**.password", "pass*", "p*",
                                   "*", "**", "*word", "passwor?".replace("?", "*")])
def test_may_reference_refuses_a_query_on_the_top_level_field(field):
    assert not deep_scope().may_reference(field)


@pytest.mark.parametrize("field", ["passwords", "user.name", "xpassword", "user.pass", "q*",
                                   "password_*"])
def test_may_reference_still_allows_fields_the_deep_mask_cannot_reach(field):
    assert deep_scope().may_reference(field)


def test_a_dot_double_star_covers_everything_under_a_but_not_a_itself():
    scope = deep_scope(["a.**"])
    assert scope.is_masked("a.b") and scope.is_masked("a.b.c") and scope.is_masked("a.b.c.d")
    assert not scope.is_masked("a") and not scope.is_masked("ab") and not scope.is_masked("b.a")
    # the object is emptied, and an object that masking emptied goes with what it held:
    # `{}` would say that something is hidden there. An `a` that was stored empty stays,
    # and a scalar `a` is not under `a`, so it stays
    assert scope.mask_event({"a": {"b": 1, "c": {"d": 2}}, "n": 1}) == {"n": 1}
    assert scope.mask_event({"a": {}, "n": 1}) == {"a": {}, "n": 1}
    assert scope.mask_event({"a": "scalar", "a.b": 2}) == {"a": "scalar"}
    assert not scope.may_reference("a.b") and not scope.may_reference("a.*")
    assert scope.may_reference("a") and scope.may_reference("b.c")


def test_double_star_alone_covers_every_field():
    scope = deep_scope(["**"])
    for path in ("a", "a.b", "a.b.c", "_time", "password"):
        assert scope.is_masked(path) and not scope.may_reference(path)
    assert scope.mask_event({"a": 1, "b": {"c": 2}}) == {}
    assert not scope.may_reference("*") and not scope.may_reference("x*")


def test_double_star_in_the_middle_spans_zero_or_more_segments():
    scope = deep_scope(["http.**.token"])
    assert scope.is_masked("http.token") and scope.is_masked("http.request.auth.token")
    assert not scope.is_masked("token") and not scope.is_masked("http.tokens")
    assert not scope.may_reference("http.token") and not scope.may_reference("http.*")
    assert scope.may_reference("http.method")


def test_mask_globs_match_exactly_what_the_same_glob_matches_in_a_query():
    from trailgrep.query.predicate import field_glob
    names = ["a", "b", "x", "password", "user", "ab"]
    paths = [".".join(parts) for size in (1, 2, 3)
             for parts in itertools.product(names[:5], repeat=size)] + ["ab.x", "xpassword"]
    patterns = ["**.password", "**.x", "**x", "a.**", "**", "*", "a.**.x", "**.a.**.x", "*.x",
                "a.*", "**.**.x", "a**.x", "**.x*", "***.x", "a.*.**.b", "user.**.password",
                "**.user.*", "x.**"]
    for pattern in patterns:
        query = field_glob(pattern).fullmatch
        for path in paths:
            assert globs.field_matches(pattern, path) == (query(path) is not None), \
                (pattern, path)
    # and whenever one path matches two globs, they are reported as overlapping
    for left, right in itertools.product(patterns, repeat=2):
        if any(globs.field_matches(left, path) and globs.field_matches(right, path)
               for path in paths):
            assert globs.field_globs_overlap(left, right), (left, right)
    assert not globs.field_globs_overlap("**.password", "passw")
    assert not globs.field_globs_overlap("**.password", "*.email")
    assert globs.field_globs_overlap("**.password", "pass*")
    assert globs.field_globs_overlap(".".join(["**"] * 9) + ".x", "y")    # too involved: yes


def test_overlap_and_cover_helpers():
    assert globs.index_patterns_overlap("prod-*", "*-eu")
    assert globs.index_patterns_overlap("a*", "*b") and globs.index_patterns_overlap("*", "x")
    assert not globs.index_patterns_overlap("prod-*", "dev-*")
    assert not globs.index_patterns_overlap("main", "main2")
    assert globs.index_pattern_covers("*", "prod-*") and globs.index_pattern_covers("prod-*", "prod-aws-*")
    assert globs.index_pattern_covers("prod-*", "prod-aws") and globs.index_pattern_covers("a", "a")
    assert not globs.index_pattern_covers("prod-aws-*", "prod-*")
    assert not globs.index_pattern_covers("*-eu", "prod-*")
    assert globs.field_globs_overlap("user.*", "*.email")
    assert not globs.field_globs_overlap("user.*", "a.b.c")
    assert globs.field_globs_overlap("**", "a.b.c") and not globs.field_globs_overlap("*", "a.b")
    assert globs.ancestors("a.b.c") == ["a", "a.b", "a.b.c"]
    assert globs.is_system_index("_audit") and not globs.is_system_index("audit_")


# --- the flat view ---------------------------------------------------------------------------------

def test_flat_view_is_exact_for_nested_patterns_with_one_outcome():
    scope = DataScope([Grant("a", ["prod-*"], EU), Grant("b", ["prod-aws-*"], EU)])
    assert scope.uniform and scope.restriction_filters == [EU]


def test_flat_view_is_strict_when_patterns_overlap_partly():
    scope = DataScope([Grant("a", ["prod-*"], EU, ["x"]), Grant("b", ["*-eu"], None, ["y"])])
    # prod-eu is covered by both (unrestricted, nothing masked by both); the flat view
    # cannot say that, so it keeps the filter and every mask.
    assert scope.for_index("prod-eu").unrestricted
    assert not scope.for_index("prod-eu").is_masked("x")
    assert not scope.uniform
    assert scope.restriction_filters == ["(%s)" % EU] and scope.masked_fields == ["x", "y"]


def test_scope_serialization(auth, access, store):
    principal = make_user(auth, store, "pat", [("eu", ["prod-*"], EU, ["user.email"])])
    scope = access.data_scope(principal)
    assert scope.to_dict()["grants"] == [{"role": "eu", "indexes": ["prod-*"],
                                          "restriction_filter": EU,
                                          "masked_fields": ["user.email"]}]
    assert scope.for_index("prod-aws").to_dict() == {
        "index": "prod-aws", "allowed": True, "restriction_filters": [EU],
        "masked_fields": ["user.email"], "masks_exact": True}


# --- randomized checks against an independent model ---------------------------------------------

PATTERNS = ["*", "prod-*", "prod-aws", "prod-aws-*", "dev-*", "*-eu", "main"]
INDEXES = ["prod-aws", "prod-aws-1", "prod-okta", "prod-eu", "dev-1", "dev-eu", "main", "other"]
FILTERS = [None, "team=a", "team=b", "team=c"]
MASKS = [(), ("user.email",), ("user.*",), ("user.email", "src.ip"), ("**.ip",), ("user",)]
FIELDS = ["user.email", "user.name", "src.ip", "host.ip", "message", "user"]
EVENTS = [set(), {"team=a"}, {"team=b"}, {"team=c"}, {"team=a", "team=b"}]


def model_covers(grant, index):
    return any(re.fullmatch(".*".join(re.escape(part) for part in pattern.split("*")), index)
               for pattern in grant.indexes)


def model_masks(grant, field):
    parts = field.split(".")
    paths = [".".join(parts[:count]) for count in range(1, len(parts) + 1)]
    from trailgrep.query.predicate import field_glob     # the query language is the model
    for glob in grant.masked_fields:
        if any(field_glob(glob).fullmatch(path) for path in paths):
            return True
    return False


def model_sees_event(grant, index, event):
    return model_covers(grant, index) and (grant.restriction_filter is None
                                           or grant.restriction_filter in event)


def model_sees_field(grant, index, field):
    return model_covers(grant, index) and not model_masks(grant, field)


def flat_sees_event(scope, index, event):
    if not any(globs.index_matches(pattern, index) for pattern in scope.indexes):
        return False
    if not scope.restriction_filters:
        return True
    text = scope.restriction_filter
    for token in ("team=a", "team=b", "team=c"):
        text = text.replace(token, str(token in event))
    return bool(eval(text, {"__builtins__": {}}))  # only True/False/and/or/parentheses remain


def random_grants(rng, count):
    grants = []
    for number in range(count):
        grants.append(Grant("r%d" % number, rng.sample(PATTERNS, rng.randint(1, 2)),
                            rng.choice(FILTERS), rng.choice(MASKS)))
    return grants


def test_combination_equals_the_union_of_what_each_role_shows():
    rng = random.Random(20261220)
    for _ in range(400):
        grants = random_grants(rng, rng.randint(1, 4))
        scope = DataScope(grants)
        for index in INDEXES:
            exact = scope.for_index(index)
            assert exact.allowed == any(model_covers(grant, index) for grant in grants)
            assert scope.allows(index) == exact.allowed
            for event in EVENTS:
                visible = exact.allowed and (exact.unrestricted or any(
                    text in event for text in exact.restriction_filters))
                assert visible == any(model_sees_event(grant, index, event) for grant in grants)
            for field in FIELDS:
                shown = exact.allowed and not exact.is_masked(field)
                assert shown == any(model_sees_field(grant, index, field) for grant in grants)
                if exact.allowed and "*" not in field:
                    assert exact.may_reference(field) == shown


def test_adding_any_role_only_ever_adds_visibility_and_only_what_that_role_shows():
    rng = random.Random(7)
    for _ in range(300):
        grants = random_grants(rng, rng.randint(1, 3))
        extra = random_grants(rng, 1)[0]
        before, after = DataScope(grants), DataScope(grants + [extra])
        for index in INDEXES:
            old, new = before.for_index(index), after.for_index(index)
            assert new.allowed or not old.allowed                  # never hides an index
            for event in EVENTS:
                was = old.allowed and (old.unrestricted or bool(set(old.restriction_filters) & event))
                now = new.allowed and (new.unrestricted or bool(set(new.restriction_filters) & event))
                assert now or not was                               # never narrows
                if now and not was:                                 # anything new comes from the role
                    assert model_sees_event(extra, index, event)
            for field in FIELDS:
                was = old.allowed and not old.is_masked(field)
                now = new.allowed and not new.is_masked(field)
                assert now or not was                               # never masks more
                if now and not was:                                 # never unmasks beyond the roles
                    assert model_sees_field(extra, index, field)


def test_flat_view_never_shows_more_than_the_exact_scope_and_is_exact_when_uniform():
    rng = random.Random(99)
    uniform_seen = strict_seen = 0
    for _ in range(600):
        grants = random_grants(rng, rng.randint(1, 4))
        scope = DataScope(grants)
        uniform_seen += scope.uniform
        strict_seen += not scope.uniform
        for index in INDEXES:
            exact = scope.for_index(index)
            flat_allowed = any(globs.index_matches(pattern, index) for pattern in scope.indexes)
            assert flat_allowed == exact.allowed
            for event in EVENTS:
                visible = exact.allowed and (exact.unrestricted or bool(
                    set(exact.restriction_filters) & event))
                flat = flat_sees_event(scope, index, event)
                assert visible or not flat
                if scope.uniform:
                    assert flat == visible
            for field in FIELDS:
                flat_masked = globs.field_masked_by(scope.masked_fields, field)
                if exact.allowed:
                    assert flat_masked or not exact.is_masked(field)
                    if scope.uniform:
                        assert flat_masked == exact.is_masked(field)
    assert uniform_seen > 50 and strict_seen > 50  # both branches were exercised


def test_partition_groups_cover_exactly_the_readable_indexes():
    rng = random.Random(3)
    for _ in range(200):
        scope = DataScope(random_grants(rng, rng.randint(1, 4)))
        groups = scope.partition(INDEXES)
        names = list(itertools.chain.from_iterable(group[0] for group in groups))
        assert sorted(names) == sorted(index for index in INDEXES if scope.allows(index))
        assert len(set(names)) == len(names)
        for members, group_scope in groups:
            for index in members:
                exact = scope.for_index(index)
                assert exact.restriction_filters == group_scope.restriction_filters
                assert exact.mask_sets == group_scope.mask_sets


@pytest.mark.parametrize("stored, shown", [
    ({"n": 1, "user": {"email": "e"}}, {"n": 1}),
    ({"n": 1, "user": {"email": "e", "name": "ana"}}, {"n": 1, "user": {"name": "ana"}}),
    ({"n": 1, "user": {}}, {"n": 1, "user": {}}),
    ({"n": 1, "people": [{"email": "e"}]}, {"n": 1}),
    ({"n": 1, "people": [{"email": "e"}, {"name": "ana"}, {}]},
     {"n": 1, "people": [{"name": "ana"}, {}]}),
    ({"n": 1, "people": []}, {"n": 1, "people": []}),
    ({"n": 1, "people": [[{"email": "e"}]], "tags": [[], {}]}, {"n": 1, "tags": [[], {}]}),
    ({"n": 1, "user": [{"email": "a"}, "plain", {"email": "b", "id": 2}]},
     {"n": 1, "user": ["plain", {"id": 2}]}),
    ({"n": 1, "a": {"user": {"email": "e"}}}, {"n": 1, "a": {"user": {"email": "e"}}}),
    ({"n": 1, "deep": {"x": {"y": 1}}, "deeper": {"deep": 1}}, {"n": 1, "deeper": {"deep": 1}}),
    ({"secret": "s"}, {}),
    ({"user.email": "e", "user.name": "ana"}, {"user.name": "ana"}),
])
def test_what_masking_empties_goes_with_what_it_held(stored, shown):
    """An event whose `user` held only masked fields reads like one without `user`: an
    empty object or an empty list left behind would say that something is hidden there.
    What was stored empty stays as it was stored."""
    scope = deep_scope(["user.email", "people.email", "secret", "deep.**"])
    before = repr(stored)
    assert scope.mask_event(stored) == shown
    assert repr(stored) == before, "the stored event is not changed"

