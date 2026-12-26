"""A masked field stays masked in the lists that repeat it (`trailgrep.server.related`).

A Kubernetes audit event names the client address and every proxy after it. The source
writes the first to `ecs.source.ip` and all of them to `ecs.related.ip`. A role that
hides `ecs.source.ip` must not read the same address from `ecs.related.ip`: not in the
events a search returns, not by filtering or grouping on the list.

The events here are made by the real normaliser of the source, so the test fails when
the source changes what it writes.
"""

import pytest
from server_testlib import PASSWORD, make_app, stamp

from trailgrep.auth import Principal
from trailgrep.engine.fake import FakeEngine
from trailgrep.server import related, scoped
from trailgrep.server.scoped import Refused
from trailgrep.sources import get_source

CLIENT, PROXY = "203.0.113.9", "198.51.100.7"
SOURCE_TYPE = "k8s:audit"


def audit_event(number, addresses=(CLIENT, PROXY)):
    event = {"verb": "get", "user": {"username": "dev%d@example.com" % number},
             "sourceIPs": list(addresses),
             "objectRef": {"resource": "secrets", "namespace": "payments",
                           "name": "db-credentials"},
             "responseStatus": {"code": 200}}
    event["ecs"] = get_source(SOURCE_TYPE).normalize(event)
    event["_time"] = stamp(60 * (number + 1))
    event["_type"] = SOURCE_TYPE
    return event


@pytest.fixture
def app(tmp_path):
    engine = FakeEngine()
    engine.add("k8s", [audit_event(number) for number in range(3)])
    engine.add("other", [audit_event(7)])
    made = make_app(tmp_path, engine=engine)
    yield made
    made.close()


def person(app, name, *masks, **more):
    """A user whose one role reads `k8s` with these masked fields."""
    role = "role-%s" % name
    body = {"name": role, "permissions": ["query:run"], "indexes": ["k8s"],
            "masked_fields": list(masks)}
    body.update(more)
    app.store.create("roles", body)
    user = app.auth.create_user("%s@example.com" % name, PASSWORD, roles=[role])
    return Principal("user", user_id=user.id, username="%s@example.com" % name)


def text_of(result):
    return repr(result.to_dict())


def test_the_source_really_writes_the_address_twice(app):
    """What makes the rule necessary, seen by someone who may read everything."""
    found = app.query(Principal.system(), "_index=k8s").events
    assert len(found) == 3
    for event in found:
        assert event["ecs"]["source"]["ip"] == CLIENT
        assert event["ecs"]["related"]["ip"] == [CLIENT, PROXY]


@pytest.mark.parametrize("mask", ["ecs.source.ip", "ecs.source", "ecs.*.ip", "ecs.**.ip",
                                  "**.ip", "ecs.destination.ip", "ecs.s*.ip"])
def test_hiding_an_address_field_hides_the_list_of_all_addresses(app, mask):
    ann = person(app, "ann", mask)
    result = app.query(ann, "_index=k8s")
    assert len(result.events) == 3
    for event in result.events:
        assert "related" not in event["ecs"], mask
        assert event["ecs"]["event"]["action"] == "get"          # the rest is shown
        assert event["ecs"]["resource"]["name"] == "payments/db-credentials"
    if mask != "ecs.destination.ip":
        assert all("ip" not in event["ecs"].get("source", {}) for event in result.events)


def test_a_mask_on_another_field_leaves_the_list_alone(app):
    ann = person(app, "ann", "ecs.user.email", "ecs.resource.name")
    for event in app.query(ann, "_index=k8s").events:
        assert event["ecs"]["related"]["ip"] == [CLIENT, PROXY]
        assert event["ecs"]["source"]["ip"] == CLIENT
        assert "email" not in event["ecs"]["user"]


def test_the_vendors_own_field_is_a_different_path_and_stays_visible(app):
    """Stated plainly in the docs: a mask on the normalised field does not hide the
    field the vendor wrote. The address is still in `sourceIPs`, and a search for it
    still finds the event through that field."""
    ann = person(app, "ann", "ecs.source.ip")
    result = app.query(ann, "_index=k8s")
    assert all(event["sourceIPs"] == [CLIENT, PROXY] for event in result.events)
    assert len(app.query(ann, "_index=k8s %s" % CLIENT).events) == 3


def test_the_recommended_mask_on_the_vendors_field_hides_every_copy(app):
    """Masking the vendor's field removes the normalised copies with it
    (`trailgrep.server.derived`): the source address and the list of all addresses."""
    ann = person(app, "ann", "sourceIPs")
    result = app.query(ann, "_index=k8s")
    assert len(result.events) == 3
    assert CLIENT not in text_of(result) and PROXY not in text_of(result)
    for event in result.events:
        assert "sourceIPs" not in event and "source" not in event["ecs"]
        assert "related" not in event["ecs"]
    # A bare word searches every field in the engine; what matched only inside a hidden
    # field is dropped, and the answer is the one for a word that matches nothing.
    for word in (CLIENT, PROXY):
        hidden = app.query(ann, "_index=k8s %s" % word)
        assert hidden.events == [] and hidden.meta["matched"] == 0


@pytest.mark.parametrize("text", [
    "_index=k8s ecs.related.ip=%s" % CLIENT,
    "_index=k8s ecs.related.ip=*",
    "_index=k8s | stats count() by ecs.related.ip",
    "_index=k8s | stats values(ecs.related.ip)",
    "_index=k8s | fields ecs.related.ip",
    "_index=k8s ecs.related.*=%s" % CLIENT,
    "_index=k8s ecs.rel*.ip=%s" % CLIENT,
    "_index=k8s | where ecs.related.ip = \"%s\"" % CLIENT,
])
def test_a_query_cannot_name_the_hidden_list(app, text):
    ann = person(app, "ann", "ecs.source.ip")
    with pytest.raises(Refused) as refused:
        app.query(ann, text)
    assert refused.value.status == 403 and refused.value.code == "masked_field"
    assert "ecs.related.ip" in refused.value.message
    assert CLIENT not in refused.value.message
    # The same query is fine for a role that hides nothing a related list repeats.
    bo = person(app, "bo", "ecs.resource.name")
    app.query(bo, text)


def test_a_filter_on_the_list_is_no_way_to_probe_a_hidden_address(app):
    """Without the rule, `ecs.related.ip=<guess>` answers "3 events" for the right
    address and "0" for a wrong one, which reads the hidden value one guess at a time."""
    ann = person(app, "ann", "ecs.source.ip")
    for guess in (CLIENT, "203.0.113.200"):
        with pytest.raises(Refused):
            app.query(ann, "_index=k8s ecs.related.ip=%s | stats count()" % guess)


def test_roles_that_mask_differently_follow_the_usual_rule(app):
    """A field is hidden only when every role that covers the index hides it. The list
    follows the field: visible when the address is, hidden when it is."""
    app.store.create("roles", {"name": "strict", "permissions": ["query:run"],
                               "indexes": ["k8s"], "masked_fields": ["ecs.source.ip"]})
    app.store.create("roles", {"name": "open", "permissions": ["query:run"],
                               "indexes": ["k8s"]})
    user = app.auth.create_user("cy@example.com", PASSWORD, roles=["strict", "open"])
    cy = Principal("user", user_id=user.id, username="cy@example.com")
    for event in app.query(cy, "_index=k8s").events:
        assert event["ecs"]["source"]["ip"] == CLIENT
        assert event["ecs"]["related"]["ip"] == [CLIENT, PROXY]


def test_the_rule_holds_when_the_query_is_run_in_memory(app):
    """Two indexes that the roles restrict differently are scanned and merged in
    memory; the list is removed there as well, and only for the index that hides it."""
    app.store.create("roles", {"name": "strict", "permissions": ["query:run"],
                               "indexes": ["k8s"], "masked_fields": ["ecs.source.ip"]})
    app.store.create("roles", {"name": "open", "permissions": ["query:run"],
                               "indexes": ["other"]})
    user = app.auth.create_user("di@example.com", PASSWORD, roles=["strict", "open"])
    di = Principal("user", user_id=user.id, username="di@example.com")
    result = app.query(di, "verb=get")
    assert result.meta["notes"] == [
        "run in memory: your roles restrict the indexes read in different ways"]
    by_index = {}
    for event in result.events:
        by_index.setdefault(event["_index"], []).append(event)
    assert len(by_index["k8s"]) == 3 and len(by_index["other"]) == 1
    assert all("related" not in event["ecs"] for event in by_index["k8s"])
    assert by_index["other"][0]["ecs"]["related"]["ip"] == [CLIENT, PROXY]
    # A bare word under the mask: checked on what is left, which still holds `sourceIPs`.
    assert len(app.query(di, "_index=k8s %s" % PROXY).events) == 3


# -- the table and its helpers ------------------------------------------------------------

def test_the_table_covers_what_sources_may_write():
    """Every `related.*` list a source may write has a row, and every address field a
    source may write feeds `ecs.related.ip`. A source that gains one fails here until
    the table knows it."""
    from trailgrep.sources import _common
    lists = dict(related.LISTS)
    for path in sorted(_common.ALLOWED_FIELDS):
        if path.startswith("related."):
            assert "ecs." + path in lists, "no rule for the list ecs.%s" % path
        if path.endswith(".ip") and not path.startswith("related."):
            assert "ecs." + path in lists["ecs.related.ip"], path
    assert set(lists) == {"ecs.related.ip", "ecs.related.user", "ecs.related.hosts"}
    # The entity pages keep the same fact for their own choice of fields.
    from trailgrep.entities.fields import COPIES
    for copy, sources in COPIES.items():
        assert set(sources) <= set(related.feeders(copy)), copy
    assert related.feeders("ecs.source.ip") == ()


def test_strip_handles_nested_and_flattened_events_without_changing_its_input():
    nested = {"msg": "x", "ecs": {"source": {"port": 443},
                                  "related": {"ip": [CLIENT], "user": ["dev"]}}}
    shown = related.strip(nested, ("ecs.related.ip",))
    assert shown == {"msg": "x", "ecs": {"source": {"port": 443}, "related": {"user": ["dev"]}}}
    assert nested["ecs"]["related"]["ip"] == [CLIENT]            # the input is untouched
    both = related.strip(nested, ("ecs.related.ip", "ecs.related.user"))
    assert both == {"msg": "x", "ecs": {"source": {"port": 443}}}  # an emptied parent goes
    only = related.strip({"ecs": {"related": {"ip": [CLIENT]}}}, ("ecs.related.ip",))
    assert only == {}
    flat = {"msg": "x", "ecs.related.ip": [CLIENT], "ecs.related.ip.0": CLIENT,
            "ecs.related.ipv6": "kept"}
    assert related.strip(flat, ("ecs.related.ip",)) == {"msg": "x", "ecs.related.ipv6": "kept"}
    same = {"msg": "x", "ecs": {"related": "text"}}
    assert related.strip(same, ("ecs.related.ip",)) is same
    assert related.strip(same, ()) is same and related.strip(None, ("a",)) is None
    assert related.strip([1], ("a",)) == [1]


def test_names_follows_the_rule_for_fields_masked_by_name():
    hidden = ("ecs.related.ip",)
    for field in ("ecs.related.ip", "ecs.related.*", "ecs.rel*.ip", "**.ip", "ecs.**",
                  "ecs.related.**"):
        assert related.names(field, hidden) == "ecs.related.ip", field
    for field in ("ecs.related", "ecs.related.user", "ecs.source.port", "msg", "sourceIPs",
                  "ecs.related.ipx", "", None, 7):
        assert related.names(field, hidden) is None, field
    assert related.names("ecs.related.ip", ()) is None
    assert related.columns(["msg", "ecs.related.ip", "ecs.related.ip.0", "ecs.related.user"],
                           hidden) == ["msg", "ecs.related.user"]


def test_hidden_asks_the_scope_and_nothing_else(app):
    ann = person(app, "ann", "ecs.source.ip", "ecs.user.name", "ecs.url.domain")
    scope = app.access.context(ann).scope.for_index("k8s")
    assert related.hidden(scope) == ("ecs.related.ip", "ecs.related.user",
                                     "ecs.related.hosts")
    event = audit_event(1)
    shown = scoped.mask_event(scope, event)
    assert "related" not in shown["ecs"] and "name" not in shown["ecs"]["user"]
    assert event["ecs"]["related"]["ip"] == [CLIENT, PROXY]      # a copy was masked
    system = app.access.context(Principal.system()).scope.for_index("k8s")
    assert related.hidden(system) == () and scoped.mask_event(system, event) is event
