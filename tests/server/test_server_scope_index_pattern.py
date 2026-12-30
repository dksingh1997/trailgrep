"""A role that reads a part of the indexes is limited for every reader of stored alerts,
whatever its index pattern looks like.

`trailgrep.server.visibility.Visibility` decides once per request whether the caller's data
scope is limited. It used to ask the scope about one made-up index name and to call the
caller not limited when that name was allowed with no filter and no mask. A pattern that
happens to match the name (`v*`, `*-index`) passed for `*`, and everything that reads
stored alerts then showed such a role every alert: the list, one alert, a change, a
search of `_detections`, cases, Home. The search routes were right about the same role.

The whole server answers here (every route module, every service), through `App.handle`.
"""

import pytest
from scope_world import actors, add_role, key_event, raise_alerts, sign_in, whole_app

from trailgrep.auth.scope import DataScope, Grant
from trailgrep.server.visibility import OPEN, Visibility

READ = ["alerts:read", "alerts:write", "cases:read", "cases:write", "query:run",
        "indexes:read"]
#: Each matches the name that was asked about, and none of them the indexes `prod` and
#: `lab` the alerts were made from.
NARROW = ("v*", "vis*", "*-index", "*probe*", "*-*-*", "v*x")
#: Index names nobody has: whatever is asked about, a role that reads a part says no to
#: some name.
NAMES = ("visibility-probe-index", "prod", "lab", "vpn", "a", "z9", "x-y-z", "index",
         "prod-eu-1", "v")


@pytest.fixture
def app(tmp_path, logs, clock):
    made = whole_app(tmp_path, logs, clock)
    yield made
    made.close()


@pytest.fixture
def world(app, admin, clock):
    """Two alerts: alice's event is in `prod`, carol's in `lab`. A third index, `vpn`,
    holds an event and no alert."""
    ids = raise_alerts(app, admin, clock, [("prod", "alice", "deploy-bot"),
                                           ("lab", "carol", "deploy-bot")])
    app.engine.add("vpn", [{"_time": key_event(600)["_time"], "msg": "tunnel up",
                            "_id": "v0"}])
    return ids


def caller(app, admin, name, **scope):
    add_role(admin, name, READ, **scope)
    return sign_in(app, admin, "%s@example.com" % name, name)


def test_a_role_limited_to_one_index_sees_its_alerts_only(world, app, admin):
    """The control: this held before, and the search route held for `v*` too."""
    pat = caller(app, admin, "prod-only", indexes=["prod"])
    assert actors(pat.get("/v1/alerts").json_body()) == ["alice"]
    vic = caller(app, admin, "vpn-team", indexes=["v*"])
    for index in ("prod", "lab"):
        assert vic.post("/v1/query", {"query": "_index=%s *" % index}).status == 403
    found = vic.post("/v1/query", {"query": "*"}).json_body()
    assert [event["_index"] for event in found["events"]] == ["vpn"]


def test_no_pattern_makes_a_role_that_reads_a_part_pass_for_one_that_reads_all(world, app,
                                                                              admin):
    app.engine.add("detections", [{"_time": key_event(700)["_time"], "rule_id": "r",
                                   "title": "Access key created for deploy-bot by carol"}])
    for number, pattern in enumerate(NARROW):
        who = caller(app, admin, "narrow-%d" % number, indexes=[pattern])
        listed = who.get("/v1/alerts").json_body()
        assert (listed["total"], listed["items"]) == (0, []), (pattern, actors(listed))
        opened = who.get("/v1/alerts/" + world["alice"])
        assert opened.status == 404, (pattern, opened.status)
        changed = who.patch("/v1/alerts/" + world["carol"], {"action": "acknowledge"})
        assert changed.status == 404, (pattern, changed.status)
        many = who.patch("/v1/alerts", {"ids": sorted(world.values()),
                                        "action": "acknowledge"}).json_body()
        assert many["updated"] == 0 and len(many["failed"]) == 2, (pattern, many)
        searched = who.post("/v1/query", {"query": "_index=_detections *"})
        assert searched.status == 403, (pattern, searched.status)
        totals = who.get("/v1/alerts/metrics").json_body()["totals"]
        assert (totals["opened"], totals["open"]) == (0, 0), (pattern, totals)
    for alert_id in world.values():
        assert app.store.get("alerts", alert_id).body["status"] == "open"


def test_the_other_readers_of_alerts_follow(world, app, admin):
    """Cases and Home take the same answer: a case with an alert the caller may not see
    is not there, and Home counts no alert the alert list does not show."""
    made = admin.post("/v1/cases", {"title": "Keys for deploy-bot",
                                    "alerts": [world["alice"]]})
    assert made.status == 201, made.data()
    case_id = made.json_body()["id"]
    vic = caller(app, admin, "vpn-team", indexes=["v*"])
    assert vic.get("/v1/cases").json_body()["total"] == 0
    assert vic.get("/v1/cases/" + case_id).status == 404
    assert vic.patch("/v1/cases/" + case_id, {"severity": "low"}).status == 404
    linked = vic.post("/v1/cases", {"title": "Mine", "alerts": [world["carol"]]})
    assert linked.status in (403, 404), linked.status
    home = vic.get("/v1/home").json_body()["alerts"]
    assert sum(home["open"].values()) == 0 and home["total_14d"] == 0, home
    # And they still show a caller who reads everything what there is.
    assert admin.get("/v1/cases").json_body()["total"] == 1
    assert sum(admin.get("/v1/home").json_body()["alerts"]["open"].values()) == 2


def tool(app, key, name, arguments):
    """One MCP tool call with an API key, through the server's `/mcp` route."""
    from trailgrep.api import Request
    from trailgrep.mcp import http as mcp_http
    from trailgrep.mcp.server import PROTOCOL_VERSION
    from trailgrep.mcp.testing import modern_meta
    body = {"jsonrpc": "2.0", "id": 1, "method": "tools/call",
            "params": {"name": name, "arguments": arguments, "_meta": modern_meta()}}
    headers = {"content-type": "application/json", "mcp-protocol-version": PROTOCOL_VERSION,
               "accept": "application/json, text/event-stream", "mcp-method": "tools/call",
               "mcp-name": mcp_http.encode_header_value(name),
               "authorization": "Bearer " + key}
    response = app.handle(Request.build("POST", "/mcp", json_body=body, headers=headers))
    assert response.status == 200, response.json_body()
    result = response.json_body()["result"]
    return result["structuredContent"], result["isError"]


def test_the_agent_tools_follow(world, app, admin):
    for name, pattern in (("vpn-agent", "v*"), ("prod-agent", "prod")):
        app.store.create("roles", {"name": name, "indexes": [pattern], "permissions": [
            "agents:use", "alerts:read", "cases:read", "query:run", "indexes:read"]})
    keys = {}
    for name in ("vpn-agent", "prod-agent"):
        user = app.auth.create_user(name + "-bot", roles=[name], type="service")
        keys[name], _ = app.auth.keys.create(user.id, "agent key", roles=[name])
    listed, failed = tool(app, keys["prod-agent"], "list_alerts", {})
    assert not failed and listed["returned"] == 1, "the control: one alert was made in prod"
    listed, failed = tool(app, keys["vpn-agent"], "list_alerts", {})
    assert not failed and (listed["returned"], listed["alerts"]) == (0, []), listed
    for alert_id in world.values():
        found, failed = tool(app, keys["vpn-agent"], "get_alert", {"id": alert_id})
        assert failed and "alice" not in str(found) and "carol" not in str(found), found


def test_a_role_that_reads_every_index_still_sees_alerts_as_stored(world, app, admin):
    app.engine.add("detections", [{"_time": key_event(700)["_time"], "rule_id": "r",
                                   "title": "Access key created for deploy-bot by carol"}])
    add_role(admin, "rows-of-alice", READ, indexes=["*"],
             restriction_filter="userIdentity.userName=alice")
    add_role(admin, "no-address", READ, indexes=["*"], masked_fields=["sourceIPAddress"])
    for name, roles in (("everything", None), ("all-of-them", None),
                        ("both", ("rows-of-alice", "no-address"))):
        if roles is None:
            who = caller(app, admin, name, indexes=["*"] if name == "everything" else ["**"])
        else:
            # One role without a filter and one without masks: together they leave
            # neither, by the rules for several roles (docs: roles and permissions).
            who = sign_in(app, admin, "%s@example.com" % name, *roles)
        listed = who.get("/v1/alerts").json_body()
        assert actors(listed) == ["alice", "carol"], name
        assert all("redacted" not in item for item in listed["items"]), name
        assert who.post("/v1/query", {"query": "_index=_detections *"}).status == 200, name


def test_a_role_with_a_filter_or_a_mask_on_every_index_is_limited(world, app, admin):
    rows = caller(app, admin, "rows-of-alice", indexes=["*"],
                  restriction_filter="userIdentity.userName=alice")
    assert actors(rows.get("/v1/alerts").json_body()) == ["alice"]
    assert rows.post("/v1/query", {"query": "_index=_detections *"}).status in (400, 403)
    masked = caller(app, admin, "no-address", indexes=["*"],
                    masked_fields=["sourceIPAddress"])
    shown = masked.get("/v1/alerts/" + world["alice"]).json_body()
    assert "sample_events" in shown["redacted"]
    assert all("sourceIPAddress" not in event for event in shown["sample_events"])


# --------------------------------------------------------------------------- the rule


def grants(*parts):
    return DataScope([Grant("r%d" % number, indexes, restriction, masked)
                      for number, (indexes, restriction, masked) in enumerate(parts)])


@pytest.mark.parametrize("pattern", NARROW + ("prod", "prod-*", "*a*", "p*d", "?", "v**"))
def test_a_pattern_that_is_not_every_index_is_limited(pattern):
    view = Visibility(grants(([pattern], None, ())))
    assert view.unrestricted is False and view.fingerprint() != OPEN
    assert view.may_read_output(OPEN) is False


@pytest.mark.parametrize("scope, open_", [
    (grants((["*"], None, ())), True),
    (grants((["**"], None, ())), True),
    (grants((["prod", "*"], None, ())), True),
    (grants((["v*"], None, ()), (["*"], None, ())), True),
    (grants((["*"], "team=a", ()), (["*"], None, ("user.email",))), True),
    (grants((["*"], "team=a", ())), False),
    (grants((["*"], None, ("user.email",))), False),
    (grants((["*"], "team=a", ("user.email",))), False),
    (grants((["*"], "team=a", ()), (["*"], "team=b", ())), False),
    (grants((["*"], "team=a", ()), (["v*"], None, ())), False),
    (grants((["*"], None, ("user.email",)), (["visibility-probe-index"], None, ())), False),
    (grants(([], None, ())), False),
    (grants(), False),
])
def test_not_limited_means_every_index_with_no_filter_and_no_mask(scope, open_):
    view = Visibility(scope)
    assert view.unrestricted is open_
    if open_:
        # What the flag says is what the scope says about any name one can think of.
        for name in NAMES:
            found = scope.for_index(name)
            assert found.allowed and not found.restriction_filters and not found.mask_sets


def test_a_scope_that_cannot_say_what_it_grants_is_limited():
    class Silent(object):
        def for_index(self, index):
            return DataScope([Grant("all", ["*"])]).for_index(index)

    class Broken(Silent):
        @property
        def grants(self):
            raise RuntimeError("no answer")

    class Odd(Silent):
        grants = [object()]

    alert = {"id": "a1", "rule_name": "R", "title": "T", "samples": [{"a": 1}]}
    for scope in (Silent(), Broken(), Odd()):
        view = Visibility(scope)
        assert view.unrestricted is False
        assert view.alert(alert) is None, "an alert that does not say where it came from"
    assert Visibility(None).unrestricted is True, "no scope object: the system itself"


def test_every_event_is_for_an_index_without_a_filter():
    scope = grants((["prod"], None, ()), (["lab"], "team=a", ()),
                   (["trail"], None, ("user.email",)))
    view = Visibility(scope)
    assert view.every_event("prod") and view.every_event("prod", whole=True)
    assert not view.every_event("lab") and not view.every_event("lab", whole=True)
    assert view.every_event("trail") and not view.every_event("trail", whole=True)
    assert not view.every_event("other"), "an index outside the scope"
    assert Visibility(None).every_event("lab", whole=True)
    assert Visibility.of(object()).every_event("prod") is False

    class Broken(object):
        grants = ()

        def for_index(self, index):
            raise RuntimeError("no answer")

    assert Visibility(Broken()).every_event("prod") is False
