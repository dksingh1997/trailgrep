"""The SDK and the API agree: every SDK method calls a route that exists, and every route
of the API has an SDK method, apart from the ones a script has no use for."""

import inspect

import pytest

from trailgrep.api.http import ApiError as RouteError
from trailgrep.api.router import Router
from trailgrep.api.routes import load_all
from trailgrep.sdk import Client
from trailgrep.sdk.resources import Group

from sdk_testlib import FakeTransport

ELASTIC = "/v1/collect/elastic/{receiver_id}"
# Routes no SDK method calls, with the reason.
NOT_IN_SDK = {
    # single sign-on is a browser's round trip to the identity provider
    ("GET", "/v1/auth/oidc/start"), ("GET", "/v1/auth/oidc/callback"),
    # the live tail is one operation with two spellings; the SDK sends the POST
    ("GET", "/v1/query/tail"),
    # the MCP endpoint speaks JSON-RPC to agents
    ("POST", "/mcp"), ("GET", "/mcp"), ("DELETE", "/mcp"),
    # Splunk HEC receivers: senders speak HEC, not this SDK
    ("POST", "/services/collector"), ("POST", "/services/collector/event"),
    ("POST", "/services/collector/event/1.0"), ("POST", "/services/collector/raw"),
    ("POST", "/services/collector/raw/1.0"), ("GET", "/services/collector/health"),
    ("GET", "/services/collector/health/1.0"),
    # OTLP receivers: an OpenTelemetry collector or SDK sends to them
    ("POST", "/v1/collect/otlp/{receiver_id}/v1/logs"), ("POST", "/v1/collect/otlp/v1/logs"),
    # the Elasticsearch-compatible receiver: log shippers speak the bulk API to it
    ("GET", ELASTIC), ("GET", ELASTIC + "/_cluster/health"),
    ("POST", ELASTIC + "/_bulk"), ("PUT", ELASTIC + "/_bulk"),
    ("POST", ELASTIC + "/{index}/_bulk"), ("PUT", ELASTIC + "/{index}/_bulk"),
    ("GET", ELASTIC + "/{rest:path}"), ("POST", ELASTIC + "/{rest:path}"),
    ("PUT", ELASTIC + "/{rest:path}"), ("DELETE", ELASTIC + "/{rest:path}"),
}
SCIM = "/scim/v2/{rest:path}"


@pytest.fixture(scope="module")
def router():
    made = Router()
    load_all(made, strict=True)
    return made


def groups(client):
    found = {"": client}
    for name, value in vars(client).items():
        if isinstance(value, Group):
            found[name] = value
    return found


def sdk_methods(client):
    """`(label, bound method)` for every public operation of the client."""
    skip = {"request", "exchange", "get", "post", "put", "patch", "delete", "paginate",
            "second_step"}   # `second_step` is reached through the three auth.mfa_* methods
    for group_name, group in sorted(groups(client).items()):
        for name, member in inspect.getmembers(group, predicate=inspect.ismethod):
            if name.startswith("_") or (group_name == "" and name in skip):
                continue
            yield ("%s.%s" % (group_name, name)).lstrip("."), member
        if callable(group) and group_name:
            yield group_name + ".__call__", group.__call__


def placeholder(parameter):
    name = parameter.name
    if name in ("rows",):
        return [{"a": "1"}]
    if name in ("ids", "alert_ids", "roles", "panels"):
        return ["x"]
    if name in ("body", "draft", "pin", "document", "dashboard", "report"):
        return {"name": "x"}
    if name == "archive":
        return b"x"
    if name == "events":
        return [{"msg": "x"}]
    if name in ("n", "version"):
        return 3
    return "x"


def call_with_placeholders(method):
    arguments = {}
    for parameter in inspect.signature(method).parameters.values():
        if parameter.kind in (parameter.VAR_KEYWORD, parameter.VAR_POSITIONAL):
            continue
        if parameter.default is parameter.empty:
            arguments[parameter.name] = placeholder(parameter)
    result = method(**arguments)
    if inspect.isgenerator(result) or hasattr(result, "__next__"):
        list(result)


SESSION = {"set-cookie": "trailgrep_session=pls_test; Path=/; HttpOnly\ntrailgrep_csrf=c; Path=/"}
HALF_SESSION = {"set-cookie": "trailgrep_mfa=half; Path=/v1/auth/mfa; HttpOnly"}


def signed_in(method):
    """Call a method that needs a session or a half-session, with a scripted server:
    the sign-in is refused for its second step, and every later answer starts a
    session."""
    client = method.__self__ if isinstance(method.__self__, Client) else \
        method.__self__._client
    outer = client.transport
    script = FakeTransport(
        (403, {"error": {"code": "mfa_required", "message": "A code is needed."},
               "mfa": {"csrf_token": "c"}}, HALF_SESSION),
        (200, {"user": {"id": "usr_1"}}, SESSION))
    client.transport = script
    try:
        if method.__name__ == "login":
            method("dana", "a password", code="123456")
        elif method.__name__ == "logout":
            client.session_token = "pls_test"
            method()
        else:
            with pytest.raises(Exception) as caught:
                client.login("dana", "a password")
            assert caught.value.code == "mfa_required"
            call_with_placeholders(method)
    finally:
        client.transport = outer
        client.session_token = None
        outer.calls.extend(script.calls)


# Methods whose arguments cannot be guessed from their names.
SPECIAL = {
    "login": signed_in, "logout": signed_in,
    "auth.mfa_verify": signed_in, "auth.mfa_setup": signed_in,
    "auth.mfa_setup_confirm": signed_in,
    "rules.wait_backtest": lambda method: method("bt_x"),
    # a generator that does not end by itself: two calls of the tail, then stop
    "query.follow": lambda method: list(method("x", polls=2)),
    "lookups.create": lambda method: method("x", rows=[{"a": "1"}]),
    "lookups.put": lambda method: method("x", data=b"a\n1\n", format="csv"),
    "lookups.append": lambda method: method("x", data="a\n1\n"),
    "health.part": lambda method: method("engine"),
    # with and without a playbook: two routes behind one method
    "playbooks.runs": lambda method: (method(), method("x")),
    "playbooks.iter_runs": lambda method: (list(method()), list(method("x"))),
}


def call_one(label, method):
    if label in SPECIAL:
        SPECIAL[label](method)
    else:
        call_with_placeholders(method)


def test_every_sdk_method_calls_a_route_that_exists(router):
    transport = FakeTransport((200, {"items": [], "next": None, "job_id": "j", "status": "done",
                                     "rows": None, "events": [], "meta": {}}))
    client = Client(transport=transport, api_key="tgk_" + "0" * 32)
    missing = []
    count = 0
    for label, method in sdk_methods(client):
        before = len(transport.calls)
        call_one(label, method)
        count += 1
        assert len(transport.calls) > before, "%s sent no request" % label
        for call in transport.calls[before:]:
            try:
                router.match(call["method"], call["path"])
            except RouteError as err:
                missing.append("%s -> %s %s (%s)" % (label, call["method"], call["path"],
                                                     err.message))
    assert not missing, "\n".join(missing)
    assert count > 150


def test_every_route_has_an_sdk_method(router):
    transport = FakeTransport((200, {"items": [], "next": None, "job_id": "j", "status": "done",
                                     "rows": None, "events": [], "meta": {}}))
    client = Client(transport=transport)
    for label, method in sdk_methods(client):
        call_one(label, method)
    reached = set()
    for call in transport.calls:
        route, _ = router.match(call["method"], call["path"])
        reached.add((route.method, route.pattern))
    uncovered = []
    for route in router.routes():
        key = (route.method, route.pattern)
        if key in reached or key in NOT_IN_SDK or route.pattern == SCIM:
            continue
        uncovered.append("%s %s" % key)
    assert not uncovered, "routes with no SDK method:\n" + "\n".join(sorted(uncovered))


def test_the_exclusion_list_names_real_routes(router):
    known = {(route.method, route.pattern) for route in router.routes()}
    assert NOT_IN_SDK <= known
