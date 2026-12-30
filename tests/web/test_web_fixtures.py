"""The fixtures in web/mock/ are what the real server answers.

Checks: every file is valid JSON, every endpoint the API client calls has a fixture,
the fixtures marked "server" are byte for byte what `trailgrep.server.App` answers over the
demo data when it is asked again now (web/mockgen/build.py --check captures afresh), the
ones marked "written" say why they are not captured, the data rules hold, and the README
lists every endpoint.
"""

import json
import os
import re
import subprocess
import sys

ROOT = os.path.dirname(os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
WEB = os.path.join(ROOT, "web")
MOCK = os.path.join(WEB, "mock")
ENDPOINT_RE = re.compile(r'^\s+([A-Za-z0-9]+): \["([A-Z]+)", "([^"]+)"\],\s*$', re.MULTILINE)


def endpoints():
    with open(os.path.join(WEB, "lib", "endpoints.js"), "r", encoding="utf-8") as handle:
        return ENDPOINT_RE.findall(handle.read())


def fixture_name(method, template):
    parts = [p[1:-1].upper() if p.startswith("{") else p for p in template.split("/") if p]
    return "%s_%s.json" % (method, "_".join(parts))


def load(name):
    with open(os.path.join(MOCK, name), "r", encoding="utf-8") as handle:
        return json.load(handle)


def test_every_fixture_is_valid_json():
    names = [n for n in os.listdir(MOCK) if n.endswith(".json")]
    assert len(names) > 100
    for name in names:
        load(name)


def test_the_endpoint_table_is_readable_and_has_no_duplicates():
    table = endpoints()
    assert len(table) > 120
    with open(os.path.join(WEB, "lib", "endpoints.js"), "r", encoding="utf-8") as handle:
        body = handle.read().split("export const ENDPOINTS")[1].split("});")[0]
    entries = [line for line in body.splitlines() if re.match(r"^\s+[A-Za-z0-9]+:", line)]
    assert len(entries) == len(table), "an ENDPOINTS line is not in the one-line form the tests read"
    assert len(set(name for name, _m, _p in table)) == len(table)
    assert len(set((m, p) for _n, m, p in table)) == len(table)


def test_every_endpoint_the_client_calls_has_a_fixture():
    missing = [fixture_name(m, p) for _n, m, p in endpoints() if not os.path.isfile(os.path.join(MOCK, fixture_name(m, p)))]
    assert missing == []


def test_every_fixture_belongs_to_an_endpoint_or_is_a_support_file():
    expected = set(fixture_name(m, p) for _n, m, p in endpoints())
    extra = [n for n in os.listdir(MOCK) if n.endswith(".json") and not n.startswith("_") and n not in expected]
    assert extra == []
    assert sorted(n for n in os.listdir(MOCK) if n.startswith("_")) == ["_details.json", "_entity_risk.json", "_events.json", "_first_run.json", "_me.json", "_meta.json", "_second_step.json"]


def test_meta_lists_the_same_endpoints():
    meta = load("_meta.json")
    assert meta["anchor"] == "2026-12-24T12:00:00Z"
    assert [(e["name"], e["method"], e["path"]) for e in meta["endpoints"]] == endpoints()
    assert all(e["fixture"] == fixture_name(e["method"], e["path"]) for e in meta["endpoints"])


def test_the_fixtures_are_what_the_server_answers():
    """build.py --check starts the real server in process, calls every endpoint it can
    and compares each answer with the file on disk."""
    done = subprocess.run([sys.executable, os.path.join(WEB, "mockgen", "build.py"), "--check"], capture_output=True, text=True, cwd=ROOT)
    assert done.returncode == 0, done.stdout + done.stderr


def test_meta_says_where_each_fixture_came_from():
    entries = dict(((e["method"], e["path"]), e) for e in load("_meta.json")["endpoints"])
    assert all(e["source"] in ("server", "written") for e in entries.values())
    assert all(e.get("why") for e in entries.values() if e["source"] == "written"), "a written fixture says why it was not captured"
    # Everything the shell, Home, Search, sign-in and first-run setup read is captured.
    for key in [("GET", "/v1/auth/status"), ("POST", "/v1/auth/login"), ("POST", "/v1/auth/logout"), ("POST", "/v1/auth/setup"),
                ("GET", "/v1/me"), ("GET", "/v1/home"), ("POST", "/v1/query"), ("POST", "/v1/query/validate"),
                ("POST", "/v1/query/suggest"), ("POST", "/v1/query/histogram"), ("POST", "/v1/query/export"),
                ("GET", "/v1/query/context"), ("GET", "/v1/query/history"), ("GET", "/v1/query/jobs"),
                ("GET", "/v1/indexes"), ("GET", "/v1/indexes/{name}/fields"), ("POST", "/v1/saved-queries"),
                ("GET", "/v1/dashboards"), ("GET", "/v1/dashboards/{id}"), ("PUT", "/v1/dashboards/{id}"), ("POST", "/v1/dashboards")]:
        assert entries[key]["source"] == "server", key
    assert sum(1 for e in entries.values() if e["source"] == "server") >= 45


def test_role_fixtures_hold_only_permissions_the_server_knows():
    known = set(item["name"] for item in load("GET_v1_permissions.json")["items"])
    me = load("_me.json")
    assert sorted(me) == ["admin", "analyst", "detection_engineer", "ingest", "reader"]
    for role, answer in me.items():
        assert [r["name"] for r in answer["roles"]] == [role]
        for name in answer["permissions"]:
            assert name in known or name == "*" or name.endswith(":*"), (role, name)
    assert "saved_queries:write" not in known and "reports:read" not in known


def test_pages_ask_only_for_permissions_the_server_has():
    """Every permission named by the navigation, the routes and the shell, Home, Search
    and sign-in pages is in the server's catalogue (src/trailgrep/auth/permissions.py)."""
    src = os.path.join(ROOT, "src")
    if src not in sys.path:
        sys.path.insert(0, src)
    from trailgrep.auth import permissions

    known = set(permissions.PERMISSIONS)
    assert "query:run" in known and "saved_queries:write" not in known
    name = re.compile(r'"([a-z_]+:[a-z_*]+)"')
    asked = {}

    with open(os.path.join(WEB, "routes.js"), "r", encoding="utf-8") as handle:
        routes = handle.read()
    listed = re.findall(r"permissions:\s*\[([^\]]*)\]", routes)
    assert len(listed) >= 20
    for inner in listed:
        for found in name.findall(inner):
            asked.setdefault(found, set()).add("routes.js")

    places = [os.path.join(WEB, "app.js")]
    for folder in ("shell", "components", "lib", os.path.join("pages", "home"), os.path.join("pages", "search"), os.path.join("pages", "auth")):
        for file in sorted(os.listdir(os.path.join(WEB, folder))):
            if file.endswith(".js"):
                places.append(os.path.join(WEB, folder, file))
    for path in places:
        with open(path, "r", encoding="utf-8") as handle:
            text = handle.read()
        for inner in re.findall(r"\bcan(?:All)?\(([^()]*)\)", text):
            for found in name.findall(inner):
                asked.setdefault(found, set()).add(os.path.relpath(path, WEB))

    assert len(asked) >= 15, sorted(asked)
    unknown = dict((found, sorted(where)) for found, where in asked.items() if found not in known)
    assert unknown == {}, unknown


# GET routes of the server that the web app does not call, each with the reason. A route
# that is neither here nor in web/lib/endpoints.js fails the test below.
NOT_FOR_THE_WEB = {
    "/healthz": "a liveness probe for whatever runs the server; the app reads /v1/status",
    "/readyz": "a readiness probe for whatever runs the server; the app reads /v1/status",
    "/metrics": "read by a metrics collector",
    "/mcp": "the MCP endpoint, for AI clients",
    "/scim/v2/{}": "called by an identity provider to provision users",
    "/services/collector/health": "the HEC-compatible collector's health, for log shippers",
    "/services/collector/health/1.0": "the same under its versioned name",
    "/v1/auth/oidc/start": "the browser is sent there as a page, it is not fetched (OIDC_START_PATH in endpoints.js)",
    "/v1/auth/oidc/callback": "the identity provider sends the browser back to it",
    "/v1/openapi.json": "the description of the API, for people and tools that call it",
    "/v1/collect/elastic/{}": "the Elasticsearch-compatible door for log shippers (Filebeat, Logstash); it answers in that protocol's words",
    "/v1/collect/elastic/{}/_cluster/health": "the same door: what a shipper asks before it sends",
    "/v1/collect/elastic/{}/{}": "the same door: whatever else a shipper asks while it sets up",
    "/v1/query/tail": "the app polls live tail with POST (tailQuery), so the query text is in no URL; GET is for a terminal",
}


def _route_shape(path):
    """A path with its parameter names taken out: /v1/rules/{id} and /v1/rules/{rule_id}
    are the same route."""
    return re.sub(r"\{[^}]*\}", "{}", path)


def test_every_get_route_of_the_server_has_an_endpoint():
    """The router is built the way the server builds it (`trailgrep.api.routes.load_all`).
    A page can only show what the client can ask for, so a GET route with no entry in
    web/lib/endpoints.js is a part of the product the web app cannot reach."""
    src = os.path.join(ROOT, "src")
    if src not in sys.path:
        sys.path.insert(0, src)
    from trailgrep.api import Router, routes

    router = Router()
    routes.load_all(router)
    served = set((route.method, _route_shape(route.pattern)) for route in router.routes())
    gets = set(path for method, path in served if method == "GET")
    assert len(gets) >= 80, len(gets)

    table = set((method, _route_shape(path)) for _name, method, path in endpoints())
    known = set(path for method, path in table if method == "GET")
    missing = sorted(gets - known - set(NOT_FOR_THE_WEB))
    assert missing == [], (
        "GET routes of the server with no entry in web/lib/endpoints.js: %s. Add the entry and a "
        "fixture (web/mockgen), or list the route in NOT_FOR_THE_WEB with the reason." % missing)
    assert sorted(set(NOT_FOR_THE_WEB) - gets) == [], "listed as not for the web, but the server has no such GET route"
    assert sorted(set(NOT_FOR_THE_WEB) & known) == [], "listed as not for the web, but the client calls it"
    # And the other way round: the client calls nothing the server does not route.
    assert sorted(table - served) == [], "endpoints the server has no route for"


def test_readme_has_one_line_per_endpoint():
    with open(os.path.join(MOCK, "README.md"), "r", encoding="utf-8") as handle:
        readme = handle.read()
    for _name, method, path in endpoints():
        lines = [line for line in readme.splitlines() if line.startswith("| `%s %s` |" % (method, path))]
        assert len(lines) == 1, "%s %s" % (method, path)
        assert fixture_name(method, path) in lines[0]


def test_list_fixtures_share_one_shape():
    for _name, method, path in endpoints():
        data = load(fixture_name(method, path))
        if method == "GET" and "{" not in path and isinstance(data, dict) and "items" in data:
            assert isinstance(data["items"], list), path
            # The server's list: {"items", "next", "total"}. `total` counts the whole
            # list, so on a single page it is the number of items.
            # GET /v1/entities pages by `offset`, not by cursor: its `next` is always null
            # and `total` may be more than one page.
            if data.get("next") is None and "total" in data and path != "/v1/entities":
                assert data["total"] == len(data["items"]), path
            if "total" in data:
                assert data["total"] >= len(data["items"]), path


def test_query_fixture_has_the_result_object_shape():
    result = load("POST_v1_query.json")
    assert set(result) == {"columns", "rows", "events", "meta"}
    # What the Search page reads (pages/search/model.js factsLine, results.js); the
    # server may say more than this.
    read = {"exact", "pushdown", "approximate", "partial", "matched", "scanned", "engine_ms", "total_ms", "notes", "more"}
    assert read <= set(result["meta"]), sorted(read - set(result["meta"]))


def test_home_fixture_has_every_panel():
    home = load("GET_v1_home.json")
    assert home["panels"] == ["needs_attention", "getting_started", "ingest", "alerts", "top_entities", "coverage", "month", "recent_activity"]
    for name in home["panels"]:
        assert isinstance(home[name], dict), name
    # A panel the server could not fill is null and `reasons` says why.
    assert isinstance(home["reasons"], dict)
    assert all(home.get(name) is None for name in home["reasons"])
    assert len(home["ingest"]["days"]) == 7 and len(home["alerts"]["days"]) == 14
    assert sum(sum(day[severity] for severity in ("critical", "high", "medium", "low", "info")) for day in home["alerts"]["days"]) >= 3
    month = home["month"]
    assert month["basis"] in ("price_table", "hosted_price", "unpriced")
    if month["basis"] == "unpriced":
        assert month["amount"] is None and month["note"]
    assert 0 < len(home["recent_activity"]["items"]) <= 10
    assert all(item["outcome"] in ("success", "failure", "denied") for item in home["recent_activity"]["items"])


def test_events_cover_three_sources_and_carry_the_reserved_fields():
    events = load("_events.json")
    assert 300 <= len(events) <= 600
    kinds = {}
    for event in events:
        kinds[event["_type"]] = kinds.get(event["_type"], 0) + 1
        assert {"_time", "_type", "_index", "_id", "_file", "_ingest_time", "ecs"} <= set(event)
    assert set(kinds) == {"aws:cloudtrail", "okta:system", "github:audit"} and kinds["aws:cloudtrail"] >= 200
    assert len(set(e["_id"] for e in events)) == len(events)
    assert [e["_time"] for e in events] == sorted((e["_time"] for e in events), reverse=True)


def test_events_include_hostile_strings_for_the_escaping_tests():
    text = json.dumps(load("_events.json"))
    assert "<script>" in text and "onerror=" in text and "javascript:" in text


def test_fixtures_use_only_reserved_fake_identifiers():
    """Data rules: documentation IP ranges, example domains and fake AWS accounts.

    What the web's own generator writes is held to the strict list. A captured fixture
    holds the demo package's data (src/trailgrep/demo), which also has hosts on private
    addresses, a second fake account for its staging environment and made-up key ids."""
    # Not a version number such as Chrome/131.0.0.0.
    ip = re.compile(r"(?<![A-Za-z]/)\b(\d{1,3})\.(\d{1,3})\.(\d{1,3})\.(\d{1,3})\b")
    domain = re.compile(r"[A-Za-z0-9._%+-]+@([A-Za-z0-9.-]+\.[a-z]{2,})")
    account = re.compile(r"(?:arn:aws:[a-z0-9-]*:[a-z0-9-]*:|AWSLogs/|[aA]ccountId\\?\": \\?\"|[aA]ccount[_ ]?[iI]d=)(\d{12})\b")
    documentation = (("198", "51", "100"), ("203", "0", "113"), ("192", "0", "2"), ("127", "0", "0"), ("0", "0", "0"))
    captured = set(entry["fixture"] for entry in load("_meta.json")["endpoints"] if entry["source"] == "server")
    # Read from the real server too: who is signed in, and the risk of the demo's entities.
    captured.update(["_me.json", "_entity_risk.json"])

    def private(a, b):
        return a == "10" or (a == "172" and 16 <= int(b) <= 31) or (a, b) in (("192", "168"), ("169", "254"))

    for name in os.listdir(MOCK):
        if not name.endswith(".json"):
            continue
        with open(os.path.join(MOCK, name), "r", encoding="utf-8") as handle:
            text = handle.read()
        from_server = name in captured
        ip_text = text
        if name == "_details.json":
            # PCI DSS requirements 10.2.1.1 through 10.2.1.7 resemble private
            # addresses. Exclude only those exact control IDs, never their prose,
            # examples, queries or any other part of the captured fixtures.
            details = json.loads(text)
            controls = details["/v1/compliance/packs/{id}"]["pci-dss"]["controls"]
            for control in controls:
                if re.fullmatch(r"10\.2\.1\.[1-7]", control["id"]):
                    del control["id"]
            ip_text = json.dumps(details)
        for a, b, c, _d in ip.findall(ip_text):
            # 0.0.0.0/0 appears in a rule that looks for security groups open to everyone.
            assert (a, b, c) in documentation or (from_server and private(a, b)), (name, a, b, c)
        for host in domain.findall(text):
            # `exampleSDID@32473` is the documentation id of the syslog standard, quoted
            # in a source's setup guide. `trailgrep@example-project.iam...` is the placeholder
            # in the field that takes a Google service account key: it shows the shape of
            # the address Google gives such an account, in a project that does not exist.
            # `.example` is a top-level domain reserved for examples (RFC 2606); the demo
            # forwards a mailbox to an address under it.
            assert host == "example.com" or host.endswith(".example.com") or (from_server and (host.endswith(".example") or host in ("32473.event", "example-project.iam.gserviceaccount.com"))), (name, host)
        for number in account.findall(text):
            # The two account ids AWS reserves for documentation; the demo uses both.
            assert number in ("111122223333", "123456789012") or (from_server and number == "444455556666"), (name, number)
        if not from_server:
            for key_id in re.findall(r"\b(?:AKIA|ASIA|AIDA|AROA)[A-Z0-9]{12,}", text):
                assert "EXAMPLE" in key_id, (name, key_id)   # nothing that looks like a real AWS identifier
