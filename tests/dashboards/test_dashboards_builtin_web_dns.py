"""The DNS activity and web traffic dashboards.

Every panel query parses, with every kind of value picked for the dashboard's variable.
Every panel is answered by engine aggregations: its first stage is a count, a distinct
count, a group-by, a `timechart` or a `top` that the query package can hand to the
engine, and nothing in it needs the events themselves. Each dashboard then runs against
the fake engine twice: with events written here for every source type it reads, where
each number is known, and with what the sources' own normalisers make of their own
sample records, which shows that the fields the panels name are the fields the sources
fill.

All names and addresses are documentation values.
"""

import io
import json
import os

import pytest

from trailgrep.api.http import Request
from trailgrep.api.testing import AllowAll, FakeApp
from trailgrep.auth import Principal
from trailgrep.core.flatten import flatten
from trailgrep.dashboards import model
from trailgrep.dashboards.model import CHARTS, GRID_COLUMNS
from trailgrep.dashboards.runner import Runner
from trailgrep.dashboards.service import BUILTIN_DIRECTORY, load_builtins
from trailgrep.dashboards.variables import ALL, check, references, substitute
from trailgrep.query import ast, parse
from trailgrep.query.pushdown import plan_pushdown
from trailgrep.sources import get_source, source_records

NOW = 1797854400.0   # 2026-12-21T12:00:00Z
DAY = (int(NOW) - 86400, int(NOW))
NAMES = ["dns-activity", "web-traffic"]
SOURCES = {
    "dns-activity": ("zeek:dns", "aws:route53resolver", "cloudflare:dns"),
    "web-traffic": ("zeek:http", "aws:alb", "aws:cloudfront", "cloudflare:http", "nginx:access",
                    "apache:access", "fastly:http"),
}
#: The normalised fields the panels may read, and no others.
FIELDS = {
    "dns-activity": ("ecs.dns.question.name", "ecs.dns.question.type", "ecs.dns.response_code",
                     "ecs.source.ip"),
    "web-traffic": ("ecs.http.request.method", "ecs.http.response.status_code", "ecs.url.path",
                    "ecs.url.domain", "ecs.user_agent.original", "ecs.source.ip"),
}
#: The default nginx and Apache log formats do not record the Host of a request.
NO_HOST = ("nginx:access", "apache:access")
VARIABLE = {"dns-activity": "client", "web-traffic": "host"}
PANELS = [(name, number) for name in NAMES
          for number in range(len(load_builtins()[name]["panels"]))]
SELECTIONS = {
    "all": ALL,
    "one": "value-1",
    "hostile": 'x" or 1=1 | head 1',
}
#: What the engine aggregates: counts, distinct counts and sums, alone or grouped.
PUSHED = ("count", "dc", "sum")
#: Stages that only reshape the small table the engine returned.
RESHAPING = (ast.Stats, ast.Timechart, ast.Eval, ast.Where, ast.Sort, ast.Head, ast.Fields)


def _request():
    found = Request.build("POST", "/v1/dashboards/x/run")
    found.principal = Principal.system()
    found.access = AllowAll(found.principal)
    return found


def _filled(body, panel, value=ALL):
    text, _ = substitute(panel["query"], {variable["name"]: value
                                          for variable in body["variables"]})
    return text


def _terms(node):
    """Every field term of a filter, as `(field, op, text)`."""
    if isinstance(node, (ast.And, ast.Or)):
        return [found for child in node.children for found in _terms(child)]
    if isinstance(node, ast.Not):
        return _terms(node.child)
    if isinstance(node, ast.Term):
        return [(node.field, node.op, getattr(node.value, "text", None))]
    if isinstance(node, ast.InValues):
        return [(node.field, "=", value) for value in node.values]
    if isinstance(node, ast.Exists):
        return [(node.field, ":", "*")]
    assert isinstance(node, ast.MatchAll), node
    return []


# -- the files ---------------------------------------------------------------------------


@pytest.mark.parametrize("name", NAMES)
def test_the_file_is_a_checked_dashboard(name):
    with io.open(os.path.join(BUILTIN_DIRECTORY, name + ".json"), encoding="utf-8") as handle:
        document = json.load(handle)
    assert set(document) == {"format", "dashboard"} and document["format"] == model.FORMAT
    body = load_builtins()[name]
    assert body["name"] and body["description"] and "network" in body["tags"]
    assert 4 <= len(body["panels"]) <= 12
    assert len(set(panel["title"] for panel in body["panels"])) == len(body["panels"])
    cells = {}
    for panel in body["panels"]:
        assert panel["title"] and panel["chart"] in CHARTS
        assert panel["x"] + panel["w"] <= GRID_COLUMNS
        for column in range(panel["x"], panel["x"] + panel["w"]):
            for row in range(panel["y"], panel["y"] + panel["h"]):
                assert (column, row) not in cells, "%s overlaps %s" % (
                    panel["title"], cells.get((column, row)))
                cells[(column, row)] = panel["title"]
    # every row of the grid is full: nothing is left ragged
    assert all((column, row) in cells for column in range(GRID_COLUMNS)
               for row in range(max(row for _, row in cells) + 1))
    # one variable, used by every panel
    assert [variable["name"] for variable in body["variables"]] == [VARIABLE[name]]
    assert body["variables"][0]["all"] is True and body["variables"][0]["type"] == "text"
    for panel in body["panels"]:
        assert references(panel["query"]) == [VARIABLE[name]], panel["title"]
    # exporting and importing the checked form changes nothing
    assert model.import_document(model.export_document(body)) == dict(body, owner=None,
                                                                    builtin=None)


@pytest.mark.parametrize("name,number", PANELS)
def test_every_panel_query_parses(name, number):
    body = load_builtins()[name]
    panel = body["panels"][number]
    assert check(panel["query"], [VARIABLE[name]]) == [VARIABLE[name]]
    for label, value in SELECTIONS.items():
        text, used = substitute(panel["query"], {VARIABLE[name]: value})
        parsed = parse(text)
        assert used == [VARIABLE[name]] and parsed.lets == (), label
        assert "$" not in text or label == "hostile", (label, text)   # nothing left to fill
        assert parsed.stages, "a panel query must end in a table"


@pytest.mark.parametrize("name,number", PANELS)
def test_every_panel_reads_its_sources_and_only_normalised_fields(name, number):
    body = load_builtins()[name]
    parsed = parse(_filled(body, body["panels"][number], "value-1"))
    terms = _terms(parsed.filter)
    kinds = [text for field, op, text in terms if field == "_type"]
    assert tuple(kinds) == SOURCES[name]            # exactly the sources, each by its id
    others = [field for field, _, _ in terms if field != "_type"]
    assert set(others) <= set(FIELDS[name]), others
    assert parsed.indexes == ()                     # every index the caller may read
    first = parsed.stages[0]
    grouped = list(getattr(first, "fields", None) or ())
    if isinstance(first, ast.Stats):
        grouped = list(first.by)
    if isinstance(first, ast.Timechart):
        grouped = [first.by] if first.by else []
    read = grouped + [agg.field for agg in getattr(first, "aggs", ()) if agg.field]
    assert set(read) <= set(FIELDS[name]), read


@pytest.mark.parametrize("name,number", PANELS)
def test_every_panel_is_a_pushdown_shape(name, number):
    body = load_builtins()[name]
    for value in SELECTIONS.values():
        parsed = parse(_filled(body, body["panels"][number], value))
        first = parsed.stages[0]
        assert isinstance(first, (ast.Stats, ast.Timechart, ast.Top))
        assert not getattr(first, "rare", False)    # `rare` reads rows when the list is long
        plan = plan_pushdown(first)
        assert plan is not None and not plan.must_be_complete
        assert not plan.counted_fields              # no count(f), which needs a check per run
        for agg in getattr(first, "aggs", ()):
            assert agg.func in PUSHED[:2] and agg.expr is None, agg
        # what follows works on the table of groups, never on events
        for stage in parsed.stages[1:]:
            assert isinstance(stage, RESHAPING), stage
            for agg in getattr(stage, "aggs", ()):
                assert agg.func in PUSHED and agg.expr is None, agg


# -- events of every source type ---------------------------------------------------------


def _at(minute):
    """`minute` minutes after 10:00 on the day of NOW."""
    return "2026-12-21T%02d:%02d:00.000Z" % (10 + minute // 60, minute % 60)


LONG_NAME = "a1b2c3d4e5f6a7b8c9d0e1f2a3b4c5d6e7f8a9b0.t.example.net"


def _dns(minute, kind, client, name, qtype="A", rcode="NOERROR"):
    question = {"name": name, "type": qtype}
    found = {"dns": {"question": question}, "source": {"ip": client}}
    if rcode is not None:
        found["dns"]["response_code"] = rcode
    return {"_time": _at(minute), "_type": kind, "ecs": found}


def dns_events():
    """Eighteen queries: eight from Zeek, five each from Route 53 Resolver and Cloudflare."""
    zeek, aws, cloudflare = SOURCES["dns-activity"]
    return [
        _dns(0, zeek, "198.51.100.1", "www.example.com"),
        _dns(1, zeek, "198.51.100.1", "www.example.com", "AAAA"),
        _dns(2, zeek, "198.51.100.2", "mail.example.org", "MX"),
        _dns(3, zeek, "198.51.100.3", "qzx81kd0.example.top", rcode="NXDOMAIN"),
        _dns(4, zeek, "198.51.100.3", "p0v3m2aa.example.top", rcode="NXDOMAIN"),
        _dns(61, zeek, "198.51.100.3", LONG_NAME, "TXT"),
        _dns(62, zeek, "198.51.100.1", "wpad", rcode="NXDOMAIN"),          # no dot
        _dns(63, zeek, "198.51.100.2", "no-answer.example.com", rcode=None),
        _dns(5, aws, "198.51.100.4", "www.example.com"),
        _dns(6, aws, "198.51.100.4", "api.example.com"),
        _dns(7, aws, "198.51.100.4", "api.example.com", "AAAA"),
        _dns(64, aws, "198.51.100.4", "files.example.xyz"),
        _dns(65, aws, "198.51.100.3", "r7t2w9qq.example.top", rcode="NXDOMAIN"),
        _dns(8, cloudflare, "198.51.100.5", "www.example.com"),
        _dns(9, cloudflare, "198.51.100.5", "WWW.Example.COM"),
        _dns(10, cloudflare, "198.51.100.5", "login.example.org", rcode="SERVFAIL"),
        _dns(66, cloudflare, "198.51.100.5", "7.2.0.192.in-addr.arpa", "PTR"),
        _dns(67, cloudflare, "198.51.100.1", "192.0.2.7", rcode="NXDOMAIN"),   # an address
    ]


BROWSER = "Mozilla/5.0 (X11; Linux x86_64)"
SCANNER = "ExampleScanner/1.0"
PROBE = "kube-probe/1.31"


def _web(minute, kind, client, host, path, status, method="GET", agent=BROWSER):
    found = {"http": {"request": {"method": method}}, "url": {"path": path},
             "user_agent": {"original": agent}, "source": {"ip": client}}
    if status is not None:
        found["http"]["response"] = {"status_code": status}
    if host is not None:
        found["url"]["domain"] = host
    return {"_time": _at(minute), "_type": kind, "ecs": found}


def web_events():
    """Twenty-three requests, three or four of each of the seven source types. nginx and
    Apache write their default format, which has no Host."""
    zeek, alb, cloudfront, cloudflare, nginx, apache, fastly = SOURCES["web-traffic"]
    www, api, static = "www.example.com", "api.example.com", "static.example.com"
    return [
        _web(0, zeek, "203.0.113.10", www, "/", 200),
        _web(1, zeek, "203.0.113.10", www, "/login", 200, "POST"),
        _web(2, zeek, "203.0.113.66", www, "/admin", 404, agent=SCANNER),
        _web(3, zeek, "203.0.113.66", www, "/admin", 404, agent=SCANNER),
        _web(4, alb, "203.0.113.10", api, "/v1/orders", 200),
        _web(5, alb, "203.0.113.11", api, "/v1/orders", 502),
        _web(6, alb, "203.0.113.11", api, "/v1/orders", 503),
        _web(7, cloudfront, "203.0.113.12", static, "/app.js", 200),
        _web(8, cloudfront, "203.0.113.12", static, "/app.css", 304),
        _web(9, cloudfront, "203.0.113.66", static, "/.env", 403, agent=SCANNER),
        _web(60, cloudflare, "203.0.113.10", www, "/", 200),
        _web(61, cloudflare, "203.0.113.66", www, "/wp-login.php", 404, agent=SCANNER),
        _web(62, cloudflare, "203.0.113.66", www, "/.git/config", 404, agent=SCANNER),
        _web(63, nginx, "203.0.113.13", None, "/health", 200, agent=PROBE),
        _web(64, nginx, "203.0.113.13", None, "/health", 200, agent=PROBE),
        _web(65, nginx, "203.0.113.66", None, "/admin", 404, agent=SCANNER),
        _web(66, apache, "203.0.113.14", None, "/index.html", 200),
        _web(67, apache, "203.0.113.14", None, "/cgi-bin/report", 500),
        _web(68, apache, "203.0.113.66", None, "/phpmyadmin/", 404, agent=SCANNER),
        _web(69, fastly, "203.0.113.10", www, "/", 200),
        _web(70, fastly, "203.0.113.15", www, "/search", 301),
        _web(71, fastly, "203.0.113.15", api, "/v1/orders", 500, "POST"),
        _web(72, fastly, "203.0.113.10", www, "/stream", None),            # no response logged
    ]


def _app(events):
    app = FakeApp(now=lambda: NOW)
    if events:
        app.engine.add("main", events)
    return app


def _run(app, name, selection=None):
    """Run the dashboard; every panel must have drawn the chart it asked for, whole."""
    body = load_builtins()[name]
    out = Runner(app).run(_request(), body, selection)
    assert [(panel["title"], panel["error"]) for panel in out["panels"]
            if panel["status"] != "ok"] == []
    assert out["errors"] == 0 and [item["error"] for item in out["variables"]] == [None]
    for panel in out["panels"]:
        assert panel["data"]["kind"] == panel["render"], (panel["title"], panel["data"])
        assert "note" not in panel["data"], panel["title"]
        assert panel["partial"] is False, (panel["title"], panel["notes"])
    return {panel["title"]: panel["data"] for panel in out["panels"]}


def _series(data):
    """`{series name: values of the buckets that hold something}`."""
    kept = [place for place in range(len(data["x"]))
            if any(series["values"][place] for series in data["series"])]
    return {series["name"]: [series["values"][place] for place in kept]
            for series in data["series"]}


@pytest.mark.parametrize("name,events", [("dns-activity", dns_events),
                                         ("web-traffic", web_events)])
def test_every_panel_is_answered_by_the_engine_alone(name, events):
    """Asked as the dashboard asks it, each query is aggregated by the engine and reads no
    event, for every value of the variable."""
    made = events()
    assert set(event["_type"] for event in made) == set(SOURCES[name])
    app = _app(made)
    body = load_builtins()[name]
    for value in (ALL, made[0]["ecs"]["source"]["ip"] if name == "dns-activity"
                  else "www.example.com", SELECTIONS["hostile"]):
        for panel in body["panels"]:
            result = app.query(_request(), _filled(body, panel, value), start=DAY[0],
                               end=DAY[1], limit=2000)
            meta = result.meta
            assert meta["pushdown"] is True, (panel["title"], meta.get("notes"))
            assert meta["scanned"] == 0 and meta["exact"] is True, panel["title"]
            assert meta["partial"] is False and meta["more"] is False, panel["title"]
            assert result.events is None and result.columns, panel["title"]


def test_dns_activity_against_events_of_every_source():
    data = _run(_app(dns_events()), "dns-activity")
    assert list(data) == [
        "Queries per hour by response code", "NXDOMAIN share", "Top clients",
        "Clients with the most NXDOMAIN answers", "Most queried names", "Query types",
        "Rare top-level domains", "Longest names"]

    hours = data["Queries per hour by response code"]
    assert hours["x"][-2:] == ["2026-12-21T10:00:00Z", "2026-12-21T11:00:00Z"]
    assert _series(hours) == {"NOERROR": [8, 3], "NXDOMAIN": [2, 3], "SERVFAIL": [1, 0]}
    # 5 of the 17 queries that were answered; the one without an answer is not counted
    assert data["NXDOMAIN share"]["value"] == 29.4 and data["NXDOMAIN share"]["unit"] == "%"

    clients = data["Top clients"]
    assert clients["categories"] == ["198.51.100.1", "198.51.100.3", "198.51.100.4",
                                     "198.51.100.5", "198.51.100.2"]
    assert clients["series"][0]["values"] == [4, 4, 4, 4, 2]
    refused = data["Clients with the most NXDOMAIN answers"]
    assert refused["categories"] == ["198.51.100.3", "198.51.100.1"]
    assert refused["series"][0]["values"] == [3, 2]

    names = data["Most queried names"]
    assert [column["name"] for column in names["columns"]] == ["ecs.dns.question.name", "count",
                                                               "percent"]
    assert names["rows"][:2] == [["www.example.com", 4, 22.22], ["api.example.com", 2, 11.11]]
    assert names["total_rows"] == 14          # a name in other letter case is another name
    assert {item["name"]: item["value"] for item in data["Query types"]["slices"]} == {
        "A": 13, "AAAA": 2, "MX": 1, "PTR": 1, "TXT": 1}

    rare = data["Rare top-level domains"]
    assert [column["name"] for column in rare["columns"]] == ["tld", "queries", "names"]
    # least queried first; `wpad` has no dot and `192.0.2.7` ends in a number
    assert rare["rows"] == [["arpa", 1, 1], ["net", 1, 1], ["xyz", 1, 1], ["org", 2, 2],
                            ["top", 3, 3], ["com", 8, 4]]
    longest = data["Longest names"]
    assert [column["name"] for column in longest["columns"]] == ["ecs.dns.question.name",
                                                                 "length", "queries"]
    assert longest["rows"][0] == [LONG_NAME, len(LONG_NAME), 1] and len(LONG_NAME) == 54
    assert longest["rows"][1] == ["7.2.0.192.in-addr.arpa", 22, 1]
    assert [row[1] for row in longest["rows"]] == sorted((row[1] for row in longest["rows"]),
                                                         reverse=True)


def test_dns_activity_for_one_client():
    app = _app(dns_events())
    data = _run(app, "dns-activity", {"client": "198.51.100.3"})
    assert data["NXDOMAIN share"]["value"] == 75.0                     # 3 of its 4 queries
    assert data["Top clients"]["categories"] == ["198.51.100.3"]
    assert data["Longest names"]["rows"][0][0] == LONG_NAME
    assert [row[0] for row in data["Rare top-level domains"]["rows"]] == ["net", "top"]
    # a value that is query text is looked for as a value: it matches no client
    none = _run(app, "dns-activity", {"client": SELECTIONS["hostile"]})
    assert none["Top clients"]["categories"] == [] and none["Most queried names"]["rows"] == []
    assert none["NXDOMAIN share"]["value"] is None


def test_web_traffic_against_events_of_every_source():
    data = _run(_app(web_events()), "web-traffic")
    assert list(data) == [
        "Requests per hour by status class", "Server errors (5xx)", "Top hosts",
        "Server errors by host", "Paths with the most client errors (4xx)",
        "Paths with the most server errors (5xx)", "Top clients",
        "Clients requesting the most distinct paths", "Top user agents", "Methods"]

    hours = data["Requests per hour by status class"]
    assert hours["x"][-2:] == ["2026-12-21T10:00:00Z", "2026-12-21T11:00:00Z"]
    assert _series(hours) == {"2xx": [4, 5], "3xx": [1, 1], "4xx": [3, 4], "5xx": [2, 2]}
    assert data["Server errors (5xx)"]["value"] == 4

    hosts = data["Top hosts"]                  # nginx and Apache logged no Host: 6 left out
    assert hosts["categories"] == ["www.example.com", "api.example.com", "static.example.com"]
    assert hosts["series"][0]["values"] == [10, 4, 3]
    failing = data["Server errors by host"]
    assert failing["categories"] == ["api.example.com"] and failing["series"][0]["values"] == [3]

    refused = data["Paths with the most client errors (4xx)"]
    assert refused["rows"][0] == ["/admin", 3, 42.86] and refused["total_rows"] == 5
    assert sorted(row[0] for row in refused["rows"][1:]) == [
        "/.env", "/.git/config", "/phpmyadmin/", "/wp-login.php"]
    assert data["Paths with the most server errors (5xx)"]["rows"] == [
        ["/v1/orders", 3, 75.0], ["/cgi-bin/report", 1, 25.0]]

    clients = data["Top clients"]
    assert clients["categories"][:2] == ["203.0.113.66", "203.0.113.10"]
    assert clients["series"][0]["values"] == [7, 6, 2, 2, 2, 2, 2]
    crawlers = data["Clients requesting the most distinct paths"]
    assert [column["name"] for column in crawlers["columns"]] == ["ecs.source.ip", "paths",
                                                                  "requests"]
    assert crawlers["rows"][:2] == [["203.0.113.66", 5, 7], ["203.0.113.10", 4, 6]]
    assert data["Top user agents"]["rows"] == [[BROWSER, 14, 60.87], [SCANNER, 7, 30.43],
                                               [PROBE, 2, 8.7]]
    assert {item["name"]: item["value"] for item in data["Methods"]["slices"]} == {
        "GET": 21, "POST": 2}


def test_web_traffic_for_one_host():
    app = _app(web_events())
    data = _run(app, "web-traffic", {"host": "api.example.com"})
    assert data["Server errors (5xx)"]["value"] == 3
    assert data["Top hosts"]["categories"] == ["api.example.com"]
    assert data["Top clients"]["categories"] == ["203.0.113.11", "203.0.113.10", "203.0.113.15"]
    assert _series(data["Requests per hour by status class"]) == {"2xx": [1, 0], "5xx": [2, 1]}
    none = _run(app, "web-traffic", {"host": SELECTIONS["hostile"]})
    assert none["Server errors (5xx)"]["value"] == 0 and none["Top hosts"]["categories"] == []


@pytest.mark.parametrize("name", NAMES)
def test_a_range_without_events_draws_empty_panels(name):
    data = _run(_app([]), name)
    for title, found in data.items():
        if found["kind"] == "stat":
            assert found["value"] in (0, None), title
        else:
            assert not (found.get("rows") or found.get("series") or found.get("slices")
                        or found.get("categories")), title


# -- what the sources themselves produce -------------------------------------------------


def _from_samples(kind):
    """The source's own sample records as its own normaliser maps them, timed inside the
    dashboard's range. Only the normalised part is kept: it is all the panels read."""
    source = get_source(kind)
    assert source is not None, "no source type %s" % kind
    assert source.samples, "%s has no sample records" % kind
    records = list(source_records(source, [dict(sample) for sample in source.samples]))
    return [{"_time": _at(number), "_type": kind, "ecs": source.normalize(record)}
            for number, record in enumerate(records)]


@pytest.mark.parametrize("name", NAMES)
def test_the_sources_fill_the_fields_the_panels_read(name):
    for kind in SOURCES[name]:
        events = _from_samples(kind)
        filled = set()
        for event in events:
            filled.update(path for path, leaves in flatten(event).items() if leaves)
        wanted = set(FIELDS[name])
        if kind in NO_HOST:
            wanted.discard("ecs.url.domain")   # only in the log format with a virtual host
        assert wanted <= filled, (kind, sorted(wanted - filled))


@pytest.mark.parametrize("name", NAMES)
def test_the_dashboard_runs_against_what_the_sources_produce(name):
    events = [event for kind in SOURCES[name] for event in _from_samples(kind)]
    data = _run(_app(events), name)
    # the panels that take every event of the dashboard's sources have something to show
    for title in ("Top clients", "Most queried names", "Query types", "Longest names",
                  "Rare top-level domains", "Top hosts", "Top user agents", "Methods",
                  "Clients requesting the most distinct paths"):
        if title in data:
            found = data[title]
            assert found.get("rows") or found.get("categories") or found.get("slices"), title
    first = data[load_builtins()[name]["panels"][0]["title"]]
    seen = set(event["_type"] for event in events)
    assert seen == set(SOURCES[name]) and sum(sum(series["values"])
                                              for series in first["series"]) > 0
    if name == "dns-activity":
        assert data["NXDOMAIN share"]["value"] is not None
        counted = sum(row[1] for row in data["Most queried names"]["rows"])
        assert counted == len(events)          # every sample query has a name
    else:
        assert isinstance(data["Server errors (5xx)"]["value"], int)
        assert sum(data["Top clients"]["series"][0]["values"]) == len(events)
