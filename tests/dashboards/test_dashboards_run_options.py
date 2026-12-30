"""Running a dashboard: the two ways to send a time range, and what a panel says about
itself (`partial` with its notes, and `needs` for a missing GeoIP database)."""

import pytest

from trailgrep.api import Router
from trailgrep.api.http import Request
from trailgrep.api.routes import dashboards as routes
from trailgrep.api.testing import AllowAll, FakeApp, call
from trailgrep.auth import Principal
from trailgrep.dashboards import model
from trailgrep.dashboards import service as dashboard_service
from trailgrep.dashboards.runner import Runner, geoip_configured, needs_of

NOW = 1797854400.0   # 2026-12-21T12:00:00Z
GEO = "_type=aws:cloudtrail | stats count() by ecs.source.geo.country_iso_code"
KEYS = "variables, range, start, end, panels, refresh"


def make():
    app = FakeApp(now=lambda: NOW)
    app.services["dashboards"] = dashboard_service.create(app)
    router = Router()
    routes.register(router)
    app.engine.add("main", [
        {"_time": "2026-12-21T11:%02d:00.000Z" % minute, "_type": "aws:cloudtrail",
         "eventName": "GetObject"} for minute in range(20)])
    made = call(app, router, "POST", "/v1/dashboards", {
        "name": "AWS", "range": {"start": "-1h", "end": "now"},
        "panels": [{"title": "Calls", "chart": "stat", "query": "_type=aws:cloudtrail | count"},
                   {"title": "Where calls come from", "chart": "bar", "query": GEO}]})
    assert made.status == 201, made.json_body()
    return app, router, made.json_body()["id"]


def run(app, router, ident, body):
    return call(app, router, "POST", "/v1/dashboards/%s/run" % ident, body)


def request():
    found = Request.build("POST", "/v1/dashboards/x/run")
    found.principal = Principal.system()
    found.access = AllowAll(found.principal)
    return found


class Lookups(dict):
    """Stands in for the lookups service: a mapping of tables for the query layer, with
    `list()` giving each table's metadata."""

    def __init__(self, tables):
        dict.__init__(self)
        self.tables = tables

    def list(self):
        if isinstance(self.tables, Exception):
            raise self.tables
        return self.tables


# --- the time range -------------------------------------------------------------------------


def test_the_range_may_be_sent_as_top_level_start_and_end(app_and_board=None):
    app, router, ident = make()
    nested = run(app, router, ident, {"range": {"start": "-7d", "end": "now"}})
    flat = run(app, router, ident, {"start": "-7d", "end": "now"})
    assert nested.status == flat.status == 200
    assert flat.json_body()["range"] == nested.json_body()["range"]
    assert flat.json_body()["range"]["start"] == "2026-12-14T12:00:00Z"
    assert [panel["range"] for panel in flat.json_body()["panels"]] \
        == [panel["range"] for panel in nested.json_body()["panels"]]
    # `end` is now when it is left out, as in the query API
    only_start = run(app, router, ident, {"start": "-7d"})
    assert only_start.status == 200
    assert only_start.json_body()["range"] == nested.json_body()["range"]
    # neither: the dashboard's own range
    own = run(app, router, ident, {}).json_body()["range"]
    assert own["start"] == "2026-12-21T11:00:00Z"
    assert run(app, router, ident, {"start": None, "end": None}).json_body()["range"] == own


@pytest.mark.parametrize("body,field", [
    ({"range": {"start": "-7d", "end": "now"}, "start": "-1d"}, "start"),
    ({"range": {"start": "-7d", "end": "now"}, "end": "now"}, "end"),
    ({"end": "now"}, "start"),
    ({"start": "last week"}, "start"),
    ({"start": "-7d", "end": "soon"}, "end"),
    ({"start": ["-7d"]}, "start"),
])
def test_a_range_sent_twice_or_wrongly_is_refused(body, field):
    app, router, ident = make()
    refused = run(app, router, ident, body)
    assert refused.status == 400, body
    assert refused.json_body()["error"]["field"] == field, refused.json_body()
    if "range" in body:
        assert "not both" in refused.json_body()["error"]["message"]


def test_an_unknown_key_is_refused_with_the_keys_that_are_accepted():
    app, router, ident = make()
    refused = run(app, router, ident, {"from": "-7d"})
    assert refused.status == 400
    error = refused.json_body()["error"]
    assert error["field"] == "from"
    assert error["message"] == "Unknown key in the request: from. The keys are: %s." % KEYS
    # `dashboard` belongs to preview, not to a stored dashboard
    assert run(app, router, ident, {"dashboard": {}}).status == 400


def test_preview_takes_the_same_range_forms():
    app, router, _ = make()
    dashboard = {"name": "p", "panels": [
        {"title": "Calls", "chart": "stat", "query": "_type=aws:cloudtrail | count"}]}

    def preview(**more):
        return call(app, router, "POST", "/v1/dashboards/preview",
                    dict({"dashboard": dashboard}, **more))

    flat = preview(start="-7d", end="now")
    nested = preview(range={"start": "-7d", "end": "now"})
    assert flat.status == nested.status == 200
    assert flat.json_body()["range"] == nested.json_body()["range"]
    assert preview(start="-7d", range={"start": "-1d", "end": "now"}).status == 400
    unknown = preview(until="now").json_body()["error"]
    assert unknown["message"].endswith("The keys are: %s, dashboard." % KEYS)


# --- partial results ------------------------------------------------------------------------


def test_a_partial_result_is_marked_on_the_panel_with_its_note():
    app, router, ident = make()
    note = "The scan stopped at 50,000 events; this is a count of the newest ones."
    real = app.query

    def partial(caller, text, **options):
        result = real(caller, text, **options)
        if "geo" not in text:
            result.meta = dict(result.meta or {}, partial=True, approximate=True,
                               scanned=50000, notes=[note])
        return result
    app.query = partial
    body = run(app, router, ident, {"refresh": True}).json_body()
    marked, plain = body["panels"]
    assert marked["status"] == "ok" and marked["partial"] is True and marked["notes"] == [note]
    # the meta the query reported is passed on as it was
    assert marked["meta"]["partial"] is True and marked["meta"]["approximate"] is True
    assert marked["meta"]["scanned"] == 50000 and marked["meta"]["notes"] == [note]
    assert set(marked["meta"]) == {"exact", "approximate", "partial", "more", "matched",
                                   "scanned", "notes"}
    assert plain["partial"] is False and plain["notes"] == []
    # a panel that failed is not "partial"; it has its error
    app.query = real
    broken = Runner(app).run(request(), model.clean({
        "name": "x", "panels": [{"chart": "stat", "query": "* | wher x"}]}))["panels"][0]
    assert broken["status"] == "error" and broken["partial"] is False and broken["needs"] is None


# --- what a panel needs ----------------------------------------------------------------------


def test_a_geo_panel_says_it_needs_a_geoip_database_when_there_is_none():
    app, router, ident = make()
    app.services["lookups"] = Lookups([{"name": "asset-owners", "kind": "csv"}])
    calls, geo = run(app, router, ident, {"refresh": True}).json_body()["panels"]
    assert calls["needs"] is None                        # it reads no location field
    assert geo["status"] == "ok"
    assert geo["needs"] == {
        "code": "geoip_database", "action": "Set up", "setup": "lookups",
        "message": "Needs a GeoIP database. Without one, events carry no location, so this "
                   "panel stays empty."}


@pytest.mark.parametrize("tables", [
    [{"name": "GeoLite2-City", "kind": "mmdb"}],
    [{"name": "countries", "format": "mmdb"}],
    [{"name": "geoip_offices", "kind": "csv"}, {"name": "asset-owners", "kind": "csv"}],
])
def test_with_a_geoip_database_the_panel_needs_nothing(tables):
    app, router, ident = make()
    app.services["lookups"] = Lookups(tables)
    assert geoip_configured(app) is True
    _, geo = run(app, router, ident, {"refresh": True}).json_body()["panels"]
    assert geo["needs"] is None


def test_nothing_is_claimed_when_no_service_can_tell():
    app, router, ident = make()
    assert geoip_configured(app) is None                 # no lookups, no enrichment service
    assert run(app, router, ident, {"refresh": True}).json_body()["panels"][1]["needs"] is None
    app.services["lookups"] = Lookups(RuntimeError("down"))
    assert geoip_configured(app) is None and needs_of(app, GEO) is None
    assert run(app, router, ident, {"refresh": True}).json_body()["panels"][1]["status"] == "ok"


def test_an_enrichment_service_is_asked_first_when_there_is_one():
    app, _, _ = make()

    class Enrich(object):
        def __init__(self, answer):
            self.answer = answer

        def geoip_configured(self):
            return self.answer

    app.services["lookups"] = Lookups([])
    app.services["enrich"] = Enrich(True)
    assert geoip_configured(app) is True and needs_of(app, GEO) is None
    app.services["enrich"] = Enrich(False)
    assert needs_of(app, GEO)["code"] == "geoip_database"


def test_a_geo_panel_that_has_rows_is_not_told_it_needs_anything():
    app, router, ident = make()
    app.services["lookups"] = Lookups([])
    app.engine.add("main", [
        {"_time": "2026-12-21T11:30:00.000Z", "_type": "aws:cloudtrail",
         "ecs": {"source": {"geo": {"country_iso_code": "FR"}}}}])
    _, geo = run(app, router, ident, {"refresh": True}).json_body()["panels"]
    assert geo["status"] == "ok" and geo["data"]["categories"] == ["FR"]
    assert geo["needs"] is None


@pytest.mark.parametrize("query,wanted", [
    ("* | stats count() by ecs.source.geo.country_iso_code", True),
    ("ecs.client.geo.city_name=Lyon | count", True),
    ("* | top 5 ecs.destination.geo.continent_code", True),
    ("ecs.*.geo.country_iso_code=FR | count", True),
    ("* | stats count() by ecs.source.ip", False),
    ("* | stats count() by geography", False),
    ("msg:\"ecs geo\" | count", False),
    ("* | stats count() by vendor.geo.country", False),          # not a normalized field
])
def test_only_normalized_geo_fields_ask_for_a_geoip_database(query, wanted):
    app, _, _ = make()
    app.services["lookups"] = Lookups([])
    assert (needs_of(app, query) is not None) is wanted
