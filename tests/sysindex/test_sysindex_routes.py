"""GET /v1/usage/summary and GET /v1/usage/estimate."""

import pytest

from trailgrep.api import Router
from trailgrep.api.routes import sysindex as routes
from trailgrep.api.testing import FakeApp, call
from trailgrep.auth import Principal
from trailgrep.sysindex.service import create

from sysindex_testlib import Clock

PRICES = {"currency": "USD", "rates": {"full": {"30d": "0.50", "90d": "0.60"}}}


@pytest.fixture
def app(tmp_path):
    app = FakeApp(tmp_path, now=Clock())
    routes.register(app.router)
    app.store.create("indexes", {"name": "main", "retention_days": 90, "profile": "full"})
    app.store.add_usage(index="main", source="aws:cloudtrail", when="2026-12-23",
                        bytes_ingested=2500000000, events_ingested=1000)
    app.store.add_usage(index="main", source="okta:system", when="2026-12-24",
                        bytes_ingested=500000000, events_ingested=10)
    yield app
    app.store.close()


def _principal(app, name, role):
    user = app.auth.create_user(name, roles=[role])
    return Principal("user", user_id=user.id, username=name)


def test_routes_are_the_three_named_and_need_usage_read():
    router = Router()
    routes.register(router)
    assert sorted((route.method, route.pattern, route.permission) for route in router.routes()) == [
        ("GET", "/v1/usage/estimate", ("usage:read",)),
        ("GET", "/v1/usage/quote", ("usage:read",)),
        ("GET", "/v1/usage/summary", ("usage:read",))]


def test_quote_route(app):
    body = call(app, None, "GET", "/v1/usage/quote?gb_per_day=250").json_body()
    assert (body["profile"], body["retention_days"], body["hosted_index"]) == ("lean", 30, False)
    assert body["basis"] == "hosted_price" and body["currency"] == "USD"
    assert body["month"]["amount"] == 780.42 and body["year"]["amount"] == 9365.04
    # The base fee is its own figure beside the amount of the GB, in the month and the year.
    assert (body["month"]["base_amount"], body["month"]["usage_amount"]) == (20.0, 760.42)
    assert (body["year"]["base_amount"], body["year"]["usage_amount"]) == (240.0, 9125.04)
    assert body["rate_per_gb"] == 0.1 and body["base_per_month"] == 20
    assert body["free_gb_per_month"] == 0
    kept = call(app, None, "GET", "/v1/usage/quote?gb_per_day=250&profile=lean"
                                  "&retention_days=365&hosted_index=true").json_body()
    assert kept["year"]["amount"] == 14840.04 and kept["hosted_index"] is True
    assert kept["rate_per_gb"] == 0.16
    again = call(app, None, "GET", "/v1/usage/quote?gb_per_day=250").json_body()
    assert again == body, "the same inputs give the same figures"
    nothing = call(app, None, "GET", "/v1/usage/quote?gb_per_day=0").json_body()
    assert nothing["month"]["amount"] == 20.0, "a month with no ingest is the base fee"
    # Every profile is still accepted, and is quoted at the one list rate.
    for more in ("", "&retention_days=365&hosted_index=true"):
        lean = call(app, None, "GET", "/v1/usage/quote?gb_per_day=250&profile=lean" + more)
        for profile in ("full", "compact", "slim"):
            other = call(app, None, "GET",
                         "/v1/usage/quote?gb_per_day=250&profile=%s%s" % (profile, more))
            assert other.status == 200, other.json_body()
            assert other.json_body()["profile"] == profile
            assert dict(other.json_body(), profile="lean") == lean.json_body()
    refused = call(app, None, "GET", "/v1/usage/quote?gb_per_day=250&profile=tiny")
    assert refused.json_body()["error"]["message"] == \
        "profile must be one of: full, lean, compact, slim."


@pytest.mark.parametrize("query, field", [
    ("", "gb_per_day"), ("gb_per_day=lots", "gb_per_day"), ("gb_per_day=-1", "gb_per_day"),
    ("gb_per_day=250&profile=tiny", "profile"), ("gb_per_day=250&retention_days=0", "retention_days"),
    ("gb_per_day=250&retention_days=soon", "retention_days"),
    ("gb_per_day=250&hosted_index=maybe", "hosted_index"),
    ("gb_per_day=250&retention=30", "retention"), ("gb=250", "gb"),
])
def test_quote_route_refuses_bad_and_unknown_input_by_name(app, query, field):
    response = call(app, None, "GET", "/v1/usage/quote?" + query)
    assert response.status == 400, response.json_body()
    assert response.json_body()["error"]["field"] == field


def test_summary_route(app):
    response = call(app, None, "GET", "/v1/usage/summary?start=2026-12-01&end=2026-12-24")
    assert response.status == 200
    body = response.json_body()
    assert body["by"] == "day" and body["next"] is None
    assert [(item["day"], item["gb_ingested"]) for item in body["items"]] == [
        ("2026-12-23", 2.5), ("2026-12-24", 0.5)]
    by_source = call(app, None, "GET", "/v1/usage/summary?by=source_type").json_body()
    assert [item["source_type"] for item in by_source["items"]] == ["aws:cloudtrail",
                                                                    "okta:system"]
    by_index = call(app, None, "GET", "/v1/usage/summary?by=index&start=-7d").json_body()
    assert by_index["start"] == "2026-12-17"
    assert [(item["index"], item["retention_tier"]) for item in by_index["items"]] == [
        ("main", "90d")]
    assert call(app, None, "GET", "/v1/usage/summary?by=connection").status == 200


def test_summary_route_refuses_bad_input_with_a_plain_message(app):
    response = call(app, None, "GET", "/v1/usage/summary?by=team")
    assert response.status == 400
    error = response.json_body()["error"]
    assert error["code"] == "invalid_request" and error["field"] == "by"
    assert "day, index, source_type, connection" in error["message"]
    assert call(app, None, "GET", "/v1/usage/summary?start=2026-12-24&end=2026-12-01").status == 400
    assert call(app, None, "GET", "/v1/usage/summary?start=soon").status == 400


def test_estimate_route(app):
    listed = call(app, None, "GET", "/v1/usage/estimate").json_body()
    assert listed["basis"] == "hosted_price" and listed["start"] == "2026-12-01"
    assert listed["lines"][0]["gb"] == 3.0 and listed["lines"][0]["amount"] == 0.3
    # The base fee of the month is its own figure; the total is the two added.
    assert (listed["base_per_month"], listed["base_months"]) == (20.0, 1)
    assert (listed["usage_amount"], listed["base_amount"], listed["total"]) == (0.3, 20.0, 20.3)
    two = call(app, None, "GET",
               "/v1/usage/estimate?start=2026-11-10&end=2026-12-24").json_body()
    assert (two["base_months"], two["base_amount"], two["total"]) == (2, 40.0, 40.3)
    app.store.set_setting("pricing", {"off": True})
    unpriced = call(app, None, "GET", "/v1/usage/estimate").json_body()
    assert unpriced["priced"] is False and unpriced["lines"][0]["amount"] is None
    app.store.set_setting("pricing", PRICES)
    body = call(app, None, "GET", "/v1/usage/estimate").json_body()
    assert body["priced"] is True and body["complete"] is True
    assert body["lines"] == [{
        "index": "main", "profile": "full", "retention_days": 90, "retention_tier": "90d",
        "bytes_ingested": 3000000000, "gb": 3.0, "free_bytes": 0,
        "billable_bytes": 3000000000, "rate_per_gb": 0.6, "amount": 1.8}]
    assert body["total"] == 1.8 and body["currency"] == "USD"
    assert body["base_amount"] == 0.0, "a configured table without a base fee has none"
    again = call(app, None, "GET", "/v1/usage/estimate").json_body()
    assert again == body
    one_day = call(app, None, "GET",
                   "/v1/usage/estimate?start=2026-12-24&end=2026-12-24").json_body()
    assert one_day["total"] == 0.3


def test_routes_use_the_running_service_when_there_is_one(app):
    app.services["sysindex"] = create(app)
    assert call(app, None, "GET", "/v1/usage/summary").status == 200


def test_a_role_without_usage_read_is_refused(app):
    reader = _principal(app, "rita", "reader")
    for url in ("/v1/usage/summary", "/v1/usage/estimate"):
        refused = call(app, None, "GET", url, principal=reader)
        assert refused.status == 403
        assert refused.json_body()["error"]["needs"] == ["usage:read"]
    admin = _principal(app, "adam", "admin")
    assert call(app, None, "GET", "/v1/usage/summary", principal=admin).status == 200
