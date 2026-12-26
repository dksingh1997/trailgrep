"""An index whose profile nobody can tell is priced as the profile new indexes get, and
the estimate says so. The two usage routes refuse a parameter they do not take."""

import pytest

from trailgrep.api.routes import sysindex as routes
from trailgrep.api.testing import FakeApp, call
from trailgrep.engine.fake import FakeEngine
from trailgrep.store import Store
from trailgrep.sysindex import estimate_cost, usage_summary
from trailgrep.sysindex import usage as rollups
from trailgrep.sysindex.service import SysIndexService
from trailgrep.sysindex.usage import DEFAULT_PROFILE, LIST_PRICE_TABLE, index_facts, profile_notes

from sysindex_testlib import T0, Clock

GB = 10 ** 9
# A table that gives each profile its own rate, as a deployment may configure one. The
# list price has one rate for every profile, so it cannot show which profile an index
# was priced as.
RATES = {"currency": "USD",
         "rates": {"full": "0.10", "lean": "0.07", "compact": "0.05", "slim": "0.05"}}
ONE = ("The profile of the index main is not known, so it is priced as lean, the profile "
       "new indexes are created with.")


@pytest.fixture
def store():
    with Store(":memory:", secret_key="test-secret-key-for-sysindex-001", clock=Clock()) as made:
        yield made


def test_the_default_is_the_profile_new_indexes_are_created_with():
    from trailgrep.queryapi.indexes import NEW_INDEX_PROFILE
    assert DEFAULT_PROFILE == NEW_INDEX_PROFILE == "lean"


def test_facts_say_when_the_profile_was_assumed(store):
    store.create("indexes", {"name": "main", "retention_days": 90})
    store.create("indexes", {"name": "flow", "retention_days": 30, "profile": "compact"})
    assert index_facts(store, "main") == {"retention_days": 90, "retention_tier": "90d",
                                          "profile": "lean", "profile_assumed": True}
    assert index_facts(store, "flow") == {"retention_days": 30, "retention_tier": "30d",
                                          "profile": "compact"}
    # No record at all: still assumed, with nothing known about retention.
    assert index_facts(store, "gone") == {"retention_days": None, "retention_tier": None,
                                          "profile": "lean", "profile_assumed": True}
    # Usage that names no index has no profile to assume.
    assert "profile_assumed" not in index_facts(store, None)


def test_the_engine_is_asked_before_anything_is_assumed(store):
    store.create("indexes", {"name": "main", "retention_days": 90})
    engine = FakeEngine()
    engine.add("main", [{"_time": "2026-12-24T10:00:00Z", "msg": "made before profiles"}])
    # The engine knows the index and says it is full: that is its price, not the default.
    assert index_facts(store, "main", engine) == {
        "retention_days": 90, "retention_tier": "90d", "profile": "full"}
    # An engine that does not have the index cannot say; then the default is assumed.
    assert index_facts(store, "main", FakeEngine())["profile_assumed"] is True

    class Down(object):
        def index_caps(self, name):
            raise RuntimeError("cannot reach the engine")
    assert index_facts(store, "main", Down()) == {
        "retention_days": 90, "retention_tier": "90d", "profile": "lean",
        "profile_assumed": True}


def test_an_unknown_profile_is_priced_as_lean_and_the_estimate_says_so(store):
    store.create("indexes", {"name": "main", "retention_days": 90})
    store.add_usage(index="main", when="2026-12-23", bytes_ingested=10 * GB)
    items = usage_summary(store, "2026-12-01", "2026-12-24", by="index", now=T0)["items"]
    assert [(item["index"], item["profile"], item.get("profile_assumed")) for item in items] \
        == [("main", "lean", True)]
    estimate = estimate_cost(items, RATES)
    line = estimate["lines"][0]
    assert (line["profile"], line["profile_assumed"], line["rate_per_gb"]) == ("lean", True, 0.07)
    assert line["amount"] == 0.7 and estimate["total"] == 0.7      # not 1.00, the full rate
    assert estimate["notes"] == [ONE]


def test_a_known_profile_gets_no_note_and_no_mark():
    rows = [{"index": "a", "profile": "full", "bytes_ingested": 10 * GB, "retention_days": 30},
            {"index": "b", "profile": "lean", "bytes_ingested": 10 * GB, "retention_days": 30}]
    estimate = estimate_cost(rows, RATES)
    assert estimate["notes"] == [] and estimate["total"] == 1.7
    assert not any("profile_assumed" in line for line in estimate["lines"])
    assert estimate_cost([], RATES)["notes"] == []


def test_rows_without_a_profile_and_rows_marked_assumed_are_treated_alike():
    bare = estimate_cost([{"index": "a", "bytes_ingested": 10 * GB, "retention_days": 30}], RATES)
    marked = estimate_cost([{"index": "a", "bytes_ingested": 10 * GB, "retention_days": 30,
                             "profile": "full", "profile_assumed": True}], RATES)
    assert bare == marked and bare["lines"][0]["profile"] == "lean"
    # One row that knows the profile settles it for the index, in any order.
    rows = [{"index": "a", "bytes_ingested": GB, "retention_days": 30},
            {"index": "a", "bytes_ingested": GB, "retention_days": 30, "profile": "compact"}]
    for ordered in (rows, rows[::-1]):
        found = estimate_cost(ordered, RATES)
        assert found["lines"][0]["profile"] == "compact" and found["notes"] == []


def test_the_note_names_every_such_index_once():
    assert profile_notes([]) == []
    rows = [{"index": name, "bytes_ingested": GB, "retention_days": 30}
            for name in ("zeta", "alpha", "mid")]
    rows.append({"index": None, "bytes_ingested": GB, "retention_days": 30})
    estimate = estimate_cost(rows, RATES)
    assert estimate["notes"] == [
        "The profiles of the indexes alpha, mid and zeta are not known, so they are priced "
        "as lean, the profile new indexes are created with."]
    two = estimate_cost(rows[:2], RATES)["notes"][0]
    assert "indexes alpha and zeta are not known" in two
    # Usage without an index is unpriced for its own reason and is not named.
    unnamed = [line for line in estimate["lines"] if line["index"] is None][0]
    assert "profile_assumed" not in unnamed and "without an index" in unnamed["reason"]


def test_months_keep_the_mark_and_the_note():
    november = [{"index": "main", "bytes_ingested": 10 * GB, "retention_days": 90}]
    december = [{"index": "main", "bytes_ingested": 20 * GB, "retention_days": 90}]
    both = rollups.estimate_months([november, december], RATES)
    assert both["lines"][0]["profile_assumed"] is True and both["total"] == 2.1
    assert both["notes"] == [ONE]


def test_the_service_puts_the_sentence_where_the_page_shows_it(store):
    store.create("indexes", {"name": "main", "retention_days": 90})
    store.add_usage(index="main", when="2026-12-23", bytes_ingested=10 * GB)
    service = SysIndexService(store, FakeEngine(), now=Clock())
    listed = service.estimate()
    assert listed["notes"] == [ONE]
    assert listed["note"] == rollups.LIST_PRICE_NOTE + " " + ONE
    store.set_setting("pricing", {"currency": "USD", "rates": {"lean": "0.20"}})
    own = service.estimate()
    assert own["note"] == ONE and own["total"] == 2.0 and own["basis"] == "price_table"
    # With amounts turned off nothing is priced, so nothing is said about a profile.
    store.set_setting("pricing", {"off": True})
    off = service.estimate()
    assert off["notes"] == [] and "not known" not in off["note"]
    # A projection prices the lines again and must not change what they cost.
    store.set_setting("pricing", {"currency": "USD", "rates": {"lean": "0.20"}})
    assert service.projected_total(own, 2.0) == 4.0


def test_a_recorded_profile_leaves_the_note_as_it_was(store):
    store.create("indexes", {"name": "main", "retention_days": 90, "profile": "full"})
    store.add_usage(index="main", when="2026-12-23", bytes_ingested=10 * GB)
    listed = SysIndexService(store, FakeEngine(), now=Clock()).estimate()
    assert listed["note"] == rollups.LIST_PRICE_NOTE and listed["notes"] == []


def test_the_list_price_is_the_same_whatever_profile_was_assumed(store):
    """The note still names the index, so a deployment with its own table is told. At the
    list price the amount does not depend on it: every profile has the one rate."""
    assert len(set(LIST_PRICE_TABLE["rates"].values())) == 1
    store.create("indexes", {"name": "main", "retention_days": 90})
    store.add_usage(index="main", when="2026-12-23", bytes_ingested=10 * GB)
    assumed = SysIndexService(store, FakeEngine(), now=Clock()).estimate()
    assert assumed["notes"] == [ONE] and assumed["lines"][0]["rate_per_gb"] == 0.1
    for profile in LIST_PRICE_TABLE["rates"]:
        known = estimate_cost([{"index": "main", "profile": profile, "retention_days": 90,
                                "bytes_ingested": 10 * GB}], LIST_PRICE_TABLE)
        assert known["total"] == assumed["total"] == 21.0, profile
    assert "20 USD a month" in rollups.LIST_PRICE_NOTE
    assert "0.10 USD per GB ingested" in rollups.LIST_PRICE_NOTE
    assert "free" not in rollups.LIST_PRICE_NOTE and "profile" not in rollups.LIST_PRICE_NOTE


# --- the routes ------------------------------------------------------------------------

@pytest.fixture
def app(tmp_path):
    app = FakeApp(tmp_path, now=Clock())
    routes.register(app.router)
    app.store.create("indexes", {"name": "main", "retention_days": 90})
    app.store.add_usage(index="main", source="aws:cloudtrail", when="2026-12-23",
                        bytes_ingested=3 * GB, events_ingested=1000)
    yield app
    app.store.close()


def test_the_estimate_route_carries_the_note(app):
    body = call(app, None, "GET", "/v1/usage/estimate").json_body()
    assert body["notes"] == [ONE] and body["note"].endswith(ONE)
    assert body["lines"][0]["profile"] == "lean" and body["lines"][0]["profile_assumed"] is True


@pytest.mark.parametrize("path, query, field, accepted", [
    ("/v1/usage/estimate", "strat=2026-12-01", "strat", "start, end"),
    ("/v1/usage/estimate", "start=2026-12-01&by=index", "by", "start, end"),
    ("/v1/usage/estimate", "price_table=free", "price_table", "start, end"),
    ("/v1/usage/summary", "group=index", "group", "start, end, by"),
    ("/v1/usage/summary", "by=index&limit=5", "limit", "start, end, by"),
    ("/v1/usage/summary", "From=-7d", "From", "start, end, by"),
])
def test_a_parameter_the_route_does_not_take_is_refused_by_name(app, path, query, field,
                                                                accepted):
    response = call(app, None, "GET", "%s?%s" % (path, query))
    assert response.status == 400, response.json_body()
    error = response.json_body()["error"]
    assert error["code"] == "invalid_request" and error["field"] == field
    assert error["message"].startswith("%s is not a parameter of" % field)
    assert error["message"].endswith("It takes: %s." % accepted)


def test_the_first_unknown_parameter_in_order_is_the_one_named(app):
    response = call(app, None, "GET", "/v1/usage/summary?zeta=1&alpha=2&by=index")
    assert response.json_body()["error"]["field"] == "alpha"


def test_the_accepted_parameters_still_work(app):
    assert call(app, None, "GET",
                "/v1/usage/estimate?start=2026-12-01&end=2026-12-24").status == 200
    assert call(app, None, "GET",
                "/v1/usage/summary?start=-7d&end=2026-12-24&by=index").status == 200
    assert call(app, None, "GET", "/v1/usage/summary").status == 200
    assert call(app, None, "GET", "/v1/usage/estimate").status == 200
