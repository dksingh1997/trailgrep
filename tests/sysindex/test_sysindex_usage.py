"""Usage roll-ups from the store counters and the deterministic cost estimate."""

import itertools
import random

import pytest

from trailgrep.engine.fake import FakeEngine
from trailgrep.store import Store
from trailgrep.sysindex import (UsageError, estimate_cost, read_price_table, retention_tier,
                             usage_summary)
from trailgrep.sysindex.service import SysIndexService
from trailgrep.sysindex.usage import day_range, gb, month_to_date, parse_by

from sysindex_testlib import T0, Clock

PRICES = {"full": {"30d": "0.50", "90d": "0.60", "1y": "0.80", "2y": "1.10"},
          "lean": {"30d": "0.30", "1y": "0.45"}}


@pytest.fixture
def store():
    with Store(":memory:", secret_key="test-secret-key-for-sysindex-001", clock=Clock()) as made:
        yield made


def _fill(store):
    store.create("indexes", {"name": "main", "retention_days": 90, "profile": "full"})
    store.create("indexes", {"name": "flow", "retention_days": 400, "profile": "lean"})
    add = store.add_usage
    add(index="main", source="aws:cloudtrail", when="2026-12-22", bytes_ingested=3000000000,
        events_ingested=2000000)
    add(index="main", source="okta:system", when="2026-12-23", bytes_ingested=500000000,
        events_ingested=400000)
    add(index="main", source="aws:cloudtrail", when="2026-12-23", bytes_ingested=1500000000,
        events_ingested=1000000)
    add(index="flow", source="aws:vpcflow", when="2026-12-23", bytes_ingested=12345678901,
        events_ingested=90000000)
    add(actor="usr_1", source="app", when="2026-12-23", queries_run=7, bytes_scanned=99000)
    add(index="main", source="aws:cloudtrail", when="2026-11-30", bytes_ingested=777)


def test_summary_by_day_is_the_default_and_fills_gb(store):
    _fill(store)
    found = usage_summary(store, "2026-12-01", "2026-12-24", now=T0)
    assert (found["start"], found["end"], found["by"], found["next"]) == (
        "2026-12-01", "2026-12-24", "day", None)
    assert [(item["day"], item["bytes_ingested"], item["gb_ingested"], item["queries_run"])
            for item in found["items"]] == [
        ("2026-12-22", 3000000000, 3.0, 0), ("2026-12-23", 14345678901, 14.345679, 7)]
    assert found["totals"]["bytes_ingested"] == 17345678901
    assert found["totals"]["gb_ingested"] == 17.345679 and found["totals"]["queries_run"] == 7


def test_summary_by_index_carries_what_the_price_depends_on(store):
    _fill(store)
    items = usage_summary(store, "2026-12-01", "2026-12-24", by="index", now=T0)["items"]
    assert [(i["index"], i["bytes_ingested"], i["retention_days"], i["retention_tier"],
             i["profile"]) for i in items] == [
        (None, 0, None, None, "lean"), ("flow", 12345678901, 400, "2y", "lean"),
        ("main", 5000000000, 90, "90d", "full")]
    # Both indexes say their profile, so nothing was assumed.
    assert not any("profile_assumed" in item for item in items)


def test_summary_by_source_type_leaves_out_query_sources(store):
    _fill(store)
    items = usage_summary(store, "2026-12-01", "2026-12-24", by="source_type", now=T0)["items"]
    assert [(i["source_type"], i["bytes_ingested"], i["events_ingested"]) for i in items] == [
        ("aws:cloudtrail", 4500000000, 3000000), ("aws:vpcflow", 12345678901, 90000000),
        ("okta:system", 500000000, 400000)]
    stacked = usage_summary(store, "2026-12-22", "2026-12-23", by="day,source_type", now=T0)
    assert stacked["by"] == "day,source_type"
    assert [(i["day"], i["source_type"], i["gb_ingested"]) for i in stacked["items"]] == [
        ("2026-12-22", "aws:cloudtrail", 3.0), ("2026-12-23", "aws:cloudtrail", 1.5),
        ("2026-12-23", "aws:vpcflow", 12.345679), ("2026-12-23", "okta:system", 0.5)]


def test_summary_by_connection_uses_index_and_source_type(store):
    _fill(store)
    trail = store.create("connections", {"name": "CloudTrail prod", "method": "s3",
                                         "source_type": "aws:cloudtrail", "index": "main"})
    rule = store.create("index_rules", {"name": "flow", "source_type": "aws:vpcflow",
                                        "index": "flow"})
    flow = store.create("connections", {"name": "Flow logs", "method": "s3",
                                        "source_type": "aws:vpcflow", "index_rule_id": rule.id})
    items = usage_summary(store, "2026-12-01", "2026-12-24", by="connection", now=T0)["items"]
    by_name = {item["connection_name"]: item for item in items}
    assert by_name["CloudTrail prod"]["connection_id"] == trail.id
    assert by_name["CloudTrail prod"]["bytes_ingested"] == 4500000000
    assert by_name["Flow logs"]["connection_id"] == flow.id
    assert by_name["Flow logs"]["gb_ingested"] == 12.345679
    # okta events have no connection: the row says so instead of guessing
    assert by_name[None]["connection_id"] is None
    assert (by_name[None]["index"], by_name[None]["source_type"]) == ("main", "okta:system")
    assert len(items) == 3

    other = store.create("connections", {"name": "CloudTrail dev", "method": "s3",
                                         "source_type": "aws:cloudtrail", "index": "main"})
    items = usage_summary(store, "2026-12-01", "2026-12-24", by="connection", now=T0)["items"]
    shared = [item for item in items if item.get("shared")]
    assert len(shared) == 1 and shared[0]["connection_id"] is None
    assert shared[0]["connection_ids"] == sorted([trail.id, other.id])
    assert shared[0]["bytes_ingested"] == 4500000000


def test_summary_ranges_and_refusals(store):
    _fill(store)
    assert day_range(None, None, T0) == ("2026-11-25", "2026-12-24")
    assert day_range("-7d", "now", T0) == ("2026-12-17", "2026-12-24")
    assert day_range("2026-12-01T05:00:00Z", T0, T0) == ("2026-12-01", "2026-12-24")
    assert month_to_date(T0) == ("2026-12-01", "2026-12-24")
    assert usage_summary(store, now=T0)["start"] == "2026-11-25"
    assert parse_by("day") == ("day",) and parse_by(["index", "day"]) == ("index", "day")
    for bad in ("month", "index,connection", "day,day", "day,index,source_type"):
        with pytest.raises(UsageError):
            parse_by(bad)
    with pytest.raises(UsageError) as caught:
        usage_summary(store, "2026-12-24", "2026-12-01", now=T0)
    assert caught.value.status == 400 and "after" in str(caught.value)
    with pytest.raises(UsageError):
        usage_summary(store, "yesterday-ish", None, now=T0)
    with pytest.raises(UsageError):
        usage_summary(store, "2026-13-01", None, now=T0)


def test_an_empty_store_gives_zeros(store):
    found = usage_summary(store, now=T0)
    assert found["items"] == [] and found["totals"]["bytes_ingested"] == 0
    assert found["totals"]["gb_ingested"] == 0.0


def test_retention_tiers():
    assert [retention_tier(days) for days in (1, 30, 31, 90, 91, 365, 366, 730, 731, 2555)] == [
        "30d", "30d", "90d", "90d", "1y", "1y", "2y", "2y", "3y", "7y"]
    assert retention_tier(None) is None and retention_tier(0) is None
    assert retention_tier(True) is None


def test_price_table_forms_are_equivalent():
    nested, _ = read_price_table(PRICES)
    tuples, _ = read_price_table({(profile, tier): rate for profile, tiers in PRICES.items()
                                  for tier, rate in tiers.items()})
    listed, currency = read_price_table({"currency": "EUR", "rates": [
        {"profile": profile, "retention": tier, "rate_per_gb": rate}
        for profile, tiers in PRICES.items() for tier, rate in tiers.items()]})
    days, _ = read_price_table({"full": {30: "0.50", "90": "0.60", "365d": "0.80", 730: "1.10"},
                                "lean": {"30d": "0.30", "365": "0.45"}})
    assert nested == tuples == listed == days and currency == "EUR"
    for bad in (None, "0.5", {"full": ["0.5"]}, {"full": {"soon": "1"}}, {"full": {"30d": "x"}},
                {"full": {"30d": -1}}, [{"profile": "full"}], {"full": {"30d": True}}):
        with pytest.raises(UsageError):
            read_price_table(bad)


def test_estimate_is_the_formula(store):
    _fill(store)
    usage = usage_summary(store, "2026-12-01", "2026-12-24", by="index", now=T0)["items"]
    estimate = estimate_cost(usage, PRICES)
    assert estimate["currency"] == "USD" and estimate["bytes_per_gb"] == 1000000000
    assert [(line["index"], line["profile"], line["retention_tier"], line["gb"],
             line["rate_per_gb"], line["amount"]) for line in estimate["lines"]] == [
        ("flow", "lean", "2y", 12.345679, None, None), ("main", "full", "90d", 5.0, 0.6, 3.0)]
    assert estimate["total"] == 3.0 and estimate["complete"] is False
    assert estimate["unpriced"] == ["flow"]
    assert "no rate for the lean profile at the 2y" in estimate["lines"][0]["reason"]
    assert estimate["bytes_ingested"] == 17345678901 and estimate["gb_ingested"] == 17.345679

    full = estimate_cost(usage, dict(PRICES, lean=dict(PRICES["lean"], **{"2y": "0.07"})))
    # 12,345,678,901 bytes x 0.07 / 1e9 = 0.86419752307 -> 0.86
    assert [line["amount"] for line in full["lines"]] == [0.86, 3.0]
    assert full["total"] == 3.86 and full["complete"] is True and full["unpriced"] == []


def test_estimate_rounds_each_line_half_up_and_sums_the_rounded_lines():
    rows = [{"index": "a", "bytes_ingested": 5000000, "retention_days": 30},     # 0.005
            {"index": "b", "bytes_ingested": 4999999, "retention_days": 30},     # 0.004999999
            {"index": "c", "bytes_ingested": 1015000000, "retention_days": 30},  # 1.015
            {"index": "d", "bytes_ingested": 2675000000, "retention_days": 30}]  # 2.675
    rows = [dict(row, profile="full") for row in rows]
    estimate = estimate_cost(rows, {"full": {"30d": 1}})
    assert [line["amount"] for line in estimate["lines"]] == [0.01, 0.0, 1.02, 2.68]
    assert estimate["total"] == 3.71
    assert estimate["total"] == round(sum(line["amount"] for line in estimate["lines"]), 2)
    # binary floating point would get these wrong: 2.675 is stored as 2.67499999...
    assert round(2.675, 2) == 2.67
    assert "half away from zero" in estimate["rounding"]


def test_estimate_is_deterministic_in_any_order_and_split():
    rng = random.Random(7)
    rows = []
    for name in ("alpha", "beta", "gamma", "delta"):
        days = rng.choice([30, 90, 365, 730])
        for _ in range(6):
            rows.append({"index": name, "bytes_ingested": rng.randrange(1, 10 ** 12),
                         "retention_days": days, "profile": "full"})
    first = estimate_cost(rows, PRICES)
    for permutation in itertools.islice(itertools.permutations(rows), 0, 5000, 997):
        assert estimate_cost(list(permutation), PRICES) == first
    for _ in range(20):
        shuffled = rows[:]
        rng.shuffle(shuffled)
        assert estimate_cost(shuffled, PRICES) == first
    # the same usage given as one row per index gives the same numbers
    merged = {}
    for row in rows:
        entry = merged.setdefault(row["index"], dict(row, bytes_ingested=0))
        entry["bytes_ingested"] += row["bytes_ingested"]
    assert estimate_cost(list(merged.values()), PRICES) == first
    # and a rate written as text, a whole number of cents or a float is the same rate
    assert estimate_cost(rows, {"full": {"30d": 0.5, "90d": 0.6, "1y": 0.8, "2y": 1.1}}) == first


def test_estimate_handles_missing_facts_and_bad_rows():
    rows = [{"index": "noretention", "bytes_ingested": 10 ** 9},
            {"index": None, "bytes_ingested": 10 ** 9, "retention_days": 30},
            {"index": "tiered", "bytes_ingested": 10 ** 9, "retention_tier": "1y"},
            {"index": "empty", "bytes_ingested": 0, "retention_days": 30}]
    estimate = estimate_cost(rows, PRICES)
    lines = {line["index"]: line for line in estimate["lines"]}
    assert set(lines) == {None, "noretention", "tiered"}
    assert "no retention period" in lines["noretention"]["reason"]
    assert "without an index" in lines[None]["reason"]
    # No row names a profile, so each is priced as lean: 1 GB at the 1y rate of 0.45.
    assert lines["tiered"]["profile"] == "lean" and lines["tiered"]["profile_assumed"] is True
    assert lines["tiered"]["amount"] == 0.45 and estimate["total"] == 0.45
    assert estimate["unpriced"] == [None, "noretention"]
    assert estimate_cost([], PRICES)["total"] == 0.0
    for bad in ([{"index": "a", "bytes_ingested": -1}], [{"index": "a", "bytes_ingested": 1.5}],
                ["a"]):
        with pytest.raises(UsageError):
            estimate_cost(bad, PRICES)


def test_gb_is_decimal_gigabytes_rounded_to_six_places():
    assert gb(0) == 0.0 and gb(10 ** 9) == 1.0 and gb(1500000) == 0.0015
    assert gb(1499) == 0.000001 and gb(1500) == 0.000002 and gb(499) == 0.0


def test_service_estimate_uses_the_pricing_setting(store):
    _fill(store)
    service = SysIndexService(store, FakeEngine(), now=Clock())
    # Nothing configured: the list price of the hosted Startup plan. Every GB is charged
    # at one rate, 0.10, and December is charged its base fee.
    listed = service.estimate()
    assert (listed["start"], listed["end"]) == ("2026-12-01", "2026-12-24")
    assert listed["priced"] is True and listed["basis"] == "hosted_price"
    assert listed["free_gb_per_month"] == 0.0 and "list price" in listed["note"]
    assert [line["gb"] for line in listed["lines"]] == [12.345679, 5.0]
    assert [line["amount"] for line in listed["lines"]] == [1.23, 0.5]
    assert (listed["usage_amount"], listed["base_amount"], listed["total"]) == (1.73, 20.0, 21.73)
    # Amounts can be turned off.
    store.set_setting("pricing", {"off": True})
    unpriced = service.estimate()
    assert unpriced["priced"] is False and unpriced["basis"] == "unpriced"
    assert unpriced["total"] == 0.0 and "turned off" in unpriced["note"]
    assert [line["amount"] for line in unpriced["lines"]] == [None, None]
    store.set_setting("pricing", {"currency": "USD", "rates": PRICES})
    priced = service.estimate()
    assert priced["priced"] is True and priced["total"] == 3.0
    assert priced["basis"] == "price_table" and priced["free_gb_per_month"] == 0.0
    assert priced["base_amount"] == 0.0 and priced["usage_amount"] == 3.0
    november = service.estimate("2026-11-01", "2026-11-30")
    assert [line["bytes_ingested"] for line in november["lines"]] == [777]
    assert november["lines"][0]["amount"] == 0.0 and november["total"] == 0.0
    assert service.usage_summary("2026-12-22", "2026-12-22")["items"][0]["gb_ingested"] == 3.0
    assert service.estimate_cost([], PRICES)["lines"] == []
    configured = SysIndexService(Store(":memory:", secret_key="k" * 32), FakeEngine(),
                                 now=Clock(), config={"price_table": PRICES})
    assert configured.estimate()["priced"] is True


# ------------------------------------------------- flat rates and the free allowance

# A table a deployment configures: a free allowance and a rate for each profile. The
# list price has neither an allowance nor a rate that depends on the profile; the
# mechanism is kept for tables like this one.
OWN = {"currency": "USD", "free_gb_per_month": 100,
       "rates": {"full": "0.10", "lean": "0.07", "compact": "0.05", "slim": "0.05"}}
GB = 1000000000


def _rows(*triples):
    return [{"index": name, "profile": profile, "bytes_ingested": int(amount * GB),
             "retention_days": 365} for name, profile, amount in triples]


def test_a_rate_per_profile_applies_to_every_retention():
    rates, currency = read_price_table({"full": "0.10", "lean": {"30d": "0.03", "*": "0.07"}})
    assert rates[("full", "*")] == rates[("lean", "*")] + rates[("lean", "30d")]
    rows = [{"index": "a", "profile": "full", "bytes_ingested": 2 * GB},            # no retention
            {"index": "b", "profile": "lean", "bytes_ingested": GB, "retention_days": 30},
            {"index": "c", "profile": "lean", "bytes_ingested": GB, "retention_days": 400},
            {"index": "d", "profile": "compact", "bytes_ingested": GB, "retention_days": 30}]
    estimate = estimate_cost(rows, {"full": "0.10", "lean": {"30d": "0.03", "*": "0.07"}})
    assert [line["amount"] for line in estimate["lines"]] == [0.2, 0.03, 0.07, None]
    assert estimate["unpriced"] == ["d"] and estimate["total"] == 0.3


def test_the_free_allowance_is_taken_from_the_highest_rate_first():
    from trailgrep.sysindex import LIST_PRICE_TABLE, free_allowance_bytes
    assert free_allowance_bytes(OWN) == 100 * GB
    assert LIST_PRICE_TABLE["free_gb_per_month"] == 0
    assert free_allowance_bytes(LIST_PRICE_TABLE) == 0, "the list price has no free allowance"
    rows = _rows(("cold", "compact", 500), ("hot", "full", 60), ("warm", "lean", 90))
    estimate = estimate_cost(rows, OWN)
    by_name = {line["index"]: line for line in estimate["lines"]}
    # 100 GB free: all 60 GB of the 0.10 index, then 40 GB of the 0.07 one.
    assert by_name["hot"]["free_bytes"] == 60 * GB and by_name["hot"]["amount"] == 0.0
    assert by_name["warm"]["free_bytes"] == 40 * GB and by_name["warm"]["amount"] == 3.5
    assert by_name["cold"]["free_bytes"] == 0 and by_name["cold"]["amount"] == 25.0
    assert estimate["total"] == 28.5 and estimate["free_bytes_used"] == 100 * GB
    assert sum(line["billable_bytes"] for line in estimate["lines"]) == 550 * GB
    # The order of the rows changes nothing, and usage below the allowance costs nothing.
    assert estimate_cost(list(reversed(rows)), OWN) == estimate
    small = estimate_cost(_rows(("hot", "full", 99.9)), OWN)
    assert small["total"] == 0.0 and small["free_bytes_used"] == int(99.9 * GB)
    # Two indexes with one rate: the tie goes by name, so the result is still one answer.
    tie = estimate_cost(_rows(("b", "full", 80), ("a", "full", 80)), OWN)
    assert [(line["index"], line["free_bytes"]) for line in tie["lines"]] == [
        ("a", 80 * GB), ("b", 20 * GB)]
    assert tie["total"] == 6.0
    for bad in ("many", -1, True):
        with pytest.raises(UsageError):
            estimate_cost(rows, dict(OWN, free_gb_per_month=bad))
    # The list price charges every byte: nothing of an index is free under it.
    listed = estimate_cost(rows, LIST_PRICE_TABLE)
    assert listed["free_bytes"] == listed["free_bytes_used"] == 0
    assert [line["free_bytes"] for line in listed["lines"]] == [0, 0, 0]
    assert [line["amount"] for line in listed["lines"]] == [50.0, 6.0, 9.0]


def test_the_annual_bill_of_the_published_examples():
    # 250 GB a day for 365 days, one month at a time (30.4167 days), list price: the base
    # fee and 7,604.17 GB at 0.10, the same on every profile.
    from trailgrep.sysindex import LIST_PRICE_TABLE
    month = 250 * 365 / 12.0
    for profile in ("full", "lean", "compact", "slim"):
        one = estimate_cost(_rows(("main", profile, month)), LIST_PRICE_TABLE)
        assert one["total"] == 780.42 and round(one["total"] * 12, 2) == 9365.04, profile


def test_every_month_of_a_range_gets_its_own_allowance(store):
    from trailgrep.sysindex import estimate_months, months_between
    assert months_between("2026-11-20", "2027-01-03") == [
        ("2026-11-20", "2026-11-30"), ("2026-12-01", "2026-12-31"), ("2027-01-01", "2027-01-03")]
    assert months_between("2026-12-24", "2026-12-24") == [("2026-12-24", "2026-12-24")]
    november, december = _rows(("main", "full", 150)), _rows(("main", "full", 30))
    both = estimate_months([november, december], OWN)
    # November: 50 GB billable. December: under the allowance, and its 70 GB spare is lost.
    assert both["total"] == 5.0 and both["free_bytes_used"] == 130 * GB
    assert [(line["index"], line["bytes_ingested"], line["billable_bytes"], line["amount"])
            for line in both["lines"]] == [("main", 180 * GB, 50 * GB, 5.0)]
    assert estimate_months([november], OWN) == estimate_cost(november, OWN)

    store.create("indexes", {"name": "main", "retention_days": 90, "profile": "full"})
    store.add_usage(index="main", when="2026-11-14", bytes_ingested=150 * GB)
    store.add_usage(index="main", when="2026-12-20", bytes_ingested=30 * GB)
    service = SysIndexService(store, FakeEngine(), now=Clock())
    # The list price: 180 GB at 0.10, and the base fee of November and of December.
    ranged = service.estimate("2026-11-01", "2026-12-24")
    assert ranged["basis"] == "hosted_price" and ranged["base_months"] == 2
    assert (ranged["usage_amount"], ranged["base_amount"], ranged["total"]) == (18.0, 40.0, 58.0)
    assert service.estimate()["total"] == 23.0          # December to date: 3.00 and one fee


# ---------------------------------------------------------------------- the base fee

def test_a_month_with_no_ingest_costs_the_base_fee():
    from trailgrep.sysindex import LIST_PRICE_TABLE, base_fee
    assert LIST_PRICE_TABLE["base_per_month"] == "20" and str(base_fee(LIST_PRICE_TABLE)) == "20.00"
    empty = estimate_cost([], LIST_PRICE_TABLE)
    assert empty["lines"] == [] and empty["bytes_ingested"] == 0
    assert (empty["base_per_month"], empty["base_months"]) == (20.0, 1)
    assert (empty["usage_amount"], empty["base_amount"], empty["total"]) == (0.0, 20.0, 20.0)
    # Rows that hold no bytes are no usage either.
    assert estimate_cost(_rows(("main", "lean", 0)), LIST_PRICE_TABLE)["total"] == 20.0
    # The total is the base fee and the lines, each on its own, to check by hand.
    some = estimate_cost(_rows(("a", "lean", 1), ("b", "full", 2.5)), LIST_PRICE_TABLE)
    assert [line["amount"] for line in some["lines"]] == [0.1, 0.25]
    assert some["usage_amount"] == 0.35 and some["base_amount"] == 20.0
    assert some["total"] == 20.35 == round(some["base_amount"] + some["usage_amount"], 2)
    assert "plus the base fee" in some["rounding"]


def test_two_calendar_months_cost_two_base_fees(store):
    from trailgrep.sysindex import LIST_PRICE_TABLE, estimate_months
    quiet = estimate_months([[], []], LIST_PRICE_TABLE)
    assert (quiet["base_months"], quiet["base_amount"], quiet["total"]) == (2, 40.0, 40.0)
    busy = estimate_months([_rows(("main", "lean", 10)), [], _rows(("main", "lean", 5))],
                           LIST_PRICE_TABLE)
    assert (busy["base_months"], busy["base_amount"]) == (3, 60.0)
    assert busy["usage_amount"] == 1.5 and busy["total"] == 61.5
    assert [line["amount"] for line in busy["lines"]] == [1.5]
    # `months` counts the fee the same way when one call covers several months.
    assert estimate_cost(_rows(("main", "lean", 15)), LIST_PRICE_TABLE, months=3)["total"] == 61.5
    # Through the service: an empty workspace still owes the fee of each month it spans.
    service = SysIndexService(store, FakeEngine(), now=Clock())
    assert service.estimate()["total"] == 20.0, "a month to date shows the whole month's fee"
    assert service.estimate("2026-12-24", "2026-12-24")["total"] == 20.0
    spanning = service.estimate("2026-11-30", "2026-12-01")
    assert (spanning["base_months"], spanning["total"]) == (2, 40.0)
    assert service.estimate("2026-10-15", "2026-12-24")["total"] == 60.0


def test_a_configured_table_without_a_base_fee_has_none():
    from trailgrep.sysindex import base_fee
    assert base_fee(PRICES) == 0 and base_fee(OWN) == 0
    for table in (PRICES, OWN, {"currency": "EUR", "rates": {"lean": "0.02"}}):
        empty = estimate_cost([], table)
        assert (empty["base_per_month"], empty["base_amount"], empty["total"]) == (0.0, 0.0, 0.0)
    plain = estimate_cost(_rows(("main", "full", 200)), OWN)
    assert plain["total"] == plain["usage_amount"] == 10.0 and plain["base_amount"] == 0.0
    # A table that sets one is charged it, rounded to cents; a fee is never below zero.
    own = dict(OWN, base_per_month="7.505")
    assert str(base_fee(own)) == "7.51"
    charged = estimate_cost(_rows(("main", "full", 200)), own)
    assert (charged["base_amount"], charged["usage_amount"]) == (7.51, 10.0)
    assert charged["total"] == 17.51
    for bad in ("many", -1, True):
        with pytest.raises(UsageError) as refused:
            estimate_cost([], dict(OWN, base_per_month=bad))
        assert "base_per_month" in str(refused.value)
    # A fee beside rates that are not under `rates` is not a fee: it would be a profile.
    with pytest.raises(UsageError):
        read_price_table({"lean": "0.02", "base_per_month": [20]})


def test_a_projection_counts_the_base_fee_once(store):
    store.create("indexes", {"name": "main", "retention_days": 90, "profile": "full"})
    store.add_usage(index="main", when="2026-12-20", bytes_ingested=30 * GB)
    service = SysIndexService(store, FakeEngine(), now=Clock())
    so_far = service.estimate()
    assert so_far["total"] == 23.0
    # Twice the bytes is twice the usage amount and the same one fee: 26, not 46.
    assert service.projected_total(so_far, 2.0) == 26.0


# ------------------------------------------------------------------------------- quote

# docs/spec/pricing.md, section 5: a year, index in the customer's bucket, 12 base fees
# included. The same on every profile.
PUBLISHED = {250: 9365.04, 500: 18489.96, 2000: 73239.96}


@pytest.mark.parametrize("gb_per_day", sorted(PUBLISHED))
@pytest.mark.parametrize("profile", ["full", "lean", "compact", "slim"])
def test_a_quote_gives_the_published_examples(gb_per_day, profile):
    from trailgrep.sysindex import quote
    found = quote(gb_per_day, profile, 365)
    assert found["year"]["amount"] == PUBLISHED[gb_per_day]
    assert found["basis"] == "hosted_price" and found["priced"] is True
    assert found["year"]["amount"] == round(found["month"]["amount"] * 12, 2)


def test_a_quote_shows_the_base_fee_on_its_own_line():
    from trailgrep.sysindex import quote
    found = quote(250)
    assert found["base_per_month"] == 20.0 and found["free_gb_per_month"] == 0.0
    month, year = found["month"], found["year"]
    assert (month["usage_amount"], month["base_amount"], month["amount"]) == (760.42, 20.0, 780.42)
    assert (year["usage_amount"], year["base_amount"], year["amount"]) == (9125.04, 240.0, 9365.04)
    assert month["free_bytes"] == 0 and month["billable_bytes"] == month["bytes_ingested"]
    assert found["effective_rate_per_gb"] == 0.1026          # 9,365.04 / 91,250 GB
    assert found["assumptions"] == [
        "One index. A year is 365 days in 12 equal months.",
        "The year is 12 times the month, so the base fee counts 12 times.",
        "Only the base fee and GB ingested are charged: not queries, scanned bytes, users, "
        "rules, alerts, sources or agents."]


def test_a_quote_is_the_bill_for_the_same_bytes():
    from trailgrep.sysindex import LIST_PRICE_TABLE, estimate_cost, quote
    found = quote("250", "lean", 30)
    assert found["month"]["gb"] == 7604.166667 and found["month"]["billable_gb"] == 7604.166667
    assert found["month"]["amount"] == 780.42
    billed = estimate_cost([{"index": "main", "profile": "lean", "retention_days": 30,
                             "bytes_ingested": found["month"]["bytes_ingested"]}],
                           LIST_PRICE_TABLE)
    assert billed["total"] == found["month"]["amount"]
    assert quote(250.0, "lean", 30) == found == quote("250.0", "lean", 30)


def test_a_quote_for_an_index_we_keep_adds_storage_months():
    from trailgrep.sysindex import hosted_index_rate, quote, storage_months
    assert [storage_months(days) for days in (1, 30, 31, 90, 91, 365, 366, 730)] == [
        1, 1, 3, 3, 12, 12, 24, 24]
    # The published prices of an index the hosted service keeps: the rate, 0.10, and
    # 0.005 for each month of the retention tier.
    for profile in ("full", "lean", "compact", "slim"):
        assert [str(hosted_index_rate(profile, days)) for days in (30, 90, 365, 730)] == [
            "0.105", "0.115", "0.160", "0.220"]
    assert [quote(250, "lean", days, hosted_index=True)["rate_per_gb"]
            for days in (30, 90, 365)] == [0.105, 0.115, 0.16]
    assert quote(250, "lean", 365, hosted_index=True)["year"]["amount"] == 14840.04
    assert quote(250, "full", 30, hosted_index=True)["month"]["base_amount"] == 20.0


def test_a_small_quote_is_the_base_fee_and_every_gb_and_bad_input_is_refused():
    from trailgrep.sysindex import UsageError, quote
    small = quote(3, "full", 30)          # 91.25 GB a month, and none of it is free
    assert small["month"]["billable_bytes"] == small["month"]["bytes_ingested"] == 91250000000
    assert small["month"]["usage_amount"] == 9.13 and small["month"]["amount"] == 29.13
    assert small["year"]["amount"] == 349.56 and small["effective_rate_per_gb"] == 0.3192
    nothing = quote(0, "lean", 30)        # no ingest: the base fee alone
    assert nothing["priced"] is True and nothing["month"]["usage_amount"] == 0.0
    assert nothing["month"]["amount"] == 20.0 and nothing["year"]["amount"] == 240.0
    assert nothing["effective_rate_per_gb"] is None
    for bad in ((-1, "lean", 30), ("x", "lean", 30), (5, "tiny", 30), (5, "lean", 0),
                (5, "lean", 1.5), (float("inf"), "lean", 30), (5, "lean", True)):
        with pytest.raises(UsageError):
            quote(*bad)


def test_every_index_profile_has_a_list_price_in_the_order_of_the_engine():
    from trailgrep.engine import PROFILES
    from trailgrep.sysindex import HOSTED_INDEX_PER_GB_MONTH, LIST_PRICE_TABLE, UsageError, quote
    assert list(LIST_PRICE_TABLE["rates"]) == list(PROFILES) == ["full", "lean", "compact", "slim"]
    assert list(HOSTED_INDEX_PER_GB_MONTH) == list(PROFILES)
    for hosted in (False, True):
        with pytest.raises(UsageError) as refused:
            quote(5, "tiny", 30, hosted_index=hosted)
        assert str(refused.value) == "profile must be one of: full, lean, compact, slim."
        assert refused.value.field == "profile"


def test_every_profile_is_quoted_and_billed_at_the_one_list_rate():
    """The list price does not depend on the index profile: a GB costs the same on all
    four, in the customer's bucket and when the hosted service keeps the index. The table
    still holds a rate for each profile, and the quote still takes one."""
    from trailgrep.sysindex import (HOSTED_INDEX_PER_GB_MONTH, LIST_PRICE_TABLE,
                                 hosted_index_rate, quote)
    assert set(LIST_PRICE_TABLE["rates"].values()) == {"0.10"}
    assert set(HOSTED_INDEX_PER_GB_MONTH.values()) == {"0.005"}
    others = ("full", "compact", "slim")
    for days in (30, 90, 365, 730):
        for profile in others:
            assert hosted_index_rate(profile, days) == hosted_index_rate("lean", days)
        for gb_per_day in (3, 250, 2000):
            for hosted in (False, True):
                lean = quote(gb_per_day, "lean", days, hosted_index=hosted)
                for profile in others:
                    found = quote(gb_per_day, profile, days, hosted_index=hosted)
                    assert found["profile"] == profile and found["priced"] is True
                    assert found["basis"] == "hosted_price" and found["hosted_index"] is hosted
                    assert dict(found, profile="lean") == lean
    assert quote(250, "slim", 365)["rate_per_gb"] == 0.1
    assert quote(250, "slim", 365)["year"]["amount"] == PUBLISHED[250]
    assert str(hosted_index_rate("slim", 365)) == "0.160"
    assert quote(250, "slim", 365, hosted_index=True)["rate_per_gb"] == 0.16
    # Usage is billed by the same table: the same bytes cost the same on every profile.
    month = 250 * 365 / 12.0
    for profile in ("full", "lean", "compact", "slim"):
        billed = estimate_cost(_rows(("main", profile, month)), LIST_PRICE_TABLE)
        assert billed["complete"] is True and billed["lines"][0]["profile"] == profile
        assert billed["lines"][0]["rate_per_gb"] == 0.1 and billed["total"] == 780.42


def test_a_configured_table_may_still_price_each_profile_and_share_an_allowance():
    """What the list price no longer does, a deployment's own table still can."""
    month = 250 * 365 / 12.0
    slim = estimate_cost(_rows(("main", "slim", month)), OWN)
    assert slim["complete"] is True and slim["lines"][0]["profile"] == "slim"
    assert slim["lines"][0]["rate_per_gb"] == 0.05
    assert slim["total"] == estimate_cost(_rows(("main", "compact", month)), OWN)["total"]
    assert slim["total"] < estimate_cost(_rows(("main", "full", month)), OWN)["total"]
    # The allowance goes to the highest rate first; slim and compact tie, so by name.
    both = estimate_cost(_rows(("b-slim", "slim", 80), ("a-compact", "compact", 80)), OWN)
    assert [(line["index"], line["free_bytes"]) for line in both["lines"]] == [
        ("a-compact", 80 * GB), ("b-slim", 20 * GB)]
    assert both["total"] == 3.0


def test_a_slim_index_is_metered_and_estimated_like_any_other(store):
    """The meter counts source-field bytes whatever the profile, and the estimate reads
    the profile from the engine when the index's record names none."""
    from trailgrep.connections.metering import MeteredEngine, source_bytes
    engine = FakeEngine()
    engine.create_index("bulk", profile="slim")
    events = [{"_time": "2026-12-23T10:00:%02dZ" % n, "_type": "aws:cloudtrail",
               "eventName": "ConsoleLogin", "sourceIPAddress": "198.51.100.%d" % n,
               "ecs": {"event": {"action": "ConsoleLogin"}}} for n in range(5)]
    batches = []
    reply = MeteredEngine(engine, batches.append).ingest("bulk", events)
    assert reply.get("rejected", 0) == 0 and len(engine.events("bulk")) == 5
    assert [(batch.index, batch.events, batch.rejected) for batch in batches] == [("bulk", 5, 0)]
    assert batches[0].bytes == sum(source_bytes(event) for event in events) > 0
    store.create("indexes", {"name": "bulk", "retention_days": 90})
    store.add_usage(index="bulk", source="aws:cloudtrail", when="2026-12-23",
                    bytes_ingested=batches[0].bytes + 300 * GB, events_ingested=5)
    service = SysIndexService(store, engine, now=Clock())
    found = service.estimate()
    assert found["basis"] == "hosted_price" and found["complete"] is True
    line = found["lines"][0]
    assert (line["index"], line["profile"], line["rate_per_gb"]) == ("bulk", "slim", 0.1)
    assert "profile_assumed" not in line and found["notes"] == []
    # 300 GB at 0.10, none of it free, and the base fee of the month.
    assert line["free_bytes"] == 0 and line["amount"] == 30.0 and found["total"] == 50.0
    assert service.quote(250, "slim", 90)["year"]["amount"] == PUBLISHED[250]
    # A deployment's own table that has no rate for slim says so; it does not guess one.
    own = service.estimate(price_table={"full": "0.10", "lean": "0.07", "compact": "0.05"})
    assert own["complete"] is False and own["unpriced"] == ["bulk"]
    assert own["lines"][0]["amount"] is None
    assert "no rate for the slim profile" in own["lines"][0]["reason"]


def test_a_quote_uses_a_deployments_own_price_table():
    from trailgrep.sysindex import quote
    own = {"currency": "EUR", "free_gb_per_month": 0, "rates": {"lean": "0.02"}}
    found = quote(100, "lean", 30, price_table=own)
    assert found["currency"] == "EUR" and found["basis"] == "price_table"
    assert found["month"]["amount"] == 60.83 and found["hosted_index"] is False
    # The table names no base fee, so the quote has none and says nothing of one.
    assert found["base_per_month"] == 0.0 and found["month"]["base_amount"] == 0.0
    assert found["month"]["usage_amount"] == 60.83 and found["year"]["base_amount"] == 0.0
    assert found["assumptions"][1:] == [
        "The year is 12 times the month.",
        "Only GB ingested are charged: not queries, scanned bytes, users, rules, alerts, "
        "sources or agents."]
    both = quote(100, "lean", 30, price_table=dict(own, base_per_month=5, free_gb_per_month=10))
    assert both["month"]["amount"] == 65.63 and both["year"]["amount"] == 787.56
    assert both["assumptions"][1] == ("The year is 12 times the month, so the base fee and "
                                      "the free allowance count 12 times.")
    missing = quote(100, "full", 30, price_table=own)
    assert missing["priced"] is False and missing["year"]["amount"] is None
    assert "no rate" in missing["reason"]
