"""The cost model and the product's price table say the same thing, and the model's cost
figures come from the measurements it is given."""

import json
import os
from decimal import Decimal

import pytest

from bench import costmodel
from trailgrep.sysindex import LIST_PRICE_TABLE, estimate_cost

# Quickwit, by index profile: what `bench/results/measured.json` held on 24 December 2026.
MEASURED = {"index_ratio": {"full": 0.576, "lean": 0.356, "compact": 0.278},
            "ingest_cpu_seconds_per_gb": {"full": 151.8, "lean": 118.3, "compact": 111.8}}
# The built-in engine: a data set of large events and one of very small events, with the
# request counts of one ingest of the first. The figures are those of
# `bench/results/chunk-engine.json` and `chunk-engine-bucket.json` on 26 December 2026.
ENGINE = {
    "machine": "one laptop", "date": "2026-12-25",
    "datasets": [
        {"name": "flaws.cloud CloudTrail (public)", "source_type": "aws:cloudtrail",
         "events": 1939207, "raw_bytes": 2389223452, "index_ratio": 0.0949,
         "ingest_cpu_seconds_per_gb": 190.4},
        {"name": "Zeek DNS, MACCDC 2012 (public)", "source_type": "zeek:dns",
         "events": 427935, "raw_bytes": 62075487, "index_ratio": 0.1085,
         "ingest_cpu_seconds_per_gb": 917.6}],
    "ingest_requests": {"put": 1239, "list": 2913, "raw_bytes": 2389223452, "what": "one run"},
    "other_ingest_requests": [
        {"put": 3161, "list": 3761, "raw_bytes": 23892234520, "what": "ten copies"}],
}
TRAIL, DNS = ENGINE["datasets"]
RESULTS = os.path.join(os.path.dirname(os.path.abspath(costmodel.__file__)), "results")
REGENERATE = ("bench/results/%s is not what the model prints now. Write it again with: "
              "PYTHONPATH=src:. /usr/bin/python3 -m bench.costmodel --json%s > "
              "bench/results/%s")


# -- the price -----------------------------------------------------------------------------

def test_the_product_ships_the_list_price_of_the_cost_model():
    table = costmodel.price_table(False)
    assert table["rates"] == LIST_PRICE_TABLE["rates"]
    assert Decimal(table["free_gb_per_month"]) == Decimal(LIST_PRICE_TABLE["free_gb_per_month"])
    assert Decimal(table["base_per_month"]) == Decimal(LIST_PRICE_TABLE["base_per_month"])
    assert table["currency"] == LIST_PRICE_TABLE["currency"] == "USD"


def test_the_list_price_is_a_base_fee_and_one_rate_for_every_profile():
    assert costmodel.PRICE["base_per_month"] == Decimal("20")
    assert costmodel.PRICE["free_gb_per_month"] == Decimal("0")
    assert costmodel.PROFILES == ("full", "lean", "compact", "slim")
    assert set(costmodel.PRICE["ingest"].values()) == {Decimal("0.10")}
    assert set(costmodel.PRICE["storage_month"].values()) == {Decimal("0.005")}
    assert list(costmodel.PRICE["ingest"]) == list(costmodel.PROFILES)
    for hosted in (False, True):
        rates = costmodel.price_table(hosted)["rates"]
        assert list(rates) == list(costmodel.PROFILES)
        assert len(set(json.dumps(rates[profile]) for profile in rates)) == 1
    for profile in costmodel.PROFILES:
        for days in (30, 90, 365, 730):
            for hosted in (False, True):
                assert costmodel.price_per_gb(profile, days, hosted) \
                    == costmodel.list_price_per_gb(days if hosted else None)
                assert costmodel.annual_bill(250, profile, days, hosted) \
                    == costmodel.annual_bill(250, "lean", days, hosted)
    with pytest.raises(ValueError):
        costmodel.price_per_gb("tiny", 30)


def test_a_bill_is_what_the_product_computes():
    # 250 GB a day, index in the customer's bucket: 7,604.17 GB x 0.10, and the base fee.
    month = Decimal(250) * 365 / 12
    assert costmodel.monthly_bill(month, "lean", 365, False) == Decimal("780.42")
    assert costmodel.annual_bill(250, "lean", 365, False) == Decimal("9365.04")
    assert costmodel.annual_bill(500, "full", 365, False) == Decimal("18489.96")
    assert costmodel.annual_bill(2000, "compact", 365, False) == Decimal("73239.96")
    # A month with no ingest is the base fee, and there is no free allowance under it.
    assert costmodel.monthly_bill(0, "full", 30, False) == Decimal("20.00")
    assert costmodel.monthly_bill(99, "full", 30, False) == Decimal("29.90")
    rows = [{"index": "main", "profile": "lean", "retention_days": 365,
             "bytes_ingested": int(month * 10 ** 9)}]
    assert Decimal(str(estimate_cost(rows, LIST_PRICE_TABLE)["total"])) == Decimal("780.42")


def test_storage_is_charged_by_retention_tier_when_we_keep_the_index():
    assert [costmodel.storage_months(days) for days in (1, 30, 31, 90, 91, 365, 366, 730, 2555)] \
        == [1, 1, 3, 3, 12, 12, 24, 24, 84]
    # The published prices of an index we keep: 0.105, 0.115 and 0.16 per GB ingested.
    assert [costmodel.list_price_per_gb(days) for days in (30, 90, 365)] \
        == [Decimal("0.105"), Decimal("0.115"), Decimal("0.16")]
    assert costmodel.list_price_per_gb() == Decimal("0.10")
    assert costmodel.price_per_gb("full", 730, True) == Decimal("0.22")
    assert costmodel.price_per_gb("compact", 365, False) == Decimal("0.10")
    hosted = costmodel.price_table(True)
    assert hosted["rates"]["lean"] == {"30d": "0.105", "90d": "0.115", "1y": "0.160",
                                       "2y": "0.220", "3y": "0.280", "5y": "0.400",
                                       "7y": "0.520"}
    assert hosted["base_per_month"] == "20"
    assert costmodel.annual_bill(250, "lean", 365, True) == Decimal("14840.04")


def test_the_products_quote_and_the_cost_model_agree():
    """`GET /v1/usage/quote` and this model must print the same dollars."""
    from trailgrep.sysindex import HOSTED_INDEX_PER_GB_MONTH, hosted_index_rate, quote
    assert {name: Decimal(rate) for name, rate in HOSTED_INDEX_PER_GB_MONTH.items()} \
        == costmodel.PRICE["storage_month"]
    for profile in costmodel.PROFILES:
        for days in (30, 90, 365, 730):
            assert hosted_index_rate(profile, days) == costmodel.price_per_gb(profile, days, True)
            for gb_per_day in (0, 1, 3, 250, 500, 2000, 12345):
                for hosted in (False, True):
                    found = quote(gb_per_day, profile, days, hosted_index=hosted)
                    assert Decimal(str(found["year"]["amount"])) == costmodel.annual_bill(
                        gb_per_day, profile, days, hosted), (profile, days, gb_per_day, hosted)
                    assert Decimal(str(found["month"]["base_amount"])) \
                        == costmodel.PRICE["base_per_month"]


# -- the built-in engine -------------------------------------------------------------------

def test_the_cost_of_a_gb_on_the_built_in_engine_is_worked_out_from_its_measurements():
    # 190.4 CPU seconds x 2.5 vCPUs / 0.5 used / 3600 x $0.03625 an hour.
    compute = costmodel.compute_cost_per_gb(190.4)
    assert compute == Decimal("190.4") * Decimal("2.5") / Decimal("0.5") / 3600 * Decimal("0.03625")
    # (1,239 PUT + 2,913 LIST) / 2.389223452 GB, each at the PUT price, and 2,000 GETs.
    writes = costmodel.write_requests_per_gb(ENGINE["ingest_requests"])
    assert writes.quantize(Decimal("0.1")) == Decimal("1737.8")
    requests = costmodel.engine_request_cost_per_gb(ENGINE)
    assert requests == writes * Decimal("0.000005") + 2000 * Decimal("0.0000004")
    own = costmodel.engine_cost_per_gb(ENGINE, TRAIL)
    assert own["ingest_compute"] == own["search_compute"] == compute
    assert own["index_storage"] == 0 and own["total"] == 2 * compute + requests
    assert own["total"].quantize(Decimal("0.0001")) == Decimal("0.0287")
    # Kept for a year: the index is 9.49% of the raw size, 12 months at $0.023 a GB-month.
    year = costmodel.engine_cost_per_gb(ENGINE, TRAIL, 365)
    assert year["index_storage"] == Decimal("0.0949") * 12 * Decimal("0.023")
    assert year["total"] == own["total"] + year["index_storage"]
    month = costmodel.engine_cost_per_gb(ENGINE, TRAIL, 30)
    assert own["total"] < month["total"] < costmodel.engine_cost_per_gb(ENGINE, TRAIL, 90)["total"]
    assert costmodel.storage_cost("0.5", 365, hot_days=30, cold_class="glacier_instant") \
        < costmodel.storage_cost("0.5", 365)


def test_the_margin_at_the_list_price_is_wide_on_large_events_and_gone_on_very_small_ones():
    for days in (None, 30, 90, 365):
        wide = costmodel.engine_margin(ENGINE, TRAIL, days)
        assert Decimal("0.60") < wide < Decimal("0.80"), (days, wide)
        thin = costmodel.engine_margin(ENGINE, DNS, days)
        assert thin < Decimal("0.20") and thin < wide - Decimal("0.4"), (days, thin)
    # Very small events: a GB of them costs more than the rate with the index in the
    # customer's bucket. The model says so; it does not hide it.
    assert costmodel.engine_cost_per_gb(ENGINE, DNS)["total"] > costmodel.list_price_per_gb()
    assert Decimal("-0.05") < costmodel.engine_margin(ENGINE, DNS) < 0
    # The cost follows the number of events: a GB of the small events holds eight times as
    # many, and its ingest CPU per event is no higher.
    assert costmodel.bytes_per_event(DNS) < costmodel.bytes_per_event(TRAIL) / 8
    assert costmodel.cpu_seconds_per_million_events(DNS) \
        < costmodel.cpu_seconds_per_million_events(TRAIL)
    assert costmodel.margin_of(Decimal("0.10"), Decimal("0.03")) == Decimal("0.7")
    assert costmodel.price_at(Decimal("0.03"), Decimal("0.5")) == Decimal("0.06")


def test_the_base_fee_does_not_cover_a_dedicated_deployment():
    fixed = costmodel.fixed_monthly_cost()
    assert costmodel.money(fixed) == Decimal("98.11") > costmodel.PRICE["base_per_month"]
    floor = costmodel.engine_cost_per_gb(ENGINE, TRAIL)["total"]
    even = costmodel.dedicated_break_even_gb(floor)
    # At that volume the base fee and the rate pay the fixed and the variable cost exactly.
    assert costmodel.PRICE["base_per_month"] + even * costmodel.list_price_per_gb() \
        == pytest.approx(fixed + even * floor)
    assert 1000 < even < 1200
    assert costmodel.dedicated_break_even_gb(Decimal("0.10")) is None
    assert costmodel.dedicated_break_even_gb(
        costmodel.engine_cost_per_gb(ENGINE, DNS)["total"]) is None
    report = costmodel.report(MEASURED, ENGINE)
    assert report["base_fee"] == {"base_per_month": "20", "fixed_monthly_usd": "98.11",
                                  "not_covered_usd": "78.11", "workspaces_to_cover_fixed": 5}


def test_the_report_gives_the_three_costs_and_the_margins_for_each_data_set():
    report = costmodel.report(MEASURED, ENGINE)
    assert report["price"] == {
        "base_per_month": "20", "per_gb": "0.10", "storage_per_gb_month": "0.005",
        "free_gb_per_month": "0", "kept_per_gb": {"30d": "0.105", "90d": "0.115", "1y": "0.160"}}
    engine = report["builtin_engine"]
    assert engine["name"] == "chunk" and engine["write_requests_per_gb"] == "1737.8"
    assert engine["other_runs_write_requests_per_gb"] == {
        "runs": 1, "lowest": "289.7", "highest": "289.7"}
    assert engine["write_requests_highest_on_record"] is True
    trail, dns = engine["datasets"]
    assert (trail["source_type"], dns["source_type"]) == ("aws:cloudtrail", "zeek:dns")
    assert (trail["bytes_per_event"], dns["bytes_per_event"]) == ("1232", "145")
    for row in (trail, dns):
        # 1: self-hosted. 2: hosted, index in the customer's bucket. 3: hosted, kept by us.
        assert list(row["self_hosted_per_gb"]) == ["30d", "90d", "1y"]
        assert row["hosted_kept_per_gb"] == row["self_hosted_per_gb"]
        kept = [Decimal(row["hosted_kept_per_gb"][tier]) for tier in ("30d", "90d", "1y")]
        assert Decimal(row["hosted_own_bucket_per_gb"]) < kept[0] < kept[1] < kept[2]
        assert list(row["margin"]) == ["own_bucket", "30d", "90d", "1y"]
        parts = row["parts"]
        assert Decimal(row["hosted_own_bucket_per_gb"]) == pytest.approx(
            Decimal(parts["ingest_compute"]) + Decimal(parts["search_compute"])
            + Decimal(parts["s3_requests"]), abs=Decimal("0.00002"))
    assert trail["margin"] == {"own_bucket": "0.71", "30d": "0.71", "90d": "0.69", "1y": "0.66"}
    assert dns["margin"] == {"own_bucket": "-0.02", "30d": "0.01", "90d": "0.05", "1y": "0.18"}
    assert trail["cost_floor"] == "0.0287" and dns["cost_floor"] == "0.1019"
    assert trail["dedicated_break_even_gb_per_month"] == "1095"
    assert dns["dedicated_break_even_gb_per_month"] is None
    text = costmodel.render(report)
    flat = " ".join(text.split())       # sentences are wrapped at `WIDTH`
    assert "BUILT-IN ENGINE" in text and "QUICKWIT ENGINE" in text
    assert text.index("BUILT-IN ENGINE") < text.index("QUICKWIT ENGINE")
    for heading in ("1. Self-hosted", "2. Hosted, index in your bucket",
                    "3. Hosted, index kept by us", "Gross margin of the rate per GB"):
        assert heading in flat, heading
    assert "zeek:dns        -2%" in text and "never" in text
    assert "$20.00 a month, plus $0.10 per GB ingested" in flat
    assert "$0.105 for 30 days, $0.115 for 90 days, $0.16 for 1 year" in flat
    assert "No free allowance." in flat
    assert "works only on shared infrastructure" in flat and "$78.11" in flat
    assert "It is the highest on record, so the cautious one: 1 other recorded ingest " \
        "made 290 to 290 per GB." in flat
    assert "9,365.04" in text and "$50,000" in text
    assert max(len(line) for line in text.split("\n")) <= costmodel.WIDTH


def test_the_request_count_is_called_the_highest_only_when_it_is():
    alone = costmodel.report(MEASURED, dict(ENGINE, other_ingest_requests=[]))
    assert alone["builtin_engine"]["write_requests_highest_on_record"] is False
    assert "on record" not in costmodel.render(alone)
    busier = {"put": 9000, "list": 9000, "raw_bytes": 2389223452, "what": "a busier run"}
    passed = costmodel.report(MEASURED, dict(ENGINE, other_ingest_requests=[busier]))
    assert passed["builtin_engine"]["write_requests_highest_on_record"] is False
    assert "It is not the highest on record" in " ".join(costmodel.render(passed).split())


# -- the Quickwit profiles, kept as a second section ---------------------------------------

def test_the_quickwit_profiles_are_costed_against_the_one_list_rate():
    costed = costmodel.measured_profiles(MEASURED)
    assert costed == ("full", "lean", "compact")
    for profile in costed:
        floor = costmodel.cogs_per_gb(MEASURED, profile, 30, False)["total"]
        assert floor < costmodel.PRICE["ingest"][profile] / 5, profile
        assert costmodel.margin(MEASURED, profile, 30, False) > Decimal("0.8"), profile
        assert costmodel.price_at_margin(MEASURED, profile, Decimal("0.5")) == floor * 2
    # The storage rate is set for the built-in engine's index. A Quickwit `full` index is
    # 57.6% of the raw size: kept for a year it costs more than the price. Not hidden.
    assert costmodel.margin(MEASURED, "full", 365, True) < 0
    assert costmodel.margin(MEASURED, "compact", 365, True) > Decimal("0.4")
    quickwit = costmodel.report(MEASURED, ENGINE)["quickwit"]
    assert [row["profile"] for row in quickwit["price_at_margin"]] == list(costed)
    assert set(row["list_price"] for row in quickwit["price_at_margin"]) == {"0.10"}


def test_a_profile_without_measurements_is_priced_and_has_no_cost_figures():
    """The cost floor, the margin and the break-even exist only for a profile the
    measurements cover. `MEASURED` holds nothing for `slim`; nothing is made up for it."""
    report = costmodel.report(MEASURED, ENGINE)
    quickwit = report["quickwit"]
    assert quickwit["not_measured"] == ["slim"]
    assert report["price_table"]["rates"]["slim"] == "0.10"
    for table in ("cost_floor_per_gb", "list_price_per_gb", "price_at_margin"):
        assert sorted(set(row["profile"] for row in quickwit[table])) \
            == ["compact", "full", "lean"]
    assert sorted(quickwit["break_even_gb_per_month"]) == ["compact", "full", "lean"]
    assert "(full / lean / compact)" in costmodel.render(report)
    # Which profiles are covered is read from the measurements, key by key.
    partial = dict(MEASURED, index_ratio={"full": 0.576, "lean": 0.356})
    assert costmodel.measured_profiles(partial) == ("full", "lean")
    assert costmodel.report(partial, ENGINE)["quickwit"]["not_measured"] == ["compact", "slim"]
    assert "(full / lean)" in costmodel.render(costmodel.report(partial, ENGINE))
    assert costmodel.measured_profiles({}) == ()


# -- the results files ---------------------------------------------------------------------

def test_the_model_reads_its_measurements_from_the_results_files():
    measured = costmodel.load_measured()
    for key in costmodel.MEASURED_KEYS:
        missing = [profile for profile in costmodel.PROFILES if profile not in measured[key]]
        assert not missing, ("bench/results/measured.json has no `%s` for the profile %s"
                             % (key, ", ".join(missing)))
    assert costmodel.measured_profiles(measured) == costmodel.PROFILES
    engine = costmodel.load_engine()
    with open(costmodel.ENGINE_RESULTS, encoding="utf-8") as handle:
        recorded = json.load(handle)["datasets"]
    assert len(engine["datasets"]) == len(recorded) >= 4, "a data set lacks a measured key"
    for found, entry in zip(engine["datasets"], recorded):
        assert found == dict((key, entry[key]) for key in costmodel.ENGINE_KEYS)
    with open(costmodel.ENGINE_BUCKET_RESULTS, encoding="utf-8") as handle:
        ingest = json.load(handle)["ingest"]
    assert engine["ingest_requests"]["put"] == ingest["requests"]["put"]
    assert engine["ingest_requests"]["list"] == ingest["requests"]["list"]
    assert engine["ingest_requests"]["raw_bytes"] == ingest["raw_bytes"]
    # The model calls its request count the highest on record: hold it to that.
    used = costmodel.write_requests_per_gb(engine["ingest_requests"])
    others = [costmodel.write_requests_per_gb(run) for run in engine["other_ingest_requests"]]
    assert others and used > max(others)
    report = costmodel.report()
    assert [row["source_type"] for row in report["builtin_engine"]["datasets"]] \
        == [entry["source_type"] for entry in recorded]


def test_a_bucket_record_without_request_counts_is_refused(tmp_path):
    empty = tmp_path / "bucket.json"
    empty.write_text(json.dumps({"ingest": {"raw_bytes": 10}}), encoding="utf-8")
    with pytest.raises(ValueError) as refused:
        costmodel.load_engine(bucket_path=str(empty))
    assert "ingest.requests" in str(refused.value)
    # A data set that lacks a measured key is left out, not given a made-up figure.
    partial = tmp_path / "engine.json"
    partial.write_text(json.dumps({"datasets": [TRAIL, {"name": "no CPU figure"}]}),
                       encoding="utf-8")
    found = costmodel.load_engine(str(partial), cluster_path=None)
    assert found["datasets"] == [TRAIL] and found["other_ingest_requests"] == []


@pytest.mark.parametrize("name, measured, option", [
    ("costmodel.json", "measured.json", ""),
    ("costmodel-20gb.json", "measured-20gb.json",
     " --measured bench/results/measured-20gb.json"),
])
def test_the_recorded_output_is_what_the_model_prints_now(name, measured, option, capsys):
    """`bench/results/costmodel*.json` are the output of `--json`, written to a file. The
    site and the docs quote them, so they must not fall behind the model."""
    with open(os.path.join(RESULTS, name), encoding="utf-8") as handle:
        recorded = json.load(handle)
    now = costmodel.report(costmodel.load_measured(os.path.join(RESULTS, measured)))
    assert json.loads(json.dumps(now)) == recorded, REGENERATE % (name, option, name)
    arguments = ["--json"] + (["--measured", os.path.join(RESULTS, measured)] if option else [])
    assert costmodel.main(arguments) == 0
    assert json.loads(capsys.readouterr().out) == recorded


def test_the_command_refuses_measured_without_a_path(capsys):
    assert costmodel.main(["--measured"]) == 2
    assert "--measured needs the path" in capsys.readouterr().err
