"""The price on the site against its one definition, docs/spec/pricing.md.

The expected values are held once, in tests/site/fixtures/pricing_expected.json. These
tests assert that the spec, the cost model's results, the site's data file, the Python
that prints amounts into the pages, the calculator's JavaScript, the built pages and the
product's own function all agree with it, to the cent."""

import inspect
import json
import os
import random
import re
import shutil
import subprocess
from decimal import Decimal

import pytest
import yaml

import site_testlib as lib
from sitegen import pricing

NODE = shutil.which("node")
needs_node = pytest.mark.skipif(NODE is None, reason="node is not installed")
PAGES = os.path.join(lib.SITE, "pages")
MARKETING = ["", "product/", "pricing/", "compare/", "use-cases/", "open-source/", "benchmarks/",
             "about/", "404.html"]
GB = 10 ** 9
TIERS = (("30", "30d"), ("90", "90d"), ("365", "1y"))   # days, and the model's name of the tier
AMOUNT_RE = re.compile(r"\$[0-9]+(?:,[0-9]{3})*(?:\.[0-9]+)?")

with open(os.path.join(lib.HERE, "fixtures", "pricing_expected.json"), encoding="utf-8") as _handle:
    EXPECTED = json.load(_handle)
PROFILES = EXPECTED["profiles"]


def read(*parts):
    with open(os.path.join(lib.REPO, *parts), encoding="utf-8") as handle:
        return handle.read()


def data(name):
    return yaml.safe_load(read("site", "pages", "data", name + ".yaml"))


def site_table():
    return pricing.Table(data("pricing"))


@pytest.fixture(scope="module")
def result(tmp_path_factory):
    return lib.build(tmp_path_factory.mktemp("site"), write=False)


def main_of(result, path):
    return lib.parse(result.pages[path]).root.find("main")


def spec_tables(heading):
    """The tables of one section of the spec, each a list of rows of cell text."""
    spec = read("docs", "spec", "pricing.md")
    section = spec[spec.index(heading):]
    following = re.search(r"\n## ", section[3:])
    if following:
        section = section[:following.start() + 3]
    tables = []
    for block in section.split("\n\n"):
        lines = [line for line in block.strip().split("\n")]
        if lines and all(line.startswith("|") for line in lines) and len(lines) > 2:
            tables.append([[cell.strip() for cell in line.strip("|").split("|")] for line in lines[2:]])
    return tables


def spec_flat():
    """The spec with every run of white space as one space, so a sentence can be found
    whatever its line breaks."""
    return " ".join(read("docs", "spec", "pricing.md").split())


def source_of(cell):
    return re.search(r"`([\w:]+)`", cell).group(1)


def percent(value):
    """A margin of the cost model, `"0.71"` or `"-0.02"`, as the pages write it."""
    return "%d%%" % int(Decimal(value) * 100)


def model():
    path = os.path.join(lib.REPO, "bench", "results", "costmodel.json")
    if not os.path.isfile(path):
        pytest.skip("bench/results/costmodel.json is not there")
    return json.loads(read("bench", "results", "costmodel.json"))


# -- the spec and the expected values ----------------------------------------------------

def test_spec_states_the_three_plans_and_no_number_for_enterprise():
    (plans,) = spec_tables("## 1. What is charged")
    assert [row[0] for row in plans] == [
        "Open source, self-hosted", "Startup, hosted", "Enterprise"]
    assert [row[1] for row in plans] == [
        "Free", "$%s a month for a workspace, plus $%s per GB ingested" % (
            EXPECTED["base_per_month"], EXPECTED["rate"]), "Talk to us"]
    assert not re.search(r"[0-9$]", " ".join(plans[2])), "Enterprise has no number anywhere"
    assert "Volume pricing, a dedicated deployment, single sign-on and support terms" in plans[2][2]
    spec = spec_flat()
    assert "The Enterprise plan has no list price." in spec
    assert "The hosted service does not exist yet, so the hosted prices are a proposal." in spec
    assert "they are not final until a run on cloud hardware confirms the cost" in spec


def test_spec_states_the_expected_price():
    spec = spec_flat()
    price, kept = spec_tables("## 2. The list price")
    assert [row[1] for row in price] == [
        "$" + EXPECTED["base_per_month"], "$" + EXPECTED["rate"], "$" + EXPECTED["retention_rate"]]
    assert price[0][0] == "Base fee, for each calendar month of a workspace"
    assert price[1][0] == "Per GB ingested, index in your bucket"
    assert price[2][0] == "Index kept by us: add per GB for each month of retention"
    assert kept == [["Per GB ingested"] + ["$" + EXPECTED["kept_rates"][days] for days, _ in TIERS]]
    assert "$20 for each calendar month (UTC) of a workspace" in spec
    assert "a month with no ingest is charged it too" in spec
    assert "There is no free allowance: every GB is charged from the first one." in spec
    assert EXPECTED["free_gb_per_month"] == "0"
    assert "**One rate for every index.** The rate does not depend on the index profile" in spec
    assert "A GB is 1,000,000,000 bytes" in spec and EXPECTED["bytes_per_gb"] == GB
    assert ("1 month for up to 30 days, 3 for up to 90 days, 12 for up to a year, then 12 for each "
            "further year or part of one") in spec
    sentence = EXPECTED["kept_rate_sentence"]
    assert "An index kept for a year is $%s + 12 × $%s = $%s per GB." % (
        EXPECTED["rate"], EXPECTED["retention_rate"], sentence["rate"]) in spec
    assert "rounded to cents, half away from zero" in spec
    assert "The usage amount is the sum of the rounded amounts" in spec
    assert "The total of the month is the base fee plus the usage amount." in spec
    assert "Every calendar month the range touches counts its base fee whole" in spec


def test_spec_states_the_expected_examples():
    spec = spec_flat()
    examples, small = spec_tables("## 5. Examples")
    assert [row[0].replace(",", "") for row in examples] == list(EXPECTED["year_examples"])
    for volume, month, year, year_kept, competitor in examples:
        want = EXPECTED["year_examples"][volume.replace(",", "")]
        assert [month, year, year_kept, competitor] == [
            "$" + want["month"], "$" + want["year"], "$" + want["year_kept"],
            "$" + want["competitor"]]
    assert [row[0] for row in small] == list(EXPECTED["small_examples"])
    for volume, size, usage, base, month, year in small:
        want = EXPECTED["small_examples"][volume]
        assert [size, usage, base, month, year] == [
            want["gb"], "$" + want["usage"], "$" + EXPECTED["month_example"]["base"],
            "$" + want["month"], "$" + want["year"]]
    assert "One index, 365 days a year in 12 equal months, list price, the base fee included." in spec
    assert "on their public pricing page on %s" % EXPECTED["competitor_checked"] in spec
    assert "Their price also leaves the index in the customer's bucket." in spec
    month = EXPECTED["month_example"]
    assert ("One month at 250 GB a day: 250 × 365 ÷ 12 = %s GB; × $%s = $%s; plus the base fee of "
            "$%s is **$%s**." % (month["ingested_gb"], month["rate"], month["usage"], month["base"],
                                 month["amount"])) in spec
    kept = EXPECTED["kept_month_example"]
    assert "`rate_per_gb` %s, `month.amount` %s and `year.amount` %s" % (
        kept["rate"], kept["amount"].replace(",", ""), kept["year"].replace(",", "")) in spec


def test_spec_states_the_costs_and_margins_of_the_model():
    spec = spec_flat()
    measured, _parts, costs, margins, _floor, even, _quickwit = spec_tables(
        "## 6. What it costs us")
    want = EXPECTED["costs"]
    assert [source_of(row[0]) for row in measured] == list(want["datasets"])
    for row in measured:
        assert row[4] == want["datasets"][source_of(row[0])]["bytes_per_event"]
    for name, own, month, quarter, year in costs:
        item = want["datasets"][source_of(name)]
        assert [own, month, quarter, year] == ["$" + item["own_bucket"]] + [
            "$" + item["kept"][days] for days, _ in TIERS]
    for name, own, month, quarter, year in margins:
        item = want["datasets"][source_of(name)]["margin"]
        assert [own, month, quarter, year] == [item["bucket"]] + [item[days] for days, _ in TIERS]
    for name, month, _day in even:
        assert month == (want["datasets"][source_of(name)]["break_even"] or "never")
    assert "has a fixed cost of $%s a month" % want["fixed_monthly"] in spec
    assert "The base fee is $20.00, so $%s of that is not covered." % want["not_covered"] in spec
    assert "The Startup plan therefore works only on shared infrastructure." in spec
    assert "The base fees of %d workspaces add up to that fixed cost" % want[
        "workspaces_to_cover_fixed"] in spec
    dns = want["datasets"]["zeek:dns"]
    assert ("A GB of Zeek DNS costs us $%s with the index in your bucket, more than the $%s it is "
            "charged." % (dns["own_bucket"], EXPECTED["rate"])) in spec
    assert "This is what limits how low the rate per GB can go." in spec
    assert "Not measured on cloud hardware." in spec
    assert "A run on cloud hardware has not been done." in spec


def test_cost_model_results_agree_with_the_expected_values():
    found = model()
    table = site_table()
    # one rate for every profile, a base fee, no free allowance
    assert found["price_table"]["rates"] == dict((name, EXPECTED["rate"]) for name in PROFILES)
    assert found["price_table"]["base_per_month"] == EXPECTED["base_per_month"]
    assert found["price_table"]["free_gb_per_month"] == EXPECTED["free_gb_per_month"]
    assert found["price"]["per_gb"] == EXPECTED["rate"]
    assert found["price"]["storage_per_gb_month"] == EXPECTED["retention_rate"]
    days = {"30d": 30, "90d": 90, "1y": 365, "2y": 730, "3y": 1095, "5y": 1825, "7y": 2555}
    assert sorted(found["price_table_hosted_index"]["rates"]) == sorted(PROFILES)
    for profile, tiers in found["price_table_hosted_index"]["rates"].items():
        assert sorted(tiers) == sorted(days)
        for tier, rate in tiers.items():
            kept = table.rate_per_gb(pricing.KEPT_OURS, days[tier])
            assert pricing.rate_usd(kept, 3) == "$" + rate
    assert len(found["annual_examples"]) == len(EXPECTED["year_examples"])
    for row in found["annual_examples"]:
        want = EXPECTED["year_examples"][str(row["gb_per_day"])]
        assert "{:,}".format(row["annual_usd"]) == want["competitor"]
        assert row["ours_usd"] == want["year"].replace(",", "")
        assert row["ours_hosted_12m_usd"] == want["year_kept"].replace(",", "")
    want = EXPECTED["costs"]
    assert found["base_fee"] == {
        "base_per_month": EXPECTED["base_per_month"], "fixed_monthly_usd": want["fixed_monthly"],
        "not_covered_usd": want["not_covered"],
        "workspaces_to_cover_fixed": want["workspaces_to_cover_fixed"]}
    sets = found["builtin_engine"]["datasets"]
    assert [item["source_type"] for item in sets] == list(want["datasets"])
    for item in sets:
        expected = want["datasets"][item["source_type"]]
        assert "{:,}".format(int(item["bytes_per_event"])) == expected["bytes_per_event"]
        assert item["hosted_own_bucket_per_gb"] == expected["own_bucket"]
        assert percent(item["margin"]["own_bucket"]) == expected["margin"]["bucket"]
        for number, tier in TIERS:
            assert item["hosted_kept_per_gb"][tier] == expected["kept"][number]
            assert item["self_hosted_per_gb"][tier] == expected["kept"][number]
            assert percent(item["margin"][tier]) == expected["margin"][number]
        month = item["dedicated_break_even_gb_per_month"]
        assert (None if month is None else "{:,}".format(int(month))) == expected["break_even"]


# -- the site's data file ------------------------------------------------------------------

def test_site_price_table_is_the_expected_one():
    table = site_table()
    assert table.config() == {
        "currency": "USD", "base_per_month": EXPECTED["base_per_month"], "rate": EXPECTED["rate"],
        "retention_rate": EXPECTED["retention_rate"]}
    source = data("pricing")
    assert source["free_gb_per_month"] == EXPECTED["free_gb_per_month"] == "0"
    assert source["bytes_per_gb"] == EXPECTED["bytes_per_gb"]
    assert table.base_cents == 2000 and pricing.usd_short(table.base_cents) == "$20"
    assert pricing.rate_usd(table.rate_per_gb()) == "$" + EXPECTED["rate"]
    assert pricing.rate_usd(table.rate_per_gb(pricing.KEPT_BUCKET, 365)) == "$" + EXPECTED["rate"], \
        "retention does not change the rate of an index in your bucket"
    kept = dict(EXPECTED["kept_rates"], **EXPECTED["kept_rates_longer"])
    for days, rate in kept.items():
        assert pricing.rate_usd(table.rate_per_gb(pricing.KEPT_OURS, int(days))) == "$" + rate
    for tier in source["retention_tiers"]:
        assert pricing.retention_months(tier["days"]) == tier["months"], tier
    assert [tier["days"] for tier in source["retention_tiers"]] == [30, 90, 365]
    for days, months in EXPECTED["retention_months"].items():
        assert pricing.retention_months(int(days)) == months, days
    # The list price has no free allowance, and the site could not show one.
    with pytest.raises(pricing.PriceError):
        pricing.Table(dict(source, free_gb_per_month="100"))
    for missing in ("base_per_month", "rate", "retention_rate"):
        with pytest.raises(pricing.PriceError):
            pricing.Table(dict((key, value) for key, value in source.items() if key != missing))


def test_site_plans_are_the_three_of_the_spec():
    plans = data("pricing")["plans"]
    assert [plan["id"] for plan in plans] == ["self-hosted", "startup", "enterprise"]
    assert [plan["name"] for plan in plans] == ["Open source, self-hosted", "Startup", "Enterprise"]
    free, startup, enterprise = plans
    assert free["price_label"] == "Free" and startup["price_value"] == "base"
    assert enterprise["price_label"] == "Talk to us" and enterprise["cta"]["label"] == "Talk to us"
    # Enterprise states no number, and its link is the contact link the site already has.
    assert not re.search(r"[0-9$]|price ", json.dumps(enterprise))
    assert enterprise["cta"]["target"] == startup["cta"]["target"] == "about/#contact"
    assert enterprise["features"][:4] == ["Volume pricing", "A dedicated deployment",
                                          "Single sign-on", "Support terms"]
    assert "@" not in json.dumps(plans), "no email address is made up"


def test_site_examples_and_costs_are_the_expected_ones():
    source = data("pricing")
    rows = source["examples"]["rows"]
    assert [str(row["gb_per_day"]) for row in rows] == list(EXPECTED["year_examples"])
    for row in rows:
        want = EXPECTED["year_examples"][str(row["gb_per_day"])]
        assert pricing.dollars(row["competitor_usd"]) == "$" + want["competitor"]
        assert "tenant plan" in row["competitor_plan"]
    small = [str(volume) for volume in source["examples"]["small"]]
    assert small == list(EXPECTED["small_examples"])
    assert source["examples"]["kept_retention_days"] == 365
    assert source["competitor"]["checked"] == EXPECTED["competitor_checked"]
    assert source["competitor"]["source_url"] == "https://scanner.dev/pricing"
    assert source["calculator"]["gb_per_day"] == EXPECTED["month_example"]["gb_per_day"]
    costs, want = source["costs"], EXPECTED["costs"]
    assert costs["fixed_monthly"] == want["fixed_monthly"]
    assert costs["not_covered"] == want["not_covered"]
    assert costs["workspaces_to_cover_fixed"] == want["workspaces_to_cover_fixed"]
    assert [item["source_type"] for item in costs["datasets"]] == list(want["datasets"])
    for item in costs["datasets"]:
        expected = want["datasets"][item["source_type"]]
        assert "{:,}".format(int(item["bytes_per_event"])) == expected["bytes_per_event"]
        assert item["own_bucket"] == expected["own_bucket"]
        assert percent(item["margin"]["own_bucket"]) == expected["margin"]["bucket"]
        for number, tier in TIERS:
            assert item["kept"][tier] == expected["kept"][number]
            assert percent(item["margin"][tier]) == expected["margin"][number]
        month = item["break_even_gb_per_month"]
        assert (None if month is None else "{:,}".format(int(month))) == expected["break_even"]
    spec = spec_flat()
    for item in costs["assumed"]:
        assert item.rstrip(".").lower() in spec.lower(), item
    assert "Not included anywhere in this section: staff, support, egress to the customer, payment fees." in spec
    assert costs["not_included"] == "staff, support, egress to the customer and payment fees"
    assert costs["not_done"] in spec


def test_site_cost_figures_are_the_cost_models():
    """The cost figures of pricing.yaml are copied from bench/results/costmodel.json. The
    build does not read that file, so this test is what keeps the copy true."""
    found = model()
    costs = data("pricing")["costs"]
    assert costs["model"] == "bench/results/costmodel.json"
    assert costs["fixed_monthly"] == found["base_fee"]["fixed_monthly_usd"]
    assert costs["fixed_monthly"] == found["fixed_monthly_usd"]
    assert costs["not_covered"] == found["base_fee"]["not_covered_usd"]
    assert costs["workspaces_to_cover_fixed"] == found["base_fee"]["workspaces_to_cover_fixed"]
    sets = dict((item["source_type"], item) for item in found["builtin_engine"]["datasets"])
    assert [item["source_type"] for item in costs["datasets"]] == list(sets)
    for item in costs["datasets"]:
        theirs = sets[item["source_type"]]
        assert theirs["name"].startswith(item["name"]), item["name"]
        assert item["bytes_per_event"] == theirs["bytes_per_event"]
        assert item["own_bucket"] == theirs["hosted_own_bucket_per_gb"]
        assert item["kept"] == theirs["hosted_kept_per_gb"] == theirs["self_hosted_per_gb"]
        assert item["margin"] == theirs["margin"]
        assert item["break_even_gb_per_month"] == theirs["dedicated_break_even_gb_per_month"]
    assert found["assumed"]["laptop_core_in_c7g_vcpus"] == "2.5"
    assert found["assumed"]["search_cpu_per_ingest_cpu"] == "1.0"
    assert found["assumed"]["compute_headroom"] == "0.5"
    assert found["assumed"]["s3_gets_per_gb_ingested"] == "2000"
    assert found["aws_price_date"] == "2026-12-24" and "24 December 2026" in costs["cloud_prices"]
    assert found["builtin_engine"]["measured"]["date"] == "2026-12-25"
    assert costs["measured"] == "25 December 2026"
    assert "Apple M4 Pro" in found["builtin_engine"]["measured"]["machine"]
    assert "Apple M4 Pro" in costs["machine"]


# -- the formula, in the Python that prints the pages ----------------------------------------

def month(table, gb, kept=pricing.KEPT_BUCKET, days=0):
    return pricing.estimate_month(table, [{"index": "main", "bytes": gb * GB, "kept": kept,
                                           "retention_days": days}])


def test_python_formula_gives_the_expected_examples():
    table = site_table()
    for volume, want in EXPECTED["year_examples"].items():
        assert pricing.usd(pricing.month_cents(table, volume)) == "$" + want["month"]
        assert pricing.usd(pricing.year_cents(table, volume)) == "$" + want["year"]
        assert pricing.usd(pricing.year_cents(table, volume, pricing.KEPT_OURS, 365)) == "$" + want["year_kept"]
    for volume, want in EXPECTED["small_examples"].items():
        assert pricing.gb(pricing.month_bytes(volume)) == want["gb"]
        assert pricing.usd(pricing.month_usage_cents(table, volume)) == "$" + want["usage"]
        assert pricing.usd(pricing.month_cents(table, volume)) == "$" + want["month"]
        assert pricing.usd(pricing.year_cents(table, volume)) == "$" + want["year"]
    want = EXPECTED["month_example"]
    assert pricing.working(table, "250") == {
        "per_day": "250", "ingested_gb": want["ingested_gb"], "ingested_bytes": want["ingested_bytes"],
        "rate": "$" + want["rate"], "rate_note": "index in your bucket",
        "usage": "$" + want["usage"], "base": "$" + want["base"],
        "month": "$" + want["amount"], "year": "$" + want["year"]}
    kept = EXPECTED["kept_month_example"]
    work = pricing.working(table, kept["gb_per_day"], pricing.KEPT_OURS, kept["retention_days"])
    assert work["rate"] == "$" + kept["rate"] and work["usage"] == "$" + kept["usage"]
    assert work["month"] == "$" + kept["amount"] and work["year"] == "$" + kept["year"]
    assert work["base"] == "$" + want["base"], "the base fee is the same wherever the index is kept"
    assert work["rate_note"] == "index kept by us for 1 year: $0.10 + 12 × $0.005"
    assert pricing.working(table, "many") is None


def test_python_formula_has_a_base_fee_and_no_free_allowance():
    table = site_table()
    for gb, want in EXPECTED["month_of_gb"].items():
        assert pricing.usd(month(table, int(gb))["total_cents"]) == "$" + want
    # a month with no ingest, and a month with no index at all, cost the base fee
    nothing = pricing.estimate_month(table, [])
    assert nothing["usage_cents"] == 0
    assert (nothing["base_cents"], nothing["total_cents"]) == (2000, 2000)
    assert month(table, 0)["total_cents"] == 2000
    # every byte is charged from the first one
    line = month(table, 1)["lines"][0]
    assert (line["bytes"], line["cents"]) == (GB, 10)
    assert month(table, 101)["usage_cents"] == 1010
    # the base fee is charged once for the month, however many indexes there are
    many = pricing.estimate_month(table, [{"index": name, "bytes": GB} for name in "abcde"])
    assert (many["usage_cents"], many["base_cents"], many["total_cents"]) == (50, 2000, 2050)


def test_python_formula_rounds_each_line_in_any_order_of_input():
    table = site_table()
    indexes = [{"index": "flow", "bytes": 80 * GB},
               {"index": "okta", "bytes": 30 * GB, "kept": "ours", "retention_days": 90},
               {"index": "cloudtrail", "bytes": 60 * GB},
               {"index": "archive", "bytes": 500 * GB, "kept": "ours", "retention_days": 365}]
    want = {"archive": 8000, "cloudtrail": 600, "flow": 800, "okta": 345}
    for order in (indexes, indexes[::-1], [indexes[2], indexes[0], indexes[3], indexes[1]]):
        bill = pricing.estimate_month(table, order)
        assert [line["index"] for line in bill["lines"]] == sorted(want)
        assert dict((line["index"], line["cents"]) for line in bill["lines"]) == want
        assert bill["usage_cents"] == 9745 and bill["total_cents"] == 11745

    def cents(amount):
        return pricing.estimate_month(table, [{"index": "x", "bytes": amount}])["usage_cents"]

    assert cents(50000000) == 1 and cents(49999999) == 0, "half a cent goes up"
    assert cents(150000000) == 2, "1.5 cents"
    three = pricing.estimate_month(table, [{"index": name, "bytes": 140000000} for name in "abc"])
    assert [line["cents"] for line in three["lines"]] == [1, 1, 1], "1.4 cents each, 4.2 together"
    assert three["usage_cents"] == 3 and three["total_cents"] == 2003


def test_numbers_are_read_and_written_exactly():
    assert pricing.parse_decimal("0.10", 12) == 100000000000
    assert pricing.parse_decimal("0.005", 12) == 5000000000
    assert pricing.parse_decimal("1,250", 9) == 1250 * GB and pricing.parse_decimal(".5", 9) == 500000000
    assert pricing.parse_decimal(0.07, 12) == 70000000000, "a YAML float is read through its text"
    assert pricing.parse_decimal("20", 2) == 2000 and pricing.parse_decimal("20.5", 2) == 2050
    for bad in ["", ".", "x", "-3", "1e3", "1.2.3", "0.0000000001", " ", None, True]:
        with pytest.raises(pricing.PriceError):
            pricing.parse_decimal(bad, 9)
    assert pricing.month_bytes("250") == 7604166666667
    # 182.5 and 547.5 bytes: half a byte goes to the even byte, as in the product's quote
    assert pricing.month_bytes("0.000000006") == 182 and pricing.month_bytes("0.000000018") == 548
    assert pricing.usd(0) == "$0.00" and pricing.usd(123456789) == "$1,234,567.89"
    assert pricing.usd_short(2000) == "$20" and pricing.usd_short(2050) == "$20.50"
    assert pricing.gb(7604166666667) == "7,604.17" and pricing.gb(100 * GB) == "100"
    assert pricing.gb(1500000000, 9) == "1.5" and pricing.dollars(275000) == "$275,000"
    assert pricing.rate_usd(pricing.parse_decimal("1.444", 12)) == "$1.444"
    assert pricing.rate_usd(pricing.parse_decimal("0.005", 12), 3) == "$0.005"
    assert pricing.rate_usd(pricing.parse_decimal("0.160", 12)) == "$0.16"
    assert [pricing.retention_label(days) for days in (30, 90, 365, 730, 2555)] == [
        "30 days", "90 days", "1 year", "2 years", "7 years"]
    with pytest.raises(pricing.PriceError):
        pricing.Table({"rate": "0.10"})
    with pytest.raises(pricing.PriceError):
        pricing.estimate_month(site_table(), [{"index": "x", "bytes": -1}])


# -- the product gives the same cents --------------------------------------------------------

def random_months(seed, count):
    """Months of usage: a few indexes each, of any profile, with sizes from nothing to far
    past any volume on the site."""
    rng = random.Random(seed)
    sizes = [0, 1, 49999999, 50000000, 99 * GB, 100 * GB - 1, 100 * GB, 100 * GB + 1, 101 * GB,
             7604166666667]
    months = []
    for _ in range(count):
        names = rng.sample(["audit", "cloudtrail", "dns", "flow", "okta", "proxy", "vpc", "waf"],
                           rng.randint(1, 5))
        months.append([{"index": name, "profile": rng.choice(PROFILES),
                        "retention_days": rng.choice([7, 30, 31, 90, 91, 365, 366, 730, 1095, 2000, 2555]),
                        "bytes": rng.choice([rng.choice(sizes), rng.randrange(0, 3 * 10 ** 11),
                                             rng.randrange(0, 10 ** 15)])}
                       for name in names])
    return months


def test_site_formula_gives_the_same_cents_as_the_product():
    """The site's formula knows no index profile. The product is given an index of every
    profile and must bill each the one rate, with the base fee once for the month."""
    usage = pytest.importorskip("trailgrep.sysindex.usage")
    table = site_table()
    listed = usage.LIST_PRICE_TABLE
    assert listed["rates"] == dict((name, EXPECTED["rate"]) for name in PROFILES)
    assert str(listed["base_per_month"]) == EXPECTED["base_per_month"]
    assert str(listed["free_gb_per_month"]) == EXPECTED["free_gb_per_month"]
    assert usage.HOSTED_INDEX_PER_GB_MONTH == dict(
        (name, EXPECTED["retention_rate"]) for name in PROFILES)
    assert usage.BYTES_PER_GB == EXPECTED["bytes_per_gb"]
    tiers = {"30d": 30, "90d": 90}
    tiers.update(("%dy" % years, 365 * years) for years in range(1, 8))
    kept_rates = dict((tier, pricing.rate_usd(table.rate_per_gb(pricing.KEPT_OURS, days))[1:])
                      for tier, days in tiers.items())
    hosted = {"currency": "USD", "base_per_month": EXPECTED["base_per_month"],
              "rates": dict((profile, kept_rates) for profile in PROFILES)}
    checked = 0
    for kept, price_table in ((pricing.KEPT_BUCKET, listed), (pricing.KEPT_OURS, hosted)):
        for indexes in random_months(20261224, 400):
            ours = pricing.estimate_month(table, [dict(item, kept=kept) for item in indexes])
            theirs = usage.estimate_cost(
                [{"index": item["index"], "bytes_ingested": item["bytes"], "profile": item["profile"],
                  "retention_days": item["retention_days"]} for item in indexes], price_table)
            assert theirs["complete"], theirs["unpriced"]
            lines = dict((line["index"], line) for line in theirs["lines"])
            for line in ours["lines"]:
                if not line["bytes"]:
                    assert line["index"] not in lines and line["cents"] == 0
                    continue
                product = lines[line["index"]]
                assert product["free_bytes"] == 0 and product["billable_bytes"] == line["bytes"]
                assert int(round(product["amount"] * 100)) == line["cents"], (indexes, product)
                checked += 1
            assert int(round(theirs["usage_amount"] * 100)) == ours["usage_cents"], indexes
            assert int(round(theirs["base_amount"] * 100)) == ours["base_cents"] == 2000
            assert int(round(theirs["total"] * 100)) == ours["total_cents"], indexes
    assert checked > 1500
    for volume, want in EXPECTED["year_examples"].items():
        for profile in PROFILES:
            rows = [{"index": "main", "bytes_ingested": pricing.month_bytes(volume), "profile": profile}]
            assert "{:,.2f}".format(12 * usage.estimate_cost(rows, listed)["total"]) == want["year"]
    # a month with no ingest costs the base fee in the product as on the site
    assert usage.estimate_cost([], listed)["total"] == 20.0
    assert pricing.estimate_month(table, [])["total_cents"] == 2000


# -- the calculator's JavaScript -------------------------------------------------------------

def run_node(script, payload):
    done = subprocess.run([NODE, "-e", script], input=json.dumps(payload), capture_output=True,
                          text=True, cwd=lib.REPO, timeout=120)
    assert done.returncode == 0, done.stderr
    return json.loads(done.stdout)


GRID_SCRIPT = """
const p = require('./site/assets/js/pricing.js');
const input = JSON.parse(require('fs').readFileSync(0, 'utf8'));
const text = (value) => typeof value === 'bigint' ? value.toString() : value;
const working = input.cases.map(c => p.working(input.table, {gbPerDay: c[0], kept: c[1], retentionDays: c[2]}));
const months = input.months.map(indexes => {
  const bill = p.estimateMonth(input.table, indexes.map(i => Object.assign({}, i, {bytes: BigInt(i.bytes)})));
  return {total: text(bill.totalCents), usage: text(bill.usageCents), base: text(bill.baseCents),
          lines: bill.lines.map(l => [l.index, text(l.bytes), text(l.rate), text(l.cents)])};
});
process.stdout.write(JSON.stringify({working: working, months: months,
  slider: input.volumes.map(v => p.gbToSlider(v)), back: [0, 250, 599, 750, 1000].map(v => p.sliderToGb(v))}));
"""


@needs_node
def test_calculator_gives_the_same_text_and_cents_as_the_build(result):
    from sitegen import pricingblocks
    form = main_of(result, "pricing/").find("form", id="pricing-calculator")
    config = json.loads(form.attrs["data-config"])
    table = site_table()
    assert config == table.config(), "the calculator is given the price of pricing.yaml"
    rng = random.Random(7)
    volumes = ["0", "0.5", "3.29", "3.287671232", "3.287671233", "99.999999999", "250", "500", "2000",
               "1234.5678", "100000", "1,250", "", "x", "1e3", "0.0000000001"]
    volumes += ["%d.%0*d" % (rng.randrange(0, 5000), places, rng.randrange(0, 10 ** places))
                for places in (1, 2, 3, 6, 9) for _ in range(12)]
    cases = [[volume, rng.choice(["bucket", "ours"]),
              rng.choice([30, 90, 365, 730, 1095, 1825, 2555, 45, 400])] for volume in volumes]
    cases += [["250", kept, days] for kept in ("bucket", "ours") for days in (30, 90, 365, 730)]
    months = [[dict(item, bytes=str(item["bytes"]), kept=rng.choice(["bucket", "ours"])) for item in indexes]
              for indexes in random_months(11, 150)]
    sliders = [0, 1, 5, 10, 10.5, 50, 250, 500, 1000, 12345.6, 100000]
    output = run_node(GRID_SCRIPT, {"table": config, "cases": cases, "months": months, "volumes": sliders})
    for case, got in zip(cases, output["working"]):
        assert got == pricing.working(table, *case), case
    assert len([got for got in output["working"] if got is None]) == 4, "four volumes cannot be read"
    for indexes, got in zip(months, output["months"]):
        want = pricing.estimate_month(table, [dict(item, bytes=int(item["bytes"])) for item in indexes])
        assert got["total"] == str(want["total_cents"]) and got["usage"] == str(want["usage_cents"])
        assert got["base"] == str(want["base_cents"]) == "2000"
        assert got["lines"] == [[line["index"], str(line["bytes"]), str(line["rate"]),
                                 str(line["cents"])] for line in want["lines"]], indexes
    assert output["slider"] == [pricingblocks.slider_position(volume) for volume in sliders]
    assert output["back"] == [1, 10, 250, 1000, 10000]


# -- the calculator against the product's quote ------------------------------------------------

QUOTE_SCRIPT = """
const p = require('./site/assets/js/pricing.js');
const input = JSON.parse(require('fs').readFileSync(0, 'utf8'));
const out = input.cases.map(c => {
  const kept = c[2] ? 'ours' : 'bucket';
  const bill = p.estimateMonth(input.table, [{index: 'quote', bytes: p.monthBytes(c[0]), kept: kept,
                                              retention_days: c[1]}]);
  return {bytes: bill.lines[0].bytes.toString(), rate: bill.lines[0].rate.toString(),
          usage: bill.usageCents.toString(), base: bill.baseCents.toString(),
          month: p.monthCents(input.table, c[0], kept, c[1]).toString(),
          year: p.yearCents(input.table, c[0], kept, c[1]).toString()};
});
process.stdout.write(JSON.stringify(out));
"""

QUOTE_DAYS = [1, 7, 30, 31, 90, 91, 365, 366, 730, 731, 1095, 2000, 2555]


def quote_grid():
    """`[gb a day, retention days, index kept by us]`: the published examples, the volumes
    of a small team, volumes whose month ends on half a byte or half a cent, the largest
    volume the quote takes, and volumes drawn with a fixed seed."""
    volumes = ["0", "0.000000006", "0.000000018", "0.5", "1", "3", "3.287671232", "3.287671233",
               "3.29", "5", "10", "20", "50", "99.999999999", "100", "250", "500", "2000",
               "1234.5678", "10000", "100000", "10000000"]
    rng = random.Random(20261224)
    volumes += ["%d.%0*d" % (rng.randrange(0, 5000), places, rng.randrange(0, 10 ** places))
                for places in (1, 2, 3, 6, 9) for _ in range(8)]
    return [[volume, days, hosted] for volume in volumes for days in QUOTE_DAYS
            for hosted in (False, True)]


def cents_of(amount):
    """A dollar amount of the product (a float with two decimal places) as whole cents."""
    scaled = Decimal(repr(amount)) * 100
    assert scaled == scaled.to_integral_value(), amount
    return int(scaled)


@needs_node
def test_calculator_gives_the_same_cents_as_the_products_quote():
    """`trailgrep.sysindex.usage.quote` answers `GET /v1/usage/quote`. The calculator's
    JavaScript, run under node, and the product's function get the same inputs and must
    agree on every figure of the month and on the year, to the byte and to the cent: the
    amount for the GB, the base fee and their sum. The calculator has no index profile;
    the product is asked for every profile and must answer the same for each."""
    usage = pytest.importorskip("trailgrep.sysindex.usage")
    table = site_table()
    config = table.config()
    # the site's price is the product's list price, and the defaults are the same
    listed = usage.LIST_PRICE_TABLE
    assert listed["rates"] == dict((name, config["rate"]) for name in PROFILES)
    assert usage.HOSTED_INDEX_PER_GB_MONTH == dict((name, config["retention_rate"])
                                                   for name in PROFILES)
    assert Decimal(config["base_per_month"]) == Decimal(str(listed["base_per_month"]))
    assert Decimal(str(listed["free_gb_per_month"])) == 0
    assert usage.QUOTE_DAYS_PER_YEAR == pricing.DAYS_PER_YEAR and usage.BYTES_PER_GB == GB
    default = inspect.signature(usage.quote).parameters["profile"].default
    assert default == EXPECTED["default_profile"]

    cases = quote_grid()
    assert len(cases) > 1500
    answers = run_node(QUOTE_SCRIPT, {"table": config, "cases": cases})
    assert len(answers) == len(cases)
    compared = 0
    for case, js in zip(cases, answers):
        volume, days, hosted = case
        kept = pricing.KEPT_OURS if hosted else pricing.KEPT_BUCKET
        for profile in PROFILES:
            quote = usage.quote(volume, profile, days, hosted)
            assert quote["priced"] and quote["basis"] == "hosted_price" and quote["hosted_index"] is hosted
            month = quote["month"]
            assert js["bytes"] == str(month["bytes_ingested"]) == str(month["billable_bytes"]), case
            assert month["free_bytes"] == 0, case
            if quote["rate_per_gb"] is not None:     # the quote names no rate for no bytes
                assert Decimal(js["rate"]) / pricing.RATE_ONE == Decimal(repr(quote["rate_per_gb"])), case
            assert int(js["usage"]) == cents_of(month["usage_amount"]), (case, profile)
            assert int(js["base"]) == cents_of(month["base_amount"]) == cents_of(quote["base_per_month"])
            assert int(js["month"]) == cents_of(month["amount"]), (case, profile)
            assert int(js["month"]) == int(js["usage"]) + int(js["base"]), case
            assert int(js["year"]) == cents_of(quote["year"]["amount"]) == 12 * int(js["month"]), case
            compared += 1
        # the Python that prints amounts into the pages agrees as well
        assert pricing.month_usage_cents(table, volume, kept, days) == int(js["usage"]), case
        assert pricing.month_cents(table, volume, kept, days) == int(js["month"]), case
        assert pricing.year_cents(table, volume, kept, days) == int(js["year"]), case
    assert compared == len(cases) * len(PROFILES) > 6000
    # the published examples, through the quote
    for volume, want in EXPECTED["year_examples"].items():
        for profile in PROFILES:
            quote = usage.quote(volume, profile)
            assert "{:,.2f}".format(quote["month"]["amount"]) == want["month"]
            assert "{:,.2f}".format(quote["year"]["amount"]) == want["year"]
            kept = usage.quote(volume, profile, 365, True)
            assert "{:,.2f}".format(kept["year"]["amount"]) == want["year_kept"]
    assert usage.quote("0")["month"]["amount"] == 20.0, "a month with no ingest costs the base fee"


@needs_node
def test_node_tests_of_the_calculator_pass():
    # Named files, not the folder: Node 21 and later read a folder as a module to load.
    folder = os.path.join(lib.REPO, "tests", "site")
    files = sorted("tests/site/" + name for name in os.listdir(folder)
                   if name.endswith(".test.js"))
    assert files, "no *.test.js files in tests/site"
    done = subprocess.run([NODE, "--test"] + files, capture_output=True, text=True,
                          cwd=lib.REPO, timeout=300)
    assert done.returncode == 0, done.stdout[-3000:] + done.stderr[-2000:]
    passed = re.search(r"\bpass (\d+)", done.stdout)
    failed = re.search(r"\bfail (\d+)", done.stdout)
    assert passed and int(passed.group(1)) >= 10 and failed and int(failed.group(1)) == 0, done.stdout[-1500:]


# -- the built pages -------------------------------------------------------------------------

def test_pricing_page_states_the_three_plans(result):
    main = main_of(result, "pricing/")
    plans = main.find_all("li", class_="plan")
    assert [plan.find("h3").text for plan in plans] == ["Open source, self-hosted", "Startup", "Enterprise"]
    assert [plan.find("span", class_="plan-amount").text for plan in plans] == ["Free", "$20", "Talk to us"]
    free, startup, enterprise = [plan.text for plan in plans]
    assert "You pay your own cloud bill and nothing to us." in free and "Apache-2.0" in free
    assert "$20 a month for a workspace, plus $0.10 per GB ingested" in startup
    assert "$20 for each calendar month, also a month with no ingest" in startup
    assert "$0.10 per GB ingested with the index in your own bucket" in startup
    assert "Index kept by us: add $0.005 per GB for each month of retention" in startup
    assert "One rate for every index, and no free allowance" in startup
    assert "No charge for queries, scanned bytes, users, rules, alerts or agents" in startup
    assert "infrastructure shared with other workspaces" in startup
    assert "Not open for sign-up yet" in startup and "price proposed" in startup
    # Enterprise: "Talk to us", what it holds, and no number anywhere on the card.
    for item in ("Volume pricing", "A dedicated deployment", "Single sign-on", "Support terms"):
        assert item in enterprise
    assert not re.search(r"[0-9$]", enterprise), enterprise
    link = plans[2].find("a")
    assert link.text == "Talk to us" and link.attrs["href"].endswith("about/#contact")
    assert plans[1].find("a").attrs["href"].endswith("about/#contact")
    assert "mailto:" not in result.pages["pricing/"]


def test_pricing_page_states_the_one_rate_and_the_kept_table(result):
    main = main_of(result, "pricing/")
    rates = main.find("table", id="rate-table")
    assert [th.text for th in rates.find("thead").find_all("th")] == ["Item", "Price"]
    rows = rates.find("tbody").find_all("tr")
    assert [(row.find("th").text, row.find("td").text) for row in rows] == [
        ("Base fee, for each calendar month of a workspace", "$" + EXPECTED["base_per_month"]),
        ("Per GB ingested, index in your bucket", "$" + EXPECTED["rate"]),
        ("Index kept by us: add per GB for each month of retention", "$" + EXPECTED["retention_rate"])]
    kept = main.find("table", id="kept-table")
    assert [th.text for th in kept.find("thead").find_all("th")] == [
        "Index kept by us for", "30 days", "90 days", "1 year"]
    (row,) = kept.find("tbody").find_all("tr")
    assert [cell.text for cell in row.find_all("td")] == [
        "$" + EXPECTED["kept_rates"][days] for days, _ in TIERS] == ["$0.105", "$0.115", "$0.16"]
    text = main.text
    assert "An index kept for a year is $0.10 + 12 × $0.005 = $0.16 per GB." in text
    assert "There is no free allowance. Every GB is charged from the first one." in text
    assert "One rate for every index. The profile of an index does not change the price." in text
    assert "The base fee is flat. $20 for each calendar month, in UTC, also a month with no ingest." in text
    assert "1 month for up to 30 days, 3 for up to 90 days, 12 for up to a year" in text
    assert "A GB is 1,000,000,000 bytes" in text
    assert "The hosted service does not exist yet, so the hosted prices below are a proposal" in text
    assert "they are not final until a run on cloud hardware confirms the cost" in text
    assert "not open for sign-up yet" in text
    assert "queries, scanned bytes, users, API calls, rules, alerts, sources, AI agents, dashboards or seats" in text
    # no price depends on the profile, and the page offers no choice of one
    assert main.find("select", id="calc-profile") is None
    assert not re.search(r"\b(full|lean|compact|slim)\b", text), "no profile is named beside a price"


def test_pricing_page_quotes_the_examples_with_their_caveats(result):
    main = main_of(result, "pricing/")
    table = main.find("table", id="example-table")
    assert "one index, 365 days a year in 12 equal months, the base fee included" in table.find("caption").text
    heads = [th.text for th in table.find("thead").find_all("th")]
    assert heads == ["Daily volume", "A month, index in your bucket", "A year, index in your bucket",
                     "A year, index kept by us for a year", "Scanner's published example, a year"]
    rows = table.find("tbody").find_all("tr")
    assert [row.attrs["data-gb"] for row in rows] == list(EXPECTED["year_examples"])
    for row in rows:
        want = EXPECTED["year_examples"][row.attrs["data-gb"]]
        cells = row.find_all("td")
        assert [cell.text for cell in cells[:3]] == [
            "$" + want["month"], "$" + want["year"], "$" + want["year_kept"]]
        assert cells[3].find("span", class_="num").text == "$" + want["competitor"]
        assert cells[3].text.endswith("tenant plan")
    small = main.find("table", id="small-table")
    assert [th.text for th in small.find("thead").find_all("th")] == [
        "Daily volume", "GB in a month", "For the GB", "Base fee", "A month", "A year"]
    rows = small.find("tbody").find_all("tr")
    assert [row.attrs["data-gb"] for row in rows] == list(EXPECTED["small_examples"])
    for row in rows:
        want = EXPECTED["small_examples"][row.attrs["data-gb"]]
        assert [cell.text for cell in row.find_all("td")] == [
            want["gb"], "$" + want["usage"], "$20.00", "$" + want["month"], "$" + want["year"]]
    text = main.text
    assert "examples on its public pricing page on 24 December 2026" in text
    assert "$50,000 to $95,000 a year for 250 to 500 GB a day on its multi-tenant plan" in text
    assert "up to $275,000 a year for 2,000 GB a day on its single-tenant plan" in text
    assert "Its price also leaves the index in the customer's bucket." in text
    assert "One month at 250 GB a day is $760.42 for the GB plus the base fee of $20, which is $780.42." in text
    assert "Our prices are a proposal for a service that does not exist yet." in text
    assert "Scanner's are the published prices of a running service." in text
    # the two sets of figures stand side by side; the page draws no conclusion from them
    assert not re.search(r"cheaper|less than Scanner|lower than Scanner|times (less|lower)|a fraction of",
                         text, re.IGNORECASE)
    links = [a.attrs["href"] for a in main.find_all("a")]
    assert "https://scanner.dev/pricing" in links


def test_pricing_page_says_what_it_costs_us_and_what_is_assumed(result):
    main = main_of(result, "pricing/")
    table = main.find("table", id="cost-table")
    assert [th.text for th in table.find("thead").find_all("th")] == [
        "Source type and data set", "Bytes per event", "Our cost per GB, index in your bucket",
        "Our cost per GB, index kept by us for a year", "Margin, index in your bucket at $0.10",
        "Margin, kept 30 days at $0.105", "Margin, kept 90 days at $0.115", "Margin, kept 1 year at $0.16"]
    rows = table.find("tbody").find_all("tr")
    want = EXPECTED["costs"]
    assert [row.attrs["data-source"] for row in rows] == list(want["datasets"])
    for row in rows:
        item = want["datasets"][row.attrs["data-source"]]
        assert [cell.text for cell in row.find_all("td")] == [
            item["bytes_per_event"], "$" + item["own_bucket"], "$" + item["kept"]["365"],
            item["margin"]["bucket"], item["margin"]["30"], item["margin"]["90"], item["margin"]["365"]]
    even = main.find("table", id="even-table").find("tbody").find_all("tr")
    for row in even:
        item = want["datasets"][row.attrs["data-source"]]
        assert row.find("td").text == (item["break_even"] or "never: a GB costs more than its price")
    text = main.text
    assert ("Measured On one Apple M4 Pro laptop, on 25 December 2026, with the built-in engine, which "
            "is the default, on four public data sets:") in text
    assert "Cloud prices are the AWS us-east-1 on-demand list prices of 24 December 2026." in text
    assert "Assumed, not measured" in text
    for item in data("pricing")["costs"]["assumed"] + data("pricing")["costs"]["measured_parts"]:
        assert item in text
    assert "Not included: staff, support, egress to the customer and payment fees." in text
    assert "A run on cloud hardware has not been done." in text
    # what the page must not hide
    assert ("A zeek:dns event is 145 bytes against 1,232 for aws:cloudtrail, so a GB of it holds about "
            "8 times as many events, and the cost of ingest is for each event.") in text
    assert ("A GB of it costs us $0.10189 with the index in your bucket, more than the $0.10 it is "
            "charged. This is what limits how low the rate per GB can go.") in text
    assert ("One small dedicated deployment has a fixed cost of $%s a month before any GB. The base fee "
            "is $20.00, so $%s of it is not covered: the Startup plan works only on infrastructure "
            "shared between workspaces." % (want["fixed_monthly"], want["not_covered"])) in text
    assert "The base fees of 5 workspaces add up to that fixed cost" in text
    assert "whether one such deployment can serve that many is not measured" in text
    low, high = want["datasets"]["aws:cloudtrail"], want["datasets"]["zeek:dns"]
    assert ("from $%s for each GB ingested (aws:cloudtrail, index kept 30 days) to $%s (zeek:dns, "
            "index kept a year)" % (low["kept"]["30"], high["kept"]["365"])) in text
    assert "The shape of the price was chosen first" in text


def test_pricing_page_says_the_bill_is_deterministic(result):
    main = main_of(result, "pricing/")
    callout = [box for box in main.find_all("div", class_="callout") if "deterministic" in box.text][0]
    assert callout.find("p", class_="callout-title").text == "The bill is deterministic"
    assert "The same bytes in give the same bill, to the cent" in callout.text
    assert "no estimate, no sampling and no usage-dependent discount curve" in callout.text
    assert "The usage page in the product shows the same formula and the same numbers" in callout.text
    assert [code.text for code in callout.find_all("code")] == ["GET /v1/usage/estimate",
                                                               "GET /v1/usage/quote"]
    assert "a test runs both over the same inputs" in callout.text
    steps = [item.text for item in main.find("ol").find_all("li")]
    assert len(steps) == 5 and steps[0] == "Add up the bytes ingested by index."
    assert "one rate per GB: the rate of the list price" in steps[1]
    assert "bytes × rate ÷ 1,000,000,000" in steps[2]
    assert "rounded to cents, half away from zero" in steps[2]
    assert "sum of the rounded amounts" in steps[3]
    assert steps[4] == "The total of the month is the base fee plus the usage amount."
    assert "For each calendar month, in UTC" in main.text and "month by month" in main.text
    assert "every calendar month it touches counts its base fee whole" in main.text


def test_calculator_has_its_inputs_and_shows_the_working(result):
    main = main_of(result, "pricing/")
    form = main.find("form", id="pricing-calculator")
    number = form.find("input", id="calc-volume")
    assert number.attrs["type"] == "number" and number.attrs["value"] == "250"
    assert form.find("input", type="range") is not None
    # one rate: there is nothing to choose but the volume and where the index is kept
    assert [select.attrs["id"] for select in form.find_all("select")] == ["calc-retention"]
    radios = [box for box in form.find_all("input") if box.attrs.get("type") == "radio"]
    assert [(box.attrs["name"], box.attrs["value"], "checked" in box.attrs) for box in radios] == [
        ("kept", "bucket", True), ("kept", "ours", False)]
    assert form.find("legend").text == "Where the index is kept"
    retention = form.find("select", id="calc-retention")
    assert "disabled" in retention.attrs, "retention matters only when we keep the index"
    choices = retention.find_all("option")
    assert [(option.attrs["value"], option.text) for option in choices] == [
        ("30", "30 days"), ("90", "90 days"), ("365", "1 year"), ("730", "2 years"), ("1095", "3 years"),
        ("1825", "5 years"), ("2555", "7 years")]
    for control in form.find_all("input") + form.find_all("select"):
        if control.attrs.get("type") == "radio":
            assert control.parent.tag == "label"
        else:
            assert [label for label in form.find_all("label") if label.attrs.get("for") == control.attrs["id"]]
    want = pricing.working(site_table(), "250")
    shown = {}
    for node in form.find_all("span") + form.find_all("output"):
        if "data-out" in node.attrs:
            shown.setdefault(node.attrs["data-out"], set()).add(node.text)
    assert shown == dict((key, {value}) for key, value in want.items()), "every step is on the page"
    outputs = dict((node.attrs["data-out"], node.text) for node in form.find_all("output"))
    assert outputs == {"month": "$780.42", "year": "$9,365.04"}
    steps = [row.find("th").text for row in form.find("table").find("tbody").find_all("tr")]
    assert steps == ["GB in the month", "Rate", "Amount for the GB", "Base fee", "Amount for the month",
                     "Amount for a year"]
    working = form.find("table").text
    assert "250 GB a day × 365 ÷ 12" in working and "7,604.17 GB" in working
    assert "7,604,166,666,667 bytes × $0.10 ÷ 1,000,000,000, rounded to cents" in working
    # the base fee is a line of its own, and the month is the two lines added
    base = [row for row in form.find("table").find("tbody").find_all("tr")
            if row.find("th").text == "Base fee"][0]
    assert "also a month with no ingest" in base.text and base.text.endswith("$20.00")
    assert "$760.42 + $20.00" in working and "12 months × $780.42" in working
    scripts = [s.attrs.get("src", "") for s in lib.parse(result.pages["pricing/"]).root.find_all("script")]
    assert any("assets/pricing.js" in source for source in scripts)
    others = [s.attrs.get("src", "") for s in lib.parse(result.pages["about/"]).root.find_all("script")]
    assert not any("pricing.js" in source for source in others), "only the pricing page loads the calculator"


def test_home_and_comparison_state_the_same_price(result):
    home = main_of(result, "").text
    assert ("Its proposed Startup plan is $20 a month for a workspace plus $0.10 per GB ingested, the "
            "same rate for every index.") in home
    assert "Enterprise terms are by agreement." in home
    price = [row for row in main_of(result, "compare/").find_all("tr")
             if row.find("th") is not None and row.find("th").text == "Price"][0]
    theirs, ours = [cell.text for cell in price.find_all("td")]
    assert "$50,000 to $95,000 for 250 to 500 GB a day (multi-tenant)" in theirs
    assert "up to $275,000 for 2,000 GB a day (single-tenant)" in theirs
    assert "$20 a month for a workspace plus $0.10 per GB ingested" in ours
    assert "the same rate for every index and no free allowance" in ours
    assert "is $9,365.04, $18,489.96 and $73,239.96" in ours
    assert "the hosted service does not exist yet" in ours
    assert "not final until a run on cloud hardware confirms the cost" in ours and "Planned" in ours
    assert not re.search(r"cheaper|less than|lower than", ours, re.IGNORECASE)


# -- no other price anywhere -----------------------------------------------------------------

def site_sources():
    """Every file under site/ that could state a price: pages, data, generator and scripts."""
    found = []
    for folder, _folders, names in os.walk(lib.SITE):
        if os.path.join(lib.SITE, "dist") in folder or "__pycache__" in folder:
            continue
        for name in sorted(names):
            if name.endswith((".html", ".yaml", ".py", ".js")):
                path = os.path.join(folder, name)
                with open(path, encoding="utf-8") as handle:
                    found.append((os.path.relpath(path, lib.SITE), handle.read()))
    return found


def test_no_page_or_data_file_states_a_price_that_is_not_in_the_spec(result):
    allowed = set(AMOUNT_RE.findall(read("docs", "spec", "pricing.md")))
    rates = set("$" + EXPECTED[name] for name in ("rate", "retention_rate"))
    rates |= set("$" + value for value in EXPECTED["kept_rates"].values())
    assert rates | {"$" + EXPECTED["base_per_month"]} <= allowed
    examples = list(EXPECTED["year_examples"].values())
    for want in examples + list(EXPECTED["small_examples"].values()):
        assert set("$" + value for key, value in want.items() if key != "gb") <= allowed
    for item in EXPECTED["costs"]["datasets"].values():
        assert set("$" + value for value in [item["own_bucket"]] + list(item["kept"].values())) <= allowed
    targets = {"$3"}   # "under $3 per TB": a cost target of docs/PLAN.md section 5, not a price
    seen = set()
    for path in MARKETING:
        text = main_of(result, path).text
        amounts = set(AMOUNT_RE.findall(text))
        seen |= amounts
        assert amounts <= allowed | (targets if path == "benchmarks/" else set()), (path, amounts - allowed)
        for amount in re.findall(r"(\$[0-9.,]+?)[.,]? per GB", text):
            assert amount in rates, "%s: %s per GB is not a rate of the spec" % (path, amount)
        # the list price has no free allowance, and no page may promise one
        assert not re.search(r"first [0-9,.]+ GB", text), path
        assert set(re.findall(r"(\w+) free allowance", text)) <= {"no"}, path
        assert not re.search(r"GB a day (are )?free|free (tier|plan|trial)|GB (are|is) free", text), path
    assert {"$20", "$0.10", "$0.005", "$0.16", "$9,365.04", "$50,000", "$95,000", "$275,000"} <= seen
    stale = re.compile(r"\$?0\.15\b|\$0\.08\b|13,140|13,700|7,300|free_gb_per_day|price_per_gb"
                       r"|\$0\.07\b|6,303\.48|525\.29|17,109\.48|\"0\.016\"|\"0\.010\"|\"0\.008\""
                       r"|price allowance|price rate (full|lean|compact)|price_profile")
    for name, text in site_sources():
        assert not stale.search(text), "%s still has an old price: %s" % (name, stale.search(text).group(0))
        amounts = set(AMOUNT_RE.findall(text))
        if name.startswith("pages"):
            wanted = targets if name.endswith("benchmarks.yaml") else set()
            assert amounts == wanted, "%s writes a price out; use {{ price ... }}: %s" % (name, amounts)
        else:
            assert amounts <= allowed, (name, amounts - allowed)
