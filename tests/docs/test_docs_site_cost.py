"""The prices and the cost table printed in the covered pages are the ones the code gives.

- `operations/usage-and-cost.md` quotes the output of `/usr/bin/python3 -m bench.costmodel`.
  The quoted block must be what the model prints now.
- The list price printed in that page and in `ingestion/index-profiles.md` must be the
  product's price table (`trailgrep.sysindex.usage.LIST_PRICE_TABLE`), the cost model's
  (`bench.costmodel.PRICE`) and the table of `docs/spec/pricing.md`, which is the one
  place the price is defined: a base fee for each calendar month, one rate per GB for
  every index profile, a rate for each month an index is kept, and no free allowance.
- The bill examples must be what the product's own estimate computes.
- The cost figures the page gives in its own words must be the model's.
"""

import os
import re
import sys
from decimal import Decimal
from typing import List

import test_docs_site_common as common

if common.ROOT not in sys.path:
    sys.path.insert(0, common.ROOT)

from bench import costmodel  # noqa: E402

from trailgrep.sysindex import usage  # noqa: E402

PAGE = "operations/usage-and-cost.md"
PROFILES_PAGE = "ingestion/index-profiles.md"
SPEC = os.path.join(common.ROOT, "docs", "spec", "pricing.md")
PROFILES = ("full", "lean", "compact", "slim")
QUICKWIT_FIRST_RUN = ("full", "lean", "compact")
BASE_ROW = "Base fee, for each calendar month of a workspace"
RATE_ROW = "Per GB ingested, index in your bucket"
PLANS = [["Open source, self-hosted", "Free"],
         ["Startup, hosted", "$20 a month for a workspace, plus $0.10 per GB ingested"],
         ["Enterprise", "Talk to us"]]
REQUOTE = ("run /usr/bin/python3 -m bench.costmodel and paste its output into "
           "docs/site/operations/usage-and-cost.md")


def _text(rel: str) -> str:
    return "\n".join(common.read_lines(rel))


def _flat(text: str) -> str:
    return " ".join(text.replace("*", "").split())


def _spec() -> str:
    with open(SPEC, encoding="utf-8") as handle:
        return handle.read()


def _quoted_output() -> str:
    lines = common.read_lines(PAGE)
    at = next(index + 1 for index, line in enumerate(lines)
              if line.startswith("/usr/bin/python3 -m bench.costmodel"))
    blocks, _ = common.walk(lines)
    return next(block.text for block in blocks if block.lang == "text" and block.line > at)


def _prose() -> str:
    """The page without the quoted output of the model, on one line."""
    return _flat(_text(PAGE).replace(_quoted_output(), ""))


def _dollars(value: Decimal, places: int) -> str:
    return "$" + format(value, ".%df" % places)


def _rate(value: Decimal) -> str:
    """A rate per GB as the pages print it: every digit it has, at least two places."""
    text = format(value.normalize(), "f")
    whole, _, cents = text.partition(".")
    return "$%s.%s" % (whole, cents.ljust(2, "0"))


def _rows(text: str, first_cell: str) -> List[List[str]]:
    """Cells of the table rows whose first cell is `first_cell`."""
    found = []
    for line in text.split("\n"):
        cells = [cell.strip() for cell in line.strip().strip("|").split("|")]
        if line.startswith("|") and cells and cells[0] == first_cell:
            found.append(cells)
    return found


def _kept_prices() -> List[str]:
    return [_rate(costmodel.price_per_gb(costmodel.LIST_PROFILE, days, True))
            for days in (30, 90, 365)]


def _dataset(report: dict, source_type: str) -> dict:
    return next(item for item in report["builtin_engine"]["datasets"]
                if item["source_type"] == source_type)


def test_quoted_cost_model_output_is_what_the_model_prints():
    now = costmodel.render(costmodel.report())
    assert _quoted_output().rstrip() == now.rstrip(), REQUOTE


def test_cost_model_command_prints_the_same(capsys):
    assert costmodel.main([]) == 0
    assert capsys.readouterr().out.rstrip() == _quoted_output().rstrip(), REQUOTE


def test_price_date_in_the_page_is_the_models():
    quoted = _quoted_output()
    assert "(on-demand prices, %s)" % costmodel.AWS_PRICE_DATE in quoted
    assert "24 December 2026" in _prose() and costmodel.AWS_PRICE_DATE == "2026-12-24"
    measured = costmodel.load_engine()["date"]
    assert "standard library only), %s." % measured in " ".join(quoted.split())
    assert "recorded on 25 December 2026" in _prose() and measured == "2026-12-25"


def test_list_price_is_the_same_in_the_product_the_model_and_the_spec():
    spec = _spec()
    assert usage.LIST_PRICE_TABLE["free_gb_per_month"] == 0
    assert costmodel.PRICE["free_gb_per_month"] == Decimal("0")
    assert "There is no free allowance: every GB is charged from the first one." \
        in _flat(spec)
    base = Decimal(str(usage.LIST_PRICE_TABLE["base_per_month"]))
    assert base == costmodel.PRICE["base_per_month"] == Decimal("20")
    assert _rows(spec, BASE_ROW)[0][1] == _dollars(base, 0)
    for profile in PROFILES:
        rate = Decimal(usage.LIST_PRICE_TABLE["rates"][profile])
        assert rate == costmodel.PRICE["ingest"][profile] == Decimal("0.10"), profile
        added = Decimal(usage.HOSTED_INDEX_PER_GB_MONTH[profile])
        assert added == costmodel.PRICE["storage_month"][profile] == Decimal("0.005")
    assert _rows(spec, RATE_ROW)[0][1] == _dollars(Decimal("0.10"), 2)
    kept = _rows(spec, "Index kept by us: add per GB for each month of retention")
    assert kept[0][1] == _dollars(Decimal("0.005"), 3)


def test_the_list_price_has_one_rate_for_every_profile():
    """No page prices a profile: the rate of the list table is one number."""
    assert len(set(usage.LIST_PRICE_TABLE["rates"].values())) == 1
    assert len(set(usage.HOSTED_INDEX_PER_GB_MONTH.values())) == 1
    assert sorted(usage.LIST_PRICE_TABLE["rates"]) == sorted(PROFILES)
    for text in (_text(PAGE), _spec()):
        for profile in PROFILES:
            priced = [row for row in _rows(text, "`%s`" % profile)
                      + _rows(text, "`%s` (default)" % profile)
                      if len(row) > 2 and row[1].startswith("$") and row[2].startswith("$")]
            assert not priced, "a list price row for %s: %s" % (profile, priced)
    assert "The rate is the same for every index, whatever its" in _prose()
    assert "One rate for every index." in _flat(_spec())


def test_plans_in_the_page_are_the_specs():
    for text in (_text(PAGE), _spec()):
        found = [_rows(text, plan[0])[0] for plan in PLANS]
        assert [row[:2] for row in found] == PLANS
        assert "$" not in " ".join(found[2]), "the Enterprise plan has no number"
    startup = "$%s a month for a workspace, plus %s per GB ingested" % (
        costmodel.PRICE["base_per_month"], _rate(costmodel.list_price_per_gb()))
    assert PLANS[1][1] == startup


def test_price_table_in_the_page_is_the_list_price():
    text = _text(PAGE)
    assert _rows(text, BASE_ROW)[0][1] == _dollars(costmodel.PRICE["base_per_month"], 0)
    assert _rows(text, RATE_ROW)[0][1] == _rate(costmodel.list_price_per_gb())
    added = costmodel.PRICE["storage_month"][costmodel.LIST_PROFILE]
    row = _rows(text, "Index kept for you: add per GB for each month of retention")[0]
    assert row[1] == _rate(added)
    kept = _kept_prices()
    assert kept == ["$0.105", "$0.115", "$0.16"]
    assert _rows(text, "Per GB ingested")[0][1:4] == kept
    assert "An index kept for a year is %s + 12 x %s = %s per GB." % (
        _rate(costmodel.list_price_per_gb()), _rate(added), kept[2]) in _prose()
    assert "No GB is free. The list price has no free allowance." in _prose()
    assert "`docs/spec/pricing.md`" in text


def test_kept_index_prices_are_the_specs():
    spec = _spec()
    kept = _kept_prices()
    assert _rows(spec, "Per GB ingested")[0][1:4] == kept
    for profile in PROFILES:
        assert [_rate(costmodel.price_per_gb(profile, days, True))
                for days in (30, 90, 365)] == kept, profile
        for days, price in zip((30, 90, 365), kept):
            quote = usage.quote(1, profile, retention_days=days, hosted_index=True)
            assert _rate(Decimal(repr(quote["rate_per_gb"]))) == price, (profile, days)


def test_index_profiles_page_states_the_same_prices():
    text = " ".join(_text(PROFILES_PAGE).split())
    assert "The list price of the hosted service does not depend on the profile." in text
    assert ("$%s a month for a workspace plus %s per GB ingested with the index in your "
            "own bucket, the same for `full`, `lean`, `compact` and `slim`" % (
                costmodel.PRICE["base_per_month"],
                _rate(costmodel.list_price_per_gb()))) in text
    added = costmodel.PRICE["storage_month"][costmodel.LIST_PROFILE]
    assert "add %s per GB for each month of retention" % _rate(added) in text
    assert "No GB is free." in text
    assert "`docs/spec/pricing.md`" in text
    assert "operations/usage-and-cost.md" in [
        os.path.normpath(os.path.join("ingestion", target)).replace(os.sep, "/")
        for _, target in common.links(common.read_lines(PROFILES_PAGE))]


def test_bill_examples_are_what_the_product_computes():
    text = _text(PAGE)
    month = costmodel.monthly_bill(Decimal(250) * costmodel.DAYS_PER_MONTH, "lean", 30, False)
    assert month == Decimal("780.42")
    assert "**$%s**" % month in text
    year = costmodel.annual_bill(250, "lean", 30, False)
    assert "**${:,.2f}**".format(year) in text
    usage_only = month - costmodel.PRICE["base_per_month"]
    assert "x %s = $%s; plus the base fee of $20.00 is $%s." % (
        _rate(costmodel.list_price_per_gb()), usage_only, month) in _prose()
    quoted = _quoted_output()
    for profile in PROFILES:
        assert costmodel.annual_bill(250, profile, 30, False) == year, profile
        kept = costmodel.annual_bill(250, profile, 365, True)
        assert "${:,.2f}".format(year) in quoted and "${:,.2f}".format(kept) in quoted


def test_a_month_with_no_ingest_costs_the_base_fee():
    assert costmodel.monthly_bill(0, "lean", 30, False) == Decimal("20.00")
    nothing = usage.estimate_cost([], usage.LIST_PRICE_TABLE)
    assert (nothing["usage_amount"], nothing["base_amount"], nothing["total"]) == (0, 20, 20)
    assert "A month with no ingest is $20.00." in _prose()
    assert "also a month with no ingest" in _prose()


def test_the_shortest_example_adds_up_as_the_product_does():
    """The answer the page shows for 916 bytes is the product's: the base fee, whole."""
    row = {"index": "okta-system", "profile": "full", "retention_days": None,
           "bytes_ingested": 916}
    found = usage.estimate_cost([row], usage.LIST_PRICE_TABLE)
    text = _text(PAGE)
    for key in ("base_per_month", "base_months", "base_amount", "usage_amount", "total"):
        assert '"%s": %s' % (key, found[key]) in text, key
    assert found["total"] == 20.0 and found["lines"][0]["billable_bytes"] == 916
    assert '"billable_bytes": 916' in text and '"rate_per_gb": 0.1' in text


def test_a_table_of_your_own_without_a_base_fee_has_none():
    """The page saves a table with rates only and says its estimate has no base fee."""
    table = {"currency": "USD", "free_gb_per_month": 0,
             "rates": {"full": "0.25", "lean": "0.15", "compact": "0.10"}}
    assert '{"value": %s}' % str(table).replace("'", '"') in _text(PAGE)
    row = {"index": "okta-system", "profile": "full", "retention_days": None,
           "bytes_ingested": 4 * 10 ** 9}
    found = usage.estimate_cost([row], table)
    assert (found["base_amount"], found["usage_amount"], found["total"]) == (0, 1, 1)
    assert "so the estimate has no base fee: `base_amount` is 0.0" in _prose()


def test_cost_figures_in_the_pages_own_words_are_the_models():
    """What the page says about cost outside the quoted block is in the model's report."""
    report = costmodel.report()
    prose = _prose()
    trail = _dataset(report, "aws:cloudtrail")
    dns = _dataset(report, "zeek:dns")
    parts = trail["parts"]
    assert "divide by 0.5: $%s." % parts["ingest_compute"] in prose
    assert "Search CPU is assumed equal: $%s." % parts["search_compute"] in prose
    assert "plus 2,000 reads x $0.0000004: $%s." % parts["s3_requests"] in prose
    assert "Total: $%s per GB" % trail["hosted_own_bucket_per_gb"] in prose
    assert "$0.023 = $%s for each GB ingested" % parts["index_storage_per_month"] in prose
    assert "cost 3 for a year $%s." % trail["hosted_kept_per_gb"]["1y"] in prose
    margin = int(Decimal(trail["margin"]["own_bucket"]) * 100)
    assert "/ $0.10 = %d%%." % margin in prose
    fixed = report["base_fee"]["fixed_monthly_usd"]
    assert "730 hours = $%s a month" % fixed in prose
    assert ("a fixed cost of $%s a month before any GB, and the base fee is $20.00, so "
            "$%s of it is not covered" % (fixed, report["base_fee"]["not_covered_usd"])) \
        in prose
    even = Decimal(trail["dedicated_break_even_gb_per_month"])
    assert "pays for itself from {:,} GB a month of CloudTrail, which is {} GB a day".format(
        int(even), int((even / costmodel.DAYS_PER_MONTH).to_integral_value())) in prose
    assert dns["dedicated_break_even_gb_per_month"] is None
    assert Decimal(dns["hosted_own_bucket_per_gb"]) > costmodel.list_price_per_gb()
    assert ("A GB of `zeek:dns` costs $%s with the index in your bucket, more than the "
            "$0.10 it is charged." % dns["hosted_own_bucket_per_gb"]) in prose
    assert "A `zeek:dns` event is %s bytes against %s for `aws:cloudtrail`" % (
        dns["bytes_per_event"], "{:,}".format(int(trail["bytes_per_event"]))) in prose
    full = [item for item in report["quickwit"]["cost_floor_per_gb"]
            if item["profile"] == "full" and item["retention_days"] == 365][0]
    price = [item for item in report["quickwit"]["list_price_per_gb"]
             if item["profile"] == "full" and item["retention_days"] == 365][0]
    assert ("A `full` Quickwit index kept for a year costs $%s for each GB against a "
            "price of %s, a margin of %d%%." % (
                full["parts"]["total"], _rate(Decimal(price["price"])),
                int(Decimal(price["margin"]) * 100))) in prose
    workspaces = report["base_fee"]["workspaces_to_cover_fixed"]
    assert workspaces == 5 and "can serve five workspaces" in prose
    month = Decimal(250) * costmodel.DAYS_PER_MONTH
    kept = Decimal(trail["self_hosted_per_gb"]["90d"])
    own = (month.quantize(Decimal("0.01")) * kept).quantize(Decimal("0.01"))
    assert "{:,} x ${} = ${} a month".format(month.quantize(Decimal("0.01")), kept, own) \
        in prose
    assert "$%s a month: $%s." % (fixed, own + Decimal(fixed)) in prose


def test_the_page_says_the_price_is_a_proposal_and_names_no_cheaper_claim():
    prose = _prose()
    assert "The list prices are a proposal." in prose
    assert "No hosted service exists and nobody has been charged them" in prose
    for rel in (PAGE, PROFILES_PAGE):
        assert not re.search(r"cheaper|times (less|lower)|a fraction of", _text(rel)), rel


def test_no_old_price_is_left_in_the_covered_pages():
    """Earlier drafts said $0.15 per GB and 10 GB a day free, and then a rate for each
    profile with 100 GB a month free. None of them is the price. Every page of the site
    is read, also the ones outside the folders the other tests of this file cover."""
    old = re.compile(
        r"\$0\.15 per GB|10 GB (a|per) day free|\$0\.08 per GB"
        r"|\$0\.07\b|\$0\.05 per GB|\$0\.016\b|\$0\.010\b|\$0\.008\b"
        r"|100 GB of each|100 GB (a|each|per) month|GB (a|each|per) month free"
        r"|`compact` rate|\$525\.29|\$6,303\.48|\$17,109\.48|\$0\.292|\$0\.190?\b")
    hits = ["docs/site/%s:%d" % (rel, number)
            for rel in common.all_pages()
            for number, line in enumerate(common.read_lines(rel), 1) if old.search(line)]
    assert not hits, "old prices: %s" % ", ".join(hits)
    assert set(common.hand_written_pages()) <= set(common.all_pages())


def test_index_size_shares_are_the_measured_ones():
    """The pages give the size of the index after merges as a share of the raw bytes."""
    measured = costmodel.load_measured()
    text = _text(PAGE) + _text(PROFILES_PAGE) + _text("operations/capacity-planning.md")
    for profile in QUICKWIT_FIRST_RUN:
        share = "%.1f%%" % (float(measured["index_ratio"][profile]) * 100)
        assert share in text, "%s: the measured share is %s" % (profile, share)
        again = float(measured["index_bytes"][profile]) / measured["dataset"]["raw_bytes"]
        assert abs(again - float(measured["index_ratio"][profile])) < 0.0005
    datasets = costmodel.load_engine()["datasets"]
    assert len(datasets) == 4
    for dataset in datasets:
        share = "`%s` %.2f%%" % (dataset["source_type"], float(dataset["index_ratio"]) * 100)
        assert share in _prose(), "the built-in engine: %s" % share
        seconds = "`%s` %s" % (dataset["source_type"], dataset["ingest_cpu_seconds_per_gb"])
        assert seconds in _prose(), "the built-in engine: %s" % seconds
