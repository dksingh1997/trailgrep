"""What a GB costs and what the list price leaves, from measurements and cloud prices.

    /usr/bin/python3 -m bench.costmodel            # tables
    /usr/bin/python3 -m bench.costmodel --json     # the same numbers as JSON
    /usr/bin/python3 -m bench.costmodel --measured bench/results/measured-20gb.json

Three kinds of number are kept apart on purpose:

- MEASURED: read from the results files, which record the data set, machine and date of
  each measurement. Nothing here is typed in by hand.
  - The built-in engine (`chunk`, the default): `bench/results/chunk-engine.json`
    (`datasets`: index size and ingest CPU of four public data sets) and
    `bench/results/chunk-engine-bucket.json` (`ingest`: the bucket requests of one ingest).
  - The Quickwit engine, by index profile: `bench/results/measured.json`, or the file
    `--measured` names.
- AWS: list prices for us-east-1 read from AWS's public price list on the date below.
- ASSUMED: values we could not measure from a laptop. Each one is named, explained and
  easy to change; the report prints them so nobody mistakes them for measurements.

Money uses `decimal.Decimal`. A bill is rounded half-up to whole cents once, at the end.
The price is a fixed table (`PRICE`), not something computed from cost at run time: the
same usage always gives the same bill. It is a base fee for each calendar month and one
rate per GB for every index, whatever its profile. The cost side exists to show what the
table leaves over cost for each data set, and what limits how low the rate could go.

The built-in engine comes first: it is the default, so it is what a hosted service would
run and what the price is judged against. The Quickwit profiles are a second section.
Their measurements are still true of that engine; the price no longer follows them.
"""

from __future__ import annotations

import json
import os
import sys
import textwrap
from decimal import ROUND_CEILING, ROUND_HALF_UP, Decimal
from typing import Any, Dict, List, Mapping, Optional, Tuple

D = Decimal
CENT = D("0.01")
BYTES_PER_GB = D(1000000000)
DAYS_PER_MONTH = D(365) / D(12)   # a year of examples is 365 days in 12 equal months
HOURS_PER_MONTH = D(730)          # 8,760 hours / 12
PROFILES = ("full", "lean", "compact", "slim")
# What the cost side reads for a Quickwit profile from the results file. A profile that
# is priced but has no measurement there yet is in the price tables and the bills, and in
# no cost table: see `measured_profiles`.
MEASURED_KEYS = ("index_ratio", "ingest_cpu_seconds_per_gb")
# What the cost side reads for a data set of the built-in engine. A data set that lacks
# one of them is left out: see `load_engine`.
ENGINE_KEYS = ("name", "source_type", "events", "raw_bytes", "index_ratio",
               "ingest_cpu_seconds_per_gb")
WIDTH = 100                       # no line of the printed report is longer

# -- AWS list prices, us-east-1 ------------------------------------------------------
# Source: AWS public price list (the files behind the pricing pages), read 2026-12-24.
AWS_PRICE_DATE = "2026-12-24"
AWS = {
    "s3_standard_gb_month_tiers": ((D(50000), D("0.023")), (D(450000), D("0.022")),
                                   (None, D("0.021"))),
    "s3_standard_ia_gb_month": D("0.0125"),
    "s3_glacier_instant_gb_month": D("0.004"),
    "s3_put_request": D("0.000005"),        # PUT, COPY, POST and LIST are one price
    "s3_get_request": D("0.0000004"),
    "s3_get_request_standard_ia": D("0.000001"),
    "s3_get_request_glacier_instant": D("0.00001"),
    "ec2_c7g_xlarge_hour": D("0.145"),      # 4 vCPU, 8 GiB, Graviton3
    "ec2_c7g_4xlarge_hour": D("0.58"),      # 16 vCPU, 32 GiB
    "ec2_c8g_xlarge_hour": D("0.15952"),    # 4 vCPU, Graviton4
    "ec2_m7g_large_hour": D("0.0816"),      # 2 vCPU, 8 GiB
    "ec2_t4g_medium_hour": D("0.0336"),     # 2 vCPU, 4 GiB
}
VCPU_HOUR = AWS["ec2_c7g_xlarge_hour"] / 4  # on-demand, no discount

# -- Assumptions (not measured) ------------------------------------------------------
ASSUMED = {
    # One core of the test laptop (Apple M4 Pro) does the work of this many c7g vCPUs.
    # Not measured: no cloud run was possible. 2.5 is deliberately pessimistic.
    "laptop_core_in_c7g_vcpus": D("2.5"),
    # CPU spent on searches and scheduled detections, as a multiple of ingest CPU.
    # Replace with the measured value from benchmarks B4 and B6 once run at scale.
    "search_cpu_per_ingest_cpu": D("1.0"),
    # Share of on-demand price actually paid for compute (1 = no discount; Spot or a
    # savings plan would lower it). The floor uses 1.
    "compute_price_factor": D("1.0"),
    # Fraction of capacity that sits idle so bursts do not queue.
    "compute_headroom": D("0.5"),
    # Quickwit only: index splits written per GB of raw logs, counting merges. The
    # built-in engine's writes are measured (`write_requests_per_gb`).
    "s3_puts_per_gb_ingested": D("40"),
    # Both engines: reads from the bucket per GB ingested, for searches.
    "s3_gets_per_gb_ingested": D("2000"),
    # Fixed monthly cost of one small deployment: two control-plane nodes and a metastore
    # database of the same class (the database price is taken as two more such nodes).
    "fixed_nodes_t4g_medium": D("4"),
}

# -- List price (the public formula) -------------------------------------------------
# The hosted Startup plan, each calendar month:
#   bill   = PRICE["base_per_month"] + sum over indexes of (GB ingested x rate)
#   rate   = PRICE["ingest"][profile]                                   index in your bucket
#          + PRICE["storage_month"][profile] x STORAGE_MONTHS[tier]     index kept by us
# The base fee is charged for every calendar month, also one with no ingest. Nothing else
# is charged: not queries, users, rules, API calls or agents. The product computes the
# bill with `trailgrep.sysindex.estimate_cost`; the bills below call the same function,
# so an example here and an invoice cannot disagree.
# The rate is the same for every index profile. The table still holds one rate per
# profile, because a deployment may configure a table of its own that tells them apart.
# There is no free allowance in the list price; a configured table may set one.
PRICE = {
    "base_per_month": D("20"),
    "ingest": {"full": D("0.10"), "lean": D("0.10"), "compact": D("0.10"), "slim": D("0.10")},
    "storage_month": {"full": D("0.005"), "lean": D("0.005"), "compact": D("0.005"),
                      "slim": D("0.005")},
    "free_gb_per_month": D("0"),
}
# The profile the single-rate figures are read at. Every profile has the same rate.
LIST_PROFILE = "lean"

# Months of index storage charged for a retention tier (the tier of the product's price
# tables: up to 30 days, up to 90 days, then whole years).
STORAGE_MONTHS = {"30d": 1, "90d": 3, "1y": 12, "2y": 24, "3y": 36, "5y": 60, "7y": 84}
# The retention periods the cost and margin tables are worked out for.
RETENTIONS = (("30d", 30), ("90d", 90), ("1y", 365))
# Gross margins for the "how low can the price go" table.
TARGET_MARGINS = (D("0.5"), D("0.7"), D("0.8"))

_RESULTS_DIR = os.path.join(os.path.dirname(os.path.abspath(__file__)), "results")
RESULTS = os.path.join(_RESULTS_DIR, "measured.json")
ENGINE_RESULTS = os.path.join(_RESULTS_DIR, "chunk-engine.json")
ENGINE_BUCKET_RESULTS = os.path.join(_RESULTS_DIR, "chunk-engine-bucket.json")
ENGINE_CLUSTER_RESULTS = os.path.join(_RESULTS_DIR, "chunk-engine-cluster.json")


def _read(path: str) -> Dict[str, Any]:
    with open(path, encoding="utf-8") as handle:
        return json.load(handle)


def load_measured(path: str = RESULTS) -> Dict[str, Any]:
    """The Quickwit measurements, by index profile."""
    return _read(path)


def measured_profiles(measured: Mapping[str, Any]) -> Tuple[str, ...]:
    """The profiles the measurements cover (every key of `MEASURED_KEYS`), in the order of
    `PROFILES`. Only these have a cost floor, a margin and a break-even volume."""
    return tuple(profile for profile in PROFILES
                 if all(profile in (measured.get(key) or {}) for key in MEASURED_KEYS))


def _requests(run: Any) -> Optional[Dict[str, Any]]:
    """`{"put", "list", "raw_bytes", "what"}` of one recorded ingest into a bucket, or None
    when the record does not hold all three counts."""
    if not isinstance(run, Mapping):
        return None
    counts = run.get("requests") or run.get("bucket_requests") or {}
    wanted = (counts.get("put"), counts.get("list"), run.get("raw_bytes"))
    if any(isinstance(value, bool) or not isinstance(value, int) for value in wanted) \
            or not run["raw_bytes"]:
        return None
    return {"put": counts["put"], "list": counts["list"], "raw_bytes": run["raw_bytes"],
            "what": str(run.get("what") or "")}


def load_engine(path: str = ENGINE_RESULTS, bucket_path: str = ENGINE_BUCKET_RESULTS,
                cluster_path: Optional[str] = ENGINE_CLUSTER_RESULTS) -> Dict[str, Any]:
    """What was measured for the built-in engine, as the results files hold it.

    `datasets`: the entries of `chunk-engine.json` that have every key of `ENGINE_KEYS`,
    in the file's order. `ingest_requests`: the PUT and LIST counts of the ingest recorded
    in `chunk-engine-bucket.json`, with the raw bytes it read. `other_ingest_requests`:
    the same counts of the ingests recorded in `chunk-engine-cluster.json`, kept only to
    say where the first one stands among them; a missing file gives an empty list.
    """
    found = _read(path)
    datasets = [dict((key, entry[key]) for key in ENGINE_KEYS)
                for entry in found.get("datasets") or []
                if isinstance(entry, Mapping) and all(key in entry for key in ENGINE_KEYS)]
    requests = _requests(_read(bucket_path).get("ingest"))
    if requests is None:
        raise ValueError("%s has no ingest.requests with put, list and raw_bytes"
                         % bucket_path)
    others = []  # type: List[Dict[str, Any]]
    if cluster_path and os.path.isfile(cluster_path):
        for run in _read(cluster_path).get("ingest") or []:
            counted = _requests(run)
            if counted is not None:
                others.append(counted)
    return {"machine": found.get("machine"), "date": found.get("date"),
            "datasets": datasets, "ingest_requests": requests,
            "other_ingest_requests": others}


def _d(value: Any) -> Decimal:
    return value if isinstance(value, Decimal) else D(str(value))


def money(value: Decimal) -> Decimal:
    return value.quantize(CENT, rounding=ROUND_HALF_UP)


# -- cost ----------------------------------------------------------------------------

def s3_standard_rate(total_gb: Decimal) -> Decimal:
    """Blended S3 Standard price per GB-month for a store of `total_gb`."""
    total_gb = _d(total_gb)
    if total_gb <= 0:
        return AWS["s3_standard_gb_month_tiers"][0][1]
    left, cost = total_gb, D(0)
    for size, price in AWS["s3_standard_gb_month_tiers"]:
        take = left if size is None else min(left, size)
        cost += take * price
        left -= take
        if left <= 0:
            break
    return cost / total_gb


def storage_cost(index_ratio: Any, retention_days: Any, hot_days: Optional[int] = None,
                 cold_class: str = "standard",
                 standard_rate: Optional[Decimal] = None) -> Decimal:
    """What it costs to keep the index of 1 GB of raw logs for the whole retention, for an
    index that is `index_ratio` of the raw size.

    The first `hot_days` are on S3 Standard; the rest on `cold_class` (`standard`,
    `standard_ia` or `glacier_instant`). A month is 365 / 12 days.
    """
    months = _d(retention_days) / DAYS_PER_MONTH
    hot_months = months if hot_days is None else min(months, _d(hot_days) / DAYS_PER_MONTH)
    cold_months = months - hot_months
    standard = (standard_rate if standard_rate is not None
                else AWS["s3_standard_gb_month_tiers"][0][1])
    cold = {"standard": standard, "standard_ia": AWS["s3_standard_ia_gb_month"],
            "glacier_instant": AWS["s3_glacier_instant_gb_month"]}[cold_class]
    return _d(index_ratio) * (hot_months * standard + cold_months * cold)


def storage_cost_per_gb(measured: Mapping[str, Any], profile: str, retention_days: int,
                        hot_days: Optional[int] = None, cold_class: str = "standard",
                        standard_rate: Optional[Decimal] = None) -> Decimal:
    """`storage_cost` for a Quickwit index of `profile`."""
    return storage_cost(measured["index_ratio"][profile], retention_days, hot_days,
                        cold_class, standard_rate)


def compute_cost_per_gb(cpu_seconds_per_gb: Any) -> Decimal:
    """Measured laptop CPU seconds for 1 GB as dollars of on-demand cloud compute, with
    the assumed laptop-to-cloud factor and the assumed idle headroom."""
    vcpu_seconds = (_d(cpu_seconds_per_gb) * ASSUMED["laptop_core_in_c7g_vcpus"]
                    / (1 - ASSUMED["compute_headroom"]))
    return vcpu_seconds / 3600 * VCPU_HOUR * ASSUMED["compute_price_factor"]


def ingest_compute_cost_per_gb(measured: Mapping[str, Any], profile: str) -> Decimal:
    return compute_cost_per_gb(measured["ingest_cpu_seconds_per_gb"][profile])


def _parts(ingest: Decimal, requests: Decimal, storage: Decimal) -> Dict[str, Decimal]:
    parts = {"ingest_compute": ingest,
             "search_compute": ingest * ASSUMED["search_cpu_per_ingest_cpu"],
             "s3_requests": requests, "index_storage": storage}
    parts["total"] = sum(parts.values(), D(0))
    return parts


def cogs_per_gb(measured: Mapping[str, Any], profile: str, retention_days: int,
                hosted_storage: bool = True, hot_days: Optional[int] = None,
                cold_class: str = "standard") -> Dict[str, Decimal]:
    """Quickwit: variable cost of 1 GB ingested, by part. Excludes the fixed monthly cost."""
    requests = (ASSUMED["s3_puts_per_gb_ingested"] * AWS["s3_put_request"]
                + ASSUMED["s3_gets_per_gb_ingested"] * AWS["s3_get_request"])
    storage = (storage_cost_per_gb(measured, profile, retention_days, hot_days, cold_class)
               if hosted_storage else D(0))
    return _parts(ingest_compute_cost_per_gb(measured, profile), requests, storage)


def fixed_monthly_cost() -> Decimal:
    return ASSUMED["fixed_nodes_t4g_medium"] * AWS["ec2_t4g_medium_hour"] * HOURS_PER_MONTH


# -- cost, built-in engine -------------------------------------------------------------

def write_requests_per_gb(requests: Mapping[str, Any]) -> Decimal:
    """PUT and LIST requests per GB of raw logs, from the counts of one recorded ingest.
    AWS bills a LIST at the PUT price, so the two are one number here."""
    return (_d(requests["put"]) + _d(requests["list"])) / (_d(requests["raw_bytes"])
                                                         / BYTES_PER_GB)


def engine_request_cost_per_gb(engine: Mapping[str, Any]) -> Decimal:
    """Bucket requests for 1 GB ingested: the measured writes and listings of ingest, and
    the assumed reads of searching."""
    return (write_requests_per_gb(engine["ingest_requests"]) * AWS["s3_put_request"]
            + ASSUMED["s3_gets_per_gb_ingested"] * AWS["s3_get_request"])


def engine_cost_per_gb(engine: Mapping[str, Any], dataset: Mapping[str, Any],
                       retention_days: Optional[int] = None) -> Dict[str, Decimal]:
    """Built-in engine: variable cost of 1 GB of `dataset` ingested, by part.

    Without `retention_days` the index is in the customer's bucket and its storage is on
    their bill: what a hosted service pays is compute and requests. With it, the storage
    of the index for that long is added: what a hosted service pays when it keeps the
    index, and what a self-hosted deployment pays in all. Excludes the fixed monthly cost.
    """
    storage = (storage_cost(dataset["index_ratio"], retention_days)
               if retention_days else D(0))
    return _parts(compute_cost_per_gb(dataset["ingest_cpu_seconds_per_gb"]),
                  engine_request_cost_per_gb(engine), storage)


def bytes_per_event(dataset: Mapping[str, Any]) -> Decimal:
    return _d(dataset["raw_bytes"]) / _d(dataset["events"])


def cpu_seconds_per_million_events(dataset: Mapping[str, Any]) -> Decimal:
    """Ingest CPU for a million events: CPU seconds per GB x GB / millions of events."""
    return (_d(dataset["ingest_cpu_seconds_per_gb"]) * _d(dataset["raw_bytes"])
            / BYTES_PER_GB / (_d(dataset["events"]) / 1000000))


# -- price ---------------------------------------------------------------------------

def _product() -> Any:
    """The product's usage module: the one place a bill is computed."""
    from trailgrep.sysindex import usage
    return usage


def storage_months(retention_days: int) -> int:
    """Months of index storage charged for a retention period: 1 up to 30 days, 3 up to
    90 days, then 12 for each year or part of one."""
    tier = _product().retention_tier(retention_days)
    if tier in STORAGE_MONTHS:
        return STORAGE_MONTHS[tier]
    return 12 * int(tier[:-1])


def price_per_gb(profile: str, retention_days: int, hosted_storage: bool = True) -> Decimal:
    """List price for 1 GB ingested and kept for `retention_days`. The base fee is not
    part of it."""
    if profile not in PROFILES:
        raise ValueError("unknown profile %r" % (profile,))
    price = PRICE["ingest"][profile]
    if hosted_storage:
        price += PRICE["storage_month"][profile] * storage_months(retention_days)
    return price


def list_price_per_gb(retention_days: Optional[int] = None) -> Decimal:
    """The one list rate: index in the customer's bucket, or kept by us for
    `retention_days`."""
    if retention_days is None:
        return price_per_gb(LIST_PROFILE, 30, False)
    return price_per_gb(LIST_PROFILE, retention_days, True)


def price_table(hosted_storage: bool = False) -> Dict[str, Any]:
    """The list price as a price table of the product (`trailgrep.sysindex.usage`): the
    base fee of a calendar month, and one rate per profile when the index is in the
    customer's bucket, a rate per profile and retention tier when we keep it."""
    table: Dict[str, Any] = {"currency": "USD",
                             "base_per_month": str(PRICE["base_per_month"]),
                             "free_gb_per_month": str(PRICE["free_gb_per_month"])}
    if not hosted_storage:
        table["rates"] = {profile: str(PRICE["ingest"][profile]) for profile in PROFILES}
        return table
    days = {"30d": 30, "90d": 90, "1y": 365, "2y": 730, "3y": 1095, "5y": 1825, "7y": 2555}
    table["rates"] = {profile: {tier: str(price_per_gb(profile, days[tier], True))
                                for tier in sorted(days, key=lambda name: days[name])}
                      for profile in PROFILES}
    return table


def monthly_bill(gb_ingested: Any, profile: str, retention_days: int,
                 hosted_storage: bool = True) -> Decimal:
    """The bill of one calendar month with `gb_ingested` into one index, in dollars and
    cents, as the product computes it: the base fee and the amount of the index."""
    usage = _product()
    amount = int((_d(gb_ingested) * usage.BYTES_PER_GB).to_integral_value())
    rows = [{"index": "main", "profile": profile, "retention_days": retention_days,
             "bytes_ingested": amount}]
    return _d(usage.estimate_cost(rows, price_table(hosted_storage))["total"])


def annual_bill(gb_per_day: Any, profile: str, retention_days: int,
                hosted_storage: bool = True) -> Decimal:
    """Twelve equal months of `gb_per_day` x 365 / 12, each with its base fee."""
    month = _d(gb_per_day) * DAYS_PER_MONTH
    return monthly_bill(month, profile, retention_days, hosted_storage) * 12


def price_at(cost: Decimal, target: Decimal) -> Decimal:
    """The price per GB that leaves `target` gross margin over a variable cost."""
    return cost / (1 - target)


def price_at_margin(measured: Mapping[str, Any], profile: str, target: Decimal) -> Decimal:
    """Quickwit: the price per GB (index in the customer's bucket) that leaves `target`
    gross margin over variable cost."""
    return price_at(cogs_per_gb(measured, profile, 30, False)["total"], target)


def dedicated_break_even_gb(cost_per_gb: Decimal) -> Optional[Decimal]:
    """GB a month at which the list price (the base fee and the rate, index in the
    customer's bucket) pays the fixed cost of one small dedicated deployment as well as
    the variable cost. None when a GB costs as much as it brings in, or more."""
    spread = list_price_per_gb() - cost_per_gb
    if spread <= 0:
        return None
    short = max(D(0), fixed_monthly_cost() - PRICE["base_per_month"])
    return short / spread + PRICE["free_gb_per_month"]


def break_even_gb_per_month(measured: Mapping[str, Any], profile: str) -> Optional[Decimal]:
    """Quickwit: `dedicated_break_even_gb` for an index of `profile`."""
    return dedicated_break_even_gb(cogs_per_gb(measured, profile, 30, False)["total"])


def margin_of(price: Decimal, cost: Decimal) -> Decimal:
    """Gross margin of a price over a variable cost, as a fraction. Below zero when the
    cost is the larger."""
    return (price - cost) / price


def margin(measured: Mapping[str, Any], profile: str, retention_days: int,
           hosted_storage: bool = True) -> Decimal:
    """Quickwit: gross margin of the list price over variable cost, as a fraction."""
    return margin_of(price_per_gb(profile, retention_days, hosted_storage),
                     cogs_per_gb(measured, profile, retention_days, hosted_storage)["total"])


def engine_margin(engine: Mapping[str, Any], dataset: Mapping[str, Any],
                  retention_days: Optional[int] = None) -> Decimal:
    """Built-in engine: gross margin of the list rate over the variable cost of 1 GB of
    `dataset`, as a fraction. The base fee and the fixed cost are on neither side."""
    return margin_of(list_price_per_gb(retention_days),
                     engine_cost_per_gb(engine, dataset, retention_days)["total"])


# -- comparison ----------------------------------------------------------------------
# The competitor's own published examples (their pricing page, read 2026-12-24). Their
# price leaves index storage to the customer's S3 bill, so compare with hosted_storage=False.
COMPETITOR_EXAMPLES = (
    {"gb_per_day": 250, "annual_usd": 50000, "note": "multi-tenant, low end of example"},
    {"gb_per_day": 500, "annual_usd": 95000, "note": "multi-tenant, high end of example"},
    {"gb_per_day": 2000, "annual_usd": 275000, "note": "single-tenant, high end of example"},
)


# -- the report ------------------------------------------------------------------------

def _q(value: Decimal, places: str) -> str:
    return str(value.quantize(D(places), rounding=ROUND_HALF_UP))


def _engine_report(engine: Mapping[str, Any]) -> Dict[str, Any]:
    requests = engine["ingest_requests"]
    others = [write_requests_per_gb(run) for run in engine.get("other_ingest_requests") or []]
    out: Dict[str, Any] = {
        "name": "chunk",
        "measured": {"machine": engine.get("machine"), "date": engine.get("date"),
                     "datasets": [dict(item) for item in engine["datasets"]],
                     "ingest_requests": dict(requests)},
        "write_requests_per_gb": _q(write_requests_per_gb(requests), "0.1"),
        "other_runs_write_requests_per_gb": {
            "runs": len(others),
            "lowest": _q(min(others), "0.1") if others else None,
            "highest": _q(max(others), "0.1") if others else None},
        # True only when other ingests are on record and each made fewer requests per GB.
        "write_requests_highest_on_record": bool(others)
        and write_requests_per_gb(requests) > max(others),
        "request_cost_per_gb": _q(engine_request_cost_per_gb(engine), "0.00001"),
        "datasets": [],
    }
    for dataset in engine["datasets"]:
        own = engine_cost_per_gb(engine, dataset)
        kept = dict((tier, engine_cost_per_gb(engine, dataset, days))
                    for tier, days in RETENTIONS)
        floor = own["total"]
        row = {
            "name": dataset["name"], "source_type": dataset["source_type"],
            "events": dataset["events"], "raw_bytes": dataset["raw_bytes"],
            "bytes_per_event": _q(bytes_per_event(dataset), "1"),
            "index_ratio": str(_d(dataset["index_ratio"])),
            "ingest_cpu_seconds_per_gb": str(_d(dataset["ingest_cpu_seconds_per_gb"])),
            "cpu_seconds_per_million_events": _q(cpu_seconds_per_million_events(dataset), "0.1"),
            "parts": {
                "ingest_compute": _q(own["ingest_compute"], "0.00001"),
                "search_compute": _q(own["search_compute"], "0.00001"),
                "s3_requests": _q(own["s3_requests"], "0.00001"),
                "index_storage_per_month": _q(storage_cost(dataset["index_ratio"],
                                                           DAYS_PER_MONTH), "0.00001")},
            # 1. Self-hosted: the customer's own cloud bill per GB, index storage included.
            "self_hosted_per_gb": dict((tier, _q(kept[tier]["total"], "0.00001"))
                                       for tier, _ in RETENTIONS),
            # 2. Hosted, index in the customer's bucket: our cost per GB.
            "hosted_own_bucket_per_gb": _q(own["total"], "0.00001"),
            # 3. Hosted, index kept by us: our cost per GB.
            "hosted_kept_per_gb": dict((tier, _q(kept[tier]["total"], "0.00001"))
                                       for tier, _ in RETENTIONS),
            "margin": dict([("own_bucket", _q(engine_margin(engine, dataset), "0.01"))]
                           + [(tier, _q(engine_margin(engine, dataset, days), "0.01"))
                              for tier, days in RETENTIONS]),
            "cost_floor": _q(floor, "0.0001"),
        }
        for target in TARGET_MARGINS:
            row["at_%d_percent" % int(target * 100)] = _q(price_at(floor, target), "0.001")
        even = dedicated_break_even_gb(floor)
        row["dedicated_break_even_gb_per_month"] = (
            None if even is None else str(even.to_integral_value(rounding=ROUND_CEILING)))
        out["datasets"].append(row)
    return out


def _quickwit_report(measured: Mapping[str, Any]) -> Dict[str, Any]:
    costed = measured_profiles(measured)
    out: Dict[str, Any] = {
        "measured": measured, "cost_floor_per_gb": [], "list_price_per_gb": [],
        "price_at_margin": [], "break_even_gb_per_month": {},
        "not_measured": [profile for profile in PROFILES if profile not in costed],
    }
    for profile in costed:
        even = break_even_gb_per_month(measured, profile)
        out["break_even_gb_per_month"][profile] = (
            None if even is None else str(even.to_integral_value(rounding=ROUND_CEILING)))
        floor = cogs_per_gb(measured, profile, 30, False)["total"]
        row = {"profile": profile, "list_price": str(PRICE["ingest"][profile]),
               "cost_floor": _q(floor, "0.0001")}
        for target in TARGET_MARGINS:
            row["at_%d_percent" % int(target * 100)] = _q(price_at(floor, target), "0.001")
        out["price_at_margin"].append(row)
    for profile in costed:
        for days in (30, 90, 365):
            for hosted in (False, True):
                if not hosted and days != 30:
                    continue
                parts = cogs_per_gb(measured, profile, days, hosted)
                cheap = cogs_per_gb(measured, profile, days, hosted, hot_days=30,
                                    cold_class="glacier_instant")
                price = price_per_gb(profile, days, hosted)
                out["cost_floor_per_gb"].append({
                    "profile": profile, "retention_days": days if hosted else None,
                    "hosted_storage": hosted,
                    "parts": {k: _q(v, "0.00001") for k, v in parts.items()},
                    "total_with_cold_tier_after_30d": _q(cheap["total"], "0.00001"),
                })
                out["list_price_per_gb"].append({
                    "profile": profile, "retention_days": days if hosted else None,
                    "hosted_storage": hosted, "price": _q(price, "0.0001"),
                    "margin": _q(margin(measured, profile, days, hosted), "0.01"),
                })
    return out


def report(measured: Optional[Mapping[str, Any]] = None,
           engine: Optional[Mapping[str, Any]] = None) -> Dict[str, Any]:
    """Every figure of the model. `measured`: the Quickwit measurements (default: the
    results file). `engine`: the built-in engine's, as `load_engine` returns them."""
    measured = measured if measured is not None else load_measured()
    engine = engine if engine is not None else load_engine()
    fixed = fixed_monthly_cost()
    base = PRICE["base_per_month"]
    out: Dict[str, Any] = {
        "aws_price_date": AWS_PRICE_DATE,
        "assumed": {k: str(v) for k, v in ASSUMED.items()},
        "vcpu_hour_usd": str(VCPU_HOUR),
        "fixed_monthly_usd": str(money(fixed)),
        "price": {
            "base_per_month": str(base),
            "per_gb": str(list_price_per_gb()),
            "storage_per_gb_month": str(PRICE["storage_month"][LIST_PROFILE]),
            "free_gb_per_month": str(PRICE["free_gb_per_month"]),
            "kept_per_gb": dict((tier, str(list_price_per_gb(days)))
                                for tier, days in RETENTIONS)},
        "price_table": price_table(False), "price_table_hosted_index": price_table(True),
        "builtin_engine": _engine_report(engine),
        "base_fee": {
            "base_per_month": str(base), "fixed_monthly_usd": str(money(fixed)),
            "not_covered_usd": str(money(max(D(0), fixed - base))),
            # Base fees that add up to the fixed cost of one small deployment.
            "workspaces_to_cover_fixed": (
                None if base <= 0 else int((fixed / base).to_integral_value(
                    rounding=ROUND_CEILING)))},
        "quickwit": _quickwit_report(measured),
        "annual_examples": [],
    }
    for example in COMPETITOR_EXAMPLES:
        row = dict(example)
        volume = example["gb_per_day"]
        row["ours_usd"] = str(annual_bill(volume, LIST_PROFILE, 365, False))
        row["ours_hosted_12m_usd"] = str(annual_bill(volume, LIST_PROFILE, 365, True))
        out["annual_examples"].append(row)
    return out


# -- text ------------------------------------------------------------------------------

def _table(rows: List[List[str]]) -> str:
    widths = [max(len(row[i]) for row in rows) for i in range(len(rows[0]))]
    lines = []
    for index, row in enumerate(rows):
        lines.append("  ".join(cell.ljust(width) for cell, width in zip(row, widths)).rstrip())
        if index == 0:
            lines.append("  ".join("-" * width for width in widths))
    return "\n".join(lines)


def _wrap(text: str) -> str:
    return textwrap.fill(text, width=WIDTH, break_long_words=False, break_on_hyphens=False)


def _usd(value: Any) -> str:
    """Dollars with thousands separators: `$9,005.00`."""
    return "$" + format(_d(value), ",.2f")


def _rate(value: Any) -> str:
    """A rate per GB as it is written in a sentence: `$0.10`, `$0.005`, `$0.16`."""
    text = format(_d(value).normalize(), "f")
    whole, _, fraction = text.partition(".")
    return "$%s.%s" % (whole, fraction.ljust(2, "0"))


def _percent(value: Any) -> str:
    return "%d%%" % int(_d(value) * 100)


def _whole(value: Any) -> str:
    return format(int(_d(value)), ",")


def _render_engine(data: Mapping[str, Any], text: List[str]) -> None:
    engine = data["builtin_engine"]
    measured = engine["measured"]
    rows = engine["datasets"]
    price = data["price"]
    tiers = [tier for tier, _ in RETENTIONS]
    heads = {"30d": "30 days", "90d": "90 days", "1y": "1 year"}

    text.append("BUILT-IN ENGINE (chunk, the default)")
    text.append("")
    text.append(_wrap("Measured on one machine (%s), %s. Not measured on cloud hardware."
                      % (measured.get("machine"), measured.get("date"))))
    table = [["source type", "data set", "events", "raw GB"]]
    for row in rows:
        table.append([row["source_type"], row["name"], _whole(row["events"]),
                      _q(_d(row["raw_bytes"]) / BYTES_PER_GB, "0.01")])
    text.append(_table(table))
    text.append("")
    table = [["source type", "bytes per event", "index, share of raw", "CPU s per GB",
              "CPU s per million events"]]
    for row in rows:
        table.append([row["source_type"], _whole(row["bytes_per_event"]),
                      "%s%%" % _q(_d(row["index_ratio"]) * 100, "0.01"),
                      row["ingest_cpu_seconds_per_gb"], row["cpu_seconds_per_million_events"]])
    text.append(_table(table))
    text.append("")
    requests = measured["ingest_requests"]
    others = engine["other_runs_write_requests_per_gb"]
    # The data set the counted ingest read, told by its size; the record names no type.
    counted = [row["source_type"] for row in rows if row["raw_bytes"] == requests["raw_bytes"]]
    sentence = ("Bucket requests of one ingest (%s GB of %s): %s PUT and %s LIST, %s per GB. "
                "A LIST is billed at the PUT price. This count is applied to every data set."
                % (_q(_d(requests["raw_bytes"]) / BYTES_PER_GB, "0.01"),
                   counted[0] if counted else "raw logs", _whole(requests["put"]),
                   _whole(requests["list"]), _whole(_d(engine["write_requests_per_gb"])
                                                    .quantize(D("1"), rounding=ROUND_HALF_UP))))
    if others["runs"]:
        sentence += (" %s %d other recorded ingest%s made %s to %s per GB."
                     % ("It is the highest on record, so the cautious one:"
                        if engine["write_requests_highest_on_record"]
                        else "It is not the highest on record:",
                        others["runs"], "" if others["runs"] == 1 else "s",
                        _whole(_d(others["lowest"]).quantize(D("1"), rounding=ROUND_HALF_UP)),
                        _whole(_d(others["highest"]).quantize(D("1"), rounding=ROUND_HALF_UP))))
    text.append(_wrap(sentence))
    text.append("")

    text.append("Variable cost per GB ingested, by part (on-demand prices, %s)"
                % data["aws_price_date"])
    table = [["source type", "ingest CPU", "search CPU", "bucket requests",
              "index storage, each month"]]
    for row in rows:
        parts = row["parts"]
        table.append([row["source_type"], "$" + parts["ingest_compute"],
                      "$" + parts["search_compute"], "$" + parts["s3_requests"],
                      "$" + parts["index_storage_per_month"]])
    text.append(_table(table))
    text.append("")

    text.append(_wrap("1. Self-hosted: your own cloud bill per GB ingested (compute, bucket "
                      "requests and the index kept this long), before %s a month of fixed "
                      "instances" % _usd(data["fixed_monthly_usd"])))
    table = [["source type"] + [heads[tier] for tier in tiers]]
    for row in rows:
        table.append([row["source_type"]] + ["$" + row["self_hosted_per_gb"][tier]
                                             for tier in tiers])
    text.append(_table(table))
    text.append("")
    text.append(_wrap("2. Hosted, index in your bucket: our cost per GB ingested (compute "
                      "and the requests we make; the storage is on your bill)"))
    table = [["source type", "cost"]]
    for row in rows:
        table.append([row["source_type"], "$" + row["hosted_own_bucket_per_gb"]])
    text.append(_table(table))
    text.append("")
    text.append(_wrap("3. Hosted, index kept by us: our cost per GB ingested (2 and the "
                      "index kept this long; the same parts as 1, on our bill)"))
    table = [["source type"] + [heads[tier] for tier in tiers]]
    for row in rows:
        table.append([row["source_type"]] + ["$" + row["hosted_kept_per_gb"][tier]
                                             for tier in tiers])
    text.append(_table(table))
    text.append("")

    text.append(_wrap(
        "List price of the Startup plan: %s a month, plus %s per GB ingested with the index "
        "in your bucket. Index kept by us: add %s per GB for each month of retention (%s). %s"
        % (_usd(price["base_per_month"]), _rate(price["per_gb"]),
           _rate(price["storage_per_gb_month"]),
           ", ".join("%s for %s" % (_rate(price["kept_per_gb"][tier]), heads[tier])
                     for tier in tiers),
           "No free allowance." if _d(price["free_gb_per_month"]) == 0
           else "The first %s GB of a month are free." % _whole(price["free_gb_per_month"]))))
    text.append("")
    text.append(_wrap("Gross margin of the rate per GB over variable cost (the base fee and "
                      "the fixed cost are on neither side)"))
    table = [["source type", "your bucket"] + [heads[tier] for tier in tiers]]
    for row in rows:
        table.append([row["source_type"], _percent(row["margin"]["own_bucket"])]
                     + [_percent(row["margin"][tier]) for tier in tiers])
    text.append(_table(table))
    text.append("")
    text.append("How low the rate can go: price per GB (index in your bucket) at a gross "
                "margin")
    table = [["source type", "cost floor", "at 50%", "at 70%", "at 80%", "list price"]]
    for row in rows:
        table.append([row["source_type"], "$" + row["cost_floor"], "$" + row["at_50_percent"],
                      "$" + row["at_70_percent"], "$" + row["at_80_percent"],
                      _rate(price["per_gb"])])
    text.append(_table(table))
    text.append("")

    base = data["base_fee"]
    sentence = ("What the base fee covers: one small dedicated deployment has a fixed cost of "
                "%s a month, and the base fee is %s, so %s of it is not covered. The Startup "
                "plan therefore works only on shared infrastructure."
                % (_usd(base["fixed_monthly_usd"]), _usd(base["base_per_month"]),
                   _usd(base["not_covered_usd"])))
    if base["workspaces_to_cover_fixed"]:
        sentence += (" The base fees of %d workspaces add up to that fixed cost; whether one "
                     "such deployment can serve that many is not measured."
                     % base["workspaces_to_cover_fixed"])
    text.append(_wrap(sentence))
    text.append(_wrap("A dedicated deployment pays for itself at the list price (index in "
                      "your bucket) from this many GB a month:"))
    table = [["source type", "GB a month", "GB a day"]]
    for row in rows:
        even = row["dedicated_break_even_gb_per_month"]
        if even is None:
            table.append([row["source_type"], "never", "a GB costs more than its price"])
        else:
            table.append([row["source_type"], _whole(even),
                          _q(_d(even) / DAYS_PER_MONTH, "1")])
    text.append(_table(table))


def _render_quickwit(data: Mapping[str, Any], text: List[str]) -> None:
    quickwit = data["quickwit"]
    measured = quickwit["measured"]
    text.append("QUICKWIT ENGINE (second engine), by index profile")
    text.append("")
    dataset = measured.get("dataset") or {}
    text.append(_wrap("Measured on one machine (%s), %s, on %s. The price does not follow "
                      "these figures: they show what the same list price leaves on this engine."
                      % (measured.get("machine") or "not recorded",
                         measured.get("date") or "date not recorded",
                         dataset.get("name") or "a data set that is not recorded")))
    text.append("")
    text.append("Cost floor per GB ingested (variable cost, on-demand prices, %s)"
                % data["aws_price_date"])
    rows = [["profile", "index kept", "ingest CPU", "search CPU", "requests", "storage",
             "total", "cold after 30 d"]]

    def kept(item: Mapping[str, Any]) -> str:
        return "ours, %s d" % item["retention_days"] if item["hosted_storage"] else "your bucket"

    for item in quickwit["cost_floor_per_gb"]:
        parts = item["parts"]
        rows.append([item["profile"], kept(item), "$" + parts["ingest_compute"],
                     "$" + parts["search_compute"], "$" + parts["s3_requests"],
                     "$" + parts["index_storage"], "$" + parts["total"],
                     "$" + item["total_with_cold_tier_after_30d"]])
    text.append(_table(rows))
    text.append("")
    text.append("List price per GB ingested, and gross margin over variable cost")
    rows = [["profile", "index kept", "price", "margin"]]
    for item in quickwit["list_price_per_gb"]:
        rows.append([item["profile"], kept(item), "$" + item["price"],
                     _percent(item["margin"])])
    text.append(_table(rows))
    text.append("")
    text.append("How low the rate can go: price per GB (index in your bucket) at a gross "
                "margin")
    rows = [["profile", "cost floor", "at 50%", "at 70%", "at 80%", "list price"]]
    for item in quickwit["price_at_margin"]:
        rows.append([item["profile"], "$" + item["cost_floor"], "$" + item["at_50_percent"],
                     "$" + item["at_70_percent"], "$" + item["at_80_percent"],
                     "$" + item["list_price"]])
    text.append(_table(rows))
    text.append("")
    costed = [p for p in PROFILES if p in quickwit["break_even_gb_per_month"]]
    text.append(_wrap(
        "A dedicated deployment on this engine pays for itself at the list price from "
        "%s GB a month (%s)." % (
            " / ".join("never" if quickwit["break_even_gb_per_month"][p] is None
                       else _whole(quickwit["break_even_gb_per_month"][p]) for p in costed),
            " / ".join(costed))))


def render(data: Mapping[str, Any]) -> str:
    text: List[str] = []
    _render_engine(data, text)
    text.append("")
    _render_quickwit(data, text)
    text.append("")
    text.append(_wrap("A year at the list price beside the competitor's published examples "
                      "(12 base fees included; their price also leaves the index in your "
                      "bucket)"))
    rows = [["GB/day", "competitor", "ours, index in your bucket", "ours, index kept 12 months"]]
    for item in data["annual_examples"]:
        rows.append([format(item["gb_per_day"], ","), "$%s" % format(item["annual_usd"], ","),
                     _usd(item["ours_usd"]), _usd(item["ours_hosted_12m_usd"])])
    text.append(_table(rows))
    text.append("")
    text.append(_wrap("Assumed, not measured: "
                      + "; ".join("%s = %s" % kv for kv in sorted(data["assumed"].items()))))
    return "\n".join(text)


def main(argv: Optional[List[str]] = None) -> int:
    args = list(sys.argv[1:] if argv is None else argv)
    measured = None
    if "--measured" in args:
        at = args.index("--measured")
        if at + 1 >= len(args):
            sys.stderr.write("--measured needs the path of a results file\n")
            return 2
        measured = load_measured(args[at + 1])
    data = report(measured)
    if "--json" in args:
        print(json.dumps(data, indent=2, sort_keys=True))
    else:
        print(render(data))
    return 0


if __name__ == "__main__":
    sys.exit(main())
