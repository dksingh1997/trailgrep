"""`GET /v1/usage`: what was ingested and scanned, from the store's daily counters.

The meter is GB ingested (docs/spec/product.md, section 8). Queries and scanned events
are shown but never charged. The amount comes from the `sysindex` service's price table
when one is set, else from the list price of the hosted service (`basis` says which).
A table may charge a base fee for each calendar month the range touches: `totals` gives
it as `base_amount`, beside `usage_amount` (the sum of the index lines) and `amount`,
the two added.
"""

import re
from datetime import datetime
from typing import Any, Dict, List, Optional

from trailgrep.api import ApiError
from trailgrep.store.usage import day_of

__all__ = ["usage_report", "GROUPS"]

GROUPS = ("day", "month", "index", "source", "actor")
BYTES_PER_GB = 1000000000
DEFAULT_DAYS = 30
_DAY = re.compile(r"^\d{4}-\d{2}-\d{2}$")
FORMULA = ("base fee of the price table for each calendar month in the range + sum over "
           "indexes (GB ingested in a month, less any free allowance, x rate of that "
           "index's profile and retention)")
NOT_METERED = ["queries", "scanned bytes", "users", "API calls", "rules", "alerts",
               "sources", "agents"]


def _gb(count: Any) -> float:
    return round(float(count or 0) / BYTES_PER_GB, 3)


def _day(app: Any, value: Any, name: str) -> Optional[str]:
    """A UTC day (`2026-12-24`) from a day, an RFC 3339 time or a relative form."""
    if value is None or value == "":
        return None
    if isinstance(value, str) and _DAY.match(value.strip()):
        try:
            return datetime.strptime(value.strip(), "%Y-%m-%d").strftime("%Y-%m-%d")
        except ValueError:
            raise ApiError.bad_request("`%s` is not a day that exists." % name, field=name)
    return day_of(app._epoch(value, name))


def usage_report(app: Any, start: Any = None, end: Any = None,
                 by: str = "day") -> Dict[str, Any]:
    """Usage between two UTC days (both included). `start` and `end` are days, RFC 3339
    times or relative forms; the default is the last 30 days. `by` groups `items`."""
    if by not in GROUPS:
        raise ApiError.bad_request("`by` must be one of: %s." % ", ".join(GROUPS), field="by")
    now = app.now()
    last = _day(app, end, "end") or day_of(now)
    first = _day(app, start, "start") or day_of(now - (DEFAULT_DAYS - 1) * 86400)
    if first > last:
        raise ApiError.bad_request("`start` is after `end`.", field="start")
    store = app.store

    series = {}  # type: Dict[str, Dict[str, Any]]
    for row in store.usage(first, last, group_by=("day",)):
        series[row["day"]] = {
            "day": "%sT00:00:00Z" % row["day"], "bytes_ingested": row["bytes_ingested"],
            "events": row["events_ingested"], "bytes_collected": row["bytes_collected"],
            "bytes_scanned": row["bytes_scanned"], "events_scanned": row["events_scanned"],
            "queries": row["queries_run"], "by_index": {}, "by_source": {}}
    for column, target in (("index", "by_index"), ("source", "by_source")):
        for row in store.usage(first, last, group_by=("day", column)):
            if row["bytes_ingested"] and row["day"] in series:
                series[row["day"]][target][row[column] or "unknown"] = row["bytes_ingested"]

    total = store.usage(first, last, group_by=())[0]
    lines = []  # type: List[Dict[str, Any]]
    amount = None  # type: Optional[float]
    base = None  # type: Optional[float]
    used = None  # type: Optional[float]
    months = None  # type: Optional[int]
    currency = None
    basis = "unpriced"
    note = "No price table is set, so there is no amount."
    estimate = getattr(app.services.get("sysindex"), "estimate", None)
    if callable(estimate):
        found = estimate(first, last)
        lines = found.get("lines") or []
        currency = found.get("currency")
        note = found.get("note")
        if found.get("priced"):
            basis, amount = found.get("basis") or "price_table", found.get("total")
            base, months = found.get("base_amount") or 0, found.get("base_months")
            used = found.get("usage_amount")
            if used is None and amount is not None:
                used = round(amount - base, 2)
    else:
        for row in store.usage(first, last, group_by=("index",)):
            if row["bytes_ingested"]:
                lines.append({"index": row["index"] or None, "retention_days": None,
                              "bytes_ingested": row["bytes_ingested"],
                              "gb": _gb(row["bytes_ingested"]), "rate_per_gb": None,
                              "amount": None})
    # One entry for each rate in use, in an order that does not depend on the input.
    rates = sorted({(str(line.get("profile") or ""), line.get("retention_days") or 0,
                     str(line.get("retention_tier") or ""), line.get("rate_per_gb"))
                    for line in lines if line.get("rate_per_gb") is not None})
    return {
        "start": "%sT00:00:00Z" % first, "end": "%sT00:00:00Z" % last, "by": by,
        "currency": currency, "basis": basis,
        "rates": [{"profile": profile or None, "retention_days": days or None,
                   "retention_tier": tier or None, "rate_per_gb": rate}
                  for profile, days, tier, rate in rates],
        "totals": {"bytes_ingested": total["bytes_ingested"],
                   "gb_ingested": _gb(total["bytes_ingested"]),
                   "events": total["events_ingested"],
                   "bytes_collected": total["bytes_collected"],
                   "bytes_scanned": total["bytes_scanned"],
                   "events_scanned": total["events_scanned"],
                   "queries": total["queries_run"], "usage_amount": used,
                   "base_amount": base, "base_months": months, "amount": amount},
        "by_index": lines,
        "series": [series[day] for day in sorted(series)],
        "items": store.usage(first, last, group_by=(by,)),
        "formula": FORMULA, "not_metered": NOT_METERED, "note": note,
    }
