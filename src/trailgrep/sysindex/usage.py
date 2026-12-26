"""Usage roll-ups and the cost estimate.

    summary = usage_summary(store, "2026-12-01", "2026-12-31", by="index")
    estimate = estimate_cost(summary["items"], {"full": {"30d": "0.50", "1y": "0.80"}})

The numbers come from the store's usage counters, which are kept per UTC day, index and
source type. Nothing here asks the engine for events, so the Home page and the usage page
work while the engine is busy or down.

The estimate is the formula of docs/spec/pricing.md section 3:

    amount of an index = billable bytes x rate of the index / 1,000,000,000
    usage amount       = sum of the amounts
    base amount        = base fee of the table x calendar months billed
    total              = base amount + usage amount

A table may give a base fee per calendar month (`base_per_month`). It is charged once for
each calendar month billed, whatever was ingested in it, also when nothing was. It is its
own figure in the estimate (`base_amount`), beside the sum of the index lines
(`usage_amount`), so a person can check the total by hand.

The rate of an index comes from its profile (`full`, `lean`, `compact`, `slim`) and, in a
table that prices retention, its retention tier. The list price gives every profile the
same rate; a table a deployment configures may tell them apart. An index whose profile
nobody can tell (its record names none and the engine cannot be asked) is priced as
`lean`, the profile new indexes are created with; its line says `profile_assumed` and the
estimate says so in `notes`. A table may give a free allowance per calendar month
(`free_gb_per_month`; the list price gives none). The allowance is taken from the indexes
with the highest rate first (ties: by index name), so it is worth as much as it can be
and does not depend on the order of anything. The billable bytes of an index are its
bytes ingested less its share of the allowance.

Rounding, stated once: 1 GB is 1,000,000,000 bytes. Arithmetic is exact decimal, never
binary floating point. The amount of each index is rounded to 2 decimal places, half
away from zero (0.005 becomes 0.01). The usage amount is the sum of the rounded amounts,
so the lines always add up to it; the base amount is rounded the same way; the total is
the two added. Lines are sorted by index name. The same usage and the same price table
therefore always give the same numbers, in any input order.

`LIST_PRICE_TABLE` is the published list price of the hosted Startup plan. A deployment
with no price table of its own is estimated with it, so the usage page shows an amount
from the first day. What a GB costs to serve, and what the price leaves over it, is
worked out from measurements in `bench/costmodel.py`.
"""

import decimal
import math
from datetime import datetime, timedelta
from decimal import Decimal
from typing import Any, Dict, Iterable, List, Mapping, Optional, Sequence, Tuple

from trailgrep.core import UTC, TimeError, parse_time
from trailgrep.store.errors import ValidationError
from trailgrep.store.usage import USAGE_METRICS

BYTES_PER_GB = 1000000000
DEFAULT_CURRENCY = "USD"
#: The profile an index is priced as when nothing says which it has: the profile new
#: indexes are created with (`trailgrep.queryapi.indexes.NEW_INDEX_PROFILE`). An index made
#: before profiles existed is `full` in the engine, and the engine says so when asked.
DEFAULT_PROFILE = "lean"
GROUPINGS = ("day", "index", "source_type", "connection")
INGEST_METRICS = ("bytes_collected", "events_collected", "bytes_ingested", "events_ingested",
                  "bytes_indexed")
ROUNDING = ("1 GB is 1,000,000,000 bytes. The amount of each index is its billable bytes "
            "x rate_per_gb / 1,000,000,000, rounded to 2 decimal places, half away from "
            "zero. The total is the sum of the rounded amounts plus the base fee, which "
            "counts once for each calendar month billed. When the price table has a free "
            "allowance, the allowance of a month is taken from the indexes with the "
            "highest rate first.")
ANY_TIER = "*"
# The list price of the hosted Startup plan, in US dollars: a base fee for each calendar
# month of a workspace, also a month with no ingest, plus a rate per GB ingested with the
# index kept in the customer's own bucket. Nothing else is charged: not queries, scanned
# bytes, users, rules, alerts, sources or agents. There is no free allowance.
# The rate is the same for every index profile. The table still holds one rate per
# profile, because a table a deployment configures may tell them apart.
# What a GB costs to serve and what this leaves over it: `bench/costmodel.py`.
LIST_PRICE_TABLE = {
    "name": "list",
    "currency": "USD",
    "base_per_month": "20",
    "free_gb_per_month": 0,
    "rates": {"full": "0.10", "lean": "0.10", "compact": "0.10", "slim": "0.10"},
}

_CENT = Decimal("0.01")
_MICRO = Decimal("0.000001")


def _plain(value: Any) -> str:
    """A price of the list table as it is written in a sentence: `20`, `0.10`, `0.005`."""
    amount = Decimal(str(value))
    if amount == amount.to_integral_value():
        return str(amount.quantize(Decimal(1)))
    text = format(amount.normalize(), "f")
    whole, _, fraction = text.partition(".")
    return "%s.%s" % (whole, fraction.ljust(2, "0"))


LIST_PRICE_NOTE = ("Amounts use the list price of the hosted Startup plan: %s %s a month "
                   "for the workspace, counted once for each calendar month in the range, "
                   "plus %s %s per GB ingested with the index in your own bucket. Nothing "
                   "else is charged. A self-hosted deployment pays only its own cloud "
                   "bill. Save your own table in the `pricing` setting to use other rates, "
                   "for example for internal chargeback."
                   % (_plain(LIST_PRICE_TABLE["base_per_month"]), LIST_PRICE_TABLE["currency"],
                      _plain(LIST_PRICE_TABLE["rates"][DEFAULT_PROFILE]),
                      LIST_PRICE_TABLE["currency"]))


class UsageError(ValidationError):
    """A usage request that cannot be answered: a bad grouping, range or price table."""

    code = "invalid_request"


# -- retention tiers -------------------------------------------------------------------


def retention_tier(days: Any) -> Optional[str]:
    """The price tier of a retention period: `30d`, `90d`, `1y`, then whole years (`2y`,
    `3y`, ...), each covering every period up to it. None when there is no period."""
    if isinstance(days, bool) or not isinstance(days, (int, float)) or days <= 0:
        return None
    if days <= 30:
        return "30d"
    if days <= 90:
        return "90d"
    return "%dy" % max(1, int(math.ceil(days / 365.0)))


def _tier_key(value: Any) -> Optional[str]:
    """Read a tier as written in a price table: `30d`, `90d`, `365d`, `1y`, `2y` or days."""
    if isinstance(value, (int, float)) and not isinstance(value, bool):
        return retention_tier(value)
    text = str(value).strip().lower()
    if text.endswith("y") and text[:-1].isdigit() and int(text[:-1]) > 0:
        return "%dy" % int(text[:-1])
    if text.endswith("d") and text[:-1].isdigit():
        return retention_tier(int(text[:-1]))
    if text.isdigit():
        return retention_tier(int(text))
    return None


# -- the summary -----------------------------------------------------------------------


def _day(value: Any, now: float, what: str) -> str:
    if isinstance(value, str) and len(value.strip()) == 10:
        try:
            return datetime.strptime(value.strip(), "%Y-%m-%d").strftime("%Y-%m-%d")
        except ValueError:
            raise UsageError("`%s` is not a day; write it as 2026-12-24." % what, field=what)
    try:
        moment = parse_time(value, datetime.fromtimestamp(now, UTC))
    except (TimeError, ValueError, TypeError, OverflowError):
        raise UsageError("`%s` is not a time; use a day such as 2026-12-24, an RFC 3339 "
                         "time or a relative form such as -7d." % what, field=what)
    return moment.strftime("%Y-%m-%d")


def day_range(start: Any, end: Any, now: float, default_days: int = 30) -> Tuple[str, str]:
    """The first and last UTC day of a range, both included. `end` defaults to today and
    `start` to `default_days` days ending today."""
    last = _day(end, now, "end") if end not in (None, "") else _day(now, now, "end")
    if start not in (None, ""):
        first = _day(start, now, "start")
    else:
        first = (datetime.strptime(last, "%Y-%m-%d")
                 - timedelta(days=max(1, default_days) - 1)).strftime("%Y-%m-%d")
    if first > last:
        raise UsageError("`start` is after `end`.", field="start")
    return first, last


def month_to_date(now: float) -> Tuple[str, str]:
    """The first day of the current UTC month and today."""
    today = datetime.fromtimestamp(now, UTC)
    return today.strftime("%Y-%m-01"), today.strftime("%Y-%m-%d")


def parse_by(by: Any) -> Tuple[str, ...]:
    """`by` as a tuple: one of the four groupings, or `day` together with one other."""
    names = [part.strip() for part in by.split(",")] if isinstance(by, str) else list(by or ())
    names = [name for name in names if name]
    if not names:
        names = ["day"]
    for name in names:
        if name not in GROUPINGS:
            raise UsageError("Cannot group usage by %r. Use one of: %s."
                             % (name, ", ".join(GROUPINGS)), field="by")
    if len(set(names)) != len(names) or len(names) > 2 \
            or (len(names) == 2 and "day" not in names):
        raise UsageError("Group usage by one of %s, or by day and one other, for example "
                         "day,source_type." % ", ".join(GROUPINGS), field="by")
    return tuple(names)


def gb(byte_count: Any) -> float:
    """Bytes as GB (1 GB = 1,000,000,000 bytes), rounded to 6 decimal places."""
    with decimal.localcontext() as context:
        context.prec = 60
        value = (Decimal(int(byte_count)) / Decimal(BYTES_PER_GB)).quantize(
            _MICRO, rounding=decimal.ROUND_HALF_UP)
    return float(value)


def _add(into: Dict[str, Any], row: Mapping) -> None:
    for metric in USAGE_METRICS:
        into[metric] = int(into.get(metric) or 0) + int(row.get(metric) or 0)


def _has_ingest(row: Mapping) -> bool:
    return any(row.get(metric) for metric in INGEST_METRICS)


def index_facts(store: Any, name: Optional[str], engine: Any = None) -> Dict[str, Any]:
    """What the price of an index depends on: its retention period and its profile.

    The profile is the one in the index's record, else the one the engine reports. When
    neither is known it is `DEFAULT_PROFILE` and the facts carry `profile_assumed: True`.
    """
    facts = {"retention_days": None, "retention_tier": None,
             "profile": DEFAULT_PROFILE}  # type: Dict[str, Any]
    if not name:
        return facts
    record = store.find("indexes", name)
    body = record.body if record is not None else {}
    days = body.get("retention_days")
    if isinstance(days, int) and not isinstance(days, bool) and days > 0:
        facts["retention_days"] = days
        facts["retention_tier"] = retention_tier(days)
    profile = body.get("profile")
    if not isinstance(profile, str) or not profile:
        profile = None
        caps = getattr(engine, "index_caps", None)
        if callable(caps):
            try:
                profile = caps(name).profile
            except Exception:  # noqa: BLE001 - the engine may be down; the default is stated
                profile = None
    if not isinstance(profile, str) or not profile:
        facts["profile_assumed"] = True
    else:
        facts["profile"] = profile
    return facts


def _connections(store: Any) -> Dict[Tuple[Optional[str], str], List[Any]]:
    """Connections by the (index, source type) they write. An index of None means the
    connection does not say which index it writes."""
    found = {}  # type: Dict[Tuple[Optional[str], str], List[Any]]
    for record in store.list_all("connections"):
        body = record.body
        source_type = body.get("source_type")
        if not isinstance(source_type, str) or not source_type:
            continue
        index = body.get("index")
        if not index and body.get("index_rule_id"):
            rule = store.find("index_rules", body["index_rule_id"])
            index = rule.body.get("index") if rule is not None else None
        found.setdefault((index or None, source_type), []).append(record)
    return found


def _connection_rows(store: Any, counted: Iterable[Mapping], with_day: bool) -> List[Dict[str, Any]]:
    connections = _connections(store)
    table = {}  # type: Dict[Tuple[Any, ...], Dict[str, Any]]
    for row in counted:
        if not _has_ingest(row):
            continue  # a query source (api, app, mcp), not something a connection sent
        index, source_type = row.get("index") or None, row.get("source") or None
        owners = list(connections.get((index, source_type or ""), []))
        owners += [record for record in connections.get((None, source_type or ""), [])
                   if record not in owners]
        entry = {"connection_id": None, "connection_name": None, "index": index,
                 "source_type": source_type}  # type: Dict[str, Any]
        if len(owners) == 1:
            entry["connection_id"] = owners[0].id
            entry["connection_name"] = owners[0].body.get("name")
            key = ("one", owners[0].id)  # type: Tuple[Any, ...]
        elif owners:
            entry["connection_ids"] = sorted(record.id for record in owners)
            entry["shared"] = True
            key = ("many", index or "", source_type or "")
        else:
            key = ("none", index or "", source_type or "")
        if with_day:
            entry = dict({"day": row.get("day")}, **entry)
            key = (row.get("day"),) + key
        if key not in table:
            table[key] = entry
        _add(table[key], row)
    return [table[key] for key in sorted(table, key=lambda item: tuple(str(x) for x in item))]


def usage_summary(store: Any, start: Any = None, end: Any = None, by: Any = "day",
                  now: Optional[float] = None, engine: Any = None) -> Dict[str, Any]:
    """Usage between two UTC days (both included), from the store's counters.

    by: `day`, `index`, `source_type` or `connection`, or `day` with one other
    (`day,source_type`). start, end: a day (`2026-12-24`), an RFC 3339 time, epoch seconds
    or a relative form (`-7d`); the default is the 30 days ending today.

    Returns `{"start", "end", "by", "items", "totals", "next": None}`. Every item has the
    group columns, one whole number per usage metric and `gb_ingested`. Items by index
    also carry `retention_days`, `retention_tier` and `profile`, so they can be passed
    straight to `estimate_cost`. Items by source type and by connection leave out rows
    with no ingest (the query sources `api`, `app` and `mcp`).

    Counters do not record a connection. A connection is recognised by the index and
    source type it writes: when exactly one connection writes a pair, the pair's usage is
    that connection's; when several do, the item lists them in `connection_ids` with
    `shared: true`; when none does, `connection_id` is null.
    """
    moment = store.now() if now is None else float(now)
    first, last = day_range(start, end, moment)
    names = parse_by(by)
    with_day = "day" in names
    other = [name for name in names if name != "day"]
    kind = other[0] if other else "day"
    columns = (["day"] if with_day else []) + {
        "day": [], "index": ["index"], "source_type": ["source"],
        "connection": ["index", "source"]}[kind]
    counted = store.usage(first, last, group_by=tuple(columns))
    if kind == "connection":
        items = _connection_rows(store, counted, with_day)
    else:
        items = []
        facts = {}  # type: Dict[Any, Dict[str, Any]]
        for row in counted:
            item = {}  # type: Dict[str, Any]
            if with_day:
                item["day"] = row["day"]
            if kind == "index":
                name = row.get("index") or None
                item["index"] = name
                if name not in facts:
                    facts[name] = index_facts(store, name, engine)
                item.update(facts[name])
            elif kind == "source_type":
                if not _has_ingest(row):
                    continue
                item["source_type"] = row.get("source") or None
            _add(item, row)
            items.append(item)
    for item in items:
        item["gb_ingested"] = gb(item.get("bytes_ingested") or 0)
    totals = dict(store.usage(first, last, group_by=())[0])
    totals["gb_ingested"] = gb(totals.get("bytes_ingested") or 0)
    return {"start": first, "end": last, "by": ",".join(names), "items": items,
            "totals": totals, "next": None}


# -- the cost estimate -----------------------------------------------------------------


def _rate(value: Any, where: str) -> Decimal:
    try:
        if isinstance(value, bool) or value is None:
            raise decimal.InvalidOperation
        rate = Decimal(str(value).strip())
    except (decimal.InvalidOperation, ValueError):
        raise UsageError("The rate for %s is not a number: %r." % (where, value),
                         field="price_table")
    if not rate.is_finite() or rate < 0:
        raise UsageError("The rate for %s must be zero or more." % where, field="price_table")
    return rate


def read_price_table(price_table: Any) -> Tuple[Dict[Tuple[str, str], Decimal], str]:
    """Normalise a price table into `{(profile, tier): rate per GB}` and a currency.

    Accepted forms:

    - `{"full": "0.10", "lean": "0.07"}`: one rate per profile, whatever the retention
    - `{("full", "30d"): "0.50", ...}`
    - `{"full": {"30d": "0.50", "1y": "0.80"}, "lean": {...}}`
    - `[{"profile": "full", "retention": "30d", "rate_per_gb": "0.50"}, ...]`
    - any of these under `"rates"`, beside an optional `"currency"`, an optional
      `"base_per_month"` (see `base_fee`) and an optional `"free_gb_per_month"` (see
      `free_allowance_bytes`).

    A tier is `30d`, `90d`, `1y`, `2y`, ... or a number of days, or `*` for every
    retention (the tier of a rate given without one). A rate for the exact tier wins over
    `*`. Write rates as text or whole numbers when exact cents matter; a float is read
    through its shortest text form.
    """
    rates, currency, _, _ = _read_plan(price_table)
    return rates, currency


def free_allowance_bytes(price_table: Any) -> int:
    """The bytes a price table gives free each calendar month: `free_gb_per_month` x
    1,000,000,000, rounded down to a whole byte. 0 when the table has no allowance."""
    return _read_plan(price_table)[2]


def base_fee(price_table: Any) -> Decimal:
    """The base fee a price table charges for each calendar month, whatever was ingested
    in it: `base_per_month`, rounded to cents, half away from zero. 0 when the table has
    none, as a table without `"rates"` beside it cannot."""
    return _read_plan(price_table)[3]


def _amount_of(table: Mapping, key: str) -> Optional[Decimal]:
    """A number of a price table that must be zero or more, or None when it is not set."""
    value = table.get(key)
    if value is None:
        return None
    try:
        if isinstance(value, bool):
            raise decimal.InvalidOperation
        amount = Decimal(str(value).strip())
    except (decimal.InvalidOperation, ValueError):
        raise UsageError("%s is not a number: %r." % (key, value), field="price_table")
    if not amount.is_finite() or amount < 0:
        raise UsageError("%s must be zero or more." % key, field="price_table")
    return amount


def _read_plan(price_table: Any
               ) -> Tuple[Dict[Tuple[str, str], Decimal], str, int, Decimal]:
    """`(rates, currency, free bytes of a month, base fee of a month)`."""
    currency = DEFAULT_CURRENCY
    free_bytes = 0
    base = Decimal(0)
    if isinstance(price_table, Mapping) and "rates" in price_table:
        if price_table.get("currency"):
            currency = str(price_table["currency"])
        free = _amount_of(price_table, "free_gb_per_month")
        if free is not None:
            free_bytes = int((free * BYTES_PER_GB).to_integral_value(
                rounding=decimal.ROUND_FLOOR))
        fee = _amount_of(price_table, "base_per_month")
        if fee is not None:
            base = fee.quantize(_CENT, rounding=decimal.ROUND_HALF_UP)
        price_table = price_table["rates"]
    entries = []  # type: List[Tuple[Any, Any, Any]]
    if isinstance(price_table, Mapping):
        for key, value in price_table.items():
            if isinstance(key, tuple) and len(key) == 2:
                entries.append((key[0], key[1], value))
            elif isinstance(value, Mapping):
                entries.extend((key, tier, rate) for tier, rate in value.items())
            elif isinstance(value, (str, int, float, Decimal)) and not isinstance(value, bool):
                entries.append((key, ANY_TIER, value))
            else:
                raise UsageError("The price table must map a profile to a rate, or to its "
                                 "rates per retention tier, for example {\"full\": \"0.10\"} "
                                 "or {\"full\": {\"30d\": \"0.50\"}}.", field="price_table")
    elif isinstance(price_table, (list, tuple)):
        for entry in price_table:
            if not isinstance(entry, Mapping):
                raise UsageError("Each price table entry needs profile, retention and "
                                 "rate_per_gb.", field="price_table")
            entries.append((entry.get("profile"),
                            entry.get("retention", entry.get("tier", ANY_TIER)),
                            entry.get("rate_per_gb", entry.get("rate"))))
    else:
        raise UsageError("The price table is missing or is not a table of rates.",
                         field="price_table")
    rates = {}  # type: Dict[Tuple[str, str], Decimal]
    for profile, tier, rate in entries:
        tier_name = ANY_TIER if tier == ANY_TIER else _tier_key(tier)
        if not isinstance(profile, str) or not profile or tier_name is None:
            raise UsageError("The price table has an entry without a profile or with a "
                             "retention tier that is not 30d, 90d, 1y or whole years: %r, %r."
                             % (profile, tier), field="price_table")
        rates[(profile, tier_name)] = _rate(rate, "%s, %s" % (profile, tier_name))
    return rates, currency, free_bytes, base


def estimate_cost(usage: Iterable[Mapping], price_table: Any,
                  months: int = 1) -> Dict[str, Any]:
    """The amount for some usage under a price table. See the module docstring for the
    formula, the base fee, the free allowance and the rounding rules.

    usage: rows with `index`, `bytes_ingested`, `profile` and `retention_days` (or
    `retention_tier`), such as the items of `usage_summary(..., by="index")`. Rows for the
    same index are added up. Rows with no bytes are left out.
    months: the calendar months the usage covers; the base fee and the free allowance
    count once for each. For usage that spans months, estimate each month and add them up
    (`estimate_months`), so an allowance left over in one month is not spent in another.

    Returns `{"currency", "bytes_per_gb", "lines", "bytes_ingested", "gb_ingested",
    "free_bytes", "free_bytes_used", "base_per_month", "base_months", "base_amount",
    "usage_amount", "total", "complete", "unpriced", "rounding", "notes"}`. A line has
    `index`, `profile`, `retention_days`, `retention_tier`, `bytes_ingested`, `gb`,
    `free_bytes`, `billable_bytes`, `rate_per_gb` and `amount`. `usage_amount` is the sum
    of the line amounts, `base_amount` is `base_per_month` x `base_months`, and `total`
    is the two added; with a table that has no base fee the base figures are 0 and the
    total is the usage amount. With no usage at all the total is the base amount.
    An index whose profile has no rate for its retention gets `rate_per_gb` and `amount`
    of null and a `reason`; it is listed in `unpriced`, and `complete` is false because
    the total leaves it out. An index whose rows name no profile (or say
    `profile_assumed`) is priced as `DEFAULT_PROFILE`: its line carries
    `profile_assumed: true` and `notes` holds one sentence that names such indexes.
    """
    rates, currency, free_bytes, base = _read_plan(price_table)
    billed = max(1, int(months))
    free_bytes *= billed
    grouped = {}  # type: Dict[str, Dict[str, Any]]
    for row in usage or ():
        if not isinstance(row, Mapping):
            raise UsageError("Each usage row must be an object with index and "
                             "bytes_ingested.", field="usage")
        amount = row.get("bytes_ingested") or 0
        if isinstance(amount, bool) or not isinstance(amount, (int, float)) or amount < 0 \
                or amount != int(amount):
            raise UsageError("bytes_ingested must be a whole number that is not negative, "
                             "not %r." % (amount,), field="usage")
        if not amount:
            continue
        name = row.get("index") or ""
        entry = grouped.setdefault(str(name), {"bytes": 0, "profile": None, "days": None,
                                               "tier": None})
        entry["bytes"] += int(amount)
        if entry["profile"] is None and row.get("profile") \
                and not row.get("profile_assumed"):
            entry["profile"] = str(row["profile"])
        if entry["days"] is None and row.get("retention_days"):
            entry["days"] = row["retention_days"]
        if entry["tier"] is None and row.get("retention_tier"):
            entry["tier"] = _tier_key(row["retention_tier"])
    lines = []
    priced = []  # type: List[Tuple[Dict[str, Any], Decimal]]
    unpriced = []
    total_bytes = 0
    for name in sorted(grouped):
        entry = grouped[name]
        profile = entry["profile"] or DEFAULT_PROFILE
        tier = retention_tier(entry["days"]) or entry["tier"]
        line = {"index": name or None, "profile": profile,
                "retention_days": entry["days"], "retention_tier": tier,
                "bytes_ingested": entry["bytes"], "gb": gb(entry["bytes"]),
                "free_bytes": 0, "billable_bytes": entry["bytes"],
                "rate_per_gb": None, "amount": None}  # type: Dict[str, Any]
        if entry["profile"] is None and name:
            line["profile_assumed"] = True
        total_bytes += entry["bytes"]
        rate = rates.get((profile, tier)) if tier else None
        if rate is None:
            rate = rates.get((profile, ANY_TIER))
        if not name:
            line["reason"] = "This usage was recorded without an index."
        elif rate is None and tier is None:
            line["reason"] = ("The index has no retention period, so it has no price "
                              "tier. Set its retention.")
        elif rate is None:
            line["reason"] = ("The price table has no rate for the %s profile at the %s "
                              "retention tier." % (profile, tier))
        if "reason" in line:
            unpriced.append(name or None)
        else:
            priced.append((line, rate))
        lines.append(line)
    left = free_bytes
    for line, rate in sorted(priced, key=lambda item: (-item[1], item[0]["index"])):
        free = min(left, line["bytes_ingested"])
        left -= free
        line["free_bytes"] = free
        line["billable_bytes"] = line["bytes_ingested"] - free
    total = Decimal(0)
    with decimal.localcontext() as context:
        context.prec = 60
        for line, rate in priced:
            amount = (Decimal(line["billable_bytes"]) * rate / Decimal(BYTES_PER_GB)).quantize(
                _CENT, rounding=decimal.ROUND_HALF_UP)
            line["rate_per_gb"] = float(rate)
            line["amount"] = float(amount)
            total += amount
        base_amount = (base * billed).quantize(_CENT, rounding=decimal.ROUND_HALF_UP)
    return {"currency": currency, "bytes_per_gb": BYTES_PER_GB, "lines": lines,
            "bytes_ingested": total_bytes, "gb_ingested": gb(total_bytes),
            "free_bytes": free_bytes, "free_bytes_used": free_bytes - left,
            "base_per_month": float(base), "base_months": billed,
            "base_amount": float(base_amount), "usage_amount": float(total),
            "total": float(base_amount + total), "complete": not unpriced,
            "unpriced": unpriced, "rounding": ROUNDING, "notes": profile_notes(lines)}


def profile_notes(lines: Iterable[Mapping]) -> List[str]:
    """What an estimate says about indexes it priced without knowing their profile: no
    sentence when there is none, else one that names them."""
    names = sorted(str(line["index"]) for line in lines
                   if line.get("profile_assumed") and line.get("index"))
    if not names:
        return []
    if len(names) == 1:
        return ["The profile of the index %s is not known, so it is priced as %s, the "
                "profile new indexes are created with." % (names[0], DEFAULT_PROFILE)]
    listed = "%s and %s" % (", ".join(names[:-1]), names[-1])
    return ["The profiles of the indexes %s are not known, so they are priced as %s, the "
            "profile new indexes are created with." % (listed, DEFAULT_PROFILE)]


# Added to the rate of an index that the hosted service keeps (instead of the customer's
# bucket): dollars per GB ingested for each month of index storage the retention needs.
# One rate for every profile, held per profile for the reason `LIST_PRICE_TABLE` gives.
HOSTED_INDEX_PER_GB_MONTH = {"full": "0.005", "lean": "0.005", "compact": "0.005",
                             "slim": "0.005"}
QUOTE_DAYS_PER_YEAR = 365
QUOTE_MAX_GB_PER_DAY = 10000000


def storage_months(retention_days: Any) -> int:
    """Months of index storage charged for a retention period: 1 up to 30 days, 3 up to
    90 days, then 12 for each year or part of one."""
    tier = retention_tier(retention_days)
    if tier is None:
        raise UsageError("retention_days must be a number of days above zero.",
                         field="retention_days")
    return {"30d": 1, "90d": 3}.get(tier) or 12 * int(tier[:-1])


def hosted_index_rate(profile: str, retention_days: Any) -> Decimal:
    """The list price per GB ingested when the hosted service also keeps the index."""
    rates = LIST_PRICE_TABLE["rates"]
    if profile not in rates:
        raise UsageError("profile must be one of: %s." % ", ".join(rates), field="profile")
    return Decimal(rates[profile]) + Decimal(HOSTED_INDEX_PER_GB_MONTH[profile]) \
        * storage_months(retention_days)


def quote(gb_per_day: Any, profile: str = "lean", retention_days: Any = 30,
          hosted_index: bool = False, price_table: Any = None) -> Dict[str, Any]:
    """What a steady ingest would cost: one index, a year of 365 days in 12 equal months.

    The month is priced by `estimate_cost`, the function that prices real usage, so a
    quote and a bill for the same bytes cannot differ. `price_table` replaces the list
    price (then `hosted_index` is ignored: the table says what a GB costs). The same
    inputs always give the same figures.

    `month` holds `usage_amount` (the GB of the month at the rate), `base_amount` (the
    base fee of the table for one month) and `amount`, the two added. `year` holds 12
    times each. At the list price the rate is the same for every `profile`; the argument
    is kept because a table a deployment configures may give each profile its own rate.
    """
    try:
        daily = Decimal(str(gb_per_day).strip())
    except (decimal.InvalidOperation, AttributeError):
        raise UsageError("gb_per_day must be a number, not %r." % (gb_per_day,),
                         field="gb_per_day")
    if not daily.is_finite() or daily < 0 or daily > QUOTE_MAX_GB_PER_DAY:
        raise UsageError("gb_per_day must be between 0 and %d." % QUOTE_MAX_GB_PER_DAY,
                         field="gb_per_day")
    if isinstance(retention_days, bool) or not isinstance(retention_days, (int, float)) \
            or retention_days <= 0 or retention_days != int(retention_days):
        raise UsageError("retention_days must be a whole number of days above zero.",
                         field="retention_days")
    retention_days = int(retention_days)
    table = price_table
    basis = "price_table"
    if table is None:
        basis = "hosted_price"
        if profile not in LIST_PRICE_TABLE["rates"]:
            raise UsageError("profile must be one of: %s."
                             % ", ".join(LIST_PRICE_TABLE["rates"]), field="profile")
        table = dict(LIST_PRICE_TABLE)
        if hosted_index:
            table["rates"] = {profile: str(hosted_index_rate(profile, retention_days))}
    with decimal.localcontext() as context:
        context.prec = 60
        month_bytes = int((daily * QUOTE_DAYS_PER_YEAR / 12 * BYTES_PER_GB).to_integral_value(
            rounding=decimal.ROUND_HALF_EVEN))
    month = estimate_cost([{"index": "quote", "profile": profile,
                            "retention_days": retention_days,
                            "bytes_ingested": month_bytes}], table)
    line = month["lines"][0] if month["lines"] else {
        "bytes_ingested": 0, "free_bytes": 0, "billable_bytes": 0, "rate_per_gb": None,
        "amount": 0.0, "retention_tier": retention_tier(retention_days)}
    priced = line.get("amount") is not None
    base = Decimal(str(month["base_amount"]))
    used = Decimal(str(line["amount"])) if priced else None
    monthly = None if used is None else used + base

    def times_12(value: Optional[Decimal]) -> Optional[float]:
        return None if value is None else float((value * 12).quantize(_CENT))

    def money(value: Optional[Decimal]) -> Optional[float]:
        return None if value is None else float(value)

    yearly = None if monthly is None else (monthly * 12).quantize(_CENT)
    year_gb = daily * QUOTE_DAYS_PER_YEAR
    effective = None
    if yearly is not None and year_gb > 0:
        effective = float((yearly / year_gb).quantize(Decimal("0.0001"),
                                                      rounding=decimal.ROUND_HALF_UP))
    has_base, has_free = base > 0, month["free_bytes"] > 0
    counted = " and ".join(name for name, there in (("the base fee", has_base),
                                                    ("the free allowance", has_free))
                           if there)
    out = {
        "gb_per_day": float(daily), "profile": profile, "retention_days": retention_days,
        "retention_tier": line.get("retention_tier"),
        "hosted_index": bool(hosted_index) and basis == "hosted_price",
        "currency": month["currency"], "basis": basis, "priced": priced,
        "rate_per_gb": line.get("rate_per_gb"),
        "base_per_month": month["base_per_month"],
        "free_gb_per_month": gb(month["free_bytes"]),
        "month": {"bytes_ingested": line["bytes_ingested"], "gb": gb(line["bytes_ingested"]),
                  "free_bytes": line["free_bytes"], "billable_bytes": line["billable_bytes"],
                  "billable_gb": gb(line["billable_bytes"]),
                  "usage_amount": money(used), "base_amount": float(base),
                  "amount": money(monthly)},
        "year": {"gb": float(year_gb), "usage_amount": times_12(used),
                 "base_amount": times_12(base), "amount": money(yearly)},
        "effective_rate_per_gb": effective,
        "assumptions": [
            "One index. A year is %d days in 12 equal months." % QUOTE_DAYS_PER_YEAR,
            "The year is 12 times the month%s." % (
                ", so %s %s 12 times" % (counted, "count" if has_base and has_free
                                         else "counts") if counted else ""),
            "%s charged: not queries, scanned bytes, users, rules, alerts, sources or "
            "agents." % ("Only the base fee and GB ingested are" if has_base
                         else "Only GB ingested are")],
        "rounding": ROUNDING,
    }  # type: Dict[str, Any]
    if not priced:
        out["reason"] = line.get("reason")
    return out


def months_between(first: str, last: str) -> List[Tuple[str, str]]:
    """Split the UTC days `first`..`last` (both included) at calendar month ends:
    `[("2026-11-20", "2026-11-30"), ("2026-12-01", "2026-12-24")]`."""
    start = datetime.strptime(first, "%Y-%m-%d")
    end = datetime.strptime(last, "%Y-%m-%d")
    parts = []  # type: List[Tuple[str, str]]
    while start <= end:
        following = (start.replace(day=1) + timedelta(days=32)).replace(day=1)
        stop = min(end, following - timedelta(days=1))
        parts.append((start.strftime("%Y-%m-%d"), stop.strftime("%Y-%m-%d")))
        start = following
    return parts


def estimate_months(per_month: Sequence[Iterable[Mapping]], price_table: Any) -> Dict[str, Any]:
    """The estimate for usage given month by month (`per_month`: one list of usage rows
    for each calendar month). Every month is charged the base fee once, also a month with
    no rows, and gets the free allowance once. The lines of an index are added up over
    the months, so they still add up to `usage_amount`, and `base_amount` is the base fee
    times the number of months (`base_months`)."""
    months = [estimate_cost(rows, price_table) for rows in per_month]
    if len(months) == 1:
        return months[0]
    merged = {}  # type: Dict[Any, Dict[str, Any]]
    sums = ("bytes_ingested", "free_bytes", "billable_bytes")
    total = Decimal(0)
    base = Decimal(0)
    used = Decimal(0)
    for month in months:
        base += Decimal(str(month["base_amount"]))
        used += Decimal(str(month["usage_amount"]))
        for line in month["lines"]:
            into = merged.get(line["index"])
            if into is None:
                merged[line["index"]] = dict(line)
                continue
            for key in sums:
                into[key] += line[key]
            into["gb"] = gb(into["bytes_ingested"])
            if line["amount"] is not None and into["amount"] is not None:
                into["amount"] = float((Decimal(str(into["amount"]))
                                        + Decimal(str(line["amount"]))).quantize(_CENT))
        total += Decimal(str(month["total"]))
    lines = [merged[name] for name in sorted(merged, key=lambda value: value or "")]
    unpriced = sorted({name for month in months for name in month["unpriced"]},
                      key=lambda value: value or "")
    first = months[0] if months else estimate_cost([], price_table)
    return {"currency": first["currency"], "bytes_per_gb": BYTES_PER_GB, "lines": lines,
            "bytes_ingested": sum(month["bytes_ingested"] for month in months),
            "gb_ingested": gb(sum(month["bytes_ingested"] for month in months)),
            "free_bytes": sum(month["free_bytes"] for month in months),
            "free_bytes_used": sum(month["free_bytes_used"] for month in months),
            "base_per_month": first["base_per_month"], "base_months": len(months),
            "base_amount": float(base.quantize(_CENT)),
            "usage_amount": float(used.quantize(_CENT)),
            "total": float(total.quantize(_CENT)), "complete": not unpriced,
            "unpriced": unpriced, "rounding": ROUNDING, "notes": profile_notes(lines)}


def configured_price_table(store: Any, config: Optional[Mapping] = None) -> Any:
    """The price table of this deployment: the `pricing` setting in the store, else
    `price_table` in the app's config, else None."""
    value = store.get_setting("pricing") if store is not None else None
    if value:
        return value
    return (config or {}).get("price_table") or None
