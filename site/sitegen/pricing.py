"""The price, as the site states it and as the calculator computes it.

The one definition of the price is `docs/spec/pricing.md`. The site's only copy of its
numbers is `site/pages/data/pricing.yaml`. This module reads that file and computes every
amount the pages print, with the formula of section 3 of the spec:

1. Add up the bytes ingested by index, for one calendar month.
2. Each index has one rate per GB: the rate of the list price, plus, when we keep the
   index, the retention rate for each month of retention counted by tier. The rate is the
   same whatever the profile of the index.
3. Amount of an index = bytes x rate / 1,000,000,000, exactly, rounded to cents, half
   away from zero.
4. The usage amount is the sum of the rounded amounts.
5. The total of the month is the base fee plus the usage amount.

The list price has no free allowance, so this module has none: a `pricing.yaml` that
states one is refused, because the pages and the calculator would not show it.

Everything is done in whole numbers, so there is no float anywhere between the input and
the cents: bytes are whole, a rate is a whole number of units of 10**-12 dollars per GB,
and an amount is a whole number of cents. `assets/js/pricing.js` does the same sums with
BigInt in the browser; tests compare the two, and compare both with the product's own
functions: `trailgrep.sysindex.usage.estimate_cost` for a month of several indexes, and
`trailgrep.sysindex.usage.quote` (the answer of `GET /v1/usage/quote`) for a steady ingest
into one index.
"""

import re
from typing import Any, Dict, List, Optional

BYTES_PER_GB = 10 ** 9
RATE_PLACES = 12
RATE_ONE = 10 ** RATE_PLACES
DAYS_PER_YEAR = 365
MONTHS_PER_YEAR = 12
KEPT_BUCKET = "bucket"
KEPT_OURS = "ours"

_DECIMAL_RE = re.compile(r"^([0-9]*)(?:\.([0-9]*))?$")


class PriceError(ValueError):
    """A price table or an input that cannot be read as an exact number."""


def parse_decimal(value: Any, places: int) -> int:
    """`"0.07"` with 12 places is 70000000000. Exact: a number with more decimal places
    than `places`, a sign or an exponent is refused. Commas between digits are allowed."""
    if isinstance(value, bool) or value is None:
        raise PriceError("not a number: %r" % (value,))
    text = str(value).strip().replace(",", "")
    match = _DECIMAL_RE.match(text)
    if not match or not (match.group(1) or match.group(2)):
        raise PriceError("not a plain decimal number: %r" % (value,))
    whole, fraction = match.group(1) or "0", (match.group(2) or "").rstrip("0")
    if len(fraction) > places:
        raise PriceError("%r has more than %d decimal places" % (value, places))
    return int(whole) * 10 ** places + int((fraction + "0" * places)[:places] or "0")


def round_div(numerator: int, denominator: int) -> int:
    """numerator / denominator rounded to a whole number, half away from zero. Both are
    zero or more here, so that is half up."""
    return (2 * numerator + denominator) // (2 * denominator)


def round_div_even(numerator: int, denominator: int) -> int:
    """numerator / denominator rounded to a whole number; exactly half goes to the even
    one. The product's quote rounds the bytes of a month this way."""
    whole, rest = divmod(numerator, denominator)
    if 2 * rest > denominator or (2 * rest == denominator and whole % 2 == 1):
        whole += 1
    return whole


def retention_months(days: int) -> int:
    """Months of retention counted when we keep the index: 1 for up to 30 days, 3 for up
    to 90 days, 12 for up to a year, then 12 for each further year or part of one."""
    if days <= 30:
        return 1
    if days <= 90:
        return 3
    return MONTHS_PER_YEAR * max(1, -(-int(days) // DAYS_PER_YEAR))


class Table(object):
    """The list price of the Startup plan: a base fee for each calendar month, one rate
    per GB ingested and one retention rate per GB for each month we keep the index."""

    def __init__(self, data: Dict[str, Any]) -> None:
        self.data = data
        self.currency = str(data.get("currency") or "USD")
        for name in ("base_per_month", "rate", "retention_rate"):
            if data.get(name) is None:
                raise PriceError("pricing.yaml needs %s" % name)
        self.base_text = str(data.get("base_per_month"))
        self.base_cents = parse_decimal(self.base_text, 2)
        self.rate_text = str(data.get("rate"))
        self.rate = parse_decimal(self.rate_text, RATE_PLACES)
        self.retention_text = str(data.get("retention_rate"))
        self.retention_rate = parse_decimal(self.retention_text, RATE_PLACES)
        if parse_decimal(str(data.get("free_gb_per_month", "0")), 9):
            raise PriceError("the list price has no free allowance, and neither the pages "
                             "nor the calculator would show one: free_gb_per_month must be 0")

    def rate_per_gb(self, kept: str = KEPT_BUCKET, retention_days: int = 0) -> int:
        """Rate per GB in units of 10**-12 dollars."""
        if kept != KEPT_OURS:
            return self.rate
        return self.rate + retention_months(retention_days) * self.retention_rate

    def config(self) -> Dict[str, Any]:
        """What the calculator in the browser needs, as JSON-ready values. Numbers that
        take part in the bill are text, so no float is made of them."""
        return {"currency": self.currency, "base_per_month": self.base_text,
                "rate": self.rate_text, "retention_rate": self.retention_text}


def estimate_month(table: Table, indexes: List[Dict[str, Any]]) -> Dict[str, Any]:
    """The bill of one calendar month. An index is `{"index", "bytes", "kept",
    "retention_days"}`. Returns the lines in order of name, each with `rate` and `cents`,
    then `usage_cents` (their sum), `base_cents` (the base fee, also with no index at
    all) and `total_cents`."""
    lines = []  # type: List[Dict[str, Any]]
    for item in indexes:
        amount = item.get("bytes", 0)
        if isinstance(amount, bool) or not isinstance(amount, int) or amount < 0:
            raise PriceError("bytes must be a whole number that is not negative")
        kept = KEPT_OURS if item.get("kept") == KEPT_OURS else KEPT_BUCKET
        days = int(item.get("retention_days") or 0)
        rate = table.rate_per_gb(kept, days)
        lines.append({"index": str(item.get("index") or ""), "kept": kept,
                      "retention_days": days, "bytes": amount, "rate": rate,
                      "cents": round_div(amount * rate * 100, RATE_ONE * BYTES_PER_GB)})
    lines.sort(key=lambda line: line["index"])
    usage = sum(line["cents"] for line in lines)
    return {"lines": lines, "usage_cents": usage, "base_cents": table.base_cents,
            "total_cents": table.base_cents + usage}


def month_bytes(gb_per_day: Any) -> int:
    """Bytes ingested in one of 12 equal months of a 365-day year, to the nearest byte;
    half a byte goes to the even byte, as in `trailgrep.sysindex.usage.quote`."""
    return round_div_even(parse_decimal(gb_per_day, 9) * DAYS_PER_YEAR, MONTHS_PER_YEAR)


def month_usage_cents(table: Table, gb_per_day: Any, kept: str = KEPT_BUCKET,
                      retention_days: int = 0) -> int:
    """The amount for the GB of one month, without the base fee."""
    line = {"index": "main", "bytes": month_bytes(gb_per_day), "kept": kept,
            "retention_days": retention_days}
    return estimate_month(table, [line])["usage_cents"]


def month_cents(table: Table, gb_per_day: Any, kept: str = KEPT_BUCKET,
                retention_days: int = 0) -> int:
    """One month: the base fee plus the amount for the GB."""
    return table.base_cents + month_usage_cents(table, gb_per_day, kept, retention_days)


def year_cents(table: Table, gb_per_day: Any, kept: str = KEPT_BUCKET,
               retention_days: int = 0) -> int:
    """Twelve equal months, each billed on its own, as a range that spans months is: the
    base fee counts 12 times."""
    return MONTHS_PER_YEAR * month_cents(table, gb_per_day, kept, retention_days)


# -- text ------------------------------------------------------------------------------


def whole(number: int) -> str:
    return "{:,}".format(number)


def usd(cents: int) -> str:
    """Cents as `$9,365.04`."""
    return "$%s.%02d" % (whole(cents // 100), cents % 100)


def usd_short(cents: int) -> str:
    """Cents as `$20` when they are whole dollars, else as `usd` writes them."""
    return "$" + whole(cents // 100) if cents % 100 == 0 else usd(cents)


def dollars(amount: Any) -> str:
    """A whole number of dollars as `$50,000`."""
    return "$" + whole(int(amount))


def rate_usd(rate: int, places: int = 2) -> str:
    """A rate as `$0.10`, with at least `places` decimals and as many more as it needs."""
    fraction = ("%0*d" % (RATE_PLACES, rate % RATE_ONE)).rstrip("0")
    return "$%s.%s" % (whole(rate // RATE_ONE), fraction.ljust(places, "0"))


def gb(byte_count: int, places: int = 2) -> str:
    """Bytes as GB with at most `places` decimals, halves rounded up, trailing zeros
    dropped: `7,604.17`, `100`."""
    unit = BYTES_PER_GB // 10 ** places
    scaled = round_div(byte_count, unit)
    fraction = ("%0*d" % (places, scaled % 10 ** places)).rstrip("0")
    return whole(scaled // 10 ** places) + ("." + fraction if fraction else "")


def retention_label(days: int) -> str:
    if days < DAYS_PER_YEAR:
        return "%d days" % days
    years = -(-days // DAYS_PER_YEAR)
    return "1 year" if years == 1 else "%d years" % years


def working(table: Table, gb_per_day: Any, kept: str = KEPT_BUCKET,
            retention_days: int = 0) -> Optional[Dict[str, str]]:
    """Every figure of one month's bill as text, in the order a person would work it out.
    `working` in pricing.js returns the same keys and the same text. None when the volume
    cannot be read."""
    try:
        per_day = parse_decimal(gb_per_day, 9)
    except PriceError:
        return None
    kept = KEPT_OURS if kept == KEPT_OURS else KEPT_BUCKET
    result = estimate_month(table, [{"index": "main", "bytes": month_bytes(gb_per_day),
                                     "kept": kept, "retention_days": retention_days}])
    line = result["lines"][0]
    if kept == KEPT_OURS:
        note = "index kept by us for %s: %s + %d × %s" % (
            retention_label(retention_days), rate_usd(table.rate),
            retention_months(retention_days), rate_usd(table.retention_rate, 3))
    else:
        note = "index in your bucket"
    return {
        "per_day": gb(per_day, 9),
        "ingested_gb": gb(line["bytes"]),
        "ingested_bytes": whole(line["bytes"]),
        "rate": rate_usd(line["rate"]),
        "rate_note": note,
        "usage": usd(result["usage_cents"]),
        "base": usd(result["base_cents"]),
        "month": usd(result["total_cents"]),
        "year": usd(MONTHS_PER_YEAR * result["total_cents"]),
    }
