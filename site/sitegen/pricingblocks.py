"""The pricing blocks of the marketing pages: plan cards, the price tables, the examples,
the calculator, the cost summary and prices written in a sentence.

Every number comes from `site/pages/data/pricing.yaml`. Amounts are worked out by
`sitegen/pricing.py`. The cost figures in that file are copied from
`bench/results/costmodel.json`; the build does not read the result file, a test compares
the two.
"""

import json
import math
from typing import Any, Callable, Dict, List, Optional

from . import pricing
from .layout import esc

TIER_KEYS = ((30, "30d"), (90, "90d"), (365, "1y"))


def slider_position(gb_per_day: float) -> int:
    """Where the logarithmic slider sits for a volume; `gbToSlider` in pricing.js. The
    slider only chooses a volume. It takes no part in the bill."""
    if gb_per_day <= 1:
        return 0
    return min(1000, int(math.floor(250 * math.log10(gb_per_day) + 0.5)))


class PricingBlocks(object):
    """`owner` is the Components object: it loads data files, collects errors and fills
    `{{ price ... }}` placeholders inside data text."""

    def __init__(self, owner: Any) -> None:
        self.owner = owner
        self._table = None  # type: Optional[pricing.Table]

    def components(self) -> Dict[str, Callable[[str, str], str]]:
        return {
            "price": self.inline,
            "pricing_plans": self.plans,
            "pricing_rates": self.rates,
            "pricing_kept": self.kept,
            "pricing_examples": self.examples,
            "pricing_small": self.small,
            "pricing_calculator": self.calculator,
            "pricing_costs": self.costs,
        }

    def data(self) -> Dict[str, Any]:
        return self.owner.data("pricing")

    def table(self) -> pricing.Table:
        if self._table is None:
            try:
                self._table = pricing.Table(self.data())
            except pricing.PriceError as exc:
                self.owner.errors.append("data/pricing.yaml: %s" % exc)
                self._table = pricing.Table({"base_per_month": "0", "rate": "0",
                                             "retention_rate": "0"})
        return self._table

    def _example(self, gb_per_day: Any) -> Dict[str, Any]:
        for row in (self.data().get("examples") or {}).get("rows") or []:
            if str(row.get("gb_per_day")) == str(gb_per_day):
                return row
        raise pricing.PriceError("no example for %s GB a day" % gb_per_day)

    # -- a price inside a sentence ---------------------------------------------------------

    def value(self, argument: str) -> str:
        """`base`, `rate`, `retention_rate`, `kept 365`, `month 250`, `month_usage 250`,
        `year 250`, `year_kept 250 365`, `competitor 250`, `fixed`, `not_covered`."""
        table = self.table()
        words = argument.split()
        kind, rest = (words[0] if words else ""), words[1:]
        if kind == "base" and not rest:
            return pricing.usd_short(table.base_cents)
        if kind == "rate" and not rest:
            return pricing.rate_usd(table.rate)
        if kind == "retention_rate" and not rest:
            return pricing.rate_usd(table.retention_rate, 3)
        if kind == "kept" and len(rest) == 1:
            return pricing.rate_usd(table.rate_per_gb(pricing.KEPT_OURS, int(rest[0])))
        if kind == "month" and len(rest) == 1:
            return pricing.usd(pricing.month_cents(table, rest[0]))
        if kind == "month_usage" and len(rest) == 1:
            return pricing.usd(pricing.month_usage_cents(table, rest[0]))
        if kind == "year" and len(rest) == 1:
            return pricing.usd(pricing.year_cents(table, rest[0]))
        if kind == "year_kept" and len(rest) == 2:
            return pricing.usd(pricing.year_cents(table, rest[0], pricing.KEPT_OURS,
                                                  int(rest[1])))
        if kind == "competitor" and len(rest) == 1:
            return pricing.dollars(self._example(rest[0]).get("competitor_usd"))
        if kind in ("fixed", "not_covered") and not rest:
            costs = self.data().get("costs") or {}
            name = "fixed_monthly" if kind == "fixed" else "not_covered"
            return pricing.usd(pricing.parse_decimal(costs.get(name), 2))
        raise pricing.PriceError("cannot read {{ price %s }}" % argument)

    def inline(self, argument: str, current: str) -> str:
        try:
            return esc(self.value(argument))
        except (pricing.PriceError, ValueError, TypeError) as exc:
            self.owner.errors.append("price: %s" % exc)
            return ""

    # -- plans -----------------------------------------------------------------------------

    def plans(self, argument: str, current: str) -> str:
        ctx = self.owner.ctx
        cards = []  # type: List[str]
        for plan in self.data().get("plans") or []:
            if not isinstance(plan, dict):
                continue
            features = "".join("<li>%s</li>" % self.owner.fill(item, current)
                               for item in plan.get("features", []))
            status = plan.get("status", "")
            badge = ""
            if status:
                badge = '<p class="plan-status plan-status-%s">%s</p>' % (
                    esc("planned" if "planned" in status.lower() else "available"), esc(status))
            label = plan.get("price_label", "")
            if plan.get("price_value"):
                label = self.value(str(plan["price_value"]))
            cta = plan.get("cta") or {}
            button = ""
            if cta:
                button = '<a class="btn %s" href="%s">%s</a>' % (
                    "btn-primary" if plan.get("featured") else "btn-secondary",
                    esc(ctx.href(str(cta.get("target", "")), current)), esc(cta.get("label", "")))
            cards.append(
                '<li class="plan%s" data-plan="%s"><h3 class="plan-name">%s</h3>%s'
                '<p class="plan-price"><span class="plan-amount">%s</span> '
                '<span class="plan-unit">%s</span></p><p class="plan-summary">%s</p>'
                '<ul class="plan-features">%s</ul>%s</li>' % (
                    " plan-featured" if plan.get("featured") else "", esc(plan.get("id", "")),
                    esc(plan.get("name", "")), badge, esc(label),
                    self.owner.fill(plan.get("unit_label", ""), current),
                    self.owner.fill(plan.get("summary", ""), current), features, button))
        return '<ul class="plan-grid">%s</ul>' % "\n".join(cards)

    # -- the list price ----------------------------------------------------------------------

    def _tiers(self) -> List[Dict[str, Any]]:
        return [tier for tier in self.data().get("retention_tiers") or []
                if isinstance(tier, dict)]

    def rates(self, argument: str, current: str) -> str:
        table = self.table()
        items = [
            ("base", "Base fee, for each calendar month of a workspace",
             pricing.usd_short(table.base_cents)),
            ("rate", "Per GB ingested, index in your bucket", pricing.rate_usd(table.rate)),
            ("retention", "Index kept by us: add per GB for each month of retention",
             pricing.rate_usd(table.retention_rate, 3)),
        ]
        rows = "".join(
            '<tr data-item="%s"><th scope="row">%s</th><td class="ta-right num">%s</td></tr>'
            % (esc(key), esc(name), esc(amount)) for key, name, amount in items)
        return (
            '<div class="table-wrap" role="region" aria-label="List price of the Startup plan" '
            'tabindex="0"><table class="data-table rate-table" id="rate-table"><caption>List '
            'price of the Startup plan, in US dollars</caption><thead><tr><th scope="col">Item'
            '</th><th scope="col" class="ta-right">Price</th></tr></thead><tbody>%s</tbody>'
            '</table></div>' % rows)

    def kept(self, argument: str, current: str) -> str:
        table = self.table()
        tiers = self._tiers()
        head = "".join('<th scope="col" class="ta-right">%s</th>' % esc(tier.get("label", ""))
                       for tier in tiers)
        cells = "".join(
            '<td class="ta-right num" data-days="%d">%s</td>' % (
                int(tier.get("days") or 0), esc(pricing.rate_usd(
                    table.rate_per_gb(pricing.KEPT_OURS, int(tier.get("days") or 0)))))
            for tier in tiers)
        return (
            '<div class="table-wrap" role="region" aria-label="Price per GB when we keep the '
            'index" tabindex="0"><table class="data-table rate-table" id="kept-table"><caption>'
            'Per GB ingested when we keep the index, by retention</caption><thead><tr>'
            '<th scope="col">Index kept by us for</th>%s</tr></thead><tbody><tr>'
            '<th scope="row">Per GB ingested</th>%s</tr></tbody></table></div>' % (head, cells))

    # -- examples --------------------------------------------------------------------------

    def examples(self, argument: str, current: str) -> str:
        table = self.table()
        source = self.data().get("examples") or {}
        competitor = (self.data().get("competitor") or {}).get("name", "Competitor")
        days = int(source.get("kept_retention_days") or 365)
        rows = []  # type: List[str]
        for row in source.get("rows") or []:
            volume = row.get("gb_per_day")
            cells = "".join(
                '<td class="ta-right num" data-amount="%s">%s</td>' % (key, esc(pricing.usd(cents)))
                for key, cents in (
                    ("month", pricing.month_cents(table, volume)),
                    ("year", pricing.year_cents(table, volume)),
                    ("year-kept", pricing.year_cents(table, volume, pricing.KEPT_OURS, days))))
            rows.append(
                '<tr data-gb="%s"><th scope="row"><span class="num">%s</span> GB a day</th>%s'
                '<td class="ta-right" data-competitor><span class="num">%s</span> '
                '<span class="muted">%s</span></td></tr>' % (
                    esc(volume), esc(pricing.whole(int(volume))), cells,
                    esc(pricing.dollars(row.get("competitor_usd"))),
                    esc(row.get("competitor_plan", ""))))
        return (
            '<div class="table-wrap" role="region" aria-label="A year at the list price" '
            'tabindex="0"><table class="data-table" id="example-table"><caption>The Startup '
            'list price: one index, %d days a year in %d equal months, the base fee included'
            '</caption><thead><tr><th scope="col">Daily volume</th>'
            '<th scope="col" class="ta-right">A month, index in your bucket</th>'
            '<th scope="col" class="ta-right">A year, index in your bucket</th>'
            '<th scope="col" class="ta-right">A year, index kept by us for %s</th>'
            '<th scope="col" class="ta-right">%s\'s published example, a year</th></tr></thead>'
            '<tbody>%s</tbody></table></div>' % (
                pricing.DAYS_PER_YEAR, pricing.MONTHS_PER_YEAR,
                esc(pricing.retention_label(days).replace("1 year", "a year")),
                esc(competitor), "".join(rows)))

    def small(self, argument: str, current: str) -> str:
        """The bill at the volumes of a small team, where the base fee is most of it."""
        table = self.table()
        rows = []  # type: List[str]
        for volume in (self.data().get("examples") or {}).get("small") or []:
            usage = pricing.month_usage_cents(table, volume)
            cells = [pricing.gb(pricing.month_bytes(volume)), pricing.usd(usage),
                     pricing.usd(table.base_cents), pricing.usd(table.base_cents + usage),
                     pricing.usd(pricing.year_cents(table, volume))]
            rows.append('<tr data-gb="%s"><th scope="row"><span class="num">%s</span> GB a day'
                        '</th>%s</tr>' % (esc(volume), esc(pricing.whole(int(volume))), "".join(
                            '<td class="ta-right num">%s</td>' % esc(cell) for cell in cells)))
        return (
            '<div class="table-wrap" role="region" aria-label="The bill of a small team" '
            'tabindex="0"><table class="data-table" id="small-table"><caption>The Startup list '
            'price at small volumes, index in your bucket</caption><thead><tr>'
            '<th scope="col">Daily volume</th><th scope="col" class="ta-right">GB in a month</th>'
            '<th scope="col" class="ta-right">For the GB</th>'
            '<th scope="col" class="ta-right">Base fee</th>'
            '<th scope="col" class="ta-right">A month</th>'
            '<th scope="col" class="ta-right">A year</th></tr></thead><tbody>%s</tbody></table>'
            '</div>' % "\n".join(rows))

    # -- calculator ------------------------------------------------------------------------

    def calculator(self, argument: str, current: str) -> str:
        table = self.table()
        defaults = self.data().get("calculator") or {}
        volume = str(defaults.get("gb_per_day", "250"))
        days = int(defaults.get("retention_days") or 365)
        work = pricing.working(table, volume) or {}

        def out(key: str) -> str:
            return '<span data-out="%s">%s</span>' % (key, esc(work.get(key, "")))

        choices = []  # type: List[str]
        for choice in defaults.get("retention_choices") or [30, 90, 365]:
            choices.append('<option value="%d"%s>%s</option>' % (
                int(choice), " selected" if int(choice) == days else "",
                esc(pricing.retention_label(int(choice)))))
        steps = [
            ("GB in the month", "%s GB a day × %d ÷ %d" % (out("per_day"), pricing.DAYS_PER_YEAR,
                                                            pricing.MONTHS_PER_YEAR),
             "%s GB" % out("ingested_gb"), "%s bytes" % out("ingested_bytes")),
            ("Rate", out("rate_note"), "%s per GB" % out("rate"), ""),
            ("Amount for the GB",
             "%s bytes × %s ÷ %s, rounded to cents, half away from zero" % (
                 out("ingested_bytes"), out("rate"), esc(pricing.whole(pricing.BYTES_PER_GB))),
             out("usage"), ""),
            ("Base fee", "charged for each calendar month, also a month with no ingest",
             out("base"), ""),
            ("Amount for the month", "%s + %s" % (out("usage"), out("base")), out("month"), ""),
            ("Amount for a year", "%d months × %s" % (pricing.MONTHS_PER_YEAR, out("month")),
             out("year"), ""),
        ]
        rows = "".join(
            '<tr><th scope="row">%s</th><td>%s</td><td class="ta-right"><span class="num">%s'
            '</span>%s</td></tr>' % (
                esc(name), how, result,
                ' <span class="calc-bytes num">%s</span>' % exact if exact else "")
            for name, how, result, exact in steps)
        config = json.dumps(table.config(), separators=(",", ":"), sort_keys=True)
        return (
            '<form class="calculator" id="pricing-calculator" data-config="%s" novalidate>\n'
            '<div class="calc-input">\n'
            '<div class="calc-field"><label for="calc-volume">Daily ingest volume, in GB</label>\n'
            '<div class="calc-row"><input id="calc-volume" name="volume" type="number" '
            'inputmode="decimal" min="0" step="any" value="%s">'
            '<span class="calc-unit">GB a day</span></div>\n'
            '<label class="visually-hidden" for="calc-range">Daily ingest volume slider</label>\n'
            '<input id="calc-range" name="range" type="range" min="0" max="1000" step="1" value="%d">\n'
            '<p class="calc-help">The slider runs from 1 GB to 10 TB a day. Type a number for '
            'anything else.</p></div>\n'
            '<fieldset class="calc-field"><legend>Where the index is kept</legend>\n'
            '<label class="calc-choice"><input type="radio" name="kept" value="bucket" checked> '
            'In your own bucket</label>\n'
            '<label class="calc-choice"><input type="radio" name="kept" value="ours"> '
            'Kept by us</label></fieldset>\n'
            '<div class="calc-field"><label for="calc-retention">How long we keep it</label>\n'
            '<select id="calc-retention" name="retention" disabled aria-describedby="calc-retention-help">'
            '%s</select>\n<p class="calc-help" id="calc-retention-help">Retention changes the '
            'price only when we keep the index.</p></div>\n'
            '</div>\n<div class="calc-output">\n'
            '<dl class="calc-results" aria-live="polite">'
            '<div class="calc-result"><dt>A month</dt><dd><output class="calc-amount num" '
            'data-out="month" for="calc-volume calc-retention">%s</output> '
            '<span class="calc-note">the base fee included</span></dd></div>'
            '<div class="calc-result"><dt>A year</dt><dd><output class="calc-amount num" '
            'data-out="year" for="calc-volume calc-retention">%s</output> '
            '<span class="calc-note">%d equal months</span></dd></div></dl>\n'
            '<div class="table-wrap" role="region" aria-label="The working, for one month" '
            'tabindex="0"><table class="data-table calc-working"><caption>The working, for one '
            'month</caption><thead><tr><th scope="col">Step</th><th scope="col">How</th>'
            '<th scope="col" class="ta-right">Result</th></tr></thead><tbody>%s</tbody></table>'
            '</div>\n</div>\n'
            '<noscript><p class="muted">The calculator needs JavaScript. Without it, this is the '
            'bill for %s GB a day with the index in your bucket.</p></noscript>\n'
            '</form>' % (
                esc(config), esc(volume), slider_position(float(volume)),
                "".join(choices), esc(work.get("month", "")), esc(work.get("year", "")),
                pricing.MONTHS_PER_YEAR, rows, esc(volume)))

    # -- what it costs us ------------------------------------------------------------------

    @staticmethod
    def _cost(value: Any) -> str:
        """`"0.02866"` as `$0.02866`: every digit the model gives."""
        return pricing.rate_usd(pricing.parse_decimal(value, pricing.RATE_PLACES), 5)

    @staticmethod
    def _percent(value: Any) -> str:
        """A margin of the model, `"0.71"` or `"-0.02"`, as `71%` or `-2%`."""
        text = str(value).strip()
        sign = "-" if text.startswith("-") else ""
        return "%s%d%%" % (sign, pricing.parse_decimal(text.lstrip("-"), 2))

    def costs(self, argument: str, current: str) -> str:
        """What a GB costs us on the built-in engine and what the list price leaves, with
        what is measured and what is assumed kept apart."""
        table = self.table()
        costs = self.data().get("costs") or {}
        sets = [item for item in costs.get("datasets") or [] if isinstance(item, dict)]
        try:
            return self._costs(table, costs, sets)
        except (pricing.PriceError, KeyError, TypeError, ValueError) as exc:
            self.owner.errors.append("data/pricing.yaml, costs: %s" % exc)
            return ""

    def _costs(self, table: pricing.Table, costs: Dict[str, Any],
               sets: List[Dict[str, Any]]) -> str:
        tiers = self._tiers()
        head = "".join(
            '<th scope="col" class="ta-right">Margin, kept %s at %s</th>' % (
                esc(tier.get("label", "")), esc(pricing.rate_usd(
                    table.rate_per_gb(pricing.KEPT_OURS, int(tier.get("days") or 0)))))
            for tier in tiers)
        rows = []  # type: List[str]
        even = []  # type: List[str]
        for item in sets:
            margin = item["margin"]
            # A line break between the cells keeps each figure whole in the text of the page.
            kept = "\n".join('<td class="ta-right num">%s</td>' % esc(self._percent(margin[key]))
                             for days, key in TIER_KEYS
                             if any(int(tier.get("days") or 0) == days for tier in tiers))
            rows.append(
                '<tr data-source="%s"><th scope="row"><code>%s</code> <span class="muted">%s'
                '</span></th>\n<td class="ta-right num">%s</td>\n<td class="ta-right num">%s</td>\n'
                '<td class="ta-right num">%s</td>\n<td class="ta-right num">%s</td>\n%s</tr>' % (
                    esc(item["source_type"]), esc(item["source_type"]), esc(item["name"]),
                    esc(pricing.whole(int(item["bytes_per_event"]))),
                    esc(self._cost(item["own_bucket"])), esc(self._cost(item["kept"]["1y"])),
                    esc(self._percent(margin["own_bucket"])), kept))
            month = item.get("break_even_gb_per_month")
            even.append('<tr data-source="%s"><th scope="row"><code>%s</code></th>\n'
                        '<td class="ta-right num">%s</td></tr>' % (
                            esc(item["source_type"]), esc(item["source_type"]),
                            "never: a GB costs more than its price" if month is None
                            else esc(pricing.whole(int(month)))))
        fixed = pricing.usd(pricing.parse_decimal(costs.get("fixed_monthly"), 2))
        missing = pricing.usd(pricing.parse_decimal(costs.get("not_covered"), 2))
        notes = self._small_events(table, sets) + self._self_hosted(sets, fixed)
        measured = "\n".join("<li>%s</li>" % esc(item)
                             for item in costs.get("measured_parts") or [])
        assumed = "\n".join("<li>%s</li>" % esc(item) for item in costs.get("assumed") or [])
        return (
            '<div class="table-wrap" role="region" aria-label="What a GB costs us" tabindex="0">'
            '<table class="data-table" id="cost-table"><caption>What a GB ingested costs us on '
            '%s, and the gross margin the list price leaves over it</caption><thead><tr>'
            '<th scope="col">Source type and data set</th>'
            '<th scope="col" class="ta-right">Bytes per event</th>'
            '<th scope="col" class="ta-right">Our cost per GB, index in your bucket</th>'
            '<th scope="col" class="ta-right">Our cost per GB, index kept by us for a year</th>'
            '<th scope="col" class="ta-right">Margin, index in your bucket at %s</th>%s</tr>'
            '</thead><tbody>%s</tbody></table></div>\n'
            '<div class="split floor-notes"><div><h3>Measured</h3>\n<p>On %s, on %s, with %s, '
            'on four public data sets:</p>\n<ul>%s</ul>\n<p>Cloud prices are %s.</p></div>\n'
            '<div><h3>Assumed, not measured</h3>\n<ul>%s</ul>\n'
            '<p>Not included: %s. %s</p></div></div>\n%s'
            '<h3>What the base fee covers</h3>\n'
            '<p>One small dedicated deployment has a fixed cost of %s a month before any GB. '
            'The base fee is %s, so %s of it is not covered: the Startup plan works only on '
            'infrastructure shared between workspaces. The base fees of %d workspaces add up to '
            'that fixed cost; whether one such deployment can serve that many is not measured. '
            'A dedicated deployment pays for itself at the list price from this many GB a '
            'month:</p>\n'
            '<div class="table-wrap" role="region" aria-label="Where a dedicated deployment pays '
            'for itself" tabindex="0"><table class="data-table" id="even-table"><caption>GB '
            'ingested a month from which a dedicated deployment pays for itself, index in your '
            'bucket</caption><thead><tr><th scope="col">Source type</th>'
            '<th scope="col" class="ta-right">GB a month</th></tr></thead><tbody>%s</tbody>'
            '</table></div>' % (
                esc(costs.get("engine", "")), esc(pricing.rate_usd(table.rate)), head,
                "\n".join(rows), esc(costs.get("machine", "")), esc(costs.get("measured", "")),
                esc(costs.get("engine", "")), measured, esc(costs.get("cloud_prices", "")),
                assumed, esc(costs.get("not_included", "")), esc(costs.get("not_done", "")),
                notes, esc(fixed), esc(pricing.usd(table.base_cents)), esc(missing),
                int(costs.get("workspaces_to_cover_fixed") or 0), "\n".join(even)))

    def _small_events(self, table: pricing.Table, sets: List[Dict[str, Any]]) -> str:
        """The data set the list price leaves least on, said in words when a GB of it
        costs us as much as its price or more."""
        if not sets:
            return ""

        def cost(item: Dict[str, Any]) -> int:
            return pricing.parse_decimal(item["own_bucket"], pricing.RATE_PLACES)

        worst = max(sets, key=cost)
        best = min(sets, key=cost)
        if cost(worst) < table.rate:
            return ""
        times = pricing.round_div(int(best["bytes_per_event"]), int(worst["bytes_per_event"]))
        return (
            '<h3>Where the rate leaves nothing</h3>\n'
            '<p>Data made of very small events. A <code>%s</code> event is %s bytes against %s '
            'for <code>%s</code>, so a GB of it holds about %d times as many events, and the '
            'cost of ingest is for each event. A GB of it costs us %s with the index in your '
            'bucket, %s the %s it is charged. This is what limits how low the rate per GB can '
            'go.</p>\n' % (
                esc(worst["source_type"]), esc(pricing.whole(int(worst["bytes_per_event"]))),
                esc(pricing.whole(int(best["bytes_per_event"]))), esc(best["source_type"]),
                times, esc(self._cost(worst["own_bucket"])),
                "more than" if cost(worst) > table.rate else "as much as",
                esc(pricing.rate_usd(table.rate))))

    def _self_hosted(self, sets: List[Dict[str, Any]], fixed: str) -> str:
        """What self-hosting costs: the same parts on the customer's own cloud bill."""
        if not sets:
            return ""

        def kept(item: Dict[str, Any], key: str) -> int:
            return pricing.parse_decimal(item["kept"][key], pricing.RATE_PLACES)

        low = min(sets, key=lambda item: kept(item, "30d"))
        high = max(sets, key=lambda item: kept(item, "1y"))
        return (
            '<h3>What self-hosting costs you</h3>\n'
            '<p>The same parts, on your own cloud bill instead of ours: compute, requests to '
            'the bucket and the storage of the index. On the measured data sets that is from '
            '%s for each GB ingested (<code>%s</code>, index kept 30 days) to %s '
            '(<code>%s</code>, index kept a year), and the fixed instances of your deployment '
            'on top, %s a month for the small one of the model. With the index kept by us on '
            'the hosted service, the same amounts are our cost.</p>\n' % (
                esc(self._cost(low["kept"]["30d"])), esc(low["source_type"]),
                esc(self._cost(high["kept"]["1y"])), esc(high["source_type"]), esc(fixed)))
