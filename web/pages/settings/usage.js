// Settings, Usage and cost: GB ingested per day and per index, what it costs and on what
// basis (the hosted list price, a base fee a month plus a rate per GB, or the
// workspace's own price table), this month so far with its base fee and any free
// allowance, a calculator the server answers, and (with settings:write) the price table
// itself. GET /v1/usage, GET /v1/usage/estimate, GET /v1/usage/quote,
// GET/PUT /v1/settings/pricing.

import { h, replace } from "../../lib/dom.js";
import { formatMoney, formatNumber, formatVolume } from "../../lib/format.js";
import { badge, button, chartFrame, emptyState, errorPanel, kvList, notice, segmented, stackedBars, statTile, table, toast } from "../../components/index.js";
import { PROFILES, profileInfo, rateFor } from "../connections/model.js";
import { loader, sectionTitle, settingsPage } from "./layout.js";
import { basisInfo, gbText, quoteCalculator } from "./quote.js";
import { budgetBlock } from "./budget.js";

const RANGES = { "30d": { label: "Last 30 days", days: 30 }, "7d": { label: "Last 7 days", days: 7 }, "90d": { label: "Last 90 days", days: 90 } };
const TIERS = [
  { id: "30d", label: "30 days", days: 30 },
  { id: "90d", label: "90 days", days: 90 },
  { id: "1y", label: "1 year", days: 365 },
];

// `version` is the version the price table was read at (0: none is stored, null: the
// read failed). It goes back with the save, which the server then stores only while
// nobody else has saved the table since.
function priceEditor(ctx, pricing, canWrite, done, version) {
  const inputs = {};
  const errorSlot = h("div", null);
  const grid = h(
    "table",
    { class: "settings-prices", "aria-label": "Price per GB ingested" },
    h("thead", null, h("tr", null, h("th", { scope: "col" }, "Profile"), TIERS.map((t) => h("th", { scope: "col" }, "Kept " + t.label)))),
    h(
      "tbody",
      null,
      PROFILES.map((p) =>
        h(
          "tr",
          null,
          h("th", { scope: "row" }, p.label),
          TIERS.map((t) => {
            const rate = rateFor(pricing, p.id, t.days);
            if (!canWrite) return h("td", { class: "num" }, rate === null ? "Not set" : formatMoney(rate, (pricing && pricing.currency) || "USD", 2));
            const box = h("input", { type: "number", class: "input is-mono", min: "0", step: "0.01", name: p.id + ":" + t.id, "aria-label": p.label + ", kept " + t.label + ", price per GB" });
            box.value = rate === null ? "" : String(rate);
            inputs[p.id + ":" + t.id] = box;
            return h("td", null, box);
          }),
        ),
      ),
    ),
  );
  const save = button({
    label: "Save prices",
    onClick: async () => {
      const rates = [];
      for (const key of Object.keys(inputs)) {
        const [profile, retention] = key.split(":");
        if (inputs[key].value !== "") rates.push({ profile, retention, rate_per_gb: String(inputs[key].value) });
      }
      save.setBusy(true);
      replace(errorSlot);
      // The editor sets rates. A base fee or a free allowance the table already has
      // (set through the API) is saved back as it was, not dropped.
      const value = { currency: (pricing && pricing.currency) || "USD", rates };
      for (const key of ["base_per_month", "free_gb_per_month"]) {
        if (pricing && pricing[key] !== undefined) value[key] = pricing[key];
      }
      try {
        await ctx.api.putSetting("pricing", typeof version === "number" ? { value, version } : { value });
        toast("Prices saved");
        done();
      } catch (err) {
        if (err && err.code === "version_conflict") {
          toast("Someone else changed the prices while this page was open, so nothing was saved. These are the prices as they are now. Make your change again if it is still wanted.", { kind: "error" });
          done();
        } else if (!(err && err.cancelled)) replace(errorSlot, errorPanel({ what: "Could not save the prices", error: err, compact: true }));
      } finally {
        save.setBusy(false);
      }
    },
  });
  return h("section", { class: "stack" }, sectionTitle("Price per GB ingested"), h("p", { class: "muted small" }, "Your own price table, for example for internal chargeback. Cost is GB ingested times the rate for the index's profile and retention. Nothing else is charged: not searches, users, rules or alerts."), h("div", { class: "settings-matrix-wrap" }, grid), errorSlot, canWrite ? h("div", null, save) : null);
}

const GB = 1e9;

// This month to date: the base fee of the month, the amount for the GB so far and, for a
// price table with a free allowance, how much of it is used. Every figure is the
// server's (GET /v1/usage/estimate); nothing is priced here.
function allowance(found) {
  if (found && found.error) return h("section", { class: "stack" }, sectionTitle("This month"), errorPanel({ what: "Could not load this month's estimate", error: found.error, compact: true }));
  const e = found && found.estimate;
  if (!e) return null;
  const currency = e.currency || "USD";
  const free = typeof e.free_bytes === "number" ? e.free_bytes : null;
  const used = e.free_bytes_used || 0;
  const billable = (e.lines || []).reduce((sum, line) => sum + (line.billable_bytes || 0), 0);
  const basis = basisInfo(e.basis);
  const meter = free ? h("progress", { class: "settings-allowance-bar", max: String(free), value: String(Math.min(used, free)), "aria-label": "Free allowance used this month" }) : null;
  const priced = e.priced !== false && e.total !== null && e.total !== undefined;
  const money = (value) => formatMoney(value, currency, 2);
  const base = priced && typeof e.base_amount === "number" && e.base_amount > 0;
  const allowed = free
    ? gbText(used / GB) + " of the " + gbText(free / GB) + " that are free each month are used." + (billable > 0 ? " " + gbText(billable / GB) + " are charged." : " Nothing is charged yet.")
    : null;
  // The base fee is the month's, whole, from its first day: said first, so an amount
  // on a day with little ingest is not a surprise.
  const fee = base
    ? "The base fee of the month is " + money(e.base_amount) + ", charged whole." +
      " The GB ingested so far add " + money(e.usage_amount || 0) + "."
    : null;
  const none = priced
    ? "This price table has no base fee and no free allowance."
    : "No price table is in use, so there is no amount.";
  const line = [fee, allowed].filter(Boolean).join(" ") || none;
  const rows = [
    { key: "Period", value: (e.start || "") + " to " + (e.end || "") },
    { key: "Ingested", value: gbText(e.gb_ingested) },
    free ? { key: "Free", value: gbText(used / GB) } : null,
    { key: "Charged", value: gbText(billable / GB) },
    base ? { key: "Base fee", value: money(e.base_amount) } : null,
    base ? { key: "For the GB", value: money(e.usage_amount || 0) } : null,
    { key: "Amount so far", value: priced ? money(e.total) : "Not priced" },
    { key: "Priced by", value: basis.label },
  ];
  return h(
    "section",
    { class: "stack settings-allowance" },
    sectionTitle("This month"),
    h("p", null, line),
    meter,
    kvList(rows.filter(Boolean)),
    e.complete === false ? notice("Some indexes have no rate, so the total leaves them out: " + (e.unpriced || []).join(", ") + ".", { tone: "warn" }) : null,
    e.rounding ? h("p", { class: "muted small" }, e.rounding) : null,
  );
}

// The cost of a period is the index lines plus the base fee of each calendar month the
// period touches. Said under the table, so the lines and the total can be checked.
function baseLine(totals, money) {
  if (!(typeof totals.base_amount === "number" && totals.base_amount > 0)) return null;
  const months = totals.base_months;
  const span = months === 1 ? "the calendar month" : "the " + months + " calendar months";
  return h(
    "p",
    { class: "muted small settings-base" },
    "The cost of this period is " + money(totals.usage_amount) + " for the GB plus " +
      money(totals.base_amount) + " of base fee, for " + span + " it touches.",
  );
}

// The rates the amounts were worked out with, as the server lists them.
function ratesInUse(usage) {
  const rates = usage.rates || [];
  if (!rates.length) return null;
  const kept = (r) => r.retention_tier || (r.retention_days ? r.retention_days + " days" : "Any");
  return h(
    "section",
    { class: "stack" },
    sectionTitle("Rates in use"),
    table({
      label: "Rates in use",
      rows: rates,
      virtual: false,
      columns: [
        { key: "profile", label: "Profile", render: (r) => (r.profile ? profileInfo(r.profile).label : "Any") },
        { key: "retention", label: "Kept", render: kept },
        { key: "rate_per_gb", label: "Rate per GB", align: "right", render: (r) => (r.rate_per_gb === null || r.rate_per_gb === undefined ? "Not set" : formatMoney(r.rate_per_gb, usage.currency || "USD", 2)) },
      ],
    }),
  );
}

// This page is where the price is worked out, and the price is per GB: sizes are in GB
// here, except one that would read "0.00 GB", which is given in MB or KB.
function pricedGb(gb) {
  return formatVolume(Number(gb) || 0);
}

export function render(ctx) {
  const canWrite = ctx.can("settings:write");
  const canPrices = ctx.can("settings:read");
  let state = ctx;
  let list = null;
  const wanted = (query) => (RANGES[query.range] ? query.range : "30d");
  let current = wanted(ctx.query);
  const range = () => current;
  let body = null;

  function draw([usage, setting, month]) {
    const pricing = setting && setting.value ? setting.value : null;
    const totals = usage.totals || {};
    const series = usage.series || [];
    const names = Array.from(new Set(series.flatMap((d) => Object.keys(d.by_index || {})))).sort();
    const priced = usage.basis !== "unpriced";
    const money = (n) => (n === null || n === undefined ? "Not priced" : formatMoney(n, usage.currency || "USD", 2));
    const empty = !series.some((d) => d.bytes_ingested);
    const basis = basisInfo(usage.basis);
    // A column for the free part only when the price table has a free allowance.
    const metered = (usage.by_index || []).some((r) => (r.free_bytes || 0) > 0);
    return h(
      "div",
      { class: "stack-lg" },
      priced ? h("p", { class: "settings-basis" }, badge(basis.label, { tone: "info" }), " ", usage.note || basis.about) : notice(usage.note || "No price table is set, so there is no amount.", { tone: "info" }),
      h("div", { class: "settings-tiles" }, statTile({ label: "Ingested", value: pricedGb(typeof totals.bytes_ingested === "number" ? totals.bytes_ingested / GB : totals.gb_ingested || 0), hint: RANGES[range()].label }), statTile({ label: "Events", value: formatNumber(totals.events || 0) }), statTile({ label: "Cost", value: money(totals.amount), hint: priced ? usage.formula || basis.label : "Set prices below to see an amount" }), statTile({ label: "Searches run", value: formatNumber(totals.queries || 0), hint: "Not charged" })),
      empty
        ? emptyState({ title: "Nothing was ingested in this period", body: "Usage shows here once a source delivers events.", action: { label: "Connect a source", href: state.href("/connections", { tab: "catalog" }) } })
        : chartFrame({
            title: "GB ingested per day, by index",
            chart: stackedBars({ categories: series.map((d) => String(d.day).slice(5, 10)), series: names.map((name) => ({ name, values: series.map((d) => ((d.by_index || {})[name] || 0) / 1e9) })), height: 200, valueFormat: (v) => pricedGb(v), yFormat: (v) => (v > 0 && v < 0.005 ? pricedGb(v) : formatNumber(v, v < 10 ? 2 : 0)), integer: false, label: "GB ingested per day, by index" }),
            tableData: { columns: ["Day"].concat(names), rows: series.map((d) => [String(d.day).slice(0, 10)].concat(names.map((name) => pricedGb(((d.by_index || {})[name] || 0) / 1e9)))) },
          }),
      h(
        "section",
        { class: "stack" },
        sectionTitle("By index"),
        (usage.by_index || []).length
          ? table({
              label: "Usage by index",
              rows: usage.by_index,
              virtual: false,
              columns: [
                { key: "index", label: "Index", mono: true },
                { key: "profile", label: "Profile", render: (r) => profileInfo(r.profile).label },
                { key: "retention_tier", label: "Kept", render: (r) => r.retention_tier || (r.retention_days ? r.retention_days + " days" : "For ever") },
                { key: "gb", label: "Ingested", align: "right", render: (r) => pricedGb(typeof r.bytes_ingested === "number" ? r.bytes_ingested / GB : r.gb || 0) },
              ]
                .concat(
                  metered
                    ? [
                        { key: "free_bytes", label: "Free", align: "right", render: (r) => gbText((r.free_bytes || 0) / GB) },
                        { key: "billable_bytes", label: "Charged", align: "right", render: (r) => gbText((r.billable_bytes || 0) / GB) },
                      ]
                    : [],
                )
                .concat([
                { key: "rate_per_gb", label: "Rate per GB", align: "right", render: (r) => (r.rate_per_gb === null || r.rate_per_gb === undefined ? "Not set" : formatMoney(r.rate_per_gb, usage.currency || "USD", 2)) },
                { key: "amount", label: "Cost", align: "right", render: (r) => money(r.amount) },
              ]),
            })
          : h("p", { class: "muted" }, "No index received events in this period."),
        baseLine(totals, money),
      ),
      allowance(month),
      // Its own block with its own read: a server without the route, or a failed read,
      // costs this block only.
      typeof state.api.getUsageBudget === "function" ? budgetBlock(state, { canWrite }) : null,
      usage.basis === "hosted_price" ? ratesInUse(usage) : null,
      h("section", { class: "stack" }, sectionTitle("What will it cost?"), h("p", { class: "muted small" }, "A steady ingest, priced by the server with the function that prices real usage."), quoteCalculator(state, { profiles: usage.basis === "price_table" })),
      canPrices ? priceEditor(state, pricing, canWrite, () => list.reload(), setting && typeof setting.version === "number" ? setting.version : null) : null,
      (usage.not_metered || []).length ? h("p", { class: "muted small" }, "Not metered: " + usage.not_metered.join(", ") + ".") : null,
    );
  }

  const el = settingsPage(ctx, "usage", {}, () => {
    list = loader({
      what: "Could not load usage",
      noun: "usage and cost",
      load: () => {
        const end = new Date();
        const start = new Date(end.getTime() - RANGES[range()].days * 86400000);
        // No price table is version 0 of it; any other failed read gives no version.
        const quiet = (p) => p.then((v) => v, (err) => (err && (err.status === 404 || err.code === "not_found") ? { version: 0 } : null));
        // The month's estimate is its own block: when it fails, the block says why and the
        // rest of the page still shows.
        const month = typeof state.api.getUsageEstimate === "function" ? state.api.getUsageEstimate().then((estimate) => ({ estimate }), (error) => (error && error.cancelled ? null : { error })) : Promise.resolve(null);
        return Promise.all([state.api.getUsage({ start: start.toISOString(), end: end.toISOString(), by: "day" }), canPrices ? quiet(state.api.getSetting("pricing")) : Promise.resolve(null), month]);
      },
      draw,
    });
    const pick = segmented({ label: "Period", value: range(), options: Object.keys(RANGES).map((id) => ({ value: id, label: RANGES[id].label })), onChange: (value) => ((current = value), state.setQuery({ range: value === "30d" ? null : value }), list.reload()) });
    body = h("div", { class: "stack" }, pick, list);
    body.follow = (next) => {
      state = next;
      if (wanted(next.query) === current) return;
      current = wanted(next.query);
      pick.setValue(current);
      list.reload();
    };
    return body;
  });
  return {
    el,
    update(next) {
      if (body) body.follow(next);
    },
    destroy() {},
  };
}
