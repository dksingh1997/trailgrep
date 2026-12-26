// "What will it cost?": a steady ingest priced by the server (GET /v1/usage/quote). No
// price is worked out in the browser: the page asks, so the figure here and the amount on
// the bill come from the same function. Used on Settings, Usage and in the connection
// wizard, which feeds it the GB a day its estimate found.

import { h, replace } from "../../lib/dom.js";
import { formatMoney, formatNumber, formatVolume } from "../../lib/format.js";
import { button, errorPanel, input, kvList, select } from "../../components/index.js";

export const BASIS = Object.freeze({
  hosted_price: { label: "Hosted list price", about: "What the hosted Startup plan would charge: a base fee for each calendar month plus one rate per GB ingested, the same for every index profile. A self-hosted deployment pays only its own cloud bill." },
  price_table: { label: "This workspace's price table", about: "Amounts use the price table saved in this workspace." },
  unpriced: { label: "Not priced", about: "No price table is in use, so there is no amount." },
});

export function basisInfo(basis) {
  return BASIS[basis] || { label: basis ? String(basis) : "Estimate", about: "" };
}

const PROFILE_OPTIONS = [
  { value: "full", label: "Full" },
  { value: "lean", label: "Lean" },
  { value: "compact", label: "Compact" },
  { value: "slim", label: "Slim" },
];
const KEEPERS = [
  { value: "false", label: "Your own bucket" },
  { value: "true", label: "The hosted service" },
];

// A small workspace ingests thousandths of a GB: two decimals would read 0.00, so such
// a figure is given in MB or KB.
export function gbText(value) {
  const n = Number(value) || 0;
  if (n > 0 && n < 0.005) return formatVolume(n);
  return formatNumber(n, n < 10 ? 2 : 1) + " GB";
}

// What the server answered, as a list. Every figure is printed as it came: the base fee
// and the amount for the GB are the server's two lines, and "A month" is its sum of them.
export function quoteResult(quote) {
  const q = quote || {};
  const currency = q.currency || "USD";
  const month = q.month || {};
  const year = q.year || {};
  const basis = basisInfo(q.basis);
  const given = (value) => value !== null && value !== undefined;
  const money = (value, decimals) => (given(value) ? formatMoney(value, currency, decimals === undefined ? 2 : decimals) : "Not priced");
  const base = typeof q.base_per_month === "number" && q.base_per_month > 0;
  const free = typeof q.free_gb_per_month === "number" && q.free_gb_per_month > 0;
  const baseText = q.base_per_month === undefined ? null : base ? money(q.base_per_month) : "None";
  const usageText = given(month.usage_amount) ? money(month.usage_amount) : null;
  const perGb = given(q.effective_rate_per_gb) ? money(q.effective_rate_per_gb, 4) : null;
  const items = [
    { key: "A month", value: money(month.amount) },
    { key: "A year", value: money(year.amount) },
    { key: "Base fee a month", value: baseText },
    { key: "For the GB a month", value: usageText },
    { key: "Ingested a month", value: gbText(month.gb) },
    { key: "Free each month", value: free ? gbText(q.free_gb_per_month) : null },
    { key: "Charged a month", value: month.billable_gb === undefined ? null : gbText(month.billable_gb) },
    { key: "Rate per GB", value: given(q.rate_per_gb) ? money(q.rate_per_gb, 3) : "Not set" },
    { key: "Year amount per GB", value: perGb },
    { key: "Priced by", value: basis.label },
  ];
  const once =
    "The base fee is charged once a month for the workspace, however many indexes it has.";
  return h(
    "div",
    { class: "quote-result", role: "status" },
    kvList(items.filter((item) => item.value !== null)),
    base ? h("p", { class: "muted small quote-base" }, once) : null,
    q.note ? h("p", { class: "muted small" }, q.note) : null,
    (q.assumptions || []).length ? h("ul", { class: "quote-assumptions muted small" }, q.assumptions.map((line) => h("li", null, line))) : null,
  );
}

// quoteCalculator(ctx, {gbPerDay, profile, profiles, retentionDays, hostedIndex, auto,
// compact}). `auto` asks at once when a GB a day is given. Returns the node; `.ask()`
// asks again.
//
// The list price has one rate for every index profile, so the calculator asks for a
// profile only when `profiles` is true: the workspace then has a price table of its own,
// which may price each profile. Without the field, a `profile` given by the caller (the
// profile of the index a connection writes to) is still sent, so such a table prices it.
export function quoteCalculator(ctx, opts) {
  const o = opts || {};
  const fields = {
    gb_per_day: input({ label: "GB of logs a day", name: "gb_per_day", type: "number", min: "0", value: o.gbPerDay === undefined || o.gbPerDay === null ? "" : String(o.gbPerDay), hint: "Raw size, before it is indexed." }),
    retention_days: input({ label: "Days kept", name: "retention_days", type: "number", min: "1", value: String(o.retentionDays || 30) }),
    hosted_index: select({ label: "Who keeps the index", name: "hosted_index", value: o.hostedIndex ? "true" : "false", options: KEEPERS }),
  };
  if (o.profiles) {
    const profile = { label: "Index profile", name: "profile", value: o.profile || "lean" };
    fields.profile = select(Object.assign(profile, { options: PROFILE_OPTIONS }));
  }
  const out = h("div", { class: "quote-out" });
  const go = button({ label: "Work it out", variant: o.compact ? "secondary" : "primary", type: "submit" });
  let seq = 0;

  async function ask() {
    const mine = ++seq;
    Object.keys(fields).forEach((name) => fields[name].setError(null));
    const query = {};
    if (!fields.profile && o.profile) query.profile = String(o.profile);
    Object.keys(fields).forEach((name) => {
      const value = String(fields[name].getValue()).trim();
      if (value !== "") query[name] = value;
    });
    go.setBusy(true);
    try {
      const quote = await ctx.api.getUsageQuote(query, { cancelKey: "usage-quote" });
      if (mine === seq) replace(out, quoteResult(quote));
    } catch (err) {
      if ((err && err.cancelled) || mine !== seq) return;
      const field = err && err.details && err.details.field;
      if (field && fields[field]) {
        fields[field].setError(err.message);
        replace(out);
      } else replace(out, errorPanel({ what: "Could not work out the cost", error: err, compact: true, onRetry: ask }));
    } finally {
      if (mine === seq) go.setBusy(false);
    }
  }

  const el = h(
    "form",
    {
      class: "quote" + (o.compact ? " is-compact" : ""),
      "aria-label": "What will it cost?",
      novalidate: "",
      onSubmit: (event) => {
        event.preventDefault();
        ask();
      },
    },
    h("div", { class: "quote-fields" }, fields.gb_per_day, fields.profile || null, fields.retention_days, fields.hosted_index),
    h("div", null, go),
    out,
  );
  el.ask = ask;
  el.fields = fields;
  if (o.auto && o.gbPerDay !== undefined && o.gbPerDay !== null && o.gbPerDay !== "") ask();
  return el;
}
