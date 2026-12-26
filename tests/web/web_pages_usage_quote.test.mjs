// Settings, Usage: the basis of the amount, this month's base fee and any free allowance,
// the rates in use and the "What will it cost?" calculator, which only prints what the
// server answered. Over fixtures captured from the server, then against the real server.

import test from "node:test";
import assert from "node:assert/strict";
import { join } from "node:path";
import { installDom, textOf, tick, findByText, fire, type } from "./fakedom.mjs";
import { WEB, a11yProblems, fixture } from "./helpers.mjs";
import { mount } from "./payloads/alerts/pagekit.mjs";
import { boot } from "./appkit.mjs";

const { document } = installDom();
const page = await import(join(WEB, "pages", "settings", "usage.js"));
const quote = await import(join(WEB, "pages", "settings", "quote.js"));
const { errorFromResponse } = await import(join(WEB, "lib", "api.js"));

const USAGE = fixture("GET_v1_usage.json");
const ESTIMATE = fixture("GET_v1_usage_estimate.json");
const QUOTE = fixture("GET_v1_usage_quote.json");
const sectionOf = (el, title) => el.querySelectorAll("section").find((s) => textOf(s.querySelector("h2")) === title) || null;

async function open(api, options) {
  const calls = [];
  const base = {
    getUsage: async () => USAGE,
    getUsageEstimate: async () => ESTIMATE,
    getSetting: () => Promise.reject(errorFromResponse(404, { error: { code: "not_found", message: "No such setting." } }, "GET", "/v1/settings/pricing")),
    getUsageQuote: async (query) => (calls.push(query), QUOTE),
  };
  const out = await mount(document, page, Object.assign({ path: "/settings/usage" }, options || {}, { api: Object.assign(base, api || {}) }));
  await tick(8);
  out.quotes = calls;
  return out;
}

test("usage says what the amount is based on and shows the base fee of the month", async () => {
  const t = await open();
  assert.equal(USAGE.basis, "hosted_price");
  const basis = t.el.querySelector(".settings-basis");
  assert.ok(textOf(basis).includes("Hosted list price"));
  assert.ok(textOf(basis).includes(USAGE.note), "the server's own words");
  // The list price: 20 USD for each calendar month, and no free allowance.
  assert.equal(ESTIMATE.base_amount, 20);
  assert.equal(ESTIMATE.free_bytes, 0);
  assert.equal(ESTIMATE.total, ESTIMATE.base_amount + ESTIMATE.usage_amount);
  const month = sectionOf(t.el, "This month");
  assert.ok(
    textOf(month).includes("The base fee of the month is $20.00, charged whole."),
    textOf(month));
  assert.ok(textOf(month).includes("The GB ingested so far add $0.00."));
  assert.match(
    textOf(month),
    /Base fee\s*\$20\.00\s*For the GB\s*\$0\.00\s*Amount so far\s*\$20\.00/);
  assert.ok(
    !textOf(month.querySelector("p")).includes("free"),
    "nothing is said about an allowance there is not");
  assert.ok(!textOf(month.querySelector("dl")).includes("Free"));
  assert.ok(textOf(month).includes(ESTIMATE.rounding));
  assert.equal(month.querySelector("progress"), null, "no allowance, no bar");
  assert.deepEqual(
    t.el.querySelectorAll('table[aria-label="Usage by index"] thead th')
    .map((th) => textOf(th)),
    ["Index", "Profile", "Kept", "Ingested", "Rate per GB", "Cost"]);
  // The period touches two calendar months, so its cost holds two base fees.
  assert.equal(USAGE.totals.base_months, 2);
  assert.equal(
    textOf(t.el.querySelector(".settings-base")),
    "The cost of this period is $0.00 for the GB plus $40.00 of base fee, "
      + "for the 2 calendar months it touches.");
  const rates = t.el.querySelectorAll('table[aria-label="Rates in use"] tbody tr');
  assert.equal(rates.length, USAGE.rates.length);
  assert.ok(textOf(rates[0]).includes("Full") && textOf(rates[0]).includes("Any") && textOf(rates[0]).includes("$0.10"), textOf(rates[0]));
  // One rate whatever the profile.
  assert.deepEqual(Array.from(new Set(USAGE.rates.map((rate) => rate.rate_per_gb))), [0.1]);
  assert.deepEqual(a11yProblems(document), []);
});

test("a price table with a free allowance shows how much of it is used", async () => {
  // A table of the workspace's own: 100 GB free each month, no base fee.
  const free = 100e9;
  const lines = ESTIMATE.lines.map((line) =>
    Object.assign({}, line,
    { free_bytes: line.bytes_ingested, billable_bytes: 0, amount: 0 }));
  const estimate = Object.assign({}, ESTIMATE, {
    basis: "price_table", lines, free_bytes: free,
    free_bytes_used: ESTIMATE.bytes_ingested, free_gb_per_month: 100,
    base_per_month: 0, base_months: 1, base_amount: 0,
    usage_amount: 0, total: 0 });
  const byIndex = USAGE.by_index.map((row) =>
    Object.assign({}, row,
    { free_bytes: row.bytes_ingested, billable_bytes: 0 }));
  const usage = Object.assign({}, USAGE, {
    basis: "price_table", by_index: byIndex,
    totals: Object.assign({}, USAGE.totals,
    { base_amount: 0, base_months: 2, usage_amount: 0, amount: 0 }) });
  const t = await open({ getUsage: async () => usage, getUsageEstimate: async () => estimate });
  const month = sectionOf(t.el, "This month");
  assert.ok(textOf(month).includes("of the 100.0 GB that are free each month are used"), textOf(month));
  assert.ok(textOf(month).includes("Nothing is charged yet."));
  assert.ok(
    !textOf(month.querySelector("p")).includes("base fee"),
    "a table without a base fee says nothing of one");
  assert.ok(!textOf(month.querySelector("dl")).includes("Base fee"));
  const bar = month.querySelector("progress");
  assert.equal(bar.getAttribute("max"), String(free));
  assert.equal(String(bar.value), String(ESTIMATE.bytes_ingested));
  assert.deepEqual(t.el.querySelectorAll('table[aria-label="Usage by index"] thead th').map((th) => textOf(th)), ["Index", "Profile", "Kept", "Ingested", "Free", "Charged", "Rate per GB", "Cost"]);
  assert.equal(t.el.querySelector(".settings-base"), null);
  assert.deepEqual(a11yProblems(document), []);
});

test("a month whose estimate cannot be read says why and keeps the rest of the page", async () => {
  const t = await open({ getUsageEstimate: () => Promise.reject(errorFromResponse(503, { error: { code: "service_unavailable", message: "The usage index is being rebuilt." } }, "GET", "/v1/usage/estimate")) });
  const month = sectionOf(t.el, "This month");
  assert.ok(textOf(month).includes("Could not load this month's estimate"));
  assert.ok(textOf(month).includes("The usage index is being rebuilt."));
  assert.ok(t.el.querySelector('table[aria-label="Usage by index"]'));
  assert.deepEqual(a11yProblems(document), []);
});

test("the calculator sends its inputs and prints the server's figures, not its own", async () => {
  const t = await open();
  const form = t.el.querySelector("form.quote");
  type(form.querySelector('input[name="gb_per_day"]'), "250");
  type(form.querySelector('input[name="retention_days"]'), "30");
  fire(form, "submit");
  await tick(8);
  // The list price is the same for every index profile: the calculator does not ask.
  assert.equal(form.querySelector('[name="profile"]'), null);
  assert.deepEqual(t.quotes, [{ gb_per_day: "250", retention_days: "30", hosted_index: "false" }]);
  const result = textOf(form.querySelector(".quote-result"));
  assert.equal(QUOTE.month.amount, 780.42);
  assert.equal(QUOTE.month.amount, QUOTE.month.base_amount + QUOTE.month.usage_amount);
  // The base fee and the amount for the GB are two lines, and the month is their sum.
  for (const part of ["A month", "$780.42", "A year", "$9,365.04", "Base fee a month", "$20.00", "For the GB a month", "$760.42", "Rate per GB", "$0.100", "Year amount per GB", "$0.1026", "Hosted list price"]) assert.ok(result.includes(part), part + " in " + result);
  assert.ok(!result.includes("Free each month"), "the list price has no free allowance");
  assert.ok(result.includes("The base fee is charged once a month for the workspace"));
  for (const line of QUOTE.assumptions) assert.ok(result.includes(line));
  // A figure the server changes is the figure shown: nothing is multiplied in the page.
  const other = quote.quoteResult(Object.assign({}, QUOTE, { month: Object.assign({}, QUOTE.month, { amount: 1 }), year: { gb: 1, amount: 2 } }));
  assert.ok(textOf(other).includes("$1.00") && textOf(other).includes("$2.00"));
  // A price table with a free allowance and no base fee says so in the same list.
  const own = textOf(quote.quoteResult(
    Object.assign({}, QUOTE,
    { basis: "price_table", base_per_month: 0, free_gb_per_month: 100 })));
  assert.match(own, /Base fee a month\s*None/);
  assert.match(own, /Free each month\s*100\.0 GB/);
  assert.ok(!own.includes("The base fee is charged once"));
  assert.deepEqual(a11yProblems(document), []);
});

test("under a price table of the workspace the calculator offers every index profile and sends the one chosen", async () => {
  // Such a table may price each profile, so there the profile is a choice.
  const t = await open(
    { getUsage: async () => Object.assign({}, USAGE, { basis: "price_table" }) });
  const form = t.el.querySelector("form.quote");
  const profile = form.querySelector('select[name="profile"]');
  assert.deepEqual(
    profile.querySelectorAll("option").map((o) => [o.value, textOf(o)]),
    [["full", "Full"], ["lean", "Lean"], ["compact", "Compact"], ["slim", "Slim"]],
  );
  type(form.querySelector('input[name="gb_per_day"]'), "250");
  profile.value = "slim";
  fire(form, "submit");
  await tick(8);
  assert.equal(t.quotes.length, 1);
  assert.equal(t.quotes[0].profile, "slim");
  assert.deepEqual(a11yProblems(document), []);
});

test("a refusal of the calculator lands under the field the server names", async () => {
  const refuse = () => Promise.reject(errorFromResponse(400, { error: { code: "bad_request", message: "`gb_per_day` is required: the GB of logs a day, for example 250.", details: { field: "gb_per_day" } } }, "GET", "/v1/usage/quote"));
  const t = await open({ getUsageQuote: refuse });
  const form = t.el.querySelector("form.quote");
  fire(form, "submit");
  await tick(8);
  const field = form.querySelector('input[name="gb_per_day"]');
  assert.equal(field.getAttribute("aria-invalid"), "true");
  assert.ok(textOf(form).includes("`gb_per_day` is required: the GB of logs a day, for example 250."));
  assert.equal(form.querySelector(".quote-result"), null);
  assert.deepEqual(a11yProblems(document), []);
});

test("against the real server: the usage page and a quote for 250 GB a day", async (t) => {
  const app = await boot(t, { hash: "#/settings/usage" });
  await app.until(() => findByText(app.main(), "What will it cost?", "h2"), "the calculator");
  await app.until(
    () => app.main().querySelector(".settings-allowance dl, .settings-allowance .kv"),
    "this month so far");
  assert.ok(
    textOf(app.main().querySelector(".settings-allowance"))
    .includes("The base fee of the month is $20.00, charged whole."));
  assert.equal(
    app.main().querySelector(".settings-allowance progress"),
    null, "the list price has no free allowance");
  assert.ok(app.text().includes("Hosted list price"));
  const form = app.main().querySelector("form.quote");
  type(form.querySelector('input[name="gb_per_day"]'), "250");
  fire(form, "submit");
  await app.until(() => form.querySelector(".quote-result"), "the quote");
  const sent = app.sent("GET", "/v1/usage/quote").at(-1);
  assert.equal(sent.status, 200);
  const answer = JSON.parse(sent.reply);
  assert.ok(textOf(form).includes("$" + answer.month.amount.toLocaleString("en-US", { minimumFractionDigits: 2 })));
  assert.deepEqual(
    [answer.base_per_month, answer.month.base_amount,
    answer.month.usage_amount, answer.month.amount],
    [20, 20, 760.42, 780.42]);
  // The server refuses what it cannot price, in its own words.
  type(form.querySelector('input[name="retention_days"]'), "0");
  fire(form, "submit");
  await app.until(() => form.querySelector('[aria-invalid="true"]') || form.querySelector(".error-panel"), "the refusal");
  assert.equal(app.sent("GET", "/v1/usage/quote").at(-1).status, 400);
  assert.deepEqual(app.errors, []);
  assert.deepEqual(a11yProblems(document), []);
});
