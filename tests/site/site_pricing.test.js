/* The pricing calculator (site/assets/js/pricing.js) against the price spec.

   Run with:  node --test tests/site/

   The expected values are in tests/site/fixtures/pricing_expected.json, the one test
   constant that the Python tests also hold the spec and the site to. This file checks
   it against docs/spec/pricing.md once more, reads the rates the site really uses from
   site/pages/data/pricing.yaml, and then asks the calculator for every example. */
"use strict";

const test = require("node:test");
const assert = require("node:assert/strict");
const fs = require("node:fs");
const path = require("node:path");

const ROOT = path.resolve(__dirname, "..", "..");
const read = (...parts) => fs.readFileSync(path.join(ROOT, ...parts), "utf8");
const pricing = require(path.join(ROOT, "site", "assets", "js", "pricing.js"));
const expected = JSON.parse(read("tests", "site", "fixtures", "pricing_expected.json"));
const GB = 1000000000n;

/* The price of the site: the few lines of pricing.yaml the calculator is given. */
function siteTable() {
  const source = read("site", "pages", "data", "pricing.yaml");
  const scalar = (key) => {
    const match = new RegExp("^" + key + ":\\s*\"?([^\"#\\n]+?)\"?\\s*(?:#.*)?$", "m").exec(source);
    assert.ok(match, "pricing.yaml has no " + key);
    return match[1];
  };
  assert.equal(scalar("free_gb_per_month"), expected.free_gb_per_month);
  return { currency: scalar("currency"), base_per_month: scalar("base_per_month"),
           rate: scalar("rate"), retention_rate: scalar("retention_rate") };
}

const table = siteTable();
const usd = (cents) => pricing.formatCents(cents);
const month = (gb, kept, days) =>
  pricing.estimateMonth(table, [{ index: "main", bytes: BigInt(gb) * GB, kept: kept || "bucket",
                                  retention_days: days || 0 }]);

/* Rows of the nth table after a heading of the spec, as arrays of cell text. */
function specTable(heading, nth) {
  const spec = read("docs", "spec", "pricing.md");
  const section = spec.slice(spec.indexOf(heading));
  const tables = section.split(/\n\n/).filter((part) => part.trim().startsWith("|"));
  return tables[nth || 0].trim().split("\n").slice(2)
    .map((line) => line.replace(/^\||\|$/g, "").split("|").map((cell) => cell.trim()));
}

test("the site's price is the expected one", () => {
  assert.deepEqual(table, { currency: "USD", base_per_month: expected.base_per_month,
                            rate: expected.rate, retention_rate: expected.retention_rate });
  assert.equal(expected.free_gb_per_month, "0", "the list price has no free allowance");
});

test("the expected values are the spec's", () => {
  const price = specTable("## 2. The list price");
  assert.deepEqual(price.map((row) => row[1]),
                   ["$" + expected.base_per_month, "$" + expected.rate, "$" + expected.retention_rate]);
  const kept = specTable("## 2. The list price", 1);
  assert.deepEqual(kept, [["Per GB ingested", "$" + expected.kept_rates["30"],
                           "$" + expected.kept_rates["90"], "$" + expected.kept_rates["365"]]]);
  const examples = specTable("## 5. Examples");
  assert.deepEqual(examples.map((row) => row[0].replace(/,/g, "")), Object.keys(expected.year_examples));
  for (const [volume, month, year, yearKept, competitor] of examples) {
    const want = expected.year_examples[volume.replace(/,/g, "")];
    assert.deepEqual([month, year, yearKept, competitor],
                     ["$" + want.month, "$" + want.year, "$" + want.year_kept, "$" + want.competitor]);
  }
  const small = specTable("## 5. Examples", 1);
  assert.deepEqual(small.map((row) => row[0]), Object.keys(expected.small_examples));
  for (const [volume, gb, usage, base, month, year] of small) {
    const want = expected.small_examples[volume];
    assert.deepEqual([gb, usage, base, month, year],
                     [want.gb, "$" + want.usage, "$20.00", "$" + want.month, "$" + want.year]);
  }
});

test("a month and a year at 250, 500 and 2,000 GB a day are the spec's amounts", () => {
  for (const [volume, want] of Object.entries(expected.year_examples)) {
    assert.equal(usd(pricing.monthCents(table, volume, "bucket", 0)), "$" + want.month, volume);
    assert.equal(usd(pricing.yearCents(table, volume, "bucket", 0)), "$" + want.year, volume);
    assert.equal(usd(pricing.yearCents(table, volume, "ours", 365)), "$" + want.year_kept, volume);
  }
  for (const [volume, want] of Object.entries(expected.small_examples)) {
    assert.equal(pricing.formatGb(pricing.monthBytes(volume)), want.gb, volume);
    assert.equal(usd(pricing.monthCents(table, volume, "bucket", 0)), "$" + want.month, volume);
    assert.equal(usd(pricing.yearCents(table, volume, "bucket", 0)), "$" + want.year, volume);
  }
  assert.equal(usd(pricing.yearCents(table, "250", "bucket", 0)), "$9,365.04");
});

test("one month at 250 GB a day, with its working: the base fee is a line of its own", () => {
  const want = expected.month_example;
  const work = pricing.working(table, { gbPerDay: want.gb_per_day, kept: "bucket", retentionDays: 365 });
  assert.deepEqual(Object.keys(work), ["per_day", "ingested_gb", "ingested_bytes", "rate", "rate_note",
                                       "usage", "base", "month", "year"]);
  assert.equal(work.per_day, "250");
  assert.equal(work.ingested_gb, want.ingested_gb);
  assert.equal(work.ingested_bytes, want.ingested_bytes);
  assert.equal(work.rate, "$" + want.rate);
  assert.equal(work.rate_note, "index in your bucket");
  assert.equal(work.usage, "$" + want.usage);
  assert.equal(work.base, "$" + want.base);
  assert.equal(work.month, "$" + want.amount);
  assert.equal(work.year, "$" + want.year);
  assert.equal(pricing.working(table, { gbPerDay: "many" }), null);
  assert.equal(pricing.working(table, { gbPerDay: "" }), null);
});

test("there is no free allowance: 0, 99, 100 and 101 GB in a month", () => {
  for (const [gb, want] of Object.entries(expected.month_of_gb)) {
    assert.equal(usd(month(gb).totalCents), "$" + want, gb + " GB");
  }
  const one = month(1);
  assert.deepEqual([one.lines[0].bytes, one.lines[0].cents, one.usageCents], [GB, 10n, 10n]);
  const over = month(101);
  assert.deepEqual([over.usageCents, over.baseCents, over.totalCents], [1010n, 2000n, 3010n]);
  // a month with no ingest, and a month with no index at all, cost the base fee
  assert.deepEqual([month(0).usageCents, month(0).totalCents], [0n, 2000n]);
  const nothing = pricing.estimateMonth(table, []);
  assert.deepEqual([nothing.usageCents, nothing.baseCents, nothing.totalCents], [0n, 2000n, 2000n]);
  assert.equal(usd(pricing.monthCents(table, "0", "bucket", 0)), "$20.00");
  assert.equal(usd(pricing.yearCents(table, "0", "bucket", 0)), "$240.00");
});

test("an index we keep adds the retention rate for each month of its tier", () => {
  for (const [days, months] of Object.entries(expected.retention_months)) {
    assert.equal(pricing.retentionMonths(Number(days)), months, days + " days");
  }
  assert.equal(pricing.formatRate(pricing.ratePerGb(table, "bucket", 365)), "$" + expected.rate);
  const kept = Object.assign({}, expected.kept_rates, expected.kept_rates_longer);
  for (const [days, rate] of Object.entries(kept)) {
    assert.equal(pricing.formatRate(pricing.ratePerGb(table, "ours", Number(days))), "$" + rate,
                 days + " days");
  }
  const sentence = expected.kept_rate_sentence;
  assert.equal(pricing.formatRate(pricing.ratePerGb(table, "ours", sentence.retention_days)),
               "$" + sentence.rate);
  const want = expected.kept_month_example;
  const work = pricing.working(table, { gbPerDay: want.gb_per_day, kept: "ours",
                                        retentionDays: want.retention_days });
  assert.equal(work.rate_note, "index kept by us for 1 year: $0.10 + 12 \u00d7 $0.005");
  assert.equal(work.rate, "$" + want.rate);
  assert.equal(work.usage, "$" + want.usage);
  assert.equal(work.base, "$20.00", "the base fee is the same wherever the index is kept");
  assert.equal(work.month, "$" + want.amount);
  assert.equal(work.year, "$" + want.year);
});

test("the bill is the same in any order of input, and the base fee counts once", () => {
  const indexes = [
    { index: "flow", bytes: 80n * GB },
    { index: "okta", bytes: 30n * GB, kept: "ours", retention_days: 90 },
    { index: "cloudtrail", bytes: 60n * GB },
    { index: "archive", bytes: 500n * GB, kept: "ours", retention_days: 365 }];
  const want = { archive: "8000", cloudtrail: "600", flow: "800", okta: "345" };
  for (const order of [indexes, indexes.slice().reverse(), [indexes[2], indexes[0], indexes[3], indexes[1]]]) {
    const result = pricing.estimateMonth(table, order);
    assert.deepEqual(result.lines.map((line) => line.index), ["archive", "cloudtrail", "flow", "okta"]);
    for (const line of result.lines) { assert.equal(String(line.cents), want[line.index], line.index); }
    assert.equal(usd(result.usageCents), "$97.45");
    assert.equal(usd(result.baseCents), "$20.00");
    assert.equal(usd(result.totalCents), "$117.45");
  }
});

test("amounts round to cents half away from zero, and the usage is the sum of the lines", () => {
  const cents = (bytes) => pricing.estimateMonth(table, [{ index: "x", bytes: bytes }]).usageCents;
  assert.equal(cents(50000000n), 1n);      // exactly half a cent
  assert.equal(cents(49999999n), 0n);
  assert.equal(cents(150000000n), 2n);     // 1.5 cents
  const three = pricing.estimateMonth(table, ["a", "b", "c"].map((name) =>
    ({ index: name, bytes: 140000000n })));   // 1.4 cents each, 4.2 together
  assert.deepEqual(three.lines.map((line) => line.cents), [1n, 1n, 1n]);
  assert.equal(three.usageCents, 3n);
  assert.equal(three.totalCents, 2003n);
});

test("numbers are read and written exactly", () => {
  assert.equal(pricing.parseDecimal("0.10", 12), 100000000000n);
  assert.equal(pricing.parseDecimal("0.005", 12), 5000000000n);
  assert.equal(pricing.parseDecimal("20", 2), 2000n);
  assert.equal(pricing.parseDecimal("1,250", 9), 1250n * GB);
  assert.equal(pricing.parseDecimal(".5", 9), 500000000n);
  assert.equal(pricing.parseDecimal("12.", 2), 1200n);
  assert.equal(pricing.parseDecimal("0.1", 12) + pricing.parseDecimal("0.2", 12),
               pricing.parseDecimal("0.3", 12));
  for (const bad of ["", ".", "x", "-3", "1e3", "1.2.3", "0.0000000001", " "]) {
    assert.equal(pricing.parseDecimal(bad, 9), null, JSON.stringify(bad));
  }
  assert.equal(pricing.monthBytes("250"), 7604166666667n);
  assert.equal(pricing.monthBytes("0.000000006"), 182n);   // 182.5 bytes: half goes to the even byte
  assert.equal(pricing.monthBytes("0.000000018"), 548n);   // 547.5 bytes
  assert.equal(pricing.roundDivEven(5n, 2n), 2n);
  assert.equal(pricing.roundDivEven(7n, 2n), 4n);
  assert.equal(pricing.formatCents(0n), "$0.00");
  assert.equal(pricing.formatCents(123456789n), "$1,234,567.89");
  assert.equal(pricing.formatGb(7604166666667n), "7,604.17");
  assert.equal(pricing.formatGb(100n * GB), "100");
  assert.equal(pricing.formatGb(1500000000n, 9), "1.5");
  assert.equal(pricing.formatRate(pricing.parseDecimal("1.444", 12)), "$1.444");
  assert.equal(pricing.formatRate(pricing.parseDecimal("0.160", 12)), "$0.16");
  const hugeMonth = (123456789012n * GB * 365n * 2n + 12n) / 24n;   // bytes of the month
  assert.equal(pricing.yearCents(table, "123456789012", "bucket", 0),
               12n * (2000n + (hugeMonth * 10n * 2n + 1000000000n) / 2000000000n));
});

test("no float takes part in the bill", () => {
  let source = read("site", "assets", "js", "pricing.js");
  for (const name of ["sliderToGb", "gbToSlider", "init"]) {
    const start = source.indexOf("  function " + name + "(");
    assert.ok(start > 0, name);
    source = source.slice(0, start) + source.slice(source.indexOf("\n  }\n", start) + 5);
  }
  assert.doesNotMatch(source, /parseFloat|parseInt|Number\(|toFixed|Math\.(round|floor|ceil|pow|log|trunc)/);
  assert.match(source, /BigInt/);
});

/* A page just big enough for init(): the form, its controls and the cells that show the
   working. No browser is needed, and none is available where these tests run. */
function fakePage() {
  const listeners = (node) => {
    node.handlers = {};
    node.addEventListener = (name, handler) => { node.handlers[name] = handler; };
    node.fire = (name) => node.handlers[name]({ preventDefault() { node.prevented = true; } });
    return node;
  };
  const keys = ["per_day", "ingested_gb", "ingested_bytes", "rate", "rate_note", "usage", "base",
                "month", "year"];
  const cells = {};
  for (const key of keys) { cells[key] = [{ textContent: "" }, { textContent: "" }]; }
  const page = {
    kept: "bucket",
    cells: cells,
    number: listeners({ value: "250" }),
    range: listeners({ value: "0" }),
    retention: { value: "365", disabled: true },
  };
  page.form = listeners({
    getAttribute: (name) => name === "data-config" ? JSON.stringify(table) : null,
    querySelector: (selector) => selector.includes(":checked") ? { value: page.kept } : null,
    querySelectorAll: (selector) => cells[/data-out="(\w+)"/.exec(selector)[1]] || [],
  });
  page.document = { getElementById: (id) => ({ "pricing-calculator": page.form, "calc-volume": page.number,
                                               "calc-range": page.range,
                                               "calc-retention": page.retention })[id] || null };
  page.shown = (key) => { assert.equal(cells[key][0].textContent, cells[key][1].textContent); return cells[key][0].textContent; };
  return page;
}

test("on the page, every input rewrites every step of the working", () => {
  const page = fakePage();
  pricing.init(page.document);
  assert.equal(page.shown("month"), "$780.42");
  assert.equal(page.shown("year"), "$9,365.04");
  assert.equal(page.shown("usage"), "$760.42");
  assert.equal(page.shown("base"), "$20.00");
  assert.equal(page.shown("ingested_gb"), "7,604.17");
  assert.equal(page.range.value, "599");
  assert.equal(page.retention.disabled, true);

  page.number.value = "500";
  page.number.fire("input");
  assert.equal(page.shown("year"), "$18,489.96");
  assert.equal(page.shown("per_day"), "500");
  assert.equal(page.shown("rate_note"), "index in your bucket");
  assert.equal(page.range.value, String(pricing.gbToSlider(500)));

  page.kept = "ours";
  page.form.fire("change");
  assert.equal(page.retention.disabled, false);
  assert.equal(page.shown("rate"), "$0.16");
  assert.equal(page.shown("rate_note"), "index kept by us for 1 year: $0.10 + 12 \u00d7 $0.005");
  assert.equal(page.shown("year"), "$29,439.96");   // bench/results/costmodel.json: 500 GB a day, kept 12 months
  assert.equal(page.shown("base"), "$20.00");

  page.retention.value = "30";
  page.form.fire("change");
  assert.equal(page.shown("rate"), "$0.105");

  page.number.value = "0";
  page.number.fire("input");
  assert.equal(page.shown("usage"), "$0.00");
  assert.equal(page.shown("month"), "$20.00", "a month with no ingest costs the base fee");
  assert.equal(page.shown("year"), "$240.00");

  page.range.value = "1000";
  page.range.fire("input");
  assert.equal(page.number.value, "10000");
  assert.equal(page.shown("per_day"), "10,000");

  page.number.value = "";
  page.number.fire("input");
  assert.equal(page.shown("per_day"), "10,000", "an empty box leaves the last bill in place");
  page.form.fire("submit");
  assert.equal(page.form.prevented, true);

  assert.doesNotThrow(() => pricing.init({ getElementById: () => null }), "a page without the form");
});
