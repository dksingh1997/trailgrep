/* The pricing calculator. It works out one calendar month's bill with the formula of
   docs/spec/pricing.md, section 3, in whole numbers (BigInt): bytes, rates in units of
   10^-12 dollars per GB, amounts in cents. No float takes part in the bill. The price
   comes from the page (data-config), which the build fills from
   site/pages/data/pricing.yaml. sitegen/pricing.py does the same sums for the figures
   the build prints.

   This is a port of the product's own quote, `trailgrep.sysindex.usage.quote`, which
   answers GET /v1/usage/quote: GB a day x 365 / 12 is one month; it is charged at the
   one rate per GB, plus the retention rate for each month of the tier when we keep the
   index; the base fee of the month is added; a year is 12 such months. The list price
   has no free allowance and the same rate for every index profile, so neither is here.
   tests/site/test_site_pricing.py runs that function and this file over a grid of
   inputs and requires the same bytes and the same cents. */
(function (root) {
  "use strict";

  var B = typeof BigInt === "function" ? BigInt : null;
  var PLACES = 12;                       /* decimal places kept in a rate */
  var DAYS = 365, MONTHS = 12;           /* a year of examples: 12 equal months */
  var ZERO = B && B(0), ONE = B && B(1), TWO = B && B(2), HUNDRED = B && B(100);
  var GB = B && B(1000000000);           /* 1 GB is 1,000,000,000 bytes */
  var RATE_ONE = B && B("1000000000000");

  /* "0.10" with 12 places is 100000000000n. Exact: null for anything that is not a plain
     decimal number or has more decimal places than asked for. */
  function parseDecimal(value, places) {
    var match = /^([0-9]*)(?:\.([0-9]*))?$/.exec(String(value).trim().replace(/,/g, ""));
    if (!match || !(match[1] || match[2])) { return null; }
    var fraction = (match[2] || "").replace(/0+$/, "");
    if (fraction.length > places) { return null; }
    while (fraction.length < places) { fraction += "0"; }
    return B((match[1] || "0") + fraction);
  }

  /* n / d to the nearest whole number, half away from zero (both are zero or more). */
  function roundDiv(n, d) { return (TWO * n + d) / (TWO * d); }

  /* n / d to the nearest whole number; exactly half goes to the even one. The quote
     rounds the bytes of a month this way. */
  function roundDivEven(n, d) {
    var whole = n / d, rest = n % d;
    if (TWO * rest > d || (TWO * rest === d && whole % TWO === ONE)) { whole += ONE; }
    return whole;
  }

  function years(days) { return (days + DAYS - 1 - (days + DAYS - 1) % DAYS) / DAYS; }

  /* Months of retention counted when we keep the index: 1 for up to 30 days, 3 for up
     to 90, 12 for up to a year, then 12 for each further year or part of one. */
  function retentionMonths(days) {
    if (days <= 30) { return 1; }
    if (days <= 90) { return 3; }
    return MONTHS * Math.max(1, years(days));
  }

  /* Rate per GB in units of 10^-12 dollars. */
  function ratePerGb(table, kept, retentionDays) {
    var rate = parseDecimal(table.rate, PLACES);
    if (kept !== "ours") { return rate; }
    return rate + B(retentionMonths(retentionDays)) * parseDecimal(table.retention_rate, PLACES);
  }

  function byName(a, b) { return a.index < b.index ? -1 : a.index > b.index ? 1 : 0; }

  /* One calendar month. An index is {index, bytes, kept, retention_days}. Each amount
     is rounded to cents on its own; the usage amount is the sum of the rounded amounts;
     the total is the base fee, charged also with no index at all, plus the usage. */
  function estimateMonth(table, indexes) {
    var lines = indexes.map(function (item) {
      var kept = item.kept === "ours" ? "ours" : "bucket";
      var days = item.retention_days || 0;
      var bytes = B(item.bytes);
      var rate = ratePerGb(table, kept, days);
      return { index: String(item.index || ""), kept: kept, retentionDays: days, bytes: bytes,
               rate: rate, cents: roundDiv(bytes * rate * HUNDRED, RATE_ONE * GB) };
    });
    lines.sort(byName);
    var usage = ZERO;
    lines.forEach(function (line) { usage += line.cents; });
    var base = parseDecimal(table.base_per_month, 2);
    return { lines: lines, usageCents: usage, baseCents: base, totalCents: base + usage };
  }

  /* Bytes in one of 12 equal months of a 365-day year, to the nearest byte; half a
     byte goes to the even byte, as in the product's quote. */
  function monthBytes(gbPerDay) {
    var perDay = parseDecimal(gbPerDay, 9);
    return perDay === null ? null : roundDivEven(perDay * B(DAYS), B(MONTHS));
  }

  /* One month: the base fee plus the amount for the GB. */
  function monthCents(table, gbPerDay, kept, retentionDays) {
    return estimateMonth(table, [{ index: "main", bytes: monthBytes(gbPerDay), kept: kept,
                                   retention_days: retentionDays }]).totalCents;
  }

  /* Twelve equal months, each billed on its own: the base fee counts 12 times. */
  function yearCents(table, gbPerDay, kept, retentionDays) {
    return B(MONTHS) * monthCents(table, gbPerDay, kept, retentionDays);
  }

  function pad(digits, width) {
    while (digits.length < width) { digits = "0" + digits; }
    return digits;
  }

  function formatWhole(number) {
    return number.toString().replace(/\B(?=(\d{3})+(?!\d))/g, ",");
  }

  function formatCents(cents) {
    return "$" + formatWhole(cents / HUNDRED) + "." + pad((cents % HUNDRED).toString(), 2);
  }

  function formatRate(rate, places) {
    var fraction = pad((rate % RATE_ONE).toString(), PLACES).replace(/0+$/, "");
    while (fraction.length < (places || 2)) { fraction += "0"; }
    return "$" + formatWhole(rate / RATE_ONE) + "." + fraction;
  }

  function formatGb(bytes, places) {
    if (places === undefined) { places = 2; }
    var scale = B("1" + pad("", places));
    var scaled = roundDiv(bytes, GB / scale);
    var fraction = pad((scaled % scale).toString(), places).replace(/0+$/, "");
    return formatWhole(scaled / scale) + (fraction ? "." + fraction : "");
  }

  function retentionLabel(days) {
    if (days < DAYS) { return days + " days"; }
    return years(days) === 1 ? "1 year" : years(days) + " years";
  }

  /* Every figure of one month's bill as text, in the order a person would work it out.
     input: {gbPerDay, kept, retentionDays}. null when the volume cannot be read. */
  function working(table, input) {
    var perDay = parseDecimal(input.gbPerDay, 9);
    if (perDay === null) { return null; }
    var kept = input.kept === "ours" ? "ours" : "bucket";
    var days = input.retentionDays || 0;
    var bill = estimateMonth(table, [{ index: "main", bytes: monthBytes(input.gbPerDay),
                                       kept: kept, retention_days: days }]);
    var line = bill.lines[0];
    var note = "index in your bucket";
    if (kept === "ours") {
      note = "index kept by us for " + retentionLabel(days) + ": " +
        formatRate(parseDecimal(table.rate, PLACES)) + " + " + retentionMonths(days) + " \u00d7 " +
        formatRate(parseDecimal(table.retention_rate, PLACES), 3);
    }
    return {
      per_day: formatGb(perDay, 9),
      ingested_gb: formatGb(line.bytes),
      ingested_bytes: formatWhole(line.bytes),
      rate: formatRate(line.rate),
      rate_note: note,
      usage: formatCents(bill.usageCents),
      base: formatCents(bill.baseCents),
      month: formatCents(bill.totalCents),
      year: formatCents(B(MONTHS) * bill.totalCents)
    };
  }

  /* The slider is logarithmic: 0 is 1 GB a day, 1000 is 10,000 GB a day. It only picks
     a volume; the bill is worked out from the number it puts in the box. */
  function sliderToGb(position) {
    var raw = Math.pow(10, Math.min(1000, Math.max(0, position)) / 250);
    var step = raw < 100 ? 1 : raw < 1000 ? 10 : 100;
    return Math.round(raw / step) * step;
  }

  function gbToSlider(gb) {
    if (!(gb > 1)) { return 0; }
    return Math.min(1000, Math.round(250 * Math.log(gb) / Math.LN10));
  }

  function init(doc) {
    var form = doc.getElementById("pricing-calculator");
    if (!form || !B) { return; }
    var table;
    try { table = JSON.parse(form.getAttribute("data-config")); } catch (error) { return; }
    var number = doc.getElementById("calc-volume");
    var range = doc.getElementById("calc-range");
    var retention = doc.getElementById("calc-retention");

    function update() {
      var checked = form.querySelector('input[name="kept"]:checked');
      var kept = checked ? checked.value : "bucket";
      retention.disabled = kept !== "ours";
      var result = working(table, { gbPerDay: number.value, kept: kept,
                                    retentionDays: parseInt(retention.value, 10) || 0 });
      if (!result) { return; }
      Object.keys(result).forEach(function (key) {
        Array.prototype.forEach.call(form.querySelectorAll('[data-out="' + key + '"]'), function (node) {
          node.textContent = result[key];
        });
      });
    }

    number.addEventListener("input", function () {
      range.value = String(gbToSlider(parseFloat(number.value)));
      update();
    });
    range.addEventListener("input", function () {
      number.value = String(sliderToGb(parseFloat(range.value)));
      update();
    });
    form.addEventListener("change", update);
    form.addEventListener("submit", function (event) { event.preventDefault(); });
    range.value = String(gbToSlider(parseFloat(number.value)));
    update();
  }

  var api = { parseDecimal: parseDecimal, roundDiv: roundDiv, roundDivEven: roundDivEven,
              retentionMonths: retentionMonths,
              ratePerGb: ratePerGb, estimateMonth: estimateMonth, monthBytes: monthBytes,
              monthCents: monthCents, yearCents: yearCents, formatWhole: formatWhole,
              formatCents: formatCents, formatRate: formatRate, formatGb: formatGb,
              retentionLabel: retentionLabel, working: working, sliderToGb: sliderToGb,
              gbToSlider: gbToSlider, init: init };
  root.SiteKit = root.SiteKit || {};
  root.SiteKit.pricing = api;
  if (typeof module === "object" && module.exports) { module.exports = api; }
  if (typeof document !== "undefined") {
    if (document.readyState === "loading") {
      document.addEventListener("DOMContentLoaded", function () { init(document); });
    } else {
      init(document);
    }
  }
})(typeof window !== "undefined" ? window : globalThis);
