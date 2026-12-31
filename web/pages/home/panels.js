// The Home panels (docs/spec/product.md section 4). Each function takes its slice of
// GET /v1/home and returns a card, or null when the panel is hidden. Empty states follow
// the spec table; every one says what to do next.

import { clear, h } from "../../lib/dom.js";
import { everyPage } from "../../lib/listing.js";
import { activitySentence, unnamedPeople, withoutEchoes } from "./activity.js";
import { formatAge, formatCompact, formatDuration, formatMoney, formatNumber, formatSize, formatVolume, plural, titleCase } from "../../lib/format.js";
import { formatDateTime } from "../../lib/time.js";
import { badge, button, chartFrame, emptyState, icon, segmented, severityPill, SEVERITIES, stackedBars, statTile, statusDot, topN, truthMarks } from "../../components/index.js";

const DAY_NAMES = ["Sun", "Mon", "Tue", "Wed", "Thu", "Fri", "Sat"];
const MONTHS = ["Jan", "Feb", "Mar", "Apr", "May", "Jun", "Jul", "Aug", "Sep", "Oct", "Nov", "Dec"];

// "2026-12-24T00:00:00Z" -> "Thu 24". Day buckets are UTC days.
export function dayLabel(iso, withMonth) {
  const d = new Date(iso);
  if (Number.isNaN(d.getTime())) return String(iso);
  return withMonth ? d.getUTCDate() + " " + MONTHS[d.getUTCMonth()] : DAY_NAMES[d.getUTCDay()] + " " + d.getUTCDate();
}

// "09:05" in the viewer's zone.
export function timeOfDay(iso) {
  const d = new Date(iso);
  if (Number.isNaN(d.getTime())) return "";
  return String(d.getHours()).padStart(2, "0") + ":" + String(d.getMinutes()).padStart(2, "0");
}

// {path, query} from the API -> a link the router understands.
export function linkHref(ctx, link) {
  return link && link.path ? ctx.href(link.path, link.query || {}) : null;
}

function card(id, title, body, opts) {
  const o = opts || {};
  const headingId = "home-" + id + "-title";
  return h(
    "section",
    { class: "card home-card home-" + id.replace(/_/g, "-") + (o.wide ? " home-wide" : ""), "aria-labelledby": headingId, dataset: { panel: id } },
    h("header", { class: "home-card-head" }, h("h2", { class: "home-card-title", id: headingId }, title), o.meta ? h("span", { class: "home-card-meta" }, o.meta) : null, o.action || null),
    h("div", { class: "home-card-body" }, body),
  );
}

function more(label, href) {
  return h("a", { class: "home-more", href }, label, icon("chevron-right", { size: 14 }));
}

// The severities the server gives an item: critical, high or warning, and info.
const ATTENTION_STATUS = { critical: "failing", high: "warning", warning: "warning", medium: "warning", info: "staging" };
const ATTENTION_WORD = { critical: "Critical", high: "High", warning: "Warning", medium: "Warning", info: "Notice" };

export function needsAttention(data, ctx) {
  const items = (data && data.items) || [];
  const checked = data && data.checked_at ? "at " + timeOfDay(data.checked_at) : "a moment ago";
  if (items.length === 0) {
    return card("needs_attention", "Needs attention", emptyState({ compact: true, icon: "check", title: "Nothing needs attention", note: "Last checked " + checked + "." }), { wide: true });
  }
  const list = h("ul", { class: "home-attention" });
  for (const item of items) {
    const href = linkHref(ctx, item.link);
    const future = Date.parse(item.since) > Date.now();
    list.appendChild(
      h(
        "li",
        { class: "home-attention-row home-attention-" + (item.severity || "info") },
        // All four cells are always present, so every row fills the same columns.
        h("span", { class: "home-attention-status" }, statusDot(ATTENTION_STATUS[item.severity] || "staging", { label: ATTENTION_WORD[item.severity] || "Notice" })),
        h("div", { class: "home-attention-text" }, h("p", { class: "home-attention-title" }, item.title), item.detail ? h("p", { class: "home-attention-detail" }, item.detail) : null),
        h("span", { class: "home-attention-age" }, item.since ? (future ? formatAge(item.since) : "since " + formatAge(item.since)) : ""),
        h("span", { class: "home-attention-action" }, href ? button({ label: item.action || "Open", href, size: "sm", variant: item.severity === "critical" ? "primary" : "secondary" }) : null),
      ),
    );
  }
  return card("needs_attention", "Needs attention", list, { wide: true, meta: plural(items.length, "item", "items") + " · checked " + checked });
}

export function gettingStarted(data, ctx) {
  const steps = (data && data.steps) || [];
  const done = steps.filter((step) => step.done).length;
  if (steps.length === 0 || done === steps.length) return null; // hidden once complete
  const list = h("ol", { class: "home-steps" });
  for (const step of steps) {
    const mark = h("span", { class: "home-step-mark" + (step.done ? " is-done" : ""), "aria-hidden": "true" }, step.done ? icon("check", { size: 12 }) : null);
    // A step that is done, that names no page, or that this caller's role may not do
    // is text; a link that leads to a refusal is not a link.
    const barred = step.allowed === false;
    const to = step.done || barred ? null : linkHref(ctx, step.link);
    const label = to ? h("a", { class: "home-step-label", href: to }, step.label) : h("span", { class: "home-step-label" }, step.label);
    const needs = barred && !step.done ? h("span", { class: "muted small" }, " Needs " + (step.permission || "a permission your role lacks") + ": ask an administrator.") : null;
    list.appendChild(h("li", { class: "home-step" + (step.done ? " is-done" : "") }, mark, label, needs, h("span", { class: "sr-only" }, step.done ? " (done)" : " (to do)")));
  }
  const bar = h("progress", { class: "home-progress", max: steps.length, value: done, "aria-label": "Setup progress" });
  return card("getting_started", "Getting started", h("div", null, bar, list), { wide: true, meta: done + " of " + steps.length + " done" });
}

export function ingest(data, ctx) {
  const days = (data && data.days) || [];
  const sources = (data && data.sources) || [];
  const total = days.reduce((sum, day) => sum + Object.keys(day.by_source || {}).reduce((s2, key) => s2 + (day.by_source[key].events || 0), 0), 0);
  if (days.length === 0 || total === 0) {
    return card("ingest", "Ingest", emptyState(Object.assign({ compact: true, icon: "plug", title: "No data yet", body: "Connect a source and events appear here within a minute." }, connectAction(ctx))));
  }
  // A size is `bytes` when the server sends it and its rounded `gb` otherwise.
  const seriesFor = (key) => sources.map((source) => ({ name: source.name, values: days.map((day) => (key === "gb" ? gbOf((day.by_source || {})[source.type]) : ((day.by_source || {})[source.type] || {})[key] || 0)) }));
  // A small deployment ingests far less than a gigabyte a day; bars of 0.0 GB say
  // nothing, so it starts on events.
  const anyGb = seriesFor("gb").some((series) => series.values.some((v) => v >= 0.01));
  // The server sends GB to three places: when every day comes as 0 while events
  // arrived, there is no volume to draw, and bars of "0 B" would be untrue.
  const someGb = seriesFor("gb").some((series) => series.values.some((v) => v > 0));
  let unit = anyGb ? "gb" : "events";
  const categories = days.map((day) => dayLabel(day.day));
  const draw = (measure) => stackedBars({ categories, series: seriesFor(measure), palette: "categorical", height: 190, label: "Ingest per day by source", valueFormat: measure === "gb" ? (v) => formatSize(v) : formatNumber, yFormat: measure === "gb" ? (v) => formatSize(v) : formatCompact, integer: measure === "gb" ? false : undefined });
  const chart = draw(unit);
  const frame = chartFrame({ title: "Last 7 days by source", subtitle: (unit === "gb" ? "Volume" : "Events") + " per day (UTC days)", chart, legend: chart.legendItems(), tableData: chart.tableData() });
  const toggle = segmented({
    label: "Measure",
    value: unit,
    options: [{ value: "gb", label: "Volume" }, { value: "events", label: "Events" }],
    onChange: (next) => {
      unit = next;
      const fresh = draw(unit);
      frame.setChart(fresh);
      frame.setTableData(fresh.tableData());
      frame.setSubtitle((unit === "gb" ? "Volume" : "Events") + " per day (UTC days)");
    },
  });
  const today = data.today || { gb: 0, events: 0 };
  const average = data.average_7d || { gb: 0, events: 0 };
  // Compared by size when the average day has a size worth the name, by events when
  // it is too small for that, and not at all when there is no earlier day.
  const share = gbOf(average) > 0 ? gbOf(today) / gbOf(average) : average.events > 0 ? today.events / average.events : null;
  const against =
    share === null
      ? statTile({ label: "Today against the average", value: "\u2013", hint: "No earlier days to compare with" })
      : statTile({ label: "Today against the average", value: Math.round(share * 100) + "%", hint: share > 1.5 ? "Well above a normal day" : share < 0.2 ? "Low so far; the day is not over" : "Within a normal day" });
  const tiles = h(
    "div",
    { class: "home-tiles" },
    statTile({ label: "Today so far", value: sizeText(gbOf(today), today.events), hint: formatCompact(today.events) + " events" }),
    statTile({ label: "7-day daily average", value: sizeText(gbOf(average), average.events), hint: formatCompact(average.events) + " events" }),
    against,
  );
  return card("ingest", "Ingest", h("div", null, tiles, frame), { action: h("div", { class: "row" }, someGb ? toggle : null, ctx.can("connections:read") ? more("Connections", ctx.href("/connections")) : null) });
}

export function alerts(data, ctx) {
  const days = (data && data.days) || [];
  const total = days.reduce((sum, day) => sum + SEVERITIES.reduce((s2, sev) => s2 + (day[sev] || 0), 0), 0);
  if (total === 0) {
    return card("alerts", "Alerts", emptyState({ compact: true, icon: "bell", title: "No alerts in 14 days", body: "Rules are running. Check which rules are active if you expected some.", action: { label: "See detection rules", href: ctx.href("/detections") } }));
  }
  const chart = stackedBars({
    categories: days.map((day) => dayLabel(day.day, true)),
    // Lowest severity at the bottom, so the darkest, most severe band sits on top.
    series: SEVERITIES.slice().reverse().map((sev) => ({ name: titleCase(sev), values: days.map((day) => day[sev] || 0) })),
    palette: "severity",
    height: 190,
    integer: true,
    label: "Alerts per day by severity",
  });
  const frame = chartFrame({ title: "Last 14 days by severity", subtitle: "Alerts per day (UTC days)", chart, legend: chart.legendItems(), tableData: chart.tableData() });
  const open = data.open || {};
  const openList = h("ul", { class: "home-open", "aria-label": "Open alerts by severity" });
  for (const sev of SEVERITIES) {
    if (!open[sev]) continue;
    openList.appendChild(h("li", null, h("a", { class: "home-open-link", href: ctx.href("/alerts", { status: "open", severity: sev }) }, h("span", { class: "home-open-count num" }, formatNumber(open[sev])), severityPill(sev))));
  }
  const tiles = h(
    "div",
    { class: "home-tiles" },
    // The sum of the days charted below, so the tile and the chart say the same number.
    // The server's `total_14d` is that sum too: it counts what its rows count.
    statTile({ label: "Alerts in 14 days", value: formatNumber(total) + (data.truncated ? "+" : ""), hint: data.truncated ? "Only the newest are counted" : "By UTC day, as charted below" }),
    medianTile(data, ctx),
    // `open_truncated`: the count of open alerts stopped early, so each number is a lower bound.
    h("div", { class: "stat" }, h("div", { class: "stat-label" }, "Open now"), openList.firstChild ? openList : h("div", { class: "stat-hint" }, data.open_truncated ? "None among the newest" : "None open"), data.open_truncated ? h("div", { class: "stat-hint", dataset: { cut: "true" } }, "At least: only the newest open alerts were counted") : null),
  );
  return card("alerts", "Alerts", h("div", null, tiles, frame), { action: more("All alerts", ctx.href("/alerts")) });
}

// Median time to acknowledge. Home's own figure covers the 14 days of the chart; where
// the caller's client can ask for the response times (GET /v1/alerts/metrics), the tile
// becomes the last 7 days with the share that met its target. A failed read leaves the
// first figure in place.
function medianTile(data, ctx) {
  const span = (seconds) => (typeof seconds === "number" && seconds >= 0 ? formatDuration(seconds * 1000) : "\u2013");
  const first = statTile({ label: "Median time to acknowledge", value: span(data.median_ack_seconds), hint: "From alert to first acknowledgement" });
  const api = ctx && ctx.api;
  if (!api || typeof api.getAlertMetrics !== "function" || !ctx.can("alerts:read")) return first;
  api.getAlertMetrics({ start: "-7d" }, { cancelKey: "home-alert-metrics" }).then(
    (found) => {
      const totals = (found && found.totals) || {};
      const took = totals.time_to_acknowledge || {};
      const met = ((totals.sla || {}).acknowledge || {}).met_percent;
      const hint = took.count ? formatNumber(took.count) + " acknowledged" + (typeof met === "number" ? ", " + Math.round(met) + "% within target" : "") : "None acknowledged in 7 days";
      first.replaceWith(statTile({ label: "Median time to acknowledge (7 days)", value: span(took.median_seconds), hint, href: ctx.href("/alerts", { status: "all" }) }));
    },
    () => {},
  );
  return first;
}

export function topEntities(data, ctx) {
  const users = (data && data.users) || [];
  const ips = (data && data.ips) || [];
  if (users.length === 0 && ips.length === 0) return null; // hidden when empty
  const column = (title, kind, items) =>
    h(
      "div",
      { class: "home-top-col" },
      h("h3", { class: "home-sub" }, title),
      items.length
        ? topN({ label: title + " by alerts in 7 days", full: kind === "ip", items: items.slice(0, 5).map((item) => ({ label: item.value, value: item.alerts, href: ctx.href("/entities/" + kind + "/" + encodeURIComponent(item.value)) })) })
        : h("p", { class: "muted small" }, "None with alerts."),
    );
  // `truncated`: only the newest alerts were counted, so the order is of those alone.
  const marks = truthMarks({ partial: Boolean(data && (data.truncated || data.partial)), notes: data && data.truncated ? ["Only the newest alerts were counted, so an entity with older alerts may be missing."] : [] });
  return card("top_entities", "Top entities", h("div", null, h("div", { class: "home-top" }, column("Users", "user", users), column("IP addresses", "ip", ips)), marks), { meta: "Most alerts in 7 days", action: more("Entities", ctx.href("/entities")) });
}

export function coverage(data, ctx) {
  const rules = (data && data.rules) || { active: 0, staging: 0, paused: 0 };
  // null means the server does not know (no service compares sources with rules).
  const recommended = (data && data.recommended_rules) || 0;
  const gapsKnown = Boolean(data && Array.isArray(data.sources_without_rules));
  const packs = ctx.href("/detections", { tab: "packs" });
  if (!rules.active) {
    return card("coverage", "Detection coverage", emptyState({ compact: true, icon: "shield", title: "No rules are active", body: recommended ? recommended + " recommended rules match the sources you have connected." : "Enable a rule pack to start detecting.", action: { label: "Enable recommended rules", href: packs } }));
  }
  const tactics = (data && data.tactics) || { covered: 0, total: 14 };
  const without = (data && data.sources_without_rules) || [];
  const tiles = h(
    "div",
    { class: "home-tiles" },
    statTile({ label: "Active rules", value: formatNumber(rules.active), href: ctx.href("/detections", { status: "active" }) }),
    statTile({ label: "In staging", value: formatNumber(rules.staging), href: ctx.href("/detections", { status: "staging" }) }),
    statTile({ label: "Paused", value: formatNumber(rules.paused), href: ctx.href("/detections", { status: "paused" }) }),
  );
  const meter = h(
    "div",
    { class: "home-meter" },
    h("div", { class: "home-meter-head" }, h("span", null, "ATT&CK tactics covered"), h("span", { class: "num" }, tactics.covered + " of " + tactics.total)),
    h("progress", { class: "home-progress", max: tactics.total, value: tactics.covered, "aria-label": "ATT&CK tactics covered" }),
  );
  const gaps = without.length
    ? h(
        "div",
        { class: "home-gaps" },
        h("h3", { class: "home-sub" }, "Sources with no active rule"),
        h("ul", { class: "home-list" }, without.map((source) => h("li", null, h("a", { href: ctx.href("/connections/" + encodeURIComponent(source.connection_id)) }, source.name), h("span", { class: "muted small" }, " " + source.source_type)))),
      )
    : gapsKnown
      ? h("p", { class: "muted small" }, "Every connected source has at least one active rule.")
      : null;
  const action = recommended ? button({ label: "Enable " + recommended + " recommended rules", href: packs, size: "sm", variant: "secondary" }) : null;
  return card("coverage", "Detection coverage", h("div", null, tiles, meter, gaps, action ? h("div", { class: "home-card-foot" }, action) : null), { action: more("Coverage", ctx.href("/detections", { tab: "coverage" })) });
}

// basis says what the amount is: "price_table" (the workspace's own price table),
// "hosted_price" (the list price: a base fee a month plus a rate per GB ingested), or
// "unpriced" (no price table, so there is no amount at all). A line carries the index's
// `profile` when the rate comes from it, otherwise its retention. `base_amount` is the
// base fee of the month, whole from its first day, and `usage_amount` the index lines.
const MONTH_BASIS = { price_table: "From this workspace's price table", hosted_price: "Hosted list price: base fee plus GB ingested", unpriced: "No price table is set" };

export function month(data, ctx) {
  const d = data || {};
  const currency = d.currency || "USD";
  const lines = d.lines || [];
  const priced = d.basis !== "unpriced" && d.amount !== null;
  const basis = MONTH_BASIS[d.basis] || "Estimated infrastructure cost";
  const money = (value, decimals) => (priced || (value !== null && value !== undefined) ? formatMoney(value === undefined ? 0 : value, currency, decimals) : "\u2013");
  const byProfile = lines.some((line) => line.profile);
  const retention = (line) => (line.retention_days ? line.retention_days + " days" : line.retention_tier ? titleCase(String(line.retention_tier)) : "Not set");
  const tier = (line) => (byProfile ? (line.profile ? titleCase(String(line.profile)) : "Not set") : retention(line));
  // GB, since the rate is per GB; a figure that would read 0.00 GB is given in MB or
  // KB (a small workspace ingests thousandths of a GB).
  const gb = (value) => formatVolume(value || 0);
  // Under a price table with a free allowance a part of each index is inside the
  // allowance of the month: the table then says how much of it is charged. Without an
  // allowance every GB is charged and the column would repeat "Ingested".
  const metered = lines.some((line) => (line.free_bytes || 0) > 0);
  const charged = (line) => gb((line.billable_bytes || 0) / 1e9);
  const base = priced && typeof d.base_amount === "number" && d.base_amount > 0;
  const baseHint = base
    ? (d.basis === "hosted_price" ? "Hosted list price: " : "") +
      formatMoney(d.base_amount, currency) + " base fee plus " +
      formatMoney(d.usage_amount || 0, currency) + " for the GB"
    : basis;
  const rate = (line) => (line.rate_per_gb === null || line.rate_per_gb === undefined ? "\u2013" : "× " + formatMoney(line.rate_per_gb, currency, 3));
  const table = h(
    "table",
    { class: "home-bill" },
    h("caption", { class: "sr-only" }, "This month by index"),
    h("thead", null, h("tr", null, h("th", { scope: "col" }, "Index"), h("th", { scope: "col" }, byProfile ? "Profile" : "Retention"), h("th", { scope: "col", class: "num" }, "Ingested"), metered ? h("th", { scope: "col", class: "num" }, "Charged") : null, h("th", { scope: "col", class: "num" }, "Rate per GB"), h("th", { scope: "col", class: "num" }, "Amount"))),
    h(
      "tbody",
      null,
      lines.map((line) =>
        h(
          "tr",
          null,
          h("th", { scope: "row" }, line.index || "No index", line.reason ? h("div", { class: "muted small home-bill-reason" }, line.reason) : null),
          h("td", null, tier(line)),
          h("td", { class: "num" }, gb(line.gb)),
          metered ? h("td", { class: "num" }, charged(line)) : null,
          h("td", { class: "num" }, rate(line)),
          h("td", { class: "num" }, formatMoney(line.amount, currency)),
        ),
      ),
    ),
    h(
      "tfoot",
      null,
      // The base fee is a line of its own above the total, so the lines add up to it.
      base
        ? h(
            "tr",
            { class: "home-bill-base" },
            h("th", { scope: "row", colspan: metered ? 5 : 4 }, "Base fee of the month"),
            h("td", { class: "num" }, formatMoney(d.base_amount, currency)),
          )
        : null,
      h("tr", null, h("th", { scope: "row", colspan: 2 }, "Total so far"), h("td", { class: "num" }, gb(d.gb_ingested)), metered ? h("td", { class: "num" }, gb(lines.reduce((sum, line) => sum + (line.billable_bytes || 0), 0) / 1e9)) : null, h("td", null), h("td", { class: "num home-bill-total" }, money(d.amount))),
    ),
  );
  const projectedGb = d.projected_gb === null || d.projected_gb === undefined ? null : formatNumber(d.projected_gb, 1) + " GB at this pace";
  const tiles = h(
    "div",
    { class: "home-tiles" },
    statTile({ label: "Ingested", value: gb(d.gb_ingested), hint: typeof d.free_gb_per_month === "number" && d.free_gb_per_month > 0 ? "The first " + formatNumber(d.free_gb_per_month) + " GB of a month are free" : undefined }),
    statTile({ label: "Amount so far", value: money(d.amount), hint: baseHint }),
    priced
      ? statTile({ label: "Projected for the month", value: money(d.projected_amount), hint: projectedGb || "Too early in the month to project" })
      : statTile({ label: "Projected for the month", value: d.projected_gb === null || d.projected_gb === undefined ? "\u2013" : Number(d.projected_gb) === 0 ? "Under 0.1 GB" : formatNumber(d.projected_gb, 1) + " GB", hint: "At this pace" }),
  );
  // The server's note says what is missing (no price table, an index with no rate).
  const note = d.note ? h("p", { class: "muted small home-month-note" }, d.note) : !priced ? h("p", { class: "muted small home-month-note" }, "Set a price table in Settings to see an amount.") : d.complete === false ? h("p", { class: "muted small home-month-note" }, "Some indexes have no rate, so the total leaves them out.") : null;
  // The server's note explains its own formula; without one, the general rule is shown.
  const formula = d.note ? null : h("p", { class: "home-formula" }, "Amount = the base fee of the price table, when it has one, + GB ingested × the rate for the index's retention. Queries, users, rules and alerts are not metered.");
  return card("month", "This month", h("div", null, tiles, note, lines.length ? h("div", { class: "home-bill-scroll", role: "region", "aria-label": "Monthly usage table", tabindex: "0" }, table) : null, formula), { meta: d.month || "", action: ctx.can("usage:read") ? more("Usage", ctx.href("/settings/usage")) : null });
}

// An audit event's outcome is success, failure or denied. Success is the normal case and
// gets no badge.
export function outcomeBadge(outcome) {
  if (outcome === "denied") return h("span", null, " ", badge("Denied", { tone: "danger" }));
  if (outcome === "failure") return h("span", null, " ", badge("Failed", { tone: "warn" }));
  return null;
}

// Recent activity: a sentence for each thing that was done. Every row opens that entry
// in the audit log, for a caller who may read it.
export function recentActivity(data, ctx) {
  const items = withoutEchoes((data && data.items) || []).slice(0, 10);
  if (items.length === 0) return null; // hidden when empty
  const mayAudit = ctx.can("audit:read");
  const me = ctx.store && ctx.store.get("me");
  const names = {};
  if (me && me.user && me.user.id) names[me.user.id] = me.user.name || me.user.display_name || me.user.username;
  const list = h("ul", { class: "home-activity" });
  const draw = () => {
    clear(list);
    for (const item of items) {
      const text = activitySentence(item, names);
      const query = { entry: item.id || null, action: item.action || null, actor: item.actor || null };
      list.appendChild(
        h(
          "li",
          { class: "home-activity-row" },
          h("span", { class: "home-activity-text" }, mayAudit && item.id ? h("a", { href: ctx.href("/settings/audit", query), title: "Open this entry in the audit log" }, text) : text, outcomeBadge(item.outcome)),
          h("time", { class: "home-activity-age", datetime: item.at, title: formatDateTime(Date.parse(item.at)) }, formatAge(item.at)),
        ),
      );
    }
  };
  draw();
  // A record can name a person by id alone. Someone who may list users sees the name.
  if (unnamedPeople(items, names).length && ctx.can("users:read")) {
    everyPage((query) => ctx.api.listUsers(query, { cancelKey: "home-people" }), { limit: 500 }).then(
      (found) => {
        for (const user of (found && found.items) || []) if (user.id) names[user.id] = user.name || user.display_name || user.username;
        draw();
      },
      () => {},
    );
  }
  return card("recent_activity", "Recent activity", list, { action: ctx.can("audit:read") ? more("Audit log", ctx.href("/settings/audit")) : null });
}

// "Connect a source" for a caller who may; otherwise who to ask. A button that leads to
// a refusal is not offered.
function connectAction(ctx) {
  return ctx.can("connections:write") ? { action: { label: "Connect a source", href: ctx.href("/connections") } } : { note: "Connecting a source needs connections:write. Ask an administrator." };
}

// A day's size in the unit that fits it: a small deployment's day is KB or MB, and
// "0.00 GB" would say nothing. The server sends GB to three places, so a day with
// events and a size of 0 is one of less than a megabyte.
// GB of a {gb, bytes, events} figure. Bytes are exact; `gb` is rounded to three places
// by the server, so a small day arrives as 0.
export function gbOf(figure) {
  const f = figure || {};
  const bytes = typeof f.bytes === "number" ? f.bytes : typeof f.bytes_ingested === "number" ? f.bytes_ingested : null;
  return bytes === null ? Number(f.gb) || 0 : bytes / 1e9;
}

function sizeText(gb, events) {
  const n = Number(gb) || 0;
  if (n === 0 && Number(events) > 0) return "Under 1 MB";
  return formatSize(n);
}

// Connection health: the one panel an ingest-only caller sees.
export function connections(data, ctx) {
  const items = (data && data.items) || [];
  const open = ctx.can("connections:read");
  if (items.length === 0) {
    return card("connections", "Connections", emptyState(Object.assign({ compact: true, icon: "plug", title: "No connections yet", body: "Connect a source to start collecting events." }, connectAction(ctx))), { wide: true });
  }
  const list = h("ul", { class: "home-connections" });
  for (const item of items) {
    list.appendChild(
      h(
        "li",
        { class: "home-connection" },
        h("span", { class: "home-attention-status" }, statusDot(item.status)),
        h("div", { class: "home-attention-text" }, open ? h("a", { class: "home-attention-title", href: ctx.href("/connections/" + encodeURIComponent(item.id)) }, item.name) : h("span", { class: "home-attention-title" }, item.name), h("p", { class: "home-attention-detail" }, item.reason || "")),
        h("span", { class: "home-attention-age" }, item.last_event_at ? "last event " + formatAge(item.last_event_at) : "no events yet"),
      ),
    );
  }
  return card("connections", "Connection health", list, { wide: true, action: open ? more("Connections", ctx.href("/connections")) : null });
}

export const PANEL_TITLES = Object.freeze({
  needs_attention: "Needs attention",
  getting_started: "Getting started",
  ingest: "Ingest",
  alerts: "Alerts",
  top_entities: "Top entities",
  coverage: "Detection coverage",
  month: "This month",
  recent_activity: "Recent activity",
  connections: "Connection health",
});

// A panel the server could not fill (GET /v1/home `reasons`): the title and the reason,
// never a chart of zeros for something that is not running.
export function unavailable(name, reason) {
  const title = PANEL_TITLES[name] || titleCase(String(name).replace(/_/g, " "));
  const node = card(name, title, emptyState({ compact: true, icon: "info", title: "Not available", note: reason || "This panel could not be loaded." }));
  node.classList.add("home-unavailable");
  node.dataset.unavailable = "true";
  return node;
}

export const PANELS = Object.freeze({
  needs_attention: needsAttention,
  getting_started: gettingStarted,
  ingest,
  alerts,
  top_entities: topEntities,
  coverage,
  month,
  recent_activity: recentActivity,
  connections,
});
