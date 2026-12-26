// Alert response times. The server stamps when an alert was opened, first acknowledged
// and first resolved, and says for each alert when it is due and whether it is late
// (`alert.sla`, src/trailgrep/detect/sla.py). This file only words what the server sent:
//
//   alert.sla = {breached, at_risk, acknowledge_due_at, acknowledge_breached,
//                acknowledge_seconds, resolve_due_at, resolve_breached, resolve_seconds}
//
// and draws the answers of GET /v1/alerts/metrics: how long alerts waited, how many met
// their target, and how old the open ones are, in total and by severity.

import { h, replace } from "../../lib/dom.js";
import { formatDuration, formatNumber } from "../../lib/format.js";
import { badge, notice, severityPill, statTile, table } from "../../components/index.js";
import { exactTime, section } from "./kit.js";

const KINDS = [
  { id: "acknowledge", verb: "Acknowledge", done: "Acknowledged" },
  { id: "resolve", verb: "Resolve", done: "Resolved" },
];
const AGES = [
  ["under_1h", "Under 1 hour"],
  ["1h_to_4h", "1 to 4 hours"],
  ["4h_to_1d", "4 hours to 1 day"],
  ["1d_to_7d", "1 to 7 days"],
  ["over_7d", "Over 7 days"],
];

// 754 -> "12 m", 7300 -> "2 h", 200000 -> "2 d". One unit: this goes in a badge.
export function shortSpan(seconds) {
  const n = Math.max(0, Number(seconds) || 0);
  if (n < 60) return "under 1 m";
  if (n < 3600) return Math.floor(n / 60) + " m";
  if (n < 86400 * 2) return Math.floor(n / 3600) + " h";
  return Math.floor(n / 86400) + " d";
}

// The step of an alert that is still to come and has a target: the next thing due.
function waitingFor(sla) {
  for (const kind of KINDS) {
    if (sla[kind.id + "_due_at"] && (sla[kind.id + "_seconds"] === null || sla[kind.id + "_seconds"] === undefined)) return kind;
  }
  return null;
}

// What to say about an alert's response time in one badge, or null when its severity
// has no target. `nowMs` is the clock (for tests); the server decides breached/at risk.
//   {state: "breached" | "at_risk" | "due" | "met", label, tone, title}
export function slaInfo(alert, nowMs) {
  const sla = alert && alert.sla;
  if (!sla || (!sla.acknowledge_due_at && !sla.resolve_due_at)) return null;
  if (sla.breached) {
    const late = KINDS.filter((kind) => sla[kind.id + "_breached"]);
    const what = late.map((kind) => kind.verb.toLowerCase() + " by " + exactTime(sla[kind.id + "_due_at"])).join(" and ");
    return { state: "breached", label: "SLA breached", tone: "danger", title: "This alert missed its target: " + what + "." };
  }
  const next = waitingFor(sla);
  if (!next) return { state: "met", label: "Within target", tone: "ok", title: "Acknowledged and resolved within the target for its severity." };
  const due = Date.parse(sla[next.id + "_due_at"]);
  const left = (due - (nowMs === undefined ? Date.now() : nowMs)) / 1000;
  const label = left > 0 ? "Due in " + shortSpan(left) : "Due now";
  const title = next.verb + " by " + exactTime(sla[next.id + "_due_at"]) + (sla.at_risk ? ". Most of the time allowed has passed." : ".");
  return { state: sla.at_risk ? "at_risk" : "due", label, tone: sla.at_risk ? "warn" : "neutral", title };
}

// The badge for a list row or the head of the alert page. `quiet` leaves out "Within
// target": in a queue only what is late or due is worth a badge.
export function slaBadge(alert, opts) {
  const info = slaInfo(alert, opts && opts.now);
  if (!info || (opts && opts.quiet && info.state === "met")) return null;
  return h("span", { class: "alerts-sla alerts-sla-" + info.state }, badge(info.label, { tone: info.tone, title: info.title }));
}

// Rows for the alert's Details list: each target, and how the alert did against it.
export function slaFacts(alert) {
  const sla = alert && alert.sla;
  if (!sla) return [];
  const rows = [];
  for (const kind of KINDS) {
    const due = sla[kind.id + "_due_at"];
    if (!due) continue;
    const took = sla[kind.id + "_seconds"];
    const late = Boolean(sla[kind.id + "_breached"]);
    const said = took === null || took === undefined ? (late ? "not yet, and the target has passed" : "not yet") : kind.done.toLowerCase() + " after " + formatDuration(took * 1000) + (late ? ", after the target" : ", within the target");
    rows.push({ key: kind.verb + " by", value: exactTime(due) + ": " + said });
  }
  return rows;
}

const span = (seconds) => (seconds === null || seconds === undefined ? "\u2013" : formatDuration(seconds * 1000));
const share = (part) => (part && typeof part.met_percent === "number" ? formatNumber(Math.round(part.met_percent)) + "%" : "\u2013");
const judged = (part) => (part ? (part.met || 0) + (part.breached || 0) : 0);

function ageList(byAge) {
  const ages = byAge || {};
  return h(
    "ul",
    { class: "alerts-ages", "aria-label": "Open alerts by age" },
    AGES.map(([key, label]) => h("li", null, h("span", { class: "alerts-ages-count num" }, formatNumber(ages[key] || 0)), " ", h("span", { class: "muted" }, label))),
  );
}

// metricsStrip(ctx) -> the block above the queue. It reads GET /v1/alerts/metrics once
// (grouped by severity, the last 30 days by the server's default) and fails on its own:
// the queue below does not wait for it.
export function metricsStrip(ctx) {
  const body = h("div", { class: "alerts-metrics-body", "aria-live": "polite" }, h("p", { class: "muted" }, "Reading response times\u2026"));
  const el = section("Response times", body, { class: "alerts-metrics", meta: "Alerts opened in the last 30 days" });

  function show(found) {
    const totals = found.totals || {};
    const sla = totals.sla || {};
    const ack = totals.time_to_acknowledge || {};
    const fix = totals.time_to_resolve || {};
    const late = ((sla.acknowledge || {}).breached || 0) + ((sla.resolve || {}).breached || 0);
    if (!totals.opened) {
      body.replaceChildren(h("p", { class: "muted" }, "No alert was opened in the last 30 days, so there is nothing to measure yet."));
      return;
    }
    const tiles = h(
      "div",
      { class: "alerts-metrics-tiles" },
      statTile({ label: "Median time to acknowledge", value: span(ack.median_seconds), hint: ack.count ? formatNumber(ack.count) + " acknowledged, 9 in 10 within " + span(ack.p90_seconds) : "None acknowledged yet" }),
      statTile({ label: "Median time to resolve", value: span(fix.median_seconds), hint: fix.count ? formatNumber(fix.count) + " resolved, 9 in 10 within " + span(fix.p90_seconds) : "None resolved yet" }),
      statTile({ label: "Acknowledged within target", value: share(sla.acknowledge), hint: judged(sla.acknowledge) ? formatNumber((sla.acknowledge || {}).met || 0) + " of " + formatNumber(judged(sla.acknowledge)) + " with a target" : "No alert had a target" }),
      statTile({ label: "Resolved within target", value: share(sla.resolve), hint: judged(sla.resolve) ? formatNumber((sla.resolve || {}).met || 0) + " of " + formatNumber(judged(sla.resolve)) + " with a target" : "No alert had a target" }),
    );
    const groups = (found.groups || []).filter((group) => group.opened);
    const bySeverity = groups.length
      ? h(
          "details",
          { class: "alerts-metrics-groups" },
          h("summary", null, "By severity"),
          table({
            label: "Response times by severity",
            rows: groups,
            rowKey: "key",
            virtual: false,
            columns: [
              { key: "key", label: "Severity", width: 110, render: (group) => severityPill(group.key) },
              { key: "opened", label: "Opened", width: 80, align: "right", render: (group) => formatNumber(group.opened || 0) },
              { key: "ack", label: "Median to acknowledge", primary: true, minWidth: 150, render: (group) => span((group.time_to_acknowledge || {}).median_seconds) },
              { key: "fix", label: "Median to resolve", width: 150, render: (group) => span((group.time_to_resolve || {}).median_seconds) },
              { key: "ack_met", label: "Acknowledged in time", width: 150, align: "right", render: (group) => share((group.sla || {}).acknowledge) },
              { key: "fix_met", label: "Resolved in time", width: 130, align: "right", render: (group) => share((group.sla || {}).resolve) },
              { key: "open", label: "Open", width: 70, align: "right", render: (group) => formatNumber(group.open || 0) },
            ],
          }),
        )
      : null;
    replace(
      body,
      tiles,
      h("div", { class: "alerts-metrics-open" }, h("h3", { class: "alerts-metrics-sub" }, formatNumber(totals.open || 0) + " open, by age"), ageList(totals.open_by_age)),
      late ? h("p", { class: "alerts-metrics-late" }, h("a", { href: ctx.href("/alerts", { status: "all", sla: "breached" }) }, "Show the alerts that missed a target")) : null,
      bySeverity,
      (found.problems || []).length ? notice("The response targets have a problem, so the defaults are used: " + found.problems.join(" "), { tone: "warn" }) : null,
    );
  }

  async function load() {
    try {
      show(await ctx.api.getAlertMetrics({ group_by: "severity" }, { cancelKey: "alert-metrics" }));
    } catch (err) {
      if (err && err.cancelled) return;
      body.replaceChildren(notice("Could not read the response times: " + ((err && err.message) || "the server did not answer") + ".", { tone: "warn", action: { label: "Retry", onClick: load } }));
    }
  }

  load();
  el.reload = load;
  return el;
}
