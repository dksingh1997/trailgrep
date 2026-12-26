// The alert queue's filters: read from the URL, turned into the query string of
// GET /v1/alerts, and described as chips. Pure functions, no DOM.
//
// URL                     API
//   status=open|acknowledged|closed|all (default open; comma list allowed)   status
//   severity=high or critical,high                                          severity
//   rule=<rule id>                                                           rule_id
//   assignee=me|none|<username>                                              assignee
//   tag=<tag>                                                                tag
//   start, end (only when the URL carries start)                             start, end

import { rangeLabel } from "../../lib/time.js";
import { words } from "./kit.js";

export const ALERT_STATUSES = Object.freeze(["open", "acknowledged", "closed"]);
export const ALERT_SEVERITIES = Object.freeze(["critical", "high", "medium", "low", "info"]);
export const RESOLUTIONS = Object.freeze([
  { value: "true_positive", label: "True positive", hint: "A real threat that needed a response." },
  { value: "false_positive", label: "False positive", hint: "The rule matched activity that is not a threat." },
  { value: "benign", label: "Benign", hint: "Real activity that was expected or allowed." },
  { value: "duplicate", label: "Duplicate", hint: "Already covered by another alert or case." },
]);
export const TIME_PRESETS = Object.freeze([
  { value: "-1h", label: "Last hour" },
  { value: "-24h", label: "Last 24 hours" },
  { value: "-7d", label: "Last 7 days" },
  { value: "-30d", label: "Last 30 days" },
]);
export const PAGE_SIZE = 50;
// GET /v1/alerts?sla= takes these two.
export const SLA_FILTERS = Object.freeze(["breached", "at_risk"]);

function listOf(text, allowed) {
  const out = [];
  for (const part of String(text || "").split(",")) {
    const value = part.trim().toLowerCase();
    if (value && (!allowed || allowed.includes(value)) && !out.includes(value)) out.push(value);
  }
  return out;
}

// The caller's name as alerts store it (assignee, acknowledged_by, note author).
export function myName(me) {
  const user = (me && me.user) || {};
  return user.username || user.name || user.email || "";
}

export function filtersFromQuery(query) {
  const q = query || {};
  const raw = String(q.status === undefined ? "open" : q.status).trim().toLowerCase();
  const status = raw === "all" || raw === "" ? [] : listOf(raw, ALERT_STATUSES);
  return {
    status: raw === "all" || raw === "" ? [] : status.length ? status : ["open"],
    severity: listOf(q.severity, ALERT_SEVERITIES),
    rule: String(q.rule || "").trim(),
    assignee: String(q.assignee || "").trim(),
    tag: String(q.tag || "").trim(),
    // Response time: alerts that missed a target, or are close to missing one.
    sla: SLA_FILTERS.includes(String(q.sla || "")) ? String(q.sla) : "",
    start: q.start ? String(q.start) : "",
    end: q.start ? String(q.end || "now") : "",
  };
}

// The query string of GET /v1/alerts for these filters.
export function apiParams(filters, me, cursor) {
  const out = { limit: PAGE_SIZE };
  if (filters.status.length) out.status = filters.status.join(",");
  if (filters.severity.length) out.severity = filters.severity.join(",");
  if (filters.rule) out.rule_id = filters.rule;
  if (filters.assignee) out.assignee = filters.assignee === "me" ? myName(me) : filters.assignee;
  if (filters.tag) out.tag = filters.tag;
  if (filters.sla) out.sla = filters.sla;
  if (filters.start) {
    out.start = filters.start;
    out.end = filters.end || "now";
  }
  if (cursor) out.cursor = cursor;
  return out;
}

// The value of the status control: one status, or "all".
export function statusValue(filters) {
  return filters.status.length === 1 ? filters.status[0] : filters.status.length === 0 ? "all" : filters.status.join(",");
}

export function timeValue(filters) {
  if (!filters.start) return "";
  const preset = TIME_PRESETS.find((p) => p.value === filters.start && (filters.end === "now" || !filters.end));
  return preset ? preset.value : "custom";
}

// Active filters as [{key, label, patch}] where patch removes the filter from the URL.
// The status filter is shown by its own control, so it gets no chip.
export function filterChips(filters) {
  const chips = [];
  if (filters.severity.length) chips.push({ key: "severity", label: "Severity: " + filters.severity.map(words).join(", "), patch: { severity: null } });
  if (filters.rule) chips.push({ key: "rule", label: "Rule: " + filters.rule, patch: { rule: null } });
  if (filters.assignee) {
    const who = filters.assignee === "me" ? "me" : filters.assignee === "none" ? "nobody" : filters.assignee;
    chips.push({ key: "assignee", label: "Assigned to: " + who, patch: { assignee: null } });
  }
  if (filters.tag) chips.push({ key: "tag", label: "Tag: " + filters.tag, patch: { tag: null } });
  if (filters.sla) chips.push({ key: "sla", label: filters.sla === "breached" ? "Missed a response target" : "Close to a response target", patch: { sla: null } });
  if (filters.start) chips.push({ key: "time", label: "Raised: " + rangeLabel({ start: filters.start, end: filters.end || "now" }), patch: { start: null, end: null } });
  return chips;
}

export function hasFilters(filters) {
  return filterChips(filters).length > 0 || !(filters.status.length === 1 && filters.status[0] === "open");
}

// What the queue says when nothing matches, by what was asked for.
export function emptyWords(filters) {
  if (filterChips(filters).length) return { title: "No alerts match these filters", body: "Remove a filter to see more." };
  const status = statusValue(filters);
  if (status === "open") return { title: "No open alerts", body: "Nothing is waiting. Rules keep watching; a new alert shows here as soon as one fires." };
  if (status === "all") return { title: "No alerts yet", body: "Alerts appear here when an active detection rule matches events." };
  return { title: "No " + words(status).toLowerCase() + " alerts", body: "Alerts in other states are one click away." };
}

// The query that shows the events behind an alert: the rule's query without its
// aggregation is not known here, so the search is the group value in the alert's window.
export function alertSearch(alert) {
  const why = alert.why || {};
  const query = String(why.query || "").trim();
  return { query, start: alert.window_start || alert.first_event_at || "", end: alert.window_end || alert.last_event_at || "" };
}

// The exception filter that silences exactly this alert's group: field="value" for each
// grouped field.
export function exceptionFilter(alert, quote) {
  const group = alert.group && typeof alert.group === "object" ? alert.group : {};
  const parts = Object.keys(group).map((field) => (/^[A-Za-z_][\w.]*$/.test(field) ? field : "`" + field + "`") + "=" + quote(group[field]));
  return parts.join(" ");
}
