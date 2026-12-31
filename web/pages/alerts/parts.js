// The blocks of the alert page. Each takes the alert as GET /v1/alerts/{id} returns it
// and gives back a node; nothing here calls the API.

import { h } from "../../lib/dom.js";
import { formatNumber } from "../../lib/format.js";
import { badge, button, chip, codeBlock, emptyState, jsonTree, kvList, severityPill } from "../../components/index.js";
import { ENTITY_KIND_LABELS, alertStatus, entityHref, exactTime, searchHref, section, timeAgo, words } from "./kit.js";
import { slaFacts } from "./sla.js";
import { alertSearch } from "./model.js";

// What the server says when it withheld part of an alert (trailgrep.server.visibility).
// The alert carries the sentence itself as `redacted_note`; this is the fallback.
export const REDACTED_NOTE = "Some details of this alert are hidden because your role hides fields the rule uses.";

// True when the server withheld this part: sample_events, group, title, fields or
// runbook_url.
export function withheld(alert, part) {
  return Array.isArray(alert && alert.redacted) && alert.redacted.includes(part);
}

// The line that stands where a withheld part would have been.
function hiddenLine(text) {
  return h("p", { class: "alerts-withheld" }, badge("Hidden by your role", { tone: "warn" }), " ", text);
}

// Why it fired: the sentence, the rule and its query, and the way into Search.
export function whySection(ctx, alert, actions) {
  const why = alert.why || {};
  const search = alertSearch(alert);
  const rows = [
    { key: "Rule", value: why.rule_name || alert.rule_name || alert.rule_id, href: ctx.can("rules:read") ? ctx.href("/detections/" + encodeURIComponent(alert.rule_id)) : null },
    { key: "Window", value: why.window },
    { key: "Threshold", value: why.threshold === null || why.threshold === undefined ? "Any match" : String(why.threshold) },
    // `partial`: the alert was raised from a part of its window, so the number is a lower bound.
    { key: "Matching events", value: (alert.partial ? "At least " : "") + formatNumber(why.count === undefined ? alert.count || 0 : why.count) },
    { key: "Evaluated", value: why.mode === "stream" ? "As events arrive" : why.mode ? words(why.mode) : null },
    { key: "Looked at", value: alert.window_start ? exactTime(alert.window_start) + " to " + exactTime(alert.window_end) : null },
  ];
  const links = h(
    "div",
    { class: "alerts-why-actions" },
    search.query && ctx.can("query:run") ? button({ label: "Open in Search", icon: "search", size: "sm", href: searchHref(ctx, search.query, { start: search.start, end: search.end }) }) : null,
    alert.runbook_url ? button({ label: "Runbook", size: "sm", href: alert.runbook_url, external: true }) : null,
    actions || null,
  );
  const runbook = withheld(alert, "runbook_url") ? hiddenLine("The link to the runbook is made from a field your role masks.") : null;
  return section(
    "Why it fired",
    [h("p", { class: "alerts-why-text" }, why.text || "The rule matched."), kvList(rows, { columns: 2 }), search.query ? codeBlock(search.query, { label: "Rule query", wrap: true }) : null, links, runbook],
    { class: "alerts-why" },
  );
}

// The values the alert was grouped by, and the fields the rule chose to show.
export function valuesSection(ctx, alert) {
  const rows = [];
  const group = alert.group && typeof alert.group === "object" ? alert.group : {};
  for (const field of Object.keys(group)) rows.push({ key: field, value: group[field], mono: true, copy: true });
  for (const item of alert.fields || []) rows.push({ key: item.label, value: item.value, mono: true });
  const hidden = [
    withheld(alert, "group") ? hiddenLine("One or more of the values this alert is grouped by.") : null,
    withheld(alert, "fields") ? hiddenLine("One or more of the fields the rule shows with the alert.") : null,
  ].filter(Boolean);
  if (rows.length === 0 && hidden.length === 0) return null;
  return section("Grouped values", [rows.length ? kvList(rows) : null, hidden], { meta: alert.group_field ? "Grouped by " + alert.group_field : null });
}

function eventSummary(event) {
  const parts = [event._type, event.eventName || event.action || event.event_type || event.message].filter(Boolean);
  return parts.join(" \u00b7 ") || "Event";
}

// Sample of the events that matched. Each opens as a tree; nothing is built from text.
export function eventsSection(ctx, alert) {
  const events = alert.sample_events || [];
  const search = alertSearch(alert);
  const body = events.length
    ? h(
        "ul",
        { class: "alerts-events" },
        events.map((event, i) =>
          h(
            "li",
            null,
            h("details", { class: "alerts-event", open: i === 0 }, h("summary", null, h("span", { class: "mono" }, event._time ? exactTime(event._time) : "No time"), " ", h("span", { class: "muted" }, eventSummary(event))), jsonTree(event, { expandDepth: 1 })),
          ),
        ),
      )
    : emptyState({ compact: true, title: "No sample events were kept", body: "The alert stores a few matching events when it is raised.", note: search.query ? "Open the rule's query in Search to see them." : "This alert carries no query to search with." });
  const total = alert.count || events.length;
  const hidden = withheld(alert, "sample_events") ? hiddenLine(events.length ? "Some fields of these events. The events are shown without them." : "The events that matched.") : null;
  return section("Matching events", [hidden, events.length || !hidden ? body : null], { meta: events.length ? "Showing " + events.length + " of " + (alert.partial ? "at least " : "") + formatNumber(total) : null });
}

// What happened to the alert, oldest first, from the times the alert carries.
export function timelineItems(alert) {
  const items = [];
  const add = (at, text, who) => {
    if (at) items.push({ at, text, who: who || null });
  };
  add(alert.first_event_at, alert.count > 1 ? "First matching event" : "Matching event");
  if (alert.count > 1 && alert.last_event_at !== alert.first_event_at) add(alert.last_event_at, "Last matching event");
  add(alert.created_at, "Alert raised by " + (alert.rule_name || alert.rule_id || "a rule"));
  for (const d of alert.deliveries || []) add(d.at || d.time || d.sent_at, "Sent to " + (d.sink_name || d.sink || d.sink_id || "a destination") + (d.status ? ": " + words(d.status).toLowerCase() : ""));
  add(alert.acknowledged_at, "Acknowledged", alert.acknowledged_by);
  for (const note of alert.notes || []) add(note.at || note.time, "Note: " + note.text, note.author);
  add(alert.closed_at, "Closed" + (alert.resolution ? " as " + words(alert.resolution).toLowerCase() : ""), alert.closed_by);
  return items.sort((a, b) => Date.parse(a.at) - Date.parse(b.at));
}

export function timelineSection(ctx, alert) {
  const items = timelineItems(alert);
  return section(
    "Timeline",
    h(
      "ol",
      { class: "alerts-timeline" },
      items.map((item) => h("li", { class: "alerts-timeline-item" }, h("time", { class: "mono", datetime: item.at }, exactTime(item.at)), h("span", { class: "alerts-timeline-text" }, item.text), item.who ? h("span", { class: "muted" }, " by " + item.who) : null)),
    ),
  );
}

export function notesList(alert) {
  const notes = alert.notes || [];
  if (notes.length === 0) return h("p", { class: "muted alerts-no-notes" }, "No notes yet.");
  return h(
    "ul",
    { class: "alerts-notes" },
    notes.map((note) => h("li", { class: "alerts-note" }, h("p", { class: "alerts-note-head" }, h("strong", null, note.author || "Someone"), " ", timeAgo(note.at || note.time)), h("p", { class: "alerts-note-text" }, note.text))),
  );
}

// The side panel: status, who has it, where it belongs.
export function detailsSection(ctx, alert) {
  const tags = (alert.tags || []).length ? h("span", { class: "alerts-tags" }, alert.tags.map((tag) => chip(tag, { href: ctx.href("/alerts", { status: "all", tag }) }))) : null;
  return section(
    "Details",
    kvList([
      { key: "Status", value: alertStatus(alert.status) },
      alert.resolution ? { key: "Resolution", value: words(alert.resolution) } : null,
      { key: "Severity", value: severityPill(alert.severity) },
      { key: "Assignee", value: alert.assignee || "Nobody" },
    ]
      .concat(slaFacts(alert))
      .concat([
      { key: "Case", value: alert.case_id ? (ctx.can("cases:read") ? h("a", { href: ctx.href("/alerts/cases/" + encodeURIComponent(alert.case_id)) }, "Open the case") : "In a case") : "Not in a case" },
      { key: "Source", value: alert.source_type, mono: true },
      { key: "Tags", value: tags },
      { key: "Raised", value: timeAgo(alert.created_at, { exact: true }) },
      { key: "Updated", value: timeAgo(alert.updated_at) },
      { key: "Alert id", value: alert.id, mono: true, copy: true },
    ])),
  );
}

// Entities the alert names, each a link to its page when the kind has one.
export function entitiesSection(ctx, alert) {
  const entities = alert.entities || [];
  const canOpen = ctx.can("entities:read");
  const body = entities.length
    ? h(
        "ul",
        { class: "alerts-entities" },
        entities.map((entity) => {
          const href = canOpen ? entityHref(ctx, entity.kind, entity.value) : null;
          return h("li", null, badge(ENTITY_KIND_LABELS[entity.kind] || words(entity.kind || "value")), " ", href ? h("a", { class: "mono", href }, String(entity.value)) : h("span", { class: "mono" }, String(entity.value)), entity.field ? h("span", { class: "muted" }, " from " + entity.field) : null);
        }),
      )
    : withheld(alert, "group")
      ? hiddenLine("Who or what this alert is about: the values it is grouped by.")
      : h("p", { class: "muted" }, "The rule does not group by a user, address, host or key.");
  return section("Entities involved", body);
}

// Earlier alerts of the same rule for the same group, and the way to all of the rule's.
export function relatedSection(ctx, alert) {
  const earlier = alert.earlier || [];
  const list = earlier.length
    ? h(
        "ul",
        { class: "alerts-related" },
        earlier.map((item) => h("li", null, h("a", { href: ctx.href("/alerts/" + encodeURIComponent(item.id)) }, item.title || item.id), " ", alertStatus(item.status), item.resolution ? h("span", { class: "muted" }, " " + words(item.resolution)) : null, " ", timeAgo(item.created_at))),
      )
    : h("p", { class: "muted" }, "No other alert of this rule for the same values.");
  return section("Related alerts", [list, h("p", null, h("a", { href: ctx.href("/alerts", { status: "all", rule: alert.rule_id }) }, "All alerts of this rule"))]);
}
