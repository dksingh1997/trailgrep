// The blocks of the entity page. Each takes what GET /v1/entities/{kind}/{value} (or its
// timeline) returns and gives back a node; nothing here calls the API.

import { h } from "../../lib/dom.js";
import { formatNumber, plural } from "../../lib/format.js";
import { formatDateTime } from "../../lib/time.js";
import { badge, chartFrame, emptyState, kvList, notice, severityPill, stackedBars, statTile, table, truthMarks } from "../../components/index.js";
import { ENTITY_KIND_LABELS, alertStatus, caseStatus, entityHref, exactTime, searchHref, section, timeAgo, words } from "../alerts/kit.js";

function seen(iso) {
  return iso ? exactTime(iso) : "Not seen in this window";
}

function dayLabel(iso, spanSeconds) {
  const ms = Date.parse(iso);
  if (Number.isNaN(ms)) return String(iso);
  const text = formatDateTime(ms, { utc: true });
  // A daily bucket needs the day only ("21 Nov"); shorter buckets keep the time.
  return spanSeconds >= 86400 ? text.split(",")[0].replace(/ \d{4}$/, "") : text.replace(" UTC", "");
}

// When the window holds nothing but the entity was seen before it, the server says when
// (`last_seen_before_window`: a time, or an object with `at`). The page then offers the
// period that holds it: as long as the window that was asked for, ending just after.
export function beforeWindow(entity) {
  const raw = entity && entity.last_seen_before_window;
  const at = raw && typeof raw === "object" ? raw.at || raw.time || raw.last_seen_at : raw;
  const ms = Date.parse(at);
  if (!at || Number.isNaN(ms) || (entity.events || 0) > 0) return null;
  const win = entity.window || {};
  const span = Date.parse(win.end) - Date.parse(win.start);
  const length = Number.isFinite(span) && span > 0 ? span : 7 * 86400000;
  const end = Math.ceil((ms + 1000) / 60000) * 60000;
  return { at: String(at), start: new Date(end - length).toISOString(), end: new Date(end).toISOString() };
}

// The server's sentence for a figure that is a lower bound: `partial_notes` holds one
// under the name of each such field (`events`, `events_7d`, `sources`, `activity`,
// `first_seen_at`, `alerts`, `cases`, `risk`). "" when the figure is whole.
export function partialNote(entity, name) {
  const notes = (entity && entity.partial_notes) || {};
  return typeof notes[name] === "string" ? notes[name] : "";
}

function partialNotice(entity, name) {
  const text = partialNote(entity, name);
  return text ? notice(text, { tone: "warn" }) : null;
}

const atLeast = (entity, name, number) => (partialNote(entity, name) ? "At least " : "") + formatNumber(number || 0);

// The numbers at the top and the window they were counted over. A number the server
// calls a lower bound reads "At least", with the server's reason below; a server that
// says `partial` and names no field gets the page's own sentence.
export function summarySection(ctx, entity) {
  const win = entity.window || {};
  const before = beforeWindow(entity);
  const said = [];
  for (const name of ["events", "events_7d"]) {
    const text = partialNote(entity, name);
    if (text && !said.includes(text)) said.push(text);
  }
  const named = Object.keys(entity.partial_notes || {}).length > 0;
  const firstSeen = partialNote(entity, "first_seen_at");
  const tiles = h(
    "div",
    { class: "entities-tiles" },
    statTile({ label: "Events in the window", value: atLeast(entity, "events", entity.events) }),
    statTile({ label: "Events, last 7 days", value: atLeast(entity, "events_7d", entity.events_7d) }),
    entity.alerts === null || entity.alerts === undefined ? null : statTile({ label: "Alerts, last 7 days", value: atLeast(entity, "alerts", entity.alerts_7d) }),
    statTile({ label: "Sources", value: formatNumber((entity.sources || []).length) }),
  );
  const rows = [
    { key: "Kind", value: ENTITY_KIND_LABELS[entity.kind] || entity.kind },
    { key: "Value", value: entity.value, mono: true, copy: true },
    { key: "First seen", value: seen(entity.first_seen_at), after: firstSeen ? h("span", { class: "muted small" }, " " + firstSeen) : null },
    { key: "Last seen", value: seen(entity.last_seen_at) },
    { key: "Window", value: win.start ? exactTime(win.start) + " to " + exactTime(win.end) : null },
  ];
  const earlier = before
    ? notice("No activity in this period. Last seen " + exactTime(before.at) + ".", { tone: "info", action: { label: "Show that period", href: ctx.href("/entities/" + entity.kind + "/" + encodeURIComponent(entity.value), { start: before.start, end: before.end }) } })
    : null;
  const lower = said.length ? notice(said.join(" "), { tone: "warn" }) : entity.partial && !named ? notice("The window holds more events than were read, so the counts are a lower bound.", { tone: "warn" }) : null;
  return section("Summary", [earlier, tiles, kvList(rows, { columns: 2 }), truthMarks(entity.meta), lower], { class: "entities-summary-card" });
}

// Events per period, stacked by source, with the same numbers as a table.
export function activityData(entity) {
  const buckets = entity.activity || [];
  const span = entity.activity_span_seconds || 86400;
  const names = [];
  for (const b of buckets) for (const name of Object.keys(b.sources || {})) if (!names.includes(name)) names.push(name);
  return {
    categories: buckets.map((b) => dayLabel(b.t, span)),
    series: names.map((name) => ({ name, values: buckets.map((b) => Number((b.sources || {})[name]) || 0) })),
  };
}

export function activitySection(ctx, entity) {
  const data = activityData(entity);
  if (data.series.length === 0) {
    // Counts that stopped at the scan limit and found nothing are not "no activity".
    return section("Activity", [partialNotice(entity, "activity"), emptyState({ compact: true, title: "No activity in this window", body: "No event names this " + (ENTITY_KIND_LABELS[entity.kind] || "entity").toLowerCase() + " between the dates above.", note: "A wider time range in Search may still find it." })]);
  }
  const chart = stackedBars({ categories: data.categories, series: data.series, label: "Events naming " + entity.value + " by source", height: 180, integer: true });
  const frame = chartFrame({ title: "Events by source", chart, legend: chart.legendItems(), tableData: chart.tableData() });
  return section("Activity", [frame, partialNotice(entity, "activity")], { meta: entity.activity_span_seconds >= 86400 ? "Per day, UTC" : null });
}

export function sourcesSection(ctx, entity) {
  const sources = entity.sources || [];
  if (sources.length === 0) return null;
  const columns = [
    { key: "type", label: "Source", primary: true, minWidth: 200, mono: true },
    { key: "events", label: "Events", width: 100, align: "right", render: (row) => formatNumber(row.events || 0) },
    { key: "first_seen_at", label: "First seen", width: 170, render: (row) => timeAgo(row.first_seen_at, { exact: true }) },
    { key: "last_seen_at", label: "Last seen", width: 170, render: (row) => timeAgo(row.last_seen_at, { exact: true }) },
  ];
  return section("Sources", [table({ columns, rows: sources, label: "Sources that name " + entity.value }), partialNotice(entity, "sources")], { meta: plural(sources.length, "source", "sources") });
}

// One row of the timeline: when, where from, what happened, who else was involved.
export function timelineRow(ctx, item) {
  const others = (item.entities || []).map((e) => {
    const href = entityHref(ctx, e.kind, e.value);
    const label = (e.role ? words(e.role) + ": " : "") + e.value;
    return h("li", null, href ? h("a", { class: "mono", href }, label) : h("span", { class: "mono" }, label));
  });
  return h(
    "li",
    { class: "entities-event" },
    h("div", { class: "entities-event-head" }, timeAgo(item.time, { exact: true }), badge(item.source_type || "unknown"), item.outcome ? badge(words(item.outcome), { tone: item.outcome === "failure" ? "danger" : item.outcome === "success" ? "ok" : "neutral" }) : null, item.role ? h("span", { class: "muted" }, "as " + item.role) : null),
    h("p", { class: "entities-event-text" }, item.summary || item.action || "Event"),
    others.length ? h("ul", { class: "entities-event-others", "aria-label": "Also in this event" }, others) : null,
  );
}

export function relatedSection(ctx, entity) {
  const related = entity.related || [];
  const sample = entity.related_sample || {};
  if (related.length === 0) {
    return section("Related entities", emptyState({ compact: true, title: "Nothing else appears with it", body: "Other users, addresses and hosts in the same events are listed here.", note: "There are none in this window." }));
  }
  const columns = [
    { key: "kind", label: "Kind", width: 100, render: (row) => badge(ENTITY_KIND_LABELS[row.kind] || row.kind) },
    { key: "value", label: "Entity", primary: true, render: (row) => h("a", { class: "mono truncate", href: entityHref(ctx, row.kind, row.value), title: row.value }, row.value) },
    { key: "roles", label: "Seen as", width: 150, render: (row) => (row.roles || []).map(words).join(", ") },
    { key: "events", label: "Shared events", width: 110, align: "right", render: (row) => formatNumber(row.events || 0) },
    { key: "last_seen_at", label: "Last together", width: 120, render: (row) => timeAgo(row.last_seen_at) },
  ];
  return section("Related entities", [table({ columns, rows: related, label: "Entities seen with " + entity.value }), sample.partial ? notice("Read from a sample of " + formatNumber(sample.events || 0) + " events, so some relations may be missing.", { tone: "warn" }) : null], { meta: plural(related.length, "entity", "entities") });
}

function hiddenNote(what, permission) {
  return notice("Your role cannot see " + what + ". It needs the permission " + permission + ".", { tone: "info" });
}

export function alertsSection(ctx, entity) {
  if (entity.alerts === null || entity.alerts === undefined) return section("Related alerts", hiddenNote("alerts", "alerts:read"));
  const alerts = entity.alerts;
  // Only the newest alerts were looked through: older ones are not listed or counted.
  const cut = partialNotice(entity, "alerts");
  if (alerts.length === 0) {
    return section("Related alerts", [cut, emptyState({ compact: true, title: cut ? "No alert that was looked through names it" : "No alert names it", body: "Alerts whose grouped values or events include this entity appear here.", action: { label: "Open the alert queue", href: ctx.href("/alerts") } })]);
  }
  const list = h(
    "ul",
    { class: "entities-links" },
    alerts.map((a) =>
      h(
        "li",
        null,
        severityPill(a.severity),
        h("a", { class: "entities-link-title", href: ctx.href("/alerts/" + encodeURIComponent(a.id)) }, a.title || a.id),
        alertStatus(a.status),
        timeAgo(a.time || a.created_at),
        a.case_id && ctx.can("cases:read") ? h("a", { class: "muted", href: ctx.href("/alerts/cases/" + encodeURIComponent(a.case_id)) }, "In a case") : null,
      ),
    ),
  );
  return section("Related alerts", [cut, list], { meta: (cut ? "At least " : "") + plural(alerts.length, "alert", "alerts") });
}

export function casesSection(ctx, entity) {
  if (entity.cases === null || entity.cases === undefined) return section("Related cases", hiddenNote("cases", "cases:read"));
  const cases = entity.cases;
  // Only the newest cases were looked through: older ones are not listed.
  const cut = partialNotice(entity, "cases");
  if (cases.length === 0) {
    return section("Related cases", [cut, emptyState({ compact: true, title: cut ? "No case that was looked through involves it" : "No case involves it", body: "A case is listed when one of its alerts or pinned events names this entity.", action: { label: "Open cases", href: ctx.href("/alerts/cases") } })]);
  }
  const list = h(
    "ul",
    { class: "entities-links" },
    cases.map((c) => h("li", null, severityPill(c.severity), h("a", { class: "entities-link-title", href: ctx.href("/alerts/cases/" + encodeURIComponent(c.id)) }, c.title || c.id), caseStatus(c.status), c.reason ? h("span", { class: "muted" }, c.reason) : null)),
  );
  return section("Related cases", [cut, list], { meta: (cut ? "At least " : "") + plural(cases.length, "case", "cases") });
}

// What the lookup tables say about the value: address scope, GeoIP, threat intelligence.
export function enrichmentSection(ctx, entity) {
  const found = entity.enrichment || {};
  const lookups = entity.lookups || {};
  const rows = [];
  if (found.ip) {
    rows.push({ key: "Address", value: words(found.ip.summary || found.ip.scope || "") });
    rows.push({ key: "Routable on the internet", value: found.ip.public ? "Yes" : "No" });
  }
  const geo = lookups.geoip;
  if (geo) {
    rows.push({ key: "Country", value: [geo.country_name, geo.country_iso_code].filter(Boolean).join(", ") || null });
    rows.push({ key: "City", value: geo.city });
    rows.push({ key: "Network", value: [geo.asn ? "AS" + geo.asn : null, geo.as_org].filter(Boolean).join(" ") || null });
    rows.push({ key: "From table", value: geo.table, href: geo.table && ctx.can("lookups:read") ? ctx.href("/library", { tab: "lookups", table: geo.table }) : null });
  }
  const intel = lookups.intel || [];
  const hits = intel.length
    ? h(
        "ul",
        { class: "entities-intel" },
        intel.map((hit) =>
          h(
            "li",
            null,
            badge("Listed", { tone: "danger" }),
            h("span", null, "in the feed "),
            ctx.can("lookups:read") ? h("a", { href: ctx.href("/library", { tab: "lookups", table: hit.feed }) }, hit.feed) : h("span", { class: "mono" }, hit.feed),
            h("span", { class: "muted" }, [hit.type, hit.source, hit.confidence !== null && hit.confidence !== undefined ? "confidence " + hit.confidence : null, hit.first_listed_at ? "listed " + hit.first_listed_at : null].filter(Boolean).join(", ")),
          ),
        ),
      )
    : null;
  const checked = found.tables_checked || [];
  const body = [
    rows.length ? kvList(rows, { columns: 2 }) : null,
    hits,
    !hits && checked.length ? h("p", { class: "muted" }, "Not listed in " + plural(checked.length, "lookup table", "lookup tables") + " checked: " + checked.join(", ") + ".") : null,
    (found.notes || []).map((n) => notice(String(n), { tone: "info" })),
  ];
  if (!rows.length && !hits && !checked.length && !(found.notes || []).length) return null;
  return section("Enrichment", body, { meta: intel.length ? plural(intel.length, "threat intelligence match", "threat intelligence matches") : null });
}

export function searchLink(ctx, entity) {
  if (!entity.query || !ctx.can("query:run")) return null;
  const win = entity.window || {};
  return searchHref(ctx, entity.query, win.start ? { start: win.start, end: win.end } : null);
}
