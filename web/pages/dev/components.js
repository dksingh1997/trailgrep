// Every component on one page, with sample data: open #/dev/components to check a
// change in both themes and with the keyboard. It is also what the tests render to prove
// that each component builds under the Content-Security-Policy rules (no HTML strings).

import { h } from "../../lib/dom.js";
import { formatNumber } from "../../lib/format.js";
import * as C from "../../components/index.js";

const HOUR = 3600000;

function example(title, node, wide) {
  return h("div", { class: "card dev-example" + (wide ? " dev-example-wide" : "") }, h("h3", null, title), node);
}

function section(title, ...examples) {
  return h("section", { class: "dev-section" }, h("h2", null, title), h("div", { class: "dev-grid" }, examples));
}

function swatches(prefix, count, label) {
  const row = h("div", { class: "dev-swatches", role: "list", "aria-label": label });
  for (let i = 1; i <= count; i += 1) row.appendChild(h("span", { class: "dev-swatch", role: "listitem" }, h("span", { class: "dev-swatch-chip c-" + prefix + "-" + i }), prefix + "-" + i));
  return row;
}

// A hostile event: nothing in it may become markup. See tests/web/web_xss.test.mjs.
export const HOSTILE_EVENT = Object.freeze({
  _time: "2026-12-24T09:14:00.000Z",
  _type: "aws:cloudtrail",
  eventName: "CreateTags",
  userAgent: "<script>alert('xss')</script> curl/8.4.0",
  requestParameters: { tag: "<img src=x onerror=alert(1)>", link: "javascript:alert(1)", nested: [{ note: "\"><svg onload=alert(1)>" }] },
});

export function buildGallery(nowMs) {
  const now = nowMs === undefined ? Date.now() : nowMs;
  const buckets = Array.from({ length: 48 }, (_, i) => ({ t: now - (48 - i) * HOUR, count: Math.round(40 + 30 * Math.sin(i / 4) + (i === 30 ? 160 : 0)) }));
  const points = (scale) => buckets.slice(-24).map((b) => [b.t, Math.round(b.count * scale)]);
  const rows = Array.from({ length: 10000 }, (_, i) => ({ id: "evt_" + i, name: "event " + i, user: ["alice", "bob", "carol", "dmitri"][i % 4], bytes: (i * 7919) % 100000 }));
  const out = [];

  out.push(
    section(
      "Buttons and badges",
      example("Buttons", h("div", { class: "row row-wrap" }, C.button({ label: "Primary", variant: "primary" }), C.button({ label: "Secondary" }), C.button({ label: "Ghost", variant: "ghost" }), C.button({ label: "Danger", variant: "danger" }), C.button({ label: "Small", size: "sm", icon: "plus" }), C.button({ label: "Busy", busy: true }), C.iconButton({ icon: "refresh", label: "Reload" }))),
      example("Segmented", C.segmented({ label: "View", value: "table", options: [{ value: "table", label: "Table" }, { value: "json", label: "JSON" }] })),
      example("Badges", h("div", { class: "row row-wrap" }, ["neutral", "info", "ok", "warn", "danger", "accent"].map((tone) => C.badge(tone, { tone })))),
      example("Severity", h("div", { class: "row row-wrap" }, C.SEVERITIES.map((sev) => C.severityPill(sev)))),
      example("Status", h("div", { class: "row row-wrap" }, ["healthy", "quiet", "degraded", "failing", "paused", "staging"].map((status) => C.statusDot(status)))),
      example("Chips", h("div", { class: "row row-wrap" }, C.chip("user:alice", { onRemove() {} }), C.chip("ip:203.0.113.66", { href: "#/entities/ip/203.0.113.66" }))),
    ),
  );

  out.push(
    section(
      "Forms",
      example(
        "Form with validation",
        C.form({
          submitLabel: "Create",
          fields: [
            C.input({ label: "Name", name: "name", required: true, hint: "Shown in lists." }),
            C.select({ label: "Severity", name: "severity", value: "high", options: C.SEVERITIES.map((sev) => ({ value: sev, label: sev })) }),
            C.textarea({ label: "Query", name: "query", rows: 2, mono: true }),
            C.checkbox({ label: "Backfill history", name: "backfill", checked: true }),
          ],
          validate: (values) => (values.name.trim().length < 3 ? { name: "Use at least 3 characters." } : null),
          onSubmit: async (values) => C.toast("Created " + values.name),
        }),
      ),
      example("Combobox", C.combobox({ label: "Index", options: [{ value: "main", label: "main", hint: "90 days" }, { value: "app", label: "app", hint: "30 days" }, { value: "audit", label: "audit", hint: "365 days" }], onSelect: (option) => C.toast("Chose " + option.label) })),
      example("Time range", C.timeRangePicker({ value: { start: "-24h", end: "now" }, onChange: (range) => C.toast(range.start + " to " + range.end) })),
      example("Stepper", C.stepper({ steps: [{ id: "choose", label: "Choose" }, { id: "authorize", label: "Authorize" }, { id: "preview", label: "Preview" }], current: "authorize" })),
      example("Query editor", C.queryEditor({ value: "eventName=ConsoleLogin errorCode:* | stats count() by ecs.user.name", rows: 2, onRun: (text) => C.toast("Run: " + text) }), true),
    ),
  );

  const tableEl = C.table({
    label: "Ten thousand rows",
    columns: [{ key: "name", label: "Name", sortable: true }, { key: "user", label: "User", sortable: true }, { key: "bytes", label: "Bytes", align: "right", sortable: true, render: (row) => formatNumber(row.bytes) }],
    rows,
    height: 280,
    onRowClick: (row) => C.toast("Row " + row.id),
  });
  out.push(
    section(
      "Data",
      example("Table: 10,000 rows, virtualised, sortable", h("div", null, h("div", { class: "row" }, C.columnPicker({ columns: [{ key: "name", label: "Name" }, { key: "user", label: "User" }, { key: "bytes", label: "Bytes" }], visible: ["name", "user", "bytes"], onChange: (keys) => tableEl.setVisible(keys) })), tableEl, C.pagination({ page: 1, pageSize: 50, total: 10000, onChange() {} })), true),
      example("JSON tree (hostile values stay text)", C.jsonTree(HOSTILE_EVENT, { expandDepth: 3, onValueClick: ({ path }) => C.toast("Filter on " + path) })),
      example("Key-value list", C.kvList([{ key: "Index", value: "main" }, { key: "ARN", value: "arn:aws:iam::111122223333:user/alice", mono: true, copy: true }, { key: "Rule", value: "Root console sign-in", href: "#/detections/rul_001" }, { key: "Missing", value: null }])),
      example("Code block", C.codeBlock("resource \"aws_iam_role\" \"trailgrep_reader\" {\n  name = \"trailgrep-reader\"\n}", { label: "Terraform" })),
      example("Tabs", C.tabs({ label: "Example tabs", active: "one", tabs: [{ id: "one", label: "Overview", render: () => h("p", null, "First panel.") }, { id: "two", label: "Rules", count: 12, render: () => h("p", null, "Second panel.") }] })),
    ),
  );

  out.push(
    section(
      "States and overlays",
      example("Empty state", C.emptyState({ icon: "plug", title: "No data yet", body: "Connect a source to see events.", action: { label: "Connect a source", href: "#/connections" } })),
      example("Error panel", C.errorPanel({ what: "Could not load alerts", why: "The bucket denied s3:ListBucket.", fix: "Add s3:ListBucket on the bucket to the role, then retry.", onRetry() {} })),
      example("Skeletons", h("div", { class: "stack" }, C.skeleton({ lines: 3 }), C.skeleton({ kind: "table", rows: 3 }))),
      example("Notices", h("div", { class: "stack" }, C.notice("Results are partial: the scan limit was reached.", { tone: "warn" }), C.notice("Demo data is loaded.", { tone: "info" }))),
      example(
        "Overlays",
        h(
          "div",
          { class: "row row-wrap" },
          C.button({ label: "Modal", onClick: () => { const m = C.modal({ title: "A modal", body: h("p", null, "Escape closes it. Focus stays inside."), footer: [C.button({ label: "Close", onClick: () => m.close() })] }); } }),
          C.button({ label: "Drawer", onClick: () => C.drawer({ title: "A drawer", body: C.jsonTree(HOSTILE_EVENT, { expandDepth: 2 }) }) }),
          C.button({ label: "Confirm", onClick: async () => C.toast((await C.confirmDialog({ title: "Pause rule?", body: "It stops raising alerts.", actionLabel: "Pause" })) ? "Paused" : "Kept") }),
          C.button({ label: "Confirm by typing", variant: "danger", onClick: () => C.confirmByTyping({ title: "Delete connection", body: "Events already indexed stay searchable.", expected: "cloudtrail", actionLabel: "Delete", onConfirm: async () => C.toast("Deleted") }) }),
          C.button({ label: "Toast", onClick: () => C.toast("Saved", { action: { label: "Undo", onClick() {} } }) }),
          C.tooltip(C.button({ label: "Tooltip" }), "Shown on hover and on focus"),
          C.copyButton("copied text", { label: "Copy" }),
        ),
      ),
    ),
  );

  const line = C.timeChart({ series: [{ name: "p95 lag", points: points(1) }, { name: "p50 lag", points: points(0.4) }], label: "Lag in seconds" });
  const stacked = C.stackedBars({ categories: ["Mon", "Tue", "Wed", "Thu", "Fri"], series: [{ name: "CloudTrail", values: [3, 5, 4, 6, 5] }, { name: "Okta", values: [1, 2, 1, 2, 3] }, { name: "GitHub", values: [1, 0, 1, 1, 0] }], label: "GB per day" });
  const severity = C.stackedBars({ categories: ["Mon", "Tue", "Wed", "Thu", "Fri"], series: C.SEVERITIES.slice().reverse().map((sev, i) => ({ name: sev, values: [i, 2, i + 1, 1, 3] })), palette: "severity", integer: true, label: "Alerts per day" });
  const hist = C.histogram({ buckets, spanSeconds: 3600, onBrush: ({ startMs, endMs }) => C.toast("Zoom to " + new Date(startMs).toISOString() + " \u2013 " + new Date(endMs).toISOString()) });
  out.push(
    section(
      "Charts",
      example("Histogram with brush-to-zoom", C.chartFrame({ title: "Events over time", subtitle: "Drag to zoom", chart: hist, tableData: hist.tableData() }), true),
      example("Line", C.chartFrame({ title: "Ingest lag", subtitle: "Seconds", chart: line, legend: line.legendItems(), tableData: line.tableData() })),
      example("Stacked bars", C.chartFrame({ title: "Ingest by source", subtitle: "GB per day", chart: stacked, legend: stacked.legendItems(), tableData: stacked.tableData() })),
      example("Stacked bars, severity ramp", C.chartFrame({ title: "Alerts by severity", chart: severity, legend: severity.legendItems(), tableData: severity.tableData() })),
      example("Top N", C.topN({ label: "Users by alerts", items: [{ label: "alice", value: 42, href: "#/entities/user/alice" }, { label: "bob", value: 17 }, { label: "carol", value: 3 }] })),
      example("Heat grid", C.heatGrid({ label: "Alerts by weekday and hour", rows: ["Mon", "Tue", "Wed"], cols: ["00", "06", "12", "18"], values: [[0, 2, 9, 4], [1, 0, 12, 6], [0, 3, 7, 2]] })),
      example("Stat tiles and sparkline", h("div", { class: "row row-wrap" }, C.statTile({ label: "Events today", value: "1.2M", hint: "7-day average 1.1M", spark: buckets.slice(-12).map((b) => b.count) }), C.statTile({ label: "Open alerts", value: "9", delta: { text: "3 since yesterday", tone: "bad", direction: "up" } }))),
      example("Series slots", h("div", { class: "stack" }, swatches("series", 8, "Categorical series colours"), swatches("ramp", 5, "Severity ramp"))),
    ),
  );
  return out;
}

export function render() {
  return h(
    "div",
    { class: "page" },
    h("div", { class: "page-head" }, h("div", null, h("h1", null, "Components"), h("p", { class: "muted" }, "Every shared component with sample data. Check both themes and the keyboard before shipping a change."))),
    buildGallery(),
  );
}
