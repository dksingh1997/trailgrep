// Connections (docs/spec/product.md section 5): what is connected and how healthy it is
// (status, last event, events and volume, delay, skipped events, rules), the source
// catalog, the syslog listeners, the linked storage accounts and the backfills. The tab,
// the search and the method filter live in the URL.

import { h } from "../../lib/dom.js";
import { formatAge, formatBytes, formatNumber } from "../../lib/format.js";
import { everyPage } from "../../lib/listing.js";
import { badge, button, emptyState, kvList, skeleton, table, tabs } from "../../components/index.js";
import { catalog } from "./catalog.js";
import { connectionStatus, formatSeconds, storageInfo } from "./model.js";
import { alreadyRead, backfilledOnly, loader, pageHead, statusOf } from "./ui.js";
import { listenersTab } from "./listeners.js";
import { skippedLink } from "./rejects.js";

const TABS = ["connected", "catalog", "listeners", "storage", "backfills"];
// The states whose reason is shown in the list. "warning" is a connection that runs and
// delivers data that is wrong; its reason says what, with a count and an example.
const ATTENTION = ["failing", "quiet", "delayed", "warning"];

// How long after data was available it could be searched: the slower end, with the
// whole measure in the title.
function delayCell(row) {
  const delay = row.health && row.health.delay;
  if (!delay || typeof delay.p95 !== "number") return "\u2013";
  const words = (seconds) => (seconds < 1 ? "under 1s" : formatSeconds(seconds));
  const title = "95% of events could be searched within " + words(delay.p95) + " of being available, half within " + words(delay.p50) + ". Measured on " + formatNumber(delay.measured_events || 0) + " events.";
  return h("span", { class: delay.sustained ? "conn-late" : null, title }, words(delay.p95) + (delay.sustained ? ", late" : ""));
}

// The detection rules of the source: on, in staging, or how many wait to be turned on
// (the connection's page has the button).
function rulesCell(row, ctx) {
  const rules = row.rules || {};
  const available = Number(rules.available) || 0;
  if (!available) return "\u2013";
  const pack = (rules.packs || [])[0] || null;
  const state = pack ? pack.state : typeof rules.active === "number" && rules.active >= available ? "active" : "not_installed";
  if (state === "active") return badge("On", { tone: "ok", title: formatNumber(available) + " rules are on" });
  if (state === "partly_active") return badge("Partly on", { tone: "info", title: "Some of the " + formatNumber(available) + " rules are on" });
  if (state === "staging") return badge("In staging", { tone: "neutral", title: "The rules record what they would raise and alert nobody" });
  const text = formatNumber(available) + " to turn on";
  return ctx.can("rules:read") ? h("a", { class: "truncate", href: ctx.href("/connections/" + encodeURIComponent(row.id)), title: formatNumber(available) + " detection rules are available for this source. Open the connection to turn them on." }, text) : text;
}

function connectedTable(items, ctx) {
  const order = { failing: 0, quiet: 1, delayed: 2, warning: 3, waiting: 4, healthy: 5, paused: 6 };
  const rows = items.slice().sort((a, b) => (order[connectionStatus(a)] ?? 9) - (order[connectionStatus(b)] ?? 9) || String(a.name).localeCompare(String(b.name)));
  return table({
    label: "Connections",
    rowHeight: 56,
    rows,
    rowKey: (row) => row.id,
    virtual: false,
    columns: [
      {
        key: "name",
        label: "Name",
        primary: true,
        minWidth: 180,
        render: (row) => h("div", { class: "conn-name" }, h("a", { class: "truncate", href: ctx.href("/connections/" + encodeURIComponent(row.id)), title: row.name }, row.name), h("span", { class: "muted xsmall truncate" }, row.source_name || row.source_type)),
        value: (row) => row.name,
      },
      {
        key: "status",
        label: "Status",
        width: 132,
        render: (row) => h("div", { class: "conn-name" }, statusOf(row), ATTENTION.includes(connectionStatus(row)) && row.reason ? h("span", { class: "muted xsmall truncate", title: row.reason }, row.reason) : null),
        value: (row) => connectionStatus(row),
      },
      { key: "last", label: "Last event", width: 122, render: (row) => (row.last_event_at ? formatAge(row.last_event_at) : backfilledOnly(row) ? h("span", { title: "Events were loaded by a backfill. No new event has arrived since." }, "Backfill only") : "Never") },
      { key: "events", label: "Events, 24 h", align: "right", width: 80, render: (row) => formatNumber(row.events_24h || 0) },
      { key: "gb", label: "Volume, 24 h", align: "right", width: 80, render: (row) => formatBytes(row.health && typeof row.health.bytes_24h === "number" ? row.health.bytes_24h : Math.round((row.gb_24h || 0) * 1e9)) },
      { key: "delay", label: "Delay", align: "right", width: 70, render: delayCell },
      { key: "skipped", label: "Skipped", align: "right", width: 70, render: (row) => skippedLink(ctx, row) || "0" },
      { key: "rules", label: "Rules", width: 104, render: (row) => rulesCell(row, ctx) },
      { key: "index", label: "Index", width: 128, optional: 1, mono: true, render: (row) => row.index || "\u2013" },
    ],
  });
}

function connectedTab(ctx) {
  return loader({
    what: "Could not load connections",
    noun: "connections",
    skeleton: () => skeleton({ kind: "table", rows: 5 }),
    rows: ["connection", "connections"],
    load: (from) => everyPage((query) => ctx.api.listConnections(query), { limit: 500, from }),
    draw: (data) => {
      const items = (data && data.items) || [];
      // Of a list that was not read to its end nothing is said of all connections.
      const whole = !data || data.complete !== false;
      if (!items.length) {
        return emptyState({
          icon: "plug",
          title: "Nothing is connected yet",
          body: "Connect a first log source. Most take a few minutes: choose it, give read access, look at a preview and create.",
          action: ctx.can("connections:write") ? { label: "Connect a source", href: ctx.href("/connections", { tab: "catalog" }) } : null,
          note: ctx.can("connections:write") ? null : "Your role can view connections and cannot add one. Ask an administrator to connect a source.",
        });
      }
      const bad = items.filter((c) => ATTENTION.includes(connectionStatus(c))).length;
      return h(
        "div",
        { class: "stack" },
        h("p", { class: "muted small", role: "status" }, (whole ? items.length + " connected" : "Of the " + formatNumber(items.length) + " shown") + (bad ? ", " + bad + " need attention" : ", all delivering or paused")),
        connectedTable(items, ctx),
      );
    },
  });
}

function catalogTab(ctx, state) {
  return loader({
    what: "Could not load the source catalog",
    noun: "the source catalog",
    skeleton: () => skeleton({ kind: "table", rows: 8 }),
    load: () => ctx.api.listSources(),
    draw: (data) => {
      state.catalog = catalog({ items: (data && data.items) || [], ctx: state.ctx, query: state.ctx.query, onQuery: (patch) => state.ctx.setQuery(patch) });
      return state.catalog;
    },
  });
}

// What a linked storage account is, by its type. A secret is never sent back, only
// that one is stored.
function accountFacts(account) {
  const kept = (value) => (value && value.has_secret ? "Stored, encrypted" : null);
  if (account.type === "gcs") {
    return [
      { key: "Bucket", value: account.bucket, mono: true },
      { key: "HMAC access ID", value: account.access_key_id, mono: true, copy: true },
      { key: "HMAC secret", value: kept(account.secret_access_key) },
      { key: "New files", value: "Found by listing the prefix once a minute" },
    ];
  }
  if (account.type === "azure") {
    return [
      { key: "Storage account", value: account.account, mono: true },
      { key: "Container", value: account.container, mono: true },
      { key: "Signs in with", value: account.account_key ? "The storage account key" : account.sas_token ? "A SAS token" : null },
      { key: "New files", value: "Found by listing the prefix once a minute" },
    ];
  }
  if (account.type === "local") return [{ key: "Folder", value: account.path, mono: true }];
  return [
    { key: "Bucket", value: account.bucket, mono: true },
    { key: "Region", value: account.region, mono: true },
    { key: "Role", value: account.role_arn, mono: true, copy: true },
    { key: "External ID", value: account.external_id, mono: true, copy: true },
    { key: "Notification queue", value: account.queue_url || "None: the prefix is listed once a minute", mono: Boolean(account.queue_url) },
  ];
}

function storageTab(ctx) {
  return loader({
    what: "Could not load storage accounts",
    noun: "storage accounts",
    rows: ["storage account", "storage accounts"],
    // The server gives 50 a page unless asked for more: the list is read to its end.
    load: (from) => everyPage((...query) => ctx.api.listStorageAccounts(...query), { limit: null, from }),
    draw: (data) => {
      const items = (data && data.items) || [];
      if (!items.length) {
        return emptyState({
          title: "No storage account is linked",
          body: "A storage account is a bucket or a container and the credential Trailgrep reads it with. One is linked for you when you connect a bucket source.",
          action: ctx.can("connections:write") ? { label: "Connect a bucket source", href: ctx.href("/connections", { tab: "catalog", method: "s3" }) } : null,
          note: ctx.can("connections:write") ? null : "Your role cannot link a storage account.",
        });
      }
      return h(
        "ul",
        { class: "conn-accounts" },
        items.map((account) =>
          h("li", { class: "card card-pad", "data-account": account.id }, h("div", { class: "row row-wrap" }, h("h3", null, account.name || account.bucket || account.container), badge(account.type === "local" ? "Local folder" : storageInfo(account.type).label, { tone: "neutral" })), kvList(accountFacts(account))),
        ),
      );
    },
  });
}

export function backfillStatus(item) {
  const tones = { done: "ok", running: "info", scanning: "info", pending: "neutral", cancelled: "neutral", failed: "danger" };
  const words = { done: "Done", running: "Running", scanning: "Scanning", pending: "Waiting to start", cancelled: "Cancelled", failed: "Failed" };
  return badge(words[item.status] || item.status, { tone: tones[item.status] || "neutral" });
}

function backfillsTab(ctx) {
  return loader({
    what: "Could not load backfills",
    noun: "backfills",
    rows: ["backfill", "backfills"],
    load: (from) => everyPage((query) => ctx.api.listBackfills(query), { limit: 200, from }),
    draw: (data) => {
      const items = (data && data.items) || [];
      if (!items.length) {
        return emptyState({
          title: "No backfill has run",
          body: "A backfill reads the files that were already in a bucket before it was connected. Start one from a bucket connection's page.",
          action: { label: "See what is connected", href: ctx.href("/connections") },
        });
      }
      return table({
        label: "Backfills",
        rows: items,
        virtual: false,
        columns: [
          { key: "index", label: "Index", mono: true },
          { key: "status", label: "Status", width: 150, render: backfillStatus, value: (row) => row.status },
          { key: "progress", label: "Progress", render: (row) => ((row.progress && row.progress.percent) || 0) + "%, " + formatNumber((row.progress && row.progress.objects_done) || 0) + " files" + (alreadyRead(row) ? ", " + formatNumber(alreadyRead(row)) + " already read" : "") },
          { key: "events", label: "Events", align: "right", render: (row) => formatNumber((row.progress && row.progress.events) || 0) },
          { key: "connection", label: "Connection", render: (row) => (row.connection_id ? h("a", { href: ctx.href("/connections/" + encodeURIComponent(row.connection_id), { tab: "backfills" }) }, "Open") : "\u2013") },
        ],
      });
    },
  });
}

export function render(ctx) {
  const state = { ctx, catalog: null };
  const active = () => (TABS.includes(state.ctx.query.tab) ? state.ctx.query.tab : "connected");
  const strip = tabs({
    label: "Connections",
    active: active(),
    tabs: [
      { id: "connected", label: "Connected", render: () => connectedTab(ctx) },
      { id: "catalog", label: "Catalog", render: () => catalogTab(ctx, state) },
      { id: "listeners", label: "Syslog listeners", render: () => listenersTab(ctx) },
      { id: "storage", label: "Storage accounts", render: () => storageTab(ctx) },
      { id: "backfills", label: "Backfills", render: () => backfillsTab(ctx) },
    ],
    onChange: (id) => state.ctx.setQuery({ tab: id === "connected" ? null : id, q: null, method: null }, { push: true }),
  });
  const el = h(
    "div",
    { class: "page connections-page" },
    pageHead(
      "Connections",
      "Where logs come from. Every source shows whether events are arriving.",
      ctx.can("connections:write") ? [button({ label: "Connect a source", icon: "plus", variant: "primary", href: ctx.href("/connections", { tab: "catalog" }) })] : [],
    ),
    strip,
  );
  return {
    el,
    update(next) {
      state.ctx = next;
      strip.select(active());
      if (state.catalog && active() === "catalog") state.catalog.update(next.query);
    },
    destroy() {},
  };
}
