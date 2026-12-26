// Settings, Health: one line for the whole system, then each part with what is wrong
// and the fix (GET /v1/health), then what the budget and deletions have to say
// (`lifecycle.items`: the ingest budget when it is close or used up, a connection at
// its daily cap, a deletion that does not finish), then the server processes on this
// data directory: what this one does, which one does the background work, and a note
// when there is more than one (GET /v1/status `process`, src/trailgrep/server/role.py).

import { h } from "../../lib/dom.js";
import { formatAge } from "../../lib/format.js";
import { button, errorPanel, kvList, notice, statusDot, table } from "../../components/index.js";
import { loader, sectionTitle, settingsPage } from "./layout.js";

const WORDS = { ok: "Working", degraded: "Degraded", down: "Down", unknown: "Not known" };
const DOT = { ok: "ok", degraded: "degraded", down: "down", unknown: "unknown" };

// What a process of each role does, in a sentence.
const ROLES = {
  primary: { label: "Working", about: "This process does the background work: rules, collectors and schedules. It also serves the API." },
  standby: { label: "Standby", about: "This process serves the API only. It takes over the background work when the working process stops answering." },
  api: { label: "API only", about: "This process serves the API and never takes over the background work." },
  worker: { label: "Worker", about: "This process does the background work. Over HTTP it answers health and status only." },
  inactive: { label: "Not a server", about: "This process was not started as a server (a command or a test on the data directory), so it takes no part in the hand-over." },
};
const roleLabel = (role) => (ROLES[role] ? ROLES[role].label : String(role || "Not known"));

const ITEM_DOT = { critical: "down", high: "degraded", warning: "degraded", medium: "degraded" };
const ITEM_WORD = { critical: "Critical", high: "High", warning: "Warning", medium: "Warning" };

// lifecycleSection(ctx, items) -> the "Budget and deletions" block, or null when the
// server has nothing to list. Each item is in the shape of Home's "Needs attention".
export function lifecycleSection(ctx, items) {
  const list = (Array.isArray(items) ? items : []).filter((item) => item && item.title);
  if (list.length === 0) return null;
  return h(
    "section",
    { class: "stack settings-lifecycle" },
    sectionTitle("Budget and deletions"),
    h(
      "ul",
      { class: "settings-list" },
      list.map((item) => {
        const link = item.link && item.link.path ? ctx.href(item.link.path, item.link.query || {}) : null;
        return h(
          "li",
          { class: "card card-pad stack", "data-kind": item.kind },
          h("div", { class: "row-between" }, h("div", { class: "row" }, h("h3", null, item.title), statusDot(ITEM_DOT[item.severity] || "unknown", { label: ITEM_WORD[item.severity] || "Notice" })), link ? h("a", { class: "small", href: link }, item.action || "Open") : null),
          item.detail ? h("p", null, item.detail) : null,
          item.since ? h("p", { class: "muted small" }, "Since " + formatAge(item.since) + ".") : null,
        );
      }),
    ),
  );
}

// processSection(process) -> the "Server processes" block, or null when the server sent none.
export function processSection(process) {
  if (!process || typeof process !== "object") return null;
  const role = ROLES[process.role] || { label: roleLabel(process.role), about: "" };
  const lease = process.lease || {};
  const holder = lease.holder;
  const others = (process.processes || []).filter((row) => !row.this_process);
  const where = (row) => String(row.host || "an unnamed host") + (row.pid ? ", process " + row.pid : "");
  let work = "No process holds it" + (process.role === "inactive" ? ": nothing was started as a server on this data directory." : ". A process in the working or standby role takes it within " + Math.round(lease.timeout_seconds || 30) + " seconds.");
  if (holder) {
    const age = Math.round(Number(holder.seconds_since_renewal) || 0);
    work = (holder.this_process ? "This process" : where(holder)) + (holder.live ? ", heard from " + age + " s ago" : ", not heard from for " + age + " s: another process takes over after " + Math.round(lease.timeout_seconds || 30) + " s");
  }
  const rows = [
    { key: "This process", value: role.label + (role.about ? ". " + role.about : "") },
    { key: "Background work is done by", value: work },
  ];
  const shared = others.length
    ? notice(
        (others.length + 1) + " server processes share this data directory. Only one does the background work; the others stand by to take over. A second process is a guard against failure, not a way to spread load.",
        { tone: "info" },
      )
    : null;
  const all = (process.processes || []).length > 1
    ? table({
        label: "Server processes on this data directory",
        rows: process.processes,
        rowKey: "id",
        virtual: false,
        columns: [
          { key: "host", label: "Host", primary: true, minWidth: 140, render: (row) => String(row.host || "\u2013") + (row.this_process ? " (this process)" : "") },
          { key: "pid", label: "Process id", width: 100, mono: true, render: (row) => String(row.pid || "\u2013") },
          { key: "role", label: "Role", width: 110, render: (row) => roleLabel(row.role) },
          { key: "started_at", label: "Started", width: 120, optional: 1, render: (row) => (row.started_at ? formatAge(row.started_at) : "\u2013") },
          { key: "seen_at", label: "Last seen", width: 110, render: (row) => (row.seen_at ? formatAge(row.seen_at) : "\u2013") },
        ],
      })
    : null;
  return h(
    "section",
    { class: "stack settings-processes" },
    sectionTitle("Server processes"),
    shared,
    kvList(rows),
    all,
    process.error ? notice("The hand-over state could not be read: " + process.error, { tone: "warn" }) : null,
  );
}

export function render(ctx) {
  let list = null;
  const el = settingsPage(ctx, "health", { actions: [button({ label: "Check again", icon: "refresh", onClick: () => list && list.reload() })] }, () => {
    list = loader({
      what: "Could not load system health",
      noun: "system health",
      // The processes come from the status route; when it cannot be read the health
      // parts still show.
      load: () => Promise.all([ctx.api.getHealth(), typeof ctx.api.getStatus === "function" ? ctx.api.getStatus().then((found) => found, () => null) : Promise.resolve(null)]),
      draw: ([data, status]) => {
        const components = data.components || [];
        const bad = components.filter((c) => c.status !== "ok");
        return h(
          "div",
          { class: "stack-lg" },
          h(
            "div",
            { class: "card card-pad settings-health-top", "data-status": data.status },
            h("div", { class: "row" }, statusDot(DOT[data.status] || "unknown", { label: data.status === "ok" ? "Everything is working" : data.summary || WORDS[data.status] || "Not known" })),
            data.status !== "ok" && data.fix ? h("p", null, h("strong", null, "What to do: "), data.fix) : null,
            h("p", { class: "muted small" }, "Checked " + (data.checked_at ? formatAge(data.checked_at) : "just now") + (data.since ? ", in this state since " + formatAge(data.since) : "") + "."),
          ),
          (data.unknown || []).length ? notice("Not known yet: " + data.unknown.join(", ") + ". A part is not known until it has something to measure.", { tone: "info" }) : null,
          h(
            "section",
            { class: "stack" },
            sectionTitle("Parts"),
            h(
              "ul",
              { class: "settings-list" },
              bad.concat(components.filter((c) => c.status === "ok")).map((c) =>
                h(
                  "li",
                  { class: "card card-pad stack", "data-component": c.id },
                  h("div", { class: "row-between" }, h("div", { class: "row" }, h("h3", null, c.name), statusDot(DOT[c.status] || "unknown", { label: WORDS[c.status] || c.status })), c.path && c.path !== "/settings/health" ? h("a", { class: "small", href: ctx.href(c.path) }, "Open " + c.name.toLowerCase()) : null),
                  c.status === "ok" || c.status === "unknown" ? h("p", { class: "muted" }, c.detail || c.summary || "") : errorPanel({ what: c.summary || c.name, why: c.detail || c.summary, fix: c.fix || "Open the part to see more.", compact: true }),
                  c.status === "ok" && c.fix ? h("p", { class: "muted small" }, c.fix) : null,
                ),
              ),
            ),
          ),
          lifecycleSection(ctx, data.lifecycle && data.lifecycle.items),
          processSection(status && status.process),
          (data.history || []).length
            ? h("section", { class: "stack" }, sectionTitle("Recent changes"), h("ul", { class: "settings-history" }, data.history.slice(0, 20).map((entry) => h("li", null, h("span", { class: "muted small" }, formatAge(entry.at) + " "), h("span", null, entry.name + ": " + (WORDS[entry.status] || entry.status).toLowerCase() + (entry.summary ? ", " + entry.summary : ""))))))
            : null,
        );
      },
    });
    return list;
  });
  return el;
}
