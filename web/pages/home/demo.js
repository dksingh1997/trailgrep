// Home: one quiet line when the workspace holds the demo data, for people who may
// remove it. GET /v1/demo says whether it is loaded (`state: "ready"`) and what loading
// made; DELETE /v1/demo removes that and answers with one sentence, `line`, that says
// what went and what stays. Both loading and removing need settings:write
// (src/trailgrep/api/routes/demo.py), so nobody else is shown the line or asked for it.

import { h, replace } from "../../lib/dom.js";
import { plural } from "../../lib/format.js";
import { button, confirmDialog, notice, toast } from "../../components/index.js";

export const DEMO_PERMISSION = "settings:write";
const CANCEL_KEY = "home-demo";

function size(value) {
  return Array.isArray(value) ? value.length : Number(value) || 0;
}

// What removing takes away, from the summary of the loaded demo: "4 indexes with their
// 3,114 events, 10 connections, 698 rules, 95 alerts, 2 cases".
export function demoHolds(summary) {
  const s = summary || {};
  const parts = [];
  const indexes = size(s.indexes);
  if (indexes) parts.push(plural(indexes, "index", "indexes") + (s.events ? " with " + (indexes === 1 ? "its " : "their ") + plural(s.events, "event", "events") : ""));
  if (size(s.connections)) parts.push(plural(size(s.connections), "connection", "connections"));
  if (size(s.rules)) parts.push(plural(size(s.rules), "rule", "rules"));
  const alerts = s.alerts && typeof s.alerts === "object" ? s.alerts.total : s.alerts;
  if (size(alerts)) parts.push(plural(size(alerts), "alert", "alerts"));
  if (size(s.cases)) parts.push(plural(size(s.cases), "case", "cases"));
  if (size(s.dashboards)) parts.push(plural(size(s.dashboards), "dashboard", "dashboards"));
  if (size(s.saved_queries)) parts.push(plural(size(s.saved_queries), "saved query", "saved queries"));
  if (size(s.users)) parts.push(plural(size(s.users), "demo user", "demo users"));
  return parts;
}

function confirmBody(summary) {
  const holds = demoHolds(summary);
  return h(
    "div",
    { class: "stack" },
    h("p", null, "This removes what loading the demo made" + (holds.length ? ": " + holds.join(", ") + "." : ": its indexes, connections, rules, alerts and cases.")),
    h("p", null, "Nothing you added yourself is touched. The demo's records in the built-in indexes (detections, usage and the audit log) stay until the retention of each index removes them, because those indexes take no deletions."),
    h("p", { class: "muted" }, "This cannot be undone. The demo can be loaded again."),
  );
}

// demoLine(ctx, {onRemoved}) -> {el, destroy()}. `el` is empty until the server says the
// demo is loaded, and stays empty for a caller who may not remove it.
export function demoLine(ctx, options) {
  const o = options || {};
  const el = h("div", { class: "home-demo", hidden: true });
  let left = false;

  function hide() {
    el.hidden = true;
    replace(el);
  }

  function show(found, problem) {
    const remove = button({ label: "Remove demo data", size: "sm", onClick: () => ask(found, remove) });
    replace(el, h("p", { class: "home-demo-line" }, h("span", null, "Demo data is loaded."), remove), problem ? notice("Could not remove the demo data: " + problem, { tone: "danger" }) : null);
    el.hidden = false;
  }

  async function ask(found, remove) {
    const yes = await confirmDialog({ title: "Remove the demo data?", body: confirmBody(found.summary), actionLabel: "Remove demo data", danger: true });
    if (!yes || left) return;
    remove.setBusy(true);
    try {
      const done = await ctx.api.removeDemoData();
      if (left) return;
      hide();
      toast((done && done.line) || "Demo data removed.", { kind: "success" });
      if (typeof o.onRemoved === "function") o.onRemoved(done);
    } catch (err) {
      if (left || (err && err.cancelled)) return;
      show(found, (err && err.message) || "the server did not answer.");
    }
  }

  async function load() {
    if (!ctx.can(DEMO_PERMISSION)) return;
    try {
      const found = await ctx.api.getDemo(undefined, { cancelKey: CANCEL_KEY });
      if (left) return;
      if (found && found.state === "ready") show(found);
      else hide();
    } catch (err) {
      // Not knowing is not worth a failure on Home: the line is simply not shown.
      if (!left) hide();
    }
  }

  load();
  return {
    el,
    destroy() {
      left = true;
      ctx.api.cancel(CANCEL_KEY);
    },
  };
}
