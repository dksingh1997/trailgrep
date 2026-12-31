// Home (docs/spec/product.md section 4): is anything on fire, is the system healthy,
// what should I do next. One request, GET /v1/home, so the page renders at once. The
// response lists the panels this caller may see, in order; this page only draws them.

import { h } from "../../lib/dom.js";
import { REFRESH_MS } from "../../lib/limits.js";
import { errorPanel, iconButton, skeleton } from "../../components/index.js";
import { demoLine } from "./demo.js";
import { PANELS, timeOfDay, unavailable } from "./panels.js";

const FALLBACK_PANEL = "connections";

// Shown while the first response is on its way: the default layout, as skeletons.
const LOADING = [
  { title: "Needs attention", wide: true, kind: "table", rows: 3 },
  { title: "Ingest", kind: "chart" },
  { title: "Alerts", kind: "chart" },
  { title: "Top entities", kind: "table", rows: 5 },
  { title: "Detection coverage", kind: "text" },
];

function loadingCards() {
  return LOADING.map((spec) =>
    h(
      "section",
      { class: "card home-card" + (spec.wide ? " home-wide" : ""), "aria-busy": "true" },
      h("header", { class: "home-card-head" }, h("h2", { class: "home-card-title" }, spec.title)),
      h("div", { class: "home-card-body" }, spec.kind === "chart" ? skeleton({ kind: "chart", height: 190 }) : spec.kind === "table" ? skeleton({ kind: "table", rows: spec.rows }) : skeleton({ lines: 4 })),
    ),
  );
}

// The cards for one response. Exported for tests. `panels` are the ones the server
// filled, in display order; `reasons` names the ones it could not fill and why, and
// those are drawn after as a short "not available" card instead of an empty chart.
export function buildPanels(data, ctx) {
  const out = [];
  const drawn = new Set();
  for (const name of data.panels || []) {
    const make = PANELS[name];
    if (!make) continue; // a panel this version of the app does not know
    drawn.add(name);
    const node = make(data[name], ctx, data);
    if (node) out.push(node);
  }
  const reasons = data.reasons && typeof data.reasons === "object" ? data.reasons : {};
  for (const name of Object.keys(reasons)) {
    if (drawn.has(name) || !PANELS[name] || !reasons[name]) continue;
    // Connection health stands in only for a caller with no other panel.
    if (name === FALLBACK_PANEL && drawn.size > 0) continue;
    out.push(unavailable(name, String(reasons[name])));
  }
  return out;
}

export function render(ctx) {
  let current = ctx;
  let loaded = false;
  let timer = null;
  const updated = h("span", { class: "home-updated", role: "status" }, "");
  const refresh = iconButton({ icon: "refresh", label: "Refresh", onClick: () => load() });
  const grid = h("div", { class: "home-grid" }, loadingCards());
  // "Demo data is loaded." with its removal, for those who may remove it; Home is read
  // again once it is gone.
  const demo = demoLine(ctx, { onRemoved: () => load() });
  const el = h(
    "div",
    { class: "page home" },
    // The shell docks its one search control here for roles that can run queries.
    h("div", { class: "home-search", hidden: true },
      h("p", { class: "home-question" }, "What are you investigating?"),
      h("div", { class: "home-composer" }),
    ),
    h("div", { class: "page-head" }, h("div", { class: "grow" }, h("h1", null, "Workspace overview")), h("div", { class: "page-actions" }, updated, refresh)),
    demo.el,
    grid,
  );

  async function load() {
    refresh.setBusy(true);
    if (loaded) grid.classList.add("is-stale"); // keep the old panels visible while reloading
    try {
      const data = await current.api.getHome({}, { cancelKey: "home" });
      const cards = buildPanels(data, current);
      grid.replaceChildren(...cards);
      if (cards.length === 0) grid.appendChild(h("p", { class: "muted" }, "Your role has no Home panels. Ask an administrator if you expected to see some."));
      updated.textContent = "Updated " + timeOfDay(data.generated_at || new Date().toISOString());
      loaded = true;
    } catch (err) {
      if (err && err.cancelled) return;
      if (!loaded) grid.replaceChildren(h("div", { class: "home-wide" }, errorPanel({ what: "Could not load Home", error: err, onRetry: load })));
      else updated.textContent = "Could not refresh; showing the last result";
    } finally {
      grid.classList.remove("is-stale");
      refresh.setBusy(false);
    }
  }

  load();
  timer = setInterval(() => {
    if (globalThis.document && globalThis.document.visibilityState === "hidden") return;
    load();
  }, REFRESH_MS);

  return {
    el,
    update(next) {
      current = next;
    },
    destroy() {
      clearInterval(timer);
      demo.destroy();
      current.api.cancel("home");
    },
  };
}
