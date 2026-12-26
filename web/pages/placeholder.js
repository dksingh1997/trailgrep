// A page for a route whose own page is not written yet. No route uses it today: every
// area in the navigation has its pages. It is kept for a route that is added before its
// page, and it promises nothing: it says that there is no page at this address and
// links to the pages of the same area that do exist.

import { h } from "../lib/dom.js";
import { emptyState } from "../components/states.js";

// The real pages of each area, with the permission each needs. The first one the
// caller may open becomes the main action.
const NEARBY = {
  alerts: [{ label: "Open alerts", path: "/alerts", needs: "alerts:read" }, { label: "Open cases", path: "/alerts/cases", needs: "cases:read" }],
  detections: [{ label: "Open detection rules", path: "/detections", needs: "rules:read" }],
  connections: [{ label: "Open connections", path: "/connections", needs: "connections:read" }],
  entities: [{ label: "Open entities", path: "/entities", needs: "entities:read" }],
  dashboards: [{ label: "Open dashboards", path: "/dashboards", needs: "dashboards:read" }],
  // Saved queries, lookup tables and threat intelligence feeds.
  library: [{ label: "Open the Library", path: "/library", needs: ["dashboards:read", "lookups:read"] }],
  // Retention is set per index, on the Indexes page.
  settings: [{ label: "Indexes and retention", path: "/settings/indexes", needs: "indexes:read" }, { label: "Open Settings", path: "/settings", needs: null }],
};

export function nearby(ctx) {
  const pages = NEARBY[ctx.route && ctx.route.nav] || [];
  const open = pages.filter((page) => page.needs === null || ctx.can(page.needs));
  return open.concat([{ label: "Go to Home", path: "/", needs: null }]);
}

export function render(ctx) {
  const title = (ctx.route && ctx.route.title) || "This page";
  const links = nearby(ctx);
  return h(
    "div",
    { class: "page" },
    h("div", { class: "page-head" }, h("div", null, h("h1", null, title), h("p", null, "Path: " + ctx.path))),
    emptyState({
      icon: "info",
      title: "There is no page at this address yet",
      body: "Nothing is shown here. The pages below are the ones this part of the app has today.",
      action: { label: links[0].label, href: ctx.href(links[0].path) },
      secondary: links[1] ? { label: links[1].label, href: ctx.href(links[1].path) } : null,
    }),
  );
}
