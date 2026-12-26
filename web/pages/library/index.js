// Library: saved queries, lookup tables, feeds and threat feeds. The tab is in the URL
// (?tab=queries|lookups|feeds|threat-feeds) so each can be linked to. Saved queries need
// dashboards:read; lookup tables, feeds and threat feeds need lookups:read. A role with
// only one of the two sees only its tabs.

import { h } from "../../lib/dom.js";
import { areaNav, noAccess, pageHead } from "../alerts/kit.js";
import { queriesView } from "./queries.js";
import { lookupsView } from "./lookups.js";
import { threatFeedsView } from "./threatfeeds.js";

export const LIBRARY_TABS = Object.freeze(["queries", "lookups", "feeds", "threat-feeds"]);
const NEEDS = { queries: "dashboards:read", lookups: "lookups:read", feeds: "lookups:read", "threat-feeds": "lookups:read" };
const LABELS = { queries: "Saved queries", lookups: "Lookup tables", feeds: "Feeds", "threat-feeds": "Threat feeds" };
const SUBTITLES = {
  queries: "Queries saved from Search, yours and the ones shared with the workspace.",
  lookups: "Tables that queries, rules and entity pages look values up in.",
  feeds: "Lookup tables kept up to date from an address, such as threat intelligence lists.",
  "threat-feeds": "Lists of indicators that others publish, fetched on a schedule into lookup tables.",
};
const VIEWS = {
  queries: (ctx) => queriesView(ctx),
  lookups: (ctx) => lookupsView(ctx, { feeds: false }),
  feeds: (ctx) => lookupsView(ctx, { feeds: true }),
  "threat-feeds": (ctx) => threatFeedsView(ctx),
};

// The tab the URL names; else the first one the role may open.
export function libraryTab(query, can) {
  const asked = query && query.tab;
  if (LIBRARY_TABS.includes(asked)) return asked;
  return LIBRARY_TABS.find((id) => can(NEEDS[id])) || "queries";
}

export function render(context) {
  let ctx = context;
  const head = pageHead({ title: "Library" });
  const navSlot = h("div", { class: "library-nav" });
  const body = h("div", { class: "library-body" });
  const el = h("div", { class: "page library-page" }, head, navSlot, body);
  if (!ctx.can("dashboards:read") && !ctx.can("lookups:read")) {
    body.appendChild(noAccess(ctx, { what: "open the library", needs: ["dashboards:read", "lookups:read"] }));
    return el;
  }

  let tab = null;
  let view = null;

  function show() {
    const next = libraryTab(ctx.query, (permission) => ctx.can(permission));
    navSlot.replaceChildren(
      areaNav(
        "Library",
        LIBRARY_TABS.filter((id) => ctx.can(NEEDS[id])).map((id) => ({ id, label: LABELS[id], href: ctx.href("/library", { tab: id }) })),
        next,
      ),
    );
    head.setSubtitle(SUBTITLES[next]);
    if (next === tab && view) {
      if (view.update) view.update(ctx);
      return;
    }
    if (view && view.destroy) view.destroy();
    tab = next;
    view = VIEWS[next](ctx);
    body.replaceChildren(view.el);
  }

  show();
  return {
    el,
    update(next) {
      ctx = next;
      show();
    },
    destroy() {
      if (view && view.destroy) view.destroy();
    },
  };
}
