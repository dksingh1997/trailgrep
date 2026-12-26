// Library, Threat feeds tab. A threat feed is a list of indicators somebody else
// publishes (addresses, domains, hashes, CVE ids); the server fetches it on a schedule
// into a lookup table of the same name.
//
//   GET    /v1/threat-feeds               {items, presets, types}
//   POST   /v1/threat-feeds/{id}/refresh  {ok, result, error, feed}; a fetch that fails
//                                         answers 200 with ok: false and the reason
//   DELETE /v1/threat-feeds/{id}          {deleted, id, table, table_kept}; the table stays
//
// Reading needs lookups:read; everything else lookups:write. A feed with
// managed_by: "configuration" is named by the server's configuration and is changed
// there. Adding and changing are in threatfeedform.js.

import { h, replace } from "../../lib/dom.js";
import { formatNumber, plural } from "../../lib/format.js";
import { badge, button, confirmDialog, emptyState, kvList, toast } from "../../components/index.js";
import { loadFailure, noAccess, stateSlot, timeAgo } from "../alerts/kit.js";
import { TYPE_WORDS, feedDialog, kindWords, presetDialog } from "./threatfeedform.js";

export const CONFIGURATION_WORDS = "This feed comes from the configuration file, so it is changed there.";
const STATUS = { fresh: ["Fetched", "ok"], failed: ["Failed", "danger"], never_fetched: ["Not fetched yet", "neutral"], invalid: ["Cannot be used", "danger"] };
const NOTHING = Object.freeze({ items: [], presets: [], types: [] });

export function feedStatus(feed) {
  const found = STATUS[feed.status] || [String(feed.status || "Unknown"), "neutral"];
  return { word: found[0], tone: found[1] };
}

export const feedTitle = (feed) => feed.title || feed.name || feed.id;

// A reason as the server stored it ("feed x: ... answered HTTP 404") as a sentence.
export function sentence(text) {
  const words = String(text || "").trim();
  return words ? words[0].toUpperCase() + words.slice(1) + (/[.!?]$/.test(words) ? "" : ".") : "";
}

// What a fetch did, for the toast.
export function fetchedWords(title, result) {
  const r = result || {};
  if (!r.added && !r.updated && !r.expired) return "Fetched " + title + ": nothing new, " + plural(r.total || 0, "indicator") + ".";
  return "Fetched " + title + ": " + formatNumber(r.added || 0) + " added, " + formatNumber(r.expired || 0) + " removed, " + plural(r.total || 0, "indicator") + " now.";
}

export function threatFeedsView(context) {
  let ctx = context;
  const el = h("div", { class: "library-threat-feeds-tab" });
  if (!ctx.can("lookups:read")) {
    el.appendChild(noAccess(ctx, { what: "see threat feeds", needs: "lookups:read" }));
    return { el };
  }
  const canWrite = ctx.can("lookups:write");
  let data = NOTHING;
  let reasons = {}; // feed id -> why "Fetch now" failed here, as the server said it

  const openPresets = () => presetDialog(ctx, { presets: data.presets, onAdded: load });
  const openOwn = () => feedDialog(ctx, { types: data.types, onSaved: load });
  const actions = h("div", { class: "library-threat-actions" });
  const summary = h("p", { class: "library-summary muted", "aria-live": "polite" });
  const slot = stateSlot({ class: "library-list", skeleton: { kind: "table", rows: 4 } });
  const intro = h("p", { class: "muted library-intro" }, "A threat feed is a list of indicators that somebody else publishes: addresses, domains, file hashes, CVE ids. Trailgrep fetches each one on a schedule into a lookup table, which rules and enrichment steps read.");
  el.append(intro, actions, summary, slot);

  // The ways to add a feed, above the list. With no feeds the empty state carries the
  // same two, and until the list is known there is nothing to add to.
  function offer(on) {
    replace(actions, on && canWrite ? [data.presets.length ? button({ label: "Add from a preset", icon: "plus", variant: "primary", onClick: openPresets }) : null, button({ label: "Add a feed of your own", icon: "plus", onClick: openOwn })] : null);
    actions.hidden = !actions.firstChild;
  }
  offer(false);

  function facts(feed) {
    const schedule = feed.schedule || {};
    const refresh = feed.last_refresh || {};
    const change = feed.last_change;
    const counts = feed.indicators || {};
    const kinds = kindWords(counts.by_kind);
    // The table is there once a fetch has written it; until then there is nothing to open.
    const written = Boolean(refresh.wrote_table_at);
    return [
      { key: "Lookup table", value: feed.table, mono: true, href: written ? ctx.href("/library", { tab: "lookups", table: feed.table }) : null, after: written ? null : h("span", { class: "muted" }, " (written by the first fetch)") },
      { key: "Schedule", value: h("span", null, schedule.every ? "Every " + schedule.every : "Not set", schedule.next_refresh_at ? [", next fetch ", timeAgo(schedule.next_refresh_at)] : null) },
      { key: "Last refresh", value: refresh.at ? h("span", null, timeAgo(refresh.at), change ? ", " + formatNumber(change.added) + " added, " + formatNumber(change.removed) + " removed" : null) : "Never" },
      { key: "Indicators", value: formatNumber(counts.total || 0) + (kinds ? ": " + kinds : "") },
      { key: "Type", value: TYPE_WORDS[feed.type] || feed.type },
      { key: "Fetched from", value: feed.url, mono: true, after: feed.url_has_credentials ? h("span", { class: "muted" }, " (its key or sign-in is saved and not shown)") : null },
      feed.licence ? { key: "Licence", value: feed.licence } : null,
    ];
  }

  // One feed. Someone who may change feeds gets Fetch now on every usable feed, and
  // Change and Delete on the feeds made here; the configuration's are changed there.
  function card(feed) {
    const title = feedTitle(feed);
    const status = feedStatus(feed);
    const fromConfiguration = feed.managed_by === "configuration";
    const invalid = feed.status === "invalid";
    const buttons = canWrite
      ? [
          invalid ? null : button({ label: "Fetch now", ariaLabel: "Fetch " + title + " now", icon: "refresh", size: "sm", onClick: (event) => fetchNow(feed, event.currentTarget) }),
          fromConfiguration || invalid ? null : button({ label: "Change", ariaLabel: "Change " + title, size: "sm", onClick: () => feedDialog(ctx, { feed, types: data.types, onSaved: load }) }),
          fromConfiguration ? null : button({ label: "Delete", ariaLabel: "Delete " + title, size: "sm", variant: "danger", onClick: () => remove(feed) }),
        ].filter(Boolean)
      : [];
    const said = reasons[feed.id];
    const stored = feed.last_error && feed.last_error.message;
    return h(
      "li",
      { class: "card card-pad stack library-threat-feed", "data-feed": feed.id },
      h(
        "div",
        { class: "row-between row-wrap" },
        h("div", { class: "row row-wrap" }, h("h3", null, title), title !== feed.name ? h("span", { class: "mono muted" }, feed.name) : null, badge(status.word, { tone: status.tone }), fromConfiguration ? badge("From the configuration", { tone: "info" }) : null),
        buttons.length ? h("div", { class: "row" }, buttons) : null,
      ),
      said || stored ? h("p", { class: "library-threat-reason" }, h("strong", null, said ? "Fetch now failed: " : invalid ? "Why it cannot be used: " : "Why it failed: "), sentence(said || stored), invalid ? null : " Its lookup table is as it was.") : null,
      invalid ? null : kvList(facts(feed), { compact: true }),
      fromConfiguration ? h("p", { class: "muted small library-threat-managed" }, CONFIGURATION_WORDS) : null,
    );
  }

  function draw() {
    const items = data.items;
    const failing = items.filter((feed) => feed.status === "failed" || feed.status === "invalid").length;
    summary.textContent = items.length ? plural(items.length, "threat feed") + (failing ? ", " + failing + " failing" : "") : "";
    offer(items.length > 0);
    if (items.length === 0) {
      const own = { label: "Add a feed of your own", onClick: openOwn };
      slot.show(
        emptyState({
          icon: "shield",
          title: "No threat feeds yet",
          body: "Start with a built-in feed, such as the CISA catalog of exploited vulnerabilities, or add the address of a feed you have.",
          action: canWrite ? (data.presets.length ? { label: "Add from a preset", onClick: openPresets } : own) : null,
          secondary: canWrite && data.presets.length ? own : null,
          note: canWrite ? null : "Adding a feed needs the permission lookups:write.",
        }),
      );
      return;
    }
    slot.show(h("ul", { class: "library-threat-feeds", "aria-label": "Threat feeds" }, items.map(card)));
  }

  // Fetch one feed now. A fetch that fails is an answer (ok: false) with the reason; it
  // is kept beside the feed, and the toast only says where to look.
  async function fetchNow(feed, buttonEl) {
    const title = feedTitle(feed);
    if (buttonEl && buttonEl.setBusy) buttonEl.setBusy(true);
    try {
      const answer = (await ctx.api.refreshThreatFeed(feed.id)) || {};
      if (answer.feed) data = Object.assign({}, data, { items: data.items.map((item) => (item.id === feed.id ? answer.feed : item)) });
      if (answer.ok) {
        delete reasons[feed.id];
        toast(fetchedWords(title, answer.result), { kind: "success" });
      } else {
        reasons[feed.id] = answer.error || "The server did not say why.";
        toast("Could not fetch " + title + ". The reason is shown with the feed.", { kind: "error" });
      }
    } catch (err) {
      if (err && err.cancelled) return;
      reasons[feed.id] = (err && err.message) || "The server did not say why.";
      toast("Could not fetch " + title + ". The reason is shown with the feed.", { kind: "error" });
    } finally {
      if (buttonEl && buttonEl.setBusy) buttonEl.setBusy(false);
    }
    draw();
  }

  async function remove(feed) {
    const title = feedTitle(feed);
    const table = feed.table || feed.name;
    const yes = await confirmDialog({
      title: "Delete the feed " + title + "?",
      body: "Trailgrep stops fetching it. Its lookup table " + table + " stays, because rules and enrichment steps may read it. Delete the table under Lookup tables when it is no longer wanted.",
      actionLabel: "Delete the feed",
      danger: true,
    });
    if (!yes) return;
    try {
      const gone = await ctx.api.deleteThreatFeed(feed.id);
      toast("Deleted the feed " + title + "." + (gone && gone.table_kept ? " Its lookup table " + gone.table + " stays." : ""), { kind: "success" });
      load();
    } catch (err) {
      if (err && err.cancelled) return;
      toast("Could not delete " + title + ": " + ((err && err.message) || "the server did not say why"), { kind: "error" });
    }
  }

  async function load() {
    slot.loading();
    try {
      const page = await ctx.api.listThreatFeeds({}, { cancelKey: "library-threat-feeds" });
      data = { items: (page && page.items) || [], presets: (page && page.presets) || [], types: (page && page.types) || [] };
      reasons = {};
      draw();
    } catch (err) {
      if (err.cancelled) return;
      data = NOTHING;
      summary.textContent = "";
      offer(false);
      slot.fail(loadFailure(ctx, { error: err, what: "Could not load the threat feeds", forbidden: "see threat feeds", needs: "lookups:read", onRetry: load }));
    }
  }

  load();
  return {
    el,
    update(next) {
      ctx = next;
    },
    destroy() {
      ctx.api.cancel("library-threat-feeds");
    },
  };
}
