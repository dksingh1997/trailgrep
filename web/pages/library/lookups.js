// Library, Lookup tables and Feeds tabs. A lookup table is a CSV the query language can
// look values up in; a feed is a lookup table the server fetches from an https URL on a
// schedule (threat intelligence lists, cloud address ranges). Both are one list on the
// server, GET /v1/lookup-tables; the Feeds tab shows the tables that have a refresh URL.
//
// In the URL: ?tab=lookups|feeds&q=text&builtin=0&table=<name> (the open table).

import { h, debounce } from "../../lib/dom.js";
import { formatNumber, plural } from "../../lib/format.js";
import { everyPage } from "../../lib/listing.js";
import { badge, button, checkbox, emptyState, input, listCut, table } from "../../components/index.js";
import { loadFailure, noAccess, patchedQuery, stateSlot, timeAgo } from "../alerts/kit.js";
import { openTable, refreshBadge } from "./tabledetail.js";
import { KEY_TYPE_WORDS, feedDialog, uploadDialog } from "./uploads.js";

export const TABLES_LIMIT = 500;

export function tableFilters(query) {
  const q = query || {};
  return { q: String(q.q || "").trim(), builtin: !(q.builtin === "0" || q.builtin === "false") };
}

export function tableParams(filters, feeds) {
  const out = { limit: TABLES_LIMIT };
  if (filters.q) out.q = filters.q;
  if (feeds || !filters.builtin) out.builtin = "false";
  return out;
}

function kindBadge(row) {
  if (row.builtin) return badge("Built in", { tone: "info" });
  return row.refresh ? badge("Feed", { tone: "accent" }) : badge("Uploaded");
}

export function lookupsView(context, options) {
  let ctx = context;
  const feeds = Boolean(options && options.feeds);
  const el = h("div", { class: feeds ? "library-feeds-tab" : "library-lookups-tab" });
  if (!ctx.can("lookups:read")) {
    el.appendChild(noAccess(ctx, { what: feeds ? "see feeds" : "see lookup tables", needs: "lookups:read" }));
    return { el };
  }
  const canWrite = ctx.can("lookups:write");

  let filters = tableFilters(ctx.query);
  let key = JSON.stringify(filters);
  let rows = [];
  let tableEl = null;
  // What was read of the list (lib/listing.js): whether `rows` is all of it.
  let read = null;
  let opened = null; // {name, panel}
  let leaving = false;

  const text = input({ label: feeds ? "Search feeds" : "Search lookup tables", name: "q", value: filters.q, placeholder: "Name or description", onInput: debounce((value) => apply({ q: value.trim() || null }), 250) });
  const builtin = feeds ? null : checkbox({ label: "Show built-in tables", name: "builtin", checked: filters.builtin, onChange: (on) => apply({ builtin: on ? null : "0" }) });
  const add = !canWrite ? null : feeds ? button({ label: "Add a feed", icon: "plus", variant: "primary", onClick: () => feedDialog(ctx, created) }) : button({ label: "Upload a table", icon: "arrow-up", variant: "primary", onClick: () => uploadDialog(ctx, created) });
  const summary = h("p", { class: "library-summary muted", "aria-live": "polite" });
  const slot = stateSlot({ class: "library-list" });
  el.append(
    h("p", { class: "muted library-intro" }, feeds ? "A feed is a lookup table fetched from an https address on a schedule: threat intelligence lists, cloud address ranges. Entity pages and rules match against it like any other table." : "Lookup tables add what you know to events: who owns an address, which accounts are privileged. Queries read them with the lookup stage."),
    h("div", { class: "library-filters" }, text, builtin, add),
    summary,
    slot,
  );

  function created(made) {
    load().then(() => show(made.name, true));
  }

  // Open (or close, with null) the drawer of one table and keep ?table= in step.
  function show(name, writeUrl) {
    if (opened && opened.name === name) return;
    if (opened) {
      const old = opened;
      opened = null;
      leaving = true;
      old.panel.close();
      leaving = false;
    }
    if (!name) return;
    const panel = openTable(ctx, name, {
      onChanged: () => load(),
      onClose: () => {
        if (leaving || !opened || opened.name !== name) return;
        opened = null;
        ctx.setQuery({ table: null });
      },
    });
    opened = { name, panel };
    if (writeUrl) ctx.setQuery({ table: name }, { push: true });
  }

  const columns = [
    { key: "name", label: "Name", primary: true, minWidth: 200, render: (row) => h("button", { type: "button", class: "library-open mono truncate", title: "Open " + row.name, onClick: () => show(row.name, true) }, row.name) },
    { key: "kind", label: "Kind", width: 90, render: kindBadge },
    { key: "description", label: "Description", optional: 1, width: 220, render: (row) => h("span", { class: "truncate", title: row.description || "" }, row.description || "") },
    { key: "rows", label: "Rows", width: 80, align: "right", render: (row) => formatNumber(row.rows || 0) },
    { key: "key_column", label: "Key", width: 150, render: (row) => h("span", { class: "truncate", title: row.key_column + ", " + (KEY_TYPE_WORDS[row.key_type] || row.key_type) }, h("span", { class: "mono" }, row.key_column), " ", h("span", { class: "muted" }, (KEY_TYPE_WORDS[row.key_type] || row.key_type || "").toLowerCase())) },
    feeds ? { key: "refresh", label: "Last fetch", width: 170, render: (row) => refreshBadge(row.refresh) } : null,
    feeds ? { key: "every", label: "Every", width: 70, render: (row) => (row.refresh && row.refresh.every) || "" } : null,
    { key: "updated_at", label: "Changed", width: 100, render: (row) => (row.builtin ? h("span", { class: "muted" }, "Ships with it") : timeAgo(row.updated_at)) },
  ].filter(Boolean);

  function draw() {
    const failing = rows.filter((row) => row.refresh && row.refresh.last_status === "error").length;
    summary.textContent = rows.length ? plural(rows.length, feeds ? "feed" : "lookup table", feeds ? "feeds" : "lookup tables") + (failing ? ", " + failing + " failing to fetch" : "") : "";
    if (rows.length === 0) {
      tableEl = null;
      if (filters.q) {
        slot.show(emptyState({ icon: "search", title: feeds ? "No feed matches" : "No lookup table matches", body: "Nothing has that text in its name or description.", action: { label: "Clear the search", onClick: () => { text.setValue(""); apply({ q: null }); } } }));
      } else if (feeds) {
        slot.show(emptyState({ icon: "refresh", title: "No feeds yet", body: "Add the address of a list you trust, such as a threat intelligence feed in CSV. It is fetched now and then on the schedule you give.", action: canWrite ? { label: "Add a feed", onClick: () => feedDialog(ctx, created) } : null, note: canWrite ? null : "Adding a feed needs the permission lookups:write." }));
      } else {
        slot.show(emptyState({ icon: "table", title: "No lookup tables yet", body: "Upload a CSV whose first row names the columns.", action: canWrite ? { label: "Upload a table", onClick: () => uploadDialog(ctx, created) } : null, note: canWrite ? null : "Uploading a table needs the permission lookups:write." }));
      }
      return;
    }
    if (!tableEl) tableEl = table({ columns, rows, label: feeds ? "Feeds" : "Lookup tables", onRowClick: (row) => show(row.name, true) });
    else tableEl.setRows(rows);
    slot.show(listCut(read, "table", "tables", { onMore: () => load(read) }), tableEl);
  }

  // `from`: what Load more goes on from.
  async function load(from) {
    slot.loading();
    try {
      const page = await everyPage((query) => ctx.api.listLookupTables(query, { cancelKey: "library-tables" }), { query: tableParams(filters, feeds), from: from && from.cursor ? from : null });
      read = page;
      const items = (page && page.items) || [];
      rows = feeds ? items.filter((item) => item.refresh && item.refresh.url) : items;
      draw();
    } catch (err) {
      if (err.cancelled) return;
      rows = [];
      tableEl = null;
      summary.textContent = "";
      slot.fail(loadFailure(ctx, { error: err, what: feeds ? "Could not load the feeds" : "Could not load lookup tables", forbidden: feeds ? "see feeds" : "see lookup tables", needs: "lookups:read", onRetry: load }));
    }
  }

  // fromRouter: the URL changed under the page (back, forward, a link), so the open
  // table follows it too. A filter change made here leaves the drawer alone.
  function sync(query, fromRouter) {
    filters = tableFilters(query);
    if (text.getValue().trim() !== filters.q) text.setValue(filters.q);
    if (builtin) builtin.setValue(filters.builtin);
    if (fromRouter) show((query && query.table) || null, false);
    const next = JSON.stringify(filters);
    if (next === key) return;
    key = next;
    load();
  }

  function apply(patch) {
    const next = patchedQuery(ctx.query, patch);
    ctx.setQuery(patch, { push: false });
    sync(next, false);
  }

  load();
  if (ctx.query.table) show(ctx.query.table, false);
  return {
    el,
    update(next) {
      ctx = next;
      sync(ctx.query, true);
    },
    destroy() {
      ctx.api.cancel("library-tables");
      if (opened) {
        leaving = true;
        opened.panel.close();
        opened = null;
      }
    },
  };
}
