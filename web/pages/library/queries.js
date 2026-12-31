// Library, Saved queries tab: run a saved query in Search, change it, share it with the
// workspace or with certain roles, or keep it private, delete it. The search text and
// "mine" live in the URL (?q=text&mine=1).
//
// The server lists the caller's own queries and the ones shared with them. The owner and
// the roles named as editors change one; only the owner changes who sees it and deletes
// it (an administrator may also change or delete one shared with the whole workspace).
// Anyone else who may write takes ownership first. Everyone who sees it can run it.

import { h, debounce } from "../../lib/dom.js";
import { plural } from "../../lib/format.js";
import { button, checkbox, confirmDialog, emptyState, form, icon, iconButton, input, menuButton, modal, table, textarea, toast } from "../../components/index.js";
import { errInfo, fieldError, loadFailure, moreButton, noAccess, patchedQuery, searchHref, stateSlot, timeAgo } from "../alerts/kit.js";
import { ONLY_OWNER, loadRoleNames, seenByBadge, sharingFields, sharingValues } from "../dashboards/share.js";
import { hasVisibility, sharingOf, sharingProblems, visibilityOf } from "../dashboards/sharing.js";

export const QUERY_PAGE = 100;

export function queryFilters(query) {
  const q = query || {};
  return { q: String(q.q || "").trim(), mine: q.mine === "1" || q.mine === "true" };
}

export function queryParams(filters, cursor) {
  const out = { limit: QUERY_PAGE, sort: "name" };
  if (filters.q) out.q = filters.q;
  if (filters.mine) out.mine = "true";
  if (cursor) out.cursor = cursor;
  return out;
}

// PUT replaces the whole saved query, so every stored field goes back with the change.
// How it is shared goes back the way it came: as `visibility`, `shared_with_roles` and
// `editors` when the answer carried them, else as the older `sharing`. A change that
// names `visibility` drops `sharing`, which can only say private or workspace.
export function queryBody(saved, changes) {
  const body = { name: saved.name, description: saved.description || "", query: saved.query, start: saved.start || null, end: saved.end || null, tags: saved.tags || [] };
  if (hasVisibility(saved)) Object.assign(body, sharingOf(saved));
  else body.sharing = saved.sharing || (saved.shared ? "workspace" : "private");
  Object.assign(body, changes || {});
  if (body.visibility !== undefined) delete body.sharing;
  if (typeof saved.version === "number") body.version = saved.version;
  return body;
}

// What the form says about sharing, as fields of a request. Private or workspace with
// no editor role is sent as `sharing`, which every version of the server reads; roles
// and editors need the three fields.
export function sharingChanges(values, saved) {
  const fields = sharingValues(values, "sharing");
  if (fields.visibility !== "roles" && !fields.editors.length && !hasVisibility(saved)) return { sharing: fields.visibility };
  return fields;
}

export function tagList(text) {
  const out = [];
  for (const part of String(text || "").split(",")) {
    const tag = part.trim();
    if (tag && !out.includes(tag)) out.push(tag);
  }
  return out;
}

function rangeWords(saved) {
  if (!saved.start) return "Search's own range";
  return saved.start + " to " + (saved.end || "now");
}

export function queriesView(context) {
  let ctx = context;
  const el = h("div", { class: "library-queries-tab" });
  if (!ctx.can("dashboards:read")) {
    el.appendChild(noAccess(ctx, { what: "see saved queries", needs: "dashboards:read" }));
    return { el };
  }
  const canWrite = ctx.can("dashboards:write");
  const me = (ctx.store && ctx.store.get("me")) || {};
  const myId = me.user && me.user.id;
  const myNames = me.user ? [me.user.username, me.user.name].filter(Boolean) : [];
  // The server says who may change a query (`can_edit`) and whose it is (`is_owner`); the
  // comparison with the caller is only for an answer that carries neither.
  const mayChange = (saved) => canWrite && (typeof saved.can_edit === "boolean" ? saved.can_edit : ctx.can("settings:write") || (myId && saved.owner_id === myId) || myNames.includes(saved.owner));
  const isMine = (saved) => (typeof saved.is_owner === "boolean" ? saved.is_owner : Boolean((myId && saved.owner_id === myId) || myNames.includes(saved.owner)));
  // Only the owner deletes; an administrator may delete one shared with the whole workspace.
  const mayDelete = (saved) => isMine(saved) || (visibilityOf(saved, "private") === "workspace" && ctx.can("settings:write"));

  async function takeOver(saved) {
    const yes = await confirmDialog({ title: "Take ownership of " + saved.name + "?", body: "You become its owner and can change it. " + (saved.owner ? saved.owner + " stops being the owner. " : "") + "The audit log records who took it and who owned it before.", actionLabel: "Take ownership" });
    if (!yes) return;
    try {
      await ctx.api.takeSavedQueryOwnership(saved.id);
      toast("You own " + saved.name + " now.", { kind: "success" });
      load();
    } catch (err) {
      if (err.cancelled) return;
      toast("Could not take ownership of " + saved.name + ": " + err.message, { kind: "error" });
    }
  }

  // The role names for the sharing fields, read once for those who may list roles. Until
  // they are here (or for a role that may not list them) the names are typed.
  let roles = null;
  if (canWrite) loadRoleNames(ctx).then((found) => { roles = found; }, () => {});

  let filters = queryFilters(ctx.query);
  let key = JSON.stringify(filters);
  let rows = [];
  let tableEl = null;

  const text = input({ label: "Search saved queries", name: "q", value: filters.q, placeholder: "Name, tag or query text", onInput: debounce((value) => apply({ q: value.trim() || null }), 250) });
  const mine = checkbox({ label: "Only mine", name: "mine", checked: filters.mine, onChange: (on) => apply({ mine: on ? "1" : null }) });
  const summary = h("p", { class: "library-summary muted", "aria-live": "polite" });
  const slot = stateSlot({ class: "library-list" });
  const more = moreButton({ load: (cursor) => load(cursor) });
  el.append(
    h("div", { class: "library-filters" }, text, mine, canWrite ? button({ label: "New saved query", icon: "plus", variant: "primary", onClick: () => editDialog(null) }) : null),
    summary,
    slot,
    h("div", { class: "library-more" }, more),
  );

  function runHref(saved) {
    return searchHref(ctx, saved.query, saved.start ? { start: saved.start, end: saved.end } : null);
  }

  // Create (saved === null) or change a saved query. Its owner also says who sees it and
  // who else may change it; for anyone else those fields show what is stored.
  function editDialog(saved) {
    const locked = saved && !isMine(saved) ? ONLY_OWNER + " Take ownership to change it." : null;
    const fields = {
      name: input({ label: "Name", name: "name", required: true, value: saved ? saved.name : "", maxLength: 200 }),
      query: textarea({ label: "Query", name: "query", required: true, mono: true, rows: 4, value: saved ? saved.query : "", hint: "The query text, as you would type it in Search." }),
      description: textarea({ label: "Description", name: "description", rows: 2, value: saved ? saved.description : "", hint: "Optional. What the query answers." }),
      start: input({ label: "From", name: "start", mono: true, value: saved ? saved.start || "" : "-24h", hint: "Such as -24h, -7d or an exact time. Leave empty to use the range Search has." }),
      end: input({ label: "To", name: "end", mono: true, value: saved ? saved.end || "" : "now" }),
      tags: input({ label: "Tags", name: "tags", value: saved ? (saved.tags || []).join(", ") : "", hint: "Separate tags with commas." }),
    };
    const sharing = sharingFields(saved || { visibility: "private" }, { name: "sharing", fallback: "private", roles, locked });
    const dialog = modal({
      title: saved ? "Edit saved query" : "New saved query",
      size: "md",
      body: form({
        fields: Object.values(fields).concat(sharing),
        validate: (v) => sharingProblems(sharingValues(v, "sharing")),
        submitLabel: saved ? "Save changes" : "Save query",
        failLabel: saved ? "Could not save the changes" : "Could not save the query",
        secondary: { label: "Cancel", onClick: () => dialog.close() },
        onSubmit: async (v) => {
          const changes = Object.assign({ name: v.name.trim(), query: v.query, description: v.description.trim(), start: v.start.trim() || null, end: v.end.trim() || null, tags: tagList(v.tags) }, sharingChanges(v, saved));
          try {
            if (saved) await ctx.api.updateSavedQuery(saved.id, queryBody(saved, changes));
            else await ctx.api.createSavedQuery(changes);
          } catch (err) {
            // A query that does not parse comes back as invalid_query with a position.
            if (err && err.code === "invalid_query") err.details = Object.assign({}, err.details, { field: "query" });
            throw fieldError(err, { visibility: "sharing" });
          }
          dialog.close();
          toast(saved ? "Saved the changes to " + changes.name + "." : "Saved " + changes.name + ".", { kind: "success" });
          load(null);
        },
      }),
    });
  }

  async function setSharing(saved, sharing) {
    try {
      await ctx.api.updateSavedQuery(saved.id, queryBody(saved, hasVisibility(saved) ? { visibility: sharing, shared_with_roles: [] } : { sharing }));
      toast(sharing === "workspace" ? saved.name + " is now shared with the workspace." : saved.name + " is now private.", { kind: "success" });
      load(null);
    } catch (err) {
      if (err.cancelled) return;
      toast("Could not change who sees " + saved.name + ": " + err.message, { kind: "error" });
    }
  }

  async function remove(saved) {
    const seen = visibilityOf(saved, "private");
    const ok = await confirmDialog({ title: "Delete " + saved.name + "?", body: seen === "workspace" ? "It is shared, so it disappears for everyone in the workspace. This cannot be undone." : seen === "roles" ? "It is shared with roles, so it disappears for everyone who holds one of them. This cannot be undone." : "This cannot be undone.", actionLabel: "Delete the query", danger: true });
    if (!ok) return;
    try {
      await ctx.api.deleteSavedQuery(saved.id);
      toast("Deleted " + saved.name + ".", { kind: "success" });
      load(null);
    } catch (err) {
      if (err.cancelled) return;
      toast("Could not delete " + saved.name + ": " + err.message, { kind: "error" });
    }
  }

  function actions(saved) {
    // The items are made when the menu opens, so each opening draws its own icons.
    const take = () => ({ label: "Take ownership", icon: icon("key"), onSelect: () => takeOver(saved) });
    const menu = (items) => menuButton(iconButton({ icon: "more", label: "Actions for " + saved.name, size: "sm" }), items);
    // Someone else's query: with the permission to write, ownership can be taken.
    if (!mayChange(saved)) return canWrite && saved.can_edit === false ? menu(() => [take()]) : null;
    const mine = isMine(saved);
    const seen = visibilityOf(saved, "private");
    return menu(() => [
      { label: "Edit", icon: icon("braces"), onSelect: () => editDialog(saved) },
      mine && seen !== "private" ? { label: "Make private", onSelect: () => setSharing(saved, "private") } : null,
      (mine || !hasVisibility(saved)) && seen === "private" ? { label: "Share with the workspace", icon: icon("share"), onSelect: () => setSharing(saved, "workspace") } : null,
      // An editor who is not the owner: the rest needs the query to be theirs.
      saved.is_owner === false ? take() : null,
      mayDelete(saved) ? "divider" : null,
      mayDelete(saved) ? { label: "Delete", icon: icon("x"), danger: true, onSelect: () => remove(saved) } : null,
    ]);
  }

  const columns = [
    { key: "name", label: "Name", width: 240, render: (row) => h("a", { class: "truncate library-name", href: runHref(row), title: (row.description || row.name) + ". Opens in Search." }, row.name) },
    { key: "query", label: "Query", primary: true, minWidth: 200, render: (row) => h("code", { class: "mono truncate", title: row.query }, row.query) },
    { key: "range", label: "Time range", optional: 2, width: 120, render: (row) => h("span", { class: "truncate", title: rangeWords(row) }, rangeWords(row)) },
    { key: "tags", label: "Tags", optional: 1, width: 110, render: (row) => h("span", { class: "truncate", title: (row.tags || []).join(", ") }, (row.tags || []).join(", ")) },
    { key: "owner", label: "Owner", width: 110, render: (row) => (isMine(row) ? "You" : row.owner || "Unknown") },
    { key: "sharing", label: "Seen by", width: 120, render: (row) => seenByBadge(row, { fallback: "private", mine: typeof row.is_owner === "boolean" || row.owner_id || row.owner ? isMine(row) : undefined }) },
    { key: "updated_at", label: "Changed", width: 120, render: (row) => timeAgo(row.updated_at) },
    { key: "actions", label: "Actions", width: 88, render: actions },
  ];

  function draw(total) {
    summary.textContent = rows.length ? plural(rows.length, "saved query", "saved queries") + " shown" + (typeof total === "number" && total > rows.length ? " of " + total : "") : "";
    if (rows.length === 0) {
      tableEl = null;
      const searched = Boolean(filters.q || filters.mine);
      slot.show(
        searched
          ? emptyState({ icon: "search", title: "No saved query matches", body: filters.mine && !filters.q ? "You have not saved a query yet." : "Nothing matches that text.", action: { label: "Show all saved queries", onClick: () => { text.setValue(""); apply({ q: null, mine: null }); } } })
          : emptyState({ icon: "save", title: "No saved queries yet", body: "Save a query from Search to run it again later, or to share it with the workspace.", action: ctx.can("query:run") ? { label: "Open Search", href: ctx.href("/search") } : null, note: ctx.can("query:run") ? null : "Your role cannot run queries, so there is nothing to save." }),
      );
      return;
    }
    if (!tableEl) tableEl = table({ columns, rows, label: "Saved queries", onRowClick: ctx.can("query:run") ? (row) => ctx.navigate("/search", Object.assign({ q: row.query }, row.start ? { start: row.start, end: row.end || "now" } : null)) : null });
    else tableEl.setRows(rows);
    slot.show(tableEl);
  }

  async function load(cursor) {
    if (!cursor) slot.loading();
    try {
      const page = await ctx.api.listSavedQueries(queryParams(filters, cursor), { cancelKey: cursor ? "library-queries-more" : "library-queries" });
      const items = (page && page.items) || [];
      rows = cursor ? rows.concat(items) : items;
      more.setNext(page && page.next);
      draw(page && page.total);
      return page;
    } catch (err) {
      if (err.cancelled) return null;
      if (cursor) throw err;
      rows = [];
      tableEl = null;
      summary.textContent = "";
      more.setNext(null);
      slot.fail(loadFailure(ctx, { error: err, what: "Could not load saved queries", forbidden: "see saved queries", needs: errInfo(err, "needs") || "dashboards:read", onRetry: () => load(null) }));
      return null;
    }
  }

  function sync(query) {
    filters = queryFilters(query);
    if (text.getValue().trim() !== filters.q) text.setValue(filters.q);
    mine.setValue(filters.mine);
    const next = JSON.stringify(filters);
    if (next === key) return;
    key = next;
    load(null);
  }

  function apply(patch) {
    const next = patchedQuery(ctx.query, patch);
    ctx.setQuery(patch, { push: false });
    sync(next);
  }

  load(null);
  return {
    el,
    update(next) {
      ctx = next;
      sync(ctx.query);
    },
    destroy() {
      ctx.api.cancel("library-queries");
      ctx.api.cancel("library-queries-more");
      ctx.api.cancel("sharing-roles");
    },
  };
}
