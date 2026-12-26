// Library: one lookup table in a drawer. What it holds, a preview of its rows with a
// search, where it is used, and for a role with lookups:write: replace the rows, roll
// back to the version before, fetch a feed now, delete.
//
//   GET  /v1/lookup-tables/{name}?references=true
//   GET  /v1/lookup-tables/{name}/rows?offset=&limit=&q=   {columns, items, next, total}
//   POST /v1/lookup-tables/{name}/rollback | /refresh
//   DELETE /v1/lookup-tables/{name}[?force=true]           409 lookup_table_in_use {references}

import { h, debounce } from "../../lib/dom.js";
import { formatBytes, formatNumber, plural } from "../../lib/format.js";
import { badge, button, codeBlock, confirmDialog, drawer, emptyState, input, kvList, notice, table, toast } from "../../components/index.js";
import { act, errInfo, exactTime, loadFailure, moreButton, section, stateSlot } from "../alerts/kit.js";
import { KEY_TYPE_WORDS, replaceDialog } from "./uploads.js";

export const ROWS_PAGE = 50;
const REFRESH_TONE = { ok: "ok", unchanged: "ok", error: "danger" };
const REFRESH_WORDS = { ok: "Fetched, content changed", unchanged: "Fetched, nothing new", error: "Last fetch failed" };

export function refreshBadge(refresh) {
  if (!refresh) return null;
  return badge(REFRESH_WORDS[refresh.last_status] || "Not fetched yet", { tone: REFRESH_TONE[refresh.last_status] || "neutral" });
}

// Where a reference leads, or null when the app has no page for that kind.
export function referenceHref(ctx, ref) {
  if (ref.kind === "rule" && ctx.can("rules:read")) return ctx.href("/detections/" + encodeURIComponent(ref.id));
  if (ref.kind === "connection" && ctx.can("connections:read")) return ctx.href("/connections/" + encodeURIComponent(ref.id));
  return null;
}

export function referenceList(ctx, references) {
  return h(
    "ul",
    { class: "library-refs" },
    references.map((ref) => {
      const href = referenceHref(ctx, ref);
      const label = ref.name || ref.id;
      return h("li", null, badge(ref.kind ? ref.kind[0].toUpperCase() + ref.kind.slice(1) : "Item"), href ? h("a", { href }, label) : h("span", null, label), h("span", { class: "mono muted" }, ref.id));
    }),
  );
}

// Opens the drawer. opts: {onChanged(table | null), onClose()}.
export function openTable(ctx, name, opts) {
  const o = opts || {};
  const canWrite = ctx.can("lookups:write");
  const slot = stateSlot({ class: "library-table-detail", skeleton: { kind: "table", rows: 8 } });
  const panel = drawer({ title: name, body: slot, width: 760, onClose: () => { ctx.api.cancel("library-table"); ctx.api.cancel("library-rows"); if (o.onClose) o.onClose(); } });
  let info = null;

  // -- rows preview ---------------------------------------------------------------
  let needle = "";
  let rows = [];
  let rowsTable = null;
  const rowsSlot = stateSlot({ class: "library-rows", skeleton: { kind: "table", rows: 5 } });
  const rowsMeta = h("span", { class: "muted", "aria-live": "polite" });
  const more = moreButton({ label: "Load more rows", load: (cursor) => loadRows(cursor) });
  const find = input({ label: "Find rows", name: "rows_q", placeholder: "Text in any column", onInput: debounce((value) => { needle = value.trim(); loadRows(null); }, 250) });

  async function loadRows(offset) {
    if (offset === null) rowsSlot.loading();
    try {
      const params = { limit: ROWS_PAGE, offset: offset === null ? 0 : Number(offset) };
      if (needle) params.q = needle;
      const page = await ctx.api.getLookupTableRows(name, params, { cancelKey: "library-rows" });
      const items = (page && page.items) || [];
      rows = offset === null ? items : rows.concat(items);
      more.setNext(page && page.next !== null && page.next !== undefined ? String(page.next) : null);
      const total = page && typeof page.total === "number" ? page.total : rows.length;
      rowsMeta.textContent = rows.length ? "Showing " + formatNumber(rows.length) + " of " + formatNumber(total) + (needle ? " matching rows" : " rows") : "";
      if (rows.length === 0) {
        rowsTable = null;
        rowsSlot.show(emptyState({ compact: true, title: needle ? "No row contains that text" : "The table has no rows", body: needle ? "The search looks in every column." : "Replace it with a CSV that has rows under the header.", note: needle ? "Clear the box to see all rows." : "A lookup against an empty table adds nothing." }));
        return page;
      }
      const columns = ((page && page.columns) || Object.keys(items[0] || {})).map((column) => ({ key: column, label: column, mono: true }));
      if (!rowsTable || offset === null) rowsTable = table({ columns, rows, label: "Rows of " + name, height: 280 });
      else rowsTable.setRows(rows);
      rowsSlot.show(rowsTable);
      return page;
    } catch (err) {
      if (err.cancelled) return null;
      if (offset !== null) throw err;
      more.setNext(null);
      rowsMeta.textContent = "";
      rowsSlot.fail(loadFailure(ctx, { error: err, what: "Could not load the rows", forbidden: "read lookup tables", needs: "lookups:read", onRetry: () => loadRows(null) }));
      return null;
    }
  }

  // -- actions ---------------------------------------------------------------------
  function changed(next) {
    if (o.onChanged) o.onChanged(next);
    if (next) load();
  }

  async function rollback(buttonEl) {
    const ok = await confirmDialog({ title: "Roll " + name + " back?", body: "The rows go back to version " + info.previous_version + ", the content before the last change. Rules and searches use the older rows at once.", actionLabel: "Roll back" });
    if (!ok) return;
    await act(buttonEl, "roll the table back", async () => {
      const saved = await ctx.api.rollbackLookupTable(name);
      toast("Rolled " + name + " back: " + plural(saved.rows, "row", "rows") + ", now version " + saved.version + ".", { kind: "success" });
      changed(saved);
    });
  }

  async function fetchNow(buttonEl) {
    if (buttonEl.setBusy) buttonEl.setBusy(true);
    try {
      const saved = await ctx.api.refreshLookupTable(name);
      const status = saved.refresh && saved.refresh.last_status;
      toast(status === "unchanged" ? "Fetched " + name + ": nothing new." : "Fetched " + name + ": " + plural(saved.rows, "row", "rows") + ".", { kind: "success" });
      changed(saved);
    } catch (err) {
      if (err.cancelled) return;
      // The table keeps its rows; the reason is stored on it, so draw it again.
      toast("Could not fetch " + name + ": " + err.message, { kind: "error" });
      changed(info);
    } finally {
      if (buttonEl.setBusy) buttonEl.setBusy(false);
    }
  }

  async function remove(buttonEl, force) {
    const ok = force || (await confirmDialog({ title: "Delete " + name + "?", body: "The table and its " + plural(info.rows || 0, "row", "rows") + " are removed. A query that looks it up will fail until a table of this name exists again.", actionLabel: "Delete the table", danger: true }));
    if (!ok) return;
    if (buttonEl && buttonEl.setBusy) buttonEl.setBusy(true);
    try {
      await ctx.api.deleteLookupTable(name, force ? { force: "true" } : {});
      toast("Deleted " + name + ".", { kind: "success" });
      panel.close();
      if (o.onChanged) o.onChanged(null);
    } catch (err) {
      if (err.cancelled) return;
      const used = errInfo(err, "references");
      if (err.code !== "lookup_table_in_use" || !Array.isArray(used)) {
        toast("Could not delete " + name + ": " + err.message, { kind: "error" });
        return;
      }
      const again = await confirmDialog({
        title: name + " is still used",
        body: h("div", null, h("p", null, "Deleting it breaks " + plural(used.length, "item", "items") + " that look it up:"), referenceList(ctx, used), h("p", null, "Change them first, or delete the table anyway.")),
        actionLabel: "Delete anyway",
        danger: true,
      });
      if (again) await remove(buttonEl, true);
    } finally {
      if (buttonEl && buttonEl.setBusy) buttonEl.setBusy(false);
    }
  }

  // -- the drawer --------------------------------------------------------------------
  function draw() {
    const t = info;
    const refresh = t.refresh;
    const facts = [
      { key: "Rows", value: formatNumber(t.rows || 0) },
      { key: "Columns", value: (t.columns || []).join(", "), mono: true },
      { key: "Key column", value: t.key_column, mono: true },
      { key: "Key matches", value: KEY_TYPE_WORDS[t.key_type] || t.key_type },
      { key: "Size", value: formatBytes(t.size_bytes || 0) },
      { key: "Version", value: t.builtin ? "Ships with the product" : String(t.version) },
      { key: "Changed", value: t.updated_at ? exactTime(t.updated_at) : null },
      t.source ? { key: "Source", value: t.source } : null,
      t.licence ? { key: "Licence", value: t.licence } : null,
    ];
    const feed = refresh
      ? section(
          "Feed",
          [
            kvList([
              { key: "Fetched from", value: refresh.url, mono: true, copy: true },
              { key: "Every", value: refresh.every },
              { key: "Last fetch", value: refresh.last_run_at ? exactTime(refresh.last_run_at) : "Not yet" },
              { key: "Result", value: refreshBadge(refresh) },
              { key: "Next fetch", value: refresh.next_run_at ? exactTime(refresh.next_run_at) : null },
            ]),
            refresh.last_error ? notice(refresh.last_error + " The table keeps the rows of the last good fetch.", { tone: "danger" }) : null,
          ],
          { actions: canWrite ? button({ label: "Fetch now", icon: "refresh", size: "sm", onClick: (event) => fetchNow(event.currentTarget) }) : null },
        )
      : null;
    const references = t.references || [];
    const example = "| lookup " + t.name + " " + t.key_column + "=<field>";
    const used = section(
      "Where it is used",
      references.length ? referenceList(ctx, references) : [h("p", { class: "muted" }, "No rule or pipeline looks this table up yet. Add it to a query with the lookup stage:"), codeBlock(example, { label: "Query stage" })],
      { meta: references.length ? plural(references.length, "place", "places") : null },
    );
    const actions = canWrite && !t.builtin
      ? h(
          "div",
          { class: "library-table-actions" },
          button({ label: "Replace the rows", icon: "arrow-up", size: "sm", onClick: () => replaceDialog(ctx, t, changed) }),
          t.can_rollback ? button({ label: "Roll back to version " + t.previous_version, icon: "history", size: "sm", onClick: (event) => rollback(event.currentTarget) }) : null,
          button({ label: "Delete", variant: "danger", size: "sm", onClick: (event) => remove(event.currentTarget, false) }),
        )
      : null;
    slot.show(
      t.description ? h("p", { class: "library-table-description" }, t.description) : null,
      h("div", { class: "library-table-badges" }, t.builtin ? badge("Built in, read only", { tone: "info" }) : refresh ? badge("Feed", { tone: "accent" }) : badge("Uploaded"), refreshBadge(refresh)),
      actions,
      section("About", kvList(facts.filter(Boolean), { columns: 2 })),
      feed,
      section("Rows", [find, rowsSlot, h("div", { class: "library-more" }, more)], { meta: rowsMeta }),
      used,
    );
  }

  async function load() {
    if (!info) slot.loading();
    try {
      info = await ctx.api.getLookupTable(name, { references: "true" }, { cancelKey: "library-table" });
      draw();
      loadRows(null);
    } catch (err) {
      if (err.cancelled) return;
      slot.fail(loadFailure(ctx, { error: err, what: "Could not load the table", forbidden: "read lookup tables", needs: "lookups:read", onRetry: load, missing: { what: "There is no lookup table named " + name, fix: "It may have been deleted. Close this panel to see the tables there are.", action: { label: "Close", onClick: () => panel.close() } } }));
    }
  }

  load();
  return panel;
}
