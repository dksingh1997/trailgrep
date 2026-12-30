// Dashboards: the saved dashboards and the built-in ones that ship with the product.
// A built-in dashboard is installed (copied into the workspace) and then opened and
// edited like any other. The search box filters by name and tag through the URL (?q=).

import { h, debounce } from "../../lib/dom.js";
import { plural } from "../../lib/format.js";
import { everyPage } from "../../lib/listing.js";
import { badge, button, chip, confirmDialog, emptyState, form, input, listCut, modal, table, textarea, toast } from "../../components/index.js";
import { act, fieldError, loadFailure, noAccess, pageHead, patchedQuery, section, stateSlot, timeAgo } from "../alerts/kit.js";
import { dashboardsNav } from "./nav.js";
import { orderBuiltins, sourceWords, toInstall } from "./builtins.js";
import { seenByBadge } from "./share.js";

function matches(row, text) {
  if (!text) return true;
  const hay = [row.name, row.description, (row.tags || []).join(" "), row.owner].join(" ").toLowerCase();
  return text.toLowerCase().split(/\s+/).every((word) => hay.includes(word));
}

export function render(context) {
  let ctx = context;
  const canWrite = ctx.can("dashboards:write");
  const head = pageHead({ title: "Dashboards", subtitle: "Saved views of your data. Each panel is a query and a chart.", actions: canWrite ? [button({ label: "New dashboard", icon: "plus", variant: "primary", onClick: newDialog })] : null });
  const el = h("div", { class: "page dashboards-page" }, head, dashboardsNav(ctx, "dashboards"));
  if (!ctx.can("dashboards:read")) {
    el.appendChild(noAccess(ctx, { what: "see dashboards", needs: "dashboards:read" }));
    return el;
  }

  // The server says whose a dashboard is (`is_owner`); the comparison is for an answer without it.
  const me = ((ctx.store && ctx.store.get("me")) || {}).user || {};
  const isMine = (row) => (typeof row.is_owner === "boolean" ? row.is_owner : Boolean((me.id && row.owner_id === me.id) || (row.owner && [me.username, me.name].includes(row.owner))));

  let rows = [];
  // What was read of the list of dashboards (lib/listing.js): whether `rows` is all of it.
  let read = null;
  let q = String(ctx.query.q || "");
  let tableEl = null;
  const search = input({ label: "Search dashboards", name: "q", value: q, placeholder: "Name or tag", onInput: debounce((value) => apply(value.trim()), 200) });
  const slot = stateSlot({ class: "dashboards-list" });
  const builtinSlot = stateSlot({ class: "dashboards-builtins", skeleton: { lines: 4 } });
  el.append(h("div", { class: "dashboards-filters" }, search), slot, section("Built-in dashboards", [h("p", { class: "muted" }, "Ready-made dashboards for common sources. Installing one copies it into this workspace, where you can change it."), builtinSlot]));

  function newDialog() {
    const name = input({ label: "Name", name: "name", required: true });
    const dialog = modal({
      title: "New dashboard",
      size: "md",
      body: form({
        fields: [name, textarea({ label: "Description", name: "description", rows: 2, hint: "Optional. What the dashboard is for." })],
        submitLabel: "Create and add panels",
        failLabel: "Could not create the dashboard",
        secondary: { label: "Cancel", onClick: () => dialog.close() },
        async onSubmit(values) {
          try {
            const made = await ctx.api.createDashboard({ name: String(values.name).trim(), description: String(values.description || "").trim(), panels: [] });
            dialog.close();
            ctx.navigate("/dashboards/" + encodeURIComponent(made.id) + "/edit");
          } catch (err) {
            throw fieldError(err);
          }
        },
      }),
      initialFocus: name.control,
    });
  }

  const columns = [
    { key: "name", label: "Dashboard", primary: true, render: (row) => h("span", { class: "dashboards-name" }, h("a", { class: "truncate", href: ctx.href("/dashboards/" + encodeURIComponent(row.id)), title: row.description || row.name }, row.name), row.builtin ? badge("Built-in") : null) },
    { key: "description", label: "Description", optional: 1, width: 260, render: (row) => h("span", { class: "truncate muted", title: row.description || "" }, row.description || "") },
    { key: "panel_count", label: "Panels", width: 70, align: "right" },
    { key: "tags", label: "Tags", width: 160, render: (row) => h("span", { class: "dashboards-tags" }, (row.tags || []).slice(0, 3).map((tag) => chip(tag))) },
    { key: "owner", label: "Owner", width: 120, render: (row) => h("span", { class: "truncate", title: row.owner || "" }, isMine(row) ? "You" : row.owner || "Unknown") },
    { key: "visibility", label: "Seen by", width: 130, render: (row) => seenByBadge(row, { mine: isMine(row), admin: ctx.can("settings:write") }) },
    { key: "updated_at", label: "Updated", width: 100, render: (row) => timeAgo(row.updated_at) },
  ];

  function draw() {
    const shown = rows.filter((row) => matches(row, q));
    if (shown.length === 0) {
      tableEl = null;
      slot.show(
        listCut(read, "dashboard", "dashboards", { onMore: () => load(read), hint: "The search looks through these only." }),
        rows.length
          ? emptyState({ icon: "dashboard", title: "No dashboard matches \u201c" + q + "\u201d", body: read && read.complete === false ? "None of the " + plural(rows.length, "dashboard", "dashboards") + " read so far." : plural(rows.length, "dashboard", "dashboards") + " in total.", action: { label: "Clear the search", onClick: () => { search.setValue(""); apply(""); } } })
          : emptyState({ icon: "dashboard", title: "No dashboards yet", body: "Install a built-in dashboard below, or start an empty one.", action: canWrite ? { label: "New dashboard", onClick: newDialog } : null, note: canWrite ? null : "Creating dashboards needs the permission dashboards:write." }),
      );
      return;
    }
    if (!tableEl) tableEl = table({ columns, rows: shown, rowKey: "id", label: "Dashboards", onRowClick: (row) => ctx.navigate("/dashboards/" + encodeURIComponent(row.id)) });
    else tableEl.setRows(shown);
    slot.show(listCut(read, "dashboard", "dashboards", { onMore: () => load(read) }), tableEl);
  }

  function apply(text) {
    if (text === q) return;
    q = text;
    ctx.setQuery({ q: text || null }, { push: false });
    draw();
  }

  function builtinCard(item) {
    const installed = (item.installed || [])[0];
    return h(
      "li",
      { class: "card dashboards-builtin" },
      h("h3", { class: "dashboards-builtin-name" }, item.title || item.name),
      h("p", { class: "dashboards-builtin-text" }, item.description),
      h("p", { class: "muted" }, plural(item.panel_count || 0, "panel", "panels") + ((item.tags || []).length ? " \u00b7 " + item.tags.join(", ") : "")),
      h(
        "div",
        { class: "dashboards-builtin-actions" },
        installed ? button({ label: "Open", size: "sm", ariaLabel: "Open " + (item.title || item.name), href: ctx.href("/dashboards/" + encodeURIComponent(installed)) }) : null,
        installed ? badge("Installed", { tone: "ok" }) : null,
        item.fit === "source" ? badge("Fits your sources", { tone: "accent" }) : null,
        !installed && canWrite
          ? button({
              label: "Install",
              size: "sm",
              variant: "primary",
              ariaLabel: "Install " + (item.title || item.name),
              onClick: (event) =>
                act(event.currentTarget, "install the dashboard", async () => {
                  const made = await ctx.api.installBuiltinDashboard(item.name, {});
                  toast((made.name || item.title) + " installed.", { kind: "success" });
                  ctx.navigate("/dashboards/" + encodeURIComponent(made.id));
                }),
            })
          : null,
        !installed && !canWrite ? h("span", { class: "muted" }, "Installing needs the permission dashboards:write.") : null,
      ),
    );
  }

  // "Install all for my sources": every built-in that fits and is not installed yet.
  function installAll(items, found) {
    if (!canWrite || !found) return null;
    const wanted = toInstall(items);
    const fitting = items.filter((item) => item.fit);
    if (!wanted.length) {
      return fitting.length ? h("p", { class: "muted small dashboards-install-all" }, "Every built-in dashboard that fits your sources is installed.") : null;
    }
    const names = wanted.map((item) => item.title || item.name);
    return h(
      "div",
      { class: "row-wrap dashboards-install-all" },
      button({
        label: "Install all for my sources",
        icon: "plus",
        onClick: async () => {
          const yes = await confirmDialog({
            title: "Install " + plural(wanted.length, "dashboard", "dashboards") + "?",
            body: "These fit the sources you have connected, or need none: " + names.join(", ") + ". Each is copied into this workspace, where you can change it.",
            actionLabel: "Install " + wanted.length,
          });
          if (!yes) return;
          let done = 0;
          try {
            for (const item of wanted) {
              await ctx.api.installBuiltinDashboard(item.name, {});
              done += 1;
            }
            toast(plural(done, "dashboard", "dashboards") + " installed.", { kind: "success" });
          } catch (err) {
            toast("Installed " + done + " of " + wanted.length + ". " + names[done] + " could not be installed: " + ((err && err.message) || "the request failed") + ".", { kind: "error" });
          }
          load();
          loadBuiltins();
        },
      }),
      h("span", { class: "muted small" }, plural(wanted.length, "built-in dashboard fits", "built-in dashboards fit") + " what you have connected and " + (wanted.length === 1 ? "is" : "are") + " not installed yet."),
    );
  }

  async function loadBuiltins() {
    builtinSlot.loading();
    try {
      // What is connected decides the order (what fits comes first) and what "Install all
      // for my sources" installs. A caller who may not list connections gets the plain list.
      const maySee = ctx.can("connections:read");
      const [page, connected, catalogue] = await Promise.all([
        ctx.api.listBuiltinDashboards(undefined, { cancelKey: "dashboards-builtin" }),
        maySee ? everyPage((query) => ctx.api.listConnections(query, { cancelKey: "dashboards-builtin-connections" }), { limit: 500 }).catch(() => null) : null,
        maySee ? ctx.api.listSources(undefined, { cancelKey: "dashboards-builtin-sources" }).catch(() => null) : null,
      ]);
      const found = connected ? sourceWords(connected.items || [], (catalogue && catalogue.items) || []) : null;
      const items = orderBuiltins((page && page.items) || [], found);
      builtinSlot.show(items.length ? h("div", { class: "stack" }, installAll(items, found), h("ul", { class: "dashboards-builtin-grid" }, items.map(builtinCard))) : h("p", { class: "muted" }, "This server ships no built-in dashboards."));
    } catch (err) {
      if (err.cancelled) return;
      builtinSlot.fail(loadFailure(ctx, { error: err, what: "Could not load the built-in dashboards", forbidden: "see built-in dashboards", needs: "dashboards:read", onRetry: loadBuiltins }));
    }
  }

  // `from`: what Load more goes on from. The search box looks through the rows that
  // were read, so the list is read to its end and not to its first page.
  async function load(from) {
    slot.loading();
    try {
      read = await everyPage((query) => ctx.api.listDashboards(query, { cancelKey: "dashboards" }), { limit: 200, from: from && from.cursor ? from : null });
      rows = read.items;
      draw();
    } catch (err) {
      if (err.cancelled) return;
      rows = [];
      tableEl = null;
      slot.fail(loadFailure(ctx, { error: err, what: "Could not load dashboards", forbidden: "see dashboards", needs: "dashboards:read", onRetry: () => load() }));
    }
  }

  load();
  loadBuiltins();
  return {
    el,
    update(next) {
      ctx = next;
      const text = String(patchedQuery(ctx.query, {}).q || "");
      if (text !== q) {
        q = text;
        search.setValue(q);
        draw();
      }
    },
    destroy() {
      ctx.api.cancel("dashboards");
      ctx.api.cancel("dashboards-builtin");
      ctx.api.cancel("dashboards-builtin-connections");
      ctx.api.cancel("dashboards-builtin-sources");
    },
  };
}
