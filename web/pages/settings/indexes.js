// Settings, Indexes: each index with its profile, retention, legal hold and size; create
// one, change retention, delete with a typed confirmation. The name of an index opens
// its page (index_detail.js): retention as applied, legal hold, deleting matching
// events. /v1/indexes. Reading needs indexes:read; changing needs settings:write.

import { h } from "../../lib/dom.js";
import { formatBytes, formatNumber } from "../../lib/format.js";
import { everyPage } from "../../lib/listing.js";
import { badge, button, confirmByTyping, emptyState, form, input, modal, notice, select, table, toast } from "../../components/index.js";
import { PROFILES, RETENTION_CHOICES, profileInfo, retentionLabel } from "../connections/model.js";
import { holdBadge, showingHold } from "./hold.js";
import { loader, settingsPage, withField } from "./layout.js";
import { holdOf } from "./lifecycle_model.js";
import { notesOf, retentionDialog, retentionMark } from "./retention.js";

const KEEP = RETENTION_CHOICES.map((c) => ({ value: String(c.value), label: c.label })).concat([{ value: "", label: "For ever" }]);

function createDialog(ctx, done) {
  const about = h("p", { class: "field-hint", role: "status" });
  const say = (id) => (about.textContent = profileInfo(id).size + ". Gives up: " + profileInfo(id).gives_up);
  say("full");
  const dialog = modal({
    title: "Create an index",
    body: form({
      fields: [
        input({ label: "Name", name: "name", required: true, mono: true, hint: "Lower-case letters, digits and hyphens, such as aws-cloudtrail. It cannot be changed later." }),
        select({ label: "Profile", name: "profile", value: "full", options: PROFILES.map((p) => ({ value: p.id, label: p.label })), onChange: say }),
        about,
        select({ label: "Keep events for", name: "retention_days", value: "90", options: KEEP }),
        input({ label: "Description", name: "description" }),
      ],
      submitLabel: "Create index",
      failLabel: "Could not create the index",
      secondary: { label: "Cancel", onClick: () => dialog.close() },
      onSubmit: async (values) => {
        const body = { name: values.name.trim(), profile: values.profile };
        if (values.retention_days) body.retention_days = Number(values.retention_days);
        if (values.description.trim()) body.description = values.description.trim();
        const made = await withField(ctx.api.createIndex(body));
        dialog.close();
        toast("Created the index " + made.name);
        done();
      },
    }),
  });
}

export function render(ctx) {
  const write = ctx.can("settings:write");
  let list = null;
  // What the server said about the last retention change, until the next one.
  let notes = [];
  const reload = () => list.reload();
  const changed = (answer) => {
    notes = notesOf(answer).map((note) => answer.name + ": " + note);
    reload();
  };

  function remove(index) {
    confirmByTyping({
      title: "Delete the index " + index.name,
      body: "This deletes its " + formatNumber(index.events || 0) + " events for good. Connections that write to it will fail until they are pointed elsewhere. Type the index name to confirm.",
      expected: index.name,
      actionLabel: "Delete",
      onConfirm: async () => {
        await showingHold(ctx.api.deleteIndex(index.name));
        toast("Deleted the index " + index.name);
        reload();
      },
    });
  }

  return settingsPage(ctx, "indexes", { actions: write ? [button({ label: "Create an index", icon: "plus", variant: "primary", onClick: () => createDialog(ctx, reload) })] : [] }, () => {
    list = loader({
      what: "Could not load indexes",
      noun: "indexes",
      rows: ["index", "indexes"],
      load: (from) => everyPage((query) => ctx.api.listIndexes(query), { limit: 500, from }),
      draw: (data) => {
        const items = (data && data.items) || [];
        if (!items.length) return emptyState({ title: "No index yet", body: "An index is made when you connect a source. You can also make one here first.", action: { label: "Connect a source", href: ctx.href("/connections", { tab: "catalog" }) } });
        const columns = [
          { key: "name", label: "Index", primary: true, minWidth: 140, mono: true, render: (i) => h("span", { class: "row" }, h("a", { href: ctx.href("/settings/indexes/" + encodeURIComponent(i.name)), title: "Retention, legal hold and deletions of " + i.name }, i.name), i.builtin ? badge("System", { tone: "neutral" }) : null, holdBadge(i)) },
          { key: "profile", label: "Profile", width: 80, render: (i) => badge(profileInfo(i.profile).label, { tone: i.profile === "full" ? "neutral" : "info", title: profileInfo(i.profile).gives_up }), value: (i) => i.profile },
          { key: "retention_days", label: "Kept for", width: 116, render: (i) => h("span", { class: "row" }, retentionLabel(i.retention_days), retentionMark(i)), value: (i) => i.retention_days },
          { key: "size_bytes", label: "Size", align: "right", width: 76, render: (i) => (i.size_bytes === null || i.size_bytes === undefined ? "Not reported" : formatBytes(i.size_bytes)) },
          { key: "events", label: "Events", align: "right", width: 96, render: (i) => formatNumber(i.events || 0) },
          { key: "span", label: "Covers", optional: 2, width: 196, render: (i) => (i.earliest_at ? i.earliest_at.slice(0, 10) + " to " + (i.latest_at || "").slice(0, 10) : "Empty") },
          { key: "sources", label: "Sources", optional: 1, width: 132, render: (i) => (i.sources || []).join(", ") || "\u2013" },
        ];
        if (write) {
          columns.push({ key: "actions", label: "Actions", width: 144, render: (i) => (i.builtin ? "" : h("span", { class: "row" }, button({ label: "Change", ariaLabel: "Change " + i.name, size: "sm", onClick: () => retentionDialog(ctx, i, changed) }), holdOf(i).on ? null : button({ label: "Delete", ariaLabel: "Delete " + i.name, size: "sm", variant: "danger", onClick: () => remove(i) }))) });
        }
        return h("div", { class: "stack" }, write ? null : notice("Your role can view indexes. Changing retention or deleting an index needs the permission settings:write.", { tone: "info" }), notes.length ? notice("Saved, and not in force yet. " + notes.join(" "), { tone: "warn" }) : null, table({ label: "Indexes", rows: items, columns, rowKey: (i) => i.name, virtual: false }), h("p", { class: "muted small" }, "Open an index to see whether its retention is applied, to place a legal hold or to delete matching events. Full indexes answer every search from the engine. Lean and compact are smaller and cheaper; searches for a word inside one field are checked row by row there."));
      },
    });
    return list;
  });
}
