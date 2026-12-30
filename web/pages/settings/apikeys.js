// Settings, API keys: the keys that exist (never their secret), create one and see it
// exactly once with a copy button, revoke. GET/POST /v1/api-keys, DELETE /v1/api-keys/{id}.
// Without keys:read the server lists only the caller's own keys. A key may expire and
// may be tied to network ranges; the list says when and from where each was last used,
// and `?unused_days=N` keeps the keys nobody has used for N days.
// The server gives at most 500 keys a page: the list is read to its end (lib/listing.js),
// and one too long to read at once says how much of it is shown and loads more.

import { h, replace } from "../../lib/dom.js";
import { plural } from "../../lib/format.js";
import { PAGE_ROWS, everyPage } from "../../lib/listing.js";
import { badge, button, checkbox, confirmDialog, emptyState, form, input, modal, notice, select, table, toast } from "../../components/index.js";
import { loader, settingsPage, withField } from "./layout.js";
import { KEY_FIELD_NAMES, expiresCell, keyFields, keyShownOnce, lastUsed, rangesWords } from "./keykit.js";

// "Not used for": the choices, and any other whole number of days from the URL.
const UNUSED = [
  { value: "", label: "All keys" },
  { value: "30", label: "Not used for 30 days" },
  { value: "90", label: "Not used for 90 days" },
  { value: "180", label: "Not used for 180 days" },
  { value: "365", label: "Not used for 1 year" },
];

function unusedOf(query) {
  const text = String((query && query.unused_days) || "");
  return /^\d{1,5}$/.test(text) && Number(text) <= 36500 ? String(Number(text)) : "";
}

// Who made a key, when that is someone other than the account it acts as (an
// administrator making a key for a service account or for a colleague). The server says
// so with `created_by_other` and names the person; nothing is shown for a key its
// owner made.
export function madeBy(key) {
  if (!key || !key.created_by_other) return "";
  const who = key.created_by_name || key.created_by_id;
  return who ? "Created by " + who : "";
}

function actsAs(key) {
  const by = madeBy(key);
  return by ? h("span", { class: "apikey-owner" }, h("span", null, key.owner || ""), h("span", { class: "muted small" }, by)) : key.owner || "";
}

function createDialog(ctx, done) {
  const me = ctx.store.get("me") || {};
  const mine = (me.roles || []).map((r) => (typeof r === "string" ? r : r.id));
  const narrow = mine.map((role) => checkbox({ label: role, name: "role:" + role, checked: true }));
  const more = keyFields();
  const dialog = modal({
    title: "Create an API key",
    body: form({
      fields: [
        input({ label: "Name", name: "name", required: true, hint: "What it is for, such as CI rule sync. Shown in the audit log." }),
        ...more.fields,
        mine.length > 1 ? h("fieldset", { class: "settings-roles-pick" }, h("legend", null, "Roles the key carries"), narrow, h("p", { class: "field-hint" }, "A key can carry only roles you hold. Untick roles to give it less.")) : null,
      ],
      submitLabel: "Create key",
      failLabel: "Could not create the key",
      secondary: { label: "Cancel", onClick: () => dialog.close() },
      validate: more.validate,
      onSubmit: async (values) => {
        const body = Object.assign({ name: values.name.trim() }, more.body(values));
        const picked = mine.filter((role, i) => narrow[i].getValue());
        if (mine.length > 1 && picked.length && picked.length < mine.length) body.roles = picked;
        const key = await withField(ctx.api.createApiKey(body), KEY_FIELD_NAMES);
        dialog.close();
        toast("Created the key " + key.name);
        keyShownOnce(key, done);
      },
    }),
  });
}

export function render(ctx) {
  let state = ctx;
  const manage = ctx.can("keys:manage");
  const all = ctx.can("keys:read");
  const me = ctx.store.get("me") || {};
  const myId = me.user && me.user.id;
  let unused = unusedOf(ctx.query);
  let list = null;
  let filter = null;

  async function revoke(key) {
    const yes = await confirmDialog({ title: "Revoke the key " + key.name + "?", body: "Anything that uses it stops working at once. This cannot be undone.", actionLabel: "Revoke", danger: true });
    if (!yes) return;
    try {
      await ctx.api.deleteApiKey(key.id);
      toast("Revoked the key " + key.name);
      list.reload();
    } catch (err) {
      if (err && err.cancelled) return;
      toast("Could not revoke the key: " + err.message, { kind: "error" });
    }
  }

  function choices() {
    return UNUSED.some((u) => u.value === unused) ? UNUSED : UNUSED.concat([{ value: unused, label: "Not used for " + plural(Number(unused), "day") }]);
  }

  function showFilter() {
    const pick = select({ label: "Show", name: "unused_days", value: unused, options: choices(), onChange: (value) => ((unused = /^\d+$/.test(value) ? value : ""), state.setQuery({ unused_days: unused || null }), list.reload()) });
    replace(filter, pick);
  }

  function clear() {
    unused = "";
    state.setQuery({ unused_days: null });
    showFilter();
    list.reload();
  }

  const el = settingsPage(ctx, "api-keys", { actions: [button({ label: "Create API key", icon: "plus", variant: "primary", onClick: () => createDialog(ctx, () => list.reload()) })] }, () => {
    filter = h("form", { class: "settings-filters", role: "search", "aria-label": "Filter the API keys", onSubmit: (event) => event.preventDefault() });
    showFilter();
    list = loader({
      what: "Could not load API keys",
      noun: "API keys",
      rows: ["API key", "API keys"],
      load: (from) => everyPage((query) => ctx.api.listApiKeys(query), { query: unused ? { limit: PAGE_ROWS, unused_days: Number(unused) } : { limit: PAGE_ROWS }, from }),
      draw: (data) => {
        const items = (data && data.items) || [];
        const whole = !data || data.complete !== false;
        const scopeNote = all ? null : notice("You see the keys you own. Seeing everyone's keys needs the permission keys:read.", { tone: "info" });
        if (!items.length && unused) return h("div", { class: "stack" }, scopeNote, emptyState({ icon: "key", title: "Every key was used in the last " + plural(Number(unused), "day"), body: "No key has gone unused for that long, so there is nothing to tidy up.", action: { label: "Show all keys", onClick: clear } }));
        if (!items.length) return h("div", { class: "stack" }, scopeNote, emptyState({ icon: "key", title: "No API keys", body: "A key lets a script, a pipeline or an assistant call the API as you, with your roles or fewer.", action: { label: "Create API key", onClick: () => createDialog(ctx, () => list.reload()) } }));
        const body = h("div", { class: "stack" });
        replace(
          body,
          scopeNote,
          unused ? h("p", { class: "muted small", role: "status" }, (whole ? "" : "Of these, ") + plural(items.length, "key was", "keys were") + " not used in the last " + plural(Number(unused), "day") + ", or never. A key nobody uses is best revoked.") : null,
          table({
            label: "API keys",
            rows: items,
            rowKey: (k) => k.id,
            virtual: false,
            columns: [
              { key: "name", label: "Name", primary: true, minWidth: 160, render: (k) => (k.service_account ? h("span", { class: "row" }, h("span", null, k.name), badge("Service account", { tone: "info", title: "This key belongs to a service account, not to a person" })) : k.name) },
              { key: "prefix", label: "Starts with", mono: true, width: 110, render: (k) => (k.prefix || "") + "\u2026" },
              { key: "owner", label: "Acts as", width: 150, render: (k) => actsAs(k), value: (k) => [k.owner, madeBy(k)].filter(Boolean).join(" ") },
              { key: "roles", label: "Roles", width: 140, render: (k) => h("span", { class: "row-wrap" }, (k.roles || []).map((r) => badge(r))), value: (k) => (k.roles || []).join(" ") },
              { key: "last_used_at", label: "Last used", optional: 1, width: 120, render: (k) => lastUsed(k), value: (k) => k.last_used_at || "" },
              { key: "expires_at", label: "Expires", optional: 2, width: 120, render: (k) => expiresCell(k), value: (k) => k.expires_at || "" },
              { key: "allowed_cidrs", label: "Works from", optional: 3, width: 130, render: (k) => rangesWords(k), value: (k) => (k.allowed_cidrs || []).join(" ") },
              { key: "actions", label: "Actions", width: 100, render: (k) => (manage || k.user_id === myId ? button({ label: "Revoke", ariaLabel: "Revoke the key " + k.name, size: "sm", variant: "danger", onClick: () => revoke(k) }) : "") },
            ],
          }),
        );
        return body;
      },
    });
    return h("div", { class: "stack" }, filter, list);
  });

  return {
    el,
    update(next) {
      state = next;
      const wanted = unusedOf(next.query);
      if (!list || wanted === unused) return;
      unused = wanted;
      showFilter();
      list.reload();
    },
    destroy() {},
  };
}
