// Settings, Service accounts: identities for programs. Each holds roles like a person,
// may see less data than its roles allow, and acts only through API keys.
// /v1/service-accounts: reading needs users:read, changing users:manage; the keys of an
// account need keys:read to list and keys:manage to create or revoke.
// docs/site/admin/service-accounts.md

import { h, replace } from "../../lib/dom.js";
import { plural } from "../../lib/format.js";
import { everyPage } from "../../lib/listing.js";
import { badge, button, checkbox, confirmByTyping, confirmDialog, emptyState, form, input, kvList, menuButton, modal, notice, table, textarea, toast } from "../../components/index.js";
import { KEY_FIELD_NAMES, dayOf, expiresCell, keyFields, keyShownOnce, lastUsed, pickBoxes, rangesWords } from "./keykit.js";
import { loader, settingsPage, withField } from "./layout.js";

const ABOUT = "A service account is an identity for a program: a pipeline, a collector, a script, an assistant. It holds roles like a person does and acts only through API keys. It never signs in.";

const lines = (text) => String(text || "").split(/[\n,]/).map((s) => s.trim()).filter(Boolean);
const hasScope = (account) => Boolean(account && account.scope && Object.keys(account.scope).length);

// The narrower data scope of an account, in words.
export function scopeWords(account) {
  if (!hasScope(account)) return "As its roles allow";
  const s = account.scope;
  const parts = [];
  if ((s.indexes || []).length) parts.push("Only the indexes " + s.indexes.join(", "));
  if (s.restriction_filter) parts.push("only events where " + s.restriction_filter);
  if ((s.masked_fields || []).length) parts.push(plural(s.masked_fields.length, "more field") + " masked: " + s.masked_fields.join(", "));
  const text = parts.join("; ");
  return text.charAt(0).toUpperCase() + text.slice(1);
}

// What a refusal means for the person who got it, where the server's words need it.
function explained(err) {
  if (!err) return err;
  const fix = {
    grant_exceeds_own_rights: "You can give an account only roles and data that you hold yourself. Choose fewer roles or a narrower scope, or ask an administrator.",
    version_conflict: "Someone else changed this account while you had it open. Close this, look at the account again and make your change once more.",
    duplicate: "Choose another name, or change the account that has this one.",
    self_change: "Use your own sign-in, or a key of another account, to do this.",
  }[err.code];
  if (fix) err.details = Object.assign({}, err.details, { fix });
  if (err.code === "duplicate" && !(err.details && err.details.field) && !err.field) err.details = Object.assign({}, err.details, { field: "name" });
  return err;
}

async function named(promise, rename) {
  try {
    return await withField(promise, rename);
  } catch (err) {
    throw explained(err);
  }
}

function accountDialog(ctx, roles, account, done) {
  const editing = Boolean(account);
  const scope = (account && account.scope) || {};
  const pick = pickBoxes({ legend: "Roles", name: "roles", options: roles.map((r) => ({ value: r.id, label: r.name || r.id, hint: r.description || "" })), picked: editing ? account.roles || [] : [], hint: "What the account can do. You can give it only roles that do no more than your own." });
  const indexes = textarea({ label: "Indexes", name: "indexes", rows: 2, mono: true, value: (scope.indexes || []).join("\n"), hint: "One per line, such as aws-cloudtrail or fw-*. Left empty: the indexes its roles allow." });
  const filter = input({ label: "Only events where", name: "restriction_filter", mono: true, value: scope.restriction_filter || "", placeholder: 'env="prod"', hint: "A filter in the query language, added to every search the account runs. Left empty: no extra filter." });
  const masked = textarea({ label: "Fields to mask", name: "masked_fields", rows: 2, mono: true, value: (scope.masked_fields || []).join("\n"), hint: "One per line, such as user.email. Their values are hidden from the account, on top of what its roles mask." });
  // The three parts are form fields of their own, so that a refusal lands under the
  // right one; the tick box shows and hides them together.
  const parts = [indexes, filter, masked];
  const showParts = (on) => parts.forEach((field) => (field.hidden = !on));
  const narrow = checkbox({ label: "See less data than its roles allow", name: "narrow", checked: hasScope(account), onChange: showParts });
  showParts(hasScope(account));
  const dialog = modal({
    title: editing ? "Change " + account.name : "Create a service account",
    body: form({
      fields: [
        editing
          ? h("p", { class: "muted" }, "The name, " + account.name + ", cannot change: the audit log refers to it.")
          : input({ label: "Name", name: "name", required: true, mono: true, hint: "Lower-case letters, digits, dots and hyphens, such as collector or ci-rules. It cannot be changed later." }),
        input({ label: "Description", name: "description", value: editing ? account.description || "" : "", maxLength: 500, hint: "What the program does and who looks after it." }),
        pick,
        narrow,
        indexes,
        filter,
        masked,
        checkbox({ label: "Enabled", name: "enabled", checked: editing ? account.enabled !== false : true, hint: "When off, every key of the account is refused." }),
      ],
      submitLabel: editing ? "Save" : "Create service account",
      failLabel: editing ? "Could not change the service account" : "Could not create the service account",
      secondary: { label: "Cancel", onClick: () => dialog.close() },
      validate: (values) => (values.roles.length ? null : { roles: "Choose at least one role." }),
      onSubmit: async (values) => {
        const body = { roles: values.roles };
        if (!editing) body.name = values.name.trim();
        if (values.description.trim()) body.description = values.description.trim();
        if (values.narrow) {
          const wanted = {};
          if (lines(values.indexes).length) wanted.indexes = lines(values.indexes);
          if (values.restriction_filter.trim()) wanted.restriction_filter = values.restriction_filter.trim();
          if (lines(values.masked_fields).length) wanted.masked_fields = lines(values.masked_fields);
          if (Object.keys(wanted).length) body.scope = wanted;
        }
        if (editing || values.enabled === false) body.enabled = values.enabled;
        if (editing) body.version = account.version;
        const saved = await named(editing ? ctx.api.updateServiceAccount(account.id, body) : ctx.api.createServiceAccount(body));
        dialog.close();
        toast(editing ? "Saved " + saved.name : "Created the service account " + saved.name + ". Give it a key next.");
        done(saved, !editing);
      },
    }),
  });
  return dialog;
}

// The keys of one account: list, create (shown once), revoke.
function keysDialog(ctx, account, changed) {
  const read = ctx.can("keys:read");
  const manage = ctx.can("keys:manage");
  const body = h("div", { class: "stack" });
  let list = null;
  const dialog = modal({ title: "Keys of " + account.name, size: "lg", body });

  async function revoke(key) {
    const yes = await confirmDialog({ title: "Revoke the key " + key.name + "?", body: "The program that uses it is refused at once. This cannot be undone.", actionLabel: "Revoke", danger: true });
    if (!yes) return;
    try {
      await ctx.api.revokeServiceAccountKey(account.id, key.id);
      toast("Revoked the key " + key.name);
      if (list) list.reload();
      changed();
    } catch (err) {
      if (err && err.cancelled) return;
      toast("Could not revoke the key: " + err.message, { kind: "error" });
    }
  }

  function create() {
    const more = keyFields();
    const held = account.roles || [];
    const pick = held.length > 1 ? pickBoxes({ legend: "Roles the key carries", name: "roles", options: held.map((r) => ({ value: r, label: r })), picked: held, hint: "A key can carry only roles of the account. Untick roles to give it less." }) : null;
    const made = modal({
      title: "Create a key for " + account.name,
      body: form({
        fields: [input({ label: "Name", name: "name", required: true, hint: "Where the key is used, such as edge-01. Shown in the audit log." }), ...more.fields, pick],
        submitLabel: "Create key",
        failLabel: "Could not create the key",
        secondary: { label: "Cancel", onClick: () => made.close() },
        validate: (values) => {
          const errors = more.validate(values);
          if (pick && !values.roles.length) errors.roles = "Choose at least one role.";
          return errors;
        },
        onSubmit: async (values) => {
          const wanted = Object.assign({ name: values.name.trim() }, more.body(values));
          if (pick && values.roles.length < held.length) wanted.roles = values.roles;
          const key = await named(ctx.api.createServiceAccountKey(account.id, wanted), KEY_FIELD_NAMES);
          made.close();
          toast("Created the key " + key.name);
          keyShownOnce(Object.assign({ owner: account.name }, key), () => {
            if (list) list.reload();
            changed();
          });
        },
      }),
    });
  }

  const add = manage ? button({ label: "Create a key", icon: "plus", variant: "primary", onClick: create }) : null;
  if (!read) {
    replace(body, h("p", { class: "muted" }, "Seeing the keys of an account needs the permission keys:read."), add ? h("div", null, add) : null);
    return dialog;
  }
  list = loader({
    what: "Could not load the keys of " + account.name,
    noun: "the keys of this account",
    rows: ["key", "keys"],
    load: (from) => everyPage((...query) => ctx.api.listServiceAccountKeys(account.id, ...query), { limit: null, from }),
    draw: (data) => {
      const items = (data && data.items) || [];
      if (!items.length) return emptyState({ compact: true, icon: "key", title: "No key yet", body: "The account can do nothing until it has a key. Give each program or host a key of its own, so one can be revoked without stopping the others.", action: manage ? { label: "Create a key", onClick: create } : null, note: manage ? null : "Creating a key needs the permission keys:manage." });
      return table({
        label: "Keys of " + account.name,
        rows: items,
        rowKey: (k) => k.id,
        virtual: false,
        columns: [
          { key: "name", label: "Name", primary: true, minWidth: 120 },
          { key: "prefix", label: "Starts with", mono: true, width: 100, render: (k) => (k.prefix || "") + "\u2026" },
          { key: "created", label: "Created", width: 150, render: (k) => h("span", { class: "apikey-owner" }, h("span", null, dayOf(k.created_at)), h("span", { class: "muted small" }, "by " + (k.created_by_name || k.created_by || "unknown"))) },
          { key: "last_used_at", label: "Last used", width: 120, render: (k) => lastUsed(k) },
          { key: "expires_at", label: "Expires", width: 110, render: (k) => expiresCell(k) },
          { key: "allowed_cidrs", label: "Works from", optional: 1, width: 130, render: (k) => rangesWords(k) },
          manage ? { key: "actions", label: "Actions", width: 90, render: (k) => button({ label: "Revoke", ariaLabel: "Revoke the key " + k.name, size: "sm", variant: "danger", onClick: () => revoke(k) }) } : null,
        ].filter(Boolean),
      });
    },
  });
  replace(body, account.enabled === false ? notice("This account is disabled, so every key below is refused.", { tone: "warn" }) : null, list, add && h("div", null, add), manage ? null : h("p", { class: "muted small" }, "Creating or revoking a key needs the permission keys:manage."));
  return dialog;
}

export function render(ctx) {
  const manage = ctx.can("users:manage");
  const keys = ctx.can(["keys:read", "keys:manage"]);
  let roles = [];
  let list = null;
  const reload = () => list.reload();

  const create = () => accountDialog(ctx, roles, null, (saved, isNew) => (reload(), isNew && keys ? keysDialog(ctx, saved, reload) : null));

  async function setEnabled(account, enabled) {
    if (!enabled) {
      const yes = await confirmDialog({ title: "Disable " + account.name + "?", body: "Every key of the account is refused at once, so the program that uses them stops. Nothing is deleted, and you can enable the account again.", actionLabel: "Disable", danger: true });
      if (!yes) return;
    }
    try {
      // PUT replaces the account: send back what it has, with the one change.
      const body = { roles: account.roles || [], enabled, version: account.version };
      if (account.description) body.description = account.description;
      if (hasScope(account)) body.scope = account.scope;
      await ctx.api.updateServiceAccount(account.id, body);
      toast((enabled ? "Enabled " : "Disabled ") + account.name);
      reload();
    } catch (err) {
      if (err && err.cancelled) return;
      explained(err);
      toast("Could not " + (enabled ? "enable " : "disable ") + account.name + ": " + err.message + (err.details && err.details.fix ? " " + err.details.fix : ""), { kind: "error" });
    }
  }

  function remove(account) {
    confirmByTyping({
      title: "Delete the service account " + account.name,
      body: "This deletes the account and " + (account.key_count ? "its " + plural(account.key_count, "key") : "every key it has") + ". Whatever uses them stops working at once. This cannot be undone. Type the name of the account to confirm.",
      expected: account.name,
      actionLabel: "Delete",
      onConfirm: async () => {
        try {
          await ctx.api.deleteServiceAccount(account.id);
        } catch (err) {
          throw explained(err);
        }
        toast("Deleted the service account " + account.name);
        reload();
      },
    });
  }

  function details(account) {
    modal({
      title: account.name,
      body: h(
        "div",
        { class: "stack" },
        kvList([
          { key: "Description", value: account.description },
          { key: "Roles", value: (account.roles || []).join(", ") },
          { key: "Data it can see", value: scopeWords(account) },
          { key: "Permissions", value: (account.permissions || []).join(", ") },
          { key: "Created", value: dayOf(account.created_at) + (account.created_by ? " by " + account.created_by : "") },
          { key: "Keys", value: String(account.key_count || 0) },
        ]),
      ),
    });
  }

  function draw(items) {
    if (!items.length) return emptyState({ title: "No service account yet", body: ABOUT + " Use one whenever a key should outlive the person who set it up, or should do less than that person can.", action: manage ? { label: "Create a service account", onClick: create } : null, note: manage ? null : "Creating one needs the permission users:manage." });
    const columns = [
      { key: "name", label: "Account", primary: true, minWidth: 170, render: (a) => h("span", { class: "apikey-owner" }, h("span", { class: "strong mono" }, a.name), a.description ? h("span", { class: "muted small" }, a.description) : null), value: (a) => a.name },
      { key: "roles", label: "Roles", width: 140, render: (a) => h("span", { class: "row-wrap" }, (a.roles || []).map((r) => badge(r, { tone: r === "admin" ? "accent" : "neutral" }))), value: (a) => (a.roles || []).join(" ") },
      { key: "scope", label: "Data it can see", optional: 2, width: 170, render: (a) => (hasScope(a) ? h("span", { class: "row" }, badge("Narrower", { tone: "info", title: scopeWords(a) }), h("span", { class: "muted small" }, scopeWords(a))) : "As its roles allow"), value: (a) => scopeWords(a) },
      { key: "enabled", label: "State", width: 90, render: (a) => (a.enabled === false ? badge("Disabled", { tone: "neutral", title: "Every key of the account is refused" }) : badge("Enabled", { tone: "ok" })), value: (a) => (a.enabled === false ? "disabled" : "enabled") },
      { key: "key_count", label: "Keys", align: "right", width: 60, render: (a) => String(a.key_count || 0) },
      { key: "last_used_at", label: "Last used", optional: 1, width: 120, render: (a) => lastUsed(a), value: (a) => a.last_used_at || "" },
      {
        key: "actions",
        label: "Actions",
        width: 100,
        render: (a) =>
          menuButton(button({ label: "Actions", ariaLabel: "Actions for " + a.name, size: "sm", iconAfter: "chevron-down" }), () => [
            keys ? { label: "Keys", hint: plural(a.key_count || 0, "key"), onSelect: () => keysDialog(ctx, a, reload) } : null,
            { label: "Details", onSelect: () => details(a) },
            manage ? "divider" : null,
            manage ? { label: "Change", onSelect: () => accountDialog(ctx, roles, a, reload) } : null,
            manage ? (a.enabled === false ? { label: "Enable", onSelect: () => setEnabled(a, true) } : { label: "Disable", hint: "Refuse its keys", onSelect: () => setEnabled(a, false) }) : null,
            manage ? { label: "Delete", hint: "With every key", onSelect: () => remove(a) } : null,
          ]),
      },
    ];
    return h("div", { class: "stack" }, manage ? null : notice("Your role can view service accounts. Creating or changing one needs the permission users:manage.", { tone: "info" }), table({ label: "Service accounts", rows: items, columns, rowKey: (a) => a.id, virtual: false }), h("p", { class: "muted small" }, ABOUT));
  }

  return settingsPage(ctx, "service-accounts", { actions: manage ? [button({ label: "Create a service account", icon: "plus", variant: "primary", onClick: create })] : [] }, () => {
    list = loader({
      what: "Could not load service accounts",
      noun: "service accounts",
      rows: ["service account", "service accounts"],
      read: ([accounts]) => accounts,
      load: (from) => Promise.all([everyPage((query) => ctx.api.listServiceAccounts(query), { limit: 500, from }), everyPage((query) => ctx.api.listRoles(query), { limit: 200 }).catch((err) => (err && err.cancelled ? Promise.reject(err) : { items: [] }))]),
      draw: ([accounts, roleList]) => {
        roles = (roleList && roleList.items) || [];
        return draw((accounts && accounts.items) || []);
      },
    });
    return list;
  });
}
