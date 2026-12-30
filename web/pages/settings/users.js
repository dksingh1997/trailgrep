// Settings, Users: who can sign in and with which roles. Invite, change roles,
// deactivate and reactivate. GET/POST /v1/users, PATCH /v1/users/{id}, GET /v1/roles.
// For a caller with users:manage each user carries `mfa` ({enabled, methods,
// enrolled_at}): whether two-step sign-in is on. Service accounts are in the list too
// (`type: "service"`); they are changed on their own page.

import { h, replace } from "../../lib/dom.js";
import { formatAge } from "../../lib/format.js";
import { formatDateTime } from "../../lib/time.js";
import { badge, button, checkbox, confirmDialog, emptyState, errorPanel, form, input, menuButton, modal, table, toast } from "../../components/index.js";
import { loader, settingsPage, withField } from "./layout.js";

const STATUS = { active: ["Active", "ok"], invited: ["Invited, has not signed in", "info"], disabled: ["Deactivated", "neutral"] };
const METHODS = { totp: "an authenticator app" };
const isSso = (user) => user.auth === "sso" || user.auth === "oidc";
const isService = (user) => user.type === "service";
// The server gives at most this many users a page.
const USER_PAGE = 500;
// The most pages the list reads: 20,000 users. A longer list says that it is not all.
export const USER_PAGES = 40;

// Every user, a page after another. What the page says of two-step sign-in ("everyone
// has it on") is said of the whole workspace, so the first page alone will not do.
// {items, total, complete}: `complete` is false when USER_PAGES pages did not end the
// list, and `total` is the server's count of all users. A page that fails rejects: a
// figure for the users read so far would pass for one of everyone.
export async function everyUser(api) {
  const items = [];
  let total = null;
  let cursor = null;
  for (let page = 0; page < USER_PAGES; page += 1) {
    const found = (await api.listUsers(cursor ? { limit: USER_PAGE, cursor } : { limit: USER_PAGE })) || {};
    for (const user of found.items || []) items.push(user);
    if (typeof found.total === "number") total = found.total;
    cursor = found.next || null;
    if (!cursor) break;
  }
  return { items, total: cursor && total !== null ? Math.max(total, items.length) : items.length, complete: !cursor };
}

// Two-step sign-in of one user, from the `mfa` the server adds for users:manage.
export function mfaCell(user) {
  if (isService(user)) return h("span", { class: "dim", title: "A service account never signs in" }, "\u2013");
  const mfa = user.mfa && typeof user.mfa === "object" ? user.mfa : { enabled: user.mfa === true };
  if (mfa.enabled) {
    const since = mfa.enrolled_at && !Number.isNaN(Date.parse(mfa.enrolled_at)) ? ", since " + formatDateTime(Date.parse(mfa.enrolled_at)).split(",")[0] : "";
    return badge("On", { tone: "ok", title: "With " + ((mfa.methods || []).map((m) => METHODS[m] || m).join(", ") || "a second step") + since });
  }
  return isSso(user) ? h("span", { class: "muted", title: "The identity provider asks for the second step" }, "At the provider") : badge("Off", { tone: "warn", title: "This person signs in with a password alone" });
}

// The roles as tick boxes that behave as one form field named "roles".
function roleBoxes(roles, held) {
  const boxes = roles.map((role) => checkbox({ label: role.name || role.id, name: "role:" + role.id, checked: held.includes(role.id), hint: role.description || "" }));
  const error = h("p", { class: "field-error", role: "alert", hidden: true });
  const group = h("fieldset", { class: "settings-roles-pick" }, h("legend", null, "Roles"), boxes, error);
  group.name = "roles";
  group.getValue = () => roles.filter((role, i) => boxes[i].getValue()).map((role) => role.id);
  group.picked = group.getValue;
  group.setError = (message) => {
    error.hidden = !message;
    error.textContent = message || "";
  };
  group.control = boxes.length ? boxes[0].control : group;
  return group;
}

function inviteDialog(ctx, roles, done) {
  const pick = roleBoxes(roles, ["reader"]);
  const dialog = modal({
    title: "Invite a user",
    body: form({
      fields: [
        input({ label: "Email", name: "email", type: "email", required: true, autocomplete: "off", hint: "They sign in with this address." }),
        input({ label: "Name", name: "name", autocomplete: "off" }),
        pick,
        input({ label: "Temporary password (optional)", name: "password", type: "password", autocomplete: "new-password", hint: "Leave empty when they will sign in through single sign-on." }),
      ],
      submitLabel: "Invite",
      failLabel: "Could not invite the user",
      secondary: { label: "Cancel", onClick: () => dialog.close() },
      validate: (values) => {
        const errors = {};
        if (!/.+@.+/.test(values.email)) errors.email = "Give an email address.";
        if (!values.roles.length) errors.roles = "Choose at least one role.";
        return errors;
      },
      onSubmit: async (values) => {
        const body = { username: values.email.trim(), email: values.email.trim(), roles: pick.picked() };
        if (values.name.trim()) body.name = values.name.trim();
        if (values.password) body.password = values.password;
        const user = await withField(ctx.api.createUser(body), { username: "email" });
        dialog.close();
        toast("Invited " + (user.email || user.username) + (user.invite_sent ? ". An email is on its way." : ". No email is sent from this deployment: tell them how to sign in."));
        done();
      },
    }),
  });
}

function rolesDialog(ctx, user, roles, done) {
  const pick = roleBoxes(roles, user.roles || []);
  const errorSlot = h("div", null);
  const save = button({
    label: "Save roles",
    variant: "primary",
    onClick: async () => {
      if (!pick.picked().length) return replace(errorSlot, errorPanel({ what: "Could not save the roles", why: "A user needs at least one role.", fix: "Tick a role, or deactivate the user instead.", compact: true }));
      save.setBusy(true);
      try {
        await ctx.api.updateUser(user.id, { roles: pick.picked() });
        dialog.close();
        toast("Roles of " + user.username + " saved");
        done();
      } catch (err) {
        if (err && err.cancelled) return;
        replace(errorSlot, errorPanel({ what: "Could not save the roles", error: err, compact: true }));
      } finally {
        save.setBusy(false);
      }
    },
  });
  const dialog = modal({ title: "Roles of " + (user.name || user.username), body: h("div", { class: "stack" }, pick, errorSlot), footer: [button({ label: "Cancel", onClick: () => dialog.close() }), save] });
}

export function render(ctx) {
  const manage = ctx.can("users:manage");
  let roles = [];
  let list = null;
  const reload = () => list.reload();

  async function setActive(user, active) {
    if (!active) {
      const yes = await confirmDialog({ title: "Deactivate " + user.username + "?", body: "They are signed out at once and cannot sign in. Their API keys stop working. Nothing they made is deleted, and you can reactivate them later.", actionLabel: "Deactivate", danger: true });
      if (!yes) return;
    }
    try {
      await ctx.api.updateUser(user.id, { active });
      toast((active ? "Reactivated " : "Deactivated ") + user.username);
      reload();
    } catch (err) {
      if (err && err.cancelled) return;
      toast("Could not " + (active ? "reactivate " : "deactivate ") + user.username + ": " + err.message, { kind: "error" });
    }
  }

  // Sign a person out everywhere. Their API keys keep working: those are revoked one by
  // one, or all at once by deactivating the person.
  async function endSessions(user) {
    const yes = await confirmDialog({ title: "End every session of " + user.username + "?", body: "They are signed out everywhere at once and can sign in again. Their API keys keep working.", actionLabel: "End sessions", danger: true });
    if (!yes) return;
    try {
      const done = await ctx.api.endUserSessions(user.id);
      const count = (done && done.revoked) || 0;
      toast(count ? "Ended " + count + (count === 1 ? " session of " : " sessions of ") + user.username : user.username + " had no session to end");
      reload();
    } catch (err) {
      if (err && err.cancelled) return;
      toast("Could not end the sessions of " + user.username + ": " + err.message, { kind: "error" });
    }
  }

  // A lost phone: remove the authenticator and the recovery codes. The reason is kept in
  // the audit log.
  function resetMfa(user) {
    const dialog = modal({
      title: "Reset two-step sign-in of " + user.username,
      size: "sm",
      body: h(
        "div",
        { class: "stack" },
        h("p", { class: "muted" }, "Their authenticator and recovery codes are removed and every session of theirs ends. Do this only when you are sure who is asking."),
        form({
          fields: [input({ label: "Reason", name: "reason", hint: "Optional. Kept in the audit log, for example: lost phone, checked by a call.", maxlength: 500 })],
          submitLabel: "Reset two-step sign-in",
          secondary: { label: "Cancel", onClick: () => dialog.close() },
          onSubmit: async (values) => {
            const reason = String(values.reason || "").trim();
            const done = await withField(ctx.api.resetUserMfa(user.id, reason ? { reason } : {}));
            dialog.close();
            toast(done && done.reset === false ? user.username + " had no authenticator to remove" : "Two-step sign-in of " + user.username + " was reset and their sessions ended");
            reload();
          },
        }),
      ),
    });
  }

  function draw(items, read) {
    // `read`: whether the list is all of the users, and how many the server counts.
    const all = !read || read.complete !== false;
    if (!items.length) return emptyState({ title: "No users yet", body: "Invite the first person.", action: manage ? { label: "Invite a user", onClick: () => inviteDialog(ctx, roles, reload) } : null, note: manage ? null : "Your role cannot invite users." });
    const columns = [
      { key: "name", label: "User", primary: true, minWidth: 196, render: (u) => h("span", { class: "settings-user-name" }, h("span", { class: "strong truncate", title: u.name || u.username }, u.name || u.username), u.name && u.name !== u.username ? h("span", { class: "muted small truncate", title: u.username }, " " + u.username) : null, isService(u) ? h("span", null, " ", badge("Service account", { tone: "info", title: "An identity for a program. It acts through API keys and never signs in." })) : null) },
      { key: "roles", label: "Roles", width: 164, render: (u) => h("span", { class: "row-wrap" }, (u.roles || []).map((r) => badge(r, { tone: r === "admin" ? "accent" : "neutral" }))), value: (u) => (u.roles || []).join(" ") },
      { key: "status", label: "Status", width: 150, render: (u) => h("span", { class: "settings-user-status" }, badge((STATUS[u.status] || [u.status])[0], { tone: (STATUS[u.status] || [0, "neutral"])[1] }), u.locked ? badge("Locked", { tone: "warn", title: "Too many wrong passwords" }) : null), value: (u) => u.status },
      { key: "auth", label: "Signs in with", optional: 2, width: 118, render: (u) => (isService(u) ? "API keys" : ({ password: "Password", oidc: "Single sign-on", sso: "Single sign-on", none: "Not set yet" })[u.auth] || u.auth || "\u2013") },
      { key: "seen", label: "Last seen", optional: 1, width: 120, render: (u) => (u.last_seen_at ? formatAge(u.last_seen_at) : "Never") },
    ];
    // The server adds `mfa` only for a caller who may manage users.
    const withMfa = items.some((u) => u.mfa !== undefined && u.mfa !== null);
    if (withMfa) columns.splice(4, 0, { key: "mfa", label: "Two-step sign-in", optional: 1, width: 120, render: mfaCell, value: (u) => (u.mfa && u.mfa.enabled ? "on" : "off") });
    const people = items.filter((u) => !isService(u));
    const without = people.filter((u) => !isSso(u) && u.status !== "disabled" && !(u.mfa && u.mfa.enabled)).length;
    if (manage) {
      // One menu per person: the row stays narrow and every action has room for its name.
      columns.push({
        key: "actions",
        label: "Actions",
        width: 112,
        render: (u) =>
          isService(u) ? button({ label: "Open", ariaLabel: "Open the service account " + u.username, size: "sm", href: ctx.href("/settings/service-accounts") }) :
          menuButton(button({ label: "Actions", ariaLabel: "Actions for " + u.username, size: "sm", iconAfter: "chevron-down" }), () => [
            { label: "Change roles", onSelect: () => rolesDialog(ctx, u, roles, reload) },
            u.status === "disabled" ? { label: "Reactivate", onSelect: () => setActive(u, true) } : { label: "Deactivate", onSelect: () => setActive(u, false) },
            u.locked ? { label: "Unlock", onSelect: () => ctx.api.updateUser(u.id, { unlock: true }).then(() => (toast("Unlocked " + u.username), reload()), (err) => toast("Could not unlock " + u.username + ": " + err.message, { kind: "error" })) } : null,
            "divider",
            { label: "End sessions", hint: "Sign out everywhere", onSelect: () => endSessions(u) },
            isSso(u) ? null : { label: "Reset two-step sign-in", hint: "Lost authenticator", onSelect: () => resetMfa(u) },
          ]),
      });
    }
    // Of a list that was not read to its end nothing is said of everyone.
    const count = all ? items.length + " users, " : "The first " + items.length.toLocaleString("en-US") + " of " + Number(read.total).toLocaleString("en-US") + " users are shown, ";
    const everyone = all ? ". Everyone who signs in with a password has two-step sign-in on" : ". Of these, everyone who signs in with a password has two-step sign-in on";
    return h("div", { class: "stack" }, h("p", { class: "muted small", role: "status" }, count + items.filter((u) => u.status === "active").length + " active" + (withMfa ? (without ? ". " + (all ? "" : "Of these, ") + without + (without === 1 ? " person signs" : " people sign") + " in with a password and no second step" : everyone) : "")), table({ label: "Users", rowHeight: 56, rows: items, columns, rowKey: (u) => u.id, virtual: false }));
  }

  return settingsPage(ctx, "users", { actions: manage ? [button({ label: "Invite a user", icon: "plus", variant: "primary", onClick: () => inviteDialog(ctx, roles, reload) })] : [] }, () => {
    list = loader({
      what: "Could not load users",
      noun: "users",
      load: () => Promise.all([everyUser(ctx.api), ctx.api.listRoles({ limit: 200 })]),
      draw: ([users, roleList]) => {
        roles = (roleList && roleList.items) || [];
        return draw((users && users.items) || [], users);
      },
    });
    return list;
  });
}
