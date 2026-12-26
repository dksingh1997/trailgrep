// The sharing controls of a dashboard and of a saved query: the fields of a form, the
// dialog that changes them, and the line that says who can see and change the thing.
// The words and the request bodies come from ./sharing.js.
//
// The names of the roles come from GET /v1/roles, which needs users:read. A caller
// without it types the names; the server checks them and its refusal lands under the box.

import { h, uid } from "../../lib/dom.js";
import { badge, button, form, input, modal, select, toast } from "../../components/index.js";
import { fieldError } from "../alerts/kit.js";
import { VISIBILITIES, changedBy, roleList, seenBy, sharingBody, sharingOf, sharingProblems } from "./sharing.js";

export const ONLY_OWNER = "Only its owner changes who can see or change it.";

// The role names this workspace has, or null when the caller may not list them.
export async function loadRoleNames(ctx) {
  if (!ctx.can("users:read")) return null;
  try {
    const page = await ctx.api.listRoles(undefined, { cancelKey: "sharing-roles" });
    const found = ((page && page.items) || []).map((role) => role && role.name).filter(Boolean);
    return found.length ? found : null;
  } catch (err) {
    // The page was left while the roles loaded: there is no form to fill any more.
    if (err && err.cancelled) throw err;
    return null;
  }
}

// A field of form() whose value is a list of role names: one box to tick per role, or a
// text box when the roles are not known. A name that is stored and no longer a role
// stays listed, so it can be taken out.
export function roleField(opts) {
  const o = opts || {};
  const chosen = roleList(o.value);
  if (!o.roles) {
    const field = input({ label: o.label, name: o.name, value: chosen.join(", "), disabled: o.disabled, hint: (o.hint ? o.hint + " " : "") + "Type the role names, separated by commas." });
    const read = field.getValue;
    field.getValue = () => roleList(read());
    return field;
  }
  const id = uid("roles");
  const error = h("p", { class: "field-error", id: id + "-error", role: "alert", hidden: true });
  const boxes = o.roles.concat(chosen.filter((name) => !o.roles.includes(name))).map((name) => {
    const box = h("input", { type: "checkbox", id: uid("role"), name: o.name + "." + name, value: name, disabled: Boolean(o.disabled) });
    box.checked = chosen.includes(name);
    return box;
  });
  const el = h(
    "div",
    { class: "field sharing-roles", role: "group", "aria-labelledby": id + "-label", "aria-describedby": (o.hint ? id + "-hint " : "") + id + "-error" },
    h("span", { class: "field-label", id: id + "-label" }, o.label),
    h("div", { class: "sharing-roles-list" }, boxes.map((box) => h("label", { class: "check", for: box.id }, box, h("span", null, box.value + (o.roles.includes(box.value) ? "" : " (no longer a role)"))))),
    o.hint ? h("p", { class: "field-hint", id: id + "-hint" }, o.hint) : null,
    error,
  );
  el.name = o.name;
  el.control = boxes[0] || el;
  el.getValue = () => boxes.filter((box) => box.checked).map((box) => box.value);
  el.setError = (message) => {
    error.textContent = message || "";
    error.hidden = !message;
    el.classList.toggle("has-error", Boolean(message));
  };
  return el;
}

// The three fields for a form. `locked` is the reason they cannot be changed (the
// caller is not the owner); they then show what is stored and send it back unchanged.
// `name` renames the visibility field (the saved query form calls it "sharing").
export function sharingFields(item, opts) {
  const o = opts || {};
  const now = sharingOf(item, o.fallback);
  const locked = Boolean(o.locked);
  const shared = roleField({ label: "Roles that can see it", name: "shared_with_roles", value: now.shared_with_roles, roles: o.roles, disabled: locked, hint: "People who hold one of these roles see it. It never widens what data they can read." });
  const visibility = select({
    label: "Who can see it",
    name: o.name || "visibility",
    value: now.visibility,
    options: VISIBILITIES,
    disabled: locked,
    hint: locked ? o.locked : null,
    onChange: (value) => {
      shared.hidden = value !== "roles";
    },
  });
  shared.hidden = now.visibility !== "roles";
  const editors = roleField({ label: "Roles that can change it", name: "editors", value: now.editors, roles: o.roles, disabled: locked, hint: "People who hold one of these roles see it and may change it. They cannot delete it or change who sees it." });
  return [visibility, shared, editors];
}

// The values of a form with sharingFields in it, as the three fields of a request.
export function sharingValues(values, name) {
  const v = values || {};
  return sharingBody({ visibility: v[name || "visibility"], shared_with_roles: v.shared_with_roles, editors: v.editors });
}

// "Change sharing": opens with what is stored, saves through `save(body)` (which answers
// with the changed item) and hands that to `onSaved`.
export async function sharingDialog(ctx, opts) {
  const o = opts || {};
  const roles = await loadRoleNames(ctx);
  const dialog = modal({
    title: "Sharing of " + o.item.name,
    size: "md",
    body: form({
      fields: sharingFields(o.item, { roles, fallback: o.fallback }),
      submitLabel: "Save sharing",
      failLabel: "Could not change the sharing",
      secondary: { label: "Cancel", onClick: () => dialog.close() },
      validate: (values) => sharingProblems(values),
      async onSubmit(values) {
        let saved;
        try {
          saved = await o.save(sharingValues(values));
        } catch (err) {
          throw fieldError(err);
        }
        dialog.close();
        toast("Sharing of " + o.item.name + " saved. " + seenBy(saved || sharingValues(values), { mine: true }).text, { kind: "success" });
        if (o.onSaved) o.onSaved(saved);
      },
    }),
  });
  return dialog;
}

// The badge of a row or a card: who can see it, with the full sentence as its title.
export function seenByBadge(item, opts) {
  const seen = seenBy(item, opts);
  return h("span", { class: "sharing-seen truncate", title: seen.text }, badge(seen.label, { tone: seen.tone }));
}

// Under the head of a page: the owner, who sees it and who changes it, with the action
// that changes the sharing for the owner and the reason for everyone else who may write.
export function sharingBar(item, opts) {
  const o = opts || {};
  const seen = seenBy(item, o);
  const mine = typeof item.is_owner === "boolean" ? item.is_owner : Boolean(o.mine);
  const owner = item.owner_name || item.owner;
  return h(
    "div",
    { class: "sharing-bar", role: "group", "aria-label": "Sharing" },
    h("span", { class: "sharing-bar-part" }, h("span", { class: "sharing-bar-key" }, "Owner"), mine ? "You" + (owner ? " (" + owner + ")" : "") : owner || "Unknown"),
    h("span", { class: "sharing-bar-part" }, h("span", { class: "sharing-bar-key" }, "Seen by"), badge(seen.label, { tone: seen.tone }), h("span", { class: "sharing-bar-text" }, seen.text)),
    h("span", { class: "sharing-bar-part" }, h("span", { class: "sharing-bar-key" }, "Changed by"), h("span", { class: "sharing-bar-text" }, changedBy(item, o))),
    o.onChange ? button({ label: "Change sharing", size: "sm", icon: "share", onClick: o.onChange }) : null,
    !o.onChange && o.reason ? h("span", { class: "sharing-bar-text muted" }, o.reason) : null,
  );
}
