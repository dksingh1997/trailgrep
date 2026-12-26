// Permission checks for showing and hiding UI. Pure; no DOM.
//
// The server decides everything; this only hides what the caller cannot do so they are
// not offered a button that will be refused. Permission names are "resource:action"
// (docs/spec/product.md section 7). A held permission may be a wildcard: "*" (admin) or
// "rules:*".

import { titleCase } from "./format.js";
import { store } from "./state.js";

export function holds(held, wanted) {
  if (!Array.isArray(held) || typeof wanted !== "string" || wanted === "") return false;
  const resource = wanted.split(":")[0];
  for (const p of held) {
    if (p === "*" || p === wanted || p === resource + ":*") return true;
  }
  return false;
}

// makeCan(["query:run", "alerts:read"]) -> can("alerts:read") === true
// can(["rules:write", "rules:promote"]) is true when the caller holds any of them.
export function makeCan(held) {
  return function can(wanted) {
    if (Array.isArray(wanted)) return wanted.some((w) => holds(held, w));
    return holds(held, wanted);
  };
}

// can() bound to the signed-in user. False for everything when signed out.
export function can(wanted) {
  const me = store.get("me");
  return makeCan(me && me.permissions ? me.permissions : [])(wanted);
}

export function canAll(wanted) {
  return wanted.every((w) => can(w));
}

// Which navigation items a caller sees. An item with several permissions shows when the
// caller holds any of them; an item with none always shows.
export function visibleNav(items, held) {
  const check = makeCan(held);
  return items.filter((item) => !item.permissions || item.permissions.length === 0 || check(item.permissions));
}

// The caller's roles as words for display: "Detection engineer, Analyst". The API sends
// role ids ("detection_engineer") or objects with a name.
export function roleNames(me) {
  const roles = (me && Array.isArray(me.roles) ? me.roles : []).map((role) => (role && typeof role === "object" ? role.name || role.id : role)).filter(Boolean);
  return roles.length ? roles.map((name) => titleCase(String(name))).join(", ") : "none";
}
