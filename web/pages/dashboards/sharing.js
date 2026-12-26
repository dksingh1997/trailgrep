// Who may see and who may change a dashboard or a saved query, with no DOM in it.
//
// Both carry the same fields (src/trailgrep/dashboards/sharing.py):
//   visibility          "private", "workspace" or "roles"
//   shared_with_roles   role names; they see it when visibility is "roles"
//   editors             role names whose holders may see and change it
//   is_owner, can_edit  what the caller is to it, as the server worked it out
// The owner and the editor roles change it. Only the owner changes who may see or change
// it, and only the owner deletes it. Anyone else who sees it and holds dashboards:write
// takes ownership first.
//
// A saved query from an older answer has only `sharing` ("private" or "workspace") and
// `shared`; a dashboard stored before these fields existed reads as "workspace".

export const VISIBILITIES = Object.freeze([
  { value: "private", label: "Only the owner" },
  { value: "workspace", label: "Everyone in the workspace" },
  { value: "roles", label: "People with the roles named below" },
]);

const KNOWN = VISIBILITIES.map((item) => item.value);

function names(value) {
  return Array.isArray(value) ? value.filter((item) => typeof item === "string" && item.trim()).map((item) => item.trim()) : [];
}

// "analyst, soc" typed into a box, as a list without repeats.
export function roleList(text) {
  const out = [];
  for (const part of Array.isArray(text) ? text : String(text || "").split(/[,\n]/)) {
    const name = String(part).trim();
    if (name && !out.includes(name)) out.push(name);
  }
  return out;
}

export function visibilityOf(item, fallback) {
  const i = item || {};
  if (KNOWN.includes(i.visibility)) return i.visibility;
  if (i.sharing === "workspace" || i.shared === true) return "workspace";
  if (i.sharing === "private" || i.shared === false) return "private";
  return fallback || "workspace";
}

// The three fields, whatever the answer carried.
export function sharingOf(item, fallback) {
  const i = item || {};
  const visibility = visibilityOf(i, fallback);
  return { visibility, shared_with_roles: visibility === "roles" ? names(i.shared_with_roles) : [], editors: names(i.editors) };
}

// True when the answer says how it is shared in the three fields, not only in `sharing`.
export function hasVisibility(item) {
  return Boolean(item) && KNOWN.includes(item.visibility);
}

function roleWords(list) {
  return (list.length === 1 ? "the role " : "the roles ") + list.join(list.length === 2 ? " or " : ", ");
}

// Who can see it: a short label for a row or card, and the sentence that says it in full.
// `mine` says whether the caller owns it; the server's `is_owner` wins when it is there.
// `admin` is for a dashboard only: a caller who may change workspace settings sees every
// dashboard, so one that is private to someone else says why it is on their screen.
export function seenBy(item, opts) {
  const o = opts || {};
  const i = item || {};
  const s = sharingOf(i, o.fallback);
  const mine = typeof i.is_owner === "boolean" ? i.is_owner : Boolean(o.mine);
  const alsoEditors = s.editors.filter((name) => !s.shared_with_roles.includes(name));
  if (s.visibility === "workspace") return { label: "Workspace", tone: "info", text: "Everyone in the workspace can see it." };
  if (s.visibility === "roles") {
    const roles = s.shared_with_roles.concat(alsoEditors);
    return { label: "Roles: " + roles.join(", "), tone: "accent", text: (mine ? "You and people" : "Its owner and people") + " with " + roleWords(roles) + " can see it." };
  }
  if (alsoEditors.length) {
    return { label: "Roles: " + alsoEditors.join(", "), tone: "accent", text: (mine ? "You and people" : "Its owner and people") + " with " + roleWords(alsoEditors) + ", who may change it, can see it." };
  }
  // An answer that does not say whose it is: something private is listed for its owner only.
  const known = typeof i.is_owner === "boolean" || o.mine !== undefined;
  if (mine || !known) return { label: "Only you", tone: "neutral", text: "Only you can see it." };
  return { label: "Only its owner", tone: "neutral", text: "Only its owner can see it." + (o.admin ? " You see it because you administer the workspace." : "") };
}

// Who can change it, as a sentence.
export function changedBy(item, opts) {
  const o = opts || {};
  const i = item || {};
  const editors = names(i.editors);
  const mine = typeof i.is_owner === "boolean" ? i.is_owner : Boolean(o.mine);
  const owner = mine ? "You" : i.owner_name || i.owner || "Its owner";
  if (!editors.length) return owner + (mine ? " can change it." : " can change it. Anyone else who may write takes ownership first.");
  return owner + " and people with " + roleWords(editors) + " can change it.";
}

// The fields a request carries for the values of the sharing form.
export function sharingBody(values) {
  const v = values || {};
  const visibility = KNOWN.includes(v.visibility) ? v.visibility : "private";
  return { visibility, shared_with_roles: visibility === "roles" ? roleList(v.shared_with_roles) : [], editors: roleList(v.editors) };
}

// What the form refuses before the server is asked.
export function sharingProblems(values) {
  const body = sharingBody(values);
  return body.visibility === "roles" && !body.shared_with_roles.length ? { shared_with_roles: "Name at least one role that may see it." } : null;
}
