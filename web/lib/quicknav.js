// What the global search box offers for a piece of text. Pure; no DOM.

// Guess the entity kind of a pasted value, or null. Kinds follow product.md section 6.
export function entityKind(text) {
  const t = String(text || "").trim();
  if (t === "" || /\s/.test(t)) return null;
  if (/^(\d{1,3}\.){3}\d{1,3}$/.test(t) && t.split(".").every((p) => Number(p) <= 255)) return "ip";
  if (/^[0-9a-f:]+$/i.test(t) && t.includes(":") && t.split(":").length >= 3) return "ip";
  if (/^(AKIA|ASIA)[A-Z0-9]{12,}$/.test(t)) return "access_key";
  if (/^[a-f0-9]{32}$/i.test(t) || /^[a-f0-9]{40}$/i.test(t) || /^[a-f0-9]{64}$/i.test(t)) return "hash";
  if (/^[^@\s]+@[^@\s]+\.[^@\s]+$/.test(t)) return "user";
  return null;
}

// Options for the global search dropdown, best first:
//   {kind: "search", label, path, query}   run the text as a query
//   {kind: "entity", label, path}          open the entity page for a pasted value
//   {kind: "page", label, path}            jump to a navigation item
//
// `allow` leaves out what the caller's role cannot open: {search: false} for a role
// without query:run, {entity: false} for one without entities:read. Default: both.
export function quickTargets(text, navItems, range, allow) {
  const t = String(text || "").trim();
  const out = [];
  if (t === "") return out;
  const may = Object.assign({ search: true, entity: true }, allow || {});
  if (may.search) {
    const query = { q: t };
    if (range && range.start) {
      query.start = range.start;
      query.end = range.end || "now";
    }
    out.push({ kind: "search", label: "Search events for " + t, path: "/search", query });
  }
  const kind = entityKind(t);
  if (kind && may.entity) {
    out.push({ kind: "entity", label: "Open " + kind.replace("_", " ") + " " + t, path: "/entities/" + kind + "/" + encodeURIComponent(t) });
  }
  const lower = t.toLowerCase();
  for (const item of navItems || []) {
    if (item.label.toLowerCase().startsWith(lower)) {
      out.push({ kind: "page", label: "Go to " + item.label, path: item.path });
    }
  }
  return out;
}
