// Which built-in dashboards fit the sources this workspace has connected.
//
// The list of built-ins carries tags, not source types, so the match is by words: a
// built-in fits when the tag that names its subject (the last one: "cloudtrail" of
// ["aws", "cloudtrail"], "dns" of ["network", "dns"]) is a word of a connected source:
// a part of its type, a word of its name, or its category. A `source_types` list, if
// the server sends one, is used instead. Built-ins about the product itself (alerts,
// usage, the audit log, the overview) fit every workspace.

const GENERAL = ["overview", "detections", "usage", "audit"];

// Lower-case words that describe the connected sources.
export function sourceWords(connections, catalogue) {
  const words = new Set();
  const types = new Set();
  const byType = new Map((catalogue || []).map((source) => [source.type || source.id, source]));
  for (const connection of connections || []) {
    const type = String(connection.source_type || "").toLowerCase();
    if (!type) continue;
    types.add(type);
    for (const part of type.split(/[:._-]+/)) if (part) words.add(part);
    const entry = byType.get(connection.source_type) || {};
    for (const text of [connection.source_name, entry.name, entry.category, connection.category]) {
      for (const word of String(text || "").toLowerCase().split(/[^a-z0-9]+/)) if (word.length > 1) words.add(word);
    }
  }
  return { words, types };
}

// "source" when a connected source feeds it, "general" when it needs none, else null.
export function fitOf(item, found) {
  const tags = (item.tags || []).map((tag) => String(tag).toLowerCase());
  if (Array.isArray(item.source_types) && item.source_types.length) {
    return item.source_types.some((type) => found.types.has(String(type).toLowerCase())) ? "source" : null;
  }
  if (tags.some((tag) => GENERAL.includes(tag))) return "general";
  const subject = tags[tags.length - 1];
  return subject && found.words.has(subject) ? "source" : null;
}

// Built-ins in the order to show them: those a connected source feeds, then the general
// ones, then the rest; each keeps the server's order within its group. Adds `fit`.
export function orderBuiltins(items, found) {
  const rank = { source: 0, general: 1 };
  return (items || [])
    .map((item, index) => ({ item: Object.assign({}, item, { fit: found ? fitOf(item, found) : null }), index }))
    .sort((a, b) => (rank[a.item.fit] === undefined ? 2 : rank[a.item.fit]) - (rank[b.item.fit] === undefined ? 2 : rank[b.item.fit]) || a.index - b.index)
    .map((entry) => entry.item);
}

// What "Install all for my sources" installs: every fitting built-in not installed yet.
export function toInstall(items) {
  return (items || []).filter((item) => item.fit && !(item.installed || []).length);
}
