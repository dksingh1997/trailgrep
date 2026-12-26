// The model behind the JSON tree and the field sidebar. Pure; no DOM.
//
// Field paths follow docs/spec/event-model.md section 2: object keys join with ".",
// arrays add no segment, a key that contains dots is treated as nested.

export function valueType(v) {
  if (v === null || v === undefined) return "null";
  if (Array.isArray(v)) return "array";
  return typeof v === "object" ? "object" : typeof v; // string | number | boolean
}

// How a leaf is shown in the tree. Strings are JSON-quoted, so quotes, backslashes and
// control characters appear as escapes and markup appears as the characters it is made
// of. The result is only ever put into a text node.
export function valueText(v) {
  const type = valueType(v);
  if (type === "null") return "null";
  if (type === "string") return JSON.stringify(v).replace(/[\u007f-\u009f\u202a-\u202e\u2066-\u2069]/g, (ch) => "\\u" + ch.charCodeAt(0).toString(16).padStart(4, "0"));
  if (type === "number" || type === "boolean") return String(v);
  return preview(v);
}

export function preview(v) {
  const type = valueType(v);
  if (type === "array") return "[" + v.length + (v.length === 1 ? " item" : " items") + "]";
  if (type === "object") {
    const n = Object.keys(v).length;
    return "{" + n + (n === 1 ? " key" : " keys") + "}";
  }
  return valueText(v);
}

const PLAIN_SEGMENT = /^[A-Za-z_@%][A-Za-z0-9_\-]*$/;

// One path segment as the query language writes it; odd names get backticks.
export function quoteSegment(key) {
  const text = String(key);
  if (PLAIN_SEGMENT.test(text)) return text;
  return "`" + text.replace(/`/g, "\\`") + "`";
}

// The field path of a child. `parentIsArray` children keep the parent's path.
export function childPath(parentPath, key, parentIsArray) {
  if (parentIsArray) return parentPath;
  const parts = String(key).split(".").filter((p) => p !== "").map(quoteSegment);
  const own = parts.join(".");
  if (!parentPath) return own;
  return own ? parentPath + "." + own : parentPath;
}

// [[key, value], ...] for an object or array, in order.
export function entries(v) {
  if (Array.isArray(v)) return v.map((item, i) => [i, item]);
  if (v && typeof v === "object") return Object.keys(v).map((key) => [key, v[key]]);
  return [];
}

// flatten(event) -> Map(path -> [leaf, ...]) exactly as the spec defines it: null, {}
// and [] produce no leaf; `_all` is left out.
export function flattenEvent(event) {
  const out = new Map();
  function walk(value, path) {
    const type = valueType(value);
    if (type === "null") return;
    if (type === "array") {
      for (const item of value) walk(item, path);
      return;
    }
    if (type === "object") {
      for (const key of Object.keys(value)) {
        if (!path && key === "_all") continue;
        walk(value[key], childPath(path, key, false));
      }
      return;
    }
    if (!path) return;
    if (!out.has(path)) out.set(path, []);
    out.get(path).push(value);
  }
  walk(event, "");
  return out;
}

// The first leaf at a path, or undefined. Used for table columns.
export function firstLeaf(event, path) {
  const leaves = flattenEvent(event).get(path);
  return leaves && leaves.length ? leaves[0] : undefined;
}

// Field counts over a set of events, for the sidebar:
//   [{field, count, distinct, top: [{value, count}]}], most common fields first.
// `count` is the number of events that have the field.
export function fieldStats(events, opts) {
  const topN = (opts && opts.top) || 5;
  const stats = new Map();
  for (const event of events) {
    for (const [path, leaves] of flattenEvent(event)) {
      let entry = stats.get(path);
      if (!entry) {
        entry = { field: path, count: 0, values: new Map() };
        stats.set(path, entry);
      }
      entry.count += 1;
      for (const leaf of new Set(leaves.map((l) => (typeof l === "string" ? l : String(l))))) {
        if (entry.values.size < 5000 || entry.values.has(leaf)) entry.values.set(leaf, (entry.values.get(leaf) || 0) + 1);
      }
    }
  }
  return Array.from(stats.values())
    .map((entry) => ({
      field: entry.field,
      count: entry.count,
      distinct: entry.values.size,
      top: Array.from(entry.values.entries())
        .sort((a, b) => b[1] - a[1] || (a[0] < b[0] ? -1 : 1))
        .slice(0, topN)
        .map(([value, count]) => ({ value, count })),
    }))
    .sort((a, b) => b.count - a.count || (a.field < b.field ? -1 : 1));
}
