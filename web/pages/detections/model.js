// Detections: the rule list's filters, the rule document as the form sees it, and a
// small YAML writer. Pure functions, no DOM.
//
// A rule is edited as YAML (what the server stores and what git sync reads) and as a
// form over the same document. The YAML text is what is sent ({"yaml": text}); reading
// YAML is left to the server: POST /v1/rules/validate returns the parsed document.

export const RULE_STATUSES = Object.freeze(["active", "staging", "paused"]);
export const RULE_SEVERITIES = Object.freeze(["critical", "high", "medium", "low", "info"]);
export const RULE_TYPES = Object.freeze(["event", "threshold", "correlation", "new_value"]);
// The server's name of a rule type, as words. `new_value` is a first-seen rule
// (docs/site/detections/first-seen-rules.md).
export const RULE_TYPE_LABELS = Object.freeze({ event: "Event", threshold: "Threshold", correlation: "Correlation", new_value: "First seen" });

export function ruleTypeLabel(type) {
  return RULE_TYPE_LABELS[type] || (type ? String(type)[0].toUpperCase() + String(type).slice(1).replace(/_/g, " ") : "");
}

// A first-seen rule: `type: new_value`, or `fields` with no type (the server reads both).
export function isFirstSeen(doc) {
  const d = doc || {};
  return d.type === "new_value" || (!d.type && Array.isArray(d.fields) && d.fields.length > 0);
}
export const TABS = Object.freeze(["rules", "packs", "coverage", "backtest", "import"]);
export const PAGE_SIZE = 100;

export function tabOf(query) {
  const tab = String((query && query.tab) || "rules");
  return TABS.includes(tab) ? tab : "rules";
}

function pick(value, allowed) {
  const text = String(value || "").trim().toLowerCase();
  return allowed.includes(text) ? text : "";
}

export function rulesFilters(query) {
  const q = query || {};
  return { status: pick(q.status, RULE_STATUSES), severity: pick(q.severity, RULE_SEVERITIES), type: pick(q.type, RULE_TYPES), tag: String(q.tag || "").trim(), q: String(q.q || "").trim() };
}

export function rulesParams(filters, cursor) {
  const out = { limit: PAGE_SIZE };
  for (const key of ["status", "severity", "type", "tag", "q"]) if (filters[key]) out[key] = filters[key];
  if (cursor) out.cursor = cursor;
  return out;
}

// How a rule is doing, in a word and a sentence: failing, quiet, or running.
export function ruleHealth(rule) {
  if (rule.errors_24h > 0 || rule.last_error) {
    return { status: "error", word: "Failing", text: (rule.errors_24h || 1) + (rule.errors_24h === 1 ? " error" : " errors") + " in 24 hours" + (rule.last_error ? ": " + rule.last_error : "") };
  }
  if (rule.status === "paused") return { status: "paused", word: "Paused", text: "The rule is not evaluated while it is paused." };
  if (!rule.last_run_at) return { status: "unknown", word: "Not run yet", text: "The rule has not been evaluated yet." };
  return { status: "ok", word: "Running", text: "Last evaluated without errors." };
}

// --- YAML ----------------------------------------------------------------------

const PLAIN = /^[A-Za-z_][A-Za-z0-9_./@-]*( [A-Za-z0-9_./@-]+)*$/;
const RESERVED = /^(true|false|yes|no|on|off|null|y|n|~)$/i;
const NUMBERISH = /^[-+.]?\d/;

function scalar(value) {
  if (value === null || value === undefined) return "null";
  if (typeof value === "number" || typeof value === "boolean") return String(value);
  const text = String(value);
  if (/^\d+[smhdw]$/.test(text)) return text;
  if (text !== "" && PLAIN.test(text) && !RESERVED.test(text) && !NUMBERISH.test(text)) return text;
  return JSON.stringify(text);
}

// A multi-line string as a literal block when that is exact; otherwise null.
function block(text, indent) {
  if (!text.includes("\n") || /[^\x20-\x7e\n\u00a0-\uffff]/.test(text) || /^[ \n]/.test(text) || /\n\n$/.test(text)) return null;
  const lines = text.endsWith("\n") ? text.slice(0, -1).split("\n") : text.split("\n");
  if (lines.some((line) => / $/.test(line))) return null;
  const pad = " ".repeat(indent);
  return (text.endsWith("\n") ? "|" : "|-") + "\n" + lines.map((line) => (line === "" ? "" : pad + line)).join("\n");
}

function key(name) {
  return /^[A-Za-z_][\w.-]*$/.test(name) && !RESERVED.test(name) ? name : JSON.stringify(String(name));
}

function isMap(value) {
  return value !== null && typeof value === "object" && !Array.isArray(value);
}

function emit(value, indent) {
  const pad = " ".repeat(indent);
  if (Array.isArray(value)) {
    return value
      .map((item) => {
        if (isMap(item) && Object.keys(item).length) return pad + "- " + emit(item, indent + 2).slice(indent + 2);
        if (Array.isArray(item) && item.length) return pad + "-\n" + emit(item, indent + 2);
        return pad + "- " + inline(item, indent + 2);
      })
      .join("\n");
  }
  return Object.keys(value)
    .filter((name) => value[name] !== undefined)
    .map((name) => {
      const item = value[name];
      if ((isMap(item) && Object.keys(item).length) || (Array.isArray(item) && item.length)) return pad + key(name) + ":\n" + emit(item, indent + (Array.isArray(item) ? 0 : 2));
      return pad + key(name) + ": " + inline(item, indent + 2);
    })
    .join("\n");
}

function inline(value, indent) {
  if (Array.isArray(value)) return "[]";
  if (isMap(value)) return "{}";
  if (typeof value === "string") return block(value, indent) || scalar(value);
  return scalar(value);
}

// The document as YAML text. Key order is kept, so a rule reads top to bottom.
export function toYaml(doc) {
  if (!isMap(doc) || Object.keys(doc).length === 0) return "{}\n";
  return emit(doc, 0) + "\n";
}

// --- The rule document and its form ---------------------------------------------

const ORDER = ["id", "name", "description", "severity", "status", "type", "query", "fields", "scope", "baseline", "learning", "window", "every", "group_by", "dedup", "tags", "sinks", "alert", "references", "author", "license", "tests"];
// What a first-seen rule gets when the form turns a rule into one: the server's defaults.
export const FIRST_SEEN_DEFAULTS = Object.freeze({ baseline: "30d", learning: "7d" });

function ordered(doc) {
  const out = {};
  for (const name of ORDER) if (doc[name] !== undefined) out[name] = doc[name];
  for (const name of Object.keys(doc)) if (!(name in out)) out[name] = doc[name];
  return out;
}

function slug(text) {
  return String(text || "").toLowerCase().replace(/[^a-z0-9]+/g, "-").replace(/^-+|-+$/g, "");
}

// A rule to start from. New rules begin in staging: they record what they would have
// raised without alerting anyone.
export function newRuleDoc(seed) {
  const o = seed || {};
  return ordered({
    id: o.id || "",
    name: o.name || "",
    description: "",
    severity: "medium",
    status: "staging",
    query: o.query || "",
    window: "5m",
    every: "1m",
    group_by: [],
    dedup: "1h",
    tags: [],
    alert: { title: "" },
    tests: [],
  });
}

function csv(list) {
  return (Array.isArray(list) ? list : []).join(", ");
}

function fromCsv(text) {
  return String(text || "").split(",").map((part) => part.trim()).filter(Boolean);
}

// What the form shows for a document.
export function formValues(doc) {
  const d = doc || {};
  const alert = isMap(d.alert) ? d.alert : {};
  return {
    id: d.id || "",
    name: d.name || "",
    description: String(d.description || "").replace(/\n$/, ""),
    severity: d.severity || "medium",
    query: String(d.query || "").replace(/\n$/, ""),
    window: d.window || "",
    every: d.every || "",
    group_by: csv(d.group_by),
    dedup: d.dedup || "",
    tags: csv(d.tags),
    kind: isFirstSeen(d) ? "new_value" : "query",
    fields: csv(d.fields),
    scope: csv(d.scope),
    baseline: d.baseline || "",
    learning: d.learning || "",
    alert_title: alert.title || "",
    alert_runbook: alert.runbook || "",
  };
}

// The document after the form's values are put into it. Everything the form does not
// show (tests, sinks, alert fields, references) is kept as it was.
export function applyForm(doc, values) {
  const out = Object.assign({}, doc || {});
  const set = (name, value) => {
    if (value === "" && !(name in out)) return;
    out[name] = value;
  };
  set("id", String(values.id || "").trim());
  set("name", String(values.name || "").trim());
  set("description", String(values.description || ""));
  set("severity", values.severity);
  set("query", String(values.query || ""));
  set("window", String(values.window || "").trim());
  set("every", String(values.every || "").trim());
  if (values.kind === "new_value") {
    // A first-seen rule: what must be new, for whom, and how long it is remembered.
    // The server groups by `scope` then `fields` itself, so no `group_by` is written.
    out.type = "new_value";
    out.fields = fromCsv(values.fields);
    const scope = fromCsv(values.scope);
    if (scope.length) out.scope = scope;
    else delete out.scope;
    out.baseline = String(values.baseline || "").trim() || FIRST_SEEN_DEFAULTS.baseline;
    out.learning = String(values.learning || "").trim() || FIRST_SEEN_DEFAULTS.learning;
    delete out.group_by;
  } else {
    if (out.type === "new_value") delete out.type;
    for (const name of ["fields", "scope", "baseline", "learning"]) delete out[name];
    out.group_by = fromCsv(values.group_by);
  }
  set("dedup", String(values.dedup || "").trim());
  out.tags = fromCsv(values.tags);
  const alert = Object.assign({}, isMap(out.alert) ? out.alert : {});
  if (String(values.alert_title || "").trim() || "title" in alert) alert.title = String(values.alert_title || "").trim();
  if (String(values.alert_runbook || "").trim()) alert.runbook = String(values.alert_runbook).trim();
  else delete alert.runbook;
  if (Object.keys(alert).length) out.alert = alert;
  else delete out.alert;
  return ordered(out);
}

export function suggestId(name) {
  const text = slug(name);
  return text ? "custom." + text : "";
}

const FORM_FIELDS = { id: "id", name: "name", description: "description", severity: "severity", query: "query", window: "window", every: "every", group_by: "group_by", dedup: "dedup", tags: "tags", type: "kind", fields: "fields", scope: "scope", baseline: "baseline", learning: "learning", "alert.title": "alert_title", "alert.runbook": "alert_runbook", alert: "alert_title" };

// Validation errors of the server ([{field, message, position}]) sorted into the form's
// fields and the rest.
export function sortErrors(errors) {
  const byField = {};
  const other = [];
  for (const err of errors || []) {
    const name = err.field === null || err.field === undefined ? "" : String(err.field);
    const field = FORM_FIELDS[name] || FORM_FIELDS[name.split(".")[0]];
    if (field && !byField[field]) byField[field] = err;
    else other.push(err);
  }
  return { byField, other };
}

// The server words a problem to be read after the field's name ("query: is required").
// Beside the field no name stands in front of it, so a message that opens with a verb
// gets "This" as its subject. Any other message is a sentence already and is left alone.
const VERB_FIRST = /^(is|are|must|may|needs|names|does|cannot|belongs|has)\b/;
export function besideField(message) {
  const text = message === null || message === undefined ? "" : String(message).trim();
  return VERB_FIRST.test(text) ? "This " + text : text;
}

// The YAML with its top-level status line changed (pause, resume).
export function withStatus(yaml, status) {
  const text = String(yaml || "");
  if (/^status:.*$/m.test(text)) return text.replace(/^status:.*$/m, "status: " + status);
  return text.replace(/\n*$/, "\n") + "status: " + status + "\n";
}
