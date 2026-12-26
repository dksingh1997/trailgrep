// Roles without the DOM: the permission matrix (resources down, actions across), the
// data scope as text and back, and what a role can and cannot see in plain words.
// Built on GET /v1/permissions and the role objects of GET /v1/roles.

const RESOURCE_LABELS = {
  query: "Search",
  indexes: "Indexes",
  alerts: "Alerts",
  cases: "Cases",
  entities: "Entities",
  rules: "Detection rules",
  connections: "Connections",
  sinks: "Alert destinations",
  lookups: "Lookup tables",
  dashboards: "Dashboards",
  users: "Users and roles",
  keys: "API keys",
  settings: "Settings",
  audit: "Audit log",
  usage: "Usage and cost",
  health: "Health",
  agents: "AI analyst and MCP",
  ingest: "Ingest",
};

const ACTION_ORDER = ["read", "run", "use", "write", "manage", "promote"];
const ACTION_LABELS = { read: "Read", run: "Run", use: "Use", write: "Write", manage: "Manage", promote: "Promote" };

export function resourceLabel(resource) {
  return RESOURCE_LABELS[resource] || resource.charAt(0).toUpperCase() + resource.slice(1);
}

export function actionLabel(action) {
  return ACTION_LABELS[action] || action.charAt(0).toUpperCase() + action.slice(1);
}

// {actions: ["read", "write", ...], rows: [{resource, label, cells: {action: {name, description}}}]}
export function matrix(catalog) {
  const rows = [];
  const actions = new Set();
  for (const item of catalog || []) {
    let row = rows.find((r) => r.resource === item.resource);
    if (!row) {
      row = { resource: item.resource, label: resourceLabel(item.resource), cells: {} };
      rows.push(row);
    }
    row.cells[item.action] = { name: item.name, description: item.description };
    actions.add(item.action);
  }
  const ordered = ACTION_ORDER.filter((a) => actions.has(a)).concat(Array.from(actions).filter((a) => !ACTION_ORDER.includes(a)).sort());
  return { actions: ordered, rows };
}

// Does a list of grants (which may hold "*", "rules:*" or "*:read") give `name`?
export function grants(held, name) {
  const [resource, action] = String(name).split(":");
  return (held || []).some((g) => g === "*" || g === name || g === resource + ":*" || g === "*:" + action);
}

// The names of the catalog a role holds, wildcards expanded.
export function expand(held, catalog) {
  return (catalog || []).map((item) => item.name).filter((name) => grants(held, name));
}

export function listFromText(text) {
  return String(text || "").split(/[\n,]/).map((part) => part.trim()).filter(Boolean);
}

export function scopeOf(role) {
  const scope = (role && role.data_scope) || {};
  return {
    indexes: scope.indexes || (role && role.indexes) || ["*"],
    restriction_filter: scope.restriction_filter !== undefined ? scope.restriction_filter : (role && role.restriction_filter) || null,
    masked_fields: scope.masked_fields || (role && role.masked_fields) || [],
  };
}

function joined(items) {
  if (items.length <= 1) return items.join("");
  return items.slice(0, -1).join(", ") + " and " + items[items.length - 1];
}

const WRITE_ACTIONS = ["write", "manage", "promote"];

// What a role can and cannot do and see, as sentences an administrator can read aloud.
//   describeRole({permissions, data_scope}, catalog) -> {can: [..], cannot: [..], sees: [..]}
export function describeRole(role, catalog) {
  const held = expand((role && role.permissions) || [], catalog);
  const scope = scopeOf(role);
  const table = matrix(catalog);
  const can = [];
  const cannot = [];
  for (const row of table.rows) {
    const have = Object.keys(row.cells).filter((action) => held.includes(row.cells[action].name));
    const miss = Object.keys(row.cells).filter((action) => !held.includes(row.cells[action].name));
    const words = (list) => joined(ACTION_ORDER.filter((a) => list.includes(a)).concat(list.filter((a) => !ACTION_ORDER.includes(a))).map((a) => actionLabel(a).toLowerCase()));
    if (have.length) can.push(row.label + ": " + words(have));
    if (miss.length) cannot.push(row.label + ": " + words(miss));
  }
  const sees = [];
  const searches = held.includes("query:run");
  const everything = scope.indexes.includes("*");
  if (!searches) {
    sees.push("Cannot search events at all, because it lacks Search: run.");
  } else {
    sees.push(everything ? "Sees events in every index." : scope.indexes.length ? "Sees events only in the indexes matching " + joined(scope.indexes) + ". Every other index is invisible to it." : "Sees no index: no index pattern is given, so every search comes back empty.");
    sees.push(scope.restriction_filter ? "In those indexes it sees only the events that match " + scope.restriction_filter + ". This filter is added to every search, alert and dashboard, and cannot be removed by the user." : "No restriction filter: it sees every event in those indexes.");
    sees.push(scope.masked_fields.length ? "The values of " + joined(scope.masked_fields) + " are hidden: shown as masked, and not searchable." : "No field is masked.");
  }
  const writes = held.filter((name) => WRITE_ACTIONS.includes(name.split(":")[1]));
  return { can, cannot, sees, readOnly: writes.length === 0, admin: (role && role.permissions ? role.permissions : []).includes("*") };
}

// One line for a list: "Read-only. Sees indexes aws-* with a filter; 2 fields masked."
export function roleSummary(role, catalog) {
  const d = describeRole(role, catalog);
  const scope = scopeOf(role);
  const parts = [];
  if (d.admin) parts.push("Everything");
  else parts.push(d.readOnly ? "Read-only" : "Can change " + joined(matrix(catalog).rows.filter((row) => Object.keys(row.cells).some((a) => WRITE_ACTIONS.includes(a) && expand(role.permissions, catalog).includes(row.cells[a].name))).map((row) => row.label.toLowerCase())));
  const searches = expand((role && role.permissions) || [], catalog).includes("query:run");
  parts.push(!searches ? "cannot search events" : scope.indexes.includes("*") ? "all indexes" : scope.indexes.length ? "indexes " + scope.indexes.join(", ") : "no index");
  if (scope.restriction_filter) parts.push("with a restriction filter");
  if (scope.masked_fields.length) parts.push(scope.masked_fields.length + " masked " + (scope.masked_fields.length === 1 ? "field" : "fields"));
  return parts.join("; ");
}

// The body of POST /v1/roles and PUT /v1/roles/{id}.
export function roleBody(values) {
  const indexes = listFromText(values.indexes);
  return {
    name: String(values.name || "").trim(),
    description: String(values.description || "").trim(),
    permissions: values.permissions.slice(),
    data_scope: {
      indexes, // as typed: an empty list means the role sees no index, never every index
      restriction_filter: String(values.restriction_filter || "").trim() || null,
      masked_fields: listFromText(values.masked_fields),
    },
  };
}
