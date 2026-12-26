// Connections logic with no DOM: the catalog's search and grouping, the steps of the
// setup flow, the draft a flow builds and the request body it becomes, index profiles
// and their price, and the small readers every connections page shares.
//
// Built on what the server answers (src/trailgrep/connections, routes connections.py and
// collect.py); tests/web/payloads/connections holds captured answers.

// How a source connects. `label` is the badge on a card; `long` is the sentence in the
// Choose step. The server names the methods s3, pull, push and stream.
export const METHODS = Object.freeze({
  s3: { label: "Bucket", long: "Trailgrep reads log files from a bucket", noun: "bucket" },
  pull: { label: "API pull", long: "Trailgrep calls the vendor's API about once a minute", noun: "API" },
  push: { label: "HTTP push", long: "The sender posts events to an endpoint Trailgrep gives you", noun: "endpoint" },
  stream: { label: "Stream", long: "Trailgrep reads a Kinesis stream or Kafka topics", noun: "stream" },
});

export function methodLabel(method) {
  return METHODS[method] ? METHODS[method].label : String(method || "");
}

// Catalog groups, in the order of docs/spec/product.md section 5.1.
export const CATEGORIES = Object.freeze([
  { id: "cloud", label: "Cloud" },
  { id: "identity", label: "Identity" },
  { id: "code", label: "Code" },
  { id: "endpoint", label: "Endpoint" },
  { id: "network", label: "Network" },
  { id: "saas", label: "SaaS" },
  { id: "custom", label: "Custom" },
]);

export function categoryLabel(id) {
  const found = CATEGORIES.find((c) => c.id === id);
  return found ? found.label : id ? id.charAt(0).toUpperCase() + id.slice(1) : "Other";
}

// The method ids of a source, whichever of the server's three spellings it carries.
export function sourceMethods(source) {
  if (!source) return [];
  if (Array.isArray(source.methods) && source.methods.length) return source.methods.map((m) => (typeof m === "string" ? m : m.method)).filter(Boolean);
  return (source.kinds || source.connection || []).slice();
}

// What the Choose and Access steps show for one way of connecting, or null.
export function methodDetail(source, method) {
  const list = source && Array.isArray(source.methods) ? source.methods : [];
  return list.find((m) => m && typeof m === "object" && m.method === method) || null;
}

// The method a flow starts with: the first one that can be used today.
export function defaultMethod(source) {
  const ids = sourceMethods(source);
  const usable = ids.filter((id) => {
    const detail = methodDetail(source, id);
    return !detail || detail.available !== false;
  });
  return usable[0] || ids[0] || null;
}

// Search matches name, vendor, category and id; every word must match somewhere.
export function searchSources(items, text) {
  const words = String(text || "").toLowerCase().split(/\s+/).filter(Boolean);
  if (!words.length) return (items || []).slice();
  return (items || []).filter((item) => {
    const hay = [item.name, item.vendor, item.category, categoryLabel(item.category), item.id].concat(sourceMethods(item).map(methodLabel)).join(" ").toLowerCase();
    return words.every((word) => hay.includes(word));
  });
}

// [{id, label, items}] in catalog order; empty groups are left out. With a method
// filter only the sources that connect that way stay.
export function groupSources(items, method) {
  const kept = method ? (items || []).filter((item) => sourceMethods(item).includes(method)) : items || [];
  const known = CATEGORIES.map((c) => c.id);
  const extra = Array.from(new Set(kept.map((item) => item.category).filter((id) => !known.includes(id))));
  return known
    .concat(extra)
    .map((id) => ({ id, label: categoryLabel(id), items: kept.filter((item) => item.category === id) }))
    .filter((group) => group.items.length);
}

// The connections of a source type, as the catalog sends them: [{id, name, state, status}].
export function sourceConnections(source) {
  if (source && Array.isArray(source.connections)) return source.connections;
  return source && source.connection_id ? [{ id: source.connection_id, name: source.name, status: source.status }] : [];
}

// --- the setup flow ---------------------------------------------------------------

const STEP_LABELS = {
  choose: "Choose source",
  access: "Give access",
  discover: "Discover",
  preview: "Preview",
  index: "Index and profile",
  backfill: "Backfill",
  review: "Review and create",
};

// A bucket is looked into and can be backfilled; the other methods have nothing to
// discover and no history to read. A push source is done in four steps: what was a
// preview of pasted samples is a part of "How will you send it?", and the real first
// event is shown as soon as the connection exists.
export function stepsFor(method) {
  const ids = method === "s3" ? ["choose", "access", "discover", "preview", "index", "backfill", "review"] : method === "push" ? ["choose", "access", "index", "review"] : ["choose", "access", "preview", "index", "review"];
  return ids.map((id) => ({ id, label: id === "access" && method === "push" ? "How will you send it?" : STEP_LABELS[id] }));
}

export function stepIndex(method, id) {
  return stepsFor(method).findIndex((step) => step.id === id);
}

export function nextStep(method, id) {
  const steps = stepsFor(method);
  const at = steps.findIndex((step) => step.id === id);
  return at >= 0 && at < steps.length - 1 ? steps[at + 1].id : null;
}

export function previousStep(method, id) {
  const steps = stepsFor(method);
  const at = steps.findIndex((step) => step.id === id);
  return at > 0 ? steps[at - 1].id : null;
}

export const ACCOUNT_FIELDS = Object.freeze(["bucket", "region", "role_arn", "external_id", "queue_url"]);

// The kinds of storage a bucket connection reads (store validator `_storage_account`):
// what each calls its place, the fields of its account and which of them are secrets.
export const STORAGE = Object.freeze({
  s3: { label: "Amazon S3", place: "bucket", fields: ACCOUNT_FIELDS, secrets: [] },
  gcs: { label: "Google Cloud Storage", place: "bucket", fields: ["bucket", "access_key_id", "secret_access_key", "endpoint"], secrets: ["secret_access_key"] },
  azure: { label: "Azure Blob Storage", place: "container", fields: ["account", "container", "sas_token", "account_key", "endpoint"], secrets: ["sas_token", "account_key"] },
});
export const ACCOUNT_SECRETS = Object.freeze(["secret_access_key", "session_token", "sas_token", "account_key"]);

export function storageType(draft) {
  const type = draft && draft.storage_type;
  return STORAGE[type] ? type : "s3";
}

export function storageInfo(type) {
  return STORAGE[type] || STORAGE.s3;
}

// The `storage_account` of a draft, as the server takes it for its type. Amazon S3 is
// sent without a type, as before; an Azure account signs in with one secret only.
export function accountBody(draft) {
  const type = storageType(draft);
  const account = type === "s3" ? {} : { type };
  for (const field of STORAGE[type].fields) {
    if (type === "azure" && (field === "sas_token" || field === "account_key") && field !== (draft.azure_secret || "sas_token")) continue;
    const value = draft.account[field];
    if (value !== undefined && value !== null && String(value).trim() !== "") account[field] = String(value).trim();
  }
  return account;
}

// A linked storage account in a list: its name and where it is.
export function accountLabel(account) {
  const a = account || {};
  const where = a.type === "azure" ? [a.account, a.container].filter(Boolean).join("/") : a.type === "local" ? a.path : a.bucket;
  return a.name && a.name !== where ? a.name + " (" + (where || a.type || "") + ")" : where || a.name || a.id || "";
}

// A new, empty draft for a source type.
export function newDraft(source, method) {
  return {
    source_type: source ? source.id : null,
    method: method || defaultMethod(source),
    name: "",
    account_mode: "new", // "existing" uses storage_account_id
    storage_account_id: "",
    storage_type: "", // "s3", "gcs" or "azure"; empty takes the source's usual one
    azure_secret: "sas_token", // or "account_key"
    credential_expires_at: "", // RFC 3339, for a credential that does not say itself
    account: { bucket: "", region: "", role_arn: "", external_id: "", queue_url: "", account_id: "", link_prefix: "", access_key_id: "", secret_access_key: "", account: "", container: "", sas_token: "", account_key: "", endpoint: "", project: "", resource_group: "" },
    prefix: "",
    key_regex: "", // set when a preview proposes one
    sender: { tool: "", door: "" }, // push: the tool chosen in "How will you send it?"
    listener: { wanted: false, protocol: "udp", port: "5514", host: "", allow: "", cert: "", key: "" },
    config: {},
    samples: "",
    format: "",
    compression: "",
    index: source ? source.default_index || "" : "",
    index_mode: "new", // "existing" writes into an index that is already there
    profile: "full",
    retention_days: 90,
    backfill: false,
    backfill_since: "", // RFC 3339; empty reads everything under the prefix
  };
}

function clean(object) {
  const out = {};
  for (const key of Object.keys(object || {})) {
    const value = object[key];
    if (value === null || value === undefined || value === "") continue;
    out[key] = typeof value === "string" ? value.trim() : value;
  }
  return out;
}

// Pasted sample events: JSON objects where a line parses as one, text lines otherwise.
export function parseSamples(text) {
  const lines = String(text || "").split(/\r?\n/).map((line) => line.trim()).filter(Boolean);
  return lines.map((line) => {
    if (line.charAt(0) !== "{") return line;
    try {
      const value = JSON.parse(line);
      return value && typeof value === "object" && !Array.isArray(value) ? value : line;
    } catch (err) {
      return line;
    }
  });
}

// The body test, discover, preview, estimate and create all take (drafts.py): the page
// sends what it has at each step. `forCreate` adds the name, the retention and the
// backfill choice.
export function draftBody(draft, forCreate) {
  const body = { source_type: draft.source_type, method: draft.method };
  if (draft.method === "s3") {
    if (draft.account_mode === "existing" && draft.storage_account_id) {
      body.storage_account_id = draft.storage_account_id;
    } else {
      body.storage_account = accountBody(draft);
      if (storageType(draft) === "azure" && draft.credential_expires_at) body.credential_expires_at = draft.credential_expires_at;
    }
    body.prefix = (draft.prefix || "").trim();
    if (draft.format) body.format = draft.format;
    if (draft.compression) body.compression = draft.compression;
    if (draft.key_regex) body.key_regex = draft.key_regex;
  } else if (draft.method === "pull" || draft.method === "stream") {
    body.config = clean(draft.config);
  }
  const samples = parseSamples(draft.samples);
  if (samples.length && draft.method !== "s3") body.samples = samples;
  if (draft.index) body.index = draft.index.trim();
  if (forCreate) {
    body.name = (draft.name || "").trim();
    // An index that exists keeps its own retention; only a new one takes this.
    if (draft.index_mode !== "existing" && draft.retention_days) body.retention_days = Number(draft.retention_days);
    if (draft.method === "s3" && draft.backfill) {
      // The server takes true (everything under the prefix) or a window of object dates.
      body.backfill = draft.backfill_since ? { since: draft.backfill_since } : true;
    }
  }
  return body;
}

// A draft without its secrets, for sessionStorage: a reload keeps what was typed, and
// a token or secret never rests in the browser.
export function persistableDraft(draft, secretNames) {
  const hidden = new Set(secretNames || []);
  const config = {};
  for (const key of Object.keys(draft.config || {})) if (!hidden.has(key) && !/secret|token|password|key/i.test(key)) config[key] = draft.config[key];
  // The keys a storage account signs in with are secrets too.
  const account = Object.assign({}, draft.account);
  for (const key of ACCOUNT_SECRETS) if (key in account) account[key] = "";
  return Object.assign({}, draft, { config, account });
}

// --- index profiles (docs/spec/event-model.md section 7) ---------------------------

export const PROFILES = Object.freeze([
  {
    id: "full",
    label: "Full",
    size: "About 51 to 59% of the raw JSON",
    gives: "Every field is indexed word by word, so any search, count and group-by is answered by the engine alone.",
    gives_up: "Nothing. It is the largest index, so it takes the most room in the bucket.",
    use: "Sources people search by hand every day: identity and cloud audit logs.",
  },
  {
    id: "lean",
    label: "Lean",
    size: "About 30% of the raw JSON",
    gives: "Exact values, comparisons, counts and group-bys stay fast. Free-text search across the whole event stays fast.",
    gives_up: "Words inside one field (field:word) and wildcards inside a value are checked row by row, so counts over them can stop at the scan limit and say partial.",
    use: "High-volume sources searched by exact value: flow logs, DNS, proxy, load balancer.",
  },
  {
    id: "compact",
    label: "Compact",
    size: "About 22% of the raw JSON",
    gives: "Exact values, comparisons, counts and group-bys stay fast. Single words across the whole event stay fast.",
    gives_up: "Everything lean gives up, and phrases or values of several words (such as an IP address typed without a field) are also checked row by row.",
    use: "Long retention kept mostly for compliance and rare look-ups.",
  },
  {
    id: "slim",
    label: "Slim",
    size: "The smallest index, about 14% smaller than compact",
    gives: "Exact values, comparisons, counts and group-bys on the normalized fields (ecs.*) stay fast, because only those fields keep a value column. Single words across the whole event stay fast.",
    gives_up: "Everything compact gives up, and searches and group-bys on any other field are finished by Trailgrep: it checks or reads the rows, so counts and group-bys over them can stop at the scan limit and say partial.",
    use: "Very large sources that are searched and counted through their normalized fields.",
  },
]);

export function profileInfo(id) {
  return PROFILES.find((p) => p.id === id) || PROFILES[0];
}

export const RETENTION_CHOICES = Object.freeze([
  { value: 30, label: "30 days" },
  { value: 90, label: "90 days" },
  { value: 365, label: "1 year" },
  { value: 730, label: "2 years" },
]);

// The price tier of a retention period, as the server names it (sysindex/usage.py):
// 30d, 90d, 1y, then whole years.
export function retentionTier(days) {
  const n = Number(days);
  if (!Number.isFinite(n) || n <= 0) return null;
  if (n <= 30) return "30d";
  if (n <= 90) return "90d";
  return Math.ceil(n / 365) + "y";
}

export function retentionLabel(days) {
  if (days === null || days === undefined || days === "") return "Kept for ever";
  const n = Number(days);
  const found = RETENTION_CHOICES.find((c) => c.value === n);
  if (found) return found.label;
  return n % 365 === 0 ? n / 365 + " years" : n + " days";
}

function tierOfEntry(entry) {
  const raw = entry.retention !== undefined ? entry.retention : entry.retention_days;
  if (typeof raw === "number") return retentionTier(raw);
  const text = String(raw || "").trim().toLowerCase();
  if (/^\d+$/.test(text)) return retentionTier(Number(text));
  if (/^\d+d$/.test(text)) return retentionTier(Number(text.slice(0, -1)));
  return text || null;
}

// The rate per GB for a profile and a retention period from the `pricing` setting
// (`{currency, rates: [{profile, retention, rate_per_gb}]}` or `{profile: {tier: rate}}`).
// Null when the table has no such rate, or there is no table.
export function rateFor(pricing, profile, days) {
  const tier = retentionTier(days);
  if (!pricing || !tier) return null;
  const table = pricing.rates !== undefined ? pricing.rates : pricing;
  if (Array.isArray(table)) {
    const entry = table.find((item) => item && item.profile === profile && tierOfEntry(item) === tier);
    const rate = entry ? Number(entry.rate_per_gb !== undefined ? entry.rate_per_gb : entry.rate) : NaN;
    return Number.isFinite(rate) ? rate : null;
  }
  if (table && typeof table === "object" && table[profile] && typeof table[profile] === "object") {
    for (const key of Object.keys(table[profile])) {
      if (tierOfEntry({ retention: key }) === tier) {
        const rate = Number(table[profile][key]);
        return Number.isFinite(rate) ? rate : null;
      }
    }
  }
  return null;
}

export function currencyOf(pricing) {
  return (pricing && pricing.currency) || "USD";
}

// --- readers shared by the pages ----------------------------------------------------

// The server sends an error's extra fields flat (`{"error": {"code", "message",
// "field", "checks"}}`); an older client kept them under `details`. Read either.
export function errorExtra(err, name) {
  if (!err) return undefined;
  if (err[name] !== undefined && err[name] !== null) return err[name];
  const details = err.details;
  return details && details[name] !== undefined && details[name] !== null ? details[name] : undefined;
}

export function errorField(err) {
  const field = errorExtra(err, "field");
  return typeof field === "string" && field ? field : null;
}

// "storage_account.role_arn" and "config.api_token" name the control "role_arn".
export function fieldLeaf(field) {
  const text = String(field || "");
  return text.includes(".") ? text.slice(text.lastIndexOf(".") + 1) : text;
}

export function connectionStatus(connection) {
  if (!connection) return "unknown";
  if (connection.state === "paused") return "paused";
  return connection.status || (connection.health && connection.health.status) || "unknown";
}

// Status words the status dot does not know yet.
export const STATUS_LABELS = Object.freeze({ waiting: "Waiting for the first event", healthy: "Healthy", warning: "Warning", delayed: "Delayed", quiet: "Quiet", failing: "Failing", paused: "Paused" });

// The last `hours` hourly rows of a health answer as chart points and table rows.
export function hourlySeries(hourly, hours) {
  const rows = (hourly || []).slice(-(hours || 168));
  return {
    events: rows.map((row) => [Date.parse(row.hour || row.t), Number(row.events) || 0]),
    bytes: rows.map((row) => [Date.parse(row.hour || row.t), Number(row.bytes) || 0]),
    errors: rows.map((row) => [Date.parse(row.hour || row.t), (Number(row.api_errors) || 0) + (Number(row.bad_records) || 0)]),
    rows,
  };
}

// The word for a count, without the number: noun(1, "file", "files") is "file".
export function noun(n, one, many) {
  return Number(n) === 1 ? one : many || one + "s";
}

// Seconds as "42s", "3m", "1h 2m", "2d 3h".
export function formatSeconds(seconds) {
  if (seconds === null || seconds === undefined || !Number.isFinite(Number(seconds))) return "\u2013";
  const s = Math.round(Number(seconds));
  if (s < 60) return s + "s";
  if (s < 3600) return Math.floor(s / 60) + "m" + (s % 60 && s < 600 ? " " + (s % 60) + "s" : "");
  if (s < 86400) return Math.floor(s / 3600) + "h" + (Math.floor((s % 3600) / 60) ? " " + Math.floor((s % 3600) / 60) + "m" : "");
  return Math.floor(s / 86400) + "d" + (Math.floor((s % 86400) / 3600) ? " " + Math.floor((s % 86400) / 3600) + "h" : "");
}

// Flatten a normalised event to rows of dotted name and value, in a stable order.
export function flattenFields(value, prefix, out) {
  const rows = out || [];
  if (value && typeof value === "object" && !Array.isArray(value)) {
    for (const key of Object.keys(value).sort()) flattenFields(value[key], prefix ? prefix + "." + key : key, rows);
  } else if (prefix) {
    rows.push({ name: prefix, value: Array.isArray(value) ? JSON.stringify(value) : value });
  }
  return rows;
}
