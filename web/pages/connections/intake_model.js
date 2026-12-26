// Logic with no DOM for the ways in that are not a bucket or an API pull: the tools a
// person sends with (from GET /v1/intake/endpoints), the snippet with its placeholders
// filled, syslog listeners (/v1/intake/listeners) and the records a connection could
// not use (GET /v1/connections/{id}/rejects).
//
// Built on what the server answers: src/trailgrep/intake/endpoints.py, listeners.py and
// src/trailgrep/connections/rejects.py.

// A snippet's id names the tool it is for. These are the words for the ids the server
// sends today; an id that is not here is shown under the snippet's own title, so a new
// tool appears without a change to this file. `order` is the order of the picker.
const TOOLS = {
  fluent_bit: { label: "Fluent Bit", order: 1 },
  vector: { label: "Vector", order: 2 },
  otel_collector: { label: "OpenTelemetry Collector", order: 3 },
  filebeat: { label: "Filebeat and other Beats", order: 4 },
  logstash: { label: "Logstash", order: 5 },
  rsyslog: { label: "rsyslog", order: 6 },
  syslog_ng: { label: "syslog-ng", order: 7 },
  splunk: { label: "Splunk forwarder or HEC sender", order: 8 },
  shell: { label: "A test from a shell", order: 9 },
};

// Which tool a snippet belongs to. The one-line senders (curl, a test line) are one
// tool; the plain HEC client of the Splunk door is the Splunk forwarder's entry.
function toolOf(door, snippet) {
  if (door.id === "splunk_hec" && snippet.id === "curl") return "splunk";
  if (snippet.id === "curl" || snippet.id === "test") return "shell";
  return snippet.id;
}

function titleOf(snippet) {
  return String(snippet.title || snippet.id).replace(/\s*\(.*\)\s*$/, "") || snippet.id;
}

// [{id, label, routes: [{door, snippet}]}]: every tool the doors have a snippet for,
// each with the doors it can send through, in the server's order.
export function toolChoices(doors) {
  const found = new Map();
  for (const door of doors || []) {
    for (const snippet of door.snippets || []) {
      const id = toolOf(door, snippet);
      if (!found.has(id)) found.set(id, { id, label: (TOOLS[id] && TOOLS[id].label) || titleOf(snippet), order: (TOOLS[id] && TOOLS[id].order) || 50, routes: [] });
      const tool = found.get(id);
      // The Splunk door also serves the shell test; one snippet per door and tool.
      if (!tool.routes.some((route) => route.door.id === door.id)) tool.routes.push({ door, snippet });
    }
    // An HEC door is also where a shell test of it goes.
    if (door.id === "splunk_hec") {
      const curl = (door.snippets || []).find((snippet) => snippet.id === "curl");
      if (curl) {
        if (!found.has("shell")) found.set("shell", { id: "shell", label: TOOLS.shell.label, order: TOOLS.shell.order, routes: [] });
        const shell = found.get("shell");
        if (!shell.routes.some((route) => route.door.id === door.id)) shell.routes.push({ door, snippet: curl });
      }
    }
  }
  return Array.from(found.values()).sort((a, b) => a.order - b.order || a.label.localeCompare(b.label));
}

// True for a source whose lines a syslog listener hands on as they are. The syslog door
// names those source types itself ("syslog:rfc5424 or syslog:rfc3164").
export function isSyslogSource(sourceId, doors) {
  const door = (doors || []).find((item) => item.id === "syslog");
  const named = door ? String(door.source_type || "") : "";
  if (!sourceId) return false;
  return named ? named.split(/[^a-z0-9:_.-]+/i).includes(sourceId) : String(sourceId).startsWith("syslog:");
}

// The route a tool starts on: syslog for a syslog source, else the one chosen before,
// else its first.
export function routeFor(tool, doorId, preferSyslog) {
  if (!tool) return null;
  const wanted = tool.routes.find((route) => route.door.id === doorId);
  if (wanted) return wanted;
  return (preferSyslog && tool.routes.find((route) => route.door.id === "syslog")) || tool.routes[0] || null;
}

export function defaultTool(tools, preferSyslog) {
  const list = tools || [];
  if (preferSyslog) return (list.find((tool) => tool.id === "rsyslog") || list.find((tool) => tool.routes.some((r) => r.door.id === "syslog")) || list[0] || {}).id || null;
  return (list[0] || {}).id || null;
}

function replaceAll(text, what, by) {
  return by === undefined || by === null || by === "" ? text : String(text).split(what).join(String(by));
}

// A snippet with what is known filled in. The server fills the host (when it knows its
// public address) and the receiver id (when asked with one); the token it never has.
export function fillSnippet(text, known) {
  const k = known || {};
  let out = String(text === null || text === undefined ? "" : text);
  out = replaceAll(out, "<token>", k.token);
  out = replaceAll(out, "<receiver_id>", k.receiverId);
  out = replaceAll(out, "<host>", k.host);
  return out;
}

// What a person still has to fill in by hand, in words.
export function leftToFill(text) {
  const out = [];
  const body = String(text || "");
  if (body.includes("<token>")) out.push("<token>: the connection's token. It is shown once, when the connection is created or its credentials are rotated.");
  if (body.includes("<receiver_id>")) out.push("<receiver_id>: the receiver of the connection. It is filled in once the connection exists.");
  if (body.includes("<host>")) out.push("<host>: the address senders reach Trailgrep at.");
  const others = Array.from(new Set(body.match(/<your [^<>]+>/g) || []));
  for (const item of others) out.push(item + ": the name of your own input in this tool's configuration.");
  return out;
}

// The host of the page, for a server that does not know its public address.
export function pageHost(location) {
  const where = location || globalThis.location;
  const host = where && /^https?:$/.test(String(where.protocol || "")) ? String(where.hostname || "") : "";
  return host || null;
}

// --- syslog listeners -------------------------------------------------------------

export const PROTOCOLS = Object.freeze([
  { value: "udp", label: "UDP", hint: "The classic way. Fast; a lost packet is a lost line." },
  { value: "tcp", label: "TCP", hint: "Lines are not lost on the way. Not encrypted." },
  { value: "tls", label: "TLS", hint: "TCP, encrypted. Needs a certificate and its key on the server." },
]);

export const DEFAULT_SYSLOG_PORT = 5514;

export function splitList(text) {
  return String(text || "").split(/[\s,]+/).map((part) => part.trim()).filter(Boolean);
}

// The form's values for a stored listener, or for a new one.
export function listenerValues(listener) {
  const l = listener || {};
  return {
    name: l.name || "",
    protocol: l.protocol || "udp",
    host: l.host || "",
    port: l.port === undefined || l.port === null ? String(DEFAULT_SYSLOG_PORT) : String(l.port),
    receiver_id: l.receiver_id || "",
    allow: (l.allow || []).join("\n"),
    cert: (l.tls && l.tls.cert) || "",
    key: (l.tls && l.tls.key) || "",
    enabled: l.enabled !== false,
  };
}

// What the form itself can tell before the server is asked: {field: message}.
export function listenerProblems(values) {
  const v = values || {};
  const out = {};
  if (!String(v.name || "").trim()) out.name = "Give the listener a name.";
  if (!/^\d+$/.test(String(v.port || "").trim()) || Number(v.port) < 1 || Number(v.port) > 65535) out.port = "Enter a port from 1 to 65535, for example 5514.";
  if (!String(v.receiver_id || "").trim()) out.receiver_id = "Choose the connection the lines go to.";
  if (v.protocol === "tls" && !String(v.cert || "").trim()) out.cert = "A TLS listener needs the path of its certificate file on the server.";
  if (v.protocol === "tls" && !String(v.key || "").trim()) out.key = "A TLS listener needs the path of its private key file on the server.";
  return out;
}

// The body POST and PUT /v1/intake/listeners take. PUT replaces, so it is always whole.
export function listenerBody(values) {
  const v = values || {};
  const body = {
    name: String(v.name || "").trim(),
    protocol: v.protocol || "udp",
    port: Number(String(v.port || "").trim()),
    receiver_id: String(v.receiver_id || "").trim(),
    allow: splitList(v.allow),
    enabled: v.enabled !== false,
  };
  if (String(v.host || "").trim()) body.host = String(v.host).trim();
  if (body.protocol === "tls") body.tls = { cert: String(v.cert || "").trim(), key: String(v.key || "").trim() };
  return body;
}

// The form field a server error names: `tls` is the certificate path, the rest are
// the fields' own names.
export function listenerField(field) {
  const name = String(field || "");
  if (name === "tls" || name === "tls.cert") return "cert";
  if (name === "tls.key") return "key";
  return name;
}

const LISTENER_STATUS = {
  listening: { word: "Listening", tone: "ok" },
  failed: { word: "Failed", tone: "danger" },
  disabled: { word: "Off", tone: "neutral" },
  stopped: { word: "Starting", tone: "info" },
};

export function listenerStatus(listener) {
  const status = (listener && listener.status) || "stopped";
  const known = LISTENER_STATUS[status] || { word: status, tone: "neutral" };
  return { status, word: known.word, tone: known.tone, reason: (listener && (listener.status_reason || listener.last_error)) || null };
}

const DROP_WORDS = {
  too_large: "longer than a message may be",
  not_allowed: "from an address that is not allowed",
  buffer_full: "arrived while the buffer was full",
  malformed: "not a syslog line",
  connection_limit: "refused: too many senders connected at once",
  no_receiver: "arrived after the connection was deleted",
  not_stored: "could not be stored",
};

// The reasons lines were dropped, the most frequent first: [{reason, words, count}].
export function droppedReasons(counters) {
  const dropped = (counters && counters.dropped) || {};
  return Object.keys(dropped)
    .filter((reason) => Number(dropped[reason]) > 0)
    .map((reason) => ({ reason, words: DROP_WORDS[reason] || reason.replace(/_/g, " "), count: Number(dropped[reason]) }))
    .sort((a, b) => b.count - a.count);
}

export function droppedTotal(counters) {
  const c = counters || {};
  if (typeof c.dropped_total === "number") return c.dropped_total;
  if (typeof c.dropped === "number") return c.dropped;
  return droppedReasons(c).reduce((sum, item) => sum + item.count, 0);
}

export function listenerAddress(listener) {
  const l = listener || {};
  const host = !l.host || l.host === "0.0.0.0" || l.host === "::" ? "every address" : l.host;
  return String(l.protocol || "").toUpperCase() + " port " + l.port + " on " + host;
}

// --- skipped events (rejected records) ------------------------------------------------

const RECEIVERS = { http: "the JSON push endpoint", hec_event: "the Splunk HEC event endpoint", hec_raw: "the Splunk HEC raw endpoint" };

// Where a skipped record came from, in words.
export function rejectOrigin(entry) {
  const e = entry || {};
  if (e.object) {
    if (e.line !== null && e.line !== undefined) return "Line " + e.line + " of " + e.object;
    if (e.offset !== null && e.offset !== undefined) return "Character " + e.offset + " of " + e.object;
    return e.object;
  }
  if (e.receiver) {
    const where = RECEIVERS[e.receiver] || "the " + e.receiver + " endpoint";
    return e.record !== null && e.record !== undefined ? "Item " + e.record + " of a request to " + where : "A request to " + where;
  }
  if (e.refused_by === "engine") return "The search engine";
  return "Unknown";
}

// What refused it: "format:jsonl" is the jsonl reader, "parser:x" the parser of x.
export function refusedBy(entry) {
  const by = String((entry && entry.refused_by) || "");
  const [kind, name] = by.includes(":") ? [by.slice(0, by.indexOf(":")), by.slice(by.indexOf(":") + 1)] : [by, ""];
  if (kind === "format") return name ? "The " + name + " format reader" : "The format reader";
  if (kind === "parser") return "The line parser of " + name;
  if (kind === "receiver") return "The push endpoint";
  if (kind === "reader") return "The file reader";
  if (kind === "engine") return "The search engine";
  return by || "Unknown";
}

const TEXT_STATUS = {
  masked: "The connection's redact patterns were applied to this text.",
  withheld: "No text is kept, because this connection hides whole fields.",
  off: "No text is kept, because keeping the text of skipped events is turned off for this connection.",
  hidden: "The text is kept, but your role may not read all of this connection's index.",
  none: "This entry has no record of its own, so there is no text to show.",
};

export function textStatusWords(status) {
  return TEXT_STATUS[status] || null;
}

// The server's advice on getting the data in after a fix, without the API routes a
// person does not type.
export function plainAdvice(text) {
  return String(text || "")
    .replace(/\s*\((?:GET|POST|PUT|PATCH|DELETE) \/v1\/[^)]*\)/g, "")
    .replace(/`/g, "")
    .trim();
}

// {count, lastAt, reasons} of a connection's `rejects` summary; zeros when it has none.
export function rejectSummary(connection) {
  const r = (connection && connection.rejects) || {};
  return { count: Number(r.count_24h) || 0, lastAt: r.last_at || null, reasons: Array.isArray(r.top_reasons) ? r.top_reasons : [] };
}
