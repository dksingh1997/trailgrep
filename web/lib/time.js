// Time ranges. Pure; no DOM.
//
// A range is {start, end}. Each side is either relative to now ("-15m", "-24h", "-7d",
// "now") or an absolute RFC 3339 time. The API accepts both forms unchanged, so the app
// sends exactly what the user chose and a shared link means the same thing tomorrow.
// A start of "all" means from the first event there is: the query API takes the word
// itself, and apiRange() writes it as a time for the routes that do not.

const UNIT_SECONDS = { s: 1, m: 60, h: 3600, d: 86400, w: 604800 };

export const PRESETS = Object.freeze([
  { label: "Last 15 minutes", start: "-15m", end: "now" },
  { label: "Last hour", start: "-1h", end: "now" },
  { label: "Last 4 hours", start: "-4h", end: "now" },
  { label: "Last 24 hours", start: "-24h", end: "now" },
  { label: "Last 7 days", start: "-7d", end: "now" },
  { label: "Last 30 days", start: "-30d", end: "now" },
  { label: "Last 90 days", start: "-90d", end: "now" },
  { label: "All time", start: "all", end: "now" },
]);

export const ALL_TIME = "all";
const EPOCH = "1970-01-01T00:00:00Z";

// A range for a route that knows times but not the word "all".
export function apiRange(range) {
  const r = range || {};
  return { start: String(r.start).trim() === ALL_TIME ? EPOCH : r.start, end: r.end || "now" };
}

// "15m" -> 900. Returns NaN when the text is not <positive integer><s|m|h|d|w>.
export function parseDuration(text) {
  const m = /^(\d+)([smhdw])$/.exec(String(text).trim());
  if (!m) return NaN;
  return Number(m[1]) * UNIT_SECONDS[m[2]];
}

export function isRelative(text) {
  const t = String(text).trim();
  return t === "now" || (t.startsWith("-") && !Number.isNaN(parseDuration(t.slice(1))));
}

// One side of a range as epoch milliseconds, or NaN when it cannot be read.
export function resolveTime(text, nowMs) {
  const t = String(text === undefined || text === null ? "" : text).trim();
  if (t === "now") return nowMs;
  if (t === ALL_TIME) return 0;
  if (t.startsWith("-")) {
    const seconds = parseDuration(t.slice(1));
    return Number.isNaN(seconds) ? NaN : nowMs - seconds * 1000;
  }
  if (!/^\d{4}-\d{2}-\d{2}T\d{2}:\d{2}(:\d{2}(\.\d+)?)?(Z|[+-]\d{2}:\d{2})$/.test(t)) return NaN;
  return Date.parse(t);
}

// Null when the range is usable, otherwise a sentence that says what to fix.
export function validateRange(range, nowMs) {
  if (!range || typeof range !== "object") return "Choose a time range.";
  const startMs = resolveTime(range.start, nowMs);
  const endMs = resolveTime(range.end, nowMs);
  if (Number.isNaN(startMs)) return "The start time is not a time. Use a value like -24h or 2026-12-24T09:00:00Z.";
  if (Number.isNaN(endMs)) return "The end time is not a time. Use now, a value like -1h, or 2026-12-24T17:00:00Z.";
  if (startMs >= endMs) return "The start must be before the end.";
  return null;
}

export function resolveRange(range, nowMs) {
  const problem = validateRange(range, nowMs);
  if (problem) throw new RangeError(problem);
  return { startMs: resolveTime(range.start, nowMs), endMs: resolveTime(range.end, nowMs) };
}

// Read a range from URL parameters, falling back when they are missing or unusable.
export function rangeFromQuery(query, fallback, nowMs) {
  const candidate = { start: query && query.start, end: (query && query.end) || "now" };
  if (candidate.start && validateRange(candidate, nowMs === undefined ? Date.now() : nowMs) === null) {
    return { start: String(candidate.start), end: String(candidate.end) };
  }
  return { start: fallback.start, end: fallback.end };
}

const UNIT_WORDS = { s: "second", m: "minute", h: "hour", d: "day", w: "week" };

function durationWords(text) {
  const m = /^(\d+)([smhdw])$/.exec(text);
  const n = Number(m[1]);
  const word = UNIT_WORDS[m[2]];
  return n === 1 ? word : n + " " + word + "s";
}

function pad(n) {
  return String(n).padStart(2, "0");
}

const MONTHS = ["Jan", "Feb", "Mar", "Apr", "May", "Jun", "Jul", "Aug", "Sep", "Oct", "Nov", "Dec"];

// "24 Dec 2026, 09:05" in the viewer's zone, or UTC when asked.
export function formatDateTime(ms, opts) {
  const utc = opts && opts.utc;
  const d = new Date(ms);
  if (Number.isNaN(d.getTime())) return "";
  const day = utc ? d.getUTCDate() : d.getDate();
  const month = MONTHS[utc ? d.getUTCMonth() : d.getMonth()];
  const year = utc ? d.getUTCFullYear() : d.getFullYear();
  const hh = pad(utc ? d.getUTCHours() : d.getHours());
  const mm = pad(utc ? d.getUTCMinutes() : d.getMinutes());
  let out = day + " " + month + " " + year + ", " + hh + ":" + mm;
  if (opts && opts.seconds) out += ":" + pad(utc ? d.getUTCSeconds() : d.getSeconds());
  return utc ? out + " UTC" : out;
}

// What the time picker button shows.
export function rangeLabel(range, opts) {
  const start = String(range.start).trim();
  const end = String(range.end).trim();
  if (start === ALL_TIME && end === "now") return "All time";
  if (end === "now" && start.startsWith("-") && !Number.isNaN(parseDuration(start.slice(1)))) {
    const words = durationWords(start.slice(1));
    return "Last " + words;
  }
  const side = (t) => {
    if (t === "now") return "now";
    if (t === ALL_TIME) return "The first event";
    if (isRelative(t)) {
      const words = durationWords(t.slice(1));
      return (/^\d/.test(words) ? words : "1 " + words) + " ago";
    }
    const ms = Date.parse(t);
    return Number.isNaN(ms) ? t : formatDateTime(ms, opts);
  };
  return side(start) + " to " + side(end);
}

// Bucket widths the histogram may use, in seconds.
export const SPANS = Object.freeze([1, 5, 10, 30, 60, 300, 600, 1800, 3600, 10800, 21600, 43200, 86400, 604800]);

// The smallest allowed bucket width that keeps the bucket count at or under `maxBuckets`.
export function chooseSpan(startMs, endMs, maxBuckets) {
  const seconds = Math.max(1, (endMs - startMs) / 1000);
  const limit = maxBuckets || 60;
  for (const span of SPANS) {
    if (seconds / span <= limit) return span;
  }
  return SPANS[SPANS.length - 1];
}

export function spanLabel(seconds) {
  if (seconds % 86400 === 0) return seconds / 86400 + "d";
  if (seconds % 3600 === 0) return seconds / 3600 + "h";
  if (seconds % 60 === 0) return seconds / 60 + "m";
  return seconds + "s";
}

export function toIso(ms) {
  return new Date(ms).toISOString();
}

// For <input type="datetime-local">, which reads and writes local wall-clock time.
export function toLocalInputValue(ms) {
  const d = new Date(ms);
  if (Number.isNaN(d.getTime())) return "";
  return d.getFullYear() + "-" + pad(d.getMonth() + 1) + "-" + pad(d.getDate()) + "T" + pad(d.getHours()) + ":" + pad(d.getMinutes());
}

export function fromLocalInputValue(text) {
  const m = /^(\d{4})-(\d{2})-(\d{2})T(\d{2}):(\d{2})(?::(\d{2}))?$/.exec(String(text).trim());
  if (!m) return null;
  const d = new Date(Number(m[1]), Number(m[2]) - 1, Number(m[3]), Number(m[4]), Number(m[5]), Number(m[6] || 0));
  return Number.isNaN(d.getTime()) ? null : d.toISOString();
}

// An absolute range of `beforeMs` and `afterMs` around one event time (the
// "surrounding events" pivot).
export function rangeAround(iso, beforeMs, afterMs) {
  const ms = Date.parse(iso);
  if (Number.isNaN(ms)) return null;
  return { start: toIso(ms - beforeMs), end: toIso(ms + afterMs) };
}
