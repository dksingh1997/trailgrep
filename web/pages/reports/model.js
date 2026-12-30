// What the Reports pages know about a report, with no DOM in it.
//
// The shapes are the server's (src/trailgrep/reports/model.py, api/routes/reports.py):
//   schedule   text: "daily 08:00", "weekly monday 08:00", "monthly 1 06:00",
//              "monthly last 18:00"; `timezone` is separate text (UTC, +02:00, Europe/Berlin)
//   delivery   null (kept for download), {type: "email" | "objstore", sink, subject | prefix},
//              or {type: "sink", sink_id}: through any destination. Email and object
//              storage get the files; every other type gets a summary with a link
//   format     html, csv or json. There is no PDF.
//   a run      finished when the call returns: succeeded, delivered or failed. What it
//              holds less than the report asks for is in `incomplete`, `cut`, `skipped`
//              and `complete` (see runShortfall)

import { formatNumber, plural } from "../../lib/format.js";

export const FORMATS = Object.freeze([
  { value: "html", label: "HTML page (charts and tables in one file)" },
  { value: "csv", label: "CSV (one file per section)" },
  { value: "json", label: "JSON (one file)" },
]);
export const WEEKDAYS = Object.freeze(["monday", "tuesday", "wednesday", "thursday", "friday", "saturday", "sunday"]);
export const SECTION_KINDS = Object.freeze(["table", "stat", "bar", "line", "area", "pie", "heatmap"]);
export const PERIODS = Object.freeze([
  { value: "-24h", label: "The 24 hours before it runs" },
  { value: "-7d", label: "The 7 days before it runs" },
  { value: "-30d", label: "The 30 days before it runs" },
  { value: "-90d", label: "The 90 days before it runs" },
]);

// Where a report's output can go, as the form offers it. "keep" is delivery: null.
export const DELIVERIES = Object.freeze([
  { value: "keep", label: "Keep it for download" },
  { value: "email", label: "Keep it and send it by email" },
  { value: "objstore", label: "Keep it and write it to object storage" },
  { value: "sink", label: "Keep it and tell another destination (chat, webhook, pager, ticket)" },
]);

// The periods "Run for another period" offers for one run, counted back from now.
export const RUN_PERIODS = Object.freeze([
  { value: "-24h", label: "The last 24 hours" },
  { value: "-7d", label: "The last 7 days" },
  { value: "-30d", label: "The last 30 days" },
  { value: "-90d", label: "The last 90 days" },
]);

// The keys a report is saved with. A read also returns keys the server works out
// (section_count, next_run_at...); they are not sent back.
export const REPORT_FIELDS = Object.freeze(["name", "description", "schedule", "timezone", "range", "sections", "format", "delivery", "enabled"]);

const CLOCK = /^([01]?\d|2[0-3]):([0-5]\d)$/;

// "weekly monday 08:00" -> {every: "weekly", day: "monday", time: "08:00"}; null when the
// text is not one of the three forms.
export function parseSchedule(text) {
  const parts = String(text || "").trim().toLowerCase().split(/\s+/);
  if (parts[0] === "daily" && parts.length === 2 && CLOCK.test(parts[1])) return { every: "daily", day: "", time: parts[1] };
  if (parts[0] === "weekly" && parts.length === 3 && CLOCK.test(parts[2])) {
    const day = WEEKDAYS.find((name) => name === parts[1] || name.slice(0, 3) === parts[1]);
    return day ? { every: "weekly", day, time: parts[2] } : null;
  }
  if (parts[0] === "monthly" && parts.length === 3 && CLOCK.test(parts[2])) {
    const ok = parts[1] === "last" || (/^\d{1,2}$/.test(parts[1]) && Number(parts[1]) >= 1 && Number(parts[1]) <= 31);
    return ok ? { every: "monthly", day: parts[1] === "last" ? "last" : String(Number(parts[1])), time: parts[2] } : null;
  }
  return null;
}

// The reverse. `time` is checked here so the form can say what is wrong before the server.
export function scheduleText(parts) {
  const p = parts || {};
  const time = String(p.time || "").trim();
  if (!CLOCK.test(time)) return null;
  const clock = time.length === 4 ? "0" + time : time;
  if (p.every === "daily") return "daily " + clock;
  if (p.every === "weekly") return WEEKDAYS.includes(p.day) ? "weekly " + p.day + " " + clock : null;
  if (p.every === "monthly") {
    const day = String(p.day || "");
    const ok = day === "last" || (/^\d{1,2}$/.test(day) && Number(day) >= 1 && Number(day) <= 31);
    return ok ? "monthly " + day + " " + clock : null;
  }
  return null;
}

export function monthDays() {
  const out = [];
  for (let day = 1; day <= 31; day += 1) out.push({ value: String(day), label: "Day " + day });
  out.push({ value: "last", label: "The last day" });
  return out;
}

// What the list and the detail page say about where a report goes.
export function deliveryText(delivery) {
  if (!delivery || !delivery.type) return "Kept for download";
  if (delivery.type === "email") return "Email through " + delivery.sink + (delivery.subject ? " (subject: " + delivery.subject + ")" : "");
  if (delivery.type === "objstore") return "Object storage through " + delivery.sink + (delivery.prefix ? " under " + delivery.prefix + "/" : "");
  if (delivery.type === "sink") return "Through the destination " + delivery.sink_id;
  return String(delivery.type);
}

export function periodText(range) {
  const r = range || {};
  const known = PERIODS.find((p) => p.value === r.start && (r.end === "now" || r.end === undefined));
  if (known) return known.label;
  return (r.start || "?") + " to " + (r.end || "now");
}

const RUN_TONES = { succeeded: "ok", delivered: "ok", failed: "danger" };
const RUN_WORDS = { succeeded: "Finished", delivered: "Finished and sent", failed: "Failed" };

export function runTone(status) {
  return RUN_TONES[status] || "neutral";
}

export function runWord(status) {
  return RUN_WORDS[status] || (status ? String(status) : "Never run");
}

// What a run says about sending its output: the server's own sentence ("Sent to 2
// recipients."), or "" when nothing was sent. A delivery that failed is the run's error.
export function sentText(run) {
  const outcome = run && run.delivery;
  if (!outcome || outcome.status !== "delivered") return "";
  return String(outcome.detail || "Sent through " + (outcome.sink || "the destination") + ".");
}

// "10 of 250 rows", "10 of at least 11 rows": what a part of a run kept of the rows its
// query returned (an entry of the run's `cut`: kept, of, at_least).
export function cutText(entry) {
  const e = entry || {};
  const kept = Number.isFinite(Number(e.kept)) ? Number(e.kept) : 0;
  if (e.of === null || e.of === undefined || !Number.isFinite(Number(e.of))) return plural(kept, "row", "rows") + ", and not all of them";
  return formatNumber(kept) + " of " + (e.at_least ? "at least " : "") + plural(Number(e.of), "row", "rows");
}

const partName = (entry) => String((entry && (entry.title || entry.id)) || "a part");

// What a run, or the preview of a report, holds less than the report asks for. The
// server says it in three fields (docs/site/reports/api.md):
//   incomplete  the parts whose query did not read every matching event; the run failed
//   cut         the parts that keep fewer rows than their query returned; not a failure
//   complete    false when a part failed, is incomplete, was cut or was left out
// -> {marks: [{label, tone}], lines: [{kind, text}], text}
//   marks  what stands next to the status of the run, so that "Finished" is never read
//          as "everything is in it"
//   lines  one sentence for each such part, for the place that lists the run's output
//   text   the same in one sentence, for a message
// All three are empty for a complete run, and for a run made before the server said
// `complete`: there is nothing to go by.
// The same marks for the last run of a report, from what the report itself says of it:
// `last_complete`, and how many parts of that run were cut (`last_cut`), did not read
// every matching event (`last_incomplete`) or were left out (`last_skipped`). A list of
// reports has no runs to read and goes by these. A report that says none of them (a
// reader who may not read the run, a server that does not send them) gets no mark: what
// is not said is not guessed. -> [{label, tone}]
export function lastShortfall(report) {
  const r = report || {};
  const some = (value) => (typeof value === "number" && value > 0 ? value : 0);
  const marks = [];
  if (some(r.last_incomplete)) marks.push({ label: "Incomplete result", tone: "warn" });
  if (some(r.last_cut)) marks.push({ label: "Rows left out", tone: "warn" });
  // A failed run says so itself, as in runShortfall.
  if (r.last_status !== "failed" && some(r.last_skipped)) marks.push({ label: some(r.last_skipped) === 1 ? "Section left out" : "Sections left out", tone: "warn" });
  if (!marks.length && r.last_complete === false && r.last_status !== "failed") marks.push({ label: "Not complete", tone: "warn" });
  return marks;
}

export function runShortfall(run) {
  const r = run || {};
  const list = (value) => (Array.isArray(value) ? value.filter((entry) => entry && typeof entry === "object") : []);
  const incomplete = list(r.incomplete);
  const cut = list(r.cut);
  const skipped = list(r.skipped);
  const marks = [];
  const lines = [];
  const said = [];
  if (incomplete.length) {
    marks.push({ label: "Incomplete result", tone: "warn" });
    for (const entry of incomplete) lines.push({ kind: "incomplete", text: "Incomplete: " + partName(entry) + ". " + String(entry.message || "Its query did not read every matching event.") });
    said.push(plural(incomplete.length, "part does", "parts do") + " not cover every matching event: " + incomplete.map(partName).join(", ") + ".");
  }
  if (cut.length) {
    marks.push({ label: "Rows left out", tone: "warn" });
    for (const entry of cut) lines.push({ kind: "cut", text: "Rows left out: " + partName(entry) + ", " + cutText(entry) + "." });
    said.push(cut.map((entry) => partName(entry) + " holds " + cutText(entry)).join("; ") + ".");
  }
  // A failed run says so itself; what was left out on purpose is listed with the output.
  if (r.status !== "failed" && skipped.length) {
    marks.push({ label: skipped.length === 1 ? "Section left out" : "Sections left out", tone: "warn" });
    said.push(plural(skipped.length, "section was", "sections were") + " left out: " + skipped.map(partName).join(", ") + ".");
  }
  if (!marks.length && r.complete === false && r.status !== "failed") {
    marks.push({ label: "Not complete", tone: "warn" });
    said.push("The server says that it holds less than the report asks for.");
  }
  return { marks, lines, text: said.join(" ") };
}

// True when a file of a run is an HTML page, which a browser can print to PDF.
export function isHtmlFile(file) {
  return Boolean(file) && (/^text\/html\b/.test(String(file.content_type || "")) || /\.html?$/i.test(String(file.name || "")));
}

// The body of POST /v1/reports/{id}/run for a run with its own period. `values` is what
// the dialog holds: period ("" for the report's own, a relative start, or "custom" with
// start and end) and send (false keeps the output and sends nothing).
export function runBody(values, hasDelivery) {
  const v = values || {};
  const body = {};
  if (v.period === "custom") body.range = { start: String(v.start || "").trim(), end: String(v.end || "").trim() || "now" };
  else if (v.period) body.range = { start: v.period, end: "now" };
  if (hasDelivery && v.send === false) body.deliver = false;
  return body;
}

// The caller's name as the server stores an owner (trailgrep.reports.service.who).
export function isOwner(me, report) {
  const user = (me && me.user) || {};
  const owner = report && report.owner;
  if (!owner) return false;
  return owner === user.username || owner === user.name || owner === user.email;
}

// One section as the form holds it. `source` is which of the three a section is.
export function sectionDraft(section) {
  const s = section || {};
  const source = s.dashboard_id ? "dashboard" : s.pack ? "pack" : "query";
  return {
    id: s.id || "",
    title: s.title || "",
    source,
    query: s.query || "",
    kind: s.kind || "table",
    limit: s.limit === undefined || s.limit === null ? 100 : s.limit,
    options: s.options || {},
    dashboard_id: s.dashboard_id || "",
    pack: s.pack || "",
  };
}

// The reverse: only the keys that kind of section may carry.
export function sectionBody(draft) {
  const out = { title: String(draft.title || "").trim() };
  if (draft.id) out.id = draft.id;
  if (draft.source === "dashboard") out.dashboard_id = String(draft.dashboard_id || "");
  else if (draft.source === "pack") out.pack = String(draft.pack || "");
  else {
    out.query = String(draft.query || "").trim();
    out.kind = draft.kind || "table";
    out.limit = Number(draft.limit);
    out.options = draft.options || {};
  }
  return out;
}

// What is wrong with the form's values, by field name; {} when nothing is.
export function draftProblems(draft) {
  const problems = {};
  if (!String(draft.name || "").trim()) problems.name = "Give the report a name.";
  if (!scheduleText(draft)) problems.time = "Write the time as hours and minutes, for example 08:00.";
  (draft.sections || []).forEach((section, index) => {
    if (section.source === "query") {
      if (!String(section.query || "").trim()) problems["sections." + index + ".query"] = "Write the query this section runs.";
      const limit = Number(section.limit);
      if (!Number.isInteger(limit) || limit < 1 || limit > 5000) problems["sections." + index + ".limit"] = "Rows must be a whole number from 1 to 5000.";
    } else if (section.source === "dashboard" && !section.dashboard_id) problems["sections." + index + ".dashboard_id"] = "Choose a dashboard.";
    else if (section.source === "pack" && !section.pack) problems["sections." + index + ".pack"] = "Choose a pack.";
  });
  if (!(draft.sections || []).length) problems.sections = "Add at least one section.";
  if (draft.deliver && draft.deliver !== "keep" && !draft.sink) problems.sink = "Choose where to send it.";
  return problems;
}

// The body of POST /v1/reports and PUT /v1/reports/{id}.
export function reportBody(draft, version) {
  const body = {
    name: String(draft.name || "").trim(),
    description: String(draft.description || "").trim(),
    schedule: scheduleText(draft),
    timezone: String(draft.timezone || "").trim() || "UTC",
    range: draft.range && typeof draft.range === "object" ? draft.range : { start: draft.period || "-7d", end: "now" },
    sections: (draft.sections || []).map(sectionBody),
    format: draft.format || "html",
    delivery: null,
    enabled: draft.enabled !== false,
  };
  if (draft.deliver === "email") {
    body.delivery = { type: "email", sink: draft.sink };
    if (String(draft.subject || "").trim()) body.delivery.subject = String(draft.subject).trim();
  } else if (draft.deliver === "objstore") {
    body.delivery = { type: "objstore", sink: draft.sink };
    if (String(draft.prefix || "").trim()) body.delivery.prefix = String(draft.prefix).trim();
  } else if (draft.deliver === "sink") {
    body.delivery = { type: "sink", sink_id: draft.sink };
  }
  if (version !== undefined && version !== null) body.version = version;
  return body;
}

// A stored report as the form's values.
export function draftFromReport(report) {
  const r = report || {};
  const parts = parseSchedule(r.schedule) || { every: "weekly", day: "monday", time: "08:00" };
  const delivery = r.delivery || null;
  const range = r.range || { start: "-7d", end: "now" };
  const known = PERIODS.some((p) => p.value === range.start) && (range.end === "now" || range.end === undefined);
  return {
    name: r.name || "",
    description: r.description || "",
    every: parts.every,
    day: parts.day,
    time: parts.time,
    timezone: r.timezone || "UTC",
    period: known ? range.start : "",
    range: known ? null : range,
    format: r.format || "html",
    deliver: delivery ? delivery.type : "keep",
    sink: delivery ? delivery.sink || delivery.sink_id || "" : "",
    subject: (delivery && delivery.subject) || "",
    prefix: (delivery && delivery.prefix) || "",
    enabled: r.enabled !== false,
    sections: (r.sections || []).map(sectionDraft),
  };
}
