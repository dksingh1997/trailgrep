// The logic of the Search page with no DOM in it, so it can be tested directly:
// reading and writing the URL, deciding how a result is shown, the facts line, pivots,
// history, and what "add to dashboard" and "create rule" send.

import { formatDuration, formatNumber, plural } from "../../lib/format.js";
import { firstLeaf } from "../../lib/jsonview.js";
import { stageNames } from "../../lib/query/tokenize.js";
import { pivotQuery } from "../../lib/query/edit.js";
import { rangeAround, resolveRange, toIso } from "../../lib/time.js";
import { HISTORY_MAX } from "../../lib/searchhistory.js";

// This browser's query history, one list for each user (lib/searchhistory.js).
export { HISTORY_KEY, HISTORY_MAX, historyKey, readHistory, pushHistory } from "../../lib/searchhistory.js";

export const DEFAULT_COLUMNS = Object.freeze(["_time", "_type", "ecs.event.action", "ecs.user.name", "ecs.source.ip", "ecs.event.outcome"]);
export const EVENT_LIMIT = 200;
// "Load more" asks again for more events: the query API has no cursor, so the limit is
// raised a step at a time up to the most one query returns.
export const LIMIT_STEPS = [200, 1000, 5000, 10000];

// The next limit to ask for, or null when the list cannot grow: it was not the limit
// that cut it (a read that stopped early), or this is already the most.
export function nextLimit(limit, shown) {
  const now = Number(limit) || EVENT_LIMIT;
  if (typeof shown === "number" && shown < now) return null;
  return LIMIT_STEPS.find((step) => step > now) || null;
}

// How much of an answer's events the page holds, as the answer itself says it (POST
// /v1/query) and for the query that was run (`text`):
//   meta.more     true when events that belong to the answer are not in it. False is the
//                 server saying that this is all of it, whatever `matched` holds.
//   meta.matched  how many events the filter matched. For a plain filter that is the size
//                 of the answer. After a stage (`| where`, `| dedup`, `| head 10`) it is
//                 the count before the stage and says nothing of the size of the result.
//   meta.exact    the index answered the filter, so `matched` is a count. Without it, or
//   meta.partial  after a read that stopped early, `matched` is only how many were read.
//                 It is null when a `head` had its rows before the events were counted
//                 (`meta.at_least` is then how many had matched): the answer is whole.
// Returns {whole, staged, text}: whether every event of the answer is here, whether a
// stage stands behind the filter, and the sentence that says how much is shown.
export function eventsShown(result, text) {
  if (!result || !result.meta || !Array.isArray(result.events)) return null;
  const meta = result.meta;
  const shown = result.events.length;
  const staged = stageNames(text || "").length > 0;
  const matched = isNumber(meta.matched) ? meta.matched : shown;
  // An answer that does not say `more` (a server older than the field): a plain filter
  // that matched more than is here is a part, and nothing is known behind a stage.
  const more = typeof meta.more === "boolean" ? meta.more : !staged && shown < matched;
  if (!more) return { whole: true, staged, text: plural(shown, "event", "events") };
  // Not one event, in an answer that is not whole (a read that stopped early): that
  // nothing matches is not known.
  if (shown === 0) return { whole: false, staged, text: "No events in what was read; more may match" };
  // After a stage the order is the stages' (a `| sort` puts anything first), and the
  // server does not count the rows that the stages leave.
  if (staged) return { whole: false, staged, text: "Showing the first " + plural(shown, "event", "events") + "; more match" };
  if (meta.exact === true && !meta.partial && shown < matched) return { whole: false, staged, text: "Showing the newest " + formatNumber(shown) + " of " + formatNumber(matched) + " events" };
  return { whole: false, staged, text: "Showing the newest " + plural(shown, "event", "events") + "; more match" };
}

// How many of the matching events are shown, when not all are; null when all are.
// `text` is the query that gave the result.
export function shownOf(result, text) {
  const told = eventsShown(result, text);
  return told && !told.whole ? told.text : null;
}

// The line above a result: how much, how long it took, how far to trust it.
export function factsHeadline(result, text) {
  if (!result || !result.meta) return [];
  const meta = result.meta;
  const out = [factsLine(result, text)[0]];
  if (typeof meta.total_ms === "number" && Number.isFinite(meta.total_ms)) out.push(formatDuration(meta.total_ms));
  out.push(meta.partial ? "Partial" : meta.approximate ? "Approximate" : meta.exact ? "Exact" : "Verified");
  return out;
}

// What stands behind "Details": how the answer was reached, where, and the server's
// notes on a list of events (on a table or a partial read they stand above the result).
export function factsDetails(result, text) {
  if (!result || !result.meta) return [];
  const meta = result.meta;
  const known = (n) => typeof n === "number" && Number.isFinite(n);
  const out = factsLine(result, text).slice(1);
  if (known(meta.total_ms)) out.pop(); // the time is in the headline
  if (known(meta.engine_ms) && known(meta.total_ms)) out.push("The engine took " + formatDuration(meta.engine_ms) + " of the " + formatDuration(meta.total_ms));
  if (Array.isArray(meta.indexes) && meta.indexes.length) out.push("Searched " + (meta.indexes.length === 1 ? "the index " : "the indexes ") + meta.indexes.join(", "));
  if (resultKind(result) === "events" && !meta.partial) for (const note of meta.notes || []) out.push(String(note));
  return out;
}
const TRANSFORMING = ["stats", "count", "timechart", "top", "rare"];
const MAX_SERIES = 12; // more lines than this cannot be told apart

// What the URL says. Unknown values fall back, so a hand-edited link still opens.
export function readUrl(query) {
  const q = query || {};
  const cols = typeof q.cols === "string" && q.cols !== "" ? q.cols.split(",").map((c) => c.trim()).filter(Boolean) : null;
  return {
    text: typeof q.q === "string" ? q.q : "",
    view: q.view === "json" ? "json" : "table",
    display: q.display === "table" ? "table" : "chart",
    columns: cols,
    eventId: typeof q.event === "string" && q.event !== "" ? q.event : null,
  };
}

// The query-string patch for a state. Defaults are left out so links stay short.
export function urlPatch(state) {
  const sameColumns = !state.columns || state.columns.join(",") === DEFAULT_COLUMNS.join(",");
  return {
    q: state.text || null,
    start: state.range.start,
    end: state.range.end,
    view: state.view === "json" ? "json" : null,
    display: state.display === "table" ? "table" : null,
    cols: sameColumns ? null : state.columns.join(","),
    event: state.eventId || null,
  };
}

// The query text as the server wants it: an empty editor means "everything", which the
// query language writes as `*` (POST /v1/query refuses an empty `query`).
export function queryText(text) {
  const raw = String(text === null || text === undefined ? "" : text);
  return raw.trim() === "" ? "*" : raw;
}

// The query and the time range that gave the result on screen: {text, range}. The
// editor may hold another text by now, typed and not run. What is made from a result (its
// chart, a dashboard panel, an export) is made of the query that gave it. Before there is
// a result, and for a state that does not say (`resultText`), the editor's own.
export function resultQuery(state) {
  const s = state || {};
  const known = Boolean(s.result) && typeof s.resultText === "string";
  return { text: known ? s.resultText : queryText(s.text), range: (known && s.resultRange) || s.range || null };
}

// Whether the editor holds another query than the one the result on screen answers.
export function editorMoved(state) {
  const s = state || {};
  return Boolean(s.result) && typeof s.resultText === "string" && queryText(s.text) !== s.resultText;
}

// "events" for an event query, "table" for a query with a table-making stage.
export function resultKind(result) {
  if (!result) return "none";
  return Array.isArray(result.columns) && Array.isArray(result.rows) ? "table" : "events";
}

function isNumber(v) {
  return typeof v === "number" && Number.isFinite(v);
}

// Whether a table result can be drawn, and how.
//   timechart            -> {type: "time", series: [{name, points: [[ms, value]]}]}
//   stats ... by, top,   -> {type: "bars", items: [{label, value}], measure, dimension}
//   rare
//   anything else        -> null (table only)
export function chartFor(result, text) {
  if (resultKind(result) !== "table" || result.rows.length === 0) return null;
  const columns = result.columns;
  const rows = result.rows;
  const first = stageNames(text || "").find((name) => TRANSFORMING.includes(name));
  if (columns[0] === "_time" && columns.length >= 2) {
    const measures = [];
    const groups = [];
    for (let c = 1; c < columns.length; c += 1) {
      if (rows.some((row) => isNumber(row[c])) && rows.every((row) => row[c] === null || row[c] === undefined || isNumber(row[c]))) measures.push(c);
      else groups.push(c);
    }
    if (measures.length === 0) return null;
    // The server answers `timechart ... by field` long (one row per time and group) and
    // a plain timechart wide (one row per time). The query says which this is; a text
    // column of a wide result is a label, not a group.
    const grouped = groups.length > 0 && /\|\s*timechart\b[^|]*\sby\s/i.test(text || "");
    if (!grouped) {
      // One row per time: every number column is a series.
      const series = measures.map((c) => ({ name: columns[c], points: rows.map((row) => [Date.parse(row[0]), isNumber(row[c]) ? row[c] : null]) }));
      return rows.length >= 2 ? { type: "time", series } : null;
    }
    // `timechart ... by field` answers one row per time and group: a series per group.
    const measure = measures[0];
    // A time with no row for a group had no events: zero for a count or a sum, and
    // nothing to draw for an average or a percentile.
    const gap = /^(count|sum|dc|distinct)/i.test(columns[measure]) ? 0 : null;
    const times = Array.from(new Set(rows.map((row) => Date.parse(row[0])).filter((ms) => !Number.isNaN(ms)))).sort((a, b) => a - b);
    const byGroup = new Map();
    for (const row of rows) {
      const name = groups.map((c) => (row[c] === null || row[c] === undefined ? "(none)" : String(row[c]))).join(" \u00b7 ");
      if (!byGroup.has(name)) byGroup.set(name, { name, total: 0, at: new Map() });
      const entry = byGroup.get(name);
      if (isNumber(row[measure])) {
        entry.at.set(Date.parse(row[0]), row[measure]);
        entry.total += row[measure];
      }
    }
    const ranked = Array.from(byGroup.values()).sort((a, b) => b.total - a.total);
    const series = ranked.slice(0, MAX_SERIES).map((entry) => ({ name: entry.name, points: times.map((ms) => [ms, entry.at.has(ms) ? entry.at.get(ms) : gap]) }));
    return times.length >= 2 ? { type: "time", series, measure: columns[measure], truncated: ranked.length > MAX_SERIES } : null;
  }
  if (first !== "stats" && first !== "top" && first !== "rare") return null;
  const measureAt = columns.findIndex((_, c) => rows.every((row) => row[c] === null || isNumber(row[c])) && rows.some((row) => isNumber(row[c])));
  if (measureAt <= 0) return null; // no number, or no "by" column before it
  const dimensions = columns.slice(0, measureAt);
  if (rows.length < 2) return null;
  const items = rows.slice(0, 20).map((row) => ({ label: dimensions.map((_, c) => (row[c] === null || row[c] === undefined ? "(none)" : String(row[c]))).join(" \u00b7 "), value: row[measureAt] }));
  return { type: "bars", items, measure: columns[measureAt], dimension: dimensions.join(", "), truncated: rows.length > 20 };
}

// The line of query facts under the editor (product.md section 6): exact or verified,
// pushed down or scanned, events scanned, time.
// When a search finds nothing: do the indexes it read hold events outside the range that
// was asked for? `indexes` is GET /v1/indexes (each with `earliest_at` and `latest_at`),
// `searched` the names in the result's `meta.indexes` (all ordinary ones when absent).
// Returns null, or {start, end, names, earliest, latest}: the range that holds every
// event of those indexes, to offer as "Search all time". Old data sets (a public sample
// from years ago) are found this way, without guessing how far back to look.
export function eventsOutside(indexes, searched, startMs, endMs, nowMs) {
  const wanted = Array.isArray(searched) && searched.length ? searched : null;
  let low = Infinity;
  let high = -Infinity;
  const names = [];
  for (const index of indexes || []) {
    if (!index || !index.name || (wanted ? !wanted.includes(index.name) : index.builtin || String(index.name).startsWith("_"))) continue;
    const first = Date.parse(index.earliest_at);
    const last = Date.parse(index.latest_at);
    if (Number.isNaN(first) || Number.isNaN(last)) continue;
    if (first < startMs || last > endMs) names.push(index.name);
    low = Math.min(low, first);
    high = Math.max(high, last);
  }
  if (!names.length) return null;
  const minute = 60000;
  const start = new Date(Math.floor(low / minute) * minute).toISOString().replace(".000Z", "Z");
  const end = high >= nowMs - minute ? new Date((Math.floor(high / minute) + 1) * minute).toISOString().replace(".000Z", "Z") : "now";
  return { start, end, names, earliest: low, latest: high };
}

export function factsLine(result, text) {
  if (!result || !result.meta) return [];
  const meta = result.meta;
  const out = [];
  const kind = resultKind(result);
  const known = (n) => typeof n === "number" && Number.isFinite(n);
  if (kind === "events") {
    // The same sentence as under the list (eventsShown): one reading of the answer.
    out.push(eventsShown(Object.assign({}, result, { events: result.events || [] }), text).text);
  } else {
    // A table's rows are groups, not events: `matched` is what they were made from.
    // A `head` that had its rows stopped the read before the events were counted:
    // `matched` is then null and `at_least` is how many had matched by then.
    const from = known(meta.matched) ? " from " + plural(meta.matched, "event", "events") : known(meta.at_least) ? " from at least " + plural(meta.at_least, "event", "events") : "";
    out.push(plural(result.rows.length, "row", "rows") + from);
    if (meta.truncated) out.push("The table is longer than this; export it for every row");
  }
  out.push(meta.exact ? "Exact: the index answered the filter" : "Verified: every event was re-checked against the filter");
  out.push(meta.pushdown ? "Pushed down to the index" : known(meta.scanned) ? "Scanned " + plural(meta.scanned, "event", "events") + " in memory" : "Scanned in memory");
  if (meta.approximate) out.push("Approximate: distinct counts and percentiles are estimates");
  if (meta.partial) out.push("Partial: the scan limit stopped this early");
  if (known(meta.total_ms)) out.push(formatDuration(meta.total_ms) + (known(meta.engine_ms) ? " (engine " + formatDuration(meta.engine_ms) + ")" : ""));
  return out;
}

// The "surrounding events" pivots an event offers: the same user, IP, host or key.
const PIVOTS = [
  { id: "user", label: "this user", fields: ["ecs.user.name", "userIdentity.userName", "actor.alternateId", "actor"] },
  { id: "ip", label: "this IP address", fields: ["ecs.source.ip", "sourceIPAddress", "client.ipAddress", "actor_ip"] },
  { id: "host", label: "this host", fields: ["ecs.host.name", "host.name", "hostname"] },
  { id: "key", label: "this access key", fields: ["userIdentity.accessKeyId", "ecs.user.access_key", "access_key_id"] },
];

export function pivotsFor(event) {
  const out = [];
  for (const pivot of PIVOTS) {
    for (const field of pivot.fields) {
      const value = firstLeaf(event, field);
      if (value !== undefined && value !== null && value !== "") {
        out.push({ id: pivot.id, label: pivot.label, field, value });
        break;
      }
    }
  }
  return out;
}

// Open a pivot in Search: everything for that value around the event's time.
export function pivotSearch(event, pivot, windowSeconds) {
  const ms = (windowSeconds || 300) * 1000;
  return { text: pivotQuery(pivot.field, pivot.value), range: rangeAround(event._time, ms, ms) };
}

// One line that says what an event is, for the drawer title and the context list.
export function eventSummary(event) {
  const action = firstLeaf(event, "ecs.event.action") || firstLeaf(event, "eventName") || firstLeaf(event, "eventType") || firstLeaf(event, "action") || "Event";
  const who = firstLeaf(event, "ecs.user.name");
  const from = firstLeaf(event, "ecs.source.ip");
  return String(action) + (who ? " by " + who : "") + (from ? " from " + from : "");
}

// Columns offered in the picker: the defaults, the chosen ones, then every field seen.
export function columnChoices(fields, chosen) {
  const seen = new Set();
  const out = [];
  for (const key of DEFAULT_COLUMNS.concat(chosen || [], (fields || []).map((f) => f.field))) {
    if (!seen.has(key)) {
      seen.add(key);
      out.push({ key, label: key });
    }
  }
  return out;
}

// The server's history (GET /v1/query/history items: {id, query, start, end, ran_at,
// runs, matched, more, at_least, total_ms, how}) as rows for the history dialog, newest
// first, one row per query text and time range. A run that stopped before it had counted
// every matching event has no total: `matched` is null, `more` is true and `at_least` is
// how many it had found. That is so for a run that stopped at its limit, at the scan
// limit, or at a `head` that had its rows. The row keeps that as `atLeast` (null when
// the run was whole, or when the entry does not say).
export function historyRows(items) {
  const seen = new Set();
  const out = [];
  for (const item of items || []) {
    if (!item || typeof item.query !== "string" || item.query.trim() === "") continue;
    const start = typeof item.start === "string" && item.start !== "" ? item.start : null;
    const end = typeof item.end === "string" && item.end !== "" ? item.end : null;
    const key = item.query + "\u0000" + (start || "") + "\u0000" + (end || "");
    if (seen.has(key)) continue;
    seen.add(key);
    out.push({
      id: item.id || key,
      text: item.query,
      range: start ? { start, end: end || "now" } : null,
      ranAt: item.ran_at || null,
      runs: typeof item.runs === "number" ? item.runs : 1,
      matched: typeof item.matched === "number" ? item.matched : null,
      cut: item.more === true,
      atLeast: item.more === true && typeof item.at_least === "number" ? item.at_least : null,
      how: item.how || "query",
    });
  }
  return out;
}

// The texts Alt+Up walks through: this browser's history first, then the server's
// (queries run from another browser, the CLI or the API), without repeats. `*` alone
// is what an empty editor sends and is not worth recalling.
export function mergeHistory(local, serverItems) {
  const seen = new Set();
  const out = [];
  const add = (text) => {
    const clean = typeof text === "string" ? text.trim() : "";
    if (clean === "" || clean === "*" || seen.has(clean)) return;
    seen.add(clean);
    out.push(clean);
  };
  for (const text of local || []) add(text);
  for (const item of serverItems || []) add(item && item.query);
  return out.slice(0, HISTORY_MAX);
}

// GET /v1/indexes/{name}/fields for one or more indexes -> the field statistics the
// editor's autocomplete wants ([{field, count, distinct, top}]), a field once.
export function knownFields(responses) {
  const byName = new Map();
  for (const response of responses || []) {
    for (const f of (response && response.fields) || []) {
      if (!f || typeof f.name !== "string") continue;
      const had = byName.get(f.name);
      if (!had) {
        // Copies, so adding a second index's counts never changes the first reply.
        byName.set(f.name, { field: f.name, count: f.count || 0, distinct: f.distinct || 0, top: (f.top || []).map((t) => Object.assign({}, t)) });
      } else {
        had.count += f.count || 0;
        had.distinct = Math.max(had.distinct, f.distinct || 0);
        for (const entry of f.top || []) {
          const same = had.top.find((t) => t.value === entry.value);
          if (same) same.count += entry.count || 0;
          else had.top.push(Object.assign({}, entry));
        }
      }
    }
  }
  return Array.from(byName.values()).sort((a, b) => b.count - a.count);
}

// A link to this search. `freeze` turns a relative range into the absolute times it
// means right now, so the link shows the same events later.
export function shareHash(href, state, freeze, nowMs) {
  let range = state.range;
  if (freeze) {
    const resolved = resolveRange(range, nowMs === undefined ? Date.now() : nowMs);
    range = { start: toIso(resolved.startMs), end: toIso(resolved.endMs) };
  }
  const patch = urlPatch(Object.assign({}, state, { range, eventId: null }));
  const query = {};
  for (const key of Object.keys(patch)) if (patch[key] !== null && patch[key] !== undefined) query[key] = patch[key];
  return href("/search", query);
}

// The panel "add to dashboard" appends. The chart type follows the result's shape.
export function dashboardPanel(title, text, result, existingPanels) {
  const chart = chartFor(result, text);
  const names = stageNames(text || "");
  let kind = "table";
  if (chart && chart.type === "time") kind = "timechart";
  else if (chart && chart.type === "bars") kind = names.includes("top") || names.includes("rare") ? "top" : "bar";
  else if (resultKind(result) === "table" && result.rows.length === 1 && result.columns.length === 1) kind = "stat";
  const bottom = (existingPanels || []).reduce((max, p) => Math.max(max, (p.y || 0) + (p.h || 0)), 0);
  return { title, query: queryText(text), chart: kind, x: 0, y: bottom, w: 6, h: 4, range: null };
}

// Where "create rule from this query" goes; the rule editor reads these parameters.
export function ruleDraftQuery(text, range) {
  return { query: queryText(text), start: range.start, end: range.end, from: "search" };
}

// How many rows an exported file holds: the lines of a JSON lines file, the records
// of a CSV file after its header (a quoted cell may hold line breaks of its own).
export function exportRows(text, format) {
  const body = String(text || "");
  const csv = format !== "jsonl";
  let records = 0;
  let quoted = false;
  let open = false;
  for (let i = 0; i < body.length; i += 1) {
    const code = body.charCodeAt(i);
    if (csv && code === 34) quoted = !quoted; // a doubled quote inside a cell flips twice
    if (code === 10 && !quoted) {
      if (open) records += 1;
      open = false;
    } else if (code !== 13 && code !== 32 && code !== 9) {
      open = true;
    }
  }
  if (open) records += 1;
  return csv ? Math.max(0, records - 1) : records;
}

// What to say once an export has arrived whole as a download. The server says before
// the first row whether the file holds every match: `more` is its X-Trailgrep-More
// header ("true", "false" or "unknown"), `note` X-Trailgrep-Note, `cap`
// X-Trailgrep-Row-Cap, and `rows` is what the file holds. "unknown" means the file is
// whole exactly when it holds fewer rows than the cap. A server that says nothing
// (the header is missing) is taken at its file. `partial` is X-Trailgrep-Partial:
// "true" when the search stopped early and the rows are made from a part of the events
// that match, which the server can say of a file it does not call cut.
export function exportVerdict(more, note, cap, rows, partial) {
  const advice = note || "Narrow the time range or add a filter.";
  if (partial === "true") {
    return { cut: true, message: "Export downloaded, but the file is made from a part of the events that match, so a count in it is short. " + advice };
  }
  if (more === "true") {
    return { cut: true, message: "Export downloaded, but the file does not hold every matching row. " + advice };
  }
  if (more === "unknown") {
    const most = Number(cap);
    if (!(Number.isFinite(most) && most > 0 && rows < most)) {
      return { cut: true, message: "Export downloaded with " + rows + " rows, the most an export holds, so more rows may match. " + advice };
    }
  }
  return { cut: false, message: "Export downloaded" };
}

export function exportFileName(format, nowMs) {
  const stamp = toIso(nowMs === undefined ? Date.now() : nowMs).replace(/[-:]/g, "").replace(/\.\d+Z$/, "Z");
  return "trailgrep-search-" + stamp + (format === "jsonl" ? ".jsonl" : ".csv");
}
