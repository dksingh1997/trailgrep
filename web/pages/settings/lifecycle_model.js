// Data lifecycle, the parts that need no DOM: what an index says about its retention
// and its legal hold, when a new retention period needs the index name typed, what a
// shorter period removes, and where a refused deletion belongs on the page.
// docs/site/admin/data-lifecycle.md; src/trailgrep/queryapi/indexes.py, lifecycle/.

import { formatDateTime } from "../../lib/time.js";
import { retentionLabel } from "../connections/model.js";

const DAY_MS = 86400000;
const HOLD_OFF = Object.freeze({ on: false, reason: null, reference: null, by: null, at: null, until: null });

const dayOf = (ms) => formatDateTime(ms).split(",")[0];
const daysOrNull = (value) => (value === null || value === undefined || value === "" || !Number.isFinite(Number(value)) ? null : Number(value));

export function when(iso) {
  const ms = Date.parse(iso || "");
  return Number.isNaN(ms) ? String(iso || "") : formatDateTime(ms);
}

// `legal_hold` is {on, reason, reference, by, at, until}. An older server sent true or
// false, and an object that is off is still an object: only `on` says it is held.
export function holdOf(index) {
  const hold = index ? index.legal_hold : null;
  if (hold && typeof hold === "object") return Object.assign({}, HOLD_OFF, hold, { on: hold.on === true });
  return Object.assign({}, HOLD_OFF, { on: hold === true });
}

// "Placed by morgan on 24 Dec 2026, 12:00. Reason: Litigation notice. Reference: M-17."
export function holdWords(hold) {
  const h = hold || HOLD_OFF;
  const parts = ["Placed" + (h.by ? " by " + h.by : "") + (h.at ? " on " + when(h.at) : "") + "."];
  if (h.reason) parts.push("Reason: " + h.reason + (/[.!?]$/.test(h.reason) ? "" : "."));
  if (h.reference) parts.push("Reference: " + h.reference + ".");
  if (h.until) parts.push("To be reviewed on " + dayOf(Date.parse(h.until)) + ".");
  return parts.join(" ");
}

// The hold a 409 `legal_hold` answer carries, or null for any other error.
export function holdOfError(err) {
  if (!err || err.code !== "legal_hold") return null;
  const found = err.legal_hold || (err.details && err.details.legal_hold);
  return found && typeof found === "object" ? Object.assign({}, HOLD_OFF, found, { on: true }) : Object.assign({}, HOLD_OFF, { on: true });
}

// The period that removes events today: what the search engine holds, or, under a legal
// hold (the engine then keeps everything), the period saved here. null: nothing is
// removed. A server that does not say what the engine holds is taken at its saved period.
export function periodInForce(index) {
  if (!index) return null;
  if (holdOf(index).on || index.retention_engine_days === undefined) return daysOrNull(index.retention_days);
  return daysOrNull(index.retention_engine_days);
}

// A shorter period, or any period where everything was kept, removes events: the server
// then wants `confirm` with the name of the index (400 `confirm_required` without it).
export function needsConfirm(index, days) {
  if (days === null || days === undefined) return false;
  const before = periodInForce(index);
  return before === null || Number(days) < before;
}

// What a new, shorter period removes, as sentences for the dialog.
export function removalWords(index, days, nowMs) {
  const before = periodInForce(index);
  const period = retentionLabel(days);
  const lines = [
    (before === null ? "Now this index keeps every event." : "Now events older than " + retentionLabel(before) + " are removed.") + " With " + period + ", the search engine removes every event older than that at its next daily clean-up, and goes on doing so.",
  ];
  const cutoff = (nowMs === undefined ? Date.now() : nowMs) - Number(days) * DAY_MS;
  const earliest = Date.parse(index.earliest_at || "");
  if (Number.isNaN(earliest)) lines.push(Number(index.events) === 0 ? "The index is empty, so nothing is removed today." : "Every event with a time before " + dayOf(cutoff) + " goes.");
  else if (earliest < cutoff) lines.push("Its oldest event is from " + dayOf(earliest) + ": everything before " + dayOf(cutoff) + " goes.");
  else lines.push("Its oldest event is from " + dayOf(earliest) + ", so nothing is removed today.");
  lines.push("Removed events cannot be brought back.");
  return lines;
}

export function engineWords(index) {
  const days = daysOrNull(index.retention_engine_days);
  return days === null ? "Keeps every event" : "Removes events older than " + retentionLabel(days);
}

// retention_applied is true (the engine enforces the period), false (a change has not
// reached the engine, or a legal hold suspends the period) or null (never set here).
export function retentionState(index) {
  if (index.retention_applied === true) return { id: "applied", label: "Applied", tone: "ok", detail: "The search engine enforces this period" + (index.retention_applied_at ? ", since " + when(index.retention_applied_at) : "") + "." };
  if (index.retention_applied === false) {
    if (holdOf(index).on) return { id: "held", label: "Suspended by the legal hold", tone: "warn", detail: "The search engine keeps every event while the hold is on. The period is applied when the hold is released." };
    return { id: "pending", label: "Not applied yet", tone: "warn", detail: "The period is saved, and the search engine does not enforce it yet. The server tries again every minute." };
  }
  return { id: "unset", label: "Not set here", tone: "neutral", detail: "No period was set for this index here, so it is left as the search engine has it." };
}

// Where a refused deletion belongs: the field the server names, else by its code.
// `confirm` is the box where the index name is typed. null: it is about no one field.
const REFUSAL_FIELDS = { inexact_filter: "query", unsupported_filter: "query", filter_mismatch: "query", nothing_to_delete: "query", confirm_mismatch: "confirm", too_many_pending: "confirm", builtin_index: "confirm" };
const KNOWN_FIELDS = ["query", "start", "end", "reason", "confirm"];

export function deletionField(err) {
  if (!err) return null;
  const named = (err.details && err.details.field) || err.field;
  if (typeof named === "string" && KNOWN_FIELDS.includes(named)) return named;
  return REFUSAL_FIELDS[err.code] || null;
}

// The real request, from the preview it follows: the same filter and the same time
// range (so that an event that arrives meanwhile is not taken along), and the count the
// preview returned as `confirm`.
export function deletionBody(preview, reason) {
  const body = { query: preview.query, reason: String(reason || "").trim(), confirm: preview.count };
  if (preview.start) body.start = preview.start;
  if (preview.end) body.end = preview.end;
  return body;
}

export const DELETION_STATES = Object.freeze({
  pending: { label: "Pending", tone: "warn", about: "Hidden from every search. The search engine has not removed the events from all its index files yet." },
  applied: { label: "Applied", tone: "ok", about: "The search engine has removed the events." },
  failed: { label: "Failed", tone: "danger", about: "The search engine refused the request. Nothing is hidden and nothing was deleted." },
});

export function deletionState(item) {
  return DELETION_STATES[item && item.state] || { label: String((item && item.state) || "Unknown"), tone: "neutral", about: "" };
}

// "Events from 1 Dec 2026, 00:00 to 24 Dec 2026, 12:10" / "Events up to 24 Dec 2026, 12:10"
export function rangeWords(item) {
  if (item.start && item.end) return "From " + when(item.start) + " to " + when(item.end);
  if (item.end) return "Up to " + when(item.end);
  return item.start ? "From " + when(item.start) : "Any time";
}
