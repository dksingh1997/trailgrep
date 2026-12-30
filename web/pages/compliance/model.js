// What the Compliance pages know, with no DOM in it.
//
// A pack lists controls of a framework and, for each, the evidence an auditor asks
// about: log queries and facts read from Trailgrep itself (src/trailgrep/compliance). Building
// evidence runs them for a period as the caller. The result is evidence only; it never
// says a control is met, and every page says so.

export const PERIODS = Object.freeze([
  { value: "-7d", label: "The last 7 days" },
  { value: "-30d", label: "The last 30 days" },
  { value: "-90d", label: "The last 90 days" },
  { value: "-365d", label: "The last 12 months" },
]);

// What every Compliance page says before any evidence is built. Built evidence carries
// the server's own, longer statement, which is shown as it came.
export function statement(framework) {
  const about = framework ? "an audit against " + framework : "an audit";
  return "A pack collects evidence that can support " + about + ". It is not an audit opinion, not a certification, and not a statement that your organization meets any control. Whether a control is met is for your auditor to decide.";
}

const STATUS = {
  collected: { tone: "ok", label: "Collected" },
  empty: { tone: "neutral", label: "Nothing found" },
  not_collected: { tone: "warn", label: "Not collected" },
  error: { tone: "danger", label: "Could not be run" },
};

export function itemStatus(status) {
  return STATUS[status] || { tone: "neutral", label: String(status || "Unknown") };
}

// "4 collected, 2 with nothing found" from a summary of counts; states at zero are left out.
export function summaryText(summary) {
  const s = summary || {};
  const parts = [];
  if (s.collected) parts.push(s.collected + " collected");
  if (s.empty) parts.push(s.empty + " with nothing found");
  if (s.not_collected) parts.push(s.not_collected + " not collected");
  if (s.error) parts.push(s.error + " could not be run");
  return parts.length ? parts.join(", ") : "No evidence items";
}

// What an evidence item does not hold, as the words printed beside its status, so that a
// table with rows missing is never read as the whole answer. `truncated`: the table does
// not hold every row (it was cut at its limit or, for the tables read from the audit
// trail, changes still wait to be indexed or the search stopped early). `meta.partial`:
// the query stopped at its scan limit. `meta.approximate`: the engine estimated a part of
// the figures. The item's note says which, where the server wrote one.
export function itemMarks(item) {
  const it = item || {};
  const meta = it.meta || {};
  const out = [];
  if (it.truncated) out.push({ tone: "warn", label: "Not every row" });
  if (meta.partial) out.push({ tone: "warn", label: "Partial" });
  if (meta.approximate) out.push({ tone: "info", label: "Approximate" });
  return out;
}

// An item that lacks rows or events that match. An estimate is marked and not counted here.
function isShort(item) {
  return Boolean(item) && (item.truncated === true || Boolean(item.meta && item.meta.partial));
}

// An empty item whose search stopped early found nothing in the part it read. The server
// writes that under a collected item only, so the page says it under this one.
export function unseenNote(item) {
  if (!item || item.status === "collected" || !(item.meta && item.meta.partial)) return "";
  return "The search stopped at its scan limit before it had read every event, so matching events may exist that it did not find.";
}

// How many items of these controls lack something that matches.
export function shortCount(controls) {
  let count = 0;
  for (const control of controls || []) count += (control.items || []).filter(isShort).length;
  return count;
}

// "2 items do not hold everything that matches.", or nothing when every item is whole.
export function shortText(count) {
  if (!count) return "";
  return count === 1 ? "1 item does not hold everything that matches." : count + " items do not hold everything that matches.";
}

// The body of POST /v1/compliance/packs/{id}/evidence.
export function evidenceBody(period, control) {
  const body = { start: period || "-30d", end: "now" };
  if (control) body.controls = [control];
  return body;
}

// A file name for a download: the pack and the day the period ends.
export function fileName(evidence, extension) {
  const pack = (evidence && evidence.pack && evidence.pack.id) || "evidence";
  const day = String((evidence && evidence.period && evidence.period.end) || "").slice(0, 10);
  return [pack, "evidence", day].filter(Boolean).join("-") + "." + extension;
}

// A pack whose file is wrong: listed with the reason, and it cannot be built or scheduled.
export function isInvalid(pack) {
  return Boolean(pack) && pack.status === "invalid";
}

// Of the controls in built evidence, how many have at least one item that was collected.
export function controlCoverage(evidence) {
  const controls = (evidence && evidence.controls) || [];
  const collected = (control) => (control.summary ? control.summary.collected > 0 : (control.items || []).some((item) => item.status === "collected"));
  return { covered: controls.filter(collected).length, total: controls.length };
}

// "Evidence collected for 7 of 9 controls"
export function coverageText(evidence) {
  const c = controlCoverage(evidence);
  return "Evidence collected for " + c.covered + " of " + c.total + (c.total === 1 ? " control" : " controls");
}

// What the server found about the sources a query item reads. Platform items and items
// that read every source carry no badge: there is nothing to say about one source.
const SOURCES = {
  connected: { tone: "ok", label: "Source connected" },
  partly_connected: { tone: "warn", label: "Some sources not connected" },
  not_connected: { tone: "warn", label: "No source connected" },
  not_checked: { tone: "neutral", label: "Sources not checked" },
};

export function sourceCoverage(coverage) {
  return SOURCES[coverage] || null;
}

// "AWS CloudTrail: 2 connections, 1 active" or "Okta: not connected"
export function sourceText(source) {
  const s = source || {};
  const name = s.title || s.type || "Source";
  if (s.connected === null || s.connected === undefined) return name;
  if (!s.connected) return name + ": not connected";
  const count = Number(s.connections) || 0;
  return name + ": " + count + (count === 1 ? " connection" : " connections") + ", " + (Number(s.active) || 0) + " active";
}
