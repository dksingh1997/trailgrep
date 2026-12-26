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
