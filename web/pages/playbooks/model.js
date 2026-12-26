// What the Playbooks pages know, with no DOM in it.
//
// The shapes are the server's (src/trailgrep/respond, api/routes/playbooks.py):
//   a playbook   {name, description, trigger: manual | alert, match, steps, enabled,
//                 max_runs_per_hour}; a step is {id, name, action, params,
//                 timeout_seconds, requires_approval}
//   an action    comes from GET /v1/playbooks/actions with its risk and its params; a
//                high-risk action always waits for approval. `about` says what it
//                changes, `undo` names the action that takes the change back and
//                `outputs` what it gives to later steps as {{ steps.<id>.<name> }}
//   a template   comes from GET /v1/playbooks/templates: {id, name, description,
//                for_alerts, fill_in: [{step, setting, why}], undo, playbook}; its
//                `playbook` is a disabled playbook to send to POST /v1/playbooks once
//                the settings in `fill_in` are the workspace's own
//   a run        asked for with {alert_id, input}; its status is running,
//                pending_approval, approved, succeeded, failed, cancelled or rejected
//   approval     needs settings:write and cannot be given by whoever asked for the run

import { isSecretMarker, isWebLink } from "../../lib/safe.js";

const RUN_STATUS = {
  running: { tone: "info", label: "Running" },
  pending_approval: { tone: "warn", label: "Waiting for approval" },
  approved: { tone: "info", label: "Approved, running" },
  succeeded: { tone: "ok", label: "Finished" },
  failed: { tone: "danger", label: "Failed" },
  cancelled: { tone: "neutral", label: "Cancelled" },
  rejected: { tone: "neutral", label: "Rejected" },
  // Nobody decided within the time the workspace allows: the waiting steps were skipped.
  expired: { tone: "neutral", label: "Expired" },
};
const STEP_STATUS = {
  pending: { tone: "neutral", label: "Not started" },
  awaiting_approval: { tone: "warn", label: "Waiting for approval" },
  running: { tone: "info", label: "Running" },
  succeeded: { tone: "ok", label: "Done" },
  failed: { tone: "danger", label: "Failed" },
  skipped: { tone: "neutral", label: "Skipped" },
  ready: { tone: "ok", label: "Ready" },
  error: { tone: "danger", label: "Cannot be built" },
};

export const RUN_STATUSES = Object.freeze(Object.keys(RUN_STATUS));
export const SEVERITIES = Object.freeze(["critical", "high", "medium", "low", "info"]);
export const PLAYBOOK_FIELDS = Object.freeze(["name", "description", "trigger", "match", "steps", "enabled", "max_runs_per_hour"]);
export const MAX_APPROVALS = 5;

function titled(value) {
  const text = String(value || "unknown").replace(/[_-]+/g, " ");
  return text[0].toUpperCase() + text.slice(1);
}

export function runStatus(status) {
  return RUN_STATUS[status] || { tone: "neutral", label: titled(status) };
}

export function stepStatus(status) {
  return STEP_STATUS[status] || { tone: "neutral", label: titled(status) };
}

export function riskWord(risk) {
  return risk === "high" ? "High risk" : "Low risk";
}

export function triggerText(playbook) {
  if (!playbook || playbook.trigger !== "alert") return "Run by hand";
  const match = playbook.match || {};
  const parts = [];
  if ((match.severity || []).length) parts.push("severity " + match.severity.join(" or "));
  if ((match.rule_id || []).length) parts.push("rule " + match.rule_id.join(" or "));
  if ((match.tags || []).length) parts.push("tag " + match.tags.join(" or "));
  return "Runs for new alerts" + (parts.length ? " with " + parts.join(", and ") : "");
}

// The names a playbook reads from the run's input: {{ input.ticket }} -> "ticket".
export function inputNames(playbook) {
  const found = [];
  const look = (value) => {
    if (typeof value === "string") {
      const pattern = /\{\{\s*input\.([A-Za-z_][A-Za-z0-9_]*)/g;
      let hit = pattern.exec(value);
      while (hit) {
        if (!found.includes(hit[1])) found.push(hit[1]);
        hit = pattern.exec(value);
      }
    } else if (Array.isArray(value)) value.forEach(look);
    else if (value && typeof value === "object" && !isSecretMarker(value)) Object.keys(value).forEach((key) => look(value[key]));
  };
  for (const step of (playbook && playbook.steps) || []) look(step.params);
  return found;
}

// True when a run of this playbook is about an alert: a step's action needs one, or a
// step reads {{ alert... }}.
export function usesAlert(playbook, actions) {
  const byName = new Map((actions || []).map((a) => [a.name, a]));
  return ((playbook && playbook.steps) || []).some((step) => {
    const action = byName.get(step.action);
    return (action && action.needs_alert) || /\{\{\s*alert\b/.test(JSON.stringify(step.params || {}));
  });
}

// Whether this caller may approve or reject this run, and when not, why. The server
// decides in the end; this keeps a button from being offered that it would refuse.
export function approval(me, run, can) {
  if (!run || run.status !== "pending_approval") return { allowed: false, why: "" };
  if (!can("settings:write")) return { allowed: false, why: "This run waits for approval by someone whose role includes settings:write." };
  const user = (me && me.user) || {};
  const requester = run.requester || {};
  // Only the plain case is predicted: the signed-in person asked for this run themselves.
  // Every other refusal (a key that leads back to the approver, an approval already
  // given) is the server's to make, and its message is shown as it comes.
  const same = requester.kind !== "api_key" && Boolean(requester.user_id) && requester.user_id === user.id;
  if (same) return { allowed: false, why: "You asked for this run, so someone else must approve it." };
  return { allowed: true, why: "" };
}

// The text a field shows for a stored param value.
export function paramText(param, value) {
  if (value === undefined || value === null) return param.kind === "bool" ? false : "";
  if (isSecretMarker(value)) return value;
  if (param.kind === "bool") return value === true;
  if (param.kind === "map" || param.kind === "json") return typeof value === "string" ? value : JSON.stringify(value, null, 2);
  if (param.kind === "strings") return Array.isArray(value) ? value.join(", ") : String(value);
  return String(value);
}

// The reverse: what goes into the request body, or {error} when the text does not fit
// the param's kind. `undefined` means: leave the param out.
export function paramValue(param, raw) {
  if (isSecretMarker(raw)) return { value: raw };
  if (param.kind === "bool") return { value: raw === true ? true : param.required ? false : undefined };
  const text = raw === undefined || raw === null ? "" : String(raw);
  if (text.trim() === "") return param.required ? { error: "This is required." } : { value: undefined };
  if (param.kind === "map" || param.kind === "json") {
    try {
      const parsed = JSON.parse(text);
      if (param.kind === "map" && (parsed === null || typeof parsed !== "object" || Array.isArray(parsed))) return { error: "Write a JSON object, for example {\"key\": \"value\"}." };
      return { value: parsed };
    } catch (err) {
      return { error: "This is not valid JSON: " + err.message };
    }
  }
  if (param.kind === "strings") return { value: text.split(/[,\n]/).map((part) => part.trim()).filter(Boolean) };
  if (param.kind === "int") {
    const number = Number(text);
    return Number.isInteger(number) ? { value: number } : { error: "Write a whole number." };
  }
  return { value: param.kind === "secret" ? text : text.trim() };
}

// A stored step as the editor holds it: `values` is the text of each param by name.
export function stepDraft(step, action) {
  const s = step || {};
  const values = {};
  for (const param of (action && action.params) || []) values[param.name] = paramText(param, (s.params || {})[param.name] === undefined ? param.default : (s.params || {})[param.name]);
  return {
    id: s.id || "",
    name: s.name || "",
    action: s.action || (action && action.name) || "",
    values,
    timeout_seconds: s.timeout_seconds === undefined ? 15 : s.timeout_seconds,
    requires_approval: s.requires_approval === true,
  };
}

// The step as it is sent, plus what is wrong with it by field name ("params.note").
export function stepBody(draft, action) {
  const problems = {};
  const params = {};
  for (const param of (action && action.params) || []) {
    const out = paramValue(param, draft.values[param.name]);
    if (out.error) problems["params." + param.name] = out.error;
    else if (out.value !== undefined) params[param.name] = out.value;
  }
  const body = { action: draft.action, params };
  if (draft.id) body.id = draft.id;
  if (String(draft.name || "").trim()) body.name = String(draft.name).trim();
  const timeout = Number(draft.timeout_seconds);
  if (!Number.isInteger(timeout) || timeout < 1 || timeout > 60) problems.timeout_seconds = "Write a whole number of seconds from 1 to 60.";
  else body.timeout_seconds = timeout;
  // A high-risk action always waits; the key is left out so the server decides.
  if (action && action.risk !== "high") body.requires_approval = draft.requires_approval === true;
  return { body, problems };
}

function listOf(text) {
  return String(text || "").split(/[,\n]/).map((part) => part.trim()).filter(Boolean);
}

// The body of POST /v1/playbooks and PUT /v1/playbooks/{id}, and what is wrong with the
// form by field name.
export function playbookBody(draft, actions, version) {
  const byName = new Map((actions || []).map((a) => [a.name, a]));
  const problems = {};
  if (!String(draft.name || "").trim()) problems.name = "Give the playbook a name.";
  const rate = Number(draft.max_runs_per_hour);
  if (!Number.isInteger(rate) || rate < 1 || rate > 1000) problems.max_runs_per_hour = "Write a whole number from 1 to 1000.";
  const body = { name: String(draft.name || "").trim(), description: String(draft.description || "").trim(), trigger: draft.trigger === "alert" ? "alert" : "manual", enabled: draft.enabled !== false, max_runs_per_hour: rate, steps: [] };
  if (body.trigger === "alert") {
    const match = {};
    if ((draft.severity || []).length) match.severity = draft.severity.slice();
    if (listOf(draft.rule_id).length) match.rule_id = listOf(draft.rule_id);
    if (listOf(draft.tags).length) match.tags = listOf(draft.tags);
    if (!Object.keys(match).length) problems.rule_id = "Say which alerts start it: choose a severity, or name a rule or a tag.";
    body.match = match;
  }
  (draft.steps || []).forEach((step, index) => {
    const out = stepBody(step, byName.get(step.action));
    body.steps.push(out.body);
    for (const key of Object.keys(out.problems)) problems["steps." + index + "." + key] = out.problems[key];
  });
  if (!body.steps.length) problems.steps = "Add at least one step.";
  // One approval is what the server assumes, so the key is sent only when it says more.
  // Left out of a save, a playbook that needs two approvers would go back to one.
  const approvals = draft.approvals_required === undefined ? 1 : Number(draft.approvals_required);
  if (!Number.isInteger(approvals) || approvals < 1 || approvals > MAX_APPROVALS) problems.approvals_required = "Write a whole number from 1 to " + MAX_APPROVALS + ".";
  else if (approvals !== 1) body.approvals_required = approvals;
  if (version !== undefined && version !== null) body.version = version;
  return { body, problems };
}

export function draftFromPlaybook(playbook, actions) {
  const p = playbook || {};
  const byName = new Map((actions || []).map((a) => [a.name, a]));
  const match = p.match || {};
  return {
    name: p.name || "",
    description: p.description || "",
    trigger: p.trigger === "alert" ? "alert" : "manual",
    severity: (match.severity || []).slice(),
    rule_id: (match.rule_id || []).join(", "),
    tags: (match.tags || []).join(", "),
    enabled: p.enabled !== false,
    max_runs_per_hour: p.max_runs_per_hour === undefined ? 20 : p.max_runs_per_hour,
    approvals_required: p.approvals_required === undefined ? 1 : p.approvals_required,
    steps: (p.steps || []).map((step) => stepDraft(step, byName.get(step.action))),
  };
}

// The body of POST /v1/playbooks/{id}/run and .../dry-run.
export function runBody(alertId, input) {
  const body = {};
  if (String(alertId || "").trim()) body.alert_id = String(alertId).trim();
  const kept = {};
  for (const key of Object.keys(input || {})) if (String(input[key]).trim() !== "") kept[key] = String(input[key]).trim();
  if (Object.keys(kept).length) body.input = kept;
  return body;
}

// The action that takes this action's change back, when the catalogue names one:
// {name, label}, or null.
export function undoOf(action, actions) {
  const name = action && typeof action.undo === "string" ? action.undo : "";
  if (!name) return null;
  const found = (actions || []).find((a) => a.name === name);
  return { name, label: (found && found.label) || "" };
}

// The id a step has, or the one the server gives a step without one at this position.
export function stepId(step, index) {
  return (step && (step.id || step.step)) || "step-" + (index + 1);
}

// What a template asks its user to change, by step id and setting:
// {"contain": {"client_id": "the id of a Falcon API client ..."}}.
export function fillIn(template) {
  const out = {};
  for (const item of (template && template.fill_in) || []) {
    if (!item || typeof item.step !== "string" || typeof item.setting !== "string") continue;
    out[item.step] = out[item.step] || {};
    out[item.step][item.setting] = String(item.why || "");
  }
  return out;
}

// The tickets the steps of a run opened. An action that opens one gives back `url` (its
// page; null when the service sent none) and `key` (what people call it: SEC-24).
// Only an http or https address becomes a link.
export function ticketsOf(steps) {
  const found = [];
  (steps || []).forEach((step, index) => {
    const detail = step && step.detail;
    if (!detail || typeof detail !== "object" || !("url" in detail)) return;
    const key = typeof detail.key === "string" || typeof detail.key === "number" ? String(detail.key).trim() : "";
    const url = isWebLink(detail.url) ? detail.url : null;
    if (key || url) found.push({ key: key || url, url, step: stepId(step, index), action: step.action || "" });
  });
  return found;
}
