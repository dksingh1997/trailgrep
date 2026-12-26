// New playbook and Edit playbook.
//
// The fields of a step come from the action catalogue (GET /v1/playbooks/actions): each
// action lists its params with their kind, and the form draws one control per param. A
// secret param is a secretInput: the server never returns a stored secret, only a
// marker, and the field sends the marker back untouched unless a new value is typed.
// The server refuses a kept secret when the step's action, position or destination
// changed; its message then lands under that field.
//
// The catalogue also says what an action changes, which action undoes it and what it
// gives to later steps (facts.js). No action is known here by name.
//
// "#/alerts/playbooks/new?template=<id>" opens the editor filled in with that template's
// playbook (GET /v1/playbooks/templates); the settings the template says to change are
// marked. Nothing is saved until the form is sent, as for any new playbook.

import { h } from "../../lib/dom.js";
import { badge, button, checkbox, errorPanel, input, notice, secretInput, select, textarea, toast } from "../../components/index.js";
import { errInfo, loadFailure, noAccess, pageHead, section, stateSlot } from "../alerts/kit.js";
import { alertsNav } from "../alerts/list.js";
import { actionFacts } from "./facts.js";
import { MAX_APPROVALS, SEVERITIES, draftFromPlaybook, fillIn, playbookBody, stepDraft, stepId } from "./model.js";
import { riskBadge } from "./parts.js";
import { templateNotice } from "./templates.js";

const WORD = (text) => (text ? text[0].toUpperCase() + text.slice(1) : "");
const TEMPLATE_HINT = " Values of the alert and the run can be put in with {{ alert.title }}, {{ alert.group.NAME }}, {{ input.NAME }} or {{ run.requested_by }}.";

// `todo` is what a template says about this setting: why it has to be changed.
function paramField(param, step, at, todo) {
  const name = at + "params." + param.name;
  const label = param.name.replace(/_/g, " ");
  const help = WORD(String(param.help || "")) + (param.help && !/[.?!]$/.test(param.help) ? "." : "");
  const hint = todo ? (help ? help + " " : "") + "Fill in: " + todo + (/[.?!]$/.test(todo) ? "" : ".") : help;
  const set = (value) => { step.values[param.name] = value; };
  const value = step.values[param.name];
  if (param.kind === "secret" || param.secret) return secretInput({ label: WORD(label), name, value, required: param.required, hint, onInput: set, onChange: set });
  if (param.kind === "choice") {
    const options = (param.required ? [] : [{ value: "", label: "Not set" }]).concat((param.choices || []).map((choice) => ({ value: choice, label: WORD(String(choice).replace(/_/g, " ")) })));
    if (param.required && (value === "" || value === undefined) && options.length) set(options[0].value);
    return select({ label: WORD(label), name, value: step.values[param.name], options, hint, onChange: set });
  }
  if (param.kind === "bool") return checkbox({ label: WORD(label), name, checked: value === true, hint, onChange: set });
  if (param.kind === "map" || param.kind === "json") return textarea({ label: WORD(label), name, value, rows: 3, mono: true, required: param.required, hint: hint + " Written as JSON.", onInput: set });
  if (param.kind === "strings") return input({ label: WORD(label), name, value, required: param.required, hint: hint + " Separate several with commas.", onInput: set });
  if (param.kind === "int") return input({ label: WORD(label), name, type: "number", value, required: param.required, hint, onInput: set });
  if (param.kind === "template") return textarea({ label: WORD(label), name, value, rows: 2, required: param.required, hint: hint + TEMPLATE_HINT, onInput: set });
  return input({ label: WORD(label), name, value, required: param.required, mono: param.kind === "host", hint, onInput: set });
}

export function render(ctx) {
  const id = ctx.params.id || null;
  const templateId = !id && ctx.query.template ? String(ctx.query.template) : "";
  const listHref = ctx.href("/alerts/playbooks");
  const backHref = id ? ctx.href("/alerts/playbooks/" + encodeURIComponent(id)) : listHref;
  const head = pageHead({
    crumbs: [{ label: "Playbooks", href: listHref }, { label: id ? "Edit" : "New playbook" }],
    title: id ? "Edit playbook" : "New playbook",
    subtitle: "Say when it starts and list its steps in the order they run.",
  });
  const el = h("div", { class: "page playbooks-page" }, head, alertsNav(ctx, "playbooks"));
  if (!ctx.can("settings:write")) {
    el.appendChild(noAccess(ctx, { what: id ? "change playbooks" : "create playbooks", needs: "settings:write", action: { label: "All playbooks", href: listHref } }));
    return el;
  }
  const slot = stateSlot({ class: "playbooks-editor-slot", skeleton: { kind: "text", lines: 8 } });
  el.appendChild(slot);

  let actions = [];
  let byName = new Map();
  let version = null;
  let draft = null;
  let template = null;
  let todo = {};
  let fields = {};
  const stepsEl = h("ol", { class: "playbooks-editor-steps" });
  const matchSlot = h("div", { class: "playbooks-editor-match" });
  const errorSlot = h("div", { class: "form-error" });

  function drawMatch() {
    for (const key of ["rule_id", "tags"]) delete fields[key];
    if (draft.trigger !== "alert") {
      matchSlot.replaceChildren();
      return;
    }
    const boxes = SEVERITIES.map((level) =>
      checkbox({
        label: WORD(level),
        name: "severity." + level,
        checked: draft.severity.includes(level),
        onChange: (on) => { draft.severity = SEVERITIES.filter((s) => (s === level ? on : draft.severity.includes(s))); },
      }),
    );
    fields.rule_id = input({ label: "Rule ids", name: "rule_id", value: draft.rule_id, mono: true, hint: "Optional. Separate several with commas; * stands for any text, for example okta.*.", onInput: (v) => { draft.rule_id = v; } });
    fields.tags = input({ label: "Rule tags", name: "tags", value: draft.tags, mono: true, hint: "Optional. An alert whose rule has any of these tags starts the playbook.", onInput: (v) => { draft.tags = v; } });
    matchSlot.replaceChildren(
      h("fieldset", { class: "playbooks-editor-severity" }, h("legend", null, "Severity of the alert"), boxes),
      fields.rule_id,
      fields.tags,
      h("p", { class: "muted" }, "An alert starts the playbook when it fits every line that is filled in."),
    );
  }

  function move(index, by) {
    const next = index + by;
    if (next < 0 || next >= draft.steps.length) return;
    const [step] = draft.steps.splice(index, 1);
    draft.steps.splice(next, 0, step);
    drawSteps();
  }

  function stepRow(step, index) {
    const at = "steps." + index + ".";
    const action = byName.get(step.action);
    const pick = select({
      label: "Action",
      name: at + "action",
      value: step.action,
      options: actions.map((a) => ({ value: a.name, label: a.label + (a.risk === "high" ? " (high risk)" : "") })),
      onChange: (name) => {
        // Another action has other params; none of the old values (or kept secrets) carry over.
        draft.steps[index] = Object.assign(stepDraft({ id: step.id, name: step.name }, byName.get(name)), { action: name });
        drawSteps();
      },
    });
    const name = input({ label: "Name", name: at + "name", value: step.name, hint: "Optional. What this step is for, in your words.", onInput: (v) => { step.name = v; } });
    const timeout = input({ label: "Give up after (seconds)", name: at + "timeout_seconds", type: "number", min: 1, max: 60, value: step.timeout_seconds, onInput: (v) => { step.timeout_seconds = v === "" ? "" : Number(v); } });
    fields[at + "action"] = pick;
    fields[at + "name"] = name;
    fields[at + "timeout_seconds"] = timeout;
    const params = ((action && action.params) || []).map((param) => {
      const field = paramField(param, step, at, (todo[step.id] || {})[param.name]);
      fields[at + "params." + param.name] = field;
      return field;
    });
    let approval;
    if (action && action.risk === "high") approval = h("p", { class: "playbooks-editor-approval" }, badge("Always waits for approval", { tone: "warn" }), " This action changes another system, so a second person approves every run before it happens.");
    else approval = checkbox({ label: "Wait for approval before this step", name: at + "requires_approval", checked: step.requires_approval, hint: "The run stops here until someone other than the requester approves it.", onChange: (v) => { step.requires_approval = v; } });
    const tools = h(
      "div",
      { class: "playbooks-editor-tools" },
      index > 0 ? button({ label: "Move up", size: "sm", ariaLabel: "Move step " + (index + 1) + " up", onClick: () => move(index, -1) }) : null,
      index < draft.steps.length - 1 ? button({ label: "Move down", size: "sm", ariaLabel: "Move step " + (index + 1) + " down", onClick: () => move(index, 1) }) : null,
      draft.steps.length > 1 ? button({ label: "Remove", size: "sm", ariaLabel: "Remove step " + (index + 1), onClick: () => { draft.steps.splice(index, 1); drawSteps(); } }) : null,
    );
    return h(
      "li",
      { class: "playbooks-editor-step" },
      h("div", { class: "playbooks-step-head" }, h("h3", { class: "playbooks-step-title" }, "Step " + (index + 1)), action ? riskBadge(action.risk) : null, tools),
      h("div", { class: "playbooks-editor-row" }, pick, name),
      actionFacts(action, actions, { stepId: stepId(step, index) }),
      params,
      h("div", { class: "playbooks-editor-row" }, timeout),
      approval,
    );
  }

  function drawSteps() {
    for (const key of Object.keys(fields)) if (key.startsWith("steps.")) delete fields[key];
    stepsEl.replaceChildren(...draft.steps.map(stepRow));
  }

  function showProblems(problems) {
    let first = null;
    const loose = [];
    for (const key of Object.keys(fields)) if (fields[key] && fields[key].setError) fields[key].setError(null);
    for (const key of Object.keys(problems)) {
      const field = fields[key];
      if (field && field.setError) {
        field.setError(problems[key]);
        if (!first) first = field;
      } else loose.push(problems[key]);
    }
    errorSlot.replaceChildren(...(loose.length ? [notice(loose.join(" "), { tone: "danger" })] : []));
    if (first && first.control) first.control.focus();
    return Boolean(first) || loose.length > 0;
  }

  function showServerError(err) {
    const named = String(errInfo(err, "field") || "");
    const key = named.startsWith("match.") ? (named === "match.tags" ? "tags" : "rule_id") : named === "match" ? "rule_id" : named;
    const field = fields[key];
    if (field && field.setError) {
      errorSlot.replaceChildren();
      field.setError(err.message);
      if (field.control) field.control.focus();
      return;
    }
    errorSlot.replaceChildren(errorPanel({ what: id ? "Could not save the playbook" : "Could not create the playbook", error: err, compact: true }));
  }

  async function save(event) {
    event.preventDefault();
    const out = playbookBody(draft, actions, version);
    if (showProblems(out.problems)) return;
    fields.save.setBusy(true);
    try {
      const saved = id ? await ctx.api.updatePlaybook(id, out.body) : await ctx.api.createPlaybook(out.body);
      toast(id ? "Playbook saved." : "Playbook created. Try a dry run before the first real run.", { kind: "success" });
      ctx.navigate("/alerts/playbooks/" + encodeURIComponent(saved.id));
    } catch (err) {
      if (!err.cancelled) showServerError(err);
    } finally {
      fields.save.setBusy(false);
    }
  }

  function draw() {
    fields = {};
    fields.name = input({ label: "Name", name: "name", value: draft.name, required: true, onInput: (v) => { draft.name = v; } });
    fields.description = textarea({ label: "Description", name: "description", value: draft.description, rows: 2, hint: "Optional. When to use it and what it changes.", onInput: (v) => { draft.description = v; } });
    fields.trigger = select({
      label: "Starts",
      name: "trigger",
      value: draft.trigger,
      options: [{ value: "manual", label: "When someone runs it by hand" }, { value: "alert", label: "By itself, for every new alert that fits" }],
      onChange: (v) => { draft.trigger = v; drawMatch(); },
    });
    fields.max_runs_per_hour = input({ label: "Runs an hour at most", name: "max_runs_per_hour", type: "number", min: 1, max: 1000, value: draft.max_runs_per_hour, hint: "More runs than this in one hour are refused, so a noisy rule cannot start it without end.", onInput: (v) => { draft.max_runs_per_hour = v === "" ? "" : Number(v); } });
    fields.approvals_required = input({ label: "Approvals needed", name: "approvals_required", type: "number", min: 1, max: MAX_APPROVALS, value: draft.approvals_required, hint: "For a run that waits for approval: how many different people must approve it. The person who asked for the run never counts.", onInput: (v) => { draft.approvals_required = v === "" ? "" : Number(v); } });
    fields.enabled = checkbox({ label: "Enabled", name: "enabled", checked: draft.enabled, hint: "Disabled, it is kept but cannot be run.", onChange: (v) => { draft.enabled = v; } });
    fields.save = button({ label: id ? "Save playbook" : "Create playbook", variant: "primary", type: "submit" });
    drawMatch();
    drawSteps();
    const add = button({ label: "Add a step", icon: "plus", size: "sm", onClick: () => { draft.steps.push(stepDraft({}, actions[0])); drawSteps(); } });
    slot.show(
      id ? notice("Saving a change cancels the runs of this playbook that have not finished, because they were asked for with the steps as they were.", { tone: "info" }) : null,
      template ? templateNotice(template) : null,
      h(
        "form",
        { class: "form playbooks-editor", novalidate: true, onSubmit: save },
        section("About", [fields.name, fields.description]),
        section("When it starts", [fields.trigger, matchSlot, fields.max_runs_per_hour, fields.approvals_required, fields.enabled]),
        section("Steps", [stepsEl, add], { meta: "Run in this order; a failed step stops the run" }),
        errorSlot,
        h("div", { class: "form-actions" }, fields.save, button({ label: "Cancel", href: backHref })),
      ),
    );
  }

  async function load() {
    slot.loading();
    try {
      const [catalogue, playbook, shipped] = await Promise.all([
        ctx.api.listPlaybookActions(undefined, { cancelKey: "playbook-actions" }),
        id ? ctx.api.getPlaybook(id, undefined, { cancelKey: "playbook-edit" }) : Promise.resolve(null),
        templateId ? ctx.api.listPlaybookTemplates(undefined, { cancelKey: "playbook-templates" }) : Promise.resolve(null),
      ]);
      actions = (catalogue && catalogue.items) || [];
      byName = new Map(actions.map((a) => [a.name, a]));
      version = playbook ? playbook.version : null;
      template = templateId ? ((shipped && shipped.items) || []).find((item) => item.id === templateId) || null : null;
      if (templateId && !template) {
        slot.fail(errorPanel({ what: "This template was not found", why: "No template has the id " + templateId + ".", fix: "Open Playbooks to see the templates this server ships, or start with an empty playbook.", action: { label: "All playbooks", href: listHref } }));
        return;
      }
      todo = fillIn(template);
      draft = draftFromPlaybook(playbook || (template && template.playbook), actions);
      if (!draft.steps.length && actions.length) draft.steps.push(stepDraft({}, actions[0]));
      if (playbook) head.setTitle("Edit " + playbook.name);
      if (template) head.setTitle("New playbook from a template");
      draw();
    } catch (err) {
      if (err.cancelled) return;
      slot.fail(
        loadFailure(ctx, {
          error: err,
          what: "Could not load the playbook",
          forbidden: "change playbooks",
          needs: "settings:write",
          onRetry: load,
          missing: { what: "This playbook was not found", fix: "It may have been deleted. Open the list to see the playbooks that exist.", action: { label: "All playbooks", href: listHref } },
        }),
      );
    }
  }

  load();
  return {
    el,
    destroy() {
      ctx.api.cancel("playbook-actions");
      ctx.api.cancel("playbook-edit");
      ctx.api.cancel("playbook-templates");
    },
  };
}
