// Pieces the Playbooks pages share: the off switch, the table of runs, how one step of
// a run is shown, and the dialog that asks for a run (or a dry run) of a playbook.

import { h } from "../../lib/dom.js";
import { isWebLink, printable } from "../../lib/safe.js";
import { badge, button, checkbox, codeBlock, form, input, kvList, modal, notice, table, textarea, toast } from "../../components/index.js";
import { errInfo, fieldError, timeAgo } from "../alerts/kit.js";
import { undoFact } from "./facts.js";
import { inputNames, riskWord, runBody, runStatus, stepStatus, usesAlert } from "./model.js";

export const runHref = (ctx, id) => ctx.href("/alerts/playbooks/runs/" + encodeURIComponent(id));
export const playbookHref = (ctx, id) => ctx.href("/alerts/playbooks/" + encodeURIComponent(id));

export function riskBadge(risk) {
  return badge(riskWord(risk), { tone: risk === "high" ? "danger" : "neutral", title: risk === "high" ? "This step changes another system. It always waits for a second person's approval." : "This step changes only Trailgrep's own records or sends a message." });
}

// The off switch. Switched off, no run starts and none is approved; the notice says
// who switched it off and why. `onChange` is called after a change with the new state.
export function offSwitch(ctx, settings, onChange) {
  const canWrite = ctx.can("settings:write");
  const s = settings || {};

  function ask(enabled) {
    const reason = textarea({ label: "Reason", name: "reason", rows: 2, required: !enabled, hint: enabled ? "Optional. It is kept in the audit log." : "Shown to everyone who opens Playbooks, and kept in the audit log." });
    const sure = enabled ? null : checkbox({ label: "Runs that wait for approval stay waiting and cannot be approved until playbooks are switched on again.", name: "sure" });
    const dialog = modal({
      title: enabled ? "Switch playbooks on" : "Switch all playbooks off",
      size: "md",
      body: form({
        fields: [reason, sure],
        submitLabel: enabled ? "Switch on" : "Switch off",
        danger: !enabled,
        failLabel: enabled ? "Could not switch playbooks on" : "Could not switch playbooks off",
        secondary: { label: "Cancel", onClick: () => dialog.close() },
        validate: (values) => (!enabled && !values.sure ? { sure: "Tick the box to confirm." } : null),
        async onSubmit(values) {
          try {
            const next = await ctx.api.putPlaybookSettings({ enabled, reason: String(values.reason || "").trim() || null });
            dialog.close();
            toast(enabled ? "Playbooks are on." : "Playbooks are off. No run starts until they are switched on again.", { kind: "success" });
            if (onChange) onChange(next);
          } catch (err) {
            throw fieldError(err);
          }
        },
      }),
      initialFocus: reason.control,
    });
  }

  if (s.enabled === false) {
    const who = s.changed_by ? " Switched off by " + s.changed_by + "." : "";
    return notice("Playbooks are switched off" + (s.reason ? ": " + s.reason : ".") + who + " No run starts and none is approved until they are switched on again.", { tone: "danger", action: canWrite ? { label: "Switch on", onClick: () => ask(true) } : null });
  }
  if (!canWrite) return null;
  return h("div", { class: "playbooks-off" }, h("span", { class: "muted" }, "Playbooks are on. In an emergency one switch stops every playbook from starting or being approved."), button({ label: "Switch all playbooks off", size: "sm", variant: "danger", onClick: () => ask(false) }));
}

// A table of runs. `playbook: true` adds the playbook's name (the list of all runs).
export function runsTable(ctx, runs, opts) {
  const o = opts || {};
  const columns = [
    { key: "requested_at", label: "Asked for", width: 130, render: (run) => h("a", { href: runHref(ctx, run.id), "aria-label": "Open the run of " + (run.playbook_name || "the playbook") + " from " + (run.requested_at || "") }, timeAgo(run.requested_at)) },
    o.playbook ? { key: "playbook_name", label: "Playbook", render: (run) => h("span", { class: "truncate", title: run.playbook_name || "" }, run.playbook_name || run.playbook_id) } : null,
    { key: "status", label: "Status", width: 170, render: (run) => badge(runStatus(run.status).label, { tone: runStatus(run.status).tone }) },
    { key: "requested_by", label: "Asked by", width: 150, render: (run) => h("span", { class: "truncate", title: run.requested_by || "" }, run.requested_by || (run.trigger === "alert" ? "A matching alert" : "")) },
    { key: "alert_id", label: "Alert", width: 140, render: (run) => (run.alert_id ? h("span", { class: "mono truncate", title: run.alert_id }, run.alert_id) : h("span", { class: "muted" }, "None")) },
    { key: "steps", label: "Steps", primary: true, minWidth: 200, render: (run) => h("span", { class: "muted truncate" }, (run.steps || []).map((step) => stepStatus(step.status).label).join(", ")) },
  ].filter(Boolean);
  return table({ columns, rows: runs, rowKey: "id", label: o.label || "Playbook runs", onRowClick: (run) => ctx.navigate("/alerts/playbooks/runs/" + encodeURIComponent(run.id)) });
}

function requestBlock(request) {
  const headers = request.headers || {};
  const lines = [String(request.method || "") + " " + String(request.url || "")].concat(Object.keys(headers).map((name) => name + ": " + printable(headers[name], 400)));
  if (request.body !== undefined && request.body !== null && request.body !== "") lines.push("", typeof request.body === "string" ? request.body : JSON.stringify(request.body, null, 2));
  if (request.truncated) lines.push("", "(the body is longer; only its start is kept)");
  const answered = typeof request.status === "number" ? ", answered " + request.status : "";
  return codeBlock(lines.join("\n"), { label: request.sent === false ? "Would send" : "Sent" + answered, wrap: true });
}

// What a step kept or gave back, one line each. The address of a ticket is a link.
function detailItems(detail) {
  return Object.keys(detail).map((key) => {
    const value = detail[key];
    if (key === "url" && isWebLink(value)) return { key, value: h("a", { href: value, target: "_blank", rel: "noopener noreferrer" }, value) };
    return { key, value: value !== null && typeof value === "object" ? JSON.stringify(value) : value };
  });
}

// One step of a run or of a dry run: what it is, how far it got, and what it sent or
// would send. Secrets in a request arrive already masked by the server. With the action
// catalogue (`actions`) a step that changes another system also says how to undo it.
export function stepCard(step, number, actions) {
  const status = stepStatus(step.status);
  const detail = step.detail && typeof step.detail === "object" ? detailItems(step.detail) : [];
  const action = (actions || []).find((a) => a.name === step.action);
  // Nothing to take back for a step that did not run or did not get through.
  const undo = action && !["skipped", "failed", "error"].includes(step.status) ? undoFact(action, actions) : null;
  return h(
    "li",
    { class: "playbooks-step" },
    h(
      "div",
      { class: "playbooks-step-head" },
      h("h3", { class: "playbooks-step-title" }, number + ". " + (step.name || step.summary || step.label || step.action)),
      badge(status.label, { tone: status.tone }),
      riskBadge(step.risk),
      step.requires_approval ? badge("Needs approval", { tone: "warn" }) : null,
    ),
    h("p", { class: "muted" }, h("span", { class: "mono" }, step.action), step.name && step.summary && step.summary !== step.name ? " \u00b7 " + step.summary : "", step.attempts > 1 ? " \u00b7 " + step.attempts + " attempts" : ""),
    step.error ? h("p", { class: "playbooks-step-error" }, typeof step.error === "string" ? step.error : (step.error && step.error.message) || JSON.stringify(step.error)) : null,
    detail.length ? kvList(detail, { compact: true }) : null,
    undo,
    (step.requests || []).map(requestBlock),
  );
}

export function stepList(steps, actions) {
  return h("ol", { class: "playbooks-steps" }, (steps || []).map((step, index) => stepCard(step, index + 1, actions)));
}

// What a dry run answered: nothing was sent; each step shows what it would do.
export function dryRunView(result, actions) {
  const notes = [];
  if (result.respond_enabled === false) notes.push(notice("Playbooks are switched off, so a real run would be refused.", { tone: "warn" }));
  if (result.playbook_enabled === false) notes.push(notice("This playbook is disabled, so a real run would be refused.", { tone: "warn" }));
  notes.push(
    notice(
      result.ok === false ? "At least one step cannot be built from this alert and input. Nothing was sent." : "Nothing was sent. Every step can be built" + (result.requires_approval ? "; a real run would stop and wait for approval." : "."),
      { tone: result.ok === false ? "warn" : "ok" },
    ),
  );
  return h("div", { class: "playbooks-dry" }, notes, stepList(result.steps, actions));
}

// Ask for a run. A dry run from the same dialog shows what each step would send first.
//   runDialog(ctx, playbook, actions, {alertId, onDone(run), dryOnly})
// `dryOnly` leaves the run out: a dry run sends nothing, so it is also offered for a
// playbook that is disabled and while playbooks are switched off.
export function runDialog(ctx, playbook, actions, opts) {
  const o = opts || {};
  const dryOnly = o.dryOnly === true;
  const names = inputNames(playbook);
  const wantsAlert = usesAlert(playbook, actions);
  const alert = input({ label: "Alert id", name: "alert_id", value: o.alertId || "", mono: true, required: wantsAlert, hint: wantsAlert ? "The alert this run is about. Its steps read the alert's values." : "Optional. The alert this run is about." });
  const inputs = names.map((name) => input({ label: name, name: "input." + name, hint: "Used by the steps as {{ input." + name + " }}." }));
  const result = h("div", { class: "playbooks-dry-slot" });
  const read = () => {
    const values = {};
    names.forEach((name, index) => { values[name] = inputs[index].getValue(); });
    return runBody(alert.getValue(), values);
  };
  const showError = (err, what) => {
    const field = String(errInfo(err, "field") || "");
    const target = field === "alert_id" ? alert : inputs[names.indexOf(field.replace(/^input\./, ""))];
    if (target) target.setError(err.message);
    else result.replaceChildren(notice("Could not " + what + ": " + err.message, { tone: "danger" }));
  };
  const check = () => {
    alert.setError(wantsAlert && !String(alert.getValue()).trim() ? "This playbook needs an alert to run for." : null);
    return !(wantsAlert && !String(alert.getValue()).trim());
  };
  const dry = button({
    label: "Dry run",
    variant: dryOnly ? "primary" : "secondary",
    onClick: async () => {
      if (!check()) return;
      dry.setBusy(true);
      try {
        result.replaceChildren(dryRunView(await ctx.api.dryRunPlaybook(playbook.id, read()), actions));
      } catch (err) {
        showError(err, "do the dry run");
      } finally {
        dry.setBusy(false);
      }
    },
  });
  const run = dryOnly ? null : button({
    label: playbook.requires_approval ? "Ask for the run" : "Run",
    variant: "primary",
    icon: "play",
    onClick: async () => {
      if (!check()) return;
      run.setBusy(true);
      try {
        const made = await ctx.api.runPlaybook(playbook.id, read());
        dialog.close();
        toast(made.status === "pending_approval" ? "The run waits for approval by someone else." : "The run " + runStatus(made.status).label.toLowerCase() + ".", { kind: made.status === "failed" ? "error" : "success" });
        if (o.onDone) o.onDone(made);
        else ctx.navigate("/alerts/playbooks/runs/" + encodeURIComponent(made.id));
      } catch (err) {
        showError(err, "start the run");
      } finally {
        run.setBusy(false);
      }
    },
  });
  // Enter in a field does what the dialog is for: the run, or the dry run when that is all it offers.
  const onEnter = (event) => {
    if (event.key !== "Enter" || event.defaultPrevented || !event.target || event.target.localName !== "input") return;
    event.preventDefault();
    (run || dry).click();
  };
  let lead = null;
  if (dryOnly) lead = h("p", { class: "muted" }, "A dry run builds every step for this alert and input and shows what it would send. Nothing is sent and no run is recorded.");
  else if (playbook.requires_approval) lead = notice("This playbook has a step that waits for approval. The run stops there until someone else, whose role includes settings:write, approves it.", { tone: "info" });
  const dialog = modal({
    title: (dryOnly ? "Dry run of " : "Run ") + playbook.name,
    size: "lg",
    body: h("div", { class: "playbooks-run-form", onKeydown: onEnter }, lead, alert, inputs, result),
    footer: [button({ label: dryOnly ? "Close" : "Cancel", onClick: () => dialog.close() }), dry, run],
    initialFocus: alert.control,
  });
  return dialog;
}

// A button with a short dialog asking for one optional line of text (approve, reject,
// cancel a run).
export function decide(ctx, opts) {
  const o = opts;
  return button({
    label: o.label,
    variant: o.variant,
    onClick: () => {
      const text = textarea({ label: o.textLabel, name: "text", rows: 2, hint: "Optional. It is kept with the run." });
      const dialog = modal({
        title: o.title,
        size: "md",
        body: form({
          fields: [o.body ? h("p", null, o.body) : null, text],
          submitLabel: o.label,
          danger: o.variant === "danger",
          failLabel: "Could not " + o.what,
          secondary: { label: "Back", onClick: () => dialog.close() },
          async onSubmit(values) {
            const payload = {};
            if (String(values.text || "").trim()) payload[o.key] = String(values.text).trim();
            const run = await o.send(payload);
            dialog.close();
            toast(o.done, { kind: "success" });
            o.onDone(run);
          },
        }),
        initialFocus: text.control,
      });
    },
  });
}
