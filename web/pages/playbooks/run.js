// One run of a playbook: who asked for it, for which alert, how far each step got and
// what it sent. A run that waits for approval is approved or rejected here by someone
// whose role includes settings:write and who did not ask for it; whoever may start runs
// can cancel it.
//
// A caller with a limited data scope sees a run only when they may see its alert in
// full. Any other run answers 404, which reads as "not found or not visible".
//
// A step that opened a ticket gives back its key and address (`detail.key`,
// `detail.url`): the run lists them as links. The action catalogue, for whoever may
// read it (settings:read or alerts:write), adds how to undo a step; the page does not
// wait for it and says nothing when it cannot be read.

import { h } from "../../lib/dom.js";
import { badge, kvList, notice } from "../../components/index.js";
import { exactTime, loadFailure, noAccess, pageHead, section, stateSlot } from "../alerts/kit.js";
import { alertsNav } from "../alerts/list.js";
import { ticketLinks } from "./facts.js";
import { approval, runStatus } from "./model.js";
import { decide, playbookHref, stepList } from "./parts.js";

const OPEN = ["running", "pending_approval", "approved"];

export function render(ctx) {
  const id = ctx.params.id;
  const listHref = ctx.href("/alerts/playbooks");
  const head = pageHead({ crumbs: [{ label: "Playbooks", href: listHref }, { label: "Run" }], title: "Playbook run" });
  const el = h("div", { class: "page playbooks-page" }, head, alertsNav(ctx, "playbooks"));
  if (!ctx.can("alerts:read")) {
    el.appendChild(noAccess(ctx, { what: "see playbook runs", needs: "alerts:read" }));
    return el;
  }
  const slot = stateSlot({ class: "playbooks-run", skeleton: { kind: "text", lines: 8 } });
  el.appendChild(slot);
  const me = ctx.store.get("me");
  let run = null;
  let actions = [];

  function draw() {
    const status = runStatus(run.status);
    const may = approval(me, run, ctx.can);
    head.setTitle("Run of " + (run.playbook_name || "a playbook"));
    head.setSubtitle("Asked for by " + (run.requested_by || (run.trigger === "alert" ? "a matching alert" : "an unknown account")) + ", " + exactTime(run.requested_at));
    const done = (next) => {
      run = next;
      draw();
    };
    head.setActions(
      may.allowed
        ? decide(ctx, {
            label: "Approve",
            variant: "primary",
            title: "Approve this run",
            body: "The steps that were waiting run now, with what is shown under Steps.",
            textLabel: "Comment",
            key: "comment",
            what: "approve the run",
            done: "Approved. The waiting steps ran.",
            send: (payload) => ctx.api.approvePlaybookRun(id, payload),
            onDone: done,
          })
        : null,
      may.allowed
        ? decide(ctx, { label: "Reject", title: "Reject this run", body: "The steps that were waiting do not run.", textLabel: "Reason", key: "reason", what: "reject the run", done: "Rejected. The waiting steps did not run.", send: (payload) => ctx.api.rejectPlaybookRun(id, payload), onDone: done })
        : null,
      ctx.can("alerts:write") && OPEN.includes(run.status)
        ? decide(ctx, { label: "Cancel the run", variant: "danger", title: "Cancel this run", body: "Steps that have not run yet do not run. What already ran is not undone.", textLabel: "Reason", key: "reason", what: "cancel the run", done: "The run was cancelled.", send: (payload) => ctx.api.cancelPlaybookRun(id, payload), onDone: done })
        : null,
    );
    const input = run.input && typeof run.input === "object" ? Object.keys(run.input) : [];
    const needed = Number(run.approvals_required) || 0;
    const given = Array.isArray(run.approvals) ? run.approvals : [];
    const expired = run.status === "expired";
    const facts = [
      { key: "Status", value: badge(status.label, { tone: status.tone }) },
      { key: "Playbook", value: run.playbook_name, href: ctx.can(["settings:read", "alerts:write"]) ? playbookHref(ctx, run.playbook_id) : null },
      { key: "Alert", value: run.alert_id || "None", href: run.alert_id ? ctx.href("/alerts/" + encodeURIComponent(run.alert_id)) : null },
      { key: "Started by", value: run.trigger === "alert" ? "A matching alert" : "By hand" },
      { key: "Input", value: input.length ? input.map((name) => name + ": " + String(run.input[name])).join(", ") : "None" },
      ticketLinks(run.steps) ? { key: "Tickets", value: ticketLinks(run.steps) } : null,
      // A playbook can ask for more than one approver: who has approved, and how many more.
      needed > 1 ? { key: "Approvals", value: given.length + " of " + needed + (given.length ? ": " + given.map((item) => item.by + ", " + exactTime(item.at) + (item.comment ? ". " + item.comment : "")).join("; ") : "") + (run.approvals_remaining ? " (" + run.approvals_remaining + " more needed)" : "") } : null,
      needed <= 1 && run.approved_by ? { key: "Approved by", value: run.approved_by + ", " + exactTime(run.approved_at) + (run.approval_comment ? ". " + run.approval_comment : "") } : null,
      run.status === "pending_approval" && run.expires_at ? { key: "Waits until", value: exactTime(run.expires_at) + ". After that the run expires and its waiting steps are skipped." } : null,
      run.expired_at ? { key: "Expired", value: exactTime(run.expired_at) } : null,
      run.rejected_by ? { key: "Rejected by", value: run.rejected_by + (run.reason ? ". " + run.reason : "") } : null,
      run.cancelled_by ? { key: "Cancelled by", value: run.cancelled_by + (run.reason ? ". " + run.reason : "") } : null,
      !run.rejected_by && !run.cancelled_by && run.reason ? { key: "Reason", value: run.reason } : null,
      run.finished_at ? { key: "Finished", value: exactTime(run.finished_at) } : null,
    ];
    const error = run.error ? (typeof run.error === "string" ? run.error : run.error.message || JSON.stringify(run.error)) : "";
    slot.show(
      run.status === "pending_approval" && !may.allowed ? notice(may.why, { tone: "info" }) : null,
      run.status === "pending_approval" && may.allowed ? notice("This run waits for your decision. Read the steps below before you approve.", { tone: "warn" }) : null,
      // An expired run did not fail: nobody decided in time. The server says how long it waited.
      expired ? notice(error || "Nobody approved this run in time, so it expired and its remaining steps were skipped. Request a new run if it is still needed.", { tone: "warn" }) : null,
      error && !expired ? notice("The run failed: " + error, { tone: "danger" }) : null,
      section("About this run", kvList(facts, { columns: 2 })),
      section("Steps", stepList(run.steps, actions), { meta: "In the order they run" }),
    );
  }

  async function load() {
    slot.loading();
    try {
      run = await ctx.api.getPlaybookRun(id, undefined, { cancelKey: "playbook-run" });
      draw();
    } catch (err) {
      if (err.cancelled) return;
      head.setActions();
      slot.fail(
        loadFailure(ctx, {
          error: err,
          what: "Could not load the run",
          forbidden: "see this run",
          needs: "alerts:read",
          onRetry: load,
          missing: { what: "This run was not found, or it is not visible to your role", fix: "A run is shown only to those who may see its alert in full. Open the list to see the runs you can see.", action: { label: "All playbooks", href: listHref } },
        }),
      );
    }
  }

  async function loadActions() {
    if (!ctx.can(["settings:read", "alerts:write"])) return;
    try {
      const catalogue = await ctx.api.listPlaybookActions(undefined, { cancelKey: "playbook-run-actions" });
      actions = (catalogue && catalogue.items) || [];
      // Drawn again only when it adds something: a step of this run that can be undone.
      if (run && (run.steps || []).some((step) => actions.some((a) => a.name === step.action && a.undo))) draw();
    } catch (err) {
      // How to undo a step is an extra; the run is shown without it.
    }
  }

  load();
  loadActions();
  return {
    el,
    destroy() {
      ctx.api.cancel("playbook-run");
      ctx.api.cancel("playbook-run-actions");
    },
  };
}
