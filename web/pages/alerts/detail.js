// One alert: why it fired, the events behind it, who is involved, what happened to it,
// and the actions an analyst takes (acknowledge, assign, close with a resolution, note,
// add to a case, create an exception, run a playbook, ask the AI analyst).
//
// A caller whose role masks fields the rule uses gets the alert with parts withheld:
// `redacted` lists them and `redacted_note` says so in a sentence. The note is shown at
// the top and every withheld part says "hidden by your role" where it would have been
// (parts.js); nothing is left blank. An alert the caller may not see at all answers 404,
// the same as one that does not exist, and the page says both.

import { h } from "../../lib/dom.js";
import { button, form, notice, severityPill, textarea, toast } from "../../components/index.js";
import { act, alertStatus, fieldError, loadFailure, noAccess, pageHead, quoteValue, section, stateSlot, timeAgo } from "./kit.js";
import { exceptionFilter, myName } from "./model.js";
import { slaBadge } from "./sla.js";
import { addToCaseDialog, assignDialog, closeDialog } from "./bulk.js";
import { analystSection, exceptionDialog } from "./actions.js";
import { REDACTED_NOTE, detailsSection, entitiesSection, eventsSection, notesList, relatedSection, timelineSection, valuesSection, whySection, withheld } from "./parts.js";
import { alertPlaybooks } from "../playbooks/alert.js";

export function render(context) {
  let ctx = context;
  const id = ctx.params.id;
  const head = pageHead({ title: "Alert", crumbs: [{ label: "Alerts", href: ctx.href("/alerts") }, { label: "Alert" }] });
  const slot = stateSlot({ class: "alerts-detail", skeleton: { lines: 8 } });
  const el = h("div", { class: "page alerts-page" }, head, slot);
  if (!ctx.can("alerts:read")) {
    slot.fail(noAccess(ctx, { what: "see alerts", needs: "alerts:read" }));
    return el;
  }

  const canWrite = ctx.can("alerts:write");
  let alert = null;
  let analyst = null;
  let playbooks = null;

  // One alert through PATCH /v1/alerts/{id}; the answer is the alert as it is now.
  async function change(body) {
    const next = await ctx.api.updateAlert(id, body);
    alert = next;
    draw();
    return next;
  }

  function quick(label, what, body, doneWord, variant) {
    return button({
      label,
      size: "sm",
      variant: variant || "secondary",
      onClick: (event) =>
        act(event.currentTarget, what, async () => {
          await change(body);
          toast(doneWord, { kind: "success" });
        }),
    });
  }

  function actions() {
    const out = [];
    if (canWrite) {
      if (alert.status === "open") out.push(quick("Acknowledge", "acknowledge the alert", { status: "acknowledged" }, "Acknowledged.", "primary"));
      if (alert.status === "closed") out.push(quick("Reopen", "reopen the alert", { status: "open" }, "Reopened."));
      const mine = myName(ctx.store.get("me"));
      if (mine && alert.assignee !== mine) out.push(quick("Assign to me", "assign the alert", { assignee: mine }, "Assigned to you."));
      out.push(button({ label: "Assign", size: "sm", onClick: () => assignDialog(ctx, { current: alert.assignee || "", send: change }) }));
      if (alert.status !== "closed") out.push(button({ label: "Close", size: "sm", onClick: () => closeDialog(ctx, { send: change }) }));
    }
    if (ctx.can("cases:write") && !alert.case_id) out.push(button({ label: "Add to case", size: "sm", onClick: () => addToCaseDialog(ctx, { ids: [alert.id], alerts: [alert], onDone: () => load() }) }));
    return out;
  }

  function notesSection() {
    const list = notesList(alert);
    if (!canWrite) return section("Notes", list, { meta: String((alert.notes || []).length) });
    const text = textarea({ label: "Add a note", name: "note", rows: 3, required: true });
    const add = form({
      fields: [text],
      submitLabel: "Add note",
      failLabel: "Could not add the note",
      async onSubmit(values) {
        try {
          await change({ note: String(values.note).trim() });
          toast("Note added.", { kind: "success" });
        } catch (err) {
          throw fieldError(err);
        }
      },
    });
    return section("Notes", [list, add], { meta: String((alert.notes || []).length) });
  }

  function draw() {
    head.setTitle(alert.title || alert.rule_name || "Alert");
    head.setSubtitle(withheld(alert, "title") ? "The alert's own title is hidden by your role. This is the name of the rule that raised it." : "");
    head.setActions(...actions());
    const exception =
      ctx.can("rules:write") && alert.rule_id
        ? button({ label: "Create exception", size: "sm", onClick: () => exceptionDialog(ctx, { ruleId: alert.rule_id, ruleName: alert.rule_name, filter: exceptionFilter(alert, quoteValue) }) })
        : null;
    const state = h("p", { class: "alerts-state" }, severityPill(alert.severity), " ", alertStatus(alert.status), " ", slaBadge(alert), h("span", { class: "muted" }, " Raised "), timeAgo(alert.created_at), alert.assignee ? h("span", { class: "muted" }, " \u00b7 Assigned to " + alert.assignee) : null);
    // The analyst block keeps its answer while the rest is redrawn after a change.
    if (!analyst && ctx.can("agents:use")) analyst = analystSection(ctx, alert, { onNote: () => load() });
    // So does the playbooks block: it holds the runs asked for this alert.
    if (!playbooks) playbooks = alertPlaybooks(ctx, alert);
    const hidden = (alert.redacted || []).length ? notice(alert.redacted_note || REDACTED_NOTE, { tone: "warn" }) : null;
    slot.show(
      hidden,
      state,
      h(
        "div",
        { class: "alerts-columns" },
        h("div", { class: "alerts-main" }, whySection(ctx, alert, exception), valuesSection(ctx, alert), eventsSection(ctx, alert), timelineSection(ctx, alert), notesSection()),
        h("div", { class: "alerts-side" }, detailsSection(ctx, alert), entitiesSection(ctx, alert), relatedSection(ctx, alert), playbooks, analyst),
      ),
    );
  }

  async function load() {
    slot.loading();
    try {
      alert = await ctx.api.getAlert(id, undefined, { cancelKey: "alert" });
      draw();
    } catch (err) {
      if (err.cancelled) return;
      head.setActions();
      slot.fail(
        loadFailure(ctx, {
          error: err,
          what: "Could not load the alert",
          forbidden: "see this alert",
          needs: "alerts:read",
          onRetry: load,
          missing: { what: "This alert was not found, or it is not visible to your role", fix: "It may have been removed, the link may be wrong, or your role's data scope may not include the events behind it. Go back to the queue to see the alerts you can see.", action: { label: "Back to alerts", href: ctx.href("/alerts") } },
        }),
      );
    }
  }

  load();
  return {
    el,
    update(next) {
      ctx = next;
    },
    destroy() {
      ctx.api.cancel("alert");
      ctx.api.cancel("alert-playbook-runs");
    },
  };
}
