// One playbook: when it starts, its steps with their risk, what each changes and how to
// undo it (as the action catalogue says), and its runs. From here a run is asked for
// (with a dry run first, if wanted), and the playbook is changed, disabled or deleted.
// A dry run sends nothing, so it is offered to whoever may start runs (alerts:write)
// even for a playbook that is disabled, such as one just made from a template.

import { h } from "../../lib/dom.js";
import { plural } from "../../lib/format.js";
import { everyPage } from "../../lib/listing.js";
import { isSecretMarker } from "../../lib/safe.js";
import { badge, button, confirmDialog, emptyState, kvList, listCut, notice, toast } from "../../components/index.js";
import { act, loadFailure, noAccess, pageHead, section, stateSlot, timeAgo } from "../alerts/kit.js";
import { alertsNav } from "../alerts/list.js";
import { actionFacts } from "./facts.js";
import { triggerText } from "./model.js";
import { offSwitch, riskBadge, runDialog, runsTable } from "./parts.js";

function paramItems(params) {
  return Object.keys(params || {}).map((key) => {
    const value = params[key];
    if (isSecretMarker(value)) return { key, value };
    if (value !== null && typeof value === "object") return { key, value: JSON.stringify(value), mono: true };
    return { key, value: value === true ? "Yes" : value === false ? "No" : value, mono: typeof value === "string" };
  });
}

function stepCard(step, number, actions) {
  const action = actions.find((a) => a.name === step.action);
  return h(
    "li",
    { class: "playbooks-step" },
    h(
      "div",
      { class: "playbooks-step-head" },
      h("h3", { class: "playbooks-step-title" }, number + ". " + (step.name || step.label || step.action)),
      riskBadge(step.risk),
      step.requires_approval ? badge("Waits for approval", { tone: "warn" }) : null,
    ),
    h("p", { class: "muted" }, h("span", { class: "mono" }, step.action), step.label && step.name ? " \u00b7 " + step.label : "", " \u00b7 gives up after " + plural(step.timeout_seconds || 15, "second", "seconds"), step.idempotent ? " \u00b7 safe to repeat" : ""),
    actionFacts(action, actions, { stepId: step.id }),
    kvList(paramItems(step.params), { compact: true }),
  );
}

export function render(context) {
  let ctx = context;
  const id = ctx.params.id;
  const listHref = ctx.href("/alerts/playbooks");
  const canWrite = ctx.can("settings:write");
  const canRun = ctx.can("alerts:write");
  const canRuns = ctx.can("alerts:read");
  const head = pageHead({ crumbs: [{ label: "Playbooks", href: listHref }, { label: "Playbook" }], title: "Playbook" });
  const el = h("div", { class: "page playbooks-page" }, head, alertsNav(ctx, "playbooks"));
  if (!ctx.can(["settings:read", "alerts:write"])) {
    el.appendChild(noAccess(ctx, { what: "see playbooks", needs: ["settings:read", "alerts:write"] }));
    return el;
  }
  const slot = stateSlot({ class: "playbooks-detail", skeleton: { kind: "text", lines: 8 } });
  const runsSlot = stateSlot({ class: "playbooks-runs", skeleton: { kind: "table", rows: 3 } });
  el.appendChild(slot);
  let playbook = null;
  let actions = [];
  let settings = null;

  function askRun() {
    runDialog(ctx, playbook, actions, { alertId: ctx.query.alert || "" });
  }

  function askDryRun() {
    runDialog(ctx, playbook, actions, { alertId: ctx.query.alert || "", dryOnly: true });
  }

  function setEnabled(event, enabled) {
    return act(event.currentTarget, enabled ? "enable the playbook" : "disable the playbook", async () => {
      if (!enabled) {
        const ok = await confirmDialog({ title: "Disable this playbook", body: "It no longer starts, by hand or for matching alerts. Changing a playbook also cancels its runs that have not finished.", actionLabel: "Disable" });
        if (!ok) return;
      }
      await ctx.api.patchPlaybook(id, { enabled, version: playbook.version });
      toast(enabled ? "The playbook is enabled." : "The playbook is disabled.", { kind: "success" });
      await start();
    });
  }

  function remove(event) {
    return act(event.currentTarget, "delete the playbook", async () => {
      const ok = await confirmDialog({ title: "Delete this playbook", body: "Its runs that have not finished are cancelled. Finished runs stay in the list of runs. This cannot be undone.", actionLabel: "Delete", danger: true });
      if (!ok) return;
      await ctx.api.deletePlaybook(id);
      toast("Playbook deleted.", { kind: "success" });
      ctx.navigate("/alerts/playbooks");
    });
  }

  function draw() {
    const off = settings && settings.enabled === false;
    const runnable = canRun && !off && playbook.enabled !== false;
    head.setTitle(playbook.name);
    head.setSubtitle(playbook.description || "");
    head.setActions(
      runnable ? button({ label: playbook.requires_approval ? "Ask for a run" : "Run", icon: "play", variant: "primary", onClick: askRun }) : null,
      canRun ? button({ label: "Dry run", onClick: askDryRun }) : null,
      canWrite ? button({ label: "Edit", href: ctx.href("/alerts/playbooks/" + encodeURIComponent(id) + "/edit") }) : null,
      canWrite ? button({ label: playbook.enabled === false ? "Enable" : "Disable", onClick: (event) => setEnabled(event, playbook.enabled === false) }) : null,
      canWrite ? button({ label: "Delete", variant: "danger", onClick: remove }) : null,
    );
    const steps = playbook.steps || [];
    const notes = [];
    if (off) notes.push(offSwitch(ctx, settings, () => start()));
    if (playbook.enabled === false) notes.push(notice("This playbook is disabled, so it cannot be run." + (canRun ? " A dry run still shows what each step would send." : "") + (canWrite ? " Enable it to run it." : " Someone whose role includes settings:write can enable it."), { tone: "warn" }));
    if (!canRun) notes.push(notice("Starting a run or a dry run needs the permission alerts:write. Your role does not include it.", { tone: "info" }));
    const approvers = Number(playbook.approvals_required) > 1 ? Number(playbook.approvals_required) + " different people, none of them the requester, approve" : "someone other than the requester approves";
    slot.show(
      ...notes,
      section(
        "When it runs",
        kvList(
          [
            { key: "Starts", value: triggerText(playbook) },
            { key: "Approval", value: playbook.requires_approval ? "A run stops at the first step that needs approval until " + approvers + " it" : "No step needs approval" },
            { key: "At most", value: plural(playbook.max_runs_per_hour || 0, "run", "runs") + " an hour" },
            { key: "Runs, last 30 days", value: String(playbook.runs_30d === undefined ? 0 : playbook.runs_30d) },
            { key: "Changed", value: timeAgo(playbook.updated_at) },
            { key: "Changed by", value: playbook.updated_by },
          ],
          { columns: 2 },
        ),
      ),
      section("Steps", h("ol", { class: "playbooks-steps" }, steps.map((step, index) => stepCard(step, index + 1, actions))), { meta: plural(steps.length, "step", "steps") + ", run in this order" }),
      canRuns ? section("Runs", runsSlot, { meta: "Newest first" }) : null,
    );
  }

  // The newest runs; when there are more, the notice says so and reads the page after.
  async function loadRuns(from) {
    if (!canRuns) return;
    if (!from) runsSlot.loading();
    try {
      const read = await everyPage((query) => ctx.api.listPlaybookRuns(id, query, { cancelKey: "playbook-runs" }), { limit: 50, pages: 1, from });
      const runs = read.items;
      if (!runs.length) {
        const runnable = canRun && playbook.enabled !== false && !(settings && settings.enabled === false);
        runsSlot.show(
          emptyState({
            compact: true,
            title: "This playbook has not run yet",
            body: "Try a dry run first: it shows what every step would send and sends nothing.",
            action: runnable ? { label: playbook.requires_approval ? "Ask for a run" : "Run", onClick: askRun } : null,
            secondary: canRun ? { label: "Dry run", onClick: askDryRun } : null,
            note: runnable ? null : canRun ? "It cannot be run while it is disabled or while playbooks are switched off." : "Starting a run needs the permission alerts:write.",
          }),
        );
        return;
      }
      runsSlot.show(listCut(read, "run", "runs", { onMore: () => loadRuns(read) }), runsTable(ctx, runs, { label: "Runs of this playbook" }));
    } catch (err) {
      if (err.cancelled) return;
      runsSlot.fail(loadFailure(ctx, { error: err, what: "Could not load the runs", forbidden: "see playbook runs", needs: "alerts:read", onRetry: () => loadRuns() }));
    }
  }

  async function start() {
    slot.loading();
    try {
      const [found, catalogue, state] = await Promise.all([
        ctx.api.getPlaybook(id, undefined, { cancelKey: "playbook" }),
        ctx.api.listPlaybookActions(undefined, { cancelKey: "playbook-actions" }),
        ctx.api.getPlaybookSettings(undefined, { cancelKey: "playbook-settings" }),
      ]);
      playbook = found;
      actions = (catalogue && catalogue.items) || [];
      settings = state;
      draw();
      await loadRuns();
    } catch (err) {
      if (err.cancelled) return;
      head.setActions();
      slot.fail(
        loadFailure(ctx, {
          error: err,
          what: "Could not load the playbook",
          forbidden: "see this playbook",
          needs: ["settings:read", "alerts:write"],
          onRetry: start,
          missing: { what: "This playbook was not found", fix: "It may have been deleted. Open the list to see the playbooks that exist.", action: { label: "All playbooks", href: listHref } },
        }),
      );
    }
  }

  start();
  return {
    el,
    // A link may add ?alert=: the run dialog reads it when it opens.
    update(next) {
      ctx = next;
    },
    destroy() {
      for (const key of ["playbook", "playbook-actions", "playbook-settings", "playbook-runs"]) ctx.api.cancel(key);
    },
  };
}
