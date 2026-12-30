// The Playbooks block of the alert page: the runs that were asked for this alert, and
// the way to ask for another. Choosing a playbook opens the run dialog (parts.js) with
// the alert filled in.
//
// A caller whose data scope hides part of the alert cannot start a run for it (the
// server answers 404), so the block says so instead of offering the button.

import { h } from "../../lib/dom.js";
import { everyPage } from "../../lib/listing.js";
import { badge, button, emptyState, listCut, modal, skeleton } from "../../components/index.js";
import { errInfo, isForbidden, section, timeAgo } from "../alerts/kit.js";
import { runStatus } from "./model.js";
import { riskBadge, runDialog, runHref } from "./parts.js";

function choose(ctx, alert, onDone) {
  const body = h("div", { class: "playbooks-choose" }, skeleton({ lines: 3 }));
  const dialog = modal({ title: "Run a playbook for this alert", size: "md", body });

  function pick(playbook, actions) {
    dialog.close();
    runDialog(ctx, playbook, actions, { alertId: alert.id, onDone });
  }

  async function load() {
    try {
      const [page, catalogue, settings] = await Promise.all([everyPage((query) => ctx.api.listPlaybooks(query), { query: { limit: 200, enabled: "true" } }), ctx.api.listPlaybookActions(), ctx.api.getPlaybookSettings()]);
      const items = ((page && page.items) || []).filter((item) => item.enabled !== false);
      const actions = (catalogue && catalogue.items) || [];
      if (settings && settings.enabled === false) {
        body.replaceChildren(emptyState({ compact: true, title: "Playbooks are switched off", body: settings.reason || "No run starts until they are switched on again.", action: { label: "Open Playbooks", href: ctx.href("/alerts/playbooks"), onClick: () => dialog.close() } }));
        return;
      }
      if (!items.length) {
        const canWrite = ctx.can("settings:write");
        body.replaceChildren(
          emptyState({
            compact: true,
            title: "There is no playbook to run",
            body: "A playbook is a short list of steps for an alert, such as adding a note or opening a case.",
            action: canWrite ? { label: "New playbook", href: ctx.href("/alerts/playbooks/new"), onClick: () => dialog.close() } : null,
            note: canWrite ? null : "Creating playbooks needs the permission settings:write.",
          }),
        );
        return;
      }
      body.replaceChildren(
        h(
          "ul",
          { class: "playbooks-choices" },
          items.map((item) =>
            h(
              "li",
              { class: "playbooks-choice" },
              h("div", { class: "playbooks-choice-text" }, h("strong", null, item.name), item.description ? h("p", { class: "muted" }, item.description) : null, h("p", null, (item.steps || []).some((s) => s.risk === "high") ? riskBadge("high") : riskBadge("low"), item.requires_approval ? badge("Needs approval", { tone: "warn" }) : null)),
              button({ label: "Choose", size: "sm", ariaLabel: "Choose " + item.name, onClick: () => pick(item, actions) }),
            ),
          ),
        ),
      );
    } catch (err) {
      const needs = errInfo(err, "needs");
      body.replaceChildren(h("p", { class: "playbooks-step-error", role: "alert" }, "Could not load the playbooks: " + err.message + (isForbidden(err) && needs ? " It needs the permission " + [].concat(needs).join(" or ") + "." : "")));
    }
  }

  load();
  return dialog;
}

// alertPlaybooks(ctx, alert) -> a section node, or null when the caller can do neither
// (see runs: alerts:read; start one: alerts:write).
export function alertPlaybooks(ctx, alert) {
  const canRun = ctx.can("alerts:write");
  const partly = (alert.redacted || []).length > 0;
  const list = h("div", { class: "playbooks-alert-runs" }, skeleton({ lines: 2 }));

  // The newest runs; when the alert has more, the notice says so and reads the page after.
  async function load(from) {
    try {
      const read = await everyPage((query) => ctx.api.listAllPlaybookRuns(query, { cancelKey: "alert-playbook-runs" }), { query: { alert_id: alert.id }, limit: 10, pages: 1, from });
      const runs = read.items;
      if (!runs.length) {
        list.replaceChildren(h("p", { class: "muted" }, "No playbook has been run for this alert."));
        return;
      }
      const cut = listCut(read, "run", "runs", { onMore: () => load(read) });
      const runList = h(
        "ul",
        { class: "playbooks-alert-list" },
        runs.map((run) => h("li", null, h("a", { href: runHref(ctx, run.id) }, run.playbook_name || run.playbook_id), " ", badge(runStatus(run.status).label, { tone: runStatus(run.status).tone }), " ", timeAgo(run.requested_at))),
      );
      list.replaceChildren(...(cut ? [cut, runList] : [runList]));
    } catch (err) {
      if (err.cancelled) return;
      list.replaceChildren(h("p", { class: "playbooks-step-error", role: "alert" }, "Could not load the playbook runs: " + err.message));
    }
  }

  const start = canRun && !partly ? button({ label: "Run a playbook", size: "sm", icon: "play", onClick: () => choose(ctx, alert, () => load()) }) : null;
  const why = canRun && partly ? h("p", { class: "muted" }, "A playbook cannot be run for this alert from your account, because your role hides part of it.") : null;
  load();
  return section("Playbooks", [list, why, start]);
}
