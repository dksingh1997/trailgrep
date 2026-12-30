// Playbooks: lists of steps that respond to an alert. The page shows the off switch,
// the runs that wait for someone's approval, the playbooks, the templates that ship as
// starting points (templates.js) and the latest runs.

import { h } from "../../lib/dom.js";
import { plural } from "../../lib/format.js";
import { everyPage } from "../../lib/listing.js";
import { badge, button, emptyState, listCut, table } from "../../components/index.js";
import { loadFailure, noAccess, pageHead, section, stateSlot, timeAgo } from "../alerts/kit.js";
import { alertsNav } from "../alerts/list.js";
import { triggerText } from "./model.js";
import { offSwitch, playbookHref, runsTable } from "./parts.js";
import { templateGallery } from "./templates.js";

export function render(context) {
  let ctx = context;
  const canWrite = ctx.can("settings:write");
  const canRuns = ctx.can("alerts:read");
  const newHref = ctx.href("/alerts/playbooks/new");
  const head = pageHead({
    title: "Playbooks",
    subtitle: "Steps to take for an alert: add a note, open a case, send a message, or act in another system. A step that changes another system waits until a second person approves it.",
    actions: canWrite ? [button({ label: "New playbook", icon: "plus", variant: "primary", href: newHref })] : null,
  });
  const el = h("div", { class: "page playbooks-page" }, head, alertsNav(ctx, "playbooks"));
  if (!ctx.can(["settings:read", "alerts:write"])) {
    el.appendChild(noAccess(ctx, { what: "see playbooks", needs: ["settings:read", "alerts:write"], action: canRuns ? { label: "Open alerts", href: ctx.href("/alerts") } : null }));
    return el;
  }

  const switchSlot = h("div", { class: "playbooks-switch" });
  const waitingSlot = h("div", { class: "playbooks-waiting" });
  const slot = stateSlot({ class: "playbooks-list" });
  const runsSlot = stateSlot({ class: "playbooks-runs", skeleton: { kind: "table", rows: 3 } });
  const gallery = templateGallery(ctx);
  el.append(switchSlot, waitingSlot, slot, gallery);
  if (canRuns) el.appendChild(section("Latest runs", runsSlot, { meta: "Newest first" }));

  const columns = [
    {
      key: "name",
      label: "Playbook", primary: true,
      render: (row) => h("span", { class: "playbooks-name" }, h("a", { class: "truncate", href: playbookHref(ctx, row.id), title: row.description || row.name }, row.name), row.enabled === false ? badge("Disabled") : null),
    },
    { key: "trigger", label: "Starts", width: 200, render: (row) => h("span", { class: "truncate", title: triggerText(row) }, triggerText(row)) },
    {
      key: "steps",
      label: "Steps", optional: 1,
      width: 170,
      render: (row) => {
        const steps = row.steps || [];
        const high = steps.filter((step) => step.risk === "high").length;
        return h("span", null, plural(steps.length, "step", "steps"), high ? h("span", { class: "muted" }, ", " + high + " high risk") : null);
      },
    },
    { key: "requires_approval", label: "Approval", width: 130, render: (row) => (row.requires_approval ? badge("Needs approval", { tone: "warn" }) : h("span", { class: "muted" }, "Not needed")) },
    { key: "runs_30d", label: "Runs, 30 d", width: 100, align: "right" },
    { key: "updated_at", label: "Changed", width: 110, render: (row) => timeAgo(row.updated_at) },
  ];

  function drawSwitch(settings) {
    const node = offSwitch(ctx, settings, (next) => {
      drawSwitch(next);
      loadRuns();
    });
    switchSlot.replaceChildren(...(node ? [node] : []));
    const waiting = Number(settings && settings.waiting_for_approval) || 0;
    waitingSlot.replaceChildren(
      ...(waiting && canRuns
        ? [h("p", { class: "playbooks-waiting-line" }, badge(plural(waiting, "run waits", "runs wait") + " for approval", { tone: "warn" }), " ", h("a", { href: ctx.href("/alerts/playbooks", { status: "pending_approval" }) }, "Show " + (waiting === 1 ? "it" : "them")))]
        : []),
    );
  }

  async function loadSwitch() {
    try {
      drawSwitch(await ctx.api.getPlaybookSettings(undefined, { cancelKey: "playbook-settings" }));
    } catch (err) {
      if (err.cancelled) return;
      switchSlot.replaceChildren(loadFailure(ctx, { error: err, what: "Could not read whether playbooks are switched on", forbidden: "see the playbook off switch", needs: ["settings:read", "alerts:write"], onRetry: loadSwitch }));
    }
  }

  // The runs that wait for approval are work to do: all of them are read. The latest
  // runs are the newest page; "Load more" below the notice reads the page after.
  async function loadRuns(from) {
    if (!canRuns) return;
    const status = ctx.query.status === "pending_approval" ? "pending_approval" : null;
    if (!from) runsSlot.loading();
    try {
      const read = await everyPage((query) => ctx.api.listAllPlaybookRuns(query, { cancelKey: "playbook-runs" }), status ? { query: { status }, limit: 50, from } : { limit: 20, pages: 1, from });
      const runs = read.items;
      if (!runs.length) {
        runsSlot.show(
          status
            ? emptyState({ compact: true, title: "No run waits for approval", action: { label: "Show the latest runs", href: ctx.href("/alerts/playbooks") } })
            : emptyState({ compact: true, title: "No playbook has run yet", body: "A run is started from an alert, or from a playbook's page.", secondary: ctx.can("alerts:write") ? { label: "Open alerts", href: ctx.href("/alerts") } : null, note: ctx.can("alerts:write") ? "Runs are listed here, newest first." : "Starting a run needs the permission alerts:write." }),
        );
        return;
      }
      runsSlot.show(
        status ? h("p", { class: "muted" }, "Only runs that wait for approval. ", h("a", { href: ctx.href("/alerts/playbooks") }, "Show the latest runs")) : null,
        listCut(read, "run", "runs", { onMore: () => loadRuns(read) }),
        runsTable(ctx, runs, { playbook: true, label: status ? "Runs waiting for approval" : "Latest playbook runs" }),
      );
    } catch (err) {
      if (err.cancelled) return;
      runsSlot.fail(loadFailure(ctx, { error: err, what: "Could not load the runs", forbidden: "see playbook runs", needs: "alerts:read", onRetry: () => loadRuns() }));
    }
  }

  // `from`: what Load more goes on from (lib/listing.js).
  async function load(from) {
    slot.loading();
    try {
      const page = await everyPage((query) => ctx.api.listPlaybooks(query, { cancelKey: "playbooks" }), { limit: 200, from: from && from.cursor ? from : null });
      const rows = (page && page.items) || [];
      if (!rows.length) {
        slot.show(
          emptyState({
            icon: "play",
            title: "No playbooks yet",
            body: "A playbook is a short list of steps for an alert, for example: note who picked it up, open a case and tell the on-call channel. Write your own, or start from a template below.",
            action: canWrite ? { label: "New playbook", href: newHref } : null,
            note: canWrite ? null : "Creating playbooks needs the permission settings:write.",
          }),
        );
        return;
      }
      slot.show(listCut(page, "playbook", "playbooks", { onMore: () => load(page) }), table({ columns, rows, rowKey: "id", label: "Playbooks", onRowClick: (row) => ctx.navigate("/alerts/playbooks/" + encodeURIComponent(row.id)) }));
    } catch (err) {
      if (err.cancelled) return;
      slot.fail(loadFailure(ctx, { error: err, what: "Could not load playbooks", forbidden: "see playbooks", needs: ["settings:read", "alerts:write"], onRetry: () => load() }));
    }
  }

  let shown = ctx.query.status || "";
  load();
  loadSwitch();
  loadRuns();
  return {
    el,
    update(next) {
      ctx = next;
      if ((ctx.query.status || "") !== shown) {
        shown = ctx.query.status || "";
        loadRuns();
      }
    },
    destroy() {
      ctx.api.cancel("playbooks");
      ctx.api.cancel("playbook-settings");
      ctx.api.cancel("playbook-runs");
      gallery.destroy();
    },
  };
}
