// Reports: queries, dashboards and compliance packs run on a schedule. The list shows
// when each runs, where its output goes, who it runs as and how the last run went.

import { h } from "../../lib/dom.js";
import { everyPage } from "../../lib/listing.js";
import { badge, button, emptyState, listCut, table } from "../../components/index.js";
import { loadFailure, noAccess, pageHead, stateSlot, timeAgo } from "../alerts/kit.js";
import { dashboardsNav } from "../dashboards/nav.js";
import { deliveryText, runTone, runWord } from "./model.js";

export function render(ctx) {
  const canWrite = ctx.can("dashboards:write");
  const newHref = ctx.href("/dashboards/reports/new");
  const head = pageHead({
    title: "Reports",
    subtitle: "Run queries, dashboards and compliance packs on a schedule. Every run is kept for download and can also be sent by email or written to object storage.",
    actions: canWrite ? [button({ label: "New report", icon: "plus", variant: "primary", href: newHref })] : null,
  });
  const el = h("div", { class: "page reports-page" }, head, dashboardsNav(ctx, "reports"));
  if (!ctx.can("dashboards:read")) {
    el.appendChild(noAccess(ctx, { what: "see reports", needs: "dashboards:read" }));
    return el;
  }

  const slot = stateSlot({ class: "reports-list" });
  el.appendChild(slot);

  const open = (row) => "/dashboards/reports/" + encodeURIComponent(row.id);
  const columns = [
    {
      key: "name",
      label: "Report", primary: true, minWidth: 200,
      render: (row) => h("span", { class: "reports-name" }, h("a", { class: "truncate", href: ctx.href(open(row)), title: row.description || row.name }, row.name), row.enabled === false ? badge("Off", { title: "The schedule is switched off. It can still be run by hand." }) : null),
    },
    { key: "schedule_text", label: "Runs", width: 160, render: (row) => h("span", { class: "truncate", title: row.schedule_text || row.schedule }, row.schedule_text || row.schedule) },
    { key: "format", label: "Format", width: 70, render: (row) => String(row.format || "").toUpperCase() },
    { key: "delivery", label: "Output", width: 170, render: (row) => h("span", { class: "truncate muted", title: deliveryText(row.delivery) }, deliveryText(row.delivery)) },
    { key: "owner", label: "Runs as", optional: 1, width: 120, render: (row) => h("span", { class: "truncate", title: row.owner || "" }, row.owner || "") },
    {
      key: "last_run_at",
      label: "Last run",
      width: 150,
      render: (row) => (row.last_status ? h("span", { class: "reports-last" }, badge(runWord(row.last_status), { tone: runTone(row.last_status) }), timeAgo(row.last_run_at)) : h("span", { class: "muted" }, "Never run")),
    },
    { key: "next_run_at", label: "Next run", width: 110, render: (row) => (row.enabled === false ? h("span", { class: "muted" }, "Off") : timeAgo(row.next_run_at)) },
  ];

  // `from`: what Load more goes on from (lib/listing.js).
  async function load(from) {
    slot.loading();
    try {
      const page = await everyPage((query) => ctx.api.listReports(query, { cancelKey: "reports" }), { limit: 200, from: from && from.cursor ? from : null });
      const rows = (page && page.items) || [];
      if (!rows.length) {
        slot.show(
          emptyState({
            icon: "dashboard",
            title: "No reports yet",
            body: "A report runs a few queries on a schedule and keeps the result, for example failed sign-ins every Monday morning.",
            action: canWrite ? { label: "New report", href: newHref } : null,
            note: canWrite ? null : "Creating reports needs the permission dashboards:write.",
          }),
        );
        return;
      }
      slot.show(listCut(page, "report", "reports", { onMore: () => load(page) }), table({ columns, rows, rowKey: "id", label: "Reports", onRowClick: (row) => ctx.navigate(open(row)) }));
    } catch (err) {
      if (err.cancelled) return;
      slot.fail(loadFailure(ctx, { error: err, what: "Could not load reports", forbidden: "see reports", needs: "dashboards:read", onRetry: () => load() }));
    }
  }

  load();
  return {
    el,
    destroy() {
      ctx.api.cancel("reports");
    },
  };
}
