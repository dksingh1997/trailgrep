// The pages of the Dashboards area: dashboards, scheduled reports and compliance
// evidence. All three read with dashboards:read.

import { areaNav } from "../alerts/kit.js";

export function dashboardsNav(ctx, current) {
  return areaNav(
    "Dashboards, reports and compliance",
    [
      { id: "dashboards", label: "Dashboards", href: ctx.href("/dashboards") },
      { id: "reports", label: "Reports", href: ctx.href("/dashboards/reports") },
      { id: "compliance", label: "Compliance", href: ctx.href("/dashboards/compliance") },
    ],
    current,
  );
}
