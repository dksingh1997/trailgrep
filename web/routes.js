// The one place pages are registered. To add a page: write an ES module under
// web/pages/<area>/ that exports render(ctx), then add one entry to ROUTES below.
//
// Entry fields:
//   path         hash path pattern; ":name" is a parameter, "*rest" takes the remainder
//   load         () => import("./pages/<area>/<file>.js"); loaded on first visit
//   title        shown in the browser tab as "<title> · Trailgrep"
//   nav          id of the navigation item to mark as current
//   permissions  the caller needs any one of these, otherwise a "no access" page shows
//   layout       "app" (default: rail and top bar) or "bare" (sign-in, first run)
//   public       true when the page works signed out
//
// The first matching entry wins, so put "/alerts/playbooks" before "/alerts/:id".

// Left navigation, in the order of docs/spec/product.md section 3. An item is hidden
// when the caller holds none of its permissions. Every name here is in the server's
// catalogue (src/trailgrep/auth/permissions.py): saved queries, reports and compliance
// packs are covered by dashboards:read; playbooks are read with settings:read or
// alerts:write and their runs with alerts:read, so they sit under Alerts.
export const NAV = Object.freeze([
  { id: "home", label: "Home", path: "/", icon: "home", permissions: [] },
  { id: "search", label: "Search", path: "/search", icon: "search", permissions: ["query:run"] },
  { id: "alerts", label: "Alerts", path: "/alerts", icon: "bell", permissions: ["alerts:read", "cases:read"] },
  { id: "detections", label: "Detections", path: "/detections", icon: "shield", permissions: ["rules:read"] },
  { id: "connections", label: "Connections", path: "/connections", icon: "plug", permissions: ["connections:read"] },
  { id: "entities", label: "Entities", path: "/entities", icon: "users", permissions: ["entities:read"] },
  { id: "dashboards", label: "Dashboards", path: "/dashboards", icon: "dashboard", permissions: ["dashboards:read"] },
  { id: "library", label: "Library", path: "/library", icon: "book", permissions: ["dashboards:read", "lookups:read"] },
  {
    id: "settings",
    label: "Settings",
    path: "/settings",
    icon: "gear",
    permissions: ["users:read", "users:manage", "keys:read", "keys:manage", "sinks:read", "indexes:read", "settings:read", "settings:write", "usage:read", "audit:read", "agents:use", "health:read"],
  },
]);

function navPermissions(id) {
  return NAV.find((item) => item.id === id).permissions;
}

export const ROUTES = [
  // Signed out
  { path: "/login", load: () => import("./pages/auth/login.js"), title: "Sign in", layout: "bare", public: true },
  { path: "/setup", load: () => import("./pages/auth/setup.js"), title: "Set up Trailgrep", layout: "bare", public: true },

  // Signed in
  { path: "/", load: () => import("./pages/home/index.js"), title: "Home", nav: "home" },
  { path: "/search", load: () => import("./pages/search/index.js"), title: "Search", nav: "search", permissions: ["query:run"] },
  // The caller's own sign-in: every signed-in person may open it.
  { path: "/account", load: () => import("./pages/account/index.js"), title: "Account", nav: "" },
  { path: "/dev/components", load: () => import("./pages/dev/components.js"), title: "Components", nav: "" },

  // A detail route goes above the list route it would otherwise be taken for.
  { path: "/alerts", load: () => import("./pages/alerts/list.js"), title: "Alerts", nav: "alerts", permissions: navPermissions("alerts") },
  { path: "/alerts/cases", load: () => import("./pages/cases/list.js"), title: "Cases", nav: "alerts", permissions: navPermissions("alerts") },
  { path: "/alerts/cases/:id", load: () => import("./pages/cases/detail.js"), title: "Case", nav: "alerts", permissions: navPermissions("alerts") },
  { path: "/alerts/playbooks", load: () => import("./pages/playbooks/index.js"), title: "Playbooks", nav: "alerts", permissions: ["settings:read", "alerts:write"] },
  { path: "/alerts/playbooks/new", load: () => import("./pages/playbooks/editor.js"), title: "New playbook", nav: "alerts", permissions: ["settings:write"] },
  { path: "/alerts/playbooks/runs/:id", load: () => import("./pages/playbooks/run.js"), title: "Playbook run", nav: "alerts", permissions: ["alerts:read"] },
  { path: "/alerts/playbooks/:id/edit", load: () => import("./pages/playbooks/editor.js"), title: "Edit playbook", nav: "alerts", permissions: ["settings:write"] },
  { path: "/alerts/playbooks/:id", load: () => import("./pages/playbooks/detail.js"), title: "Playbook", nav: "alerts", permissions: ["settings:read", "alerts:write"] },
  { path: "/alerts/:id", load: () => import("./pages/alerts/detail.js"), title: "Alert", nav: "alerts", permissions: navPermissions("alerts") },
  { path: "/detections", load: () => import("./pages/detections/index.js"), title: "Detections", nav: "detections", permissions: navPermissions("detections") },
  { path: "/detections/new", load: () => import("./pages/detections/editor.js"), title: "New rule", nav: "detections", permissions: navPermissions("detections") },
  { path: "/detections/:id/edit", load: () => import("./pages/detections/editor.js"), title: "Edit rule", nav: "detections", permissions: navPermissions("detections") },
  { path: "/detections/:id", load: () => import("./pages/detections/detail.js"), title: "Rule", nav: "detections", permissions: navPermissions("detections") },
  { path: "/connections/new", load: () => import("./pages/connections/setup.js"), title: "Connect a source", nav: "connections", permissions: ["connections:write"] },
  { path: "/connections/:id", load: () => import("./pages/connections/detail.js"), title: "Connection", nav: "connections", permissions: navPermissions("connections") },
  { path: "/connections", load: () => import("./pages/connections/index.js"), title: "Connections", nav: "connections", permissions: navPermissions("connections") },
  { path: "/entities", load: () => import("./pages/entities/index.js"), title: "Entities", nav: "entities", permissions: navPermissions("entities") },
  { path: "/entities/:kind/:value", load: () => import("./pages/entities/detail.js"), title: "Entity", nav: "entities", permissions: navPermissions("entities") },
  { path: "/dashboards", load: () => import("./pages/dashboards/index.js"), title: "Dashboards", nav: "dashboards", permissions: navPermissions("dashboards") },
  { path: "/dashboards/reports", load: () => import("./pages/reports/index.js"), title: "Reports", nav: "dashboards", permissions: navPermissions("dashboards") },
  { path: "/dashboards/reports/new", load: () => import("./pages/reports/form.js"), title: "New report", nav: "dashboards", permissions: ["dashboards:write"] },
  { path: "/dashboards/reports/:id/edit", load: () => import("./pages/reports/form.js"), title: "Edit report", nav: "dashboards", permissions: ["dashboards:write"] },
  { path: "/dashboards/reports/:id", load: () => import("./pages/reports/detail.js"), title: "Report", nav: "dashboards", permissions: navPermissions("dashboards") },
  { path: "/dashboards/compliance", load: () => import("./pages/compliance/index.js"), title: "Compliance", nav: "dashboards", permissions: navPermissions("dashboards") },
  { path: "/dashboards/compliance/:id", load: () => import("./pages/compliance/pack.js"), title: "Compliance pack", nav: "dashboards", permissions: navPermissions("dashboards") },
  { path: "/dashboards/:id/edit", load: () => import("./pages/dashboards/editor.js"), title: "Edit dashboard", nav: "dashboards", permissions: navPermissions("dashboards") },
  { path: "/dashboards/:id", load: () => import("./pages/dashboards/view.js"), title: "Dashboard", nav: "dashboards", permissions: navPermissions("dashboards") },
  { path: "/library", load: () => import("./pages/library/index.js"), title: "Library", nav: "library", permissions: navPermissions("library") },
  { path: "/settings/users", load: () => import("./pages/settings/users.js"), title: "Users", nav: "settings", permissions: ["users:read", "users:manage"] },
  { path: "/settings/roles/:id", load: () => import("./pages/settings/role_edit.js"), title: "Role", nav: "settings", permissions: ["users:read", "users:manage"] },
  { path: "/settings/roles", load: () => import("./pages/settings/roles.js"), title: "Roles", nav: "settings", permissions: ["users:read", "users:manage"] },
  { path: "/settings/service-accounts", load: () => import("./pages/settings/service_accounts.js"), title: "Service accounts", nav: "settings", permissions: ["users:read", "users:manage"] },
  { path: "/settings/api-keys", load: () => import("./pages/settings/apikeys.js"), title: "API keys", nav: "settings", permissions: ["keys:read", "keys:manage"] },
  { path: "/settings/sso", load: () => import("./pages/settings/sso.js"), title: "Single sign-on", nav: "settings", permissions: ["settings:read"] },
  { path: "/settings/sinks", load: () => import("./pages/settings/sinks.js"), title: "Alert destinations", nav: "settings", permissions: ["sinks:read"] },
  { path: "/settings/indexes/:name", load: () => import("./pages/settings/index_detail.js"), title: "Index", nav: "settings", permissions: ["indexes:read"] },
  { path: "/settings/indexes", load: () => import("./pages/settings/indexes.js"), title: "Indexes", nav: "settings", permissions: ["indexes:read"] },
  { path: "/settings/usage", load: () => import("./pages/settings/usage.js"), title: "Usage and cost", nav: "settings", permissions: ["usage:read"] },
  { path: "/settings/alert-sla", load: () => import("./pages/settings/alert_sla.js"), title: "Alert response times", nav: "settings", permissions: ["settings:read"] },
  { path: "/settings/entity-risk", load: () => import("./pages/settings/entity_risk.js"), title: "Entity risk score", nav: "settings", permissions: ["settings:read"] },
  { path: "/settings/secrets", load: () => import("./pages/settings/secrets.js"), title: "Secrets", nav: "settings", permissions: ["settings:write"] },
  { path: "/settings/audit", load: () => import("./pages/settings/audit.js"), title: "Audit log", nav: "settings", permissions: ["audit:read"] },
  { path: "/settings/health", load: () => import("./pages/settings/health.js"), title: "Health", nav: "settings", permissions: ["health:read"] },
  { path: "/settings/ai", load: () => import("./pages/settings/ai.js"), title: "AI and MCP", nav: "settings", permissions: ["agents:use"] },
  { path: "/settings", load: () => import("./pages/settings/index.js"), title: "Settings", nav: "settings", permissions: navPermissions("settings") },
];
