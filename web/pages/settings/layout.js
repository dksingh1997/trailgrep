// The frame every settings section shares (docs/spec/product.md section 7): the list of
// sections on the left, each shown only to a caller whose role holds its permission, and
// the section on the right. Also the small pieces the sections share: a block that
// loads, the no-permission panel and the reader of the server's flat error fields.

import { h, replace } from "../../lib/dom.js";
import { emptyState, errorPanel, listCut, skeleton } from "../../components/index.js";

// `permissions` is any-of, the same list the section's route carries in routes.js.
// In the order of the groups on the settings overview: access, data, alerting, system.
export const SECTIONS = Object.freeze([
  { id: "users", group: "access", label: "Users", path: "/settings/users", permissions: ["users:read", "users:manage"], about: "Who can sign in, and with which role." },
  { id: "roles", group: "access", label: "Roles", path: "/settings/roles", permissions: ["users:read", "users:manage"], about: "What each role can do and which data it can see." },
  { id: "service-accounts", group: "access", label: "Service accounts", path: "/settings/service-accounts", permissions: ["users:read", "users:manage"], about: "Identities for programs, with their own roles and API keys." },
  { id: "api-keys", group: "access", label: "API keys", path: "/settings/api-keys", permissions: ["keys:read", "keys:manage"], about: "Keys for scripts, pipelines and assistants." },
  { id: "sso", group: "access", label: "Single sign-on", path: "/settings/sso", permissions: ["settings:read"], about: "Sign in through your identity provider, and provision users with SCIM." },
  { id: "indexes", group: "data", label: "Indexes", path: "/settings/indexes", permissions: ["indexes:read"], about: "Profile, retention and size of each index." },
  { id: "usage", group: "data", label: "Usage and cost", path: "/settings/usage", permissions: ["usage:read"], about: "What was ingested and what it costs." },
  { id: "sinks", group: "alerting", label: "Alert destinations", path: "/settings/sinks", permissions: ["sinks:read"], about: "Where alerts are sent." },
  { id: "alert-sla", group: "alerting", label: "Alert response times", path: "/settings/alert-sla", permissions: ["settings:read"], about: "How fast an alert of each severity should be acknowledged and resolved." },
  { id: "entity-risk", group: "alerting", label: "Entity risk score", path: "/settings/entity-risk", permissions: ["settings:read"], about: "What the risk score of a user, host or address is made from." },
  { id: "secrets", group: "system", label: "Secrets", path: "/settings/secrets", permissions: ["settings:write"], about: "Which encryption key each stored secret is under, and rotating that key." },
  { id: "audit", group: "system", label: "Audit log", path: "/settings/audit", permissions: ["audit:read"], about: "Who did what, and when." },
  { id: "health", group: "system", label: "Health", path: "/settings/health", permissions: ["health:read"], about: "Whether every part of the system is working." },
  { id: "ai", group: "system", label: "AI and MCP", path: "/settings/ai", permissions: ["agents:use"], about: "The built-in analyst, and connecting your own assistant." },
]);

// The overview's groups, in order.
export const GROUPS = Object.freeze([
  { id: "access", label: "Access" },
  { id: "data", label: "Data" },
  { id: "alerting", label: "Alerting" },
  { id: "system", label: "System" },
]);

export function visibleSections(can) {
  return SECTIONS.filter((section) => can(section.permissions));
}

export function errorExtra(err, name) {
  if (!err) return undefined;
  if (err[name] !== undefined && err[name] !== null) return err[name];
  const details = err.details;
  return details && details[name] !== undefined && details[name] !== null ? details[name] : undefined;
}

// The form component reads the bad field from error.details; the server sends it flat.
// Copy it across so the message lands under its field. `rename` maps the server's field
// names to the form's ({username: "email"}).
export async function withField(promise, rename) {
  try {
    return await promise;
  } catch (err) {
    const field = errorExtra(err, "field");
    if (err && typeof field === "string" && field) {
      const leaf = field.includes(".") ? field.slice(field.lastIndexOf(".") + 1) : field;
      err.details = Object.assign({}, err.details, { field: (rename && (rename[field] || rename[leaf])) || leaf });
    }
    throw err;
  }
}

export function isForbidden(err) {
  return Boolean(err) && (err.status === 403 || err.code === "forbidden");
}

export function noAccess(what, needs, message) {
  const names = Array.isArray(needs) && needs.length ? needs.join(" or ") : null;
  return h(
    "div",
    { class: "settings-noaccess", "data-state": "forbidden" },
    emptyState({
      icon: "key",
      title: "You do not have access to " + what,
      body: message || "Your role does not include this.",
      note: names ? "Needs the permission " + names + ". An administrator can add it to your role under Settings, Roles." : "An administrator can change what your role allows under Settings, Roles.",
    }),
  );
}

// A block that fetches and draws: a skeleton first, the old content dimmed on reload,
// and on failure what failed, why, the fix and Retry (or the no-permission panel).
//
// A block that shows a list names its rows: `rows: ["API key", "API keys"]`. Its `load`
// reads the list with `everyPage` (lib/listing.js) and is handed what to go on from:
//   load: (from) => everyPage((query) => api.listApiKeys(query), { limit: 500, from })
// A list that was not read to its end then says so above what `draw` made, with Load
// more, which loads again with `from` set. `read: ([first]) => first` picks the list
// out of a load that answers more than the list.
export function loader(opts) {
  const el = h("div", { class: "settings-loader", "aria-busy": "true" });
  let seq = 0;
  let drawn = false;
  let last = null;
  async function run(onward) {
    const mine = ++seq;
    el.setAttribute("aria-busy", "true");
    if (drawn) el.classList.add("is-stale");
    else replace(el, opts.skeleton ? opts.skeleton() : skeleton({ kind: "table", rows: 5 }));
    try {
      const data = await opts.load(onward === true ? last : null);
      if (mine !== seq) return;
      drawn = true;
      last = opts.rows ? (opts.read ? opts.read(data) : data) : null;
      replace(el, opts.rows ? listCut(last, opts.rows[0], opts.rows[1], { onMore: () => run(true) }) : null, opts.draw(data));
    } catch (err) {
      if ((err && err.cancelled) || mine !== seq) return;
      drawn = false;
      const needs = errorExtra(err, "needs");
      replace(el, isForbidden(err) ? noAccess(opts.noun || "this section", needs, err.message) : errorPanel({ what: opts.what, error: err, onRetry: run }));
    }
    el.classList.remove("is-stale");
    el.setAttribute("aria-busy", "false");
  }
  el.reload = run;
  run();
  return el;
}

// settingsPage(ctx, "users", {title, lead, actions: [buttons]}, () => body)
// The body is built only when the caller holds one of the section's permissions.
export function settingsPage(ctx, id, head, body) {
  const section = SECTIONS.find((s) => s.id === id);
  const shown = visibleSections(ctx.can);
  const allowed = ctx.can(section.permissions);
  const nav = h(
    "nav",
    { class: "settings-nav", "aria-label": "Settings sections" },
    h(
      "ul",
      null,
      shown.map((s) => h("li", null, h("a", { href: ctx.href(s.path), class: "settings-nav-link" + (s.id === id ? " is-active" : ""), "aria-current": s.id === id ? "page" : null }, s.label))),
    ),
  );
  const o = head || {};
  return h(
    "div",
    { class: "page settings-page", "data-section": id },
    nav,
    h(
      "div",
      { class: "settings-main" },
      h("header", { class: "page-head" }, h("div", { class: "grow" }, h("h1", null, o.title || section.label), h("p", { class: "muted" }, o.lead || section.about)), allowed && o.actions && o.actions.length ? h("div", { class: "page-actions" }, o.actions) : null),
      allowed ? body() : noAccess(section.label.toLowerCase(), section.permissions),
    ),
  );
}

export function sectionTitle(text) {
  return h("h2", { class: "settings-h2" }, text);
}
