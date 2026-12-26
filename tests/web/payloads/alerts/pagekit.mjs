// Shared by the page tests of the analyst areas (alerts, cases, detections, entities,
// dashboards, library): captured server payloads, API errors as the client raises them,
// and mounting a page with a fake api.

import { readFileSync } from "node:fs";
import { join } from "node:path";
import { ROOT, WEB, fixture, makeCtx } from "../../helpers.mjs";

const { errorFromResponse } = await import(join(WEB, "lib", "api.js"));

// A payload captured from the real handlers by tests/web/payloads/<area>/capture.py.
export function payload(area, name) {
  return JSON.parse(readFileSync(join(ROOT, "tests", "web", "payloads", area, name + ".json"), "utf8"));
}

const STATUS_BY_CODE = {
  forbidden: 403,
  not_found: 404,
  conflict: 409,
  version_conflict: 409,
  duplicate: 409,
  lookup_table_in_use: 409,
  tests_failed: 409,
  agent_not_configured: 503,
};

// The ApiError the client raises for a captured error body.
export function apiError(area, name, status) {
  const body = payload(area, name);
  const code = body.error && body.error.code;
  return errorFromResponse(status || STATUS_BY_CODE[code] || 400, body, "GET", "/v1/" + area);
}

export function rejects(area, name, status) {
  return () => Promise.reject(apiError(area, name, status));
}

// GET /v1/me for one of the built-in roles of the mock server.
export function me(role) {
  const all = fixture("_me.json");
  if (!all[role]) throw new Error("no role " + role + " in web/mock/_me.json");
  return JSON.parse(JSON.stringify(all[role]));
}

export function reset(document) {
  for (const id of ["app", "overlays", "toasts"]) {
    const el = document.getElementById(id);
    while (el.firstChild) el.removeChild(el.firstChild);
  }
}

// Render a page module into #app. Returns {ctx, page, el, names()} where names() lists
// the api calls made so far.
export async function mount(document, mod, options) {
  reset(document);
  const o = options || {};
  const ctx = await makeCtx(Object.assign({}, o, { me: o.me || me(o.role || "admin") }));
  const out = mod.render(ctx);
  const page = out && out.el ? out : { el: out, update() {}, destroy() {} };
  document.getElementById("app").appendChild(page.el);
  return { ctx, page, el: page.el, names: () => ctx.calls.map((c) => c.name), calls: (name) => ctx.calls.filter((c) => c.name === name) };
}

export function overlays(document) {
  return document.getElementById("overlays");
}

export function toasts(document) {
  return document.getElementById("toasts");
}
