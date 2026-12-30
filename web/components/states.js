// What a panel shows when it has no data, is loading, or failed.
//
// Product rule: every screen says what to do next. An empty state always carries the
// next action; an error always says what failed, why, and the fix.

import { h } from "../lib/dom.js";
import { cutWords } from "../lib/listing.js";
import { button } from "./button.js";
import { icon } from "./icons.js";

// emptyState({title: "No data yet", body: "Connect a source to see events.",
//             action: {label: "Connect a source", href: "#/connections"}})
// `action` is required unless `note` explains why there is nothing to do.
export function emptyState(opts) {
  const o = opts || {};
  if (!o.action && !o.note) throw new Error("emptyState needs an action (or a note saying why there is none)");
  const actions = [];
  for (const a of [o.action, o.secondary]) {
    if (!a) continue;
    actions.push(button({ label: a.label, href: a.href, onClick: a.onClick, variant: a === o.action ? "primary" : "secondary", icon: a.icon }));
  }
  return h(
    "div",
    { class: "empty" + (o.compact ? " empty-compact" : "") },
    o.icon ? h("div", { class: "empty-icon" }, icon(o.icon, { size: 24 })) : null,
    h("p", { class: "empty-title" }, o.title),
    o.body ? h("p", { class: "empty-body" }, o.body) : null,
    actions.length ? h("div", { class: "empty-actions" }, actions) : null,
    o.note ? h("p", { class: "empty-note" }, o.note) : null,
  );
}

// skeleton({lines: 3}) for text; skeleton({kind: "chart", height: 160}) for a block;
// skeleton({kind: "table", rows: 6}) for rows. Announced once as "Loading".
export function skeleton(opts) {
  const o = opts || {};
  const el = h("div", { class: "skeleton skeleton-" + (o.kind || "text"), role: "status", "aria-label": o.label || "Loading" });
  if (o.kind === "chart" || o.kind === "block") {
    const block = h("div", { class: "skeleton-block" });
    block.style.height = (o.height || 160) + "px";
    el.appendChild(block);
  } else if (o.kind === "table") {
    for (let i = 0; i < (o.rows || 6); i += 1) el.appendChild(h("div", { class: "skeleton-row" }));
  } else {
    const widths = ["92%", "78%", "85%", "60%", "70%"];
    for (let i = 0; i < (o.lines || 3); i += 1) {
      const line = h("div", { class: "skeleton-line" });
      line.style.width = widths[i % widths.length];
      el.appendChild(line);
    }
  }
  return el;
}

// The fix for the error codes the API returns, in plain words.
const FIXES = {
  network: "Check that the Trailgrep server is running and reachable, then retry.",
  unauthenticated: "Sign in again.",
  forbidden: "Ask an administrator for a role that includes this, or switch to an account that has it.",
  not_found: "Check the link. It may have been deleted, or your role may not include it.",
  invalid_query: "Fix the query at the marked position and run it again.",
  rate_limited: "Wait a few seconds and retry.",
  timeout: "Narrow the time range or add a filter on an indexed field, then retry.",
  server_error: "Retry. If it keeps failing, open Settings, System health for the failing part.",
  // Codes the API server sends (src/trailgrep/api, trailgrep/auth, trailgrep/store).
  internal_error: "Retry. If it keeps failing, open Settings, System health for the failing part.",
  engine_error: "The search engine did not answer. Open Settings, System health, then retry.",
  service_unavailable: "This part of the server is not running. Open Settings, System health to see why.",
  unavailable: "This part of the server is not running. Open Settings, System health to see why.",
  csrf_failed: "Reload the page and try again.",
  account_locked: "Wait until the lock ends, or ask an administrator to unlock the account.",
  weak_password: "Choose a longer password that is not the user name.",
  invalid_request: "Correct the value and try again.",
  conflict: "Reload to see the current version, then make the change again.",
  method_not_allowed: "This version of the server does not offer this action. Update the server or the web app.",
};

// The permissions a 403 says it needs: the server sends `needs`, a list.
function neededPermissions(error) {
  const d = (error && error.details) || {};
  const list = Array.isArray(d.needs) ? d.needs : Array.isArray(d.missing) ? d.missing : typeof d.permission === "string" ? [d.permission] : [];
  return list.filter((name) => typeof name === "string" && name !== "");
}

export function fixFor(error) {
  if (!error) return FIXES.server_error;
  if (error.details && error.details.fix) return error.details.fix;
  if (error.code === "forbidden") {
    const needs = neededPermissions(error);
    if (needs.length) return "Ask an administrator for a role that includes " + needs.join(" or ") + ".";
  }
  if (error.code === "account_locked" && error.details && Number(error.details.retry_after) > 0) {
    const minutes = Math.ceil(Number(error.details.retry_after) / 60);
    return "Wait " + minutes + (minutes === 1 ? " minute" : " minutes") + ", or ask an administrator to unlock the account.";
  }
  return FIXES[error.code] || FIXES.server_error;
}

// errorPanel({what: "Could not load alerts", error, onRetry})
// errorPanel({what, why: "The bucket denied s3:ListBucket.", fix: "Add ... to the role."})
// `what` is what the user was doing; `why` defaults to the server's message; `fix`
// defaults to the known fix for the error code.
export function errorPanel(opts) {
  const o = opts || {};
  const why = o.why || (o.error && o.error.message) || "The server did not say why.";
  const fix = o.fix || fixFor(o.error);
  const code = o.error && o.error.code && o.error.code !== "error" ? o.error.code : null;
  return h(
    "div",
    { class: "error-panel" + (o.compact ? " error-compact" : ""), role: "alert" },
    h("div", { class: "error-head" }, icon("error"), h("strong", null, o.what || "Something went wrong")),
    h(
      "dl",
      { class: "error-body" },
      h("dt", null, "Why"),
      h("dd", null, why, code ? h("span", { class: "error-code mono" }, " (" + code + (o.error.status ? ", HTTP " + o.error.status : "") + ")") : null),
      h("dt", null, "Fix"),
      h("dd", null, fix),
    ),
    o.onRetry || o.action
      ? h(
          "div",
          { class: "error-actions" },
          o.onRetry ? button({ label: "Retry", icon: "refresh", size: "sm", onClick: o.onRetry }) : null,
          o.action ? button({ label: o.action.label, href: o.action.href, onClick: o.action.onClick, size: "sm" }) : null,
        )
      : null,
  );
}

// A one-line inline notice (partial results, read-only mode, demo data).
export function notice(message, opts) {
  const tone = (opts && opts.tone) || "info";
  const iconName = tone === "warn" ? "warning" : tone === "danger" ? "error" : tone === "ok" ? "ok" : "info";
  return h("div", { class: "notice notice-" + tone, role: tone === "danger" ? "alert" : "note" }, icon(iconName), h("span", { class: "grow" }, message), opts && opts.action ? button({ label: opts.action.label, href: opts.action.href, onClick: opts.action.onClick, size: "sm", variant: "ghost" }) : null);
}

// listCut(read, "API key", "API keys", {onMore}) -> the notice beside a list that is not
// all of it, or null for a list that is (so it can be appended as is). `read` is what
// `everyPage` (lib/listing.js) answered. "The first 20,000 of 90,000 API keys are shown."
// with a Load more button when the page gives `onMore` and the server can go on. A list
// that was cut and says nothing reads as the whole list.
export function listCut(read, one, many, opts) {
  const words = cutWords(read, one, many);
  if (!words) return null;
  const more = opts && opts.onMore && !read.stuck ? { label: "Load more", onClick: opts.onMore } : null;
  const el = notice(words + (opts && opts.hint ? " " + opts.hint : ""), { tone: "warn", action: more });
  el.setAttribute("data-list-cut", "true");
  return el;
}

// truthMarks(meta, {notes: true}) -> visible markers for a number, table or chart that is
// not the whole truth, or null when there is nothing to say (so it can be appended as is):
//   Partial            the read stopped early (meta.partial); the server's notes follow
//   More results exist more match than are shown (meta.more)
//   Approximate        counts are estimates (meta.approximate)
// A page that shows a result must show these: a capped count with nothing beside it reads
// as the full answer. `notes: false` leaves the notes out when the page prints them itself.
export function truthMarks(meta, opts) {
  const m = meta || {};
  const o = opts || {};
  const notes = o.notes === false ? [] : (Array.isArray(m.notes) ? m.notes : []).map(String).filter(Boolean);
  if (!m.partial && !m.more && !m.approximate && !notes.length) return null;
  const mark = (tone, label) => h("span", { class: "badge badge-" + tone + " truth-mark" }, label);
  return h(
    "div",
    { class: "truth", role: "note", "data-partial": m.partial ? "true" : null, "data-more": m.more ? "true" : null },
    m.partial ? mark("warn", "Partial") : null,
    m.more ? mark("info", "More results exist") : null,
    m.approximate ? mark("info", "Approximate") : null,
    m.partial && !notes.length && o.notes !== false ? h("span", { class: "truth-note" }, "The read stopped before it had seen everything, so these numbers are a lower bound.") : null,
    notes.map((line) => h("span", { class: "truth-note" }, line)),
  );
}
