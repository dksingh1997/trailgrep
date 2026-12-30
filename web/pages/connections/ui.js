// Small pieces every connections page draws: a block that loads, the no-permission
// panel, a connection's status, the checks of "Test access", and a field built from the
// catalog's description of it.

import { h, replace } from "../../lib/dom.js";
import { badge, checkbox, emptyState, errorPanel, input, listCut, skeleton, statusDot, secretInput } from "../../components/index.js";
import { STATUS_LABELS, connectionStatus, errorExtra, methodLabel } from "./model.js";

export function isForbidden(err) {
  return Boolean(err) && (err.status === 403 || err.code === "forbidden");
}

// What a page shows when the server says the caller may not: which permission is
// missing, and who can grant it.
export function noAccess(what, err) {
  const needs = errorExtra(err, "needs");
  const names = Array.isArray(needs) && needs.length ? needs.join(", ") : null;
  return h(
    "div",
    { class: "conn-noaccess", "data-state": "forbidden" },
    emptyState({
      icon: "key",
      title: "You do not have access to " + what,
      body: (err && err.message) || "Your role does not include this.",
      note: names ? "Needs the permission " + names + ". An administrator can add it to your role under Settings, Roles." : "An administrator can change what your role allows under Settings, Roles.",
    }),
  );
}

// A block that fetches and draws. First load: a skeleton. Reload: the old content
// stays, dimmed. Failure: what failed, why, the fix and Retry; a 403 gets the
// no-permission panel instead.
//   loader({what: "Could not load connections", noun: "connections", load, draw, skeleton})
// A block that shows a list names its rows (`rows: ["connection", "connections"]`) and
// reads it with `everyPage`: `load: (from) => everyPage(ask, { limit: 500, from })`. A
// list that was not read to its end says so above what `draw` made, with Load more.
// `read` picks the list out of a load that answers more than the list.
export function loader(opts) {
  const el = h("div", { class: "conn-loader", "aria-busy": "true" });
  let seq = 0;
  let drawn = false;
  let last = null;
  async function run(onward) {
    const mine = ++seq;
    el.setAttribute("aria-busy", "true");
    if (drawn) el.classList.add("is-stale");
    else replace(el, opts.skeleton ? opts.skeleton() : skeleton({ lines: 4 }));
    try {
      const data = await opts.load(onward === true ? last : null);
      if (mine !== seq) return;
      drawn = true;
      last = opts.rows ? (opts.read ? opts.read(data) : data) : null;
      replace(el, opts.rows ? listCut(last, opts.rows[0], opts.rows[1], { onMore: () => run(true) }) : null, opts.draw(data));
    } catch (err) {
      if ((err && err.cancelled) || mine !== seq) return;
      drawn = false;
      replace(el, isForbidden(err) ? noAccess(opts.noun || "this page", err) : errorPanel({ what: opts.what, error: err, onRetry: run }));
    }
    el.classList.remove("is-stale");
    el.setAttribute("aria-busy", "false");
  }
  el.reload = run;
  run();
  return el;
}

// True when all a connection holds so far came from a finished backfill: it has events,
// and none has arrived on its own yet.
export function backfilledOnly(connection) {
  return Boolean(connection && typeof connection === "object" && !connection.last_event_at && connection.backfill && connection.backfill.status === "done");
}

// How many of a finished backfill's files it did not read because they had been read
// before it ran: by the connection itself, which takes the newest file as soon as it is
// connected, or by an earlier backfill. Without this a backfill of one new file reads
// "0 files, 0 events" beside an index that holds its events. 0 while the backfill runs
// and when the server gave no total.
export function alreadyRead(backfill) {
  const p = (backfill && backfill.progress) || {};
  if (!backfill || backfill.status !== "done" || typeof p.objects_total !== "number") return 0;
  return Math.max(0, p.objects_total - (p.objects_done || 0) - (p.objects_failed || 0));
}

// A connection's status as a shape, a colour and a word. "waiting" is not a failure:
// nothing has arrived yet, or only a backfill has.
export function statusOf(connection) {
  const status = typeof connection === "string" ? connection : connectionStatus(connection);
  if (status === "waiting" && backfilledOnly(connection)) {
    return h("span", { class: "conn-status" }, badge("Backfill loaded", { tone: "info", title: connection.reason || "A backfill loaded events. No new event has arrived yet." }));
  }
  if (status === "waiting") return h("span", { class: "conn-status" }, badge("Waiting for the first event", { tone: "info" }));
  return h("span", { class: "conn-status" }, statusDot(status, { label: STATUS_LABELS[status] }));
}

export function methodBadge(method) {
  return badge(methodLabel(method), { tone: "neutral", title: "Connects by " + methodLabel(method).toLowerCase() });
}

// A failure whose cause the page can say more plainly than the check's own text, which
// is written for a caller of the API: {cause: {detail, fix}}.
const CAUSES = {
  address_not_allowed: {
    detail: "This address is private, local or a cloud metadata address, so the server will not call it.",
    fix: "Enter the public https address of the service. When the service really runs on your own network, someone whose role includes settings:write can turn on \u201cAllow private addresses\u201d for this connection, and \u201cAllow plain http\u201d when it has no TLS. A cloud metadata address is never allowed.",
  },
};

// The two settings that let a pull connection reach the Trailgrep server's own network.
// They are off unless someone who may change the workspace's settings turns one on.
export const NETWORK_FLAGS = Object.freeze([
  { name: "allow_private", label: "Allow private addresses", hint: "Lets this connection call an address on the Trailgrep server's own network, such as a self-managed GitLab. Turning it on is written to the audit log." },
  { name: "allow_http", label: "Allow plain http", hint: "Lets this connection call an address without TLS, so what it reads is not encrypted on the way. Turning it on is written to the audit log." },
]);

export function flagOn(config, name) {
  const value = config ? config[name] : null;
  return value === true || (typeof value === "string" && ["true", "yes", "1", "on"].includes(value.trim().toLowerCase()));
}

// The two as checkboxes: [field]. `onChange(name, checked)`.
export function networkChoices(config, onChange) {
  return NETWORK_FLAGS.map((flag) => checkbox({ label: flag.label, name: flag.name, checked: flagOn(config, flag.name), hint: flag.hint, onChange: (checked) => onChange(flag.name, checked) }));
}

// The answer of "Test access": each check with a tick or a cross, what happened and,
// when it failed, the fix.
export function checkList(checks) {
  return h(
    "ol",
    { class: "conn-checks", "aria-label": "Access checks" },
    (checks || []).map((check) => {
      const state = check.status || (check.ok ? "pass" : "fail");
      const word = state === "pass" ? "Passed" : state === "skipped" ? "Not checked" : "Failed";
      const plain = state === "fail" ? CAUSES[check.cause] || null : null;
      return h(
        "li",
        { class: "conn-check is-" + state, "data-check": check.id || check.name },
        h("div", { class: "row" }, badge(word, { tone: state === "pass" ? "ok" : state === "skipped" ? "neutral" : "danger" }), h("strong", null, check.label || check.name || check.id)),
        check.detail || plain ? h("p", { class: "conn-check-detail" }, plain ? plain.detail : check.detail) : null,
        state === "fail" && (check.fix || plain) ? h("p", { class: "conn-check-fix" }, h("strong", null, "Fix: "), plain ? plain.fix : check.fix) : null,
      );
    }),
  );
}

// A text field described by the catalog: label, hint and where to find the value. A
// secret gets the shared secret field: a password box when nothing is stored, and
// "Saved" with Replace when the server sent its marker, so a stored secret is never
// shown and never overwritten by accident. `onInput` keeps the draft current.
// Help under a field: what the value is, then where to find it, in the catalogue's
// words made fit for a page. A route of the API is not a place a person looks: the
// discover call is "Discover, the next step", and any other is left out. No sentence
// ends in two full stops.
export function fieldHelp(field) {
  const parts = [field && field.hint, field && field.where].filter(Boolean).map((part) => {
    let text = String(part).replace(/`/g, "").trim();
    text = text.replace(/\b(?:POST|GET) \/v1\/connections\/discover\b/g, "Discover, the next step,");
    // "Generated here: POST /v1/x returns it." keeps the first half.
    text = text.replace(/:\s*(?:GET|POST|PUT|PATCH|DELETE) \/v1\/\S+[^.]*\./g, ".");
    text = text
      .split(/(?<=\.)\s+/)
      .filter((sentence) => !/\b(?:GET|POST|PUT|PATCH|DELETE) \/v1\//.test(sentence))
      .join(" ");
    if (text && !/[.!?]$/.test(text)) text += ".";
    return text.replace(/\.{2,}$/, ".");
  });
  return parts.filter(Boolean).join(" ") || null;
}

export function catalogField(field, value, onInput) {
  if (field.secret) {
    return secretInput({
      label: field.label || field.name,
      name: field.name,
      value: value === undefined || value === null ? "" : value,
      required: Boolean(field.required),
      hint: fieldHelp(field),
      onInput,
      onChange: onInput,
    });
  }
  return input({
    label: field.label || field.name,
    name: field.name,
    value: value === undefined || value === null ? (field.default === null || field.default === undefined ? "" : String(field.default)) : value,
    type: "text",
    autocomplete: "off",
    required: Boolean(field.required),
    hint: fieldHelp(field),
    mono: true,
    onInput,
  });
}

// Put a server error under the field it names (fields: {name: fieldComponent}). Returns
// true when a field took it.
export function showFieldError(fields, err) {
  const named = errorExtra(err, "field");
  for (const name of Object.keys(fields)) fields[name].setError(null);
  if (typeof named !== "string" || !named) return false;
  const leaf = named.includes(".") ? named.slice(named.lastIndexOf(".") + 1) : named;
  const target = fields[named] || fields[leaf];
  if (!target) return false;
  target.setError(err.message);
  target.control.focus();
  return true;
}

export function pageHead(title, lead, actions) {
  return h("header", { class: "page-head" }, h("div", { class: "grow" }, h("h1", null, title), lead ? h("p", { class: "muted" }, lead) : null), actions && actions.length ? h("div", { class: "page-actions" }, actions) : null);
}
