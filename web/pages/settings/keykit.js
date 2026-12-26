// What the API keys page and the keys of a service account share: when a key expires,
// the network ranges it may be used from, the dialog that shows a new key once, and
// how the list says when and from where a key was last used.
// src/trailgrep/auth/apikeys.py: `expires_at` or `expires_in_days`, `allowed_cidrs`.

import { h } from "../../lib/dom.js";
import { formatAge } from "../../lib/format.js";
import { formatDateTime } from "../../lib/time.js";
import { badge, button, checkbox, codeBlock, input, kvList, modal, notice, select, textarea } from "../../components/index.js";

export const EXPIRY = [
  { value: "90", label: "In 90 days" },
  { value: "30", label: "In 30 days" },
  { value: "365", label: "In 1 year" },
  { value: "date", label: "On a date" },
  { value: "", label: "Never" },
];

// The server's names for the two ways to give an expiry, as this form's field names.
export const KEY_FIELD_NAMES = { expires_in_days: "expires" };

export function dayOf(iso) {
  const ms = Date.parse(iso || "");
  return Number.isNaN(ms) ? String(iso || "") : formatDateTime(ms).split(",")[0];
}

// Tick boxes that behave as one form field: getValue() is the list of ticked values and
// a message from the server about the field is shown under them.
// pickBoxes({legend, name, options: [{value, label, hint}], picked: [], hint})
export function pickBoxes(opts) {
  const options = opts.options || [];
  const held = opts.picked || [];
  const boxes = options.map((o) => checkbox({ label: o.label || o.value, name: opts.name + ":" + o.value, checked: held.includes(o.value), hint: o.hint || "" }));
  const error = h("p", { class: "field-error", role: "alert", hidden: true });
  const group = h("fieldset", { class: "settings-roles-pick" }, h("legend", null, opts.legend), boxes, opts.hint ? h("p", { class: "field-hint" }, opts.hint) : null, error);
  group.name = opts.name;
  group.getValue = () => options.filter((o, i) => boxes[i].getValue()).map((o) => o.value);
  group.setValue = (values) => boxes.forEach((box, i) => box.setValue((values || []).includes(options[i].value)));
  group.setError = (message) => {
    error.hidden = !message;
    error.textContent = message || "";
  };
  group.control = boxes.length ? boxes[0].control : group;
  return group;
}

// --- network ranges -------------------------------------------------------------------

function isV4(text) {
  const parts = text.split(".");
  return parts.length === 4 && parts.every((p) => /^\d{1,3}$/.test(p) && Number(p) <= 255);
}

function isV6(text) {
  if (!/^[0-9a-fA-F:.]+$/.test(text) || !text.includes(":")) return false;
  const halves = text.split("::");
  if (halves.length > 2) return false;
  let groups = 0;
  for (const half of halves) {
    if (half === "") continue;
    const parts = half.split(":");
    for (let i = 0; i < parts.length; i += 1) {
      // An IPv4 address may close an IPv6 one (::ffff:198.51.100.7): two groups.
      if (i === parts.length - 1 && half === halves[halves.length - 1] && parts[i].includes(".")) {
        if (!isV4(parts[i])) return false;
        groups += 2;
      } else if (/^[0-9a-fA-F]{1,4}$/.test(parts[i])) groups += 1;
      else return false;
    }
  }
  return halves.length === 2 ? groups < 8 : groups === 8;
}

// "198.51.100.0/24", "2001:db8::/32" or one address. Returns what is wrong, or null.
export function cidrProblem(text) {
  const value = String(text || "").trim();
  const slash = value.indexOf("/");
  const address = slash === -1 ? value : value.slice(0, slash);
  const size = slash === -1 ? null : value.slice(slash + 1);
  const v4 = isV4(address);
  if (!v4 && !isV6(address)) return value + " is not a network range. Write one like 198.51.100.0/24, 2001:db8::/32 or a single address.";
  if (size !== null && (!/^\d{1,3}$/.test(size) || Number(size) > (v4 ? 32 : 128))) return value + ": the part after the slash must be a number from 0 to " + (v4 ? 32 : 128) + ".";
  return null;
}

// The box holds one range per line. -> {list, problem}
export function parseCidrs(text) {
  const list = [];
  for (const line of String(text || "").split(/[\n,]/)) {
    const value = line.trim();
    if (!value) continue;
    const problem = cidrProblem(value);
    if (problem) return { list: [], problem };
    if (!list.includes(value)) list.push(value);
  }
  return { list, problem: list.length > 50 ? "A key can have at most 50 network ranges." : null };
}

// --- the fields of a new key --------------------------------------------------------------

// keyFields() -> {fields, validate(values) -> errors, body(values) -> the request's part}
export function keyFields() {
  const date = input({ label: "Expires on", name: "expires_at", type: "date", hint: "The key works until the end of that day, in UTC." });
  date.hidden = true;
  const expires = select({ label: "Expires", name: "expires", value: "90", options: EXPIRY, onChange: (value) => (date.hidden = value !== "date") });
  const cidrs = textarea({ label: "Allowed network ranges (optional)", name: "allowed_cidrs", rows: 2, mono: true, placeholder: "198.51.100.0/24", hint: "One per line, such as 198.51.100.0/24 or 2001:db8::/32. The key is refused from any other address. Left empty, it works from anywhere." });
  const endOf = (day) => day + "T23:59:59Z";
  return {
    fields: [expires, date, cidrs],
    validate(values) {
      const errors = {};
      if (values.expires === "date") {
        if (!/^\d{4}-\d{2}-\d{2}$/.test(values.expires_at)) errors.expires_at = "Choose the day the key expires.";
        else if (!(Date.parse(endOf(values.expires_at)) > Date.now())) errors.expires_at = "Choose a day that has not passed.";
      }
      const parsed = parseCidrs(values.allowed_cidrs);
      if (parsed.problem) errors.allowed_cidrs = parsed.problem;
      return errors;
    },
    body(values) {
      const body = {};
      if (values.expires === "date") body.expires_at = endOf(values.expires_at);
      else if (/^\d+$/.test(values.expires)) body.expires_in_days = Number(values.expires);
      const list = parseCidrs(values.allowed_cidrs).list;
      if (list.length) body.allowed_cidrs = list;
      return body;
    },
  };
}

// --- a key in a list ------------------------------------------------------------------------

// "3 hours ago" and, under it, the address it was used from.
export function lastUsed(key) {
  if (!key.last_used_at) return "Never";
  const from = key.last_used_from || key.last_used_ip;
  return h("span", { class: "apikey-owner" }, h("span", { title: formatDateTime(Date.parse(key.last_used_at)) }, formatAge(key.last_used_at)), from ? h("span", { class: "muted small mono" }, "from " + from) : null);
}

export function isExpired(key, nowMs) {
  if (key.expired === true) return true;
  if (key.expired === false || !key.expires_at) return false;
  return Date.parse(key.expires_at) <= (nowMs === undefined ? Date.now() : nowMs);
}

export function expiresCell(key) {
  if (!key.expires_at) return "Never";
  return isExpired(key) ? h("span", { class: "row" }, badge("Expired", { tone: "danger", title: "This key stopped working on " + dayOf(key.expires_at) }), h("span", { class: "muted small" }, dayOf(key.expires_at))) : dayOf(key.expires_at);
}

export function rangesWords(key) {
  const list = key.allowed_cidrs || [];
  return list.length ? list.join(", ") : "Any address";
}

// The key is in the answer to the create and nowhere after it.
export function keyShownOnce(key, onDone) {
  const dialog = modal({
    title: "Copy the key now",
    dismissable: false,
    body: h(
      "div",
      { class: "stack", "data-key": key.id },
      notice("This is the only time the key is shown. Trailgrep keeps a hash, not the key. If it is lost, revoke it and create another.", { tone: "warn" }),
      codeBlock(key.key, { label: "API key", wrap: true }),
      kvList([
        { key: "Name", value: key.name },
        { key: "Acts as", value: key.owner },
        { key: "Roles", value: (key.roles || []).join(", ") },
        { key: "Expires", value: key.expires_at ? dayOf(key.expires_at) : "Never" },
        { key: "Works from", value: rangesWords(key) },
      ]),
      h("p", { class: "muted small" }, "Send it as the header Authorization: Bearer followed by the key."),
    ),
    footer: [button({ label: "I have copied it", variant: "primary", onClick: () => (dialog.close(), onDone && onDone()) })],
  });
  return dialog;
}
