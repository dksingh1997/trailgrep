// Syslog listeners (/v1/intake/listeners): a port Trailgrep opens for syslog lines, bound
// to the receiver of one push connection. This file has the form (used in the setup flow
// and in a dialog), a listener's card with its status and counters, and the Listeners
// tab of the Connections page: add, change, turn on and off, delete.

import { h, replace } from "../../lib/dom.js";
import { formatAge, formatNumber } from "../../lib/format.js";
import { everyPage } from "../../lib/listing.js";
import { badge, button, checkbox, confirmDialog, emptyState, form, input, kvList, modal, select, skeleton, textarea, toast } from "../../components/index.js";
import { errorExtra } from "./model.js";
import { PROTOCOLS, droppedReasons, droppedTotal, listenerAddress, listenerBody, listenerField, listenerProblems, listenerStatus, listenerValues } from "./intake_model.js";
import { loader } from "./ui.js";

// The push connections a listener can hand its lines to: [{value, label}].
export function receiverOptions(connections) {
  return (connections || [])
    .filter((c) => c.method === "push" && c.receiver && c.receiver.id)
    .map((c) => ({ value: c.receiver.id, label: c.name + " (" + (c.source_name || c.source_type) + ")", connectionId: c.id, name: c.name }));
}

// The fields of a listener. `fixed` names a receiver that cannot be changed here (the
// connection being set up). Returns {fields, values()} with `fields` in form order.
export function listenerFields(start, opts) {
  const o = opts || {};
  const v = Object.assign(listenerValues(null), start || {});
  // The receivers to choose from. A listener keeps the one it has, also when its
  // connection is not among those the list could load.
  const receivers = (o.receivers || []).slice();
  if (v.receiver_id && !o.fixed && !receivers.some((item) => item.value === v.receiver_id)) receivers.push({ value: v.receiver_id, label: "The connection it feeds now (" + v.receiver_id + ")" });
  const cert = input({ label: "Certificate file on the server", name: "cert", value: v.cert, mono: true, hint: "The PEM file with the certificate and its intermediates, as a path the Trailgrep server can read, for example /etc/trailgrep/tls/fullchain.crt." });
  const key = input({ label: "Private key file on the server", name: "key", value: v.key, mono: true, hint: "The PEM file with the certificate's private key." });
  const showTls = (protocol) => {
    cert.hidden = protocol !== "tls";
    key.hidden = protocol !== "tls";
  };
  const protocol = select({
    label: "Protocol",
    name: "protocol",
    value: v.protocol,
    options: PROTOCOLS.map((p) => ({ value: p.value, label: p.label + ": " + p.hint })),
    onChange: (value) => {
      showTls(value);
      if (o.onChange) o.onChange();
    },
  });
  showTls(v.protocol);
  const fields = [
    o.withName === false ? null : input({ label: "Name", name: "name", value: v.name, required: true, hint: "Shown in the list, for example Firewall syslog." }),
    o.fixed
      ? null
      : select({
          label: "Lines go to",
          name: "receiver_id",
          value: v.receiver_id,
          options: [{ value: "", label: "Choose a push connection" }].concat(receivers),
          hint: "The connection that stores the lines. Its source type decides how each line is read.",
        }),
    protocol,
    input({ label: "Port", name: "port", value: v.port, mono: true, required: true, hint: "Senders use this port. Ports below 1024 usually need administrator rights on the server; 5514 is common, with 514 forwarded to it." }),
    textarea({ label: "Only accept lines from", name: "allow", value: v.allow, rows: 3, mono: true, hint: "Networks in CIDR form, one per line, for example 10.0.0.0/8. Empty accepts every sender that can reach the port." }),
    input({ label: "Listen on address", name: "host", value: v.host, mono: true, hint: "An IP address of the server. Empty listens on every IPv4 address." }),
    cert,
    key,
    o.withEnabled === false ? null : checkbox({ label: "Listening", name: "enabled", checked: v.enabled, hint: "Off closes the port and keeps the settings." }),
  ].filter(Boolean);
  if (o.onChange) for (const field of fields) field.control.addEventListener("input", () => o.onChange());
  return {
    fields,
    values() {
      const out = Object.assign({}, v);
      for (const field of fields) out[field.name] = field.getValue();
      if (o.fixed) out.receiver_id = o.fixed;
      // Only a receiver that was offered counts as chosen.
      else if (!receivers.some((item) => item.value === out.receiver_id)) out.receiver_id = "";
      return out;
    },
  };
}

// Save a listener and put a refusal under the field the server names. Throws the error
// with `details.field` set to the form's name for it.
export async function saveListener(ctx, values, listener) {
  const body = listenerBody(values);
  try {
    return listener ? await ctx.api.updateIntakeListener(listener.id, body) : await ctx.api.createIntakeListener(body);
  } catch (err) {
    const field = listenerField(errorExtra(err, "field"));
    if (field && err && typeof err === "object") err.details = Object.assign({}, err.details, { field });
    throw err;
  }
}

// listenerDialog(ctx, {listener, receivers, fixed, name, onSaved(listener)})
export function listenerDialog(ctx, opts) {
  const o = opts || {};
  const start = o.listener ? listenerValues(o.listener) : Object.assign(listenerValues(null), { name: o.name || "", receiver_id: o.fixed || "" });
  const parts = listenerFields(start, { receivers: o.receivers, fixed: o.fixed });
  const body = form({
    fields: parts.fields,
    submitLabel: o.listener ? "Save changes" : "Add the listener",
    failLabel: o.listener ? "Could not save the listener" : "Could not add the listener",
    validate: () => listenerProblems(parts.values()),
    onSubmit: async () => {
      const saved = await saveListener(ctx, parts.values(), o.listener);
      toast(o.listener ? "Saved " + saved.name : "Added the listener " + saved.name, { kind: "success" });
      dialog.close();
      if (o.onSaved) o.onSaved(saved);
    },
    secondary: { label: "Cancel", onClick: () => dialog.close() },
  });
  const dialog = modal({ title: o.listener ? "Change " + o.listener.name : "Add a syslog listener", body, size: "md" });
  return dialog;
}

function statusBadge(listener) {
  const s = listenerStatus(listener);
  return badge(s.word, { tone: s.tone });
}

// One listener: what it listens on, whether it does, and what it has taken in.
// opts: {connectionName, connectionHref, actions: [nodes]}
export function listenerCard(listener, opts) {
  const o = opts || {};
  const s = listenerStatus(listener);
  const c = listener.counters || {};
  const dropped = droppedTotal(c);
  const reasons = droppedReasons(c);
  return h(
    "li",
    { class: "card card-pad stack conn-listener", "data-listener": listener.id },
    h("div", { class: "row-between row-wrap" }, h("div", { class: "row" }, h("h3", null, listener.name), statusBadge(listener)), o.actions && o.actions.length ? h("div", { class: "row" }, o.actions) : null),
    s.status === "failed" && s.reason ? h("p", { class: "conn-check-fix" }, h("strong", null, "Why it failed: "), s.reason) : s.reason && s.status !== "listening" ? h("p", { class: "muted small" }, s.reason) : null,
    kvList(
      [
        { key: "Listens on", value: listenerAddress(listener), mono: true },
        { key: "Lines go to", value: o.connectionName || listener.receiver_id, href: o.connectionHref || null, mono: !o.connectionName },
        { key: "Accepts lines from", value: (listener.allow || []).length ? listener.allow.join(", ") : "Every sender that can reach the port", mono: (listener.allow || []).length > 0 },
        listener.protocol === "tls" && listener.tls ? { key: "Certificate", value: listener.tls.cert, mono: true } : null,
        { key: "Received", value: formatNumber(c.received || 0) + " lines, " + formatNumber(c.accepted || 0) + " accepted" },
        { key: "Dropped", value: dropped ? formatNumber(dropped) + ": " + reasons.map((r) => formatNumber(r.count) + " " + r.words).join("; ") : "None" },
        { key: "Last message", value: c.last_message_at ? formatAge(c.last_message_at) : "Never" },
      ],
      { compact: true },
    ),
  );
}

// Turn a listener on or off. PUT replaces, so the whole listener is sent back.
async function setEnabled(ctx, listener, enabled) {
  return saveListener(ctx, Object.assign(listenerValues(listener), { enabled }), listener);
}

// The actions of one listener for a caller who may change it.
export function listenerActions(ctx, listener, opts) {
  const o = opts || {};
  const done = () => o.onChanged && o.onChanged();
  const fail = (what) => (err) => {
    if (err && err.cancelled) return;
    toast("Could not " + what + ": " + ((err && err.message) || "the server did not say why"), { kind: "error" });
  };
  const off = listener.enabled === false;
  return [
    off
      ? button({ label: "Turn on", ariaLabel: "Turn on " + listener.name, size: "sm", onClick: () => setEnabled(ctx, listener, true).then(() => (toast(listener.name + " is on", { kind: "success" }), done()), fail("turn on " + listener.name)) })
      : button({
          label: "Turn off",
          ariaLabel: "Turn off " + listener.name,
          size: "sm",
          onClick: async () => {
            const yes = await confirmDialog({ title: "Turn off " + listener.name + "?", body: "Its port closes. Lines that senders send while it is off are lost; nothing already stored changes. You can turn it on again.", actionLabel: "Turn off" });
            if (yes) setEnabled(ctx, listener, false).then(() => (toast(listener.name + " is off"), done()), fail("turn off " + listener.name));
          },
        }),
    button({ label: "Change", ariaLabel: "Change " + listener.name, size: "sm", onClick: () => listenerDialog(ctx, { listener, receivers: o.receivers, onSaved: done }) }),
    button({
      label: "Delete",
      ariaLabel: "Delete " + listener.name,
      size: "sm",
      variant: "danger",
      onClick: async () => {
        const yes = await confirmDialog({ title: "Delete the listener " + listener.name + "?", body: "Its port closes at once and senders pointed at it can no longer deliver. The connection it fed and the events already stored stay.", actionLabel: "Delete the listener", danger: true });
        if (!yes) return;
        ctx.api.deleteIntakeListener(listener.id).then(() => (toast("Deleted the listener " + listener.name), done()), fail("delete " + listener.name));
      },
    }),
  ];
}

// The Listeners tab: every listener, and the way to add one.
export function listenersTab(ctx) {
  const canWrite = ctx.can("connections:write");
  const main = loader({
    what: "Could not load the syslog listeners",
    noun: "the syslog listeners",
    skeleton: () => skeleton({ lines: 4 }),
    load: () => Promise.all([ctx.api.listIntakeListeners(), everyPage((query) => ctx.api.listConnections(query), { query: { method: "push", limit: 500 } }).then((v) => v, () => null)]),
    draw: ([data, pushed]) => {
      const items = (data && data.items) || [];
      const receivers = receiverOptions(pushed && pushed.items);
      const add = () => listenerDialog(ctx, { receivers, onSaved: () => main.reload() });
      const connect = { label: "Connect a syslog source", href: ctx.href("/connections", { tab: "catalog", q: "syslog", method: "push" }) };
      if (!items.length) {
        return emptyState({
          icon: "plug",
          title: "No syslog listener yet",
          body: "A listener opens a port for syslog lines from firewalls, switches and servers, and hands them to a push connection, whose source type reads them.",
          action: canWrite ? (receivers.length ? { label: "Add a syslog listener", onClick: add } : connect) : null,
          note: canWrite ? (receivers.length ? null : "A listener needs a push connection to hand its lines to. Connect a syslog source first; its setup offers the listener.") : "Your role can view listeners and cannot add one.",
        });
      }
      const failed = items.filter((item) => item.status === "failed").length;
      return h(
        "div",
        { class: "stack" },
        h(
          "div",
          { class: "row-between row-wrap" },
          h("p", { class: "muted small", role: "status" }, items.length + (items.length === 1 ? " listener" : " listeners") + (failed ? ", " + failed + " failed to start" : "")),
          canWrite ? (receivers.length ? button({ label: "Add a syslog listener", icon: "plus", onClick: add }) : button({ label: connect.label, href: connect.href })) : null,
        ),
        h(
          "ul",
          { class: "conn-listeners", "aria-label": "Syslog listeners" },
          items.map((item) => {
            const bound = receivers.find((r) => r.value === item.receiver_id);
            return listenerCard(item, {
              connectionName: bound ? bound.name : null,
              connectionHref: bound ? ctx.href("/connections/" + encodeURIComponent(bound.connectionId)) : null,
              actions: canWrite ? listenerActions(ctx, item, { receivers, onChanged: () => main.reload() }) : [],
            });
          }),
        ),
      );
    },
  });
  return main;
}

// The listeners of one connection, on its page: a list with "Add a syslog listener".
export function connectionListeners(ctx, connection) {
  const canWrite = ctx.can("connections:write");
  const receiverId = connection.receiver && connection.receiver.id;
  const slot = h("div", { class: "stack" });
  const main = loader({
    what: "Could not load the syslog listeners",
    noun: "the syslog listeners",
    skeleton: () => skeleton({ lines: 2 }),
    load: () => ctx.api.listIntakeListeners(),
    draw: (data) => {
      const items = ((data && data.items) || []).filter((item) => item.receiver_id === receiverId);
      const receivers = receiverOptions([connection]);
      replace(slot, canWrite ? h("div", null, button({ label: "Add a syslog listener", icon: "plus", onClick: () => listenerDialog(ctx, { fixed: receiverId, name: connection.name, onSaved: () => main.reload() }) })) : null);
      if (!items.length) return h("p", { class: "muted" }, "No syslog listener hands lines to this connection." + (canWrite ? "" : " Your role cannot add one."));
      return h("ul", { class: "conn-listeners", "aria-label": "Syslog listeners of this connection" }, items.map((item) => listenerCard(item, { connectionName: connection.name, actions: canWrite ? listenerActions(ctx, item, { receivers, onChanged: () => main.reload() }) : [] })));
    },
  });
  return h("div", { class: "stack" }, main, slot);
}
