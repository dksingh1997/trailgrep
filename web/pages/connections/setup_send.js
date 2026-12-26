// A push source in the setup flow. "How will you send it?": the tool that sends the logs
// and the settings to paste into it, a syslog listener for a source that speaks syslog,
// and an optional look at how a pasted sample is read. Then, once the connection exists:
// its endpoint and token (shown once), the same settings with both filled in, and a live
// wait for the first event.

import { h, replace } from "../../lib/dom.js";
import { formatNumber } from "../../lib/format.js";
import { button, checkbox, codeBlock, errorPanel, form, kvList, notice, skeleton, tabs, textarea } from "../../components/index.js";
import { draftBody, errorExtra } from "./model.js";
import { isSyslogSource, listenerProblems, pageHost } from "./intake_model.js";
import { doorsFor, senderPicker } from "./senders.js";
import { firstEvent } from "./first_event.js";
import { listenerCard, listenerFields, saveListener } from "./listeners.js";
import { previewResult } from "./setup_data.js";
import { rulesOffer } from "./rules_offer.js";

// A server that does not know its public address leaves <host> in what it answers; the
// host of this page is then the best guess, and the page says that it is one.
function hostOf(data) {
  const unknown = String((data && data.base_url) || "").includes("<host>");
  const host = unknown ? pageHost() : null;
  return { host, guessed: Boolean(host) };
}

const LISTENER_KEYS = ["protocol", "port", "host", "allow", "cert", "key"];

export function sendStep(flow) {
  const { draft, ctx } = flow;
  const slot = h("div", { class: "conn-result", "aria-busy": "true" }, skeleton({ lines: 5 }));
  const syslogSlot = h("div", { class: "stack" });
  let listener = null; // {fields, values()} while the listener's fields are shown

  function drawSyslog(syslog) {
    listener = null;
    if (!syslog) {
      draft.listener.wanted = false;
      replace(syslogSlot);
      return;
    }
    // A source that speaks syslog needs a port to speak to: offered, and on at first.
    if (!draft.listener.touched) draft.listener.wanted = true;
    const fieldSlot = h("div", { class: "stack" });
    const drawFields = () => {
      if (!draft.listener.wanted) {
        listener = null;
        replace(fieldSlot);
        return;
      }
      listener = listenerFields(draft.listener, {
        fixed: "new",
        withName: false,
        withEnabled: false,
        onChange: () => {
          const values = listener.values();
          for (const key of LISTENER_KEYS) draft.listener[key] = values[key];
        },
      });
      replace(fieldSlot, listener.fields);
    };
    drawFields();
    replace(
      syslogSlot,
      h("h3", null, "Syslog listener"),
      h("p", { class: "muted" }, "Firewalls, switches and syslog daemons send lines to a port, not to a URL. Trailgrep opens that port when the connection is created and hands every line to it."),
      checkbox({
        label: "Add a syslog listener",
        name: "listener_wanted",
        checked: draft.listener.wanted,
        hint: "Without one, send through a forwarder that posts to the endpoint. A listener can be added later on the connection's page.",
        onChange: (checked) => {
          draft.listener.wanted = checked;
          draft.listener.touched = true;
          drawFields();
        },
      }),
      fieldSlot,
    );
  }

  function draw(data) {
    const syslog = isSyslogSource(draft.source_type, data.items);
    const host = hostOf(data);
    const picker = senderPicker({
      doors: doorsFor(data.items, syslog),
      tool: draft.sender.tool,
      door: draft.sender.door,
      preferSyslog: syslog,
      known: { host: host.host },
      hostGuessed: host.guessed,
      onChange: (choice) => (draft.sender = choice),
    });
    draft.sender = picker.choice();
    replace(slot, picker);
    slot.setAttribute("aria-busy", "false");
    drawSyslog(syslog);
  }

  async function load() {
    slot.setAttribute("aria-busy", "true");
    try {
      if (!flow.results.doors) flow.results.doors = await ctx.api.listIntakeEndpoints();
      draw(flow.results.doors);
    } catch (err) {
      if (err && err.cancelled) return;
      slot.setAttribute("aria-busy", "false");
      replace(slot, errorPanel({ what: "Could not load the sender settings", error: err, compact: true, onRetry: load }), h("p", { class: "muted small" }, "You can continue without them: the endpoint and its token are shown when the connection is created."));
    }
  }

  // Optional: how a pasted sample is read, and what of it would be skipped.
  const checkSlot = h("div", { class: "conn-result" });
  const samples = textarea({
    label: "Sample events (optional)",
    name: "samples",
    value: draft.samples,
    rows: 4,
    mono: true,
    hint: "Paste a few events, one per line, to see how they will be read and what would be skipped. Nothing is stored.",
    onInput: (value) => {
      draft.samples = value;
    },
  });
  const check = button({
    label: "Check the sample",
    onClick: async () => {
      samples.setError(null);
      if (!String(draft.samples || "").trim()) {
        samples.setError("Paste one or more events first.");
        samples.control.focus();
        return;
      }
      check.setBusy(true);
      try {
        const data = await ctx.api.previewConnection(Object.assign(draftBody(draft), { limit: 5 }));
        replace(checkSlot, previewResult(data, { draft }));
      } catch (err) {
        if (err && err.cancelled) return;
        if (errorExtra(err, "field") === "samples") {
          samples.setError(err.message);
          replace(checkSlot);
        } else replace(checkSlot, errorPanel({ what: "Could not check the sample", error: err, compact: true }));
      } finally {
        check.setBusy(false);
      }
    },
  });
  if (flow.pendingError) {
    // Create refused something this step holds.
    const err = flow.pendingError;
    flow.pendingError = null;
    if (errorExtra(err, "field") === "samples") samples.setError(err.message);
    else replace(checkSlot, notice(err.message, { tone: "danger" }));
  }

  flow.setContinue({
    onClick: () => {
      if (listener && draft.listener.wanted) {
        // The name and the receiver come with the connection; the rest is checked now.
        const problems = listenerProblems(Object.assign(listener.values(), { name: "new", receiver_id: "new" }));
        let first = null;
        for (const field of listener.fields) {
          field.setError(problems[field.name] || null);
          if (problems[field.name] && !first) first = field;
        }
        if (first) {
          first.control.focus();
          return;
        }
      }
      flow.next();
    },
  });
  load();
  return h(
    "div",
    { class: "conn-step-body stack" },
    h("h2", null, "How will you send it?"),
    h("p", null, "Choose what sends the logs. When you choose Create on the last step, Trailgrep makes the endpoint and its token and fills them into these settings, ready to paste."),
    slot,
    syslogSlot,
    h("h3", null, "Check a sample"),
    samples,
    h("div", null, check),
    checkSlot,
  );
}

// After Create: the endpoint and its token, shown once; the chosen tool's settings with
// both filled in; the syslog listener that was asked for; and the wait for the first
// event. `flow.cleanup()` stops the wait and takes the token out of the page.
export function createdPanel(flow) {
  const { ctx, draft } = flow;
  const c = flow.created;
  const r = c.receiver || {};
  const el = h("div", { class: "conn-step-body stack", "data-created": c.id });
  const sendSlot = h("div", { class: "stack", "aria-busy": "true" }, skeleton({ lines: 4 }));
  const listenerSlot = h("div", { class: "stack" });
  const waiter = firstEvent(ctx, c);
  let picker = null;
  let listenerId = null;
  let gone = false;

  async function drawSenders() {
    try {
      const query = { receiver_id: r.id };
      if (listenerId) query.listener_id = listenerId;
      const data = await ctx.api.listIntakeEndpoints(query);
      if (gone) return;
      const syslog = isSyslogSource(c.source_type, data.items);
      const host = hostOf(data);
      const chosen = picker ? picker.choice() : draft.sender || {};
      picker = senderPicker({ doors: doorsFor(data.items, syslog), tool: chosen.tool, door: chosen.door, preferSyslog: syslog, known: { token: r.token, receiverId: r.id, host: host.host }, hostGuessed: host.guessed });
      replace(sendSlot, picker);
    } catch (err) {
      if ((err && err.cancelled) || gone) return;
      // The settings the connection itself carries need nothing more from the server.
      const own = Object.keys(r.senders || {}).map((id) => ({ id, label: r.senders[id].title || id, render: () => codeBlock(r.senders[id].text || "", { label: r.senders[id].title || id }) }));
      replace(sendSlot, own.length ? tabs({ label: "Sender settings", tabs: own }) : notice("The sender settings could not be loaded. A sender needs only the endpoint and the token above.", { tone: "info" }));
    }
    sendSlot.setAttribute("aria-busy", "false");
  }

  function showListener(saved) {
    listenerId = saved.id;
    replace(listenerSlot, h("h3", null, "Syslog listener"), h("ul", { class: "conn-listeners", "aria-label": "Syslog listener of this connection" }, listenerCard(saved, { connectionName: c.name })));
    drawSenders();
  }

  // The listener could not be made as asked: the same fields, with what the server said
  // under the field it names.
  function listenerForm(err) {
    const parts = listenerFields(Object.assign({}, draft.listener, { name: c.name }), { fixed: r.id, withEnabled: false });
    const body = form({
      fields: parts.fields,
      submitLabel: "Add the listener",
      failLabel: "Could not add the listener",
      validate: () => listenerProblems(parts.values()),
      onSubmit: async () => showListener(await saveListener(ctx, Object.assign(parts.values(), { enabled: true }))),
    });
    replace(listenerSlot, h("h3", null, "Syslog listener"), notice("The connection exists, but its syslog listener could not be added. Nothing else is lost: correct it here.", { tone: "warn" }), body);
    const field = err && err.details && err.details.field;
    if (!field || !body.setErrors({ [field]: err.message })) listenerSlot.appendChild(errorPanel({ what: "Could not add the listener", error: err, compact: true }));
  }

  if (draft.listener && draft.listener.wanted && r.id) {
    replace(listenerSlot, h("h3", null, "Syslog listener"), skeleton({ lines: 2 }));
    saveListener(ctx, Object.assign({}, draft.listener, { name: c.name, receiver_id: r.id, enabled: true })).then(showListener, (err) => {
      if ((err && err.cancelled) || gone) return;
      listenerForm(err);
      drawSenders();
    });
  } else {
    drawSenders();
  }

  flow.cleanup = () => {
    gone = true;
    waiter.stop();
    if (picker) picker.forget();
    r.token = null;
    replace(el);
  };

  replace(
    el,
    h("h2", { tabindex: "-1", id: "conn-step-title" }, c.name + " is ready to receive events"),
    notice("Copy the token now. It is shown only this once; if it is lost, rotate it on the connection's page.", { tone: "warn" }),
    kvList([
      { key: "Endpoint", value: r.url, mono: true, copy: true },
      { key: "Token", value: r.token, mono: true, copy: true },
      { key: "Splunk HEC endpoint", value: r.hec_url, mono: true, copy: true },
      { key: "Limits", value: r.limits ? formatNumber(r.limits.max_events) + " events and " + Math.round(r.limits.max_body_bytes / 1048576) + " MB per request" : null },
    ]),
    listenerSlot,
    h("h3", null, "Send a first event"),
    h("p", { class: "muted small" }, "The settings below already hold this connection's endpoint and token. They leave this page when you do."),
    sendSlot,
    waiter,
    (c.notes || []).map((line) => notice(line, { tone: "info" })),
    rulesOffer(ctx, c),
    h("div", { class: "row" }, button({ label: "Open the connection", variant: "primary", href: ctx.href("/connections/" + encodeURIComponent(c.id)) }), button({ label: "Connect another source", href: ctx.href("/connections", { tab: "catalog" }) })),
  );
  return el;
}
