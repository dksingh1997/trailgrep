// Settings, Alert destinations: what exists and whether it delivers, a gallery of the
// types the server knows, a form drawn from each type's schema, a test send and a
// preview of the message. /v1/sinks, /v1/sinks/{id}/test, /v1/sink-types,
// /v1/sinks/preview. Reading needs sinks:read; changing needs sinks:write.

import { h, replace } from "../../lib/dom.js";
import { formatAge } from "../../lib/format.js";
import { everyPage } from "../../lib/listing.js";
import { badge, button, checkbox, codeBlock, confirmDialog, drawer, emptyState, errorPanel, input, kvList, notice, secretInput, select, statusDot, textarea, toast } from "../../components/index.js";
import { errorExtra, loader, sectionTitle, settingsPage } from "./layout.js";

const SEVERITIES = [
  { value: "", label: "Every severity" },
  { value: "low", label: "Low and above" },
  { value: "medium", label: "Medium and above" },
  { value: "high", label: "High and above" },
  { value: "critical", label: "Critical only" },
];

// What a destination can hold that this form does not show: they are set through the
// API. The server replaces a destination with what it is sent, so an edit sends them
// back as they are.
const KEPT = ["exclude_tags", "rule_ids", "exclude_rule_ids", "digest_seconds", "digest_max", "digest_bypass_severity", "rate_limit_per_minute", "max_retries", "timeout_seconds", "backoff_seconds", "backoff_max_seconds", "max_retry_after_seconds", "breaker_threshold", "breaker_cooldown_seconds", "send_resolved", "allow_private", "allow_http", "app_url", "description"];
// Of those, the ones that decide which alerts arrive. The form says that they are there.
const HIDDEN_ROUTING = [
  ["exclude_tags", "never alerts tagged"],
  ["rule_ids", "only the rules"],
  ["exclude_rule_ids", "never the rules"],
];

export function keptRouting(existing) {
  return HIDDEN_ROUTING.filter(([key]) => existing && Array.isArray(existing[key]) && existing[key].length).map(([key, label]) => label + " " + existing[key].join(", "));
}

const words = (name) => name.replace(/_/g, " ").replace(/^./, (c) => c.toUpperCase());
const lines = (text) => String(text || "").split(/[\n,]/).map((part) => part.trim()).filter(Boolean);

// One control for one schema field. Returns {el, read()}; read gives the value to send,
// or undefined to leave the field out.
export function schemaField(field, value) {
  const label = words(field.name);
  const base = { label, name: field.name, hint: field.help, required: Boolean(field.required) };
  const start = value === undefined || value === null ? field.default : value;
  if (field.type === "secret" || field.secret) {
    const el = secretInput(Object.assign({}, base, { value, required: Boolean(field.required) && !value }));
    return { el, read: () => el.getValue() || undefined };
  }
  if (field.type === "boolean") {
    const el = checkbox({ label, name: field.name, checked: Boolean(start), hint: field.help });
    return { el, read: () => el.getValue() };
  }
  if (field.type === "enum") {
    const el = select(Object.assign({}, base, { value: start === undefined || start === null ? "" : String(start), options: (field.required ? [] : [{ value: "", label: "Default" }]).concat((field.choices || []).map((c) => ({ value: String(c), label: String(c) }))) }));
    return { el, read: () => el.getValue() || undefined };
  }
  if (field.type === "list") {
    const el = textarea(Object.assign({}, base, { value: Array.isArray(start) ? start.join("\n") : start || "", rows: 2, mono: true, hint: (field.help || "") + " One per line." }));
    return { el, read: () => (lines(el.getValue()).length ? lines(el.getValue()) : undefined) };
  }
  if (field.type === "map") {
    const text = start && typeof start === "object" ? Object.keys(start).map((k) => k + "=" + start[k]).join("\n") : "";
    const el = textarea(Object.assign({}, base, { value: text, rows: 2, mono: true, hint: (field.help || "") + " One name=value per line." }));
    return {
      el,
      read: () => {
        const out = {};
        for (const line of el.getValue().split("\n")) if (line.includes("=")) out[line.slice(0, line.indexOf("=")).trim()] = line.slice(line.indexOf("=") + 1).trim();
        return Object.keys(out).length ? out : undefined;
      },
    };
  }
  if (field.type === "text") {
    const el = textarea(Object.assign({}, base, { value: start || "", rows: 4 }));
    return { el, read: () => el.getValue() || undefined };
  }
  const el = input(Object.assign({}, base, { value: start === undefined || start === null ? "" : start, type: field.type === "integer" ? "number" : "text", mono: field.type !== "string" }));
  return { el, read: () => (el.getValue() === "" ? undefined : field.type === "integer" ? Number(el.getValue()) : el.getValue().trim()) };
}

function previewNode(p) {
  const req = p.request || {};
  return h(
    "div",
    { class: "settings-preview stack", "data-preview": p.sink_type },
    h("div", { class: "settings-preview-message" }, h("p", { class: "strong" }, p.title || ""), h("p", null, p.body_plain || p.body || ""), (p.fields || []).length ? kvList(p.fields.map((f) => ({ key: f.label, value: f.value }))) : null),
    h("p", { class: "muted small" }, "Sent as " + (req.method || "POST") + " to " + (req.url || "the destination") + ". An example alert is used; secrets are left out."),
    codeBlock(typeof req.body === "string" ? req.body : JSON.stringify(req.body === undefined ? p : req.body, null, 2), { label: "Request body", maxHeight: 260 }),
  );
}

function editor(ctx, type, existing, done) {
  const config = (existing && existing.config) || {};
  const controls = {};
  const nameField = input({ label: "Name", name: "name", value: existing ? existing.name : "", required: true, hint: "How it appears on alerts and rules, such as Security alerts." });
  const severity = select({ label: "Send alerts of", name: "min_severity", value: (existing && existing.min_severity) || "", options: SEVERITIES });
  const tags = input({ label: "Only alerts with these tags (optional)", name: "include_tags", value: ((existing && existing.include_tags) || []).join(", "), mono: true, hint: "Separate with commas; attack.* matches every ATT&CK tag." });
  const enabled = checkbox({ label: "Enabled", name: "enabled", checked: !existing || existing.enabled !== false });
  for (const field of type.fields || []) controls[field.name] = schemaField(field, config[field.name]);
  const fields = Object.assign({ name: nameField, min_severity: severity, include_tags: tags }, Object.fromEntries(Object.keys(controls).map((k) => [k, controls[k].el])));
  const out = h("div", { class: "settings-sink-out", role: "status" });
  const more = keptRouting(existing);
  const also = more.length ? notice("Also set for this destination through the API, and kept when you save: " + more.join("; ") + ".", { tone: "info" }) : null;

  function body() {
    const cfg = {};
    for (const name of Object.keys(controls)) {
      const value = controls[name].read();
      if (value !== undefined) cfg[name] = value;
    }
    // Every severity is said as null: a restriction that is left out is kept by the server.
    const lowest = severity.getValue();
    const b = { name: nameField.getValue().trim(), type: type.type, config: cfg, enabled: enabled.getValue(), include_tags: lines(tags.getValue()), min_severity: SEVERITIES.some((s) => s.value && s.value === lowest) ? lowest : null };
    for (const key of KEPT) if (existing && existing[key] !== undefined && existing[key] !== null) b[key] = existing[key];
    return b;
  }

  function fail(what, err) {
    const field = errorExtra(err, "field");
    const leaf = typeof field === "string" && field.includes(".") ? field.slice(field.lastIndexOf(".") + 1) : field;
    if (leaf && fields[leaf] && fields[leaf].setError) {
      fields[leaf].setError(err.message);
      fields[leaf].control.focus();
      replace(out);
    } else {
      replace(out, errorPanel({ what, error: err, compact: true }));
    }
  }

  const clearErrors = () => Object.keys(fields).forEach((k) => fields[k].setError && fields[k].setError(null));
  const save = button({
    label: existing ? "Save" : "Add destination",
    variant: "primary",
    onClick: async () => {
      clearErrors();
      if (!nameField.getValue().trim()) return nameField.setError("Give the destination a name."), nameField.control.focus();
      save.setBusy(true);
      try {
        const saved = existing ? await ctx.api.updateSink(existing.id, body()) : await ctx.api.createSink(body());
        toast("Saved the destination " + saved.name);
        panel.close();
        done();
      } catch (err) {
        if (!(err && err.cancelled)) fail("Could not save the destination", err);
      } finally {
        save.setBusy(false);
      }
    },
  });
  const preview = button({
    label: "Preview the message",
    onClick: async () => {
      clearErrors();
      preview.setBusy(true);
      try {
        replace(out, previewNode(await ctx.api.previewSink({ type: type.type, config: body().config })));
      } catch (err) {
        if (err && err.cancelled) return;
        if (err && err.status === 404) replace(out, notice("This server cannot draw a preview yet. Use Send a test message instead.", { tone: "info" }));
        else fail("Could not preview the message", err);
      } finally {
        preview.setBusy(false);
      }
    },
  });
  const panel = drawer({
    title: (existing ? "Edit " + existing.name : "New destination") + ": " + type.label,
    width: 560,
    body: h("div", { class: "stack" }, h("p", { class: "muted" }, type.summary), nameField, Object.keys(controls).map((k) => controls[k].el), severity, tags, also, enabled, out),
    footer: [button({ label: "Cancel", onClick: () => panel.close() }), preview, save],
  });
  return panel;
}

export function render(ctx) {
  const write = ctx.can("sinks:write");
  let types = [];
  let list = null;
  const reload = () => list.reload();
  const typeOf = (sink) => types.find((t) => t.type === (sink.type || sink.kind)) || { type: sink.type || sink.kind, label: words(sink.type || sink.kind || "destination"), summary: "", fields: [] };

  async function test(sink, slot) {
    replace(slot, h("p", { class: "muted small" }, "Sending a test message\u2026"));
    try {
      const r = await ctx.api.testSink(sink.id);
      replace(slot, r.delivered ? notice(r.detail || "The test message was delivered.", { tone: "ok" }) : errorPanel({ what: "The test message was not delivered", why: r.detail || "The destination refused it.", fix: r.fix || "Check the address and the credentials, then test again.", compact: true }));
      toast(r.delivered ? "Test message delivered to " + sink.name : "Test message to " + sink.name + " failed", r.delivered ? undefined : { kind: "error" });
    } catch (err) {
      if (err && err.cancelled) return;
      replace(slot, errorPanel({ what: "Could not send a test message", error: err, compact: true }));
    }
  }

  async function remove(sink) {
    const yes = await confirmDialog({ title: "Delete " + sink.name + "?", body: "Alerts are no longer sent there. Rules that name it keep running and deliver to their other destinations.", actionLabel: "Delete", danger: true });
    if (!yes) return;
    try {
      await ctx.api.deleteSink(sink.id);
      toast("Deleted the destination " + sink.name);
      reload();
    } catch (err) {
      if (!(err && err.cancelled)) toast("Could not delete " + sink.name + ": " + err.message, { kind: "error" });
    }
  }

  function row(sink) {
    const slot = h("div", { class: "settings-sink-result", role: "status" });
    const status = sink.enabled === false ? "paused" : sink.status === "failing" ? "failing" : "healthy";
    return h(
      "li",
      { class: "card card-pad stack", "data-sink": sink.id },
      h(
        "div",
        { class: "row-between" },
        h("div", { class: "row-wrap" }, h("h3", null, sink.name), badge(typeOf(sink).label), statusDot(status, { label: status === "paused" ? "Off" : status === "failing" ? "Failing" : "Delivering" })),
        write ? h("div", { class: "row" }, button({ label: "Send a test message", ariaLabel: "Send a test message to " + sink.name, size: "sm", onClick: () => test(sink, slot) }), button({ label: "Edit", ariaLabel: "Edit " + sink.name, size: "sm", onClick: () => editor(ctx, typeOf(sink), sink, reload) }), button({ label: "Delete", ariaLabel: "Delete " + sink.name, size: "sm", variant: "danger", onClick: () => remove(sink) })) : null,
      ),
      h("p", { class: "muted small" }, (sink.last_delivery_at ? "Last delivered " + formatAge(sink.last_delivery_at) : "Nothing delivered yet") + (sink.failures_24h ? ", " + sink.failures_24h + " failed in 24 hours" : "") + (sink.min_severity ? ". Alerts of " + sink.min_severity + " severity and above" : ". Every severity") + ((sink.include_tags || []).length ? ", tagged " + sink.include_tags.join(", ") : "") + "."),
      sink.last_error ? errorPanel({ what: "Last delivery failed" + (sink.last_error_at ? ", " + formatAge(sink.last_error_at) : ""), why: sink.last_error, fix: "Send a test message to see the destination's answer, then correct the address or the credentials under Edit.", compact: true }) : null,
      slot,
    );
  }

  function gallery() {
    return loader({
      what: "Could not load the destination types",
      noun: "destination types",
      load: () => ctx.api.listSinkTypes(),
      draw: (data) => {
        types = (data && data.items) || [];
        return h(
          "ul",
          { class: "settings-gallery", "aria-label": "Destination types" },
          types.map((type) => h("li", null, h("button", { type: "button", class: "card card-pad settings-type", "data-type": type.type, onClick: () => editor(ctx, type, null, reload) }, h("span", { class: "strong" }, type.label), h("span", { class: "muted small" }, type.summary)))),
        );
      },
    });
  }

  // The types to choose from sit below the list; the empty state's action goes there.
  let typesSection = null;
  const toTypes = () => {
    if (!typesSection) return;
    if (typeof typesSection.scrollIntoView === "function") typesSection.scrollIntoView({ block: "start" });
    const first = typesSection.querySelector("button, a");
    if (first) first.focus();
  };

  return settingsPage(ctx, "sinks", {}, () => {
    list = loader({
      what: "Could not load alert destinations",
      noun: "alert destinations",
      rows: ["destination", "destinations"],
      load: (from) => everyPage((query) => ctx.api.listSinks(query), { limit: 200, from }),
      draw: (data) => {
        const items = (data && data.items) || [];
        if (!items.length) return emptyState({ title: "Alerts are not sent anywhere yet", body: "They still appear on the Alerts page. Add a destination to send them to chat, a pager, a ticket or your own webhook.", action: write ? { label: "Add a destination", onClick: () => toTypes() } : null, note: write ? null : "Adding one needs the permission sinks:write." });
        return h("ul", { class: "settings-list" }, items.map(row));
      },
    });
    return h("div", { class: "stack-lg" }, write ? null : notice("Your role can view destinations and cannot change them.", { tone: "info" }), h("section", { class: "stack" }, sectionTitle("Destinations"), list), write ? (typesSection = h("section", { class: "stack", id: "settings-sink-types" }, sectionTitle("Add a destination"), gallery())) : null);
  });
}
