// The last steps of the setup flow: the index and its profile (what it costs per GB under
// the price table in use and what it gives up), the optional backfill with an estimate,
// and the review. The hosted list price is the same for every profile. What is
// shown once a push connection exists is in setup_send.js.

import { h, replace } from "../../lib/dom.js";
import { formatMoney, formatNumber, formatSize, formatVolume } from "../../lib/format.js";
import { everyPage } from "../../lib/listing.js";
import { badge, button, checkbox, errorPanel, input, kvList, notice, segmented, select, skeleton, toast } from "../../components/index.js";
import { PROFILES, RETENTION_CHOICES, currencyOf, draftBody, errorExtra, errorField, fieldLeaf, methodLabel, profileInfo, rateFor, retentionLabel, storageInfo, storageType } from "./model.js";
import { PROTOCOLS, toolChoices } from "./intake_model.js";
import { checkList, showFieldError } from "./ui.js";
import { quoteCalculator } from "../settings/quote.js";

// The indexes that exist and the price table, asked once per flow. Either may be
// missing (no permission, not configured); the step then says so instead of failing.
function facts(flow) {
  if (!flow.facts) {
    const quiet = (promise) => promise.then((v) => v, (err) => ((err && err.cancelled) || true) && null);
    // Without a price table of its own the deployment is priced at the list price; the
    // rate of each profile is then the server's (GET /v1/usage/quote), not a figure kept here.
    const listed = flow.ctx.can("usage:read") && typeof flow.ctx.api.getUsageQuote === "function" ? Promise.all(PROFILES.map((p) => quiet(flow.ctx.api.getUsageQuote({ gb_per_day: "1", profile: p.id, retention_days: String(flow.draft.retention_days || 30) })))) : Promise.resolve([]);
    flow.facts = Promise.all([quiet(everyPage((query) => flow.ctx.api.listIndexes(query), { limit: 500 })), flow.ctx.can("settings:read") ? quiet(flow.ctx.api.getSetting("pricing")) : Promise.resolve(null), listed]).then(([indexes, pricing, quotes]) => {
      const quoted = {};
      (quotes || []).forEach((quote, i) => {
        if (quote && quote.priced !== false && typeof quote.rate_per_gb === "number") quoted[PROFILES[i].id] = { rate: quote.rate_per_gb, currency: quote.currency || "USD", basis: quote.basis };
      });
      return {
        indexes: ((indexes && indexes.items) || []).filter((item) => !item.builtin && !String(item.name).startsWith("_")),
        pricing: pricing && pricing.value ? pricing.value : null,
        quoted,
      };
    });
  }
  return flow.facts;
}

function priceText(pricing, profile, days, quoted) {
  const rate = rateFor(pricing, profile, days);
  const listed = quoted && quoted[profile];
  if (rate === null && listed) return formatMoney(listed.rate, listed.currency, 2) + " per GB ingested" + (listed.basis === "hosted_price" ? ", the hosted list price" : "");
  if (rate === null) return pricing ? "No price is set for " + retentionLabel(days).toLowerCase() : "No price table is configured";
  return formatMoney(rate, currencyOf(pricing), 2) + " per GB ingested, kept " + retentionLabel(days).toLowerCase();
}

export function indexStep(flow) {
  const { draft } = flow;
  const slot = h("div", { class: "conn-result", "aria-busy": "true" }, skeleton({ lines: 5 }));
  const fields = {};
  flow.indexFields = fields;

  function profileCards(pricing, quoted) {
    return h(
      "div",
      { class: "conn-profiles", role: "radiogroup", "aria-label": "Index profile" },
      PROFILES.map((profile) => {
        const id = "conn-profile-" + profile.id;
        const radio = h("input", { type: "radio", name: "profile", id, value: profile.id, onChange: () => (draft.profile = profile.id) });
        radio.checked = draft.profile === profile.id;
        return h(
          "label",
          { class: "conn-profile card", for: id, "data-profile": profile.id },
          h("span", { class: "row" }, radio, h("span", { class: "strong" }, profile.label), profile.id === "full" ? badge("Default", { tone: "neutral" }) : null),
          h("span", { class: "conn-profile-cost", "data-cost": profile.id }, priceText(pricing, profile.id, draft.retention_days, quoted)),
          h("span", { class: "muted small" }, "Size on disk: " + profile.size.toLowerCase() + "."),
          h("span", { class: "small" }, h("strong", null, "Keeps fast: "), profile.gives),
          h("span", { class: "small" }, h("strong", null, "Gives up: "), profile.gives_up),
          h("span", { class: "muted small" }, h("strong", null, "Good for: "), profile.use),
        );
      }),
    );
  }

  function draw(data) {
    const names = data.indexes.map((item) => item.name);
    if (!draft.index_touched) draft.index_mode = names.includes(draft.index) ? "existing" : "new";
    const detail = h("div", { class: "stack" });
    function drawDetail() {
      if (draft.index_mode === "existing" && names.length) {
        if (!names.includes(draft.index)) draft.index = names[0];
        const info = () => data.indexes.find((item) => item.name === draft.index) || {};
        const about = h("div", null);
        const drawAbout = () =>
          replace(
            about,
            kvList([
              { key: "Profile", value: profileInfo(info().profile).label + " (" + priceText(data.pricing, info().profile, info().retention_days || draft.retention_days, data.quoted) + ")" },
              { key: "Kept for", value: retentionLabel(info().retention_days) },
              { key: "Already receives", value: (info().sources || []).join(", ") || "Nothing yet" },
            ]),
            h("p", { class: "muted small" }, "Profile and retention belong to the index and are shared by everything written to it. Change them under Settings, Indexes."),
          );
        fields.index = select({ label: "Index", name: "index", value: draft.index, options: names, onChange: (value) => ((draft.index = value), drawAbout()) });
        drawAbout();
        replace(detail, fields.index, about);
        return;
      }
      draft.index_mode = "new";
      const cards = h("div", null, profileCards(data.pricing, data.quoted));
      fields.index = input({ label: "Index name", name: "index", value: draft.index, required: true, mono: true, hint: "Lower-case letters, digits and hyphens. Searches name it as _index=" + (draft.index || "name") + ".", onInput: (value) => (draft.index = value) });
      fields.retention_days = select({
        label: "Keep events for",
        name: "retention_days",
        value: String(draft.retention_days),
        options: RETENTION_CHOICES.map((c) => ({ value: String(c.value), label: c.label })),
        onChange: (value) => {
          draft.retention_days = Number(value);
          replace(cards, profileCards(data.pricing, data.quoted));
        },
      });
      replace(detail, fields.index, fields.retention_days, h("h3", { id: "conn-profile-title" }, "Profile"), h("p", { class: "muted" }, "A profile trades search speed inside one field for size and price. Nothing is thrown away: every event stays searchable under every profile."), data.pricing || Object.keys(data.quoted || {}).length ? null : notice("No price table is configured on this deployment, so the cards show size only. An administrator sets prices under Settings, Usage and cost.", { tone: "info" }), cards);
    }
    drawDetail();
    replace(
      slot,
      names.length
        ? segmented({
            label: "Where events go",
            value: draft.index_mode,
            options: [
              { value: "new", label: "A new index" },
              { value: "existing", label: "An index that exists" },
            ],
            onChange: (value) => {
              draft.index_mode = value;
              draft.index_touched = true;
              if (value === "new" && names.includes(draft.index)) draft.index = (flow.source && flow.source.default_index && !names.includes(flow.source.default_index) && flow.source.default_index) || "";
              drawDetail();
            },
          })
        : null,
      detail,
    );
    slot.setAttribute("aria-busy", "false");
    if (flow.pendingError) {
      showFieldError(fields, flow.pendingError);
      flow.pendingError = null;
    }
  }

  facts(flow).then(draw);
  flow.setContinue({
    onClick: () => {
      if (!String(draft.index || "").trim()) {
        if (fields.index) {
          fields.index.setError("Give the index a name.");
          fields.index.control.focus();
        }
        return;
      }
      flow.next();
    },
  });
  return h("div", { class: "conn-step-body stack" }, h("h2", null, "Where events are stored"), slot);
}

// GB a day in the files an estimate found: its size over the days between the oldest and
// the newest file, one day at least. Six decimals, as the server prints GB.
export function gbPerDay(estimate) {
  const e = estimate || {};
  const gb = typeof e.estimated_bytes === "number" ? e.estimated_bytes / 1e9 : Number(e.estimated_gb) || 0;
  const span = Date.parse(e.newest) - Date.parse(e.oldest);
  const days = Number.isFinite(span) && span > 86400000 ? span / 86400000 : 1;
  return Math.round((gb / days) * 1e6) / 1e6;
}

export function backfillStep(flow) {
  const { draft } = flow;
  const slot = h("div", { class: "conn-result" });
  const since = input({
    label: "Only files changed on or after (optional)",
    name: "since",
    type: "date",
    value: draft.backfill_since ? draft.backfill_since.slice(0, 10) : "",
    hint: "Empty reads everything under the prefix.",
    onChange: (value) => {
      draft.backfill_since = value ? value + "T00:00:00Z" : "";
      flow.results.estimate = null;
      estimate();
    },
  });
  async function estimate() {
    if (!draft.backfill) {
      replace(slot, h("p", { class: "muted" }, "Without a backfill the connection reads files that arrive from now on. You can start a backfill later from the connection's page."));
      return;
    }
    if (!flow.results.estimate) {
      replace(slot, skeleton({ lines: 3 }));
      try {
        const body = Object.assign(draftBody(draft), draft.backfill_since ? { since: draft.backfill_since } : {});
        const [answer, known] = await Promise.all([flow.ctx.api.estimateConnection(body), facts(flow)]);
        flow.results.estimate = Object.assign({}, answer, { pricing: known.pricing, profile: draft.index_mode === "existing" ? (known.indexes.find((i) => i.name === draft.index) || {}).profile : draft.profile });
      } catch (err) {
        if (err && err.cancelled) return;
        if (errorField(err) === "since") since.setError(err.message);
        replace(slot, errorPanel({ what: "Could not estimate the backfill", error: err, compact: true, onRetry: estimate }), h("p", { class: "muted small" }, "You can still create the connection with the backfill; it will scan the bucket first."));
        return;
      }
    }
    const e = flow.results.estimate;
    const perDay = gbPerDay(e);
    replace(
      slot,
      h("h3", null, "Estimate"),
      kvList([
        { key: "Files to read", value: formatNumber(e.objects || 0) + (e.truncated ? " or more" : "") },
        { key: "Data", value: formatSize(e.estimated_gb || 0) + (e.estimated_events ? ", about " + formatNumber(e.estimated_events) + " events" : "") },
        { key: "Time", value: e.estimated_duration || "Unknown" },
        { key: "Oldest file", value: e.oldest },
        { key: "Newest file", value: e.newest },
      ]),
      (e.assumptions || []).length ? h("ul", { class: "muted small conn-assumptions", "aria-label": "How this was estimated" }, e.assumptions.map((line) => h("li", null, line))) : null,
      // The price is the server's to work out (GET /v1/usage/quote), so this page and the
      // bill agree: the estimate only supplies the GB a day.
      flow.ctx.can("usage:read")
        ? h("div", { class: "stack conn-quote" }, h("h3", null, "What will it cost?"), h("p", { class: "muted small" }, "The files found hold about " + formatVolume(perDay) + " a day. Change the figures to see another case."), quoteCalculator(flow.ctx, { gbPerDay: perDay > 0 ? String(perDay) : "", profile: e.profile || "full", retentionDays: draft.retention_days || 30, auto: perDay > 0, compact: true }))
        : null,
    );
  }
  const toggle = checkbox({
    label: "Also read the files that are already in the bucket",
    name: "backfill",
    checked: draft.backfill,
    hint: "New files are read either way.",
    onChange: (checked) => {
      draft.backfill = checked;
      since.hidden = !checked;
      estimate();
    },
  });
  since.hidden = !draft.backfill;
  estimate();
  return h("div", { class: "conn-step-body stack" }, h("h2", null, "History"), toggle, since, slot);
}

// Which step holds the field a create error names.
function stepOfField(method, field) {
  const leaf = fieldLeaf(field);
  if (leaf === "name") return "review";
  if (["index", "retention_days", "profile"].includes(leaf)) return "index";
  if (["since", "until", "backfill"].includes(leaf)) return method === "s3" ? "backfill" : "review";
  if (leaf === "samples") return method === "push" ? "access" : "preview";
  return "access";
}

export function reviewStep(flow) {
  const { draft, source } = flow;
  const errorSlot = h("div", { class: "conn-create-error" });
  const name = input({ label: "Name of this connection", name: "name", value: draft.name || "", required: true, hint: "Shown in lists and alerts, for example Production CloudTrail.", onInput: (value) => (draft.name = value) });
  const change = (step) => button({ label: "Change", ariaLabel: "Change: " + step, size: "sm", variant: "ghost", onClick: () => flow.go(step) });
  const rows = [
    { key: "Source", value: source.name, after: change("choose") },
    { key: "Connects by", value: methodLabel(draft.method) },
  ];
  if (draft.method === "s3") {
    const type = storageType(draft);
    const storage = storageInfo(type);
    const linked = draft.account_mode === "existing";
    if (type !== "s3" || (source.methods || []).some((m) => m && (m.storage_types || []).length > 1)) rows.push({ key: "Stored in", value: storage.label, after: change("access") });
    if (type === "azure" && !linked) {
      rows.push({ key: "Container", value: [draft.account.account, draft.account.container].filter(Boolean).join("/"), mono: true, after: change("access") });
      rows.push({ key: "Signs in with", value: draft.azure_secret === "account_key" ? "The storage account key" : "A SAS token" + (draft.credential_expires_at ? ", which expires " + draft.credential_expires_at.slice(0, 10) : "") });
    } else {
      rows.push({ key: "Bucket", value: linked ? "Linked bucket " + draft.storage_account_id : draft.account.bucket, mono: true, after: change("access") });
      if (!linked && type === "s3") rows.push({ key: "Role", value: draft.account.role_arn, mono: true });
      if (!linked && type === "gcs") rows.push({ key: "Signs in with", value: "The HMAC key " + (draft.account.access_key_id || "") });
    }
    rows.push({ key: "Prefix", value: draft.prefix || "(whole " + storage.place + ")", mono: true, after: change("discover") });
    if (draft.key_regex) rows.push({ key: "File names", value: draft.key_regex, mono: true, after: change("preview") });
    rows.push({ key: "New files", value: type !== "s3" && !linked ? "Found by listing the prefix once a minute" : draft.account.queue_url || linked ? "Read within seconds, from the notification queue" : "Found by listing the prefix once a minute" });
  } else if (draft.method === "push") {
    const tool = toolChoices((flow.results.doors || {}).items).find((item) => item.id === (draft.sender || {}).tool);
    rows.push({ key: "Sent by", value: tool ? tool.label : "Chosen after the connection is made", after: change("access") });
    rows.push({ key: "Endpoint", value: "Made when you create the connection, with its token" });
    if (draft.listener && draft.listener.wanted) {
      const protocol = PROTOCOLS.find((item) => item.value === draft.listener.protocol) || PROTOCOLS[0];
      rows.push({ key: "Syslog listener", value: protocol.label + " port " + draft.listener.port + ", opened when the connection is made", after: change("access") });
    }
  } else {
    rows.push({ key: "Settings", value: Object.keys(draft.config).filter((k) => draft.config[k] !== "" && !/secret|token|password|key/i.test(k)).map((k) => k + ": " + draft.config[k]).join(", ") || "Entered", after: change("access") });
  }
  rows.push({ key: "Index", value: draft.index + (draft.index_mode === "existing" ? " (exists)" : " (new, " + profileInfo(draft.profile).label.toLowerCase() + " profile, kept " + retentionLabel(draft.retention_days).toLowerCase() + ")"), after: change("index") });
  if (draft.method === "s3") rows.push({ key: "Backfill", value: draft.backfill ? "Yes" + (draft.backfill_since ? ", files since " + draft.backfill_since.slice(0, 10) : ", everything under the prefix") + (flow.results.estimate ? " (about " + formatSize(flow.results.estimate.estimated_gb || 0) + ")" : "") : "No, only new files", after: change("backfill") });

  async function create() {
    replace(errorSlot);
    name.setError(null);
    if (!String(draft.name || "").trim()) {
      name.setError("Give the connection a name.");
      name.control.focus();
      return;
    }
    try {
      if (draft.index_mode !== "existing") {
        // The profile belongs to the index, so a new index is made first, with it.
        try {
          await flow.ctx.api.createIndex({ name: draft.index.trim(), profile: draft.profile, retention_days: Number(draft.retention_days) });
        } catch (err) {
          if (err && err.cancelled) return;
          if (!(err && (err.code === "index_exists" || err.status === 409))) throw Object.assign(err, { field: errorField(err) || "index" });
        }
      }
      const created = await flow.ctx.api.createConnection(draftBody(draft, true));
      flow.forget();
      toast("Connected " + created.name);
      if (created.receiver) {
        flow.created = created;
        flow.redraw();
      } else {
        flow.created = created;
        flow.ctx.navigate("/connections/" + encodeURIComponent(created.id), { created: "1" });
      }
    } catch (err) {
      if (err && err.cancelled) return;
      const field = errorField(err);
      const checks = errorExtra(err, "checks");
      if (field && fieldLeaf(field) === "name") {
        name.setError(err.message);
        name.control.focus();
        return;
      }
      const step = field ? stepOfField(draft.method, field) : Array.isArray(checks) ? "access" : null;
      replace(
        errorSlot,
        errorPanel({ what: "Could not create the connection", error: err, compact: true, action: step && step !== "review" ? { label: "Go to the step to fix it", onClick: () => ((flow.pendingError = err), flow.go(step)) } : null }),
        field ? h("p", { class: "small" }, "The field to fix: ", h("code", null, field)) : null,
        Array.isArray(checks) ? checkList(checks) : null,
      );
    }
  }
  flow.setContinue({ label: "Create connection", onClick: create });
  return h("div", { class: "conn-step-body stack" }, h("h2", null, "Review"), name, kvList(rows), h("p", { class: "muted small" }, "Creating starts collection at once. Nothing has been saved until now."), errorSlot);
}
