// The tabs of a connection's page: health now (last event, lag, events and bytes per
// hour, errors with their fix), its settings, and its backfills.

import { h, replace } from "../../lib/dom.js";
import { formatAge, formatBytes, formatNumber, formatSize } from "../../lib/format.js";
import { everyPage } from "../../lib/listing.js";
import { button, chartFrame, checkbox, confirmDialog, emptyState, errorPanel, form, input, kvList, notice, segmented, skeleton, statTile, timeChart, toast } from "../../components/index.js";
import { errorExtra, formatSeconds, hourlySeries, methodLabel, retentionLabel, storageInfo } from "./model.js";
import { backfillStatus } from "./index.js";
import { NETWORK_FLAGS, alreadyRead, flagOn, loader } from "./ui.js";

function hourLabel(ms) {
  return new Date(ms).toISOString().slice(5, 16).replace("T", " ") + " UTC";
}

function charts(health, hours) {
  const series = hourlySeries(health.hourly, hours);
  const frame = (title, name, points, format) =>
    chartFrame({
      title,
      subtitle: hours === 24 ? "Last 24 hours" : "Last 7 days",
      chart: timeChart({ series: [{ name, points }], area: true, height: 160, utc: true, yFormat: format, label: title + ", " + (hours === 24 ? "last 24 hours" : "last 7 days") }),
      tableData: { columns: ["Hour", name], rows: points.map(([t, v]) => [hourLabel(t), format(v)]) },
    });
  return h("div", { class: "conn-charts" }, frame("Events per hour", "Events", series.events, (v) => formatNumber(v)), frame("Bytes per hour", "Bytes", series.bytes, (v) => formatBytes(v)));
}

// The problems of a connection, each with what to do about it.
function problems(health) {
  const out = [];
  const last = (health.errors && health.errors.last_error) || (health.api && health.api.last_error);
  if (last) {
    out.push(errorPanel({ what: "Last error" + (last.kind ? " (" + last.kind + ")" : "") + (last.at ? ", " + formatAge(last.at) : ""), why: last.message, fix: last.fix || "Look at the vendor's status page, then test the connection again.", compact: true }));
  }
  if (health.errors && health.errors.consecutive > 1) out.push(notice("It has failed " + health.errors.consecutive + " times in a row.", { tone: "danger" }));
  if (health.credential && health.credential.expiring) out.push(notice("The credential expires in " + health.credential.days_left + " days. Rotate it before then.", { tone: "warn" }));
  if (health.bad_records_24h) out.push(notice(formatNumber(health.bad_records_24h) + " records could not be parsed in the last 24 hours. Open Settings and check the format, or look at them in the _ingest_errors index.", { tone: "warn" }));
  if (health.failed_objects) out.push(notice(formatNumber(health.failed_objects) + " files could not be read. They are retried; a file that keeps failing is listed in the _ingest_errors index.", { tone: "warn" }));
  if (health.throttled_24h) out.push(notice("The vendor asked Trailgrep to slow down " + formatNumber(health.throttled_24h) + " times in the last 24 hours. Events arrive later, none are lost.", { tone: "info" }));
  for (const w of health.warnings || []) out.push(notice(typeof w === "string" ? w : w.message || JSON.stringify(w), { tone: "warn" }));
  return out;
}

export function healthPanel(ctx, connection) {
  let hours = ctx.query.range === "7d" ? 168 : 24;
  return loader({
    what: "Could not load the health of this connection",
    noun: "this connection's health",
    skeleton: () => h("div", { class: "stack" }, skeleton({ lines: 2 }), skeleton({ kind: "chart", height: 160 })),
    load: () => ctx.api.getConnectionHealth(connection.id),
    draw: (health) => {
      const chartSlot = h("div", null, charts(health, hours));
      const found = problems(health);
      const lag = health.lag || {};
      return h(
        "div",
        { class: "stack-lg conn-health" },
        h(
          "div",
          { class: "conn-tiles" },
          statTile({ label: "Last event", value: health.last_event_at ? formatAge(health.last_event_at) : "Never", hint: health.last_event_at || (health.events_24h ? "Only backfilled events so far" : "Nothing has arrived yet") }),
          statTile({ label: "Lag, typical", value: formatSeconds(lag.p50_seconds), hint: "95% arrive within " + formatSeconds(lag.p95_seconds) + " of happening" }),
          statTile({ label: "Events, last hour", value: formatNumber(health.events_1h || 0), hint: formatNumber(health.events_24h || 0) + " in 24 hours" }),
          statTile({ label: "Volume, 24 hours", value: formatBytes(health.bytes_24h || 0), hint: formatSize(health.gb_7d || 0) + " in 7 days" }),
          statTile({ label: "Errors, 24 hours", value: formatNumber((health.api_errors_24h || 0) + (health.bad_records_24h || 0)), hint: health.queue_depth !== null && health.queue_depth !== undefined ? health.queue_depth + " waiting in the queue" : (health.pending_objects || 0) + " files waiting" }),
        ),
        h("section", { "aria-labelledby": "conn-problems-title", class: "stack" }, h("h2", { id: "conn-problems-title" }, "Problems"), found.length ? found : notice("No errors in the last 24 hours.", { tone: "ok" })),
        h(
          "section",
          { class: "stack", "aria-labelledby": "conn-volume-title" },
          h(
            "div",
            { class: "row-between" },
            h("h2", { id: "conn-volume-title" }, "Volume"),
            segmented({
              label: "Chart range",
              value: String(hours),
              options: [
                { value: "24", label: "24 hours" },
                { value: "168", label: "7 days" },
              ],
              onChange: (value) => {
                hours = Number(value);
                ctx.setQuery({ range: hours === 168 ? "7d" : null });
                replace(chartSlot, charts(health, hours));
              },
            }),
          ),
          chartSlot,
        ),
        h("p", { class: "muted small" }, health.expected_cadence_seconds ? "Expected at least every " + formatSeconds(health.expected_cadence_seconds) + (health.expected_cadence_source === "learning" ? " (learned from what arrives; set it under Settings)" : "") + ". It turns quiet when nothing arrives for longer than that." : "No expected cadence yet: Trailgrep learns it from the first days of events."),
      );
    },
  });
}

// Where a bucket connection reads from, by the type of its storage account.
function storageFacts(account) {
  const listed = { key: "New files", value: "Found by listing the prefix once a minute" };
  if (account.type === "gcs") return [{ key: "Stored in", value: storageInfo("gcs").label }, { key: "Bucket", value: account.bucket, mono: true }, { key: "HMAC access ID", value: account.access_key_id, mono: true, copy: true }, listed];
  if (account.type === "azure") return [{ key: "Stored in", value: storageInfo("azure").label }, { key: "Storage account", value: account.account, mono: true }, { key: "Container", value: account.container, mono: true }, listed];
  if (account.type === "local") return [{ key: "Folder", value: account.path, mono: true }, listed];
  return [
    { key: "Bucket", value: account.bucket, mono: true },
    { key: "Role", value: account.role_arn, mono: true, copy: true },
    { key: "New files", value: account.queue_url ? "Read within seconds, from the notification queue" : listed.value },
  ];
}

export function settingsPanel(ctx, connection, onSaved) {
  const account = connection.storage_account || {};
  const cred = connection.credential || {};
  const facts = kvList([
    { key: "Source", value: connection.source_name || connection.source_type },
    { key: "Connects by", value: methodLabel(connection.method) },
    { key: "Index", value: connection.index, mono: true },
    { key: "Events kept for", value: retentionLabel(connection.retention_days), after: ctx.can("indexes:read") ? h("a", { class: "small", href: ctx.href("/settings/indexes") }, " Change on the index") : null },
    ...(connection.method === "s3" ? storageFacts(account) : []),
    connection.method === "pull" && NETWORK_FLAGS.some((flag) => flagOn(connection.config, flag.name)) ? { key: "May call", value: NETWORK_FLAGS.filter((flag) => flagOn(connection.config, flag.name)).map((flag) => (flag.name === "allow_private" ? "Private addresses" : "Plain http addresses")).join(", ") } : null,
    { key: "Credential", value: (cred.kind || "none").replace(/_/g, " ") + (cred.last_rotated_at ? ", rotated " + formatAge(cred.last_rotated_at) : ", never rotated") + (cred.expires_at ? ", expires " + cred.expires_at.slice(0, 10) : "") },
    { key: "Created", value: connection.created_at ? formatAge(connection.created_at) : null },
    { key: "Connection ID", value: connection.id, mono: true, copy: true },
  ]);
  if (!ctx.can("connections:write")) return h("div", { class: "stack" }, facts, notice("Your role can view this connection and cannot change it.", { tone: "info" }));
  // A connection that may reach the server's own network is changed only by someone
  // who may change the workspace's settings; the server refuses anyone else.
  const flags = connection.method === "pull" ? NETWORK_FLAGS.filter((flag) => flagOn(connection.config, flag.name)) : [];
  const canNetwork = ctx.can("settings:write");
  if (flags.length && !canNetwork) {
    return h("div", { class: "stack" }, facts, notice("This connection has " + flags.map((flag) => "\u201c" + flag.label + "\u201d").join(" and ") + " turned on, so it may reach addresses on the Trailgrep server's own network. Changing its settings needs the permission settings:write.", { tone: "info" }));
  }

  const fields = [
    input({ label: "Name", name: "name", value: connection.name, required: true }),
    input({ label: "Expected cadence", name: "expected_cadence", value: connection.expected_cadence || "", mono: true, hint: "How often events should arrive, such as 15m or 1h. The connection turns quiet when it is silent for longer. Empty lets Trailgrep learn it." }),
    connection.method === "s3" ? input({ label: "Key prefix", name: "prefix", value: connection.prefix || "", mono: true, hint: "Only objects under this prefix are read." }) : null,
    connection.method === "pull" ? input({ label: "Poll every", name: "interval", value: connection.interval || "", mono: true, hint: "Such as 1m or 5m." }) : null,
    ...(connection.method === "pull" && canNetwork ? NETWORK_FLAGS.map((flag) => checkbox({ label: flag.label, name: flag.name, checked: flagOn(connection.config, flag.name), hint: flag.hint })) : []),
  ];
  const edit = form({
    fields,
    submitLabel: "Save changes",
    failLabel: "Could not save the connection",
    onSubmit: async (values) => {
      const body = { name: values.name.trim(), expected_cadence: values.expected_cadence.trim() || null, version: connection.version };
      if (connection.method === "s3") body.prefix = values.prefix.trim();
      if (connection.method === "pull" && values.interval.trim()) body.interval = values.interval.trim();
      // Sent only when one of the two changed, so an ordinary save asks for nothing more.
      if (connection.method === "pull" && canNetwork && NETWORK_FLAGS.some((flag) => Boolean(values[flag.name]) !== flagOn(connection.config, flag.name))) {
        body.config = {};
        for (const flag of NETWORK_FLAGS) body.config[flag.name] = Boolean(values[flag.name]);
      }
      try {
        await ctx.api.updateConnection(connection.id, body);
      } catch (err) {
        // The server names the field flat; the form reads it from details.
        const field = errorExtra(err, "field");
        if (field && err && !(err.details && err.details.field)) err.details = Object.assign({}, err.details, { field });
        throw err;
      }
      toast("Saved " + body.name);
      onSaved();
    },
  });
  return h("div", { class: "conn-settings" }, h("section", { class: "stack", "aria-label": "Editable settings" }, edit), h("section", { class: "stack", "aria-label": "Fixed settings" }, h("h2", null, "Fixed when it was created"), facts, h("p", { class: "muted small" }, "The source, the method and the index cannot change. Create another connection for a different one.")));
}

function progressBar(item) {
  const p = item.progress || {};
  const percent = Math.max(0, Math.min(100, Number(p.percent) || 0));
  const bar = h("div", { class: "conn-progress", role: "progressbar", "aria-valuemin": "0", "aria-valuemax": "100", "aria-valuenow": String(percent), "aria-label": "Backfill progress, " + percent + "%" }, h("div", { class: "conn-progress-fill" }));
  bar.firstChild.style.setProperty("width", percent + "%");
  return h("div", { class: "row" }, bar, h("span", { class: "small num" }, percent + "%"));
}

// Rules run on events as they arrive, not on what a backfill loads afterwards: a finished
// backfill says so and leads to the check of past data over the same period.
export function notRunNotice(ctx, item, connection) {
  const query = { tab: "backtest" };
  if (item.start) query.start = item.start;
  if (item.end) query.end = item.end;
  if (connection && connection.source_type) query.source_type = connection.source_type;
  return notice("Rules were not run on the loaded events.", { tone: "info", action: ctx.can("rules:write") ? { label: "Check past data", href: ctx.href("/detections", query) } : null });
}

export function backfillsPanel(ctx, connection) {
  const canWrite = ctx.can("connections:write");
  const startSlot = h("div", { class: "conn-backfill-start" });
  const list = loader({
    what: "Could not load backfills",
    noun: "backfills",
    rows: ["backfill", "backfills"],
    load: (from) => everyPage((query) => ctx.api.listBackfills(query), { query: { connection_id: connection.id, limit: 100 }, from }),
    draw: (data) => {
      const items = (data && data.items) || [];
      if (!items.length) {
        return emptyState({ compact: true, title: "No backfill has run for this connection", body: "It reads files that arrive from the moment it was created. A backfill reads the files that were already there.", note: canWrite ? "Start one below." : "Your role cannot start a backfill." });
      }
      return h(
        "ul",
        { class: "conn-backfills" },
        items.map((item) => {
          const p = item.progress || {};
          const live = ["pending", "scanning", "running"].includes(item.status);
          return h(
            "li",
            { class: "card card-pad stack", "data-backfill": item.id },
            h("div", { class: "row-between" }, h("div", { class: "row" }, backfillStatus(item), h("span", { class: "muted small" }, item.created_at ? "Started " + formatAge(p.started_at || item.created_at) : "")), live && canWrite ? button({ label: "Cancel", ariaLabel: "Cancel this backfill", size: "sm", onClick: () => cancel(item) }) : null),
            progressBar(item),
            h("p", { class: "small" }, formatNumber(p.objects_done || 0) + " of " + (p.objects_total === null || p.objects_total === undefined ? "an unknown number of" : formatNumber(p.objects_total)) + " files, " + formatNumber(p.events || 0) + " events, " + formatBytes(p.bytes || 0) + (p.objects_failed ? ", " + p.objects_failed + " files failed" : "") + (alreadyRead(item) ? ". " + formatNumber(alreadyRead(item)) + (alreadyRead(item) === 1 ? " file was" : " files were") + " already read before this backfill and " + (alreadyRead(item) === 1 ? "was" : "were") + " not read twice" : "")),
            p.error ? errorPanel({ what: "This backfill stopped", why: p.error, fix: p.fix || "Fix the cause, then start it again: files already read are not read twice.", compact: true }) : null,
            item.status === "done" ? notRunNotice(ctx, item, connection) : null,
          );
        }),
      );
    },
  });

  async function cancel(item) {
    const yes = await confirmDialog({ title: "Cancel this backfill?", body: "What it has read so far stays in the index. You can start another later; files already read are not read twice.", actionLabel: "Cancel the backfill", cancelLabel: "Keep it running", danger: true });
    if (!yes) return;
    try {
      await ctx.api.cancelBackfill(item.id);
      toast("Backfill cancelled");
      list.reload();
    } catch (err) {
      if (err && err.cancelled) return;
      toast("Could not cancel the backfill: " + ((err && err.message) || ""), { kind: "error" });
    }
  }

  if (canWrite) {
    const estimateSlot = h("div", { role: "status" });
    const windowOf = (values) => {
      const out = { connection_id: connection.id };
      if (values.since) out.since = values.since + "T00:00:00Z";
      if (values.until) out.until = values.until + "T00:00:00Z";
      return out;
    };
    const fields = [input({ label: "Files changed on or after", name: "since", type: "date", hint: "Empty starts at the oldest file." }), input({ label: "And before", name: "until", type: "date", hint: "Empty reads up to now." })];
    const start = form({
      fields,
      submitLabel: "Start backfill",
      failLabel: "Could not start the backfill",
      secondary: {
        label: "Estimate first",
        onClick: async () => {
          replace(estimateSlot, skeleton({ lines: 2 }));
          try {
            const e = await ctx.api.estimateConnection(windowOf(start.getValues()));
            // `truncated`: the server stopped counting at its limit of files, so every figure is a lower bound.
            const figures = formatNumber(e.objects || 0) + " files, " + formatSize(e.estimated_gb || 0) + ", " + (e.estimated_duration || "an unknown time") + ".";
            replace(estimateSlot, e.truncated ? notice("At least " + figures + " Counting stopped there and there are more files, so these are lower bounds.", { tone: "warn" }) : notice("About " + figures, { tone: "info" }));
          } catch (err) {
            if (err && err.cancelled) return;
            replace(estimateSlot, errorPanel({ what: "Could not estimate the backfill", error: err, compact: true }));
          }
        },
      },
      onSubmit: async (values) => {
        try {
          await ctx.api.createBackfill(windowOf(values));
        } catch (err) {
          const field = errorExtra(err, "field");
          if (field && err && !(err.details && err.details.field)) err.details = Object.assign({}, err.details, { field });
          throw err;
        }
        toast("Backfill started");
        replace(estimateSlot);
        list.reload();
      },
    });
    replace(startSlot, h("h2", null, "Start a backfill"), start, estimateSlot);
  }
  return h("div", { class: "stack-lg" }, list, startSlot);
}
