// Detections, Check past data: run many rules over events that are already stored and see
// what each would have raised (POST /v1/rules/backtest). The server answers at once when
// the check is quick, otherwise with a job that is asked for until it is over
// (GET /v1/rules/backtest/{id}) and can be stopped (DELETE). Opening real alerts for
// what was found is a choice, off by default, and needs alerts:write.
//
// Two more things on this tab: one click checks the last 30 days against today's threat
// lists (`selection: threat_intel`: the rules that read a threat list, because a list
// changes after the events were checked), and the checks the server keeps are listed
// (GET /v1/rules/backtest), each to open again or, while it runs, to stop.

import { h, replace } from "../../lib/dom.js";
import { formatNumber, plural } from "../../lib/format.js";
import { badge, button, checkbox, emptyState, errorPanel, input, notice, select, severityPill, skeleton, statTile, table } from "../../components/index.js";
import { errInfo, exactTime, section } from "../alerts/kit.js";

const SEVERITIES = ["critical", "high", "medium", "low", "info"];
const POLL_MS = 1500;
const OVER = ["done", "cancelled", "failed"];

// The request body from the form's values: only what was filled in is sent.
export function backtestBody(values) {
  const v = values || {};
  const names = (text) => String(text || "").split(/[\s,]+/).map((part) => part.trim()).filter(Boolean);
  const body = { start: String(v.start || "").trim(), end: String(v.end || "").trim(), wait_seconds: 5 };
  if (names(v.source_types).length) body.source_types = names(v.source_types);
  if (names(v.rule_ids).length) body.rule_ids = names(v.rule_ids);
  if (SEVERITIES.includes(v.severity)) body.severity = [v.severity];
  if (v.open_alerts) {
    body.open_alerts = true;
    if (v.notify) body.notify = true;
  }
  return body;
}

// The one-click check: the rules that read a threat list, over the last 30 days.
export function threatIntelBody() {
  return { selection: "threat_intel", start: "-30d", end: "now", wait_seconds: 5 };
}

// What a kept check was asked to do, in a few words.
export function checkWords(job) {
  const r = job.request || {};
  const days = Math.round((Date.parse(r.end) - Date.parse(r.start)) / 86400000);
  const span = Number.isFinite(days) && days >= 1 ? plural(days, "day", "days") : "under a day";
  return (r.selection === "threat_intel" ? "Threat indicators, " : "") + span + (r.index ? ", index " + r.index : "") + (r.open_alerts ? ", opened alerts" : "");
}

const STATE_BADGE = { done: { label: "Done", tone: "ok" }, running: { label: "Running", tone: "info" }, queued: { label: "Waiting", tone: "info" }, cancelled: { label: "Stopped", tone: "warn" }, failed: { label: "Failed", tone: "danger" } };

// What limits a row's number, as words. A count that is not the whole truth says so.
export function rowCaveats(row) {
  const out = [];
  if (row.error) out.push({ tone: "danger", label: "Failed" });
  if (row.partial) out.push({ tone: "warn", label: "Partial" });
  if (row.lower_bound) out.push({ tone: "warn", label: "At least" });
  if (row.approximate) out.push({ tone: "warn", label: "Approximate" });
  return out;
}

function summaryNotices(job) {
  const s = job.summary || {};
  const out = [];
  if (job.state === "cancelled" || s.cancelled) out.push(notice("The check was stopped early. Rules it had not reached are not in the result.", { tone: "warn" }));
  if (s.partial) out.push(notice("Partial: at least one rule could not read all of its events, so its numbers are a lower bound. The rows marked Partial say which.", { tone: "warn" }));
  if (s.rules_failed) out.push(notice(plural(s.rules_failed, "rule", "rules") + " could not be checked. The reason is in the row.", { tone: "danger" }));
  if (s.rules_over_limit) out.push(notice(plural(s.rules_over_limit, "rule was", "rules were") + " left out because the check takes a limited number of rules at once. Narrow the selection to check them.", { tone: "warn" }));
  if ((s.unknown_rule_ids || []).length) out.push(notice("No rule has the id " + s.unknown_rule_ids.join(", ") + ".", { tone: "warn" }));
  if (s.selection === "threat_intel") out.push(notice("Checked the rules that read a threat list" + ((s.threat_tables || []).length ? " (" + s.threat_tables.join(", ") + ")" : "") + ", against the lists as they are today.", { tone: "info" }));
  if (s.rules_waiting) out.push(notice(plural(s.rules_waiting, "rule was", "rules were") + " not evaluated because a list " + (s.rules_waiting === 1 ? "it reads" : "they read") + " has no rows yet. The row says which list.", { tone: "warn" }));
  return out;
}

export function backtestResult(ctx, job) {
  const s = job.summary || {};
  const rows = job.rules || [];
  const opened = rows.reduce((sum, row) => sum + (row.alerts_opened || 0), 0);
  const tiles = h(
    "div",
    { class: "detections-backtest-tiles" },
    statTile({ label: "Rules checked", value: formatNumber(s.rules_run || 0), hint: "of " + formatNumber(s.rules_selected || 0) + " selected" }),
    statTile({ label: "Rules that would raise", value: formatNumber(s.rules_fired || 0) }),
    statTile({ label: "Alerts they would raise", value: (s.partial ? "At least " : "") + formatNumber(s.would_raise || 0) }),
    statTile({ label: "Events read", value: formatNumber(s.events_read || 0) }),
    s.open_alerts ? statTile({ label: "Alerts opened", value: formatNumber(opened), hint: s.notify ? "Sent to the alert destinations" : "Not sent anywhere" }) : null,
  );
  const period = s.start ? h("p", { class: "muted small" }, "Events between " + exactTime(s.start) + " and " + exactTime(s.end) + (s.index ? ", index " + s.index : "") + ".") : null;
  const list = rows.length
    ? table({
        label: "What each rule would have raised",
        rows,
        virtual: rows.length > 200,
        columns: [
          { key: "name", label: "Rule", primary: true, render: (row) => h("a", { href: ctx.href("/detections/" + encodeURIComponent(row.rule_id)) }, row.name || row.rule_id) },
          { key: "severity", label: "Severity", width: 100, render: (row) => severityPill(row.severity) },
          { key: "would_raise", label: "Would raise", align: "right", width: 100, render: (row) => (row.lower_bound || row.partial ? "At least " : "") + formatNumber(row.would_raise || 0) },
          { key: "suppressed", label: "Suppressed", align: "right", width: 100, render: (row) => formatNumber(row.suppressed || 0) },
          { key: "group_count", label: "Entities", align: "right", width: 80, render: (row) => formatNumber(row.group_count || 0) },
          { key: "last_at", label: "Last", width: 150, render: (row) => (row.last_at ? exactTime(row.last_at) : "\u2013") },
          {
            key: "notes",
            label: "Notes", optional: 1, width: 180,
            render: (row) => {
              const marks = rowCaveats(row).map((mark) => badge(mark.label, { tone: mark.tone }));
              const lines = [row.error ? (typeof row.error === "string" ? row.error : row.error.message || "Failed") : null].concat(row.notes || []).filter(Boolean);
              if (row.alerts_opened !== undefined) lines.push(formatNumber(row.alerts_opened || 0) + " opened, " + formatNumber(row.alerts_existing || 0) + " already there, " + formatNumber(row.alerts_muted || 0) + " muted, " + formatNumber(row.alerts_not_opened || 0) + " not opened");
              return marks.length || lines.length ? h("span", { class: "detections-backtest-notes" }, marks, lines.length ? " " + lines.join(" ") : "") : "\u2013";
            },
          },
        ],
      })
    : emptyState({ compact: true, icon: "rule", title: "No rule matched the selection", note: "Clear the source types and the severity to check every rule." });
  return h("div", { class: "stack detections-backtest-result", "data-job": job.id }, summaryNotices(job), tiles, period, list);
}

// `opts.pollMs` is how often a running check is asked for (tests make it short).
export function backtestView(context, opts) {
  let ctx = context;
  const pollMs = (opts && opts.pollMs) || POLL_MS;
  let timer = null;
  let live = null; // the job being waited for
  let gone = false;
  const q = ctx.query || {};
  const canOpen = ctx.can("alerts:write");
  const fields = {
    start: input({ label: "From", name: "start", value: q.start || "-7d", hint: "A time such as 2026-12-01T00:00:00Z, or -30d.", mono: true }),
    end: input({ label: "To", name: "end", value: q.end || "now", mono: true }),
    source_types: input({ label: "Source types (optional)", name: "source_types", value: q.source_type || "", hint: "For example aws:cloudtrail. Empty checks every rule.", mono: true }),
    severity: select({ label: "Severity", name: "severity", value: "", options: [{ value: "", label: "Any" }].concat(SEVERITIES.map((id) => ({ value: id, label: id[0].toUpperCase() + id.slice(1) }))) }),
  };
  const notify = checkbox({ label: "Also send them to the alert destinations", name: "notify", checked: false });
  notify.hidden = true;
  const open = checkbox({
    label: "Open alerts for what active rules would have raised",
    name: "open_alerts",
    checked: false,
    hint: "Alerts are shared records. Leave this off to only look.",
    onChange: (checked) => (notify.hidden = !checked),
  });
  const out = h("div", { class: "detections-backtest-out", "aria-live": "polite" });
  const go = button({ label: "Check past data", variant: "primary", icon: "history", type: "submit" });

  function stopWaiting() {
    if (timer) clearTimeout(timer);
    timer = null;
  }

  function fail(err) {
    const field = errInfo(err, "field");
    if (field && fields[field]) fields[field].setError(err.message);
    replace(out, errorPanel({ what: "Could not check past data", error: err, compact: true }));
  }

  function progress(job) {
    const cancel = button({
      label: "Stop",
      size: "sm",
      onClick: async () => {
        cancel.setBusy(true);
        try {
          await ctx.api.cancelRulesBacktest(job.id);
        } catch (err) {
          if (!(err && err.cancelled)) replace(out, errorPanel({ what: "Could not stop the check", error: err, compact: true }));
        }
      },
    });
    replace(
      out,
      h(
        "div",
        { class: "detections-backtest-progress card card-pad", role: "status" },
        h("progress", { max: String(job.rules_total || 1), value: String(job.rules_done || 0), "aria-label": "Rules checked" }),
        h("p", null, formatNumber(job.rules_done || 0) + " of " + plural(job.rules_total || 0, "rule", "rules") + " checked. " + formatNumber(job.rules_fired || 0) + " would raise " + plural(job.would_raise || 0, "alert", "alerts") + " so far."),
        h("div", null, cancel),
      ),
    );
  }

  function show(job) {
    if (gone) return;
    if (!job || !OVER.includes(job.state)) {
      live = job;
      progress(job);
      timer = setTimeout(poll, pollMs);
      return;
    }
    live = null;
    go.setBusy(false);
    intel.setBusy(false);
    loadKept();
    if (job.state === "failed") {
      const e = job.error || {};
      replace(out, errorPanel({ what: "The check of past data failed", why: e.message || "The server gave no reason.", compact: true }));
      return;
    }
    replace(out, backtestResult(ctx, job));
  }

  async function poll() {
    timer = null;
    if (gone || !live) return;
    try {
      show(await ctx.api.getRulesBacktest(live.id, undefined, { cancelKey: "rules-backtest-job" }));
    } catch (err) {
      if (err && err.cancelled) return;
      live = null;
      go.setBusy(false);
      intel.setBusy(false);
      fail(err);
    }
  }

  // `body` is given by the one-click check; the form builds its own.
  async function start(body) {
    stopWaiting();
    live = null;
    Object.keys(fields).forEach((name) => fields[name].setError(null));
    (body ? intel : go).setBusy(true);
    replace(out, skeleton({ lines: 3, label: "Checking past data" }));
    try {
      show(await ctx.api.startRulesBacktest(body || backtestBody({ start: fields.start.getValue(), end: fields.end.getValue(), source_types: fields.source_types.getValue(), severity: fields.severity.getValue(), open_alerts: canOpen && open.getValue(), notify: canOpen && notify.getValue() })));
    } catch (err) {
      go.setBusy(false);
      intel.setBusy(false);
      if (!(err && err.cancelled)) fail(err);
    }
  }

  // --- the checks the server keeps ------------------------------------------------
  const kept = h("div", { class: "detections-backtest-kept" }, h("p", { class: "muted" }, "Loading earlier checks."));

  async function open1(target, job) {
    target.setBusy(true);
    try {
      stopWaiting();
      show(await ctx.api.getRulesBacktest(job.id, undefined, { cancelKey: "rules-backtest-job" }));
      if (out.scrollIntoView) out.scrollIntoView({ block: "start" });
    } catch (err) {
      if (!(err && err.cancelled)) fail(err);
    } finally {
      target.setBusy(false);
    }
  }

  async function stop1(target, job) {
    target.setBusy(true);
    try {
      await ctx.api.cancelRulesBacktest(job.id);
      loadKept();
    } catch (err) {
      if (!(err && err.cancelled)) replace(kept, errorPanel({ what: "Could not stop the check", error: err, compact: true, onRetry: loadKept }));
    } finally {
      target.setBusy(false);
    }
  }

  function drawKept(page) {
    const items = (page && page.items) || [];
    if (items.length === 0) {
      replace(kept, h("p", { class: "muted" }, "No earlier check is kept." + (page && page.kept_days ? " A check is kept for " + plural(page.kept_days, "day", "days") + "." : "")));
      return;
    }
    replace(
      kept,
      table({
        label: "Earlier checks",
        rows: items,
        columns: [
          { key: "started_at", label: "Started", primary: true, minWidth: 150, render: (job) => exactTime(job.started_at) },
          { key: "started_by", label: "By", width: 170, optional: 1, render: (job) => h("span", { class: "truncate", title: job.started_by || "" }, job.started_by || "\u2013") },
          { key: "request", label: "What", width: 200, render: (job) => checkWords(job) },
          { key: "state", label: "State", width: 100, render: (job) => { const mark = STATE_BADGE[job.state] || { label: job.state, tone: "neutral" }; return badge(mark.label, { tone: mark.tone }); } },
          { key: "rules_done", label: "Rules", align: "right", width: 90, render: (job) => formatNumber(job.rules_done || 0) + " of " + formatNumber(job.rules_total || 0) },
          // `summary.partial`: a rule of the check could not read all of its events, so the sum is a lower bound.
          { key: "would_raise", label: "Would raise", align: "right", width: 120, render: (job) => (job.summary && job.summary.partial ? "At least " : "") + formatNumber(job.would_raise || 0) },
          {
            key: "actions",
            label: "Actions",
            labelHidden: true,
            width: 130,
            render: (job) =>
              h(
                "span",
                { class: "row-wrap" },
                button({ label: "Show", size: "sm", variant: "ghost", ariaLabel: "Show the check started " + exactTime(job.started_at), onClick: (event) => open1(event.currentTarget, job) }),
                OVER.includes(job.state) ? null : button({ label: "Stop", size: "sm", ariaLabel: "Stop the check started " + exactTime(job.started_at), onClick: (event) => stop1(event.currentTarget, job) }),
              ),
          },
        ],
      }),
      h("p", { class: "muted small" }, "The server keeps the last " + formatNumber(page.kept || items.length) + " checks" + (page.kept_days ? ", each for " + plural(page.kept_days, "day", "days") : "") + "."),
    );
  }

  async function loadKept() {
    if (gone) return;
    try {
      drawKept(await ctx.api.listRulesBacktests(undefined, { cancelKey: "rules-backtest-kept" }));
    } catch (err) {
      if (gone || (err && err.cancelled)) return;
      replace(kept, errorPanel({ what: "Could not load the earlier checks", error: err, compact: true, onRetry: loadKept }));
    }
  }

  const intel = button({ label: "Check the past 30 days against today's threat indicators", icon: "shield", onClick: () => start(threatIntelBody()) });
  const intelCard = h(
    "div",
    { class: "detections-backtest-intel card card-pad" },
    h("p", null, "Threat lists change every day, after the events were checked. This runs the rules that read a threat list over the last 30 days, so an address that was listed today is found in events from last week. It only looks: no alert is opened."),
    h("div", null, intel),
  );

  const form = h(
    "form",
    {
      class: "detections-backtest-form card card-pad",
      "aria-label": "Check past data",
      novalidate: "",
      onSubmit: (event) => {
        event.preventDefault();
        start();
      },
    },
    h("div", { class: "detections-backtest-fields" }, fields.start, fields.end, fields.source_types, fields.severity),
    canOpen ? h("div", { class: "stack" }, open, notify) : null,
    h("div", null, go),
  );
  const el = h(
    "div",
    { class: "stack-lg detections-backtest" },
    h("p", { class: "muted" }, "Rules run on events as they arrive. Events loaded later, by a backfill or from an archive, were never checked: this runs the rules over them and says what each would have raised."),
    ctx.can("rules:write") ? form : emptyState({ compact: true, icon: "key", title: "Checking past data needs the permission rules:write", note: "An administrator can add it to your role under Settings, Roles." }),
    ctx.can("rules:write") ? intelCard : null,
    out,
    ctx.can("rules:write") ? section("Earlier checks", kept, { class: "detections-backtest-earlier" }) : null,
  );
  if (ctx.can("rules:write")) loadKept();
  return {
    el,
    update(next) {
      ctx = next;
    },
    destroy() {
      gone = true;
      stopWaiting();
      ctx.api.cancel("rules-backtest-job");
      ctx.api.cancel("rules-backtest-kept");
    },
  };
}
