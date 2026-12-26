// Tuning a rule without editing it: an override of its severity or dedup
// (GET/PUT /v1/rules/{id}/overrides) and maintenance windows that mute it for a time
// (GET/POST/DELETE /v1/rules/{id}/maintenance-windows). Neither changes the rule's text,
// so both survive a pack upgrade and a sync.
//
// Who may: both silence or re-route alerts, so for an active rule they need
// rules:promote; for a rule in staging or paused, rules:write is enough
// (src/trailgrep/api/routes/detections.py).

import { h } from "../../lib/dom.js";
import { badge, button, checkbox, confirmDialog, form, input, kvList, modal, select, severityPill, toast } from "../../components/index.js";
import { exactTime, loadFailure, section, timeAgo, words } from "../alerts/kit.js";
import { RULE_SEVERITIES } from "./model.js";

const DURATIONS = [
  { value: "1h", label: "1 hour" },
  { value: "4h", label: "4 hours" },
  { value: "8h", label: "8 hours" },
  { value: "1d", label: "1 day" },
  { value: "3d", label: "3 days" },
  { value: "7d", label: "7 days" },
];
const WINDOW_STATE = { active: { label: "Muted now", tone: "warn" }, scheduled: { label: "Scheduled", tone: "info" }, ended: { label: "Ended", tone: "neutral" } };

export function mayTune(ctx, rule) {
  return rule.status === "active" ? ctx.can("rules:promote") : ctx.can("rules:write");
}

// The body of PUT overrides from the dialog's values: a value left empty is not
// overridden, and nothing at all ({}) removes the overrides.
export function overrideBody(values) {
  const body = {};
  if (RULE_SEVERITIES.includes(values.severity)) body.severity = values.severity;
  if (String(values.dedup || "").trim()) body.dedup = String(values.dedup).trim();
  return body;
}

// The body of POST maintenance-windows: a duration, a start when one was given, the reason.
export function windowBody(values) {
  const body = { duration: values.duration, reason: String(values.reason || "").trim() };
  if (String(values.start || "").trim()) body.start = String(values.start).trim();
  return body;
}

function overrideDialog(ctx, rule, done) {
  const now = rule.overrides || {};
  const severity = select({
    label: "Severity of its alerts",
    name: "severity",
    value: now.severity || "",
    options: [{ value: "", label: "The rule's own (" + words(rule.severity) + ")" }].concat(RULE_SEVERITIES.map((s) => ({ value: s, label: words(s) }))),
  });
  const dedup = input({ label: "Dedup", name: "dedup", value: now.dedup || "", mono: true, placeholder: rule.dedup || "", hint: "No second alert for the same group within this time: 2h. Empty keeps the rule's own" + (rule.dedup ? " (" + rule.dedup + ")." : ".") });
  const dialog = modal({
    title: "Override severity or dedup",
    size: "md",
    body: h(
      "div",
      null,
      h("p", { class: "muted" }, "Used instead of the rule's own values. The rule ", h("strong", null, rule.name || rule.id), " is not edited, so this survives a pack upgrade."),
      form({
        fields: [severity, dedup],
        submitLabel: "Save override",
        failLabel: "Could not save the override",
        secondary: { label: "Cancel", onClick: () => dialog.close() },
        async onSubmit(values) {
          const body = overrideBody(values);
          const answer = await ctx.api.putRuleOverrides(rule.id, body);
          dialog.close();
          toast(Object.keys(body).length ? "Override saved." : "Override removed. The rule's own values apply again.", { kind: "success" });
          done(answer);
        },
      }),
    ),
  });
  return dialog;
}

function windowDialog(ctx, rule, done) {
  const duration = select({ label: "For", name: "duration", value: "4h", options: DURATIONS });
  const start = input({ label: "Starts", name: "start", mono: true, hint: "Empty starts now. Or a time such as 2026-12-30T22:00:00Z." });
  const reason = input({ label: "Reason", name: "reason", required: true, hint: "Why alerts are not wanted then. It is shown beside the window and in the audit log." });
  const dialog = modal({
    title: "Mute this rule for a time",
    size: "md",
    body: h(
      "div",
      null,
      h("p", { class: "muted" }, "The rule is still evaluated and what it finds is recorded, marked as muted. No alert is opened and nothing is delivered."),
      form({
        fields: [duration, start, reason],
        submitLabel: "Mute",
        failLabel: "Could not mute the rule",
        secondary: { label: "Cancel", onClick: () => dialog.close() },
        async onSubmit(values) {
          const made = await ctx.api.createRuleMaintenanceWindow(rule.id, windowBody(values));
          dialog.close();
          toast(made.state === "scheduled" ? "Scheduled. The rule is muted from " + exactTime(made.start) + " to " + exactTime(made.end) + "." : "Muted until " + exactTime(made.end) + ".", { kind: "success" });
          done(made);
        },
      }),
    ),
    initialFocus: reason.control,
  });
  return dialog;
}

// tuningSection(ctx, rule, {onChanged()}): `onChanged` reloads the rule, whose page
// carries `overrides`, `effective_severity`, `muted` and `muted_until`.
export function tuningSection(ctx, rule, opts) {
  const o = opts || {};
  const may = mayTune(ctx, rule);
  const changed = () => (o.onChanged ? o.onChanged() : null);
  let ended = false;

  // --- overrides ---------------------------------------------------------------
  const set = rule.overrides;
  const overrides = h(
    "div",
    { class: "detections-overrides" },
    h("h3", null, "Override"),
    set
      ? kvList([
          set.severity ? { key: "Severity", value: h("span", null, severityPill(set.severity), " instead of " + words(set.rule_severity || rule.severity)) } : null,
          set.dedup ? { key: "Dedup", value: set.dedup + " instead of " + (set.rule_dedup || rule.dedup || "none") } : null,
          { key: "Set", value: h("span", null, set.by ? "by " + set.by + " " : "", set.at ? timeAgo(set.at) : "") },
        ].filter(Boolean))
      : h("p", { class: "muted" }, "None. Alerts get the rule's own severity" + (rule.dedup ? " and dedup (" + rule.dedup + ")." : ".")),
    may
      ? h(
          "div",
          { class: "row-wrap" },
          button({ label: set ? "Change" : "Override severity or dedup", size: "sm", ariaLabel: set ? "Change the override" : null, onClick: () => overrideDialog(ctx, rule, changed) }),
          set
            ? button({
                label: "Remove",
                size: "sm",
                variant: "ghost",
                ariaLabel: "Remove the override",
                onClick: async (event) => {
                  const target = event.currentTarget;
                  target.setBusy(true);
                  try {
                    await ctx.api.putRuleOverrides(rule.id, {});
                    toast("Override removed. The rule's own values apply again.", { kind: "success" });
                    changed();
                  } catch (err) {
                    if (!(err && err.cancelled)) toast("Could not remove the override: " + err.message, { kind: "error" });
                  } finally {
                    target.setBusy(false);
                  }
                },
              })
            : null,
        )
      : null,
  );

  // --- maintenance windows -------------------------------------------------------
  const list = h("div", { class: "detections-windows-list" }, h("p", { class: "muted" }, "Loading maintenance windows."));

  async function end(target, item) {
    const running = item.state === "active";
    const yes = await confirmDialog({
      title: running ? "End this window now?" : "Remove this window?",
      body: running ? "The rule opens alerts again from now. What it found during the window stays muted." : "The window from " + exactTime(item.start) + " to " + exactTime(item.end) + " is removed.",
      actionLabel: running ? "End now" : "Remove",
    });
    if (!yes) return;
    target.setBusy(true);
    try {
      await ctx.api.deleteRuleMaintenanceWindow(rule.id, item.id);
      toast(running ? "The window is over. The rule opens alerts again." : "Window removed.", { kind: "success" });
      changed();
    } catch (err) {
      if (!(err && err.cancelled)) toast("Could not " + (running ? "end" : "remove") + " the window: " + err.message, { kind: "error" });
    } finally {
      target.setBusy(false);
    }
  }

  function draw(items) {
    if (items.length === 0) {
      list.replaceChildren(h("p", { class: "muted" }, ended ? "No maintenance window, now or before." : "No maintenance window. The rule opens an alert for everything it finds."));
      return;
    }
    list.replaceChildren(
      h(
        "ul",
        { class: "detections-window-list" },
        items.map((item) => {
          const state = WINDOW_STATE[item.state] || { label: words(item.state), tone: "neutral" };
          const ofPack = item.scope === "pack";
          return h(
            "li",
            { class: "detections-window" },
            h("p", null, badge(state.label, { tone: state.tone }), " ", exactTime(item.start), " to ", exactTime(item.end)),
            h("p", null, item.reason),
            h("p", { class: "muted" }, "By " + (item.author || "someone"), ofPack ? h("span", null, ", for the whole pack ", h("a", { href: ctx.href("/detections", { tab: "packs", pack: item.target }) }, item.target)) : null),
            may && !ofPack ? button({ label: item.state === "active" ? "End now" : "Remove", size: "sm", variant: "ghost", ariaLabel: (item.state === "active" ? "End the window: " : "Remove the window: ") + item.reason, onClick: (event) => end(event.currentTarget, item) }) : null,
          );
        }),
      ),
    );
  }

  async function load() {
    try {
      const page = await ctx.api.listRuleMaintenanceWindows(rule.id, ended ? { ended: "true" } : undefined, { cancelKey: "rule-windows" });
      draw((page && page.items) || []);
    } catch (err) {
      if (err && err.cancelled) return;
      list.replaceChildren(loadFailure(ctx, { error: err, what: "Could not load the maintenance windows", forbidden: "see maintenance windows", needs: "rules:read", onRetry: load }));
    }
  }

  const windows = h(
    "div",
    { class: "detections-windows" },
    h("h3", null, "Maintenance windows"),
    list,
    h(
      "div",
      { class: "row-wrap" },
      may ? button({ label: "Mute for a time", size: "sm", onClick: () => windowDialog(ctx, rule, changed) }) : null,
      checkbox({ label: "Show ended windows", name: "ended", checked: false, onChange: (checked) => { ended = checked; load(); } }),
    ),
  );
  const cannot = !may && ctx.can("rules:write") ? h("p", { class: "muted small" }, "This rule is active: muting it or overriding its severity needs the permission rules:promote.") : null;

  load();
  return section("Tuning", [overrides, windows, cannot], { class: "detections-tuning" });
}
