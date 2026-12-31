// The ingest budget on Settings > Usage: a ceiling in GB for a calendar month (UTC), what
// is ingested so far, where the month is heading, and what happens when the ceiling is
// reached. GET /v1/usage/budget is read by whoever may read usage; PUT replaces the
// whole budget and needs settings:write (src/trailgrep/lifecycle/budget.py).
//
// The form edits the monthly figure, the warning marks and what happens at the ceiling.
// The destination that is told and the per-connection daily caps are sent back as they
// are, so saving here never drops them. The version the budget was read at goes back
// too: the server replaces the budget only while nobody else has saved it since, so
// what is sent back unchanged is never an older state written over a newer one.

import { h, replace } from "../../lib/dom.js";
import { formatNumber, formatVolume } from "../../lib/format.js";
import { badge, button, confirmDialog, form, input, kvList, notice, select, toast } from "../../components/index.js";
import { exactTime } from "../alerts/kit.js";
import { sectionTitle } from "./layout.js";

const STATES = {
  ok: { label: "Within budget", tone: "ok" },
  warning: { label: "Warning mark reached", tone: "warn" },
  exceeded: { label: "Budget reached", tone: "danger" },
};
const AT_CEILING = {
  notify: "People are told. Ingest goes on.",
  pause: "People are told and every connection is paused until the month ends or the budget is raised.",
};

const percent = (fraction) => formatNumber(Math.round(Number(fraction) * 1000) / 10) + "%";

// "80, 100" -> [0.8, 1]; null when a part is not a percentage above 0.
export function marksFromText(text) {
  const parts = String(text || "").split(/[,\s]+/).filter(Boolean);
  const found = parts.map((part) => Number(part.replace(/%$/, "")) / 100);
  if (found.some((n) => !Number.isFinite(n) || n <= 0 || n > 10)) return null;
  return found;
}

// What PUT takes, from what GET gave: the parts this form does not edit go back unchanged.
export function budgetBody(view, changes) {
  const kept = (view && view.budget) || {};
  const caps = (kept.connection_caps || []).map((cap) => ({ connection_id: cap.connection_id, daily_gb: cap.daily_gb }));
  const body = { monthly_gb: kept.monthly_gb === undefined ? null : kept.monthly_gb, on_exceed: kept.on_exceed || "notify", budget_sink_id: kept.budget_sink_id || null, connection_caps: caps };
  if (Array.isArray(kept.warn_at)) body.warn_at = kept.warn_at;
  if (view && typeof view.version === "number") body.version = view.version;
  return Object.assign(body, changes || {});
}

function summary(view) {
  const budget = view.budget || {};
  const monthly = budget.monthly_gb;
  const state = STATES[view.state] || STATES.ok;
  const used = formatVolume(view.month_to_date_gb) + (monthly && view.used_fraction !== null && view.used_fraction !== undefined ? " (" + percent(view.used_fraction) + " of the budget)" : "");
  const rows = [
    { key: "Month", value: String(view.month || "") + " (UTC)" },
    { key: "Ingested so far", value: used },
    { key: "Heading for", value: view.projected_gb ? formatVolume(view.projected_gb) + " by the end of the month" : "Too little ingested yet to say" },
  ];
  if (monthly) {
    rows.unshift({ key: "Budget", value: formatVolume(monthly) + " a month" });
    rows.push({ key: "At the budget", value: AT_CEILING[budget.on_exceed] || AT_CEILING.notify });
    rows.push({ key: "Told through", value: budget.budget_sink_id ? "The alert destination chosen for the budget" : "No alert destination is chosen: the warning shows on Health and Home only" });
  }
  const marks = (view.thresholds || []).length
    ? h(
        "ul",
        { class: "budget-marks", "aria-label": "Warning marks" },
        view.thresholds.map((mark) => h("li", null, percent(mark.at) + " (" + formatVolume(mark.gb) + "): ", mark.crossed ? h("strong", null, "reached" + (mark.crossed_at ? " " + exactTime(mark.crossed_at) : "")) : "not reached this month")),
      )
    : null;
  const paused = (view.paused_connections || []).length;
  const caps = (view.connection_caps || []).length;
  return h(
    "div",
    { class: "stack" },
    monthly ? h("p", { class: "budget-state" }, badge(state.label, { tone: state.tone })) : h("p", { class: "muted" }, "No monthly budget is set. Nothing is announced or paused, however much is ingested."),
    kvList(rows),
    marks,
    paused ? notice(paused + (paused === 1 ? " connection is" : " connections are") + " paused by the budget until the month ends or the budget is raised.", { tone: "warn" }) : null,
    view.pause_unavailable ? notice("The budget is reached and connections were to be paused, but they could not be paused. Ingest goes on.", { tone: "danger" }) : null,
    caps ? h("p", { class: "muted small" }, caps + (caps === 1 ? " connection has" : " connections have") + " a daily cap. Saving here keeps " + (caps === 1 ? "it" : "them") + ".") : null,
  );
}

// budgetBlock(ctx, {canWrite}) -> a section that reads the budget itself and redraws
// after every change. A failed read says why and can be retried; the rest of the page
// does not depend on it.
export function budgetBlock(ctx, opts) {
  const canWrite = Boolean(opts && opts.canWrite);
  const slot = h("div", { class: "stack", "aria-live": "polite" }, h("p", { class: "muted" }, "Reading the budget\u2026"));
  const el = h("section", { class: "stack budget-block" }, sectionTitle("Budget"), h("p", { class: "muted small" }, "A ceiling on what is ingested in a calendar month, so that a noisy source is noticed before the bill."), slot);

  function show(view) {
    const has = Boolean(view.budget && view.budget.monthly_gb);
    const actions = canWrite
      ? h(
          "div",
          { class: "row-wrap" },
          button({ label: has ? "Change the budget" : "Set a budget", variant: "secondary", onClick: () => edit(view) }),
          has ? button({ label: "Remove the budget", variant: "ghost", onClick: (event) => remove(view, event.currentTarget) }) : null,
        )
      : h("p", { class: "muted small" }, "Changing the budget needs the permission to change settings.");
    replace(slot, summary(view), actions);
  }

  function edit(view) {
    const budget = view.budget || {};
    const monthly = input({ label: "Budget in GB a month", name: "monthly_gb", type: "number", required: true, hint: "Ingested so far this month: " + formatVolume(view.month_to_date_gb) + "." });
    monthly.control.setAttribute("min", "0");
    monthly.control.setAttribute("step", "any");
    if (budget.monthly_gb) monthly.setValue(String(budget.monthly_gb));
    const marks = input({ label: "Warn at (percent of the budget)", name: "warn_at", hint: "One or more, with commas between them. Each is announced once a month." });
    marks.setValue((budget.warn_at || [0.8, 1]).map((at) => String(Math.round(at * 1000) / 10)).join(", "));
    const mode = select({ label: "When the budget is reached", name: "on_exceed", value: budget.on_exceed || "notify", options: [{ value: "notify", label: "Tell people" }, { value: "pause", label: "Tell people and pause every connection" }] });
    const body = form({
      submitLabel: "Save the budget",
      failLabel: "Could not save the budget",
      fields: [monthly, marks, mode],
      secondary: { label: "Cancel", onClick: () => show(view) },
      validate: (values) => {
        if (!(Number(values.monthly_gb) > 0)) return { monthly_gb: "Enter a number of GB above 0." };
        if (!marksFromText(values.warn_at)) return { warn_at: "Enter percentages above 0 with commas between them, for example 80, 100." };
        return null;
      },
      onSubmit: async (values) => {
        let saved;
        try {
          saved = await ctx.api.putUsageBudget(budgetBody(view, { monthly_gb: Number(values.monthly_gb), warn_at: marksFromText(values.warn_at), on_exceed: values.on_exceed === "pause" ? "pause" : "notify" }));
        } catch (err) {
          if (stale(err)) return;
          throw err;
        }
        toast("Budget saved");
        show(saved);
      },
    });
    replace(slot, body);
    monthly.control.focus();
  }

  async function remove(view, trigger) {
    const caps = ((view.budget || {}).connection_caps || []).length;
    const sure = await confirmDialog({
      title: "Remove the monthly budget?",
      body: "Nothing is announced or paused for the month any more." + (caps ? " The daily caps of connections stay." : "") + ((view.paused_connections || []).length ? " Connections the budget paused are resumed." : ""),
      actionLabel: "Remove the budget",
    });
    if (!sure) return;
    if (trigger && trigger.setBusy) trigger.setBusy(true);
    try {
      const saved = await ctx.api.putUsageBudget(budgetBody(view, { monthly_gb: null }));
      toast("Budget removed");
      show(saved);
    } catch (err) {
      if (err && err.cancelled) return;
      if (trigger && trigger.setBusy) trigger.setBusy(false);
      if (stale(err)) return;
      toast("Could not remove the budget: " + ((err && err.message) || "the server did not answer") + ".", { kind: "error" });
    }
  }

  // Someone else saved the budget after this block read it: the server stored nothing.
  // Say so and read the budget again, so that the next change starts from theirs.
  function stale(err) {
    if (!(err && err.code === "version_conflict")) return false;
    toast("Someone else changed the budget while you had it open, so nothing was saved. This is the budget as it is now. Make your change again if it is still wanted.", { kind: "error" });
    load();
    return true;
  }

  async function load() {
    replace(slot, h("p", { class: "muted" }, "Reading the budget\u2026"));
    try {
      show(await ctx.api.getUsageBudget());
    } catch (err) {
      if (err && err.cancelled) return;
      replace(slot, notice("Could not read the budget: " + ((err && err.message) || "the server did not answer") + ".", { tone: "danger", action: { label: "Retry", onClick: load } }));
    }
  }

  load();
  return el;
}
