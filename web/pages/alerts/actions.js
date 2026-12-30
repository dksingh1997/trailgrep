// Two things an alert offers beyond changing its status: an exception to the rule that
// raised it, and a triage by the built-in AI analyst (when the server has one set up).

import { h } from "../../lib/dom.js";
import { formatNumber, plural } from "../../lib/format.js";
import { toIso } from "../../lib/time.js";
import { badge, button, errorPanel, form, input, modal, notice, select, skeleton, textarea, toast } from "../../components/index.js";
import { errInfo, exactTime, fieldError, isForbidden, section, words } from "./kit.js";

const EXPIRY = [
  { value: "never", label: "Never" },
  { value: "7", label: "In 7 days" },
  { value: "30", label: "In 30 days" },
  { value: "90", label: "In 90 days" },
];

// POST /v1/rules/{id}/exceptions {filter, reason, expires_at}. Events that match the
// filter stop raising this rule's alerts.
export function exceptionDialog(ctx, opts) {
  const o = opts || {};
  const filter = input({ label: "Filter", name: "filter", value: o.filter || "", mono: true, required: true, hint: "Events that match this filter no longer raise alerts for this rule. Example: userIdentity.userName=deploy-bot" });
  const reason = textarea({ label: "Reason", name: "reason", rows: 2, required: true, hint: "Why this is expected. It is shown beside the exception." });
  const expires = select({ label: "Expires", name: "expires", value: "never", options: EXPIRY });
  const dialog = modal({
    title: "Create exception",
    size: "md",
    body: h(
      "div",
      null,
      h("p", { class: "muted" }, "For the rule ", h("strong", null, o.ruleName || o.ruleId), "."),
      form({
        fields: [filter, reason, expires],
        submitLabel: "Create exception",
        failLabel: "Could not create the exception",
        secondary: { label: "Cancel", onClick: () => dialog.close() },
        async onSubmit(values) {
          const body = { filter: String(values.filter).trim(), reason: String(values.reason).trim() };
          if (values.expires !== "never") body.expires_at = toIso(Date.now() + Number(values.expires) * 86400000);
          try {
            const made = await ctx.api.createRuleException(o.ruleId, body);
            dialog.close();
            toast("Exception created. Matching events no longer raise this rule's alerts.", { kind: "success" });
            if (o.onDone) o.onDone(made);
          } catch (err) {
            throw fieldError(err, { expires_at: "expires" });
          }
        },
      }),
    ),
    initialFocus: o.filter ? reason.control : filter.control,
  });
  return dialog;
}

const VERDICT_TONE = { true_positive: "danger", likely_true_positive: "danger", false_positive: "ok", likely_false_positive: "ok", benign: "ok", needs_more_information: "warn", inconclusive: "warn" };

// A tool call one of whose queries stopped at the scan limit (`queries[].partial`): what
// the analyst read with it is a part of the matching events.
function readInPart(item) {
  return (item.queries || []).some((query) => Boolean(query) && query.partial === true);
}

// What a finished triage run says: verdict, confidence, findings with their evidence. A
// tool call that read only a part is marked, and so is a finding that rests on one.
export function triageResult(run) {
  const result = (run && run.result) || {};
  const evidence = result.evidence || [];
  const usage = run.usage || {};
  const inPart = evidence.filter(readInPart).map((item) => item.n);
  const cited = (f) => {
    const weak = (f.tool_calls || []).filter((n) => inPart.includes(n));
    return " (evidence " + f.tool_calls.join(", ") + (weak.length ? "; partial: " + weak.join(", ") : "") + ")";
  };
  const findings = (result.findings || []).map((f) => h("li", null, f.finding, (f.tool_calls || []).length ? h("span", { class: "muted" }, cited(f)) : null));
  const steps = (result.next_steps || []).map((step) => h("li", null, step));
  const times = (result.timeline || []).map((item) => h("li", null, h("span", { class: "mono" }, item.time ? exactTime(item.time) : ""), " ", item.event));
  const used = evidence.map((item) => h("li", { class: item.error ? "alerts-evidence-failed" : null }, h("span", { class: "mono" }, item.n + ". " + item.tool), readInPart(item) ? [" ", badge("Partial", { tone: "warn" })] : null, item.error ? " failed: " : ": ", h("span", { class: "muted" }, String(item.result || "").slice(0, 300))));
  const one = inPart.length === 1;
  return h(
    "div",
    { class: "alerts-triage" },
    h("p", { class: "alerts-triage-verdict" }, badge(words(result.verdict || run.status || "unknown"), { tone: VERDICT_TONE[result.verdict] || "neutral" }), result.confidence ? h("span", { class: "muted" }, " " + words(result.confidence) + " confidence") : null),
    result.summary ? h("p", null, result.summary) : null,
    (result.warnings || []).map((w) => notice(String(w), { tone: "warn" })),
    inPart.length
      ? notice(inPart.length + " of the " + plural(evidence.length, "tool call", "tool calls") + " read only a part of the matching events: a query stopped at its scan limit. What the analyst found with " + (one ? "it" : "them") + " is a lower bound. " + (one ? "It is" : "They are") + " marked Partial under Evidence.", { tone: "warn" })
      : null,
    findings.length ? h("div", null, h("h3", null, "Findings"), h("ul", null, findings)) : null,
    times.length ? h("div", null, h("h3", null, "What happened"), h("ol", null, times)) : null,
    steps.length ? h("div", null, h("h3", null, "Next steps"), h("ul", null, steps)) : null,
    used.length ? h("details", null, h("summary", null, "Evidence (" + used.length + " tool " + (used.length === 1 ? "call" : "calls") + ")"), h("ol", { class: "alerts-evidence" }, used)) : null,
    h("p", { class: "muted alerts-triage-meta" }, [run.model, usage.total_tokens ? formatNumber(usage.total_tokens) + " tokens" : null, run.stopped_reason && run.stopped_reason !== "completed" ? "stopped: " + words(run.stopped_reason).toLowerCase() : null].filter(Boolean).join(" \u00b7 ")),
  );
}

// "Ask the analyst": GET /v1/agent/status says whether a model is set up; the button
// starts POST /v1/agent/triage/{alert_id}. Shown only to roles with agents:use.
export function analystSection(ctx, alert, opts) {
  const o = opts || {};
  const body = h("div", { class: "alerts-analyst" }, skeleton({ lines: 2 }));
  const el = section("Ask the analyst", body, { class: "alerts-analyst-card" });

  function ready(status) {
    const out = h("div", { class: "alerts-analyst-out", "aria-live": "polite" });
    const ask = button({
      label: "Triage this alert",
      icon: "play",
      size: "sm",
      onClick: async () => {
        ask.setBusy(true);
        out.replaceChildren(h("p", { class: "muted" }, "The analyst is reading the alert and searching around it. This can take a minute."));
        try {
          const run = await ctx.api.triageAlert(alert.id, {});
          out.replaceChildren(triageResult(run));
          if (run.note_id && o.onNote) o.onNote(run);
        } catch (err) {
          if (err.cancelled) return;
          out.replaceChildren(failure(err));
        } finally {
          ask.setBusy(false);
        }
      },
    });
    body.replaceChildren(h("p", { class: "muted" }, "The built-in AI analyst gathers context, searches around the alert and writes its verdict as a note. Model: " + (status.model || "not named") + "."), ask, out);
  }

  function failure(err) {
    if (err.code === "agent_not_configured") return notice(err.message, { tone: "warn" });
    if (isForbidden(err)) return notice("Your role cannot use the AI analyst. It needs the permission " + ((errInfo(err, "needs") || ["agents:use"]).join(" or ")) + ".", { tone: "warn" });
    return errorPanel({ what: "The analyst could not triage this alert", error: err, compact: true });
  }

  ctx.api
    .getAgentStatus()
    .then((status) => {
      if (status && status.configured) ready(status);
      else body.replaceChildren(h("p", { class: "alerts-analyst-off" }, "The AI analyst is not set up on this server."), h("p", { class: "muted" }, (status && status.reason) || "No model credential is configured."));
    })
    .catch((err) => {
      if (err.cancelled) return;
      body.replaceChildren(failure(err));
    });
  return el;
}
