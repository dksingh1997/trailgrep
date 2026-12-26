// One detection rule: what it looks for, how it is doing, its tests, a backtest, its
// tuning (an override of severity or dedup, maintenance windows), its exceptions and its
// versions. Changes: promote from staging, pause, resume, delete, revert to a version.
//
// A first-seen rule (type: new_value) also shows what must be new, for whom, and what
// the rule remembers (firstseen.js).

import { h } from "../../lib/dom.js";
import { formatNumber, formatPercent } from "../../lib/format.js";
import { badge, button, codeBlock, confirmByTyping, confirmDialog, kvList, notice, severityPill, statusDot, toast } from "../../components/index.js";
import { act, errInfo, exactTime, loadFailure, noAccess, pageHead, ruleStatus, searchHref, section, stateSlot, timeAgo, words } from "../alerts/kit.js";
import { exceptionDialog } from "../alerts/actions.js";
import { firstSeenRows, firstSeenSentence, seenSection } from "./firstseen.js";
import { isFirstSeen, ruleHealth, ruleTypeLabel, withStatus } from "./model.js";
import { backtestPanel, testsPanel } from "./runs.js";
import { tuningSection } from "./tuning.js";
import { versionsSection } from "./versions.js";

function exceptionsSection(ctx, rule, reload) {
  const canWrite = ctx.can("rules:write");
  const body = h("div", { class: "detections-exceptions" }, h("p", { class: "muted" }, "Loading exceptions."));
  const add = canWrite ? button({ label: "Add exception", size: "sm", icon: "plus", onClick: () => exceptionDialog(ctx, { ruleId: rule.id, ruleName: rule.name, onDone: load }) }) : null;

  function draw(items) {
    if (items.length === 0) {
      body.replaceChildren(h("p", { class: "muted" }, "No exceptions. Every event that matches the rule raises its alert."));
      return;
    }
    body.replaceChildren(
      h(
        "ul",
        { class: "detections-exception-list" },
        items.map((item) =>
          h(
            "li",
            { class: "detections-exception" },
            h("code", { class: "mono" }, item.filter),
            item.enabled === false ? badge("Off") : null,
            h("p", null, item.reason),
            h("p", { class: "muted" }, "By " + (item.author || "someone") + " ", timeAgo(item.created_at), item.expires_at ? h("span", null, ", expires ", timeAgo(item.expires_at)) : ", never expires"),
            canWrite
              ? button({
                  label: "Remove",
                  size: "sm",
                  variant: "ghost",
                  ariaLabel: "Remove the exception " + item.filter,
                  onClick: async (event) => {
                    const target = event.currentTarget;
                    const yes = await confirmDialog({ title: "Remove this exception?", body: "Events matching " + item.filter + " will raise alerts for this rule again.", actionLabel: "Remove", danger: true });
                    if (!yes) return;
                    await act(target, "remove the exception", async () => {
                      await ctx.api.deleteRuleException(rule.id, item.id);
                      toast("Exception removed.", { kind: "success" });
                      load();
                    });
                  },
                })
              : null,
          ),
        ),
      ),
    );
  }

  async function load() {
    try {
      const page = await ctx.api.listRuleExceptions(rule.id, undefined, { cancelKey: "rule-exceptions" });
      draw((page && page.items) || []);
    } catch (err) {
      if (err.cancelled) return;
      body.replaceChildren(loadFailure(ctx, { error: err, what: "Could not load the exceptions", forbidden: "see exceptions", needs: "rules:read", onRetry: load }));
    }
    if (reload) reload();
  }

  load();
  return section("Exceptions", body, { actions: add });
}

export function render(context) {
  let ctx = context;
  const id = ctx.params.id;
  const head = pageHead({ title: "Rule", crumbs: [{ label: "Detections", href: ctx.href("/detections") }, { label: "Rule" }] });
  const slot = stateSlot({ class: "detections-detail", skeleton: { lines: 8 } });
  const el = h("div", { class: "page detections-page" }, head, slot);
  if (!ctx.can("rules:read")) {
    slot.fail(noAccess(ctx, { what: "see detection rules", needs: "rules:read" }));
    return el;
  }

  const canWrite = ctx.can("rules:write");
  const canPromote = ctx.can("rules:promote");
  let rule = null;

  function refused(err, what) {
    const tests = errInfo(err, "tests");
    if (err.code === "tests_failed" && Array.isArray(tests)) {
      toast("Not promoted: " + tests.map((t) => t.name + " (" + t.message + ")").join("; "), { kind: "error" });
      return;
    }
    toast("Could not " + what + ": " + err.message, { kind: "error" });
  }

  async function setStatus(target, status, doneWord) {
    target.setBusy(true);
    try {
      rule = await ctx.api.updateRule(id, { yaml: withStatus(rule.yaml, status) });
      toast(doneWord + (rule.notes && rule.notes.length ? " " + rule.notes.join(" ") : ""), { kind: "success" });
      draw();
    } catch (err) {
      if (!err.cancelled) refused(err, status === "paused" ? "pause the rule" : "resume the rule");
    } finally {
      target.setBusy(false);
    }
  }

  function actions() {
    const out = [];
    if (canWrite) out.push(button({ label: "Edit", size: "sm", href: ctx.href("/detections/" + encodeURIComponent(id) + "/edit") }));
    if (canPromote && rule.status === "staging") {
      out.push(
        button({
          label: "Promote to active",
          size: "sm",
          variant: "primary",
          onClick: async (event) => {
            const target = event.currentTarget;
            const yes = await confirmDialog({ title: "Promote this rule?", body: "Its inline tests run first. Once active, the rule raises alerts and delivers them to its destinations.", actionLabel: "Promote" });
            if (!yes) return;
            target.setBusy(true);
            try {
              rule = await ctx.api.promoteRule(id, {});
              toast("Promoted. The rule now raises alerts." + (typeof rule.tests_passed === "number" ? " " + rule.tests_passed + " tests passed." : ""), { kind: "success" });
              draw();
            } catch (err) {
              if (!err.cancelled) refused(err, "promote the rule");
            } finally {
              target.setBusy(false);
            }
          },
        }),
      );
    }
    if (canPromote && rule.status === "active") {
      out.push(
        button({
          label: "Pause",
          size: "sm",
          onClick: async (event) => {
            const target = event.currentTarget;
            const yes = await confirmDialog({ title: "Pause this rule?", body: "It stops being evaluated and raises no alerts until it is resumed.", actionLabel: "Pause" });
            if (yes) setStatus(target, "paused", "Paused.");
          },
        }),
      );
    }
    if (canPromote && rule.status === "paused") out.push(button({ label: "Resume", size: "sm", onClick: (event) => setStatus(event.currentTarget, "active", "Resumed.") }));
    if (rule.status === "staging" ? canWrite : canPromote) {
      out.push(
        button({
          label: "Delete",
          size: "sm",
          variant: "danger",
          onClick: () =>
            confirmByTyping({
              title: "Delete rule",
              body: "The rule and its exceptions are removed. Alerts it already raised stay.",
              expected: rule.id,
              actionLabel: "Delete",
              onConfirm: async () => {
                await ctx.api.deleteRule(id);
                toast("Rule deleted.", { kind: "success" });
                ctx.navigate("/detections");
              },
            }),
        }),
      );
    }
    return out;
  }

  function overview() {
    const techniques = (rule.techniques || []).map((t) => h("a", { class: "mono", href: ctx.href("/detections", { tab: "coverage" }), title: "Open ATT&CK coverage" }, t));
    return section("Overview", [
      rule.description ? h("p", { class: "detections-description" }, rule.description) : null,
      kvList(
        [
          { key: "Severity", value: severityPill(rule.severity) },
          { key: "Type", value: ruleTypeLabel(rule.type) },
          ...firstSeenRows(rule),
          { key: "Schedule", value: rule.schedule || (rule.every ? "every " + rule.every : null) },
          { key: "Window", value: rule.window },
          // A first-seen rule groups by its scope and its fields, which are the rows above.
          isFirstSeen(rule) ? null : { key: "Grouped by", value: (rule.group_by || []).join(", ") || "Not grouped", mono: true },
          { key: "Dedup", value: rule.dedup },
          { key: "Sources", value: (rule.source_types || []).join(", "), mono: true },
          { key: "Tactics", value: (rule.tactics || []).join(", ") },
          { key: "Techniques", value: techniques.length ? h("span", { class: "detections-techniques" }, techniques) : null },
          { key: "Evaluated", value: rule.mode ? (rule.mode === "stream" ? "As events arrive" : "On its schedule") + (rule.mode_reason ? " (" + rule.mode_reason + ")" : "") : null },
          { key: "Pack", value: rule.pack_id, href: rule.pack_id ? ctx.href("/detections", { tab: "packs", pack: rule.pack_id }) : null },
          { key: "Managed by", value: rule.managed_by },
          { key: "Runbook", value: rule.runbook_url ? h("a", { href: rule.runbook_url, target: "_blank", rel: "noopener noreferrer" }, rule.runbook_url) : null },
          { key: "Rule id", value: rule.id, mono: true, copy: true },
        ].filter(Boolean),
        { columns: 2 },
      ),
    ]);
  }

  function health() {
    const state = ruleHealth(rule);
    const noise = rule.noise || {};
    return section("Health", [
      h("p", { class: "detections-health-line" }, statusDot(state.status === "ok" ? "ok" : state.status, { label: state.word }), " ", h("span", { class: "muted" }, state.text)),
      rule.last_error ? notice("Last error: " + rule.last_error, { tone: "danger" }) : null,
      kvList(
        [
          { key: "Last run", value: rule.last_run_at ? timeAgo(rule.last_run_at) : "Never" },
          { key: "Errors, 24 hours", value: formatNumber(rule.errors_24h || 0) },
          { key: "Alerts, 7 days", value: formatNumber(rule.hits_7d || 0) },
          { key: "Alerts per day", value: noise.alerts_per_day === undefined || noise.alerts_per_day === null ? null : String(noise.alerts_per_day) },
          { key: "False positives", value: noise.false_positive_share === undefined || noise.false_positive_share === null ? null : formatPercent(noise.false_positive_share) + " of closed alerts" },
          { key: "Last fired", value: rule.last_fired_at ? timeAgo(rule.last_fired_at) : "Never" },
        ],
        { columns: 2 },
      ),
      ctx.can("alerts:read") ? h("p", null, h("a", { href: ctx.href("/alerts", { status: "all", rule: rule.id }) }, "Alerts of this rule")) : null,
    ]);
  }

  // The state line: status, the severity alerts get (an override says what it replaces),
  // and whether a maintenance window mutes the rule now.
  function stateLine() {
    const effective = rule.effective_severity || rule.severity;
    return h(
      "p",
      { class: "detections-state" },
      ruleStatus(rule.status),
      " ",
      severityPill(effective),
      effective !== rule.severity ? h("span", { class: "muted" }, " Overridden: the rule itself says " + words(rule.severity) + ".") : null,
      rule.muted ? h("span", null, " ", badge("Muted" + (rule.muted_until ? " until " + exactTime(rule.muted_until) : ""), { tone: "warn" })) : null,
      rule.status === "staging" ? h("span", { class: "muted" }, " In staging the rule records what it would raise and alerts nobody.") : null,
      isFirstSeen(rule) ? h("span", { class: "muted" }, " " + firstSeenSentence(rule)) : null,
    );
  }

  // After an override or a window changed: the rule again, without the skeleton.
  async function refresh() {
    try {
      rule = await ctx.api.getRule(id, undefined, { cancelKey: "rule" });
      draw();
    } catch (err) {
      if (!(err && err.cancelled)) toast("Could not load the rule again: " + err.message, { kind: "error" });
    }
  }

  function draw() {
    head.setTitle(rule.name || rule.id);
    head.setActions(...actions());
    const query = String(rule.query || "").trim();
    const versions = versionsSection(ctx, rule, { onReverted: (saved) => { rule = saved; draw(); } });
    const tuning = tuningSection(ctx, rule, { onChanged: refresh });
    slot.show(
      stateLine(),
      h(
        "div",
        { class: "detections-columns" },
        h(
          "div",
          { class: "detections-main" },
          overview(),
          seenSection(rule),
          section("Query", [codeBlock(query, { label: "Rule query", wrap: true }), ctx.can("query:run") ? button({ label: "Open in Search", icon: "search", size: "sm", href: searchHref(ctx, query, { start: "-24h", end: "now" }) }) : null]),
          section("Tests", testsPanel(ctx, { summaries: rule.tests || [], body: () => ({ id: rule.id }) }), { meta: String((rule.tests || []).length) }),
          section("Backtest", backtestPanel(ctx, { ruleId: rule.id })),
          section("YAML", codeBlock(rule.yaml || "", { label: "Rule as YAML" })),
        ),
        h("div", { class: "detections-side" }, health(), tuning, exceptionsSection(ctx, rule), versions),
      ),
    );
  }

  async function load() {
    slot.loading();
    try {
      rule = await ctx.api.getRule(id, undefined, { cancelKey: "rule" });
      draw();
    } catch (err) {
      if (err.cancelled) return;
      head.setActions();
      slot.fail(
        loadFailure(ctx, {
          error: err,
          what: "Could not load the rule",
          forbidden: "see this rule",
          needs: "rules:read",
          onRetry: load,
          missing: { what: "There is no rule with this id", fix: "It may have been deleted or renamed. Go back to the list.", action: { label: "Back to detections", href: ctx.href("/detections") } },
        }),
      );
    }
  }

  load();
  return {
    el,
    update(next) {
      ctx = next;
    },
    destroy() {
      for (const key of ["rule", "rule-exceptions", "rule-versions", "rule-version", "rule-windows", "backtest"]) ctx.api.cancel(key);
    },
  };
}
