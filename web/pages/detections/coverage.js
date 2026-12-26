// Detections, Coverage tab: the ATT&CK matrix from GET /v1/rules/coverage. One column
// per tactic, one cell per technique the rules are tagged with. A cell says in words
// how it is covered (active, staging only, paused only), never by colour alone.

import { h } from "../../lib/dom.js";
import { plural } from "../../lib/format.js";
import { emptyState, statTile } from "../../components/index.js";
import { loadFailure, ruleStatus, section, stateSlot } from "../alerts/kit.js";

// How a technique or tactic is covered: by an active rule, only in staging, only paused.
export function coverState(item) {
  const active = item.rules_active === undefined ? item.active || 0 : item.rules_active;
  const staging = item.rules_staging === undefined ? item.staging || 0 : item.rules_staging;
  if (active > 0) return { state: "active", text: plural(active, "active rule", "active rules") };
  if (staging > 0) return { state: "staging", text: plural(staging, "rule", "rules") + " in staging" };
  if ((item.paused || 0) > 0) return { state: "paused", text: plural(item.paused, "paused rule", "paused rules") };
  if ((item.available_rules || 0) > 0) return { state: "available", text: plural(item.available_rules, "rule", "rules") + " available in packs" };
  return { state: "none", text: "No rule" };
}

function ruleLinks(ctx, rules) {
  return h("ul", { class: "detections-cov-rules" }, (rules || []).map((r) => h("li", null, h("a", { href: ctx.href("/detections/" + encodeURIComponent(r.id)) }, r.name || r.id), " ", ruleStatus(r.status))));
}

function techniqueCell(ctx, technique) {
  const cover = coverState(technique);
  const title = technique.name && technique.name !== technique.id ? technique.id + " " + technique.name : technique.id;
  return h(
    "li",
    { class: "detections-cov-cell is-" + cover.state },
    h("details", null, h("summary", null, h("span", { class: "detections-cov-id mono" }, title), h("span", { class: "detections-cov-state" }, cover.text)), ruleLinks(ctx, technique.rules), (technique.sources_needed || []).length ? h("p", { class: "muted" }, "Needs data from " + technique.sources_needed.join(", ") + ".") : null),
  );
}

function tacticColumn(ctx, tactic) {
  const cover = coverState(tactic);
  const techniques = tactic.techniques || [];
  // Rules tagged with the tactic but with no technique still cover it; list them.
  const loose = (tactic.rules || []).filter((r) => !techniques.some((t) => (t.rules || []).some((x) => x.id === r.id)));
  return h(
    "li",
    { class: "detections-cov-tactic is-" + cover.state, "aria-label": tactic.name + ": " + cover.text },
    h("h3", { class: "detections-cov-tactic-name" }, tactic.name),
    h("p", { class: "detections-cov-tactic-state" }, h("span", { class: "mono muted" }, tactic.id), " ", cover.text),
    techniques.length ? h("ul", { class: "detections-cov-cells" }, techniques.map((t) => techniqueCell(ctx, t))) : null,
    loose.length ? h("div", null, h("p", { class: "muted" }, "Tagged with the tactic only:"), ruleLinks(ctx, loose)) : null,
    techniques.length === 0 && loose.length === 0 ? h("p", { class: "detections-cov-gap" }, "No rule covers this tactic.") : null,
  );
}

export function coverageView(context) {
  let ctx = context;
  const slot = stateSlot({ class: "detections-coverage", skeleton: { kind: "chart", height: 320 } });
  const el = h("div", { class: "detections-coverage-tab" }, slot);

  function draw(data) {
    const summary = data.summary || {};
    const tactics = data.tactics || [];
    const gaps = data.gaps || {};
    if ((summary.rules || 0) === 0) {
      slot.show(emptyState({ icon: "shield", title: "No rules to map yet", body: "Coverage shows which ATT&CK tactics and techniques your rules watch. Install a rule pack to fill it.", action: { label: "Browse rule packs", href: ctx.href("/detections", { tab: "packs" }) } }));
      return;
    }
    const untagged = gaps.untagged_rules || [];
    const weak = gaps.techniques_without_active_rule || [];
    slot.show(
      h(
        "div",
        { class: "detections-cov-tiles" },
        statTile({ label: "Tactics covered", value: (summary.tactics_covered || 0) + " of " + (summary.tactics_total || tactics.length), hint: "With at least one active rule" }),
        statTile({ label: "Techniques covered", value: String(summary.techniques_covered || 0), hint: summary.techniques_listed !== undefined ? "Of " + summary.techniques_listed + " your rules name" : null }),
        statTile({ label: "Active rules", value: String(summary.active || 0), hint: (summary.staging || 0) + " in staging, " + (summary.paused || 0) + " paused" }),
      ),
      h("p", { class: "detections-cov-key muted" }, "Each tactic lists the techniques your rules are tagged with. Open a technique to see its rules. A technique counts as covered only when an active rule names it."),
      h("ol", { class: "detections-cov-matrix", "aria-label": "ATT&CK tactics, in kill-chain order" }, tactics.map((t) => tacticColumn(ctx, t))),
      (gaps.tactics || []).length ? section("Tactics with no active rule", h("p", null, gaps.tactics.map((t) => t.name).join(", ")), { meta: String(gaps.tactics.length) }) : null,
      weak.length ? section("Techniques without an active rule", h("p", { class: "mono" }, weak.map((t) => t.id || t).join(", ")), { meta: String(weak.length) }) : null,
      untagged.length ? section("Rules with no ATT&CK tag", [h("p", { class: "muted" }, "These rules are not on the matrix. Tag them, for example attack.t1098.001, to count them."), ruleLinks(ctx, untagged)], { meta: String(untagged.length) }) : null,
    );
  }

  async function load() {
    slot.loading();
    try {
      draw(await ctx.api.getRuleCoverage(undefined, { cancelKey: "coverage" }));
    } catch (err) {
      if (err.cancelled) return;
      slot.fail(loadFailure(ctx, { error: err, what: "Could not load coverage", forbidden: "see detection coverage", needs: "rules:read", onRetry: load }));
    }
  }

  load();
  return {
    el,
    update(next) {
      ctx = next;
    },
    destroy() {
      ctx.api.cancel("coverage");
    },
  };
}
