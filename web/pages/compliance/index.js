// Compliance: the evidence packs that ship with the product. Each pack opens to its
// controls, where evidence is built for a period. A pack whose file is wrong is listed
// with the server's reason and cannot be opened or built.
//
// The list carries no coverage (GET /v1/compliance/packs counts controls and items only),
// so a card finds it on request: it builds the pack's evidence for the last 30 days and
// says for how many controls something was collected, and how many items lack rows or
// events that match (a table that was cut, a search that stopped early).

import { h } from "../../lib/dom.js";
import { plural } from "../../lib/format.js";
import { badge, button, emptyState, notice } from "../../components/index.js";
import { act, loadFailure, noAccess, pageHead, stateSlot } from "../alerts/kit.js";
import { dashboardsNav } from "../dashboards/nav.js";
import { coverageText, evidenceBody, isInvalid, shortCount, shortText, statement } from "./model.js";

function invalidCard(pack) {
  return h(
    "li",
    { class: "card compliance-pack compliance-pack-invalid" },
    h("h2", { class: "compliance-pack-name" }, pack.title || pack.id),
    h("p", { class: "compliance-pack-state" }, badge("Cannot be used", { tone: "danger" }), pack.file ? h("span", { class: "muted" }, "File: " + pack.file) : null),
    h("p", { class: "compliance-pack-text" }, pack.reason || "The server gave no reason."),
    h("p", { class: "muted" }, "Evidence cannot be built from this pack until its file is fixed on the server. The other packs are not affected."),
  );
}

// "Evidence collected for 7 of 9 controls in the last 30 days", found when asked for.
function coverageCheck(ctx, pack) {
  const out = h("p", { class: "compliance-pack-coverage", role: "status" });
  out.hidden = true;
  const check = button({
    label: "Check the last 30 days",
    size: "sm",
    ariaLabel: "Check the last 30 days of " + pack.title,
    onClick: (event) =>
      act(event.currentTarget, "check " + pack.title, async () => {
        const evidence = await ctx.api.buildComplianceEvidence(pack.id, evidenceBody("-30d"));
        const s = evidence.summary || {};
        const parts = [coverageText(evidence) + " in the last 30 days, with your access to data."];
        if (s.no_source) parts.push(plural(s.no_source, "item has", "items have") + " no connected source: no logs, which is not the same as no events.");
        if (s.not_collected) parts.push(plural(s.not_collected, "item was", "items were") + " not collected because your role may not read what it needs.");
        const short = shortCount(evidence.controls);
        if (short) parts.push(shortText(short) + " Open the pack and build the evidence to see which.");
        out.textContent = parts.join(" ");
        out.hidden = false;
      }),
  });
  return { check, out };
}

function packCard(ctx, pack) {
  if (isInvalid(pack)) return invalidCard(pack);
  const href = ctx.href("/dashboards/compliance/" + encodeURIComponent(pack.id));
  const controls = pack.controls === undefined ? pack.control_count : pack.controls;
  const coverage = coverageCheck(ctx, pack);
  return h(
    "li",
    { class: "card compliance-pack" },
    h("h2", { class: "compliance-pack-name" }, h("a", { href }, pack.title)),
    h("p", { class: "muted" }, pack.framework + (pack.version ? ", version " + pack.version : "")),
    h("p", { class: "compliance-pack-text" }, pack.summary),
    h("p", { class: "muted" }, plural(controls || 0, "control", "controls") + " \u00b7 " + plural(pack.evidence_items || 0, "evidence item", "evidence items") + " (" + (pack.query_items || 0) + " from your logs, " + (pack.platform_items || 0) + " from Trailgrep's own settings and records)"),
    coverage.out,
    h("div", { class: "compliance-pack-actions" }, button({ label: "Open pack", size: "sm", ariaLabel: "Open " + pack.title, href }), coverage.check),
  );
}

export function render(ctx) {
  const head = pageHead({ title: "Compliance", subtitle: "Evidence packs: for each control of a framework, what your logs and Trailgrep's own records show for a period." });
  const el = h("div", { class: "page compliance-page" }, head, dashboardsNav(ctx, "compliance"));
  if (!ctx.can("dashboards:read")) {
    el.appendChild(noAccess(ctx, { what: "see compliance packs", needs: "dashboards:read" }));
    return el;
  }
  const slot = stateSlot({ class: "compliance-list", skeleton: { kind: "text", lines: 6 } });
  // The server sends its own statement with the list; until it has, the page says its own.
  const statementSlot = h("div", { class: "compliance-statement" }, notice(statement(), { tone: "info" }));
  el.append(statementSlot, slot);

  async function load() {
    slot.loading();
    try {
      const page = await ctx.api.listCompliancePacks(undefined, { cancelKey: "compliance-packs" });
      const packs = (page && page.items) || [];
      if (page && typeof page.statement === "string" && page.statement) statementSlot.replaceChildren(notice(page.statement, { tone: "info" }));
      if (!packs.length) {
        slot.show(emptyState({ title: "This server ships no compliance packs", body: "Packs are files that come with the product.", note: "There is nothing to set up here. A newer version of the server may bring packs." }));
        return;
      }
      const wrong = packs.filter(isInvalid).length;
      slot.show(
        wrong ? h("div", { class: "compliance-invalid" }, notice(plural(wrong, "pack file is", "pack files are") + " wrong and cannot be used. " + (wrong === 1 ? "It is" : "Each is") + " listed below with the reason the server gave.", { tone: "warn" })) : null,
        h("ul", { class: "compliance-packs" }, packs.map((pack) => packCard(ctx, pack))),
      );
    } catch (err) {
      if (err.cancelled) return;
      slot.fail(loadFailure(ctx, { error: err, what: "Could not load the compliance packs", forbidden: "see compliance packs", needs: "dashboards:read", onRetry: load }));
    }
  }

  load();
  return {
    el,
    destroy() {
      ctx.api.cancel("compliance-packs");
    },
  };
}
