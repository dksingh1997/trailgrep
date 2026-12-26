// The versions of a rule (GET /v1/rules/{id}/versions, newest first) and "Revert to this
// version" (POST /v1/rules/{id}/revert {"version": n}). A revert is a change like any
// other: it makes a new version, keeps the status, and without rules:promote reverting
// what an active rule detects sends the rule back to staging (the answer says so in
// `notes`).

import { h } from "../../lib/dom.js";
import { badge, button, codeBlock, confirmDialog, errorPanel, modal, skeleton, toast } from "../../components/index.js";
import { loadFailure, section, timeAgo } from "../alerts/kit.js";
import { isFirstSeen } from "./model.js";

// "create" -> "Created", "update" -> "Changed", "revert to version 2" -> "Reverted to version 2".
export function changeWords(change) {
  const text = String(change || "").trim();
  if (text === "create") return "Created";
  if (text === "update") return "Changed";
  if (text.startsWith("revert")) return "Reverted" + text.slice("revert".length);
  return text ? text[0].toUpperCase() + text.slice(1) : "Changed";
}

function showVersion(ctx, rule, item) {
  const body = h("div", { class: "detections-version-body" }, skeleton({ lines: 8, label: "Loading version " + item.version }));
  const dialog = modal({ title: "Version " + item.version + " of " + (rule.name || rule.id), size: "lg", body });
  ctx.api.getRuleVersion(rule.id, item.version, undefined, { cancelKey: "rule-version" }).then(
    (found) => body.replaceChildren(h("p", { class: "muted" }, changeWords(found.change) + (found.by ? " by " + found.by : "") + " ", timeAgo(found.at, { exact: true }), "."), codeBlock(found.yaml || "", { label: "Version " + item.version + " as YAML" })),
    (err) => {
      if (!(err && err.cancelled)) body.replaceChildren(errorPanel({ what: "Could not load version " + item.version, error: err, compact: true }));
    },
  );
  return dialog;
}

// versionsSection(ctx, rule, {onReverted(rule)}): the list, loaded when it is drawn.
export function versionsSection(ctx, rule, opts) {
  const o = opts || {};
  const canWrite = ctx.can("rules:write");
  const body = h("div", { class: "detections-versions" }, h("p", { class: "muted" }, "Loading versions."));

  async function revert(target, item) {
    const lines = ["The rule becomes what it was in version " + item.version + ". That is saved as a new version, and the status of the rule is kept."];
    if (isFirstSeen(rule)) lines.push("If this changes the query, the fields, the scope or the baseline, what the rule has learned starts again.");
    if (rule.status === "active" && !ctx.can("rules:promote")) lines.push("Your role cannot promote rules: if this changes what the rule detects, the rule goes back to staging.");
    const yes = await confirmDialog({ title: "Revert to version " + item.version + "?", body: lines.join(" "), actionLabel: "Revert" });
    if (!yes) return;
    target.setBusy(true);
    try {
      const saved = await ctx.api.revertRule(rule.id, { version: item.version });
      const notes = (saved && saved.notes) || [];
      toast("Reverted to version " + item.version + "." + (notes.length ? " " + notes.join(" ") : ""), { kind: "success" });
      if (o.onReverted) o.onReverted(saved);
    } catch (err) {
      if (!(err && err.cancelled)) toast("Could not revert the rule: " + err.message, { kind: "error" });
    } finally {
      target.setBusy(false);
    }
  }

  function draw(page) {
    const items = (page && page.items) || [];
    if (items.length === 0) {
      body.replaceChildren(h("p", { class: "muted" }, "No version is kept for this rule."));
      return;
    }
    body.replaceChildren(
      h(
        "ol",
        { class: "detections-version-list", "aria-label": "Versions, newest first" },
        items.map((item) =>
          h(
            "li",
            { class: "detections-version" },
            h("p", { class: "detections-version-head" }, h("strong", null, "Version " + item.version), " ", item.current ? badge("Current", { tone: "accent" }) : null),
            h("p", { class: "muted" }, changeWords(item.change), item.by ? " by " + item.by : "", " ", timeAgo(item.at, { exact: true }), (item.changed || []).length ? h("span", null, ". Changed: ", h("span", { class: "mono" }, item.changed.join(", "))) : null),
            h(
              "div",
              { class: "row-wrap" },
              button({ label: "Show", size: "sm", variant: "ghost", ariaLabel: "Show version " + item.version, onClick: () => showVersion(ctx, rule, item) }),
              canWrite && !item.current ? button({ label: "Revert to this version", size: "sm", ariaLabel: "Revert to version " + item.version, onClick: (event) => revert(event.currentTarget, item) }) : null,
            ),
          ),
        ),
      ),
      h("p", { class: "muted small" }, (page.total > items.length ? "The newest " + items.length + " of " + page.total + " versions. " : "") + (page.kept ? "The server keeps the last " + page.kept + " versions of a rule." : "")),
    );
  }

  async function load() {
    try {
      draw(await ctx.api.listRuleVersions(rule.id, undefined, { cancelKey: "rule-versions" }));
    } catch (err) {
      if (err && err.cancelled) return;
      body.replaceChildren(loadFailure(ctx, { error: err, what: "Could not load the versions", forbidden: "see the versions of a rule", needs: "rules:read", onRetry: load }));
    }
  }

  load();
  return section("Versions", body, { class: "detections-versions-section" });
}
