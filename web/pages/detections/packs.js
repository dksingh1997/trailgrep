// Detections, Rule packs tab: the packs that ship with the product, what each covers,
// installing one, updating one and giving all its rules one status. A pack is installed
// into staging unless the caller may promote and chooses active.
//
// Whether a pack has an update is the server's word (`update_available`), and so are
// the numbers (`update`: rules it adds, replaces and takes out). `changed` on a pack
// means edited here: those rules keep the local version and are not part of an update.

import { h, replace } from "../../lib/dom.js";
import { formatNumber, plural } from "../../lib/format.js";
import { badge, button, drawer, emptyState, form, modal, select, severityPill, skeleton, table, toast } from "../../components/index.js";
import { errInfo, listWords, loadFailure, stateSlot, timeAgo, words } from "../alerts/kit.js";

const SHOWN = 20; // rule ids listed under one heading of an install report

function count(value) {
  return Array.isArray(value) ? value.length : Number(value) || 0;
}

// "12 created, 3 updated, 190 unchanged"
export function installSummary(result) {
  const parts = [];
  for (const [name, word] of [
    ["created", "created"],
    ["updated", "updated"],
    ["unchanged", "unchanged"],
    ["changed", "kept as edited here"],
    ["removed", "removed"],
    ["kept_modified", "kept and paused"],
    ["needs_promote", "left for someone who may promote"],
    ["demoted", "sent back to staging"],
  ]) {
    const n = count(result[name]);
    if (n) parts.push(formatNumber(n) + " " + word);
  }
  const errors = count(result.errors);
  return (parts.join(", ") || "Nothing changed") + (errors ? "; " + plural(errors, "rule", "rules") + " could not be installed" : "") + ".";
}

// What an install did that someone should read, one heading for each kind. `removed`,
// `kept_modified` and `needs_promote` are the three ends of a rule the pack dropped.
const OUTCOMES = [
  ["removed", "Removed", "The pack no longer has these rules and nobody had edited them, so they were deleted.", false],
  ["kept_modified", "Kept and paused", "The pack no longer has these rules. They were edited here, so they were kept, and paused.", true],
  ["needs_promote", "Left as they are", "The pack no longer has these rules. Taking them out needs the permission rules:promote, so ask someone who has it to update the pack.", true],
  ["demoted", "Sent back to staging", "These rules were active and the update changed them. Your role cannot promote rules, so they wait in staging for someone who can.", true],
  ["changed", "Not updated", "These rules were edited here and keep your version.", true],
];

function ruleList(ctx, ids, linked) {
  const shown = ids.slice(0, SHOWN);
  return h(
    "ul",
    { class: "detections-pack-rules" },
    shown.map((id) => h("li", null, linked ? h("a", { class: "mono", href: ctx.href("/detections/" + encodeURIComponent(id)) }, id) : h("span", { class: "mono" }, id))),
    ids.length > shown.length ? h("li", { class: "muted" }, "and " + plural(ids.length - shown.length, "more rule", "more rules")) : null,
  );
}

// The part of an install answer that a one-line message cannot carry, or null when the
// install only created, updated or left rules alone.
export function installReport(ctx, result) {
  const blocks = [];
  for (const [name, title, text, linked] of OUTCOMES) {
    const ids = Array.isArray(result[name]) ? result[name].map(String) : [];
    if (ids.length === 0) continue;
    blocks.push(h("section", { class: "detections-pack-outcome", dataset: { outcome: name } }, h("h3", null, title + " (" + formatNumber(ids.length) + ")"), h("p", { class: "muted" }, text), ruleList(ctx, ids, linked)));
  }
  const errors = Array.isArray(result.errors) ? result.errors : [];
  if (errors.length) {
    blocks.push(
      h(
        "section",
        { class: "detections-pack-outcome", dataset: { outcome: "errors" } },
        h("h3", null, "Could not be installed (" + formatNumber(errors.length) + ")"),
        h("ul", { class: "detections-pack-rules" }, errors.slice(0, SHOWN).map((e) => h("li", null, h("span", { class: "mono" }, String((e && e.id) || e)), e && e.message ? ": " + e.message : ""))),
      ),
    );
  }
  const tables = result.lookup_tables || {};
  const made = count(tables.created);
  const waiting = Array.isArray(tables.waiting) ? tables.waiting : [];
  if (made || waiting.length || tables.note) {
    blocks.push(
      h(
        "section",
        { class: "detections-pack-outcome", dataset: { outcome: "tables" } },
        h("h3", null, "Lookup tables"),
        made ? h("p", null, plural(made, "empty lookup table was", "empty lookup tables were") + " created for the rules of this pack to read: " + listWords(tables.created) + ".") : null,
        waiting.length ? h("p", null, "Missing: " + listWords(waiting) + ". " + (tables.note || "The rules that read them wait until they exist.")) : null,
      ),
    );
  }
  return blocks.length ? h("div", { class: "detections-pack-report" }, blocks) : null;
}

// "it adds 1 rule, updates 2 rules and takes out 3 rules the pack no longer has"
export function updateWords(update) {
  const found = update || {};
  const parts = [];
  if (count(found.new)) parts.push("adds " + plural(count(found.new), "rule", "rules"));
  if (count(found.changed)) parts.push("updates " + plural(count(found.changed), "rule", "rules"));
  if (count(found.removed)) parts.push("takes out " + plural(count(found.removed), "rule", "rules") + " the pack no longer has");
  return parts.length ? "it " + listWords(parts) : "";
}

function isInstalled(pack) {
  return Boolean(pack.installed_version || pack.status === "installed" || pack.status === "update_available");
}

// A pack that was installed and that the product no longer has: nothing to install.
function isGone(pack) {
  return isInstalled(pack) && (pack.version === null || pack.version === undefined);
}

function packState(pack) {
  if (!isInstalled(pack)) return badge("Not installed");
  if (isGone(pack)) return badge("No longer shipped", { tone: "warn" });
  if (pack.update_available) return badge("Update available", { tone: "warn" });
  return badge("Installed", { tone: "ok" });
}

// Rules of an installed pack that were edited here, in words, or "".
function editedWords(pack) {
  const out = [];
  const kept = count(pack.changed);
  const paused = count(pack.kept_modified);
  if (kept) out.push(kept === 1 ? "1 rule was edited here and keeps your version." : formatNumber(kept) + " rules were edited here and keep your version.");
  if (paused) out.push(paused === 1 ? "1 edited rule that the pack no longer has is kept, paused." : formatNumber(paused) + " edited rules that the pack no longer has are kept, paused.");
  return out.join(" ");
}

export function packsView(context) {
  let ctx = context;
  const canInstall = ctx.can("rules:write");
  const slot = stateSlot({ class: "detections-packs", skeleton: { kind: "table", rows: 6 } });
  const el = h("div", { class: "detections-packs-tab" }, h("p", { class: "muted" }, "Rule packs are sets of detections kept up to date with the product. Install the packs for the sources you collect."), slot);
  let opened = null;
  let leaving = false;

  // What a pack covers: its rules with severity, tactics and techniques.
  function openPack(pack) {
    const body = h("div", { class: "detections-pack-detail" }, skeleton({ kind: "table", rows: 8 }));
    const panel = drawer({ title: pack.name, body, width: 720, onClose: () => { opened = null; if (!leaving) ctx.setQuery({ pack: null }); } });
    opened = panel;
    ctx.api
      .getRulePack(pack.id)
      .then((detail) => {
        const rules = detail.rules || [];
        const tactics = Array.from(new Set(rules.flatMap((r) => r.tactics || []))).sort();
        replace(
          body,
          h("p", null, detail.description),
          h("p", { class: "muted" }, plural(detail.rule_count || rules.length, "rule", "rules") + " for " + ((detail.source_types || []).join(", ") || "any source") + ". Maintained by " + (detail.maintainer || "the product") + ", version " + detail.version + "."),
          tactics.length ? h("p", null, h("strong", null, "Tactics covered: "), tactics.map(words).join(", ")) : null,
          table({
            label: "Rules in " + detail.name,
            height: 420,
            columns: [
              { key: "name", label: "Rule", primary: true, render: (r) => (r.state === "not_installed" || !r.status ? h("span", { class: "truncate", title: r.description || r.name }, r.name) : h("a", { class: "truncate", href: ctx.href("/detections/" + encodeURIComponent(r.id)), title: r.description || r.name }, r.name)) },
              { key: "severity", label: "Severity", width: 100, render: (r) => severityPill(r.severity) },
              { key: "techniques", label: "Techniques", width: 150, mono: true, render: (r) => (r.techniques || []).join(", ") },
              { key: "state", label: "State", width: 120, render: (r) => words(r.status || r.state || "not installed") },
            ],
            rows: rules,
          }),
          detail._trimmed ? h("p", { class: "muted" }, String(detail._trimmed)) : null,
        );
      })
      .catch((err) => {
        if (err.cancelled) return;
        body.replaceChildren(loadFailure(ctx, { error: err, what: "Could not load the pack", forbidden: "see rule packs", needs: "rules:read", missing: { what: "There is no pack with this id", fix: "Close this panel and choose a pack from the list." } }));
      });
    return panel;
  }

  // What the install did to rules the one-line message has no room for.
  function showReport(pack, result, report, updating) {
    const dialog = modal({
      title: pack.name + ": what the " + (updating ? "update" : "install") + " did",
      size: "md",
      body: h(
        "div",
        { class: "detections-pack-result" },
        h("p", null, installSummary(result)),
        report,
        h("div", { class: "detections-pack-actions" }, button({ label: "See the rules", href: ctx.href("/detections", { q: pack.id + "." }) }), button({ label: "Done", variant: "primary", onClick: () => dialog.close() })),
      ),
    });
    return dialog;
  }

  function installDialog(pack) {
    const updating = isInstalled(pack);
    const mayPromote = ctx.can("rules:promote");
    const options = [{ value: "staging", label: "Staging: record what they would raise, alert nobody" }];
    if (mayPromote) options.push({ value: "active", label: "Active: raise alerts now" });
    options.push({ value: "paused", label: "Paused: install without evaluating" });
    const as = select({
      label: updating ? "Add the new rules as" : "Install the rules as",
      name: "status",
      value: "staging",
      options,
      hint: updating ? "Rules that are installed already keep their status." : undefined,
    });
    const ready = updating ? updateWords(pack.update) : "";
    const dialog = modal({
      title: (updating ? "Update " : "Install ") + pack.name,
      size: "md",
      body: h(
        "div",
        null,
        h("p", null, plural(pack.rule_count, "rule", "rules") + " for " + ((pack.source_types || []).join(", ") || "any source") + "."),
        ready ? h("p", null, "The update: " + ready + ". A rule the pack no longer has is deleted when nobody edited it, and kept, paused, when someone did.") : null,
        updating && count(pack.changed) ? h("p", { class: "muted" }, editedWords(pack)) : null,
        updating && !mayPromote ? h("p", { class: "muted" }, "Your role cannot promote rules: an active rule that the update changes goes back to staging, and an active rule the pack no longer has is left as it is.") : null,
        form({
          fields: [as],
          submitLabel: updating ? "Update pack" : "Install pack",
          failLabel: updating ? "Could not update the pack" : "Could not install the pack",
          secondary: { label: "Cancel", onClick: () => dialog.close() },
          async onSubmit(values) {
            const result = await ctx.api.installRulePack(pack.id, { status: values.status });
            dialog.close();
            const report = installReport(ctx, result);
            toast(pack.name + (updating ? " updated: " : " installed: ") + installSummary(result), { kind: count(result.errors) ? "error" : "success", action: report ? undefined : { label: "See the rules", onClick: () => ctx.navigate("/detections", { q: pack.id + "." }) } });
            if (report) showReport(pack, result, report, updating);
            load();
          },
        }),
      ),
      initialFocus: as.control,
    });
    return dialog;
  }

  // Every rule of the pack gets one status. Pausing a pack that has an active rule
  // needs rules:promote, like pausing that rule: the server says so and the form shows it.
  function statusDialog(pack) {
    const mayPromote = ctx.can("rules:promote");
    const options = [{ value: "staging", label: "Staging: record what they would raise, alert nobody" }];
    if (mayPromote) options.push({ value: "active", label: "Active: raise alerts" });
    options.push({ value: "paused", label: "Paused: do not evaluate" });
    const to = select({ label: "Give every rule of the pack the status", name: "status", value: "staging", options });
    const dialog = modal({
      title: "Status of the rules of " + pack.name,
      size: "md",
      body: h(
        "div",
        null,
        h("p", null, "Every rule installed from this pack gets the status you choose. Rules that have it already are left alone."),
        mayPromote ? null : h("p", { class: "muted" }, "Making rules active, and pausing a pack that has an active rule, need the permission rules:promote."),
        form({
          fields: [to],
          submitLabel: "Set the status",
          failLabel: "Could not change the pack",
          secondary: { label: "Cancel", onClick: () => dialog.close() },
          async onSubmit(values) {
            const result = await ctx.api.setRulePackStatus(pack.id, { status: values.status });
            dialog.close();
            const moved = count(result.changed);
            const same = count(result.unchanged);
            const failed = count(result.errors);
            const said = [];
            if (moved) said.push(plural(moved, "rule is", "rules are") + " now " + values.status);
            if (same) said.push(plural(same, "rule was", "rules were") + " already " + values.status);
            toast(pack.name + ": " + (said.join(", ") || "no rule to change") + (failed ? "; " + plural(failed, "rule", "rules") + " could not be changed" : "") + ".", { kind: failed ? "error" : "success" });
            load();
          },
        }),
      ),
      initialFocus: to.control,
    });
    return dialog;
  }

  function card(pack) {
    const installed = isInstalled(pack);
    const gone = isGone(pack);
    const ready = installed && !gone && pack.update_available ? updateWords(pack.update) : "";
    const edited = installed ? editedWords(pack) : "";
    return h(
      "li",
      { class: "card detections-pack" },
      h("div", { class: "detections-pack-head" }, h("h2", { class: "detections-pack-name" }, pack.name), packState(pack)),
      gone
        ? h("p", { class: "detections-pack-text" }, "The product no longer has this pack. " + plural(count(pack.removed), "rule", "rules") + " installed from it " + (count(pack.removed) === 1 ? "stays" : "stay") + " until you delete " + (count(pack.removed) === 1 ? "it." : "them."))
        : h("p", { class: "detections-pack-text" }, pack.description),
      pack.update_available && !gone ? h("p", { class: "detections-pack-update" }, ready ? "An update is ready: " + ready + "." : "An update is ready.") : null,
      edited ? h("p", { class: "muted detections-pack-meta" }, edited) : null,
      h("p", { class: "muted detections-pack-meta" }, gone ? "Installed " : plural(pack.rule_count, "rule", "rules") + " \u00b7 " + ((pack.source_types || []).join(", ") || "any source") + (pack.installed_at ? " \u00b7 installed " : ""), pack.installed_at ? timeAgo(pack.installed_at) : null),
      h(
        "div",
        { class: "detections-pack-actions" },
        gone ? null : button({ label: "What it covers", size: "sm", ariaLabel: "What " + pack.name + " covers", onClick: () => { ctx.setQuery({ pack: pack.id }); openPack(pack); } }),
        canInstall && !installed ? button({ label: "Install", size: "sm", variant: "primary", ariaLabel: "Install " + pack.name, onClick: () => installDialog(pack) }) : null,
        canInstall && installed && !gone && pack.update_available ? button({ label: "Update", size: "sm", variant: "primary", ariaLabel: "Update " + pack.name, onClick: () => installDialog(pack) }) : null,
        canInstall && installed && !gone ? button({ label: "Set status", size: "sm", ariaLabel: "Set the status of the rules of " + pack.name, onClick: () => statusDialog(pack) }) : null,
      ),
    );
  }

  async function load() {
    slot.loading();
    try {
      const page = await ctx.api.listRulePacks(undefined, { cancelKey: "rule-packs" });
      const items = (page && page.items) || [];
      if (items.length === 0) {
        slot.show(emptyState({ icon: "shield", title: "No rule packs on this server", body: "Packs ship with the product. This server has none, so write rules yourself or import Sigma rules.", action: { label: "Import Sigma rules", href: ctx.href("/detections", { tab: "import" }) } }));
        return;
      }
      slot.show(h("ul", { class: "detections-pack-grid" }, items.map(card)));
      const wanted = ctx.query.pack ? items.find((p) => p.id === ctx.query.pack) : null;
      if (wanted && !opened) openPack(wanted);
    } catch (err) {
      if (err.cancelled) return;
      slot.fail(loadFailure(ctx, { error: err, what: "Could not load the rule packs", forbidden: "see rule packs", needs: errInfo(err, "needs") || "rules:read", onRetry: load }));
    }
  }

  load();
  return {
    el,
    update(next) {
      ctx = next;
    },
    destroy() {
      ctx.api.cancel("rule-packs");
      leaving = true;
      if (opened) opened.close();
    },
  };
}
