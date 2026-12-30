// "57 detection rules are available for this source. Turn on": shown after a connection
// is created and on its page, from the connection's `rules: {available, active}`. The
// rules ship in a pack; the pack is named by the connection (`rules.pack_id`) or, until
// the server says, is the one whose `source_types` holds the connection's source type
// (GET /v1/rule-packs). Turning on is POST /v1/rule-packs/{id}/install.

import { h, replace } from "../../lib/dom.js";
import { plural } from "../../lib/format.js";
import { everyPage } from "../../lib/listing.js";
import { button, confirmDialog, errorPanel, toast } from "../../components/index.js";

// The pack that holds the rules of a source type, from the list of packs. When several
// do, the one made for the fewest source types is the closest fit.
export function packFor(packs, sourceType) {
  const fits = (packs || []).filter((pack) => (pack.source_types || []).includes(sourceType));
  fits.sort((a, b) => (a.source_types || []).length - (b.source_types || []).length || String(a.id).localeCompare(String(b.id)));
  return fits[0] || null;
}

// What the line says. `active` is null when the server could not count.
export function rulesLine(rules) {
  const r = rules || {};
  const available = Number(r.available) || 0;
  if (!available) return "";
  const many = plural(available, "detection rule is", "detection rules are") + " available for this source.";
  if (r.active === null || r.active === undefined) return many;
  if (r.active >= available) return plural(available, "detection rule is", "detection rules are") + " on for this source.";
  return many + (r.active > 0 ? " " + plural(r.active, "is", "are") + " on." : " None is on yet.");
}

// rulesOffer(ctx, connection, {onDone}) -> a node, or null when no rule ships for the
// source. One action at most: Turn on (rules:promote), or Add in staging (rules:write).
export function rulesOffer(ctx, connection, opts) {
  const o = opts || {};
  const rules = (connection && connection.rules) || {};
  const available = Number(rules.available) || 0;
  if (!available) return null;
  const allOn = typeof rules.active === "number" && rules.active >= available;
  const see = h("a", { href: ctx.href("/detections", { tab: "packs" }) }, "Rule packs");
  const slot = h("div", { class: "conn-rules-error" });
  const el = h("div", { class: "conn-rules-offer notice notice-" + (allOn ? "ok" : "info"), role: "note", "data-rules": String(available) }, h("span", { class: "grow" }, rulesLine(rules)));
  if (allOn || !ctx.can("rules:read")) {
    if (ctx.can("rules:read")) el.appendChild(see);
    return el;
  }
  const active = ctx.can("rules:promote");
  if (!active && !ctx.can("rules:write")) {
    el.appendChild(h("span", { class: "muted small" }, "Someone whose role includes rules:promote can turn them on under Detections, Rule packs."));
    return el;
  }
  const act = button({
    label: active ? "Turn on" : "Add in staging",
    size: "sm",
    variant: "primary",
    onClick: async () => {
      replace(slot);
      act.setBusy(true);
      try {
        let packId = rules.pack_id || rules.pack || null;
        let name = packId;
        if (!packId) {
          const pack = packFor((await everyPage((query) => ctx.api.listRulePacks(query), { limit: 500 })).items, connection.source_type);
          if (!pack) {
            replace(slot, errorPanel({ what: "Could not find the rule pack for this source", why: "No rule pack lists the source type " + connection.source_type + ".", fix: "Open Detections, Rule packs and install the pack from there.", compact: true }));
            return;
          }
          packId = pack.id;
          name = pack.name || pack.id;
        }
        const yes = await confirmDialog({
          title: (active ? "Turn on the rules of " : "Add the rules of ") + name + "?",
          body: active ? "The pack is installed and its rules raise alerts on new events from now on. Any rule can be paused under Detections." : "The pack is installed in staging: its rules record what they would raise and alert nobody. Someone whose role includes rules:promote makes them active.",
          actionLabel: active ? "Turn on" : "Add in staging",
        });
        if (!yes) return;
        await ctx.api.installRulePack(packId, { status: active ? "active" : "staging" });
        toast(active ? "The rules of " + name + " are on" : "The rules of " + name + " were added in staging", { kind: "success" });
        if (o.onDone) o.onDone();
        else {
          act.hidden = true;
          el.querySelector(".grow").textContent = active ? "The rules for this source are on." : "The rules for this source were added in staging.";
          el.appendChild(see);
        }
      } catch (err) {
        if (!(err && err.cancelled)) replace(slot, errorPanel({ what: "Could not turn on the rules", error: err, compact: true }));
      } finally {
        act.setBusy(false);
      }
    },
  });
  el.appendChild(act);
  return h("div", { class: "stack conn-rules" }, el, slot);
}
