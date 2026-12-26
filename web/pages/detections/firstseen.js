// A first-seen rule (`type: new_value`) on its page: what must be new and for whom, and
// what the rule remembers (`seen` of GET /v1/rules/{id}). See
// docs/site/detections/first-seen-rules.md.

import { h } from "../../lib/dom.js";
import { formatNumber } from "../../lib/format.js";
import { kvList, notice } from "../../components/index.js";
import { exactTime, section } from "../alerts/kit.js";
import { isFirstSeen } from "./model.js";

const list = (value) => (Array.isArray(value) ? value : []).map(String);

// One sentence for the top of the page: "Raises an alert the first time a value of
// client.geographicalContext.country is seen for one actor.alternateId."
export function firstSeenSentence(rule) {
  const fields = list(rule.fields);
  const scope = list(rule.scope);
  if (fields.length === 0) return "";
  const what = fields.length === 1 ? "a value of " + fields[0] : "a combination of " + fields.join(" and ");
  const whom = scope.length ? " for one " + scope.join(" and ") : "";
  return "Raises an alert the first time " + what + " is seen" + whom + ".";
}

// Rows for the overview list of a first-seen rule; none for any other rule.
export function firstSeenRows(rule) {
  if (!isFirstSeen(rule)) return [];
  const scope = list(rule.scope);
  return [
    { key: "New value in", value: list(rule.fields).join(", "), mono: true },
    { key: "New for", value: scope.length ? scope.join(", ") : "Anyone: new at all", mono: scope.length > 0 },
    { key: "Stays known for", value: rule.baseline ? rule.baseline + " after it was last seen" : null },
    { key: "Learns for", value: rule.learning ? (/^0[smhdw]?$/.test(String(rule.learning)) ? "Not at all: it alerts from the first event" : rule.learning + " before it raises anything") : null },
  ];
}

// "What the rule remembers": how many combinations, since when, and what limits it.
export function seenSection(rule) {
  const seen = rule && rule.seen;
  if (!isFirstSeen(rule) || !seen || typeof seen !== "object") return null;
  const entries = Number(seen.entries) || 0;
  const notes = [];
  if (seen.full) {
    notes.push(notice("The rule holds as many combinations as it keeps (" + formatNumber(seen.cap || 0) + "). The ones not seen for the longest are dropped, and a dropped value looks new when it returns. Narrow the query, or use fewer or coarser fields.", { tone: "warn" }));
  }
  if (seen.complete === false) {
    notes.push(notice("The history holds more combinations than could be listed, so the rule cannot tell new from not listed. It raises nothing" + (seen.quiet_until ? " until " + exactTime(seen.quiet_until) : " for one learning period") + ".", { tone: "warn" }));
  } else if (seen.quiet_until) {
    notes.push(notice("The rule raises nothing until " + exactTime(seen.quiet_until) + ".", { tone: "info" }));
  }
  for (const text of seen.notes || []) notes.push(notice(String(text), { tone: "info" }));
  const lead = seen.seeded
    ? formatNumber(entries) + (entries === 1 ? " combination is" : " combinations are") + " known" + (seen.since ? ", with history since " + exactTime(seen.since) : "") + "."
    : "Nothing yet. The first time the rule is evaluated it fills its history from the events of the last " + (rule.baseline || "30d") + ", so it can tell new from known at once.";
  return section(
    "What the rule remembers",
    [
      h("p", null, lead),
      notes,
      kvList(
        [
          { key: "Combinations known", value: formatNumber(entries) + " of at most " + formatNumber(seen.cap || 0) },
          { key: "History since", value: seen.since ? exactTime(seen.since) : null },
          { key: "Events read up to", value: seen.covered_to ? exactTime(seen.covered_to) : null },
          { key: "Dropped to make room", value: seen.evicted ? formatNumber(seen.evicted) : null },
        ],
        { columns: 2 },
      ),
      h("p", { class: "muted small" }, "What the rule knows starts again when its query, its fields, its scope or its baseline change. A change of the learning period, the alert text or the severity keeps it."),
    ],
    { class: "detections-seen" },
  );
}
