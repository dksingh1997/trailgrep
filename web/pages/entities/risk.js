// The risk score of an entity, as the server sends it on every row of the list and on
// the page (src/trailgrep/entities/risk.py):
//
//   risk = {score: 0-100, level: none|low|medium|high|critical,
//           reasons: [{what: rule|tactics|watchlist|cap, points, text,
//                      rule_id, rule_name, alerts, counted}],
//           alerts, window: {start, end, days}, partial}
//
// The points of the reasons add up to the score. It is made of the alerts the caller may
// see, so it is null for a role without alerts:read, and nothing is drawn then.
// Nothing here computes a score: this file words what the server sent.

import { h } from "../../lib/dom.js";
import { formatNumber, plural } from "../../lib/format.js";
import { badge } from "../../components/index.js";
import { exactTime } from "../alerts/kit.js";

const LEVELS = {
  critical: { label: "Critical", tone: "danger" },
  high: { label: "High", tone: "warn" },
  medium: { label: "Medium", tone: "info" },
  low: { label: "Low", tone: "neutral" },
  none: { label: "None", tone: "neutral" },
};

// The steps of the "Risk at least" filter: where each level begins on the server.
export const RISK_STEPS = Object.freeze([
  { value: 1, label: "Low and above (1+)" },
  { value: 25, label: "Medium and above (25+)" },
  { value: 50, label: "High and above (50+)" },
  { value: 75, label: "Critical (75+)" },
]);

// `min_risk` from the URL: a whole number from 1 to 100, or 0 for no filter.
export function minRiskOf(value) {
  const n = Number(value);
  return Number.isInteger(n) && n >= 1 && n <= 100 ? n : 0;
}

export function riskLevel(risk) {
  return LEVELS[risk && risk.level] || { label: String((risk && risk.level) || "Not known"), tone: "neutral" };
}

const PARTIAL = "More alerts name it than were read, so the score may be too low.";

// The cell of the list: the score and its level in words; a dash when the server sent
// no risk, a quiet 0 when nothing counts against the entity.
export function riskCell(row) {
  const risk = row && row.risk;
  if (!risk) return h("span", { class: "dim" }, "\u2013");
  if (!risk.score) return h("span", { class: "dim num", title: "No alert of the last " + windowDays(risk) + " days counts against it." }, "0");
  const level = riskLevel(risk);
  const first = (risk.reasons || [])[0];
  const title = (first && first.text ? first.text : level.label + " risk") + (risk.partial ? " " + PARTIAL : "");
  return h("span", { class: "entities-risk-cell" }, badge((risk.partial ? "\u2265 " : "") + risk.score + " " + level.label, { tone: level.tone, title }));
}

function windowDays(risk) {
  const days = risk && risk.window && risk.window.days;
  return days ? days : 7;
}

function reasonLine(ctx, reason) {
  const points = Number(reason.points) || 0;
  const sign = points > 0 ? "+" + points : String(points);
  let lead = null;
  if (reason.what === "rule" && reason.rule_id) {
    const name = reason.rule_name || reason.rule_id;
    lead = h(
      "span",
      { class: "entities-risk-rule" },
      ctx.can("rules:read") ? h("a", { href: ctx.href("/detections/" + encodeURIComponent(reason.rule_id)) }, name) : name,
      " ",
      h("span", { class: "muted" }, "(" + plural(reason.alerts || 0, "alert", "alerts") + (reason.counted !== undefined && reason.counted < reason.alerts ? ", " + reason.counted + " counted" : "") + ")"),
    );
  } else if (reason.what === "tactics") lead = h("span", { class: "entities-risk-rule" }, "ATT&CK tactics");
  else if (reason.what === "watchlist") lead = h("span", { class: "entities-risk-rule" }, "Watchlist");
  else if (reason.what === "cap") lead = h("span", { class: "entities-risk-rule" }, "Ceiling");
  return h("li", { class: "entities-risk-reason" }, h("span", { class: "entities-risk-points num" }, sign), h("div", null, lead, h("p", { class: "entities-risk-text" }, reason.text || "")));
}

// riskBadge(ctx, entity) -> the badge for the head of the entity page, which opens the
// reasons. null when the server sent no risk. `entity.partial_notes.risk` is the
// server's own sentence about a score that may be too low.
export function riskBadge(ctx, entity) {
  const risk = entity && entity.risk;
  if (!risk) return null;
  const level = riskLevel(risk);
  const reasons = risk.reasons || [];
  const window = risk.window || {};
  const span = window.start && window.end ? " from " + exactTime(window.start) + " to " + exactTime(window.end) : " of the last " + windowDays(risk) + " days";
  const note = risk.partial ? (entity.partial_notes && entity.partial_notes.risk) || PARTIAL : "";
  const alertsHref = ctx.can("alerts:read") && risk.alerts ? ctx.href("/alerts", { status: "all", start: "-" + windowDays(risk) + "d" }) : null;
  return h(
    "details",
    { class: "entities-risk" },
    h("summary", { class: "entities-risk-summary", "aria-label": "Risk " + risk.score + " of 100, " + level.label.toLowerCase() + ". Show why." }, badge("Risk " + (risk.partial ? "\u2265 " : "") + risk.score + " \u00b7 " + level.label, { tone: level.tone })),
    h(
      "div",
      { class: "entities-risk-panel" },
      h("h2", { class: "entities-risk-title" }, "Why " + risk.score + " of 100"),
      reasons.length ? h("ul", { class: "entities-risk-reasons" }, reasons.map((reason) => reasonLine(ctx, reason))) : h("p", { class: "muted" }, "No alert counts against it, and it is not on the watchlist."),
      h(
        "p",
        { class: "entities-risk-foot muted small" },
        "Made of " + plural(risk.alerts || 0, "alert", "alerts") + span + ". The points above add up to the score. ",
        alertsHref ? h("a", { href: alertsHref }, "Open the alerts of that period") : null,
      ),
      note ? h("p", { class: "entities-risk-partial small" }, note) : null,
    ),
  );
}

// The words under the list when the risk part of the answer was cut short; the server's
// own notes say the details, so this only names the consequence.
export function riskSummary(rows) {
  const scored = (rows || []).filter((row) => row.risk && row.risk.score > 0).length;
  return scored ? formatNumber(scored) + " of them " + (scored === 1 ? "has" : "have") + " a risk score above 0." : "";
}
