// Badges, severity pills and status dots. None of them rely on colour alone: a pill
// carries a word and a shape, a dot carries a shape and a label.

import { h, s } from "../lib/dom.js";
import { titleCase } from "../lib/format.js";

// badge("staging", {tone: "info"})   tone: neutral | info | ok | warn | danger | accent
export function badge(label, opts) {
  const tone = (opts && opts.tone) || "neutral";
  return h("span", { class: "badge badge-" + tone, title: opts && opts.title }, label);
}

export const SEVERITIES = Object.freeze(["critical", "high", "medium", "low", "info"]);

// Bars of increasing height: four filled for critical down to none for info. The shape
// reads without colour, and the word is always there too.
function severityGlyph(level) {
  const filled = { critical: 4, high: 3, medium: 2, low: 1, info: 0 }[level];
  const bars = [];
  for (let i = 0; i < 4; i += 1) {
    const height = 3 + i * 2;
    bars.push(s("rect", { x: 1 + i * 3, y: 10 - height, width: 2, height, rx: 0.5, class: i < filled ? "sev-bar-on" : "sev-bar-off" }));
  }
  return s("svg", { class: "sev-glyph", viewBox: "0 0 13 10", width: 13, height: 10, "aria-hidden": "true", focusable: "false" }, bars);
}

// severityPill("high") -> a pill reading "High" with a three-bar glyph.
export function severityPill(severity) {
  const level = SEVERITIES.includes(severity) ? severity : "info";
  return h("span", { class: "sev sev-" + level }, severityGlyph(level), titleCase(SEVERITIES.includes(severity) ? severity : String(severity || "unknown")));
}

// Status vocabulary shared by connections, rules, sinks and system health.
const STATUS = {
  ok: { tone: "ok", shape: "circle", label: "Healthy" },
  healthy: { tone: "ok", shape: "circle", label: "Healthy" },
  active: { tone: "ok", shape: "circle", label: "Active" },
  delayed: { tone: "warn", shape: "triangle", label: "Delayed" },
  quiet: { tone: "warn", shape: "triangle", label: "Quiet" },
  degraded: { tone: "warn", shape: "triangle", label: "Degraded" },
  warning: { tone: "warn", shape: "triangle", label: "Warning" },
  staging: { tone: "info", shape: "ring", label: "Staging" },
  failing: { tone: "danger", shape: "square", label: "Failing" },
  down: { tone: "danger", shape: "square", label: "Down" },
  error: { tone: "danger", shape: "square", label: "Error" },
  paused: { tone: "neutral", shape: "ring", label: "Paused" },
  unknown: { tone: "neutral", shape: "ring", label: "Unknown" },
  // The health service's other words: a source that has not sent yet, a sink with
  // nothing to deliver, a rule that runs but takes too long.
  waiting: { tone: "info", shape: "ring", label: "Waiting for data" },
  idle: { tone: "neutral", shape: "ring", label: "Idle" },
  slow: { tone: "warn", shape: "triangle", label: "Slow" },
};

export function statusInfo(status) {
  return STATUS[status] || { tone: "neutral", shape: "ring", label: titleCase(status || "unknown") };
}

function statusShape(shape) {
  const attrs = { class: "status-shape", viewBox: "0 0 10 10", width: 10, height: 10, "aria-hidden": "true", focusable: "false" };
  if (shape === "triangle") return s("svg", attrs, s("path", { d: "M5 0.8 9.6 9H0.4L5 0.8Z" }));
  if (shape === "square") return s("svg", attrs, s("rect", { x: 1, y: 1, width: 8, height: 8, rx: 1 }));
  if (shape === "ring") return s("svg", attrs, s("circle", { cx: 5, cy: 5, r: 3.4, class: "status-ring" }));
  return s("svg", attrs, s("circle", { cx: 5, cy: 5, r: 4.2 }));
}

// statusDot("quiet")                      a triangle and the word "Quiet"
// statusDot("ok", {label: "All systems normal"})
// statusDot("failing", {hideLabel: true}) the word is kept for screen readers only
export function statusDot(status, opts) {
  const info = statusInfo(status);
  const label = (opts && opts.label) || info.label;
  return h(
    "span",
    { class: "status status-" + info.tone, title: opts && opts.hideLabel ? label : null },
    statusShape(info.shape),
    h("span", { class: opts && opts.hideLabel ? "sr-only" : "status-label" }, label),
  );
}

// A removable chip (active filters, entity chips).
export function chip(label, opts) {
  const o = opts || {};
  const el = h("span", { class: "chip" }, o.href ? h("a", { href: o.href, class: "chip-label" }, label) : h("span", { class: "chip-label" }, label));
  if (o.onRemove) {
    el.appendChild(
      h("button", { type: "button", class: "chip-x", "aria-label": "Remove " + label, onClick: o.onRemove }, s("svg", { viewBox: "0 0 10 10", width: 10, height: 10, "aria-hidden": "true" }, s("path", { d: "m2 2 6 6M8 2 2 8", stroke: "currentColor", "stroke-width": 1.5, "stroke-linecap": "round", fill: "none" }))),
    );
  }
  return el;
}
