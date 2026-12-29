// Icons: 16px line drawings built as SVG nodes (no markup strings, no icon font).
// Icons are decorative; the control they sit in carries the accessible name.

import { s } from "../lib/dom.js";

// Each icon is a list of path "d" strings on a 16x16 grid, drawn with a 1.5px stroke.
const PATHS = {
  home: ["M2.5 7.5 8 2.5l5.5 5", "M4 6.5V13h3v-3.5h2V13h3V6.5"],
  search: ["M7 12A5 5 0 1 0 7 2a5 5 0 0 0 0 10Z", "m10.6 10.6 3 3"],
  bell: ["M4 11V7a4 4 0 0 1 8 0v4l1.2 1.5H2.8L4 11Z", "M6.5 14h3"],
  shield: ["M8 1.8 13 3.6v4.2c0 3-2.1 5.2-5 6.4-2.9-1.2-5-3.4-5-6.4V3.6L8 1.8Z", "m5.8 8 1.6 1.6 2.9-3"],
  plug: ["M6 2v3M10 2v3", "M4 5h8v2.5a4 4 0 0 1-8 0V5Z", "M8 11.5V14"],
  users: ["M6 7.5a2.5 2.5 0 1 0 0-5 2.5 2.5 0 0 0 0 5Z", "M1.8 13.5c.3-2.3 2-3.8 4.2-3.8s3.9 1.5 4.2 3.8", "M10.5 7.3a2.2 2.2 0 1 0-.6-4.3", "M11.8 9.9c1.4.4 2.3 1.7 2.5 3.6"],
  chart: ["M2.5 13.5h11", "M4.5 11V7.5M8 11V3.5M11.5 11V6"],
  book: ["M3 2.5h7.5a2 2 0 0 1 2 2v9H5a2 2 0 0 1-2-2v-9Z", "M3 11.5a2 2 0 0 1 2-2h7.5", "M6 5.5h3.5"],
  gear: ["M8 10.2a2.2 2.2 0 1 0 0-4.4 2.2 2.2 0 0 0 0 4.4Z", "M8 1.8v1.7M8 12.5v1.7M2.6 4.9l1.5.9M11.9 10.2l1.5.9M2.6 11.1l1.5-.9M11.9 5.8l1.5-.9"],
  clock: ["M8 14A6 6 0 1 0 8 2a6 6 0 0 0 0 12Z", "M8 4.8V8l2.2 1.4"],
  "chevron-down": ["m4 6 4 4 4-4"],
  "chevron-right": ["m6 4 4 4-4 4"],
  "chevron-left": ["m10 4-4 4 4 4"],
  "chevron-up": ["m4 10 4-4 4 4"],
  x: ["m4 4 8 8M12 4l-8 8"],
  check: ["m3 8.5 3.2 3.2L13 5"],
  copy: ["M5.5 5.5h7v8h-7z", "M3.5 10.5v-8h7"],
  sun: ["M8 10.8a2.8 2.8 0 1 0 0-5.6 2.8 2.8 0 0 0 0 5.6Z", "M8 1.5v1.6M8 12.9v1.6M1.5 8h1.6M12.9 8h1.6M3.4 3.4l1.1 1.1M11.5 11.5l1.1 1.1M3.4 12.6l1.1-1.1M11.5 4.5l1.1-1.1"],
  moon: ["M13.2 9.6A5.6 5.6 0 0 1 6.4 2.8a5.6 5.6 0 1 0 6.8 6.8Z"],
  monitor: ["M2 3h12v8H2z", "M5.5 13.5h5M8 11v2.5"],
  plus: ["M8 3v10M3 8h10"],
  minus: ["M3 8h10"],
  warning: ["M8 2 14.5 13.5h-13L8 2Z", "M8 6.5v3.2", "M8 11.6v.1"],
  info: ["M8 14A6 6 0 1 0 8 2a6 6 0 0 0 0 12Z", "M8 7.2v3.6", "M8 5.1v.1"],
  error: ["M8 14A6 6 0 1 0 8 2a6 6 0 0 0 0 12Z", "m5.8 5.8 4.4 4.4M10.2 5.8l-4.4 4.4"],
  ok: ["M8 14A6 6 0 1 0 8 2a6 6 0 0 0 0 12Z", "m5.3 8.2 1.9 1.9 3.5-3.8"],
  external: ["M9 2.5h4.5V7", "M13.5 2.5 7.5 8.5", "M11.5 9.5v4h-9v-9h4"],
  filter: ["M2 3h12L9.5 8.5v4l-3 1.5v-5.5L2 3Z"],
  columns: ["M2.5 2.5h11v11h-11z", "M6.2 2.5v11M9.8 2.5v11"],
  download: ["M8 2v8", "m4.5 7 3.5 3.5L11.5 7", "M2.5 13.5h11"],
  share: ["M6.5 9.5 13 3", "M8.5 3H13v4.5", "M11.5 9.5v4h-9v-9h4"],
  save: ["M3 2.5h8l2.5 2.5v8.5h-11v-11Z", "M5 2.5v3.5h5V2.5", "M5 13.5V9.5h6v4"],
  play: ["M4.5 2.8v10.4L13 8 4.5 2.8Z"],
  refresh: ["M13 8a5 5 0 1 1-1.5-3.5", "M13.5 2v3h-3"],
  more: ["M3.5 8h.1M8 8h.1M12.5 8h.1"],
  "arrow-up": ["M8 13V3", "m4 7 4-4 4 4"],
  "arrow-down": ["M8 3v10", "m4 9 4 4 4-4"],
  table: ["M2.5 3h11v10h-11z", "M2.5 6.5h11M2.5 10h11M6.5 6.5V13"],
  braces: ["M6 2.5c-1.5 0-2 .7-2 2v2c0 .8-.5 1.5-1.5 1.5C3.5 8 4 8.700 4 9.500v2c0 1.300.5 2 2 2", "M10 2.5c1.500 0 2 .7 2 2v2c0 .8.5 1.500 1.500 1.500C12.500 8 12 8.700 12 9.500v2c0 1.300-.5 2-2 2"],
  key: ["M10.500 8.500a3 3 0 1 0-2.800-4L2.500 9.700V12.500h2.800v-1.800h1.800V9l1.300-1.300"],
  history: ["M2.500 8A5.500 5.500 0 1 0 4.200 4", "M2.500 2.500V5h2.500", "M8 5v3.200l2 1.200"],
  logout: ["M6.500 2.500h-4v11h4", "M6 8h7.500", "m10.500 5 3 3-3 3"],
  rule: ["M3 2.500h10v11H3z", "M5.500 5.500h5M5.500 8h5M5.500 10.500h3"],
  dashboard: ["M2.500 2.500h4.500v6H2.500zM9 2.500h4.500v3.500H9zM9 8h4.500v5.500H9zM2.500 10.500h4.500v3H2.500z"],
  zoom: ["M7 12A5 5 0 1 0 7 2a5 5 0 0 0 0 10Z", "m10.600 10.600 3 3", "M7 5v4M5 7h4"],
  dot: ["M8 8h.1"],
};

export const ICON_NAMES = Object.freeze(Object.keys(PATHS));

// icon("search") -> <svg class="icon">. Unknown names draw a dot so a typo is visible
// instead of throwing in the middle of a render.
export function icon(name, opts) {
  const size = (opts && opts.size) || 16;
  const paths = PATHS[name] || PATHS.dot;
  return s(
    "svg",
    {
      class: "icon" + (opts && opts.class ? " " + opts.class : ""),
      viewBox: "0 0 16 16",
      width: size,
      height: size,
      fill: "none",
      stroke: "currentColor",
      "stroke-width": name === "dot" || name === "more" ? 2.4 : 1.5,
      "stroke-linecap": "round",
      "stroke-linejoin": "round",
      "aria-hidden": "true",
      focusable: "false",
    },
    paths.map((d) => s("path", { d })),
  );
}

// The trail between the two slopes stays open at small sizes. Keep the shapes
// in sync with favicon.svg, which the static site also uses for its wordmark.
export function logoMark(size = 32) {
  return s(
    "svg",
    { class: "logo-mark", viewBox: "0 0 40 40", width: size, height: size, "aria-hidden": "true", focusable: "false" },
    s("path", { class: "logo-ridge", d: "M1.9 31.2 16.5 6.6a2 2 0 0 1 3.5 0l5.7 9.7c-9.9 1.4-14.4 4.4-10.3 7.5 3.7 2.8-3.2 6.8-10.3 9.5H3.2a1.4 1.4 0 0 1-1.3-2.1Z" }),
    s("path", { class: "logo-slope", d: "M13.3 33.3c7.5-3.5 10.8-6.8 6.8-10-3.3-2.6 2.6-4.3 9.1-5.3l8.9 13.1a1.4 1.4 0 0 1-1.2 2.2Z" }),
    s("circle", { class: "logo-sun", cx: 31, cy: 9.5, r: 4.3 }),
  );
}
