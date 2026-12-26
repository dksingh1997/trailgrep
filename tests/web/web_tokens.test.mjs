// styles/tokens.css: the two copies of the dark theme stay in step, every text and
// control colour meets WCAG 2 AA on the surfaces it is used on in both themes, and no
// other file names a raw colour.

import test from "node:test";
import assert from "node:assert/strict";
import { readFileSync, readdirSync } from "node:fs";
import { join, relative } from "node:path";
import { WEB, webFiles } from "./helpers.mjs";

const css = readFileSync(join(WEB, "styles", "tokens.css"), "utf8").replace(/\/\*[\s\S]*?\*\//g, "");

function block(startMarker) {
  const at = css.indexOf(startMarker);
  assert.ok(at >= 0, "tokens.css has a block starting with " + startMarker);
  const open = css.indexOf("{", at + startMarker.length - 1);
  let depth = 0;
  for (let i = open; i < css.length; i += 1) {
    if (css[i] === "{") depth += 1;
    if (css[i] === "}") {
      depth -= 1;
      if (depth === 0) return css.slice(open + 1, i);
    }
  }
  throw new Error("unclosed block " + startMarker);
}

function declarations(text) {
  const out = {};
  for (const m of text.matchAll(/(--[\w-]+)\s*:\s*([^;]+);/g)) out[m[1]] = m[2].trim();
  return out;
}

const light = declarations(block(":root {"));
const darkBySystem = declarations(block(':root:not([data-theme="light"]) {'));
const darkByChoice = declarations(block(':root[data-theme="dark"] {'));
const themes = { light, dark: Object.assign({}, light, darkByChoice) };

function luminance(hex) {
  const m = /^#([0-9a-f]{6})$/i.exec(hex);
  assert.ok(m, "a six-digit colour: " + hex);
  const channel = (i) => {
    const c = parseInt(m[1].slice(i, i + 2), 16) / 255;
    return c <= 0.03928 ? c / 12.92 : ((c + 0.055) / 1.055) ** 2.4;
  };
  return 0.2126 * channel(0) + 0.7152 * channel(2) + 0.0722 * channel(4);
}

function contrast(a, b) {
  const [hi, lo] = [luminance(a), luminance(b)].sort((x, y) => y - x);
  return (hi + 0.05) / (lo + 0.05);
}

test("the dark theme is written twice (system and chosen) and the copies are identical", () => {
  assert.deepEqual(darkBySystem, darkByChoice);
  assert.ok(Object.keys(darkByChoice).length >= 60, "the dark theme overrides the colour tokens");
  const colourTokens = Object.keys(light).filter((name) => /^#|^rgba?\(/.test(light[name]));
  const same = ["--text-on-danger", "--logo-tile", "--logo-line", "--logo-hit", "--nav-bg", "--nav-text", "--nav-text-dim", "--nav-hover", "--nav-active", "--nav-active-text", "--nav-mark", "--nav-border"];
  const missing = colourTokens.filter((name) => !(name in darkByChoice) && !same.includes(name));
  assert.deepEqual(missing, [], "every colour has a dark value (the mark, the navigation rail and white-on-danger keep theirs)");
});

// [foreground, background, minimum ratio]
const TEXT = 4.5;
const CONTROL = 3;
const PAIRS = [];
for (const text of ["--text", "--text-2", "--text-3"]) for (const surface of ["--bg", "--surface", "--surface-2", "--surface-3"]) PAIRS.push([text, surface, TEXT]);
PAIRS.push(
  ["--accent", "--surface", TEXT], ["--accent", "--bg", TEXT], ["--accent", "--surface-2", TEXT], ["--accent", "--accent-soft", TEXT],
  ["--text-on-accent", "--accent", TEXT], ["--text-on-accent", "--accent-hover", TEXT], ["--text-on-danger", "--danger-solid", TEXT],
  ["--nav-text", "--nav-bg", TEXT], ["--nav-text-dim", "--nav-bg", TEXT], ["--nav-text", "--nav-hover", TEXT], ["--nav-active-text", "--nav-active", TEXT], ["--nav-mark", "--nav-bg", CONTROL],
  ["--border-strong", "--surface", CONTROL], ["--border-strong", "--bg", CONTROL], ["--focus", "--surface", CONTROL], ["--focus", "--bg", CONTROL], ["--focus", "--surface-2", CONTROL],
);
for (const status of ["ok", "warn", "danger", "info"]) {
  PAIRS.push(["--" + status + "-text", "--" + status + "-soft", TEXT], ["--" + status + "-text", "--surface", TEXT], ["--" + status, "--surface", CONTROL]);
}
PAIRS.push(["--neutral-text", "--neutral-soft", TEXT]);
for (const severity of ["critical", "high", "medium", "low", "info"]) PAIRS.push(["--sev-" + severity + "-text", "--sev-" + severity + "-bg", TEXT]);
for (const syntax of ["field", "op", "string", "number", "keyword", "stage", "func", "error"]) PAIRS.push(["--syn-" + syntax, "--surface", TEXT], ["--syn-" + syntax, "--surface-2", TEXT]);

for (const name of Object.keys(themes)) {
  test("contrast meets WCAG AA in the " + name + " theme", () => {
    const t = themes[name];
    const failures = [];
    for (const [fg, bg, min] of PAIRS) {
      assert.ok(t[fg] && t[bg], fg + " and " + bg + " are defined");
      const ratio = contrast(t[fg], t[bg]);
      if (ratio < min) failures.push(fg + " " + t[fg] + " on " + bg + " " + t[bg] + " is " + ratio.toFixed(2) + ":1, needs " + min + ":1");
    }
    assert.deepEqual(failures, []);
  });
}

test("colours are named only in tokens.css", () => {
  const raw = /#[0-9a-fA-F]{3,8}\b|\brgba?\(|\bhsla?\(/;
  const offenders = [];
  const styles = join(WEB, "styles");
  for (const name of readdirSync(styles)) {
    if (name === "tokens.css" || !name.endsWith(".css")) continue;
    const text = readFileSync(join(styles, name), "utf8").replace(/\/\*[\s\S]*?\*\//g, "");
    text.split("\n").forEach((line, i) => {
      if (raw.test(line)) offenders.push("styles/" + name + ":" + (i + 1) + " " + line.trim());
    });
  }
  // In scripts a colour may only appear as a token name ("series-1"), never as a value.
  for (const file of webFiles([".js"])) {
    const text = readFileSync(file, "utf8");
    text.split("\n").forEach((line, i) => {
      if (/^\s*\/\//.test(line)) return;
      if (/["'`]#[0-9a-fA-F]{3,8}["'`]|\brgba?\(|\bhsla?\(/.test(line)) offenders.push(relative(WEB, file) + ":" + (i + 1) + " " + line.trim());
    });
  }
  assert.deepEqual(offenders, []);
});

test("every custom property a stylesheet uses is defined", () => {
  const defined = new Set(Object.keys(light));
  const unknown = new Set();
  const local = new Set();
  const styles = join(WEB, "styles");
  const sheets = readdirSync(styles).filter((name) => name.endsWith(".css")).map((name) => [name, readFileSync(join(styles, name), "utf8").replace(/\/\*[\s\S]*?\*\//g, "")]);
  for (const [, text] of sheets) for (const m of text.matchAll(/(--[\w-]+)\s*:/g)) local.add(m[1]);
  for (const file of webFiles([".js"])) for (const m of readFileSync(file, "utf8").matchAll(/setProperty\(\s*"(--[\w-]+)"/g)) local.add(m[1]);
  for (const [name, text] of sheets) {
    for (const m of text.matchAll(/var\(\s*(--[\w-]+)\s*(,[^)]*)?\)/g)) {
      if (!defined.has(m[1]) && !local.has(m[1]) && !m[2]) unknown.add(name + " uses " + m[1]);
    }
  }
  assert.deepEqual(Array.from(unknown), []);
});
