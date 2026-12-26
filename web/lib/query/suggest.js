// Autocomplete for the query editor. Pure; no DOM.
//
// suggestContext(text, cursor) says what the user is typing; localSuggestions() answers
// from what the page already knows (fields and top values of the loaded results, plus
// the language's own words). The server's POST /v1/query/suggest answers better (it
// knows every field and value); the editor asks it first and falls back to this.
//
// Item: {text, kind, detail, insert}
//   kind    field | value | stage | function | aggregate | keyword
//   insert  what replaces the typed prefix (defaults to text)

import { tokenize } from "./tokenize.js";
import { STAGES, AGGREGATES, FUNCTIONS, COMMON_FIELDS, stageInfo } from "./catalog.js";
import { quoteValue } from "./edit.js";

// What is at the cursor.
//   {kind: "field", prefix, start, end}                    a new term in the filter
//   {kind: "value", field, op, prefix, start, end}         after field: or field=
//   {kind: "stage", prefix, start, end}                    right after a pipe
//   {kind: "aggregate" | "function" | "column", prefix, start, end, stage}
//   {kind: "none"}                                          inside a string, etc.
// start and end bound the text a chosen suggestion replaces.
export function suggestContext(text, cursor) {
  const src = String(text || "");
  const at = Math.max(0, Math.min(src.length, cursor === undefined || cursor === null ? src.length : cursor));
  const tokens = tokenize(src);

  // The token the cursor is inside or touching the end of.
  let index = -1;
  for (let k = 0; k < tokens.length; k += 1) {
    const t = tokens[k];
    if (at > t.start && at <= t.end) {
      index = k;
      break;
    }
  }
  const token = index >= 0 ? tokens[index] : null;
  const before = (k) => {
    for (let j = k - 1; j >= 0; j -= 1) if (tokens[j].type !== "ws") return tokens[j];
    return null;
  };
  // The frame (mode, stage) in force at the cursor: that of the token under it, else
  // of the last token before it.
  let ref = token;
  if (!ref || ref.type === "ws") {
    ref = null;
    for (let k = tokens.length - 1; k >= 0; k -= 1) {
      if (tokens[k].end <= at && tokens[k].type !== "ws") {
        ref = tokens[k];
        break;
      }
    }
  }
  const inWord = token && token.type !== "ws";
  const prefix = inWord ? src.slice(token.start, at) : "";
  const start = inWord ? token.start : at;
  const end = inWord ? token.end : at;

  if (token && token.type === "string") {
    // Inside quotes after field= : still a value, replacing the whole string.
    const prev = before(index);
    const field = prev && prev.type === "op" ? before(tokens.indexOf(prev)) : null;
    if (prev && prev.type === "op" && field && field.type === "field" && token.mode === "filter") {
      return { kind: "value", field: field.text, op: prev.text, prefix: src.slice(token.start + 1, at), start: token.start, end: token.end, quoted: true };
    }
    return { kind: "none" };
  }

  // Just typed a pipe, or typing the stage name.
  if (ref && ref.type === "pipe") return { kind: "stage", prefix: "", start: at, end: at };
  if (token && token.stageName) return { kind: "stage", prefix, start, end };

  const mode = ref ? ref.mode : "filter";
  if (mode === "stage") {
    const stage = ref.stage;
    const info = stageInfo(stage || "");
    const prevTok = inWord ? before(index) : ref;
    const afterBy = prevTok && prevTok.type === "keyword" && ["by", "on", "output"].includes(prevTok.text.toLowerCase());
    let sawBy = false;
    for (const t of tokens) {
      if (t.start >= start) break;
      if (t.type === "pipe" && t.depth === ref.depth) sawBy = false;
      if (t.type === "keyword" && t.text.toLowerCase() === "by" && t.depth === ref.depth) sawBy = true;
    }
    if (token && (token.type === "op" || token.type === "paren" || token.type === "comma" || token.type === "punct")) {
      return { kind: afterKind(info, sawBy), prefix: "", start: at, end: at, stage };
    }
    if (afterBy || sawBy) return { kind: "column", prefix, start, end, stage };
    return { kind: afterKind(info, false), prefix, start, end, stage };
  }

  // Filter mode.
  if (token && token.type === "op") {
    const field = before(index);
    if (field && field.type === "field") return { kind: "value", field: field.text, op: token.text, prefix: "", start: at, end: at };
    return { kind: "none" };
  }
  if (token && token.afterOp) {
    const op = before(index);
    const field = op ? before(tokens.indexOf(op)) : null;
    if (op && field && field.type === "field") return { kind: "value", field: field.text, op: op.text, prefix, start, end };
  }
  if (token && token.type === "field") {
    // "eventName:" with the cursor still inside the name.
    return { kind: "field", prefix, start, end: token.end };
  }
  if (token && (token.type === "paren" || token.type === "keyword" || token.type === "var" || token.type === "comma" || token.type === "punct")) {
    if (token.type === "keyword") return { kind: "field", prefix, start, end };
    return { kind: "field", prefix: "", start: at, end: at };
  }
  return { kind: "field", prefix, start, end };
}

function afterKind(info, sawBy) {
  if (sawBy) return "column";
  if (!info) return "column";
  if (info.kind === "aggs") return "aggregate";
  if (info.kind === "expr") return "function";
  if (info.kind === "number" || info.kind === "none") return "none";
  return "column";
}

function rank(items, prefix, limit) {
  const p = String(prefix || "").toLowerCase();
  const starts = [];
  const contains = [];
  for (const item of items) {
    const name = item.text.toLowerCase();
    if (p === "" || name.startsWith(p)) starts.push(item);
    else if (name.includes(p)) contains.push(item);
  }
  return starts.concat(contains).slice(0, limit || 12);
}

// Suggestions from local knowledge.
//   known.fields  [{field, count, top: [{value, count}]}] (lib/jsonview.js fieldStats)
//   known.columns column names of the current table result, if any
export function localSuggestions(ctx, known) {
  const k = known || {};
  const fields = k.fields || [];
  if (!ctx || ctx.kind === "none") return [];

  if (ctx.kind === "stage") {
    return rank(STAGES.map((stage) => ({ text: stage.name, kind: "stage", detail: stage.detail, insert: stage.insert })), ctx.prefix, 20);
  }
  if (ctx.kind === "aggregate") {
    const items = AGGREGATES.map((a) => ({ text: a.name, kind: "aggregate", detail: a.detail, insert: a.insert }));
    if (ctx.prefix === "") return items.slice(0, 12);
    return rank(items, ctx.prefix, 12);
  }
  if (ctx.kind === "function") {
    const cols = columnItems(k, fields);
    const funcs = FUNCTIONS.map((fn) => ({ text: fn.name, kind: "function", detail: fn.detail, insert: fn.name + "(" }));
    return rank(cols.concat(funcs), ctx.prefix, 12);
  }
  if (ctx.kind === "column") {
    return rank(columnItems(k, fields), ctx.prefix, 12);
  }
  if (ctx.kind === "value") {
    const bare = ctx.field.replace(/`/g, "");
    const entry = fields.find((f) => f.field === ctx.field || f.field === bare);
    if (!entry) return [];
    const items = entry.top.map((v) => ({
      text: String(v.value),
      kind: "value",
      detail: v.count + (v.count === 1 ? " event" : " events"),
      insert: quoteValue(String(v.value)),
    }));
    return rank(items, ctx.prefix.replace(/^["']/, ""), 12);
  }
  // A new filter term: field names (inserted with a colon so typing continues into
  // the value), then the boolean keywords.
  const seen = new Set();
  const items = [];
  for (const f of fields) {
    seen.add(f.field);
    items.push({ text: f.field, kind: "field", detail: f.count + (f.count === 1 ? " event" : " events"), insert: f.field + ":" });
  }
  for (const name of COMMON_FIELDS) {
    if (!seen.has(name)) items.push({ text: name, kind: "field", detail: "", insert: name + (name === "_type" || name === "_index" ? "=" : ":") });
  }
  if (ctx.prefix === "") return items.slice(0, 12);
  const keywords = ["and", "or", "not"].map((word) => ({ text: word, kind: "keyword", detail: "", insert: word + " " }));
  return rank(items.concat(keywords), ctx.prefix, 12);
}

function columnItems(known, fields) {
  if (known.columns && known.columns.length) return known.columns.map((name) => ({ text: name, kind: "field", detail: "column" }));
  const items = fields.map((f) => ({ text: f.field, kind: "field", detail: f.count + (f.count === 1 ? " event" : " events") }));
  const seen = new Set(fields.map((f) => f.field));
  for (const name of COMMON_FIELDS) if (!seen.has(name)) items.push({ text: name, kind: "field", detail: "" });
  return items;
}

// Put a chosen suggestion into the text. Returns the new text and where the cursor
// goes (after the inserted text).
export function applySuggestion(text, ctx, item) {
  const insert = item.insert === undefined || item.insert === null ? item.text : item.insert;
  const start = ctx.start === undefined ? text.length : ctx.start;
  const end = ctx.end === undefined ? start : ctx.end;
  const next = text.slice(0, start) + insert + text.slice(end);
  return { text: next, cursor: start + insert.length };
}

// Bring a server answer ({items, replace}) and the local context into one shape.
// The server may narrow the replace range; otherwise the local one is used.
export function mergeServerSuggestions(ctx, response) {
  if (!response || !Array.isArray(response.items)) return null;
  const range = response.replace && typeof response.replace.start === "number" ? { start: response.replace.start, end: response.replace.end } : { start: ctx.start, end: ctx.end };
  return {
    ctx: Object.assign({}, ctx, range),
    items: response.items
      .filter((item) => item && typeof item.text === "string")
      .slice(0, 20)
      .map((item) => ({ text: item.text, kind: item.kind || ctx.kind, detail: item.detail || "", insert: typeof item.insert === "string" ? item.insert : undefined })),
  };
}
