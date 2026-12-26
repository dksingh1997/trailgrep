// Tokenizer for the query editor: syntax highlighting and autocomplete context.
// Pure; no DOM. It never throws and its tokens cover the whole text with no gaps, so
// the highlighted layer always lines up with what the user typed, even mid-edit.
//
// This is not the parser. The server parses; `POST /v1/query/validate` reports the real
// error position. The tokenizer only has to colour tokens and say where the cursor is.
//
// Token: {type, start, end, text, mode, depth, stage}
//   type   ws | field | op | value | string | number | keyword | pipe | paren | comma |
//          stage | func | var | punct
//   mode   "filter" or "stage": which grammar the token was read in
//   stage  for stage-mode tokens, the stage name they belong to

import { KEYWORDS, STAGE_KEYWORDS, isStage, isFunction } from "./catalog.js";

const FILTER_OPS = [">=", "<=", "!=", ":", "=", ">", "<"];
const BARE_PREFIXES = ["arn:", "urn:", "http://", "https://", "s3://"];
const FIELD_HEAD = /^(?:[@%]?[A-Za-z_*][A-Za-z0-9_\-*]*)(?:\.(?:[A-Za-z_*@%][A-Za-z0-9_\-*]*))*/;
const NUMBER = /^-?\d+(\.\d+)?$/;

function isSpace(ch) {
  return ch === " " || ch === "\t" || ch === "\n" || ch === "\r";
}

// Read a quoted string starting at i (the opening quote). Returns the end offset
// (after the closing quote) and whether it was closed.
function readQuoted(text, i) {
  const quote = text[i];
  let j = i + 1;
  while (j < text.length) {
    if (text[j] === "\\" && j + 1 < text.length) {
      j += 2;
      continue;
    }
    if (text[j] === quote) return { end: j + 1, closed: true };
    j += 1;
  }
  return { end: text.length, closed: false };
}

export function tokenize(text) {
  const src = String(text === null || text === undefined ? "" : text);
  const tokens = [];
  // A frame per nesting level of {{ subquery }}: each has its own filter/stage mode.
  const frames = [{ mode: "filter", stage: null, expectStage: false, parens: 0 }];
  let i = 0;

  const frame = () => frames[frames.length - 1];
  const push = (type, start, end, extra) => {
    if (end <= start) return;
    const f = frame();
    tokens.push(Object.assign({ type, start, end, text: src.slice(start, end), mode: f.mode, depth: frames.length - 1, stage: f.mode === "stage" ? f.stage : null }, extra || {}));
  };
  const lastSignificant = () => {
    for (let k = tokens.length - 1; k >= 0; k -= 1) if (tokens[k].type !== "ws") return tokens[k];
    return null;
  };

  while (i < src.length) {
    const ch = src[i];
    const f = frame();

    if (isSpace(ch)) {
      let j = i + 1;
      while (j < src.length && isSpace(src[j])) j += 1;
      push("ws", i, j);
      i = j;
      continue;
    }
    if (ch === '"' || ch === "'") {
      const q = readQuoted(src, i);
      push("string", i, q.end, { closed: q.closed });
      i = q.end;
      continue;
    }
    // Raw strings: r"..." and r#"..."#
    if (ch === "r" && (src[i + 1] === '"' || src[i + 1] === "#")) {
      const m = /^r(#{0,4})"/.exec(src.slice(i));
      if (m) {
        const close = '"' + m[1];
        const at = src.indexOf(close, i + m[0].length);
        const end = at === -1 ? src.length : at + close.length;
        push("string", i, end, { closed: at !== -1 });
        i = end;
        continue;
      }
    }
    if (ch === "`") {
      // A backtick-quoted field path segment, possibly followed by more path.
      let j = src.indexOf("`", i + 1);
      j = j === -1 ? src.length : j + 1;
      while (j < src.length && /[A-Za-z0-9_.\-*]/.test(src[j])) j += 1;
      if (src[j] === "`") {
        const k = src.indexOf("`", j + 1);
        j = k === -1 ? src.length : k + 1;
      }
      push("field", i, j);
      i = j;
      continue;
    }
    if (ch === "{" && src[i + 1] === "{") {
      push("paren", i, i + 2);
      frames.push({ mode: "filter", stage: null, expectStage: false, parens: 0 });
      i += 2;
      continue;
    }
    if (ch === "}" && src[i + 1] === "}") {
      if (frames.length > 1) frames.pop();
      push("paren", i, i + 2);
      i += 2;
      continue;
    }
    if (ch === "|") {
      f.mode = "stage";
      f.stage = null;
      f.expectStage = true;
      f.parens = 0;
      push("pipe", i, i + 1);
      i += 1;
      continue;
    }
    if (ch === "(" || ch === ")") {
      f.parens += ch === "(" ? 1 : -1;
      push("paren", i, i + 1);
      i += 1;
      continue;
    }
    if (ch === ";") {
      // End of a `let` statement: back to a fresh filter.
      f.mode = "filter";
      f.stage = null;
      f.expectStage = false;
      push("punct", i, i + 1);
      i += 1;
      continue;
    }
    if (ch === ",") {
      push("comma", i, i + 1);
      i += 1;
      continue;
    }
    if (ch === "$") {
      const m = /^\$[A-Za-z_][A-Za-z0-9_]*/.exec(src.slice(i));
      const end = i + (m ? m[0].length : 1);
      push("var", i, end);
      i = end;
      continue;
    }

    if (f.mode === "stage") {
      i = readStageToken(src, i, f, push);
      continue;
    }

    // Filter mode: read one word (up to whitespace, a paren, a pipe, a quote, a brace
    // pair, a semicolon).
    let j = i;
    while (j < src.length) {
      const c = src[j];
      if (isSpace(c) || c === "(" || c === ")" || c === "|" || c === '"' || c === "'" || c === ";") break;
      if ((c === "{" && src[j + 1] === "{") || (c === "}" && src[j + 1] === "}")) break;
      j += 1;
    }
    if (j === i) j = i + 1;
    const word = src.slice(i, j);
    const lower = word.toLowerCase();

    // A bare operator ("status >= 400"): the word before it was a field.
    if (FILTER_OPS.includes(word)) {
      const prev = lastSignificant();
      if (prev && (prev.type === "value" || prev.type === "number")) prev.type = "field";
      push("op", i, j);
      i = j;
      continue;
    }
    if (KEYWORDS.includes(lower) || (lower === "let" && isStatementStart(tokens))) {
      // "userName in $admins": the word before `in` is a field.
      const before = lastSignificant();
      if (lower === "in" && before && before.type === "value") before.type = "field";
      push("keyword", i, j);
      i = j;
      continue;
    }
    if (BARE_PREFIXES.some((p) => lower.startsWith(p))) {
      push("value", i, j);
      i = j;
      continue;
    }
    const head = FIELD_HEAD.exec(word);
    if (head) {
      const rest = word.slice(head[0].length);
      const op = FILTER_OPS.find((candidate) => rest.startsWith(candidate));
      if (op) {
        push("field", i, i + head[0].length);
        push("op", i + head[0].length, i + head[0].length + op.length);
        const valueStart = i + head[0].length + op.length;
        if (valueStart < j) push(NUMBER.test(src.slice(valueStart, j)) ? "number" : "value", valueStart, j, { afterOp: true });
        i = j;
        continue;
      }
    }
    // A leading comparison glued to a value (">=400" after "status ").
    const leadOp = FILTER_OPS.find((candidate) => word.startsWith(candidate) && candidate !== ":");
    if (leadOp && word.length > leadOp.length) {
      const prev = lastSignificant();
      if (prev && (prev.type === "value" || prev.type === "number")) prev.type = "field";
      push("op", i, i + leadOp.length);
      push(NUMBER.test(word.slice(leadOp.length)) ? "number" : "value", i + leadOp.length, j, { afterOp: true });
      i = j;
      continue;
    }
    const prev = lastSignificant();
    const afterOp = Boolean(prev && prev.type === "op" && prev.mode === "filter");
    push(NUMBER.test(word) ? "number" : "value", i, j, afterOp ? { afterOp: true } : null);
    i = j;
  }
  return tokens;
}

function isStatementStart(tokens) {
  for (let k = tokens.length - 1; k >= 0; k -= 1) {
    if (tokens[k].type === "ws") continue;
    return tokens[k].type === "punct";
  }
  return true;
}

const STAGE_OPS = ["==", "!=", ">=", "<=", "=", ">", "<", "+", "-", "*", "/", "%", ":"];

function readStageToken(src, i, f, push) {
  const rest = src.slice(i);
  // Regex literal after an operator, comma or open paren is rare enough to leave as text.
  const num = /^\d+(\.\d+)?[smhdw]?\b/.exec(rest);
  if (num) {
    push("number", i, i + num[0].length);
    return i + num[0].length;
  }
  const ident = /^[A-Za-z_@%][A-Za-z0-9_\-]*(\.[A-Za-z_@%*][A-Za-z0-9_\-*]*)*/.exec(rest);
  if (ident) {
    const word = ident[0];
    const end = i + word.length;
    const lower = word.toLowerCase();
    if (f.expectStage) {
      f.expectStage = false;
      f.stage = lower;
      push(isStage(lower) ? "stage" : "value", i, end, { stageName: true });
      return end;
    }
    let k = end;
    while (k < src.length && (src[k] === " " || src[k] === "\t")) k += 1;
    if (src[k] === "(" && isFunction(lower)) push("func", i, end);
    else if (STAGE_KEYWORDS.includes(lower)) push("keyword", i, end);
    else if (lower === "true" || lower === "false" || lower === "null") push("keyword", i, end);
    else push("field", i, end);
    return end;
  }
  const op = STAGE_OPS.find((candidate) => rest.startsWith(candidate));
  if (op) {
    push("op", i, i + op.length);
    return i + op.length;
  }
  push("punct", i, i + 1);
  return i + 1;
}

// Spans for the highlighted layer: [{text, cls}], covering the whole text. The token at
// `errorPosition` (a character offset from the server) also gets "tok-error". An error
// at or past the end marks the last visible token.
export function highlight(text, errorPosition) {
  const tokens = tokenize(text);
  let errorIndex = -1;
  if (typeof errorPosition === "number" && errorPosition >= 0 && tokens.length) {
    errorIndex = tokens.findIndex((t) => t.type !== "ws" && errorPosition >= t.start && errorPosition < t.end);
    if (errorIndex === -1) {
      // Between tokens or past the end: take the next visible token, else the last.
      errorIndex = tokens.findIndex((t) => t.type !== "ws" && t.start >= errorPosition);
      if (errorIndex === -1) {
        for (let k = tokens.length - 1; k >= 0; k -= 1) {
          if (tokens[k].type !== "ws") {
            errorIndex = k;
            break;
          }
        }
      }
    }
  }
  return tokens.map((t, k) => ({
    text: t.text,
    cls: (t.type === "ws" ? "" : "tok-" + t.type) + (k === errorIndex ? " tok-error" : ""),
  }));
}

// Where the filter ends and the stages begin: the offset of the first pipe that is not
// inside a subquery, or -1. Also returns where the filter starts (after `let ...;`).
export function splitQuery(text) {
  const tokens = tokenize(text);
  let filterStart = 0;
  let pipeAt = -1;
  for (const t of tokens) {
    if (t.depth !== 0) continue;
    if (t.type === "punct" && t.text === ";" && pipeAt === -1) filterStart = t.end;
    if (t.type === "pipe") {
      // A pipe inside a let statement belongs to that statement's subquery-free tail.
      pipeAt = t.start;
      const later = tokens.find((u) => u.depth === 0 && u.type === "punct" && u.text === ";" && u.start > t.start);
      if (later) {
        pipeAt = -1;
        continue;
      }
      break;
    }
  }
  return { filterStart, pipeAt, tokens };
}

// The names of the top-level stages, in order: ["stats", "sort"].
export function stageNames(text) {
  const { tokens, filterStart } = splitQuery(text);
  return tokens.filter((t) => t.depth === 0 && t.stageName && t.start >= filterStart).map((t) => t.text.toLowerCase());
}
