// Editing a query by clicking: include or exclude a field value, pivot to an entity.
// Pure; no DOM. The rules here must agree with docs/spec/query-language.md section 1,
// because the text we write is parsed by the server.

import { splitQuery, tokenize } from "./tokenize.js";

// A value may be written without quotes only when every character is plainly part of a
// word. Anything else is quoted: spaces, parentheses, pipes, quotes, wildcards (which
// would otherwise match as globs), commas, braces, dollar signs, semicolons.
const SAFE_VALUE = /^[A-Za-z0-9_.\-/:@+=%#~]+$/;
const KEYWORD = /^(and|or|not|in|let)$/i;
const CIDR = /^[0-9a-fA-F:.]+\/\d{1,3}$/;

// The value as the query language reads it literally.
//   quoteValue("ConsoleLogin")        -> ConsoleLogin
//   quoteValue("aws-cli/2.0.1 Py")    -> "aws-cli/2.0.1 Py"
//   quoteValue('say "hi"')            -> "say \"hi\""
//   quoteValue("a*")                  -> "a*"      (a literal star, not a wildcard)
//   quoteValue("10.0.0.0/8")          -> "10.0.0.0/8"  (the text, not the network)
export function quoteValue(value) {
  const text = String(value);
  if (text !== "" && SAFE_VALUE.test(text) && !KEYWORD.test(text) && !CIDR.test(text) && !text.startsWith("-")) return text;
  let out = '"';
  for (const ch of text) {
    if (ch === "\\") out += "\\\\";
    else if (ch === '"') out += '\\"';
    else if (ch === "\n") out += "\\n";
    else if (ch === "\r") out += "\\r";
    else if (ch === "\t") out += "\\t";
    else if (ch < " " || ch === "\u007f") out += "\\u" + ch.charCodeAt(0).toString(16).padStart(4, "0");
    else out += ch;
  }
  return out + '"';
}

// Undo quoteValue (for reading a term back out of a query).
export function unquoteValue(text) {
  const t = String(text);
  if (t.length < 2 || (t[0] !== '"' && t[0] !== "'") || t[t.length - 1] !== t[0]) return t;
  let out = "";
  for (let i = 1; i < t.length - 1; i += 1) {
    const ch = t[i];
    if (ch !== "\\" || i + 1 >= t.length - 1) {
      out += ch;
      continue;
    }
    const next = t[i + 1];
    i += 1;
    if (next === "n") out += "\n";
    else if (next === "r") out += "\r";
    else if (next === "t") out += "\t";
    else if (next === "u" && /^[0-9a-fA-F]{4}$/.test(t.slice(i + 1, i + 5))) {
      out += String.fromCharCode(parseInt(t.slice(i + 1, i + 5), 16));
      i += 4;
    } else out += next;
  }
  return out;
}

// One filter term for a field and a leaf value: {field, value, text, negative}.
//   mode "include" -> field=value     the whole value equals, case-sensitive
//   mode "exclude" -> field!=value    which also matches events without the field
// Numbers and booleans are written bare; strings go through quoteValue.
export function makeTerm(field, value, mode) {
  let written;
  if (typeof value === "number" && Number.isFinite(value)) written = String(value);
  else if (typeof value === "boolean") written = value ? "true" : "false";
  else written = quoteValue(value === null || value === undefined ? "" : value);
  const negative = mode === "exclude";
  return { field, value: written, negative, text: field + (negative ? "!=" : "=") + written };
}

// The significant tokens of a filter (no whitespace).
function significant(tokens) {
  return tokens.filter((t) => t.type !== "ws");
}

// Find an existing statement of this field and value at the top level of the filter.
// Returns {start, end, negative} (offsets within the filter text), or null.
// Recognises field=value, field!=value and "not field=value".
function findTerm(filter, term) {
  const tokens = significant(tokenize(filter));
  let parens = 0;
  for (let i = 0; i < tokens.length; i += 1) {
    const t = tokens[i];
    if (t.type === "paren") {
      if (t.text === "(" || t.text === "{{") parens += 1;
      else parens -= 1;
      continue;
    }
    if (parens !== 0 || t.depth !== 0) continue;
    const op = tokens[i + 1];
    const value = tokens[i + 2];
    if (t.type !== "field" || t.text !== term.field || !op || op.type !== "op" || !value) continue;
    if (op.text !== "=" && op.text !== "!=") continue;
    if (op.end !== value.start || t.end !== op.start) continue;
    if (unquoteValue(value.text) !== unquoteValue(term.value)) continue;
    const prev = tokens[i - 1];
    const notBefore = Boolean(prev && prev.type === "keyword" && prev.text.toLowerCase() === "not");
    const negative = (op.text === "!=") !== notBefore;
    return { start: notBefore ? prev.start : t.start, end: value.end, negative };
  }
  return null;
}

// True when the filter has an `or` outside all parentheses, so adding a term with
// plain adjacency would bind to only one side of it.
export function hasTopLevelOr(filter) {
  let parens = 0;
  for (const t of significant(tokenize(filter))) {
    if (t.type === "paren") parens += t.text === "(" || t.text === "{{" ? 1 : -1;
    else if (parens === 0 && t.depth === 0 && t.type === "keyword" && t.text.toLowerCase() === "or") return true;
  }
  return false;
}

function parts(query) {
  const text = String(query || "");
  const { filterStart, pipeAt } = splitQuery(text);
  const head = text.slice(0, filterStart);
  const filter = (pipeAt === -1 ? text.slice(filterStart) : text.slice(filterStart, pipeAt)).trim();
  const stages = pipeAt === -1 ? "" : text.slice(pipeAt).trim();
  return { head, filter, stages };
}

function join(p) {
  let out = p.head.trimEnd();
  if (out && p.filter) out += "\n";
  out += p.filter;
  if (p.stages) out += (out ? (/\n/.test(p.stages) || /\n/.test(p.filter) ? "\n" : " ") : "") + p.stages;
  return out;
}

// Add a term to the filter part of a query, leaving `let` statements and stages alone.
//   - the same statement already there: no change
//   - the opposite statement already there: it is replaced (include flips exclude)
//   - a filter with a top-level `or` is wrapped in parentheses first
//   - an empty filter or `*` becomes just the term
export function addTerm(query, term) {
  const p = parts(query);
  const existing = findTerm(p.filter, term);
  if (existing) {
    if (existing.negative === term.negative) return join(p);
    p.filter = (p.filter.slice(0, existing.start) + term.text + p.filter.slice(existing.end)).trim();
    return join(p);
  }
  if (p.filter === "" || p.filter === "*") p.filter = term.text;
  else if (hasTopLevelOr(p.filter)) p.filter = "(" + p.filter + ") " + term.text;
  else p.filter = p.filter + " " + term.text;
  return join(p);
}

// Remove a term if it is stated at the top level of the filter (either polarity).
export function removeTerm(query, term) {
  const p = parts(query);
  const existing = findTerm(p.filter, term);
  if (!existing) return join(p);
  p.filter = (p.filter.slice(0, existing.start) + p.filter.slice(existing.end)).replace(/[ \t]{2,}/g, " ").trim();
  return join(p);
}

export function includeValue(query, field, value) {
  return addTerm(query, makeTerm(field, value, "include"));
}

export function excludeValue(query, field, value) {
  return addTerm(query, makeTerm(field, value, "exclude"));
}

// Find `field:*` or `not field:*` at the top level of the filter.
function findExists(filter, field) {
  const tokens = significant(tokenize(filter));
  let parens = 0;
  for (let i = 0; i < tokens.length; i += 1) {
    const t = tokens[i];
    if (t.type === "paren") {
      parens += t.text === "(" || t.text === "{{" ? 1 : -1;
      continue;
    }
    if (parens !== 0 || t.depth !== 0) continue;
    const op = tokens[i + 1];
    const value = tokens[i + 2];
    if (t.type !== "field" || t.text !== field || !op || op.type !== "op" || op.text !== ":" || !value || value.text !== "*") continue;
    if (t.end !== op.start) continue;
    const prev = tokens[i - 1];
    const notBefore = Boolean(prev && prev.type === "keyword" && prev.text.toLowerCase() === "not");
    return { start: notBefore ? prev.start : t.start, end: value.end, negative: notBefore };
  }
  return null;
}

// "Has this field" and "does not have this field". The opposite statement, when it is
// already there, is replaced rather than contradicted.
export function requireField(query, field, present) {
  const p = parts(query);
  const text = (present ? "" : "not ") + field + ":*";
  const existing = findExists(p.filter, field);
  if (existing) {
    if (existing.negative === !present) return join(p);
    p.filter = (p.filter.slice(0, existing.start) + text + p.filter.slice(existing.end)).trim();
    return join(p);
  }
  if (p.filter === "" || p.filter === "*") p.filter = text;
  else if (hasTopLevelOr(p.filter)) p.filter = "(" + p.filter + ") " + text;
  else p.filter = p.filter + " " + text;
  return join(p);
}

// The filter part only (what the histogram counts).
export function filterOf(query) {
  const p = parts(query);
  return (p.head ? p.head.trimEnd() + "\n" : "") + p.filter;
}

// A fresh query for "surrounding events" pivots: everything for one entity value.
export function pivotQuery(field, value) {
  return makeTerm(field, value, "include").text;
}

// Append a stage: appendStage("a:b", "stats count() by c") -> "a:b | stats count() by c"
export function appendStage(query, stage) {
  const text = String(query || "").trim();
  return (text === "" ? "*" : text) + " | " + stage;
}
