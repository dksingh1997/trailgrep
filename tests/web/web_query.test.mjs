// lib/query/: the highlighter's tokenizer, autocomplete, and click-to-edit.

import test from "node:test";
import assert from "node:assert/strict";
import { join } from "node:path";
import { WEB } from "./helpers.mjs";

const { tokenize, highlight, splitQuery, stageNames } = await import(join(WEB, "lib", "query", "tokenize.js"));
const { suggestContext, localSuggestions, applySuggestion, mergeServerSuggestions } = await import(join(WEB, "lib", "query", "suggest.js"));
const { quoteValue, unquoteValue, makeTerm, addTerm, removeTerm, includeValue, excludeValue, requireField, hasTopLevelOr, filterOf, pivotQuery, appendStage } = await import(join(WEB, "lib", "query", "edit.js"));

const kinds = (text) => tokenize(text).filter((t) => t.type !== "ws").map((t) => t.type + ":" + t.text);

test("tokens cover the whole text, in order, with no gaps", () => {
  for (const text of ["", "alice", 'a="x y" (b or not c) | stats count() as n by d | sort -n', "eventName=(A, B) sourceIPAddress=10.0.0.0/8", "weird \u00e9 \ud83d\ude00 | head 5", 'unclosed "string'] ) {
    const tokens = tokenize(text);
    assert.equal(tokens.map((t) => t.text).join(""), text);
    let at = 0;
    for (const token of tokens) {
      assert.equal(token.start, at);
      assert.equal(token.end, at + token.text.length);
      at = token.end;
    }
  }
});

test("the filter is typed as fields, operators, values and keywords", () => {
  assert.deepEqual(kinds("eventName=ConsoleLogin"), ["field:eventName", "op:=", "value:ConsoleLogin"]);
  assert.deepEqual(kinds('userAgent:"aws cli" and not errorCode:*'), ["field:userAgent", "op::", 'string:"aws cli"', "keyword:and", "keyword:not", "field:errorCode", "op::", "value:*"]);
  assert.deepEqual(kinds("bytes>=4200"), ["field:bytes", "op:>=", "number:4200"]);
  assert.deepEqual(kinds("alice (bob or carol)"), ["value:alice", "paren:(", "value:bob", "keyword:or", "value:carol", "paren:)"]);
  assert.deepEqual(kinds("ecs.user.name!=svc-backup"), ["field:ecs.user.name", "op:!=", "value:svc-backup"]);
});

test("stages are typed as stage names, functions and columns", () => {
  assert.deepEqual(kinds("a | stats count() as n by b"), ["value:a", "pipe:|", "stage:stats", "func:count", "paren:(", "paren:)", "keyword:as", "field:n", "keyword:by", "field:b"]);
  assert.deepEqual(stageNames("a | stats count() by b | sort -count | head 5"), ["stats", "sort", "head"]);
  assert.deepEqual(stageNames('a="x | y"'), [], "a pipe inside quotes does not start a stage");
  const split = splitQuery("  a b | top 5 c");
  assert.equal(split.pipeAt, 6);
});

test("highlight marks the token at the error position", () => {
  const parts = highlight("a=( | stats", 2);
  assert.equal(parts.map((p) => p.text).join(""), "a=( | stats");
  const marked = parts.filter((p) => p.cls.includes("tok-error"));
  assert.equal(marked.length, 1);
  assert.equal(marked[0].text, "(");
  assert.ok(highlight("abc", 3).some((p) => p.cls.includes("tok-error")), "an error at the end of the text is still shown");
  assert.ok(highlight("abc", null).every((p) => !p.cls.includes("tok-error")));
});

test("suggestContext says what is being typed", () => {
  const ctx = (text) => suggestContext(text, text.length);
  assert.deepEqual(ctx("eve"), { kind: "field", prefix: "eve", start: 0, end: 3 });
  const value = ctx("eventName=Con");
  assert.deepEqual([value.kind, value.field, value.op, value.prefix, value.start, value.end], ["value", "eventName", "=", "Con", 10, 13]);
  assert.equal(ctx("a | st").kind, "stage");
  assert.equal(ctx("a | ").kind, "stage");
  assert.equal(ctx("a | stats co").kind, "aggregate");
  assert.equal(ctx("a | stats count() by us").kind, "column");
  assert.equal(ctx("a | where len").kind, "function");
  const quoted = ctx('a="unfin');
  assert.deepEqual([quoted.kind, quoted.field, quoted.prefix, quoted.quoted], ["value", "a", "unfin", true], "inside quotes after field= is still a value");
  assert.equal(ctx('"unfinished').kind, "none", "inside a bare quoted phrase nothing is offered");
  const middle = suggestContext("eve other", 3);
  assert.deepEqual([middle.kind, middle.prefix, middle.end], ["field", "eve", 3]);
});

test("local suggestions come from known fields, values and the language", () => {
  const known = { fields: [{ field: "eventName", count: 9, top: [{ value: "ConsoleLogin", count: 5 }, { value: "Create Tags", count: 1 }] }, { field: "eventSource", count: 9, top: [] }, { field: "ecs.event.action", count: 3, top: [] }], columns: ["count", "ecs.user.name"] };
  const fields = localSuggestions(suggestContext("eve", 3), known);
  assert.deepEqual(fields.slice(0, 2).map((i) => i.text), ["eventName", "eventSource"]);
  assert.ok(fields.every((i) => i.kind === "field"));
  const values = localSuggestions(suggestContext("eventName=", 10), known);
  assert.deepEqual(values.map((i) => i.text), ["ConsoleLogin", "Create Tags"]);
  assert.equal(values[1].insert, '"Create Tags"', "a value with a space is inserted quoted");
  assert.ok(localSuggestions(suggestContext("a | st", 6), known).some((i) => i.text === "stats"));
  assert.ok(localSuggestions(suggestContext("a | stats c", 11), known).some((i) => i.text === "count"));
  assert.deepEqual(localSuggestions(suggestContext("a | stats count() | sort co", 27), known).map((i) => i.text), ["count"]);
  assert.deepEqual(localSuggestions({ kind: "none" }, known), []);
});

test("applying a suggestion replaces the typed prefix and moves the cursor", () => {
  const text = "eve and x";
  const ctx = suggestContext(text, 3);
  const out = applySuggestion(text, ctx, { text: "eventName", insert: "eventName:" });
  assert.deepEqual(out, { text: "eventName: and x", cursor: 10 });
  const merged = mergeServerSuggestions(ctx, { replace: { start: 0, end: 3 }, items: [{ text: "eventName", kind: "field", insert: "eventName:" }, { nope: 1 }, null] });
  assert.equal(merged.items.length, 1);
  assert.equal(mergeServerSuggestions(ctx, { items: "no" }), null);
  assert.equal(mergeServerSuggestions(ctx, null), null);
});

test("values are quoted exactly when the language needs it", () => {
  // After an operator the rest of the word is the value, so `:` and `=` may stay bare
  // (query-language.md section 1: `_type=aws:cloudtrail`).
  const plain = ["ConsoleLogin", "svc-backup", "alice@example.com", "198.51.100.14", "a.b_c", "s3.amazonaws.com", "i-0abc", "aws:cloudtrail", "a=b", "arn:aws:iam::111122223333:user/dana"];
  for (const value of plain) assert.equal(quoteValue(value), value);
  const quoted = ["aws-cli/2.0.1 Python/3.11", "a b", "a*", "a?", "(x)", "a|b", 'say "hi"', "back\\slash", "a,b", "", "and", "or", "NOT", "10.0.0.0/8", "{{x}}", "$x", "a;b", "-leading", "a:b c", "<script>alert(1)</script>", "tab\there", "line\nbreak", "it's"];
  for (const value of quoted) {
    const text = quoteValue(value);
    assert.ok(text.startsWith('"') && text.endsWith('"'), value + " -> " + text);
    assert.equal(unquoteValue(text), value, "round trip of " + JSON.stringify(value));
  }
  assert.equal(quoteValue('say "hi"'), '"say \\"hi\\""');
});

test("makeTerm writes numbers and booleans bare", () => {
  assert.equal(makeTerm("eventName", "ConsoleLogin", "include").text, "eventName=ConsoleLogin");
  assert.equal(makeTerm("eventName", "ConsoleLogin", "exclude").text, "eventName!=ConsoleLogin");
  assert.equal(makeTerm("bytes", 4200, "include").text, "bytes=4200");
  assert.equal(makeTerm("mfa", false, "include").text, "mfa=false");
  assert.equal(makeTerm("userAgent", "a b", "exclude").text, 'userAgent!="a b"');
});

test("include and exclude edit the filter and leave the stages alone", () => {
  assert.equal(includeValue("", "eventName", "ConsoleLogin"), "eventName=ConsoleLogin");
  assert.equal(includeValue("*", "eventName", "ConsoleLogin"), "eventName=ConsoleLogin");
  assert.equal(includeValue("alice", "eventName", "ConsoleLogin"), "alice eventName=ConsoleLogin");
  assert.equal(includeValue("alice | stats count() by x", "eventName", "ConsoleLogin"), "alice eventName=ConsoleLogin | stats count() by x");
  assert.equal(includeValue("| top 5 x", "eventName", "ConsoleLogin"), "eventName=ConsoleLogin | top 5 x");
  assert.equal(excludeValue("alice", "userAgent", "aws-cli/2.0.1 Python/3.11"), 'alice userAgent!="aws-cli/2.0.1 Python/3.11"');
  assert.equal(includeValue("a or b", "c", "d"), "(a or b) c=d", "a top-level or is wrapped so the new term applies to both sides");
  assert.equal(includeValue("(a or b)", "c", "d"), "(a or b) c=d");
  assert.equal(hasTopLevelOr('x="a or b"'), false);
  assert.equal(hasTopLevelOr("x (a or b)"), false);
  assert.equal(hasTopLevelOr("x or y"), true);
});

test("the same click twice changes nothing, and the opposite click flips the term", () => {
  const once = includeValue("alice", "eventName", "ConsoleLogin");
  assert.equal(includeValue(once, "eventName", "ConsoleLogin"), once);
  assert.equal(excludeValue(once, "eventName", "ConsoleLogin"), "alice eventName!=ConsoleLogin");
  assert.equal(includeValue("alice eventName!=ConsoleLogin", "eventName", "ConsoleLogin"), once);
  assert.equal(includeValue("not eventName=ConsoleLogin errorCode:*", "eventName", "ConsoleLogin"), "eventName=ConsoleLogin errorCode:*");
  assert.equal(removeTerm(once, makeTerm("eventName", "ConsoleLogin", "include")), "alice");
  assert.equal(removeTerm("eventName=ConsoleLogin", makeTerm("eventName", "ConsoleLogin", "include")), "");
});

test("round trip: every awkward value can be included, excluded and removed again", () => {
  const values = ["ConsoleLogin", "a b", 'say "hi"', "a*b", "x|y", "(group)", "back\\slash", "<img src=x onerror=alert(1)>", "javascript:alert(1)", "caf\u00e9", "a,b", "and"];
  for (const value of values) {
    const base = "alice | stats count() by x";
    const included = includeValue(base, "field.name", value);
    assert.ok(included.endsWith(" | stats count() by x"), included);
    assert.equal(filterOf(included), "alice " + makeTerm("field.name", value, "include").text);
    assert.deepEqual(stageNames(included), ["stats"], "quoting keeps the value from being read as a stage: " + included);
    const excluded = excludeValue(included, "field.name", value);
    assert.equal(filterOf(excluded), "alice " + makeTerm("field.name", value, "exclude").text);
    assert.equal(removeTerm(excluded, makeTerm("field.name", value, "include")), base);
  }
});

test("requireField, pivotQuery and appendStage", () => {
  assert.equal(requireField("alice", "errorCode", true), "alice errorCode:*");
  assert.equal(requireField("alice errorCode:*", "errorCode", false), "alice not errorCode:*");
  assert.equal(requireField("alice not errorCode:*", "errorCode", true), "alice errorCode:*");
  assert.equal(requireField("alice errorCode:*", "errorCode", true), "alice errorCode:*", "the same click twice changes nothing");
  assert.equal(requireField("myerrorCode:*", "errorCode", true), "myerrorCode:* errorCode:*", "another field with the same ending is not mistaken for it");
  assert.equal(requireField("a or b | head 5", "errorCode", false), "(a or b) not errorCode:* | head 5");
  assert.equal(pivotQuery("ecs.source.ip", "203.0.113.66"), "ecs.source.ip=203.0.113.66");
  assert.equal(pivotQuery("ecs.user.name", "Dana Okafor"), 'ecs.user.name="Dana Okafor"');
  assert.equal(appendStage("a:b", "stats count() by c"), "a:b | stats count() by c");
  assert.equal(appendStage("", "count"), "* | count");
});
