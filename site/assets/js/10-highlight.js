/* Syntax highlighting for code blocks: the query language, YAML, JSON, bash and Python.
   Each tokenizer returns a list of [class, text] pairs whose texts join back to the input
   exactly. Text reaches the page through textContent only, never as markup. */
(function (root) {
  "use strict";

  var QUERY_STAGES = set("stats count timechart top rare sort head limit tail fields table rename where eval " +
    "dedup lookup join rex sum avg min max dc countdistinct percentile stdev var groupbycount");
  var QUERY_WORDS = set("and or not by as in on let output prefix true false null");
  var PY_WORDS = set("and as assert async await break class continue def del elif else except finally for " +
    "from global if import in is lambda nonlocal not or pass raise return try while with yield " +
    "True False None");
  var SH_WORDS = set("if then else elif fi for while until do done case esac in function export local return");
  var SH_NO_COMMAND = set("in export local for case function return");
  var YAML_WORDS = set("true false null yes no on off ~");
  var ALIASES = { sh: "bash", shell: "bash", console: "bash", zsh: "bash", yml: "yaml", py: "python" };

  function set(words) {
    var out = Object.create(null);
    words.split(" ").forEach(function (word) { out[word] = true; });
    return out;
  }

  function Out() {
    this.tokens = [];
  }
  Out.prototype.push = function (cls, text) {
    if (!text) { return; }
    var last = this.tokens[this.tokens.length - 1];
    if (last && last[0] === cls) { last[1] += text; } else { this.tokens.push([cls, text]); }
  };

  function at(re, text, pos) {
    re.lastIndex = pos;
    var match = re.exec(text);
    return match ? match[0] : "";
  }

  var RE = {
    space: /\s+/y,
    dq: /"(?:[^"\\\n]|\\.)*"?/y,
    sq: /'(?:[^'\\\n]|\\.)*'?/y,
    tick: /`[^`\n]*`?/y,
    number: /-?\d+(?:\.\d+)?(?:[eE][+-]?\d+)?(?![\w.])/y,
    duration: /\d+(?:\.\d+)?[smhd](?![\w.])/y,
    ip: /\d{1,3}(?:\.\d{1,3}){3}(?:\/\d{1,2})?(?![\w.])/y,
    queryVar: /\$[A-Za-z_]\w*/y,
    queryWord: /[@%]?[A-Za-z_*][\w\-*]*(?:\.[\w\-*]+)*/y,
    queryValue: /[^\s()|"'`,]+/y,
    queryOp: /\{\{|\}\}|!=|>=|<=|==|[=:<>+\-*\/%,;()|]/y,
    fieldOp: /\s*(?:!=|>=|<=|[<>])|[:=]/y,
    word: /[A-Za-z_]\w*/y,
    jsonOp: /[{}\[\],:]/y,
    yamlKey: /^(\s*(?:-\s+)*)((?:"[^"\n]*"|'[^'\n]*'|[^\s#:'"\-\[{][^#:\n]*?))(:)(?=\s|$)/,
    yamlBlock: /^[|>][+-]?\d*\s*(?:#.*)?$/,
    yamlPiece: /[^\s,\[\]{}#"']+(?:[ \t]+[^\s,\[\]{}#"']+)*/y,
    shVar: /\$\{[^}\n]*\}|\$\([^)\n]*\)|\$[A-Za-z_]\w*|\$[0-9@#?*!$-]/y,
    shWord: /[A-Za-z0-9_.\/~+:@%^-]+/y,
    shOp: /&&|\|\||>>|[|;<>&()\\]/y,
    shAssign: /[A-Za-z_]\w*=/y,
    pyString: /[rRbBfFuU]{0,2}(?:"""[\s\S]*?(?:"""|$)|'''[\s\S]*?(?:'''|$)|"(?:[^"\\\n]|\\.)*"?|'(?:[^'\\\n]|\\.)*'?)/y,
    pyNumber: /(?:0[xX][0-9a-fA-F_]+|\d[\d_]*(?:\.\d+)?(?:[eE][+-]?\d+)?)(?![\w.])/y,
    pyDecorator: /@[A-Za-z_][\w.]*/y,
    pyOp: /[-+*\/%=<>!&|^~:;,.()\[\]{}]/y,
    comment: /#[^\n]*/y
  };

  function nextChar(text, pos) {
    while (pos < text.length && (text[pos] === " " || text[pos] === "\t")) { pos += 1; }
    return text[pos] || "";
  }

  /* -- query language -------------------------------------------------------------- */

  function query(text, out, state) {
    out = out || new Out();
    state = state || { afterPipe: false };
    var pos = 0;
    var piece;
    while (pos < text.length) {
      if ((piece = at(RE.space, text, pos))) { out.push("", piece); pos += piece.length; continue; }
      var ch = text[pos];
      if (ch === '"' || ch === "'") {
        piece = at(ch === '"' ? RE.dq : RE.sq, text, pos);
        out.push("tok-str", piece); pos += piece.length; state.afterPipe = false; continue;
      }
      if (ch === "`") { piece = at(RE.tick, text, pos); out.push("tok-field", piece); pos += piece.length; continue; }
      if ((piece = at(RE.queryVar, text, pos))) { out.push("tok-var", piece); pos += piece.length; continue; }
      if ((piece = at(RE.ip, text, pos)) || (piece = at(RE.duration, text, pos)) ||
          (piece = at(RE.number, text, pos))) {
        out.push("tok-num", piece); pos += piece.length; state.afterPipe = false; continue;
      }
      if ((piece = at(RE.queryWord, text, pos)) && piece !== "*") {
        var lower = piece.toLowerCase();
        var end = pos + piece.length;
        var operator = at(RE.fieldOp, text, end);
        if (state.afterPipe && QUERY_STAGES[lower]) {
          out.push("tok-kw", piece);
        } else if (QUERY_WORDS[lower] && !operator) {
          out.push("tok-kw", piece);
        } else if (text[end] === "(") {
          out.push("tok-fn", piece);
        } else if (operator) {
          out.push("tok-field", piece);
          out.push("tok-op", operator);
          end += operator.length;
          var gap = at(RE.space, text, end);
          var trimmed = operator.trim();
          if (gap && trimmed !== ":" && trimmed !== "=") { out.push("", gap); end += gap.length; }
          var value = at(RE.queryValue, text, end);
          if (value && value[0] !== "$") {
            out.push(/^-?\d+(\.\d+)?$/.test(value) || at(RE.ip, value, 0) === value ? "tok-num" : "", value);
            end += value.length;
          }
        } else {
          out.push("", piece);
        }
        state.afterPipe = false;
        pos = end;
        continue;
      }
      if ((piece = at(RE.queryOp, text, pos))) {
        out.push("tok-op", piece); pos += piece.length;
        state.afterPipe = piece === "|";
        continue;
      }
      out.push("", ch); pos += 1;
    }
    return out.tokens;
  }

  /* -- JSON ------------------------------------------------------------------------ */

  function json(text) {
    var out = new Out();
    var pos = 0;
    var piece;
    while (pos < text.length) {
      if ((piece = at(RE.space, text, pos))) { out.push("", piece); pos += piece.length; continue; }
      if (text[pos] === '"') {
        piece = at(RE.dq, text, pos);
        out.push(nextChar(text, pos + piece.length) === ":" ? "tok-field" : "tok-str", piece);
        pos += piece.length; continue;
      }
      if ((piece = at(RE.number, text, pos))) { out.push("tok-num", piece); pos += piece.length; continue; }
      if ((piece = at(RE.word, text, pos))) {
        out.push(piece === "true" || piece === "false" || piece === "null" ? "tok-kw" : "", piece);
        pos += piece.length; continue;
      }
      if ((piece = at(RE.jsonOp, text, pos))) { out.push("tok-op", piece); pos += piece.length; continue; }
      out.push("", text[pos]); pos += 1;
    }
    return out.tokens;
  }

  /* -- YAML ------------------------------------------------------------------------ */

  function yamlValue(text, out) {
    var pos = 0;
    var piece;
    while (pos < text.length) {
      var ch = text[pos];
      if ((piece = at(RE.space, text, pos))) { out.push("", piece); pos += piece.length; continue; }
      if (ch === "#" && (pos === 0 || /\s/.test(text[pos - 1]))) { out.push("tok-com", text.slice(pos)); return; }
      if (ch === '"' || ch === "'") {
        piece = at(ch === '"' ? RE.dq : RE.sq, text, pos);
        out.push("tok-str", piece); pos += piece.length; continue;
      }
      if (ch === "{" && text[pos + 1] === "{") {
        var close = text.indexOf("}}", pos);
        piece = close < 0 ? text.slice(pos) : text.slice(pos, close + 2);
        out.push("tok-var", piece); pos += piece.length; continue;
      }
      if ("[]{},".indexOf(ch) >= 0) { out.push("tok-op", ch); pos += 1; continue; }
      if ((ch === "&" || ch === "*") && /[A-Za-z_]/.test(text[pos + 1] || "")) {
        piece = ch + at(RE.word, text, pos + 1);
        out.push("tok-var", piece); pos += piece.length; continue;
      }
      piece = at(RE.yamlPiece, text, pos) || ch;
      var flowKey = /^([A-Za-z0-9_.\-]+)(:)$/.exec(piece.split(/\s/)[0]);
      if (flowKey && piece.length > flowKey[0].length) {  // `{label: value}` inside a flow mapping
        out.push("tok-field", flowKey[1]); out.push("tok-op", ":");
        pos += flowKey[0].length; continue;
      }
      if (flowKey) { out.push("tok-field", flowKey[1]); out.push("tok-op", ":"); pos += piece.length; continue; }
      if (/^-?\d+(\.\d+)?$/.test(piece)) { out.push("tok-num", piece); }
      else if (YAML_WORDS[piece.toLowerCase()]) { out.push("tok-kw", piece); }
      else { out.push("", piece); }
      pos += piece.length;
    }
  }

  function yaml(text) {
    var out = new Out();
    var lines = text.split("\n");
    var block = null;  // {indent, query, state} while inside a block scalar
    for (var i = 0; i < lines.length; i += 1) {
      var line = lines[i];
      var newline = i < lines.length - 1 ? "\n" : "";
      var indent = line.length - line.replace(/^\s+/, "").length;
      if (block && (line.trim() === "" || indent > block.indent)) {
        if (block.query) {
          out.push("", line.slice(0, indent));
          query(line.slice(indent), out, block.state);
        } else {
          out.push("tok-str", line);
        }
        out.push("", newline);
        continue;
      }
      block = null;
      if (/^\s*#/.test(line)) { out.push("tok-com", line); out.push("", newline); continue; }
      if (/^(---|\.\.\.)\s*$/.test(line)) { out.push("tok-op", line); out.push("", newline); continue; }
      var key = RE.yamlKey.exec(line);
      var rest = line;
      if (key) {
        var dash = /^(\s*)((?:-\s+)*)$/.exec(key[1]);
        out.push("", dash[1]); out.push("tok-op", dash[2]);
        out.push("tok-field", key[2]); out.push("tok-op", key[3]);
        rest = line.slice(key[0].length);
        if (RE.yamlBlock.test(rest.trim())) {
          var name = key[2].replace(/^["']|["']$/g, "");
          block = { indent: indent + dash[2].length, query: name === "query" || name === "filter",
                    state: { afterPipe: false } };
          var marker = /^(\s*)([|>][+-]?\d*)(.*)$/.exec(rest);
          out.push("", marker[1]); out.push("tok-op", marker[2]); yamlValue(marker[3], out);
          out.push("", newline);
          continue;
        }
      } else {
        var item = /^(\s*)((?:-\s+)+|-$)(.*)$/.exec(line);
        if (item) { out.push("", item[1]); out.push("tok-op", item[2]); rest = item[3]; }
      }
      yamlValue(rest, out);
      out.push("", newline);
    }
    return out.tokens;
  }

  /* -- bash ------------------------------------------------------------------------ */

  function bash(text) {
    var out = new Out();
    var pos = 0;
    var command = true;  // the next word is a command name
    var piece;
    while (pos < text.length) {
      var ch = text[pos];
      if (ch === "\n") { out.push("", ch); pos += 1; command = true; continue; }
      if ((piece = at(RE.space, text, pos))) {
        var cut = piece.indexOf("\n");
        if (cut >= 0) { piece = piece.slice(0, cut); }
        if (piece) { out.push("", piece); pos += piece.length; continue; }
      }
      var startOfWord = pos === 0 || /\s/.test(text[pos - 1]);
      if (ch === "#" && startOfWord) { piece = at(RE.comment, text, pos); out.push("tok-com", piece); pos += piece.length; continue; }
      if (ch === "$" && command && /\s/.test(text[pos + 1] || "")) { out.push("tok-com", ch); pos += 1; continue; }
      if (ch === '"') { piece = at(/"(?:[^"\\]|\\[\s\S])*"?/y, text, pos); out.push("tok-str", piece); pos += piece.length; command = false; continue; }
      if (ch === "'") { piece = at(/'[^']*'?/y, text, pos); out.push("tok-str", piece); pos += piece.length; command = false; continue; }
      if ((piece = at(RE.shVar, text, pos))) { out.push("tok-var", piece); pos += piece.length; command = false; continue; }
      if (ch === "\\" && text[pos + 1] === "\n") { out.push("tok-op", ch); out.push("", "\n"); pos += 2; continue; }
      if ((piece = at(RE.shOp, text, pos))) {
        out.push("tok-op", piece); pos += piece.length;
        if (piece === "|" || piece === "&&" || piece === "||" || piece === ";" || piece === "(") { command = true; }
        continue;
      }
      if (startOfWord && (piece = at(RE.shAssign, text, pos))) {
        out.push("tok-var", piece.slice(0, -1)); out.push("tok-op", "="); pos += piece.length; continue;
      }
      if (ch === "-" && startOfWord && (piece = at(/--?[A-Za-z0-9][\w-]*/y, text, pos))) {
        out.push("tok-field", piece); pos += piece.length; continue;
      }
      if ((piece = at(RE.shWord, text, pos))) {
        if (SH_WORDS[piece]) { out.push("tok-kw", piece); command = !SH_NO_COMMAND[piece]; }
        else if (command) { out.push("tok-fn", piece); command = piece === "sudo" || piece === "time" || piece === "exec"; }
        else if (/^-?\d+(\.\d+)?$/.test(piece)) { out.push("tok-num", piece); }
        else { out.push("", piece); }
        pos += piece.length; continue;
      }
      out.push("", ch); pos += 1;
    }
    return out.tokens;
  }

  /* -- Python ---------------------------------------------------------------------- */

  function python(text) {
    var out = new Out();
    var pos = 0;
    var naming = false;  // the next word follows `def` or `class`
    var piece;
    while (pos < text.length) {
      var ch = text[pos];
      if ((piece = at(RE.space, text, pos))) { out.push("", piece); pos += piece.length; continue; }
      if (ch === "#") { piece = at(RE.comment, text, pos); out.push("tok-com", piece); pos += piece.length; continue; }
      if ((ch === '"' || ch === "'" || /[rRbBfFuU]/.test(ch)) && (piece = at(RE.pyString, text, pos)) &&
          /["']/.test(piece)) {
        out.push("tok-str", piece); pos += piece.length; continue;
      }
      if (ch === "@" && (piece = at(RE.pyDecorator, text, pos))) { out.push("tok-var", piece); pos += piece.length; continue; }
      if (/\d/.test(ch) && (piece = at(RE.pyNumber, text, pos))) { out.push("tok-num", piece); pos += piece.length; continue; }
      if ((piece = at(RE.word, text, pos))) {
        if (PY_WORDS[piece]) { out.push("tok-kw", piece); naming = piece === "def" || piece === "class"; }
        else if (naming || text[pos + piece.length] === "(") { out.push("tok-fn", piece); naming = false; }
        else { out.push("", piece); }
        pos += piece.length; continue;
      }
      if ((piece = at(RE.pyOp, text, pos))) { out.push("tok-op", piece); pos += piece.length; continue; }
      out.push("", ch); pos += 1;
    }
    return out.tokens;
  }

  var LANGUAGES = { query: function (text) { return query(text); }, json: json, yaml: yaml, bash: bash,
                    python: python };

  function language(name) {
    name = String(name || "").toLowerCase();
    return ALIASES[name] || name;
  }

  /* Tokens for `text` in language `name`, or null when the language is not known. */
  function highlight(name, text) {
    var tokenizer = LANGUAGES[language(name)];
    if (!tokenizer) { return null; }
    try {
      return tokenizer(String(text));
    } catch (error) {
      return null;  // never let a highlighting bug hide the code
    }
  }

  function apply(doc) {
    var blocks = doc.querySelectorAll("pre > code[class*='language-']");
    Array.prototype.forEach.call(blocks, function (code) {
      var match = /language-([\w+#.-]+)/.exec(code.className);
      var text = code.textContent;
      var tokens = match && text.length < 60000 ? highlight(match[1], text) : null;
      if (!tokens) { return; }
      var fragment = doc.createDocumentFragment();
      tokens.forEach(function (token) {
        if (!token[0]) { fragment.appendChild(doc.createTextNode(token[1])); return; }
        var span = doc.createElement("span");
        span.className = token[0];
        span.textContent = token[1];
        fragment.appendChild(span);
      });
      code.textContent = "";
      code.appendChild(fragment);
    });
  }

  var api = { highlight: highlight, apply: apply, languages: Object.keys(LANGUAGES) };
  root.SiteKit = root.SiteKit || {};
  root.SiteKit.highlight = api;
  if (typeof module === "object" && module.exports) { module.exports = api; }
})(typeof window !== "undefined" ? window : globalThis);
