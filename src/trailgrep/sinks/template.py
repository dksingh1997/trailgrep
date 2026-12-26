"""The alert template language.

    {{ field.path }}                      a value; missing values print nothing
    {{ value | default("n/a") | upper }}  filters, applied left to right
    {% if severity == "critical" %}...{% elif ... %}...{% else %}...{% endif %}
    {% for row in rows %}...{% else %}...{% endfor %}
    {# a comment #}

Rendering returns segments, not one string. Each segment says whether its text was
written by the rule author (`lit`), came from a value the rule or Trailgrep supplied
(`trusted`), or came from event data (`data`). The destination decides how to escape
each kind, which is what stops event data from injecting markup.
"""

import json
import re
from collections import namedtuple
from typing import Any, Dict, List, Optional, Tuple, Union

from . import escape
from .errors import TemplateError
from .tmpl_expr import (MISSING, Scope, check_syntax, compare, evaluate, split_top, to_text, truthy,
                        unquote)
from .tmpl_filters import FILTERS, JsonText, apply_filter

Seg = namedtuple("Seg", ["kind", "text", "value"])

MAX_TEMPLATE_CHARS = 64 * 1024
MAX_OUTPUT_CHARS = 200 * 1024
MAX_LOOP_ITEMS = 500
MAX_DEPTH = 24
TRUNCATED_MARK = " [truncated]"

_OPEN = re.compile(r"\{\{|\{%|\{#")
_CLOSERS = {"{{": "}}", "{%": "%}", "{#": "#}"}
_FILTER = re.compile(r"^([A-Za-z_][A-Za-z0-9_]*)\s*(?:\((.*)\))?$", re.DOTALL)
_FILTER_COMPARE = re.compile(r"^(.+?)\s*(==|!=|<=|>=|<|>|=)\s*([^=].*)$", re.DOTALL)
_LITERAL = re.compile(r"^(?:-?\d+(?:\.\d+)?|\"(?:\\.|[^\"\\])*\"|'(?:\\.|[^'\\])*'"
                      r"|true|false|null|none)$", re.IGNORECASE)
_FOR = re.compile(r"^for\s+([A-Za-z_][A-Za-z0-9_]*)(?:\s*,\s*([A-Za-z_][A-Za-z0-9_]*))?"
                  r"\s+in\s+(.+)$", re.DOTALL)
_STANDALONE_BEFORE = re.compile(r"(?:^|\n)[ \t]*$")
_STANDALONE_AFTER = re.compile(r"^[ \t]*(?:\r?\n|$)")


def _position(source: str, offset: int) -> Tuple[int, int]:
    line = source.count("\n", 0, offset) + 1
    column = offset - (source.rfind("\n", 0, offset) + 1) + 1
    return line, column


def _find_close(source: str, start: int, closer: str, quotes: bool) -> int:
    quote = ""
    index = start
    while index < len(source):
        char = source[index]
        if quote:
            if char == "\\" and quote != "`":
                index += 1
            elif char == quote:
                quote = ""
        elif quotes and char in "\"'`":
            quote = char
        elif source.startswith(closer, index):
            return index
        index += 1
    return -1


def _lex(source: str) -> List[Tuple[str, str, int]]:
    """Split into ("text" | "out" | "block" | "comment", content, offset) tokens."""
    tokens = []  # type: List[Tuple[str, str, int]]
    position = 0
    while position < len(source):
        match = _OPEN.search(source, position)
        if not match:
            tokens.append(("text", source[position:], position))
            break
        if match.start() > position:
            tokens.append(("text", source[position:match.start()], position))
        opener = match.group(0)
        closer = _CLOSERS[opener]
        end = _find_close(source, match.end(), closer, quotes=opener != "{#")
        if end < 0:
            line, column = _position(source, match.start())
            raise TemplateError("'%s' is never closed with '%s'" % (opener, closer), line, column)
        kind = {"{{": "out", "{%": "block", "{#": "comment"}[opener]
        tokens.append((kind, source[match.end():end], match.start()))
        position = end + len(closer)
    return _trim(tokens)


def _trim(tokens: List[Tuple[str, str, int]]) -> List[Tuple[str, str, int]]:
    """Apply `-` whitespace control and remove lines that hold only a block tag."""
    texts = [token[1] if token[0] == "text" else None for token in tokens]
    original = list(texts)  # line tests look at the text as written, not as trimmed so far
    for index, (kind, content, _offset) in enumerate(tokens):
        if kind == "text":
            continue
        before = index - 1 if index and tokens[index - 1][0] == "text" else None
        after = index + 1 if index + 1 < len(tokens) and tokens[index + 1][0] == "text" else None
        if content.startswith("-") and before is not None:
            texts[before] = texts[before].rstrip()  # type: ignore
        if content.endswith("-") and after is not None:
            texts[after] = texts[after].lstrip()  # type: ignore
        if kind == "out" or content.startswith("-") or content.endswith("-"):
            continue
        # A block tag or comment alone on its line: drop the indentation and the newline.
        if before is not None:
            starts_line = _STANDALONE_BEFORE.search(original[before]) is not None  # type: ignore
            if "\n" not in original[before] and before != 0:  # type: ignore
                starts_line = False
        else:
            starts_line = index == 0
        if after is not None:
            ends_line = _STANDALONE_AFTER.match(original[after]) is not None  # type: ignore
            if original[after].strip() == "" and "\n" not in original[after]:  # type: ignore
                ends_line = after == len(tokens) - 1
        else:
            ends_line = index == len(tokens) - 1
        if starts_line and ends_line:
            if before is not None:
                texts[before] = re.sub(r"[ \t]*$", "", texts[before])  # type: ignore
            if after is not None:
                texts[after] = _STANDALONE_AFTER.sub("", texts[after], count=1)  # type: ignore
    out = []
    for token, text in zip(tokens, texts):
        if token[0] == "text":
            if text:
                out.append(("text", text, token[2]))
        else:
            out.append((token[0], token[1].strip("-").strip(), token[2]))
    return out


class Expression(object):
    """`base | filter(args) | filter`, compiled once."""

    __slots__ = ("source", "base", "base_literal", "filters", "comparison", "line", "column")

    def __init__(self, source: str):
        self.source = source.strip()
        self.line = None  # type: Optional[int]
        self.column = None  # type: Optional[int]
        parts = split_top(self.source, "|")
        self.base = parts[0].strip()
        if not self.base:
            raise TemplateError("empty expression")
        self.base_literal = _operand(self.base)
        self.filters = []  # type: List[Tuple[str, List[Tuple[str, Any]]]]
        self.comparison = None  # type: Optional[Tuple[str, Tuple[str, Any]]]
        for index, part in enumerate(parts[1:]):
            match = _FILTER.match(part.strip())
            if not match and index == len(parts) - 2:
                # `{% if tags | length > 2 %}`: a comparison after the last filter.
                tail = _FILTER_COMPARE.match(part.strip())
                if tail:
                    self.comparison = (tail.group(2), _operand(tail.group(3).strip()))
                    match = _FILTER.match(tail.group(1).strip())
            if not match:
                raise TemplateError("cannot read filter %r" % part.strip())
            name = match.group(1)
            if name not in FILTERS:
                raise TemplateError("unknown filter %r (known: %s)"
                                    % (name, ", ".join(sorted(FILTERS))))
            args = []  # type: List[Tuple[str, Any]]
            if match.group(2) is not None and match.group(2).strip():
                args = [_operand(arg.strip()) for arg in split_top(match.group(2), ",")]
            self.filters.append((name, args))

    def evaluate(self, scope: Scope, engine: Any, now: Any) -> Tuple[Any, bool]:
        try:
            value, trusted = _resolve(self.base_literal, scope, engine, now)
            for name, args in self.filters:
                values = [_resolve(arg, scope, engine, now)[0] for arg in args]
                value = apply_filter(name, value, values)
                trusted = False
            if self.comparison is not None:
                other = _resolve(self.comparison[1], scope, engine, now)[0]
                return compare(self.comparison[0], value, other), False
            return value, trusted
        except TemplateError as err:
            raise self._located(err)

    def _located(self, err: TemplateError) -> TemplateError:
        if err.line is None and self.line is not None:
            return TemplateError(err.message, self.line, self.column)
        return err

    def check(self, engine: Any = "auto") -> None:
        """Raise TemplateError when no evaluator can read this expression. Needs no data."""
        operands = [self.base_literal]
        for _name, args in self.filters:
            operands.extend(args)
        if self.comparison is not None:
            operands.append(self.comparison[1])
        try:
            for kind, text in operands:
                if kind == "expr":
                    check_syntax(text, engine)
        except TemplateError as err:
            raise self._located(err)


def _operand(text: str) -> Tuple[str, Any]:
    if not text:
        raise TemplateError("empty argument")
    if _LITERAL.match(text):
        lowered = text.lower()
        if lowered in ("true", "false"):
            return ("lit", lowered == "true")
        if lowered in ("null", "none"):
            return ("lit", None)
        if text[0] in "\"'":
            return ("lit", unquote(text))
        return ("lit", float(text) if "." in text else int(text))
    return ("expr", text)


def _resolve(operand: Tuple[str, Any], scope: Scope, engine: Any, now: Any) -> Tuple[Any, bool]:
    if operand[0] == "lit":
        return operand[1], True
    return evaluate(operand[1], scope, engine, now)


class _Output(Exception):
    """Raised inside the renderer when the output limit is reached."""


class Template(object):
    """A parsed template. Build with `compile_template`, which caches."""

    def __init__(self, source: str):
        if not isinstance(source, str):
            raise TemplateError("a template must be text, got %s" % type(source).__name__)
        if len(source) > MAX_TEMPLATE_CHARS:
            raise TemplateError("the template is longer than %d characters" % MAX_TEMPLATE_CHARS)
        self.source = source
        self._tokens = _lex(source)
        self._at = 0
        self.nodes = self._block(())
        if self._at < len(self._tokens):
            kind, content, offset = self._tokens[self._at]
            raise self._error("unexpected '{%% %s %%}'" % content.split()[0], offset)

    def _error(self, message: str, offset: int) -> TemplateError:
        line, column = _position(self.source, offset)
        return TemplateError(message, line, column)

    def _expression(self, text: str, offset: int) -> Expression:
        try:
            expression = Expression(text)
        except TemplateError as err:
            raise self._error(err.message, offset)
        expression.line, expression.column = _position(self.source, offset)
        return expression

    def check(self, engine: Any = "auto") -> None:
        """Check every expression in the template without rendering it."""
        pending = list(self.nodes)
        while pending:
            node = pending.pop(0)
            if node[0] == "out":
                node[1].check(engine)
            elif node[0] == "if":
                for condition, body in node[1]:
                    condition.check(engine)
                    pending.extend(body)
                pending.extend(node[2])
            elif node[0] == "for":
                node[2].check(engine)
                pending.extend(node[3])
                pending.extend(node[4])

    def _block(self, stop: Tuple[str, ...], depth: int = 0) -> List[tuple]:
        if depth > MAX_DEPTH:
            raise TemplateError("blocks are nested more than %d deep" % MAX_DEPTH)
        nodes = []  # type: List[tuple]
        while self._at < len(self._tokens):
            kind, content, offset = self._tokens[self._at]
            if kind == "text":
                nodes.append(("text", content))
            elif kind == "out":
                nodes.append(("out", self._expression(content, offset)))
            elif kind == "block":
                word = content.split(None, 1)[0] if content else ""
                if word in stop:
                    return nodes
                if word == "if":
                    nodes.append(self._if(offset, depth))
                    continue
                if word == "for":
                    nodes.append(self._for(offset, depth))
                    continue
                if word in ("elif", "else", "endif", "endfor"):
                    raise self._error("'{%% %s %%}' has no matching opening tag" % word, offset)
                raise self._error("unknown tag '{%% %s %%}' (known: if, elif, else, endif, for, "
                                  "endfor)" % (word or ""), offset)
            self._at += 1
        if stop:
            raise TemplateError("the template ends before '{%% %s %%}'" % stop[-1])
        return nodes

    def _if(self, offset: int, depth: int) -> tuple:
        branches = []  # type: List[Tuple[Expression, List[tuple]]]
        otherwise = []  # type: List[tuple]
        content = self._tokens[self._at][1]
        while True:
            condition = content.split(None, 1)
            if len(condition) < 2:
                raise self._error("'{%% %s %%}' needs a condition" % condition[0], offset)
            self._at += 1
            body = self._block(("elif", "else", "endif"), depth + 1)
            branches.append((self._expression(condition[1], offset), body))
            _kind, content, offset = self._tokens[self._at]
            word = content.split(None, 1)[0]
            if word == "elif":
                continue
            if word == "else":
                self._at += 1
                otherwise = self._block(("endif",), depth + 1)
            self._at += 1
            return ("if", branches, otherwise)

    def _for(self, offset: int, depth: int) -> tuple:
        match = _FOR.match(self._tokens[self._at][1])
        if not match:
            raise self._error("write a loop as '{% for row in rows %}'", offset)
        names = [name for name in match.group(1, 2) if name]
        iterable = self._expression(match.group(3), offset)
        self._at += 1
        body = self._block(("else", "endfor"), depth + 1)
        otherwise = []  # type: List[tuple]
        if self._tokens[self._at][1].split(None, 1)[0] == "else":
            self._at += 1
            otherwise = self._block(("endfor",), depth + 1)
        self._at += 1
        return ("for", names, iterable, body, otherwise)

    # ----------------------------------------------------------------------- rendering

    def render(self, scope: Union[Scope, Dict[str, Any]], engine: Any = "auto",
               now: Any = None) -> List[Seg]:
        if not isinstance(scope, Scope):
            scope = Scope(scope)
        out = []  # type: List[Seg]
        state = {"size": 0}
        try:
            self._run(self.nodes, scope, engine, now, out, state)
        except _Output:
            out.append(Seg("lit", TRUNCATED_MARK, None))
        return out

    def _emit(self, out: List[Seg], state: Dict[str, int], seg: Seg) -> None:
        state["size"] += len(seg.text)
        if state["size"] > MAX_OUTPUT_CHARS:
            raise _Output()
        out.append(seg)

    def _run(self, nodes: List[tuple], scope: Scope, engine: Any, now: Any, out: List[Seg],
             state: Dict[str, int]) -> None:
        for node in nodes:
            kind = node[0]
            if kind == "text":
                self._emit(out, state, Seg("lit", node[1], None))
            elif kind == "out":
                value, trusted = node[1].evaluate(scope, engine, now)
                self._emit(out, state, Seg("trusted" if trusted else "data", to_text(value), value))
            elif kind == "if":
                for condition, body in node[1]:
                    if truthy(condition.evaluate(scope, engine, now)[0]):
                        self._run(body, scope, engine, now, out, state)
                        break
                else:
                    self._run(node[2], scope, engine, now, out, state)
            else:
                self._loop(node, scope, engine, now, out, state)

    def _loop(self, node: tuple, scope: Scope, engine: Any, now: Any, out: List[Seg],
              state: Dict[str, int]) -> None:
        _kind, names, iterable, body, otherwise = node
        value = iterable.evaluate(scope, engine, now)[0]
        if isinstance(value, dict):
            items = [(key, value[key]) for key in value]  # type: List[Any]
            if len(names) == 1:
                items = [{"key": key, "value": item} for key, item in items]
        elif isinstance(value, (list, tuple)):
            items = list(value)
        elif value is None or value is MISSING:
            items = []
        else:
            items = [value]
        items = items[:MAX_LOOP_ITEMS]
        if not items:
            self._run(otherwise, scope, engine, now, out, state)
            return
        for index, item in enumerate(items):
            frame = {"loop": {"index": index + 1, "index0": index, "first": index == 0,
                              "last": index == len(items) - 1, "length": len(items)}}
            if len(names) == 2:
                pair = item if isinstance(item, (list, tuple)) and len(item) == 2 else (index, item)
                frame[names[0]], frame[names[1]] = pair[0], pair[1]
            else:
                frame[names[0]] = item
            scope.push(frame)
            try:
                self._run(body, scope, engine, now, out, state)
            finally:
                scope.pop()


_CACHE = {}  # type: Dict[str, Template]


def compile_template(source: str) -> Template:
    template = _CACHE.get(source) if isinstance(source, str) else None
    if template is None:
        template = Template(source)
        if len(_CACHE) >= 512:
            _CACHE.clear()
        _CACHE[source] = template
    return template


def validate_template(source: str, engine: Any = "auto") -> None:
    """Raise TemplateError if `source` cannot be parsed. Does not need any data.

    Tags, filters and expressions are all checked, so a mistake such as
    `{% if severity == %}` is reported here and not when the first alert fires.
    """
    compile_template(source).check(engine)


def render_segments(source: str, scope: Union[Scope, Dict[str, Any]], engine: Any = "auto",
                    now: Any = None) -> List[Seg]:
    return compile_template(source).render(scope, engine, now)


def render_plain(source: str, scope: Union[Scope, Dict[str, Any]], engine: Any = "auto",
                 now: Any = None) -> str:
    """Render to plain text with no markup meaning: titles, subjects, labels, field values."""
    return escape.plain("".join(seg.text for seg in render_segments(source, scope, engine, now)))


def render_url(source: str, scope: Union[Scope, Dict[str, Any]], engine: Any = "auto",
               now: Any = None) -> Optional[str]:
    """Render a link target. Event data is percent-encoded and may appear only after the
    host, so it can fill in a path or a query value but can never choose or extend the
    scheme or host. Returns None when the target is refused for that reason or is not an
    absolute http(s) URL."""
    return escape.build_url((seg.text, seg.kind == "data")
                            for seg in render_segments(source, scope, engine, now))


def render_json(source: str, scope: Union[Scope, Dict[str, Any]], engine: Any = "auto",
                now: Any = None) -> str:
    """Render a JSON document.

    A placeholder inside a JSON string is escaped as string content. A placeholder
    anywhere else is written as a complete JSON value (a string gets its quotes, a list
    stays a list), so event data cannot add keys or break the structure.
    """
    out = []  # type: List[str]
    in_string = False
    escaped = False
    for seg in render_segments(source, scope, engine, now):
        if seg.kind == "lit":
            for char in seg.text:
                if in_string:
                    if escaped:
                        escaped = False
                    elif char == "\\":
                        escaped = True
                    elif char == '"':
                        in_string = False
                elif char == '"':
                    in_string = True
            out.append(seg.text)
        elif in_string:
            out.append(escape.json_string(escape.plain(seg.text)))
        elif isinstance(seg.value, JsonText):
            out.append(str(seg.value))
        else:
            value = None if seg.value is MISSING else seg.value
            out.append(json.dumps(value, ensure_ascii=False, sort_keys=True, default=str))
    text = "".join(out)
    try:
        json.loads(text)
    except ValueError as err:
        raise TemplateError("the rendered body is not valid JSON: %s" % err)
    return text
