"""The transform language: a small script for what the declarative steps do not cover.

    # normalise the user and drop noise
    user = lower(coalesce(actor.email, actor.name))
    if status >= 500 {
        severity = "high"
    } else if status >= 400 {
        severity = "medium"
    } else {
        severity = "low"
    }
    rename src_ip source.ip
    del debug, request.body
    drop if level == "debug"

Statements:

    field = <expression>        set a field (a null result leaves the field as it was)
    del a, b.c                  remove fields
    rename old new              move a value (`rename old to new` reads the same)
    drop                        drop the event
    drop if <expression>        drop the event when the expression is true
    if <expression> { ... } else if <expression> { ... } else { ... }
    # comment to the end of the line

Expressions are the query language's expressions (`trailgrep.enrich.exprs`). Statements end
at the end of the line or at `;`. An expression continues on the next line when the line
ends with an operator or an open parenthesis.

What the language cannot do is the point: there are no loops, no function definitions,
no imports, no indexing and no attribute access. A script can read and write fields of
the one event it was given and call the built-in functions; nothing else is reachable.
A script without loops runs each statement at most once, so its work per event is
bounded by its length, which is capped. On top of that each event has a wall-clock
budget, checked between statements, a size limit for every value a script writes and a
limit for everything it writes to one event together. When a script goes over a limit,
every change it made to that event is undone.
"""

from __future__ import annotations

import time
from typing import Any, Callable, Dict, List, Optional, Tuple

from .exprs import (FAILED, ExpressionError, compile_tree, parse as parse_expression,
                    text_limit, truthy)
from .fields import Event, TransformError
from .timestamps import TIME_FIELD, parse_timestamp

MAX_SOURCE_BYTES = 16384
MAX_STATEMENTS = 1000
MAX_BLOCK_DEPTH = 16
DEFAULT_MAX_MS = 50.0
DEFAULT_MAX_VALUE_BYTES = 1024 * 1024
#: Everything one run writes may be this many times `max_value_bytes` together.
TOTAL_FACTOR = 4
KEYWORDS = ("del", "rename", "drop", "if", "else")

_MISSING = object()
_DROP = object()


class ScriptError(TransformError):
    """A script that cannot be compiled. `line` and `column` start at 1."""

    def __init__(self, message: str, line: int, column: int) -> None:
        TransformError.__init__(self, "line %d, column %d: %s" % (line, column, message))
        self.message = message
        self.line = line
        self.column = column


class _Abort(Exception):
    """Raised inside a run when an event goes over a limit."""


class _Parser(object):
    def __init__(self, text: str) -> None:
        from trailgrep.query import lexer
        from trailgrep.query.errors import QueryError
        self.lexer = lexer
        self.QueryError = QueryError
        self.text = text
        self.pos = 0
        self.count = 0

    # -- positions and errors --------------------------------------------------------

    def where(self, offset: int) -> Tuple[int, int]:
        offset = max(0, min(offset, len(self.text)))
        line = self.text.count("\n", 0, offset) + 1
        return line, offset - (self.text.rfind("\n", 0, offset) + 1) + 1

    def error(self, message: str, offset: Optional[int] = None) -> ScriptError:
        line, column = self.where(self.pos if offset is None else offset)
        return ScriptError(message, line, column)

    def shown(self, offset: int) -> str:
        if offset >= len(self.text):
            return "the end of the script"
        if self.text[offset] in "\r\n":
            return "the end of the line"
        end = offset
        while end < len(self.text) and not self.text[end].isspace() and end - offset < 20:
            end += 1
        return "`%s`" % (self.text[offset:max(end, offset + 1)],)

    # -- scanning --------------------------------------------------------------------

    def skip(self, newlines: bool = True) -> int:
        """Move past spaces, comments and, when asked, line ends and `;`."""
        text, size = self.text, len(self.text)
        pos = self.pos
        while pos < size:
            ch = text[pos]
            if ch == "#":
                while pos < size and text[pos] != "\n":
                    pos += 1
            elif ch in " \t\r" or (newlines and ch in "\n;"):
                pos += 1
            else:
                break
        self.pos = pos
        return pos

    def word(self) -> Optional[str]:
        """The keyword at the position, when a keyword is what is written there."""
        text = self.text
        for keyword in KEYWORDS:
            end = self.pos + len(keyword)
            if text.startswith(keyword, self.pos) and not (
                    end < len(text) and (text[end].isalnum() or text[end] in "_.`")):
                # `drop = 1` assigns to a field that happens to be called drop.
                after = end
                while after < len(text) and text[after] in " \t":
                    after += 1
                if text.startswith("=", after) and not text.startswith("==", after):
                    return None
                return keyword
        return None

    def name(self, what: str, writes: bool, assigns: bool = False) -> Tuple[str, ...]:
        """Read a field name. A name the script writes may not be a reserved one; the
        one exception is assigning to `_time`."""
        self.skip(newlines=False)
        start = self.pos
        try:
            found = self.lexer.read_name(self.text, start, self.lexer.EXPR)
        except self.QueryError as err:
            raise self.error(err.message, err.position if err.position is not None else start)
        if found is None:
            raise self.error("expected %s, found %s" % (what, self.shown(start)), start)
        name, end = found[0], found[1]
        parts = tuple(name.split("."))
        if not name or any(not part for part in parts):
            raise self.error("%r is not a field name" % (name,), start)
        if writes and parts[0].startswith("_") and not (assigns and name == TIME_FIELD):
            raise self.error("%s: names starting with _ are reserved (a script may only "
                             "assign to _time)" % (name,), start)
        self.pos = end
        return parts

    def expression(self) -> Callable[[Event], Any]:
        """Read an expression: up to the end of the line, a `;`, a brace or a comment."""
        self.skip(newlines=False)
        start = self.pos
        text, size = self.text, len(self.text)
        pos = end = start
        depth = 0
        operand = True
        while True:
            newline = False
            while pos < size and text[pos] in " \t\r\n":
                newline = newline or text[pos] == "\n"
                pos += 1
            if pos >= size:
                break
            ch = text[pos]
            if depth == 0:
                if ch in "#;}" or (ch == "{" and not text.startswith("{{", pos)):
                    break
                if newline and not operand:
                    break
            elif ch == "#":
                raise self.error("a comment cannot be inside parentheses", pos)
            try:
                token = self.lexer.next_token(text, pos, operand)
            except self.QueryError as err:
                raise self.error(err.message, err.position if err.position is not None else pos)
            if token.kind == self.lexer.EOF:
                break
            if token.kind == self.lexer.OP:
                if token.value == "(":
                    depth += 1
                    operand = True
                elif token.value == ")":
                    depth -= 1
                    operand = False
                    if depth < 0:
                        raise self.error("this `)` closes nothing", pos)
                else:
                    operand = True
            elif (token.kind == self.lexer.IDENT and not token.quoted
                  and str(token.value).lower() in ("and", "or", "not")):
                operand = True
            else:
                operand = False
            pos = end = token.end
        source = text[start:end]
        if not source.strip():
            raise self.error("expected an expression, found %s" % (self.shown(start),), start)
        try:
            tree = parse_expression(source)
            compiled = compile_tree(tree)
        except ExpressionError as err:
            raise self.error(err.message, start + (err.position or 0))
        self.pos = end
        return compiled

    # -- statements ------------------------------------------------------------------

    def block(self, depth: int, top: bool = False) -> List[Tuple[Any, ...]]:
        statements: List[Tuple[Any, ...]] = []
        while True:
            self.skip()
            if self.pos >= len(self.text):
                if top:
                    return statements
                raise self.error("a `{` is never closed; add a `}`")
            if self.text[self.pos] == "}":
                if top:
                    raise self.error("this `}` closes nothing")
                self.pos += 1
                return statements
            statements.append(self.statement(depth))
            self.count += 1
            if self.count > MAX_STATEMENTS:
                raise self.error("the script has more than %d statements" % (MAX_STATEMENTS,))
            # After a statement only a line end, `;`, `}` or a comment may follow.
            self.skip(newlines=False)
            if self.pos < len(self.text) and self.text[self.pos] not in "\n;}":
                raise self.error("expected the end of the statement, found %s; put each "
                                 "statement on its own line" % (self.shown(self.pos),))

    def statement(self, depth: int) -> Tuple[Any, ...]:
        start = self.pos
        keyword = self.word()
        if keyword == "del":
            self.pos += 3
            names = [self.name("a field name after `del`", True)]
            while self.skip(newlines=False) < len(self.text) and self.text[self.pos] == ",":
                self.pos += 1
                names.append(self.name("a field name after `,`", True))
            return ("del", names)
        if keyword == "rename":
            self.pos += 6
            old = self.name("the field to rename", True)
            self.skip(newlines=False)
            if self.text.startswith("to", self.pos) and self.text[self.pos + 2:self.pos + 3] in (
                    " ", "\t"):
                self.pos += 2
            new = self.name("the new name", True)
            return ("rename", old, new)
        if keyword == "drop":
            self.pos += 4
            self.skip(newlines=False)
            if self.text.startswith("if", self.pos) and not self.text[
                    self.pos + 2:self.pos + 3].isalnum():
                self.pos += 2
                return ("drop", self.expression())
            return ("drop", None)
        if keyword == "if":
            return self.conditional(depth)
        if keyword == "else":
            raise self.error("`else` without an `if` before it", start)
        target = self.name("a statement (field = expression, del, rename, drop or if)", True,
                           assigns=True)
        self.skip(newlines=False)
        if not self.text.startswith("=", self.pos) or self.text.startswith("==", self.pos):
            raise self.error("expected `=` after the field name %s, found %s"
                             % (".".join(target), self.shown(self.pos)))
        self.pos += 1
        return ("set", target, self.expression())

    def conditional(self, depth: int) -> Tuple[Any, ...]:
        if depth >= MAX_BLOCK_DEPTH:
            raise self.error("`if` blocks are nested more than %d deep" % (MAX_BLOCK_DEPTH,))
        branches = []
        otherwise: List[Tuple[Any, ...]] = []
        while True:
            self.pos += 2  # the `if`
            condition = self.expression()
            self.open_brace("the condition")
            branches.append((condition, self.block(depth + 1)))
            saved = self.pos
            self.skip()
            if self.word() != "else":
                self.pos = saved
                break
            self.pos += 4
            self.skip(newlines=False)
            if self.word() == "if":
                continue
            self.open_brace("`else`")
            otherwise = self.block(depth + 1)
            break
        return ("if", branches, otherwise)

    def open_brace(self, after: str) -> None:
        self.skip(newlines=False)
        if not self.text.startswith("{", self.pos):
            raise self.error("expected `{` after %s, found %s" % (after, self.shown(self.pos)))
        self.pos += 1


# -- running -------------------------------------------------------------------------


def _logged_set(event: Event, parts: Tuple[str, ...], value: Any,
                log: List[Tuple[Dict[str, Any], str, Any]]) -> None:
    """`set_path` that notes what it replaced, so the change can be undone."""
    node = event
    for index, part in enumerate(parts[:-1]):
        child = node.get(part, _MISSING)
        if type(child) is not dict:
            log.append((node, part, child))
            child = node[part] = {}
            # Everything below is new; undoing the entry above removes it all.
            for deeper in parts[index + 1:-1]:
                child[deeper] = {}
                child = child[deeper]
            child[parts[-1]] = value
            return
        node = child
    log.append((node, parts[-1], node.get(parts[-1], _MISSING)))
    node[parts[-1]] = value


def _logged_pop(event: Event, parts: Tuple[str, ...],
                log: List[Tuple[Dict[str, Any], str, Any]]) -> Any:
    """`pop_path` that notes what it removed. Returns the value or `_MISSING`."""
    node: Any = event
    for part in parts[:-1]:
        node = node.get(part) if type(node) is dict else None
    if type(node) is dict and parts[-1] in node:
        log.append((node, parts[-1], node[parts[-1]]))
        return node.pop(parts[-1])
    if len(parts) > 1:
        dotted = ".".join(parts)
        if dotted in event:
            log.append((event, dotted, event[dotted]))
            return event.pop(dotted)
    return _MISSING


def _size(value: Any) -> int:
    """Roughly how many bytes a value takes, counting text only."""
    kind = type(value)
    if kind is str:
        return len(value)
    if kind is list or kind is tuple:
        return sum(_size(item) for item in value)
    if kind is dict:
        return sum(len(str(key)) + _size(item) for key, item in value.items())
    return 8


class Script(object):
    """A compiled script. `run(event)` changes the event in place.

    errors: events whose run was cut short by a limit (their changes were undone).
    """

    def __init__(self, statements: List[Tuple[Any, ...]], count: int, max_ms: float,
                 max_value_bytes: int, clock: Callable[[], float] = time.perf_counter) -> None:
        self.statements = statements
        self.count = count
        self.max_ms = max_ms
        self.max_value_bytes = max_value_bytes
        self.errors = 0
        self.last_error: Optional[str] = None
        self._clock = clock
        self._unmade, self._most = text_limit()

    def _too_long(self, target: Tuple[str, ...]) -> str:
        """Why the script stops at a text a function did not make for its length. Such a
        text is longer than the functions' limit in characters, so where that limit is
        not below the script's own in bytes, the value is over the script's limit."""
        try:
            most = self._most()
        except ValueError:
            most = self.max_value_bytes
        if most >= self.max_value_bytes:
            return ("a value written to %s is larger than %d bytes"
                    % (".".join(target), self.max_value_bytes))
        return ("a text made for %s is longer than %d characters, the most a function makes"
                % (".".join(target), most))

    def run(self, event: Event) -> Tuple[Optional[Event], Optional[str]]:
        """Run the script over one event.

        Returns `(event, None)` normally, `(None, None)` when the script dropped the
        event, and `(event, reason)` when a limit stopped it; the event is then exactly
        as it was before the script ran. Never raises.
        """
        log: List[Tuple[Dict[str, Any], str, Any]] = []
        deadline = self._clock() + self.max_ms / 1000.0
        written = [0]  # bytes written by this run; a list so nested blocks share it
        try:
            if self._block(self.statements, event, log, deadline, written) is _DROP:
                return None, None
            return event, None
        except _Abort as stop:
            reason = str(stop)
        except Exception as err:  # noqa: BLE001 - odd event data must not stop ingest
            reason = "%s: %s" % (type(err).__name__, err)
        for node, key, old in reversed(log):
            if old is _MISSING:
                node.pop(key, None)
            else:
                node[key] = old
        self.errors += 1
        self.last_error = reason
        return event, reason

    def _block(self, statements: List[Tuple[Any, ...]], event: Event,
               log: List[Tuple[Dict[str, Any], str, Any]], deadline: float,
               written: List[int]) -> Any:
        for statement in statements:
            if self._clock() > deadline:
                raise _Abort("the script ran longer than its budget of %g ms" % (self.max_ms,))
            kind = statement[0]
            if kind == "set":
                unmade = self._unmade()
                value = statement[2](event)
                if value is None or value is FAILED:
                    if self._unmade() != unmade:
                        # A function gave null for a text too long to make. To go on
                        # without the value would be to do less than the script says.
                        raise _Abort(self._too_long(statement[1]))
                    continue
                target = statement[1]
                if target[0] == TIME_FIELD:
                    value = parse_timestamp(value)
                    if value is None:
                        continue
                elif type(value) is tuple:
                    value = list(value)
                if type(value) in (str, list, dict):
                    size = _size(value)
                    if size > self.max_value_bytes:
                        raise _Abort("a value written to %s is larger than %d bytes"
                                     % (".".join(target), self.max_value_bytes))
                    written[0] += size
                    if written[0] > TOTAL_FACTOR * self.max_value_bytes:
                        raise _Abort("the script wrote more than %d bytes to one event"
                                     % (TOTAL_FACTOR * self.max_value_bytes,))
                _logged_set(event, target, value, log)
            elif kind == "if":
                for condition, body in statement[1]:
                    if truthy(condition(event)):
                        if self._block(body, event, log, deadline, written) is _DROP:
                            return _DROP
                        break
                else:
                    if statement[2] and self._block(statement[2], event, log, deadline,
                                                    written) is _DROP:
                        return _DROP
            elif kind == "drop":
                if statement[1] is None or truthy(statement[1](event)):
                    return _DROP
            elif kind == "del":
                for parts in statement[1]:
                    _logged_pop(event, parts, log)
            elif kind == "rename":
                value = _logged_pop(event, statement[1], log)
                if value is not _MISSING:
                    _logged_set(event, statement[2], value, log)
        return None


def compile_script(source: Any, max_ms: float = DEFAULT_MAX_MS,
                   max_value_bytes: int = DEFAULT_MAX_VALUE_BYTES,
                   clock: Callable[[], float] = time.perf_counter) -> Script:
    """Check a script and return a `Script`. Raises ScriptError with line and column."""
    if not isinstance(source, str):
        raise TransformError("a script must be text, not %s" % (type(source).__name__,))
    if len(source.encode("utf-8", "replace")) > MAX_SOURCE_BYTES:
        raise TransformError("the script is larger than %d bytes" % (MAX_SOURCE_BYTES,))
    parser = _Parser(source)
    try:
        statements = parser.block(0, top=True)
    except RecursionError:
        raise ScriptError("the script is nested too deeply", 1, 1)
    if not statements:
        raise TransformError("the script has no statements")
    return Script(statements, parser.count, max_ms, max_value_bytes, clock)


def build_script(spec: Dict[str, Any], context: Any) -> Callable[[Event, Dict[str, Any]], Any]:
    """The `script` transform step.

    Options: `source` (the script), `max_ms` (wall-clock budget per event, default 50),
    `on_error` (`keep`, the default, leaves an event that went over a limit unchanged;
    `drop` drops it) and `error_field` (where to write why, for kept events).
    """
    from . import fields as opt
    opt.check_options(spec, ("source", "max_ms", "on_error", "error_field"))
    source = opt.text(spec, "source")
    max_ms = opt.number(spec, "max_ms", DEFAULT_MAX_MS, minimum=0.1, maximum=10000.0)
    on_error = opt.choice(spec, "on_error", ("keep", "drop"), "keep")
    error_field = opt.optional_target(spec, "error_field")
    script = compile_script(source, max_ms)

    def step(event: Event, metadata: Dict[str, Any]) -> Any:
        result, reason = script.run(event)
        if reason is None:
            return result
        if on_error == "drop":
            return None
        if error_field is not None:
            opt.set_path(event, error_field, reason)
        return event

    step.script = script  # type: ignore[attr-defined]
    return step


BUILDERS = {"script": build_script}
