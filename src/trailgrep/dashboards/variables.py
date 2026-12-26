"""Dashboard variables: `$account`, `$user`, filled in safely.

A panel query may name a dashboard variable wherever a value goes:

    ecs.cloud.account.id=$account ecs.user.name:"$user" | where region == "$region"

The value never touches the query text. In the query language an unquoted `$name` is a
reference to a `let` binding, so the query is parsed with every dashboard variable bound
to a placeholder; then the value is put into the syntax tree as a quoted, literal value,
the placeholder bindings are dropped, and the tree is written back as text by the query
package's own formatter. So a value such as `x" or 1=1 | delete` or `a or b` is searched
for as those characters; it cannot close the quotes, add a term or add a stage.

What a variable can be:

- one value: replaces `$name` (or `${name}`), also inside a longer quoted value
  (`"svc-$env"`);
- several values (a multi-select): `field=$name` becomes `(field=a or field=b)`;
- all values (`ALL`): `field=$name` becomes "every event", so the term stops filtering.

Several values and "all" only make sense where `$name` is the whole value of a filter
term; anywhere else they are refused with a message. In `where` and `eval`, write the
variable in quotes (`"$name"`) or bare (`$name`); it is a string there, so use
`tonumber($n)` for arithmetic. In `_index=$name` the values must be index names; inside
a longer index name (`_index=app-$env`) the variable needs exactly one value. A name the
query binds itself with `let` is the query's own and is left alone. Field names, regular
expressions and stage names are never substituted.

A `$name` that is neither a variable of the dashboard nor bound by the query is an error
that names it (`VariableError`, with `variable` set), wherever the query language would
read it as a reference: unquoted. Inside quotes an unknown `$name` is the text itself, as
in the query language, so `command:"echo $HOME"` still searches for that text.

`check(text, declared)` is the validation of a panel's text as it is written, before
anyone has picked values: it fills in a sample value for each declared variable and
parses the result.
"""

import dataclasses
import re
import uuid
from typing import Any, Dict, List, Mapping, Optional, Sequence, Set, Tuple, Union

from trailgrep.query import QueryError, ast, format_query, parse
from trailgrep.store import StoreError

__all__ = ["ALL", "NAME", "SAMPLE", "VariableError", "check", "references", "substitute"]

#: The value of a variable that stands for every value.
ALL = None
NAME = re.compile(r"\A[A-Za-z_][A-Za-z0-9_]{0,63}\Z")
_REF = re.compile(r"\$(?:\{([A-Za-z_][A-Za-z0-9_]*)\}|([A-Za-z_][A-Za-z0-9_]*))")
_LET = re.compile(r"(?:\A|;)\s*let\s+([A-Za-z_][A-Za-z0-9_]*)\s*=", re.IGNORECASE)
_PLAIN = re.compile(r"\A[A-Za-z0-9_.@/-]*\Z")
_INDEX = re.compile(r"\A[A-Za-z_][A-Za-z0-9_.*-]{0,254}\Z")
MAX_VALUES = 200
MAX_VALUE_CHARS = 1000
#: The value `check` fills in for every variable: a word that can stand anywhere a
#: variable can (a filter value, part of a longer value, an index name, an expression).
SAMPLE = "sample"

Given = Union[None, str, Sequence[str]]


class VariableError(StoreError):
    """A variable that cannot be used the way the query uses it."""

    code = "invalid_variable"
    status = 400


def references(text: str) -> List[str]:
    """Names written as `$name` or `${name}` in a query text, in order, once each."""
    found = []  # type: List[str]
    for match in _REF.finditer(text or ""):
        name = match.group(1) or match.group(2)
        if name not in found:
            found.append(name)
    return found


def _values(name: str, given: Given) -> Optional[List[str]]:
    """None for "all", else the list of values (one or more)."""
    if given is ALL:
        return None
    items = [given] if isinstance(given, (str, int, float)) and not isinstance(given, bool) \
        else list(given) if isinstance(given, (list, tuple)) else None
    if items is None:
        raise VariableError("The value of $%s must be text or a list of texts." % name,
                            variable=name)
    out = []
    for item in items:
        if isinstance(item, bool) or not isinstance(item, (str, int, float)):
            raise VariableError("The value of $%s must be text or a list of texts." % name,
                                variable=name)
        text = item if isinstance(item, str) else str(item)
        if len(text) > MAX_VALUE_CHARS:
            raise VariableError("A value of $%s is longer than %d characters."
                                % (name, MAX_VALUE_CHARS), variable=name)
        out.append(text)
    if not out:
        raise VariableError("$%s has no value. Pick one, or pick All." % name, variable=name)
    if len(out) > MAX_VALUES:
        raise VariableError("$%s has more than %d values." % (name, MAX_VALUES),
                            variable=name)
    return out


def _unknown(name: str, declared: Any) -> VariableError:
    """The error for a `$name` the dashboard cannot fill in."""
    if name in declared:
        return VariableError("$%s has no value. Pick one above." % name, variable=name)
    return VariableError(
        "$%s is not a variable of this dashboard. Add it under Variables, or define it in "
        "the query with `let %s = ...;`. To search for the text itself, write \"$%s\" in "
        "quotes." % (name, name, name), variable=name)


class _Rewriter(object):
    """Puts variable values into a parsed query."""

    def __init__(self, values: Mapping[str, Optional[List[str]]], marks: Mapping[str, str],
                 own: Any = (), declared: Any = ()):
        self.values = values
        self.marks = marks                     # sentinel text -> variable name (lets)
        self.own = set(own)                    # names the query binds itself with `let`
        self.declared = set(declared)          # the dashboard's variables, valued or not
        self.used = set()  # type: Set[str]

    # -- helpers ------------------------------------------------------------------------

    def _whole(self, text: str) -> Optional[str]:
        """The variable name when `text` is exactly one reference to a known variable."""
        match = _REF.match(text)
        if match is None or match.end() != len(text):
            return None
        name = match.group(1) or match.group(2)
        return name if name in self.values else None

    def _inline(self, text: str, quoted: bool, where: str) -> str:
        """Replace references inside a longer text; each needs exactly one value."""
        def swap(match: Any) -> str:
            name = match.group(1) or match.group(2)
            if name not in self.values:
                # Unquoted, `$name` is a reference, and this one leads nowhere. In quotes
                # it is text, unless the dashboard declares it and it has no value yet.
                if name not in self.own and (not quoted or name in self.declared):
                    raise _unknown(name, self.declared)
                return match.group(0)
            found = self.values[name]
            if found is None or len(found) != 1:
                raise VariableError(
                    "$%s is used %s, where it needs exactly one value. Use it as the whole "
                    "value of a filter term (field=$%s) to pick several or all."
                    % (name, where, name), variable=name)
            if not quoted and not _PLAIN.match(found[0]):
                raise VariableError(
                    "$%s is used inside an unquoted value and its value has characters "
                    "that need quotes. Write the value in quotes: \"...$%s...\"."
                    % (name, name), variable=name)
            self.used.add(name)
            return found[0]
        return _REF.sub(swap, text)

    def _index_part(self, pattern: str) -> str:
        """`_index=app-$env`: the variable is part of an index name, with one value."""
        filled = self._inline(pattern, False, "inside an index name")
        if filled == pattern:
            return pattern
        names = [match.group(1) or match.group(2) for match in _REF.finditer(pattern)]
        names = [name for name in names if name in self.values]
        for name in names:
            if not (self.values[name] or [""])[0]:
                raise VariableError(
                    "$%s is used inside an index name and its value is empty." % name,
                    variable=name)
        if not _INDEX.match(filled):
            raise VariableError(
                "$%s is used inside an index name and \"%s\" is not one."
                % (names[0], filled), variable=names[0])
        return filled

    # -- the walk -----------------------------------------------------------------------

    def term(self, node: ast.Term) -> Any:
        name = self._whole(node.value.text)
        if name is None:
            if "$" not in node.value.text:
                return node
            text = self._inline(node.value.text, node.value.quoted, "inside a longer value")
            if text == node.value.text:
                return node
            return dataclasses.replace(node, value=ast.Value(text, node.value.quoted))
        found = self.values[name]
        self.used.add(name)
        if found is None:
            if node.op not in (":", "="):
                raise VariableError(
                    "$%s is set to All and cannot be compared with %s." % (name, node.op),
                    variable=name)
            return ast.MatchAll()
        if len(found) > 1 and node.op not in (":", "="):
            raise VariableError(
                "$%s has several values and cannot be compared with %s." % (name, node.op),
                variable=name)
        terms = tuple(ast.Term(node.field, node.op, ast.Value(value, True))
                      for value in found)
        return terms[0] if len(terms) == 1 else ast.Or(terms)

    def node(self, value: Any) -> Any:
        if isinstance(value, ast.Term):
            return self.term(value)
        if isinstance(value, ast.Lit):
            if isinstance(value.value, str) and "$" in value.value:
                text = self._inline(value.value, True, "in an expression")
                return ast.Lit(text) if text != value.value else value
            return value
        if isinstance(value, ast.Var) and value.name in self.values:
            found = self.values[value.name]
            if found is None or len(found) != 1:
                raise VariableError(
                    "$%s is used in an expression, where it needs exactly one value."
                    % value.name, variable=value.name)
            self.used.add(value.name)
            return ast.Lit(found[0])
        if isinstance(value, ast.Query):
            return self.query(value)
        if isinstance(value, (ast.And, ast.Or)):
            return _simplify(type(value)(tuple(self.node(child) for child in value.children)))
        if dataclasses.is_dataclass(value) and not isinstance(value, type):
            changes = {}
            for item in dataclasses.fields(value):
                old = getattr(value, item.name)
                new = self.node(old)
                if new is not old:
                    changes[item.name] = new
            return dataclasses.replace(value, **changes) if changes else value
        if isinstance(value, tuple):
            new = tuple(self.node(item) for item in value)
            return new if any(a is not b for a, b in zip(new, value)) else value
        return value

    def query(self, query: ast.Query) -> ast.Query:
        indexes = []  # type: List[str]
        for pattern in query.indexes:
            name = self._whole(pattern)
            if name is None:
                if "$" in pattern:             # `_index=app-$env`: part of an index name
                    pattern = self._index_part(pattern)
                indexes.append(pattern)
                continue
            self.used.add(name)
            for value in self.values[name] or []:
                if not _INDEX.match(value):
                    raise VariableError(
                        "$%s is used as an index name and \"%s\" is not one." % (name, value),
                        variable=name)
                indexes.append(value)
        lets = tuple(item for item in (self.node(let) for let in query.lets)
                     if not (isinstance(item.value, ast.Lit)
                             and item.value.value in self.marks))
        return ast.Query(filter=self.node(query.filter), stages=self.node(query.stages),
                         indexes=tuple(indexes), lets=lets)


def _simplify(node: Any) -> Any:
    """Drop "every event" from an `and`; an `or` that holds it is "every event"."""
    if isinstance(node, ast.And):
        kept = tuple(child for child in node.children if not isinstance(child, ast.MatchAll))
        if not kept:
            return ast.MatchAll()
        return kept[0] if len(kept) == 1 else ast.And(kept)
    if isinstance(node, ast.Or):
        if any(isinstance(child, ast.MatchAll) for child in node.children):
            return ast.MatchAll()
    return node


def substitute(text: str, values: Mapping[str, Given],
               declared: Sequence[str] = ()) -> Tuple[str, List[str]]:
    """Return (query text with the variables filled in, names of the variables used).

    values: variable name -> a text, a list of texts, or `ALL`. declared: the names of
    all the dashboard's variables, including those that have no value yet. A `$name` the
    query binds itself with `let` is left for the query language. Raises `VariableError`
    for a variable used where its value cannot go and for an unquoted `$name` that is
    neither given, declared nor bound (the error names it), and the parser's `QueryError`
    for a query that does not parse.
    """
    if not isinstance(text, str):
        raise VariableError("A panel query must be text.")
    own = set(match.group(1) for match in _LET.finditer(text))
    wanted = {}  # type: Dict[str, Optional[List[str]]]
    for name in references(text):
        if name in values and name not in own:
            if not NAME.match(name):
                raise VariableError("\"%s\" is not a variable name." % name, variable=name)
            wanted[name] = _values(name, values[name])
    if "$" not in text:
        return text, []
    # An unquoted `$name` must be bound for the query to parse. Bind every variable to a
    # marker, then put the real value in the tree and drop the binding.
    marks = {}  # type: Dict[str, str]
    prefix = ""
    for name in wanted:
        mark = "v%s" % uuid.uuid4().hex
        marks[mark] = name
        prefix += "let %s = \"%s\"; " % (name, mark)
    rewriter = _Rewriter(wanted, marks, own, declared)
    try:
        parsed = parse(prefix + text)
    except QueryError as err:
        position = getattr(err, "position", None)
        if isinstance(position, int):   # report positions in the text the user wrote
            position = max(0, position - len(prefix))
            found = _REF.match(text, position) if position <= len(text) else None
            name = (found.group(1) or found.group(2)) if found else None
            if name is not None and name not in wanted and name not in own:
                # The parser stopped at a `$name` nothing binds: say so in the
                # dashboard's words, with the name, instead of the query language's.
                raise _unknown(name, set(declared))
            err.position = position
        raise
    rewritten = rewriter.query(parsed)
    if not rewriter.used:
        return text, []                 # nothing was filled in: exactly as written
    return format_query(rewritten), sorted(rewriter.used)


def check(text: str, declared: Sequence[str] = ()) -> List[str]:
    """Check a panel's (or a variable's) query as it is written, before values are known.

    Every declared variable gets the sample value, as one quoted literal, and the result
    is parsed. Returns the names of the variables the query uses. Raises `VariableError`
    for a `$name` that is not declared (with `variable` set to the name) and `QueryError`,
    with the position in the text as written, for a query that does not parse.
    """
    filled, used = substitute(text, {name: SAMPLE for name in declared}, declared)
    try:
        parse(filled)
    except QueryError as err:
        # The text was rewritten, so a position would point into the rewritten text.
        if filled != text:
            err.position = None
        raise
    return used
