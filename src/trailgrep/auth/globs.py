"""Glob matching for index name patterns and field globs.

Index patterns: `*` stands for any run of characters (`prod-*`).
Field globs: `*` stands for any run of characters inside one path segment, `**` for any
run of characters across segments (`user.*`, `**.password`), as in the query language.

A field glob here must match exactly the paths the same glob matches in a query
(`trailgrep.query.predicate.field_glob`): a mask that reads a glob more narrowly than a
query does leaves a field readable that the administrator meant to hide. In particular:

- `**.x`: a `**` that is a whole segment before a dot stands for zero or more segments, so
  it covers `x` at any depth, the top level included (`x`, `a.x`, `a.b.x`). The same holds
  in the middle of a glob: `a.**.x` covers `a.x` and `a.b.x`.
- `a.**` covers everything under `a` (`a.b`, `a.b.c`). It does not match the path `a`
  itself; a mask on it empties the object and leaves a scalar `a` alone. Mask `a` to
  hide both.
- `**` alone covers every field.
"""

import re
from functools import lru_cache
from typing import List, Sequence, Tuple

_STAR = 1    # any characters except a dot
_DSTAR = 2   # any characters
_SEGMENTS = 3  # `**.`: zero or more whole segments, each with the dot that ends it
_MAX_SEGMENT_RUNS = 6


def is_system_index(name: str) -> bool:
    """Built-in indexes start with an underscore: _audit, _usage, _detections."""
    return name.startswith("_")


@lru_cache(maxsize=4096)
def _index_regex(pattern: str) -> "re.Pattern[str]":
    return re.compile("".join(".*" if char == "*" else re.escape(char) for char in pattern)
                      + r"\Z", re.DOTALL)


def index_matches(pattern: str, name: str) -> bool:
    """True when an index pattern covers an index name.

    A pattern never matches a built-in index: those are granted by permissions.
    """
    if is_system_index(name):
        return False
    return _index_regex(pattern).match(name) is not None


def _tokens(glob: str, segments: bool) -> Tuple[object, ...]:
    out = []  # type: List[object]
    position = 0
    while position < len(glob):
        if glob[position] == "*":
            run = position
            while run < len(glob) and glob[run] == "*":
                run += 1
            double = run - position >= 2
            if segments and double and (position == 0 or glob[position - 1] == ".") \
                    and glob[run:run + 1] == ".":
                out.append(_SEGMENTS)       # the same rule as the query language's
                run += 1                    # the dot belongs to it
            else:
                out.append(_DSTAR if double or not segments else _STAR)
            position = run
        else:
            out.append(glob[position])
            position += 1
    return tuple(out)


@lru_cache(maxsize=4096)
def _field_regex(glob: str) -> "re.Pattern[str]":
    parts = []
    for token in _tokens(glob, True):
        if token == _SEGMENTS:
            parts.append(r"(?:.*\.)?")
        elif token == _DSTAR:
            parts.append(".*")
        elif token == _STAR:
            parts.append(r"[^.]*")
        else:
            parts.append(re.escape(str(token)))
    return re.compile("".join(parts) + r"\Z", re.DOTALL)


def field_matches(glob: str, field: str) -> bool:
    """True when a field glob matches a field path exactly."""
    return _field_regex(glob).match(field) is not None


def ancestors(field: str) -> List[str]:
    """`a.b.c` -> [`a`, `a.b`, `a.b.c`]."""
    parts = field.split(".")
    return [".".join(parts[:count]) for count in range(1, len(parts) + 1)]


def field_masked_by(globs: Sequence[str], field: str) -> bool:
    """True when the field, or an object that contains it, matches one of the globs."""
    paths = ancestors(field)
    return any(field_matches(glob, path) for glob in globs for path in paths)


def _overlap(left: Tuple[object, ...], right: Tuple[object, ...]) -> bool:
    """True when some string matches both token sequences."""
    seen = {}

    def accepts(wild: object, token: object) -> bool:
        return not (wild == _STAR and token == ".")

    def go(i: int, j: int) -> bool:
        key = (i, j)
        if key in seen:
            return seen[key]
        seen[key] = False  # a repeat on the same path cannot help
        if i == len(left) and j == len(right):
            result = True
        elif i < len(left) and left[i] in (_STAR, _DSTAR):
            result = go(i + 1, j) or (j < len(right) and accepts(left[i], right[j])
                                      and go(i, j + 1))
        elif j < len(right) and right[j] in (_STAR, _DSTAR):
            result = go(i, j + 1) or (i < len(left) and accepts(right[j], left[i])
                                      and go(i + 1, j))
        elif i < len(left) and j < len(right) and left[i] == right[j]:
            result = go(i + 1, j + 1)
        else:
            result = False
        seen[key] = result
        return result

    return go(0, 0)


def index_patterns_overlap(left: str, right: str) -> bool:
    """True when some index name could match both patterns."""
    return _overlap(_tokens(left, False), _tokens(right, False))


def _expand(tokens: Tuple[object, ...]) -> List[Tuple[object, ...]]:
    """A glob with `**.` runs as the plain token sequences it stands for: each run is
    either nothing (zero segments) or any characters and a dot. None when there are too
    many runs to list."""
    if sum(1 for token in tokens if token == _SEGMENTS) > _MAX_SEGMENT_RUNS:
        return []
    out = [()]  # type: List[Tuple[object, ...]]
    for token in tokens:
        if token == _SEGMENTS:
            out = [head + tail for head in out for tail in ((), (_DSTAR, "."))]
        else:
            out = [head + (token,) for head in out]
    return out


def field_globs_overlap(left: str, right: str) -> bool:
    """True when some field path could match both globs. A glob too involved to judge
    counts as overlapping: the caller refuses a query on an overlap, which is the safe
    answer."""
    lefts, rights = _expand(_tokens(left, True)), _expand(_tokens(right, True))
    if not lefts or not rights:
        return True
    return any(_overlap(one, other) for one in lefts for other in rights)


def index_pattern_covers(wide: str, narrow: str) -> bool:
    """True when every index name matching `narrow` certainly matches `wide`.

    Sound but not complete: it recognises equal patterns, `*`, a literal name matched by
    a pattern, and prefix patterns such as `prod-*` covering `prod-aws-*`.
    """
    if wide == narrow or wide == "*":
        return True
    if "*" not in narrow:
        return index_matches(wide, narrow)
    if wide.endswith("*") and "*" not in wide[:-1]:
        return narrow.startswith(wide[:-1])
    return False
