"""Data scope: which indexes a principal may read, with which filter and which masks.

Each role contributes one grant: index name patterns, an optional restriction filter and
optional masked fields. Several grants combine per index:

1. An index is readable when at least one grant covers it (union).
2. If any grant covering the index has no restriction filter, the index is unrestricted.
   Otherwise an event is visible when it matches at least one of the covering grants'
   filters (OR).
3. A field is masked in the index only when every grant covering it masks that field.

So adding a role never hides an index, never narrows what is visible in it and never
masks more; and nothing becomes visible that no single role allows. Grants that do not
cover an index have no effect on it.

Because the answer is per index, use `scope.for_index(name)` or
`scope.partition(names)` to enforce it. The flat view (`scope.indexes`,
`scope.restriction_filters`, `scope.masked_fields`, also what unpacking gives) is exact
when `scope.uniform` is true. When the grants differ per index, the flat view is the
strictest reading, so using it can only hide data, never reveal it.
"""

from typing import Any, Dict, Iterator, List, Optional, Sequence, Tuple

from .globs import (field_globs_overlap, field_masked_by, index_matches,
                    index_pattern_covers, index_patterns_overlap, is_system_index)


class Grant:
    """What one role contributes to the data scope."""

    __slots__ = ("role", "indexes", "system_indexes", "restriction_filter", "masked_fields")

    def __init__(self, role: str, indexes: Sequence[str] = (),
                 restriction_filter: Optional[str] = None,
                 masked_fields: Sequence[str] = (), system_indexes: Sequence[str] = ()):
        self.role = role
        self.indexes = tuple(indexes)
        self.system_indexes = tuple(system_indexes)
        self.restriction_filter = restriction_filter or None
        self.masked_fields = tuple(masked_fields)

    def covers(self, index: str) -> bool:
        if is_system_index(index):
            return index in self.system_indexes
        return any(index_matches(pattern, index) for pattern in self.indexes)

    def to_dict(self) -> Dict[str, Any]:
        return {"role": self.role, "indexes": list(self.indexes) + list(self.system_indexes),
                "restriction_filter": self.restriction_filter,
                "masked_fields": list(self.masked_fields)}


def narrowed(grant: Grant, limit: Any) -> Grant:
    """A grant cut down to a narrower scope: `{"indexes": [...], "restriction_filter":
    "...", "masked_fields": [...]}`, every key optional. A service account carries one.

    It can only take away. Index patterns: of a role's pattern and a limit's pattern
    the narrower one is kept, and a pair where neither contains the other is dropped
    (hidden rather than guessed at). The filter is AND-ed onto the role's own. Masked
    fields are added to the role's. Built-in indexes such as `_audit` follow the role's
    permissions and are not touched here.
    """
    if not isinstance(limit, dict) or not limit:
        return grant
    indexes = grant.indexes
    patterns = limit.get("indexes")
    if isinstance(patterns, (list, tuple)):
        kept = []  # type: List[str]
        for own in grant.indexes:
            for cut in patterns:
                if index_pattern_covers(cut, own):
                    choice = own
                elif index_pattern_covers(own, cut):
                    choice = cut
                else:
                    continue
                if choice not in kept:
                    kept.append(choice)
        indexes = tuple(kept)
    text = grant.restriction_filter
    extra = limit.get("restriction_filter")
    if isinstance(extra, str) and extra.strip():
        text = "(%s) and (%s)" % (text, extra) if text else extra
    masked = list(grant.masked_fields)
    for glob in limit.get("masked_fields") or ():
        if glob not in masked:
            masked.append(glob)
    return Grant(grant.role, indexes, text, masked, grant.system_indexes)


def _combine(grants: Sequence[Grant]) -> Tuple[Tuple[str, ...], Tuple[Tuple[str, ...], ...]]:
    """(filters, mask sets) for an index covered by exactly these grants."""
    filters = []  # type: List[str]
    unrestricted = False
    for grant in grants:
        if grant.restriction_filter is None:
            unrestricted = True
        elif grant.restriction_filter not in filters:
            filters.append(grant.restriction_filter)
    mask_sets = []  # type: List[Tuple[str, ...]]
    unmasked = False
    for grant in grants:
        if not grant.masked_fields:
            unmasked = True
        else:
            ordered = tuple(sorted(set(grant.masked_fields)))
            if ordered not in mask_sets:
                mask_sets.append(ordered)
    return (() if unrestricted else tuple(sorted(filters)),
            () if unmasked else tuple(sorted(mask_sets)))


def or_filters(filters: Sequence[str]) -> Optional[str]:
    """One filter text meaning "any of these", or None for no restriction."""
    if not filters:
        return None
    if len(filters) == 1:
        return filters[0]
    return " or ".join("(%s)" % text for text in filters)


class IndexScope:
    """The effective scope for one index."""

    __slots__ = ("index", "allowed", "restriction_filters", "mask_sets", "roles")

    def __init__(self, index: str, grants: Sequence[Grant]):
        self.index = index
        self.allowed = bool(grants)
        self.roles = tuple(grant.role for grant in grants)
        filters, mask_sets = _combine(grants) if grants else ((), ())
        self.restriction_filters = list(filters)
        self.mask_sets = mask_sets

    @property
    def unrestricted(self) -> bool:
        return self.allowed and not self.restriction_filters

    @property
    def restriction_filter(self) -> Optional[str]:
        """The filters as one text to AND onto a query, or None."""
        return or_filters(self.restriction_filters)

    @property
    def masks_exact(self) -> bool:
        """False when the masks are an intersection that a glob list cannot express."""
        return len(self.mask_sets) <= 1

    @property
    def masked_fields(self) -> List[str]:
        """The masked globs. Exact when `masks_exact`; otherwise every glob any covering
        role masks (stricter than the rule). `is_masked` is always exact."""
        return sorted({glob for globs in self.mask_sets for glob in globs})

    def is_masked(self, field: str) -> bool:
        """True when this field must be removed from results of this index."""
        if not self.allowed:
            return True
        return bool(self.mask_sets) and all(field_masked_by(globs, field)
                                            for globs in self.mask_sets)

    def may_reference(self, field: str) -> bool:
        """False when a query over this index must be rejected for naming this field.

        `field` may be a field glob from the query (`**.email`). A glob is refused when
        it could match a masked field.
        """
        if not self.allowed:
            return False
        if not self.mask_sets:
            return True
        if "*" not in field:
            return not self.is_masked(field)
        parts = field.split(".")
        prefixes = [".".join(parts[:count]) for count in range(1, len(parts) + 1)]
        return not all(
            any(field_globs_overlap(glob, prefix) for glob in globs for prefix in prefixes)
            for globs in self.mask_sets)

    def mask_event(self, event: Any) -> Any:
        """A copy of an event (nested or flattened) without the masked fields.

        An object or a list that is left empty because of what was removed goes with
        it: an event whose `user` held nothing but masked fields reads like one that
        has no `user`. A `{}` left behind would say that something is hidden there.
        What was stored empty stays as it was stored."""
        if not self.mask_sets:
            return event
        kept = _strip(event, "", self)
        if kept is _GONE:               # every field of it is masked
            return [] if isinstance(event, list) else {}
        return kept

    def to_dict(self) -> Dict[str, Any]:
        return {"index": self.index, "allowed": self.allowed,
                "restriction_filters": list(self.restriction_filters),
                "masked_fields": self.masked_fields, "masks_exact": self.masks_exact}


_GONE = object()    # what `_strip` answers for a value of which nothing is left


def _strip(node: Any, prefix: str, scope: IndexScope) -> Any:
    """`node` without the masked fields, or `_GONE` when it is an object or a list that
    held something and holds nothing now."""
    if isinstance(node, dict):
        kept = {}
        for key, value in node.items():
            path = "%s.%s" % (prefix, key) if prefix else str(key)
            if scope.is_masked(path):
                continue
            value = _strip(value, path, scope)
            if value is not _GONE:
                kept[key] = value
        return _GONE if node and not kept else kept
    if isinstance(node, list):
        items = [item for item in (_strip(item, prefix, scope) for item in node)
                 if item is not _GONE]
        return _GONE if node and not items else items
    return node


class DataScope:
    """Everything `data_scope(principal)` returns. Unpacks as
    `(allowed_indexes, restriction_filter_texts, masked_fields)`."""

    def __init__(self, grants: Sequence[Grant]):
        self.grants = [grant for grant in grants if grant.indexes or grant.system_indexes]
        self._flat = None  # type: Optional[Tuple[List[str], List[str], List[str], bool]]

    # --- exact, per index ------------------------------------------------------------

    def for_index(self, index: str) -> IndexScope:
        return IndexScope(index, [grant for grant in self.grants if grant.covers(index)])

    def allows(self, index: str) -> bool:
        return any(grant.covers(index) for grant in self.grants)

    def resolve(self, index_names: Sequence[str]) -> Dict[str, IndexScope]:
        """The scope of each index the principal may read; others are left out."""
        resolved = {}
        for name in index_names:
            scope = self.for_index(name)
            if scope.allowed:
                resolved[name] = scope
        return resolved

    def partition(self, index_names: Sequence[str]) -> List[Tuple[List[str], IndexScope]]:
        """Group readable indexes that share one filter and one mask.

        Run a query once per group, AND-ing `group_scope.restriction_filter` onto it.
        Most principals get a single group.
        """
        groups = {}  # type: Dict[Any, Tuple[List[str], IndexScope]]
        for name, scope in self.resolve(index_names).items():
            key = (tuple(scope.restriction_filters), scope.mask_sets)
            if key not in groups:
                groups[key] = ([], scope)
            groups[key][0].append(name)
        return list(groups.values())

    # --- the flat view -----------------------------------------------------------------

    def _cells(self) -> Optional[List[List[Grant]]]:
        """The sets of grants that can cover one index together, or None when index
        patterns overlap in a way this analysis cannot split."""
        patterns = []  # type: List[Tuple[str, Grant]]
        for grant in self.grants:
            patterns.extend((pattern, grant) for pattern in grant.indexes)
        for number, (left, left_grant) in enumerate(patterns):
            for right, right_grant in patterns[number + 1:]:
                if left_grant is right_grant:
                    continue
                if index_pattern_covers(left, right) or index_pattern_covers(right, left):
                    continue
                if index_patterns_overlap(left, right):
                    return None
        cells = []
        for pattern, _ in patterns:
            cells.append([grant for grant in self.grants
                          if any(index_pattern_covers(wide, pattern) for wide in grant.indexes)])
        for name in sorted({name for grant in self.grants for name in grant.system_indexes}):
            cells.append([grant for grant in self.grants if name in grant.system_indexes])
        return cells

    def _flatten(self) -> Tuple[List[str], List[str], List[str], bool]:
        if self._flat is None:
            indexes = []  # type: List[str]
            for grant in self.grants:
                for pattern in grant.indexes + grant.system_indexes:
                    if pattern not in indexes:
                        indexes.append(pattern)
            cells = self._cells()
            outcomes = {_combine(cell) for cell in cells} if cells is not None else set()
            if cells is not None and len(outcomes) <= 1:
                filters, mask_sets = next(iter(outcomes)) if outcomes else ((), ())
                uniform = len(mask_sets) <= 1
                masked = sorted({glob for globs in mask_sets for glob in globs})
                self._flat = (indexes, list(filters), masked, uniform)
            else:
                groups = []  # type: List[Tuple[str, ...]]
                masked_all = set()
                for cell in ([[grant] for grant in self.grants] if cells is None else cells):
                    filters, mask_sets = _combine(cell)
                    if filters and filters not in groups:
                        groups.append(filters)
                for grant in self.grants:
                    masked_all.update(grant.masked_fields)
                    if cells is None and grant.restriction_filter \
                            and (grant.restriction_filter,) not in groups:
                        groups.append((grant.restriction_filter,))
                strict = " and ".join("(%s)" % or_filters(group) for group in groups)
                self._flat = (indexes, [strict] if strict else [], sorted(masked_all), False)
        return self._flat

    @property
    def indexes(self) -> List[str]:
        """Index name patterns (and built-in index names) the principal may read."""
        return list(self._flatten()[0])

    @property
    def restriction_filters(self) -> List[str]:
        """Filter texts, OR-ed. Empty means unrestricted. See `uniform`."""
        return list(self._flatten()[1])

    @property
    def masked_fields(self) -> List[str]:
        """Masked field globs. See `uniform`."""
        return list(self._flatten()[2])

    @property
    def uniform(self) -> bool:
        """True when the flat view is exact for every readable index."""
        return self._flatten()[3]

    @property
    def restriction_filter(self) -> Optional[str]:
        return or_filters(self.restriction_filters)

    def __iter__(self) -> Iterator[List[str]]:
        return iter((self.indexes, self.restriction_filters, self.masked_fields))

    def __bool__(self) -> bool:
        return bool(self.grants)

    def to_dict(self) -> Dict[str, Any]:
        return {"indexes": self.indexes, "restriction_filters": self.restriction_filters,
                "masked_fields": self.masked_fields, "uniform": self.uniform,
                "grants": [grant.to_dict() for grant in self.grants]}
