"""What a caller may see of records made from events: alerts and what hangs off them.

Alerts are kept in the control store, not in an index, so the data scope that `App.query`
applies to a search does not reach them by itself. This module is that reach. A role's
data scope has three parts, and each has one rule here:

- **Indexes.** An alert is shown only when the caller may read every index its events
  came from. An alert that does not say where its events came from is not shown to a
  caller whose scope is limited.
- **Restriction filter.** An alert is shown only when every event it was made from
  passes the filter of the caller's roles for the index it came from: a row the filter
  hides does not exist for the caller, and a count or a title made from it would say
  that it does. Every sample event the alert keeps is judged by the filter. The events
  it only counted are no longer there to be asked, so the alert has to show that they
  pass too (`provenance.events`, written by `trailgrep.detect.alerting.events_made`):
  it is made from its samples alone; or each part of the caller's filter is a part of
  the rule's own filter, word for word; or a part asks for the value that the alert is
  grouped by (`account=7` and an alert for the group `account` = 7). An alert that
  shows none of these, or that kept no sample event, is not shown to a caller with a
  filter.
- **Masked fields.** Masked fields are removed from the sample events, together with the
  normalised (`ecs.*`) values that were computed from them (`trailgrep.server.derived`). Text
  the rule made from events (the title, the summary fields, the group values, the runbook
  link) is shown only when none of the fields it was made from is masked; a withheld
  title is replaced by the rule's name. Text made from a normalised field is shown only
  when a sample event the caller sees carries that very value. `redacted` on the result
  lists what was withheld. Masks hide values: they do not hide that an alert exists.

Both of the last two are rules about the stored event: a mask is a path in it and a
filter reads its fields. The sample events of an alert are stored events, except for a
rule whose query returns events and changes them on the way (`rename userIdentity as
actor`, `eval team = "a"`). The alert says which it is (`provenance.samples`, written by
`trailgrep.detect.alerting.provenance`), and for samples the query changed:

- a column the query made is shown to a caller with masks only when none of the fields
  it was made from is masked, and the normalised copy (`ecs`) is not shown at all: it
  cannot be checked on an event that is not the stored one;
- the alert is not shown to a caller whose filter reads a field the query wrote, renamed
  or dropped (or holds a bare word or a field glob, which read every field);
- when the alert does not say how its samples were made, or it cannot be said (a join, a
  correlation rule), the samples are withheld from a caller with masks and the alert is
  not shown to a caller with a filter;
- a sample whose `_index` the query wrote does not say which index it came from: the
  filter and the masks of every index the alert names apply to it.

The built-in indexes (`_audit`, `_usage`, `_detections`) are matched by no index pattern,
`*` neither: a permission grants each (`audit:read`, `usage:read`, `alerts:read`). An alert
names one as the engine does (`audit`: what was read) or as its rule writes it (`_audit`),
and no other index can take either name. Such an alert is shown only to a caller who
holds that permission, and the filter and the masks of the roles that grant it are the
ones the alert is judged by. An alert made from `_detections` is made from other
alerts, which carry text from any index: beside `alerts:read` it needs roles that read
every index with no filter and no masks, as a search of `_detections` does.

A caller whose roles read every index with no filter and no masks sees as stored every
alert that names no built-in index, and the others when they read that index whole
(`as_stored`: all three of them, so every alert there is).
All of it fails closed: an index that cannot be resolved, a filter that does not parse, or
an alert made before origins were recorded, is treated as not visible.

    view = Visibility.of(request)
    shown = view.alert(stored_alert)        # None: answer as if there were no such alert
    view.case(store, case_record)           # False: answer as if there were no such case

Every reader of stored alerts and cases goes through here: the alert and case routes,
Home, entity pages, the MCP tools and the AI agent.
"""

import hashlib
import json
from typing import Any, Callable, Dict, Iterable, List, Optional

from . import derived, related

__all__ = ["Visibility", "REDACTED_NOTE", "OPEN", "scope_mark", "built_in_index"]

#: The fingerprint of a caller whose data scope is not limited.
OPEN = "open"

_UNKNOWN = object()
REDACTED_NOTE = ("Some details of this alert are hidden because your role hides fields the "
                 "rule uses.")


#: The built-in index a search of `_detections` reads the alerts of.
_DETECTIONS = "_detections"
_NAMES = {}  # type: Dict[str, str]


def built_in_index(name: Any) -> Optional[str]:
    """The built-in index that an index name on a stored record stands for, as a query
    writes it (`_audit`), or None for an ordinary index.

    A record names a built-in index in one of two ways: as the engine holds it
    (`audit`, what a read says and what `_index` of an event is) or as a query writes
    it (`_audit`, what a rule names). A user index can take neither name. Any other
    name that begins with `_` is no index a role can read: it is answered as it is
    written, and no scope grants it."""
    if not isinstance(name, str) or not name:
        return None
    if not _NAMES:
        from trailgrep.auth.permissions import SYSTEM_INDEX_PERMISSIONS
        for written in SYSTEM_INDEX_PERMISSIONS:
            _NAMES[written] = _NAMES[written[1:]] = written
    return _NAMES.get(name) or (name if name.startswith("_") else None)


def scope_mark(index_scope: Any) -> str:
    """A text that two scopes of one index share exactly when they hide the same rows
    and the same fields of it: a digest of its filters and its mask sets
    (`trailgrep.auth.scope.IndexScope`, which keeps both in one order)."""
    text = json.dumps([[str(text) for text in index_scope.restriction_filters],
                       [[str(glob) for glob in globs] for globs in index_scope.mask_sets]])
    return hashlib.sha256(text.encode("utf-8")).hexdigest()


def _plain_in(samples: List[Dict[str, Any]], path: str) -> bool:
    """True when the stored samples say what `path` holds, and it is a plain value (text,
    a number, true or false) in every sample that has it: nothing can lie below it."""
    if "*" in path:
        return False
    seen = False
    for sample in samples:
        node = sample  # type: Any
        for part in path.split("."):
            node = node.get(part) if isinstance(node, dict) else None
            if node is None:
                break
        if node is None:
            continue
        if isinstance(node, (dict, list)):
            return False
        seen = True
    return seen


def _carried(samples: List[Dict[str, Any]], path: str, value: Any) -> bool:
    """True when one of these events holds `value` at the dotted `path`."""
    if value is None or "*" in path:
        return False
    for sample in samples:
        node = sample  # type: Any
        for part in path.split("."):
            node = node.get(part) if isinstance(node, dict) else None
            if node is None:
                break
        if node is None or isinstance(node, (dict, list)):
            continue
        if node == value or str(node) == str(value):
            return True
    return False


def _samples_made(alert: Dict[str, Any], origin: Dict[str, Any]) -> Any:
    """How the sample events of a stored alert relate to the stored events, read from
    `provenance.samples`: None when they are stored events; `(changed, made)` when the
    rule's query changed them and says how (the names it wrote, renamed or dropped, and
    what each column it left was made from); `_UNKNOWN` when the alert does not say, or
    says something this code does not know. An alert made before this was recorded says
    nothing: only one of a stream rule is known to hold stored events, because a rule
    is evaluated at ingest only when its query changes no event."""
    how = origin.get("samples")
    if how is None:
        return None if alert.get("mode") == "stream" else _UNKNOWN
    if not isinstance(how, dict) or how.get("stored") not in (True, False):
        return _UNKNOWN
    if how.get("stored") is True:
        return None
    changed, made = how.get("changed"), how.get("made")
    if not isinstance(changed, list) or not isinstance(made, dict):
        return _UNKNOWN
    if not all(isinstance(name, str) and name for name in changed):
        return _UNKNOWN
    for name, fields in made.items():
        if not isinstance(name, str) or not name or not isinstance(fields, list) \
                or not all(isinstance(field, str) and field for field in fields):
            return _UNKNOWN
    return changed, made


def _same_place(left: str, right: str) -> bool:
    """True when one of two paths is the other, lies above it or lies below it."""
    return left == right or left.startswith(right + ".") or right.startswith(left + ".")


def _cut(node: Any, parts: List[str]) -> Any:
    """`node` without what lies at the path `parts`, however the path is spelled in it:
    nested objects, a key that holds dots, objects inside lists. A copy where something
    was removed, else `node` itself."""
    if isinstance(node, list):
        cut = [_cut(item, parts) for item in node]
        return cut if any(new is not old for new, old in zip(cut, node)) else node
    if not isinstance(node, dict):
        return node
    out = None  # type: Optional[Dict[str, Any]]
    for end in range(1, len(parts) + 1):
        key = ".".join(parts[:end])
        if key not in node:
            continue
        if end == len(parts):
            out = dict(node) if out is None else out
            del out[key]
        else:
            below = _cut(node[key], parts[end:])
            if below is not node[key]:
                out = dict(node) if out is None else out
                out[key] = below
    return node if out is None else out


def _made_sample(entry: "_Entry", sample: Dict[str, Any], changed: List[str],
                 made: Dict[str, List[str]]) -> Dict[str, Any]:
    """A sample event that the rule's query changed, as a caller with masks may see it.

    Every name the query wrote, renamed or dropped is taken out, unless the alert says
    what the column there was made from and none of those fields is masked, has a masked
    field below it or is a normalised field (which may be a copy of a masked one). What
    is left at any other path is what was stored, and the masks apply to it by path. The
    normalised copy goes whole: which of its values come from a masked field is found by
    running the normaliser again on the stored event, and this is not the stored event."""
    scope = entry.scope
    for name in sorted(set(changed) | set(made)):
        fields = made.get(name)
        if fields is None or any(entry.touches(field) or derived.names_normalised(field)
                                 for field in fields):
            sample = _cut(sample, name.split("."))
    shown = scope.mask_event(sample)
    if isinstance(shown, dict):
        prefix = derived.NORMALISED + "."
        shown = dict((key, value) for key, value in shown.items()
                     if not (isinstance(key, str)
                             and (key == derived.NORMALISED or key.startswith(prefix))))
    return shown


def _proven(node: Any, where: Any, held: Dict[str, Any]) -> bool:
    """True when every event that passed the filter parts `where` (their `part_text`)
    and holds the values `held` (field -> text) passes the filter `node`: the node is
    one of those parts, or it asks for one of those values, or it is an `and` of nodes
    that are proven, or an `or` with one that is."""
    from trailgrep.query import ast
    from trailgrep.query.provenance import equal_to, part_text
    text = part_text(node)
    if text is not None and text in where:
        return True
    asked = equal_to(node)
    if asked is not None:
        value = held.get(asked[0])
        if isinstance(value, str) and value and value == asked[1]:
            return True
    if isinstance(node, ast.And):
        return bool(node.children) and all(_proven(child, where, held)
                                           for child in node.children)
    if isinstance(node, ast.Or):
        return any(_proven(child, where, held) for child in node.children)
    return False


class _Entry(object):
    """The caller's scope for one index: the scope object, the compiled filter, the
    fields the filter reads (None when it reads any field: a bare word, a field glob)
    and the filter as it was parsed."""

    __slots__ = ("scope", "passes", "reads", "filter")

    def __init__(self, scope: Any, passes: Optional[Callable[[Dict[str, Any]], bool]],
                 reads: Optional[List[str]] = None, node: Any = None):
        self.scope = scope
        self.passes = passes
        self.reads = reads
        self.filter = node

    def covers(self, group: Any, facts: Any) -> bool:
        """True when every event an alert was made from passes the filter, as far as the
        alert shows it. `facts` is its `provenance.events`, `group` its group values.

        The samples it kept are judged one by one elsewhere. This is about the events
        it only counted: they pass when it is made from its samples alone (`all`), or
        when the filter follows from what every one of its events passed (`where`: parts
        of the rule's own filter) and holds (`same`: group fields whose group value is
        the field's own value). An alert that does not say is not covered."""
        if self.passes is None:
            return True
        if not isinstance(facts, dict):
            return False                # made before this was recorded
        if facts.get("all") is True:
            return True
        where, same = facts.get("where"), facts.get("same")
        if self.filter is None or not isinstance(where, list) or not isinstance(same, list):
            return False
        group = group if isinstance(group, dict) else {}
        try:
            return _proven(self.filter, set(part for part in where if isinstance(part, str)),
                           dict((name, group.get(name)) for name in same
                                if isinstance(name, str)))
        except Exception:  # noqa: BLE001 - a filter that cannot be compared proves nothing
            return False

    def judges(self, changed: List[str]) -> bool:
        """True when the filter says the same of an event whose paths `changed` a query
        wrote, renamed or dropped as it says of the stored event: it reads none of them.
        A filter with a bare word or a field glob reads every field."""
        if self.passes is None:
            return True
        if self.reads is None or any("*" in name for name in changed):
            return False                # a name that stands for names nobody can list
        return not any(_same_place(field, name) for field in self.reads for name in changed)

    def touches(self, field: str) -> bool:
        """True when text made from `field` would show something the masks hide: the
        field itself is masked, or a masked field lies below it."""
        scope = self.scope
        if not scope.mask_sets:
            return False
        if scope.is_masked(field):
            return True
        try:
            return not scope.may_reference(field + ".**")
        except Exception:  # noqa: BLE001 - a name the globs cannot judge is hidden
            return True


class Visibility(object):
    """One caller's view of event-made records. Build one per request with `of`."""

    def __init__(self, scope: Any, parse: Optional[Callable[[str], Any]] = None):
        self.scope = scope
        self._parse = parse
        self._entries = {}  # type: Dict[str, Optional[_Entry]]
        self.unrestricted = scope is None or self._open(scope)
        #: True when this caller sees every alert as it is stored: not limited, and
        #: reads whole every built-in index an alert can be made from. Whoever shows
        #: alerts, or counts them, without asking `alert` for each one asks this
        #: first; `unrestricted` says nothing of the built-in indexes.
        self.as_stored = scope is None or (self.unrestricted and self._whole_built_in())
        self._whole = None  # type: Optional[Dict[str, bool]]

    @classmethod
    def of(cls, request: Any) -> "Visibility":
        """The view of the caller of `request` (a `Request`, or anything with `access`
        and `principal`). The system principal is not limited."""
        principal = getattr(request, "principal", None)
        if getattr(principal, "kind", None) == "system":
            return cls(None)
        access = getattr(request, "access", None)
        scope = getattr(access, "scope", None)
        if scope is None:
            return cls(_Nothing())      # a caller with no known scope reads nothing
        return cls(scope)

    @staticmethod
    def _open(scope: Any) -> bool:
        """True when the caller's roles read every index, with no filter and no masks.

        It is read from the grants, never by asking about an index name: whatever name
        is asked about, some narrower pattern matches it too (`v*`, `*-index`), and a
        role with such a pattern reads a part of the data. Only a pattern made of `*`
        alone covers every index. The roles that hold one must together leave no
        filter and no mask, by the rules of `trailgrep.auth.scope`: one of them without
        a filter, one of them without masks. A scope that does not say what its grants
        are is limited.

        Every index means every index a pattern can name. The built-in indexes
        (`_audit`, `_usage`, `_detections`) are matched by no pattern, not by `*`
        either, so this says nothing about them: see `_built_in`."""
        try:
            whole = [grant for grant in scope.grants
                     if any(isinstance(pattern, str) and pattern and not pattern.strip("*")
                            for pattern in grant.indexes)]
            return (any(not grant.restriction_filter for grant in whole)
                    and any(not grant.masked_fields for grant in whole))
        except Exception:  # noqa: BLE001 - a scope that cannot be read is limited
            return False

    def _built_in(self) -> Optional[Dict[str, bool]]:
        """The built-in indexes this caller may read, each with whether they read it
        whole: with no restriction filter and no masks. None when the scope cannot be
        read.

        A built-in index is granted by a permission of a role (`audit:read` for `_audit`,
        `usage:read` for `_usage`, `alerts:read` for `_detections`), and the filter and
        the masks of the roles that grant it apply to it. The system principal reads
        all of them whole."""
        from trailgrep.auth.permissions import SYSTEM_INDEX_PERMISSIONS
        if self.scope is None:
            return dict((name, True) for name in SYSTEM_INDEX_PERMISSIONS)
        try:
            found = {}  # type: Dict[str, bool]
            for name in SYSTEM_INDEX_PERMISSIONS:
                scope = self.scope.for_index(name)
                if scope.allowed:
                    found[name] = not scope.restriction_filters and not scope.mask_sets
            return found
        except Exception:  # noqa: BLE001 - a scope that cannot be read reads none of them
            return None

    def _whole_built_in(self) -> bool:
        """True when the caller reads every built-in index whole. A scope that cannot
        be read reads none."""
        from trailgrep.auth.permissions import SYSTEM_INDEX_PERMISSIONS
        found = self._built_in()
        return found is not None and all(found.get(name) is True
                                         for name in SYSTEM_INDEX_PERMISSIONS)

    def _reads_whole(self, index: str) -> bool:
        """For a caller who is not limited: True when they read every event of the
        index that a record names like this, with every field. That is so for each
        ordinary index, and for a built-in one when its permission is theirs with no
        filter and no masks."""
        name = built_in_index(index)
        if name is None:
            return True
        if self._whole is None:
            self._whole = self._built_in() or {}
        return self._whole.get(name) is True

    def fingerprint(self) -> Optional[str]:
        """A name for what this caller's data scope lets through, to keep with output
        that is made under it and handed out later: a report run, the result of a check
        of past data. None when the scope cannot be read. The name has two parts,
        `<scope>+<built-in indexes>`:

        - `open` for a caller who is not limited (`_open`) and reads whole every built-in
          index they may read at all; else `scope:` and a hash of the scope's rules
          (indexes, built-in indexes, filters, masks, without role names);
        - the built-in indexes the caller may read, sorted, with commas between them.

        An administrator is `open+_audit,_detections,_usage`, the built-in role `reader`
        is `open+_detections`, and a role that holds `*` and no permission that grants a
        built-in index is `open+`. `may_read_output` says who may read output that
        carries such a name."""
        built_in = self._built_in()
        if built_in is None:
            return None
        if self.unrestricted and all(built_in.values()):
            return "%s+%s" % (OPEN, ",".join(sorted(built_in)))
        try:
            rules = []
            for grant in self.scope.grants:
                body = grant.to_dict()
                rules.append(json.dumps({
                    "indexes": sorted(str(name) for name in body.get("indexes") or ()),
                    "filter": body.get("restriction_filter") or None,
                    "masked": sorted(str(name) for name in body.get("masked_fields") or ()),
                }, sort_keys=True))
        except Exception:  # noqa: BLE001 - a scope that cannot be read matches nothing
            return None
        if not rules:
            return None
        text = "\n".join(sorted(set(rules)))
        return "scope:%s+%s" % (hashlib.sha256(text.encode("utf-8")).hexdigest(),
                                ",".join(sorted(built_in)))

    def may_read_output(self, made_under: Any) -> bool:
        """True when output made under the scope named `made_under` (a `fingerprint`) may
        be shown to this caller. One of two things must hold:

        - their scope is that same one: the same hash, which covers the built-in indexes;
        - they could have read everything the output may hold: they are not limited
          (`_open`), and they read whole every built-in index that the account it was
          made as could read. `*` reaches no built-in index, so a caller with `*` and
          without `audit:read` does not read what an administrator made, whatever index
          it was made from.

        A name that does not say which built-in indexes its account could read stands
        for all of them. That is `open` or a hash with nothing behind it, which is every
        name kept before names said this, and no name at all. Such output is for the
        caller with that same hash, and for a caller who is not limited and reads all
        three built-in indexes whole: who holds `audit:read`, `usage:read` and
        `alerts:read`. Nothing is rewritten in what is kept: a name cannot say afterwards
        what it did not say when it was written."""
        if self.scope is None:
            return True                 # the server itself
        built_in = self._built_in()
        if built_in is None:
            return False
        scope, said, names = made_under.partition("+") if isinstance(made_under, str) \
            else ("", "", "")
        mine = self.fingerprint()
        if scope and scope != OPEN and mine and scope == mine.partition("+")[0]:
            return True
        if not self.unrestricted:
            return False
        if scope and said:
            needed = names.split(",") if names else []
        else:
            from trailgrep.auth.permissions import SYSTEM_INDEX_PERMISSIONS
            needed = list(SYSTEM_INDEX_PERMISSIONS)
        return all(built_in.get(name) is True for name in needed)

    # -- per index ----------------------------------------------------------------------

    def _scope_of(self, index: str) -> Any:
        """The caller's scope for an index as a stored record names it. A built-in index
        is asked about under the name a permission grants it by (`_audit` for `audit`):
        under the engine's name an index pattern would match it, and no pattern reaches
        a built-in index."""
        return self.scope.for_index(built_in_index(index) or index)

    def _for(self, index: str) -> Optional[_Entry]:
        """The caller's entry for an index, or None when they may not read it or its
        restriction filter cannot be applied. For a built-in index the permission of
        that index decides (`_scope_of`), and for `_detections` the caller must also
        be one who is not limited: a detection carries text and sample events of any
        index, which is why a search of `_detections` is refused to anyone else."""
        if index in self._entries:
            return self._entries[index]
        entry = None  # type: Optional[_Entry]
        try:
            scope = self._scope_of(index)
            if scope.allowed and (self.unrestricted or built_in_index(index) != _DETECTIONS):
                entry = _Entry(scope, *self._compiled(scope.restriction_filter))
        except Exception:  # noqa: BLE001 - whatever went wrong, the index is not shown
            entry = None
        self._entries[index] = entry
        return entry

    def _compiled(self, text: Optional[str]) -> Any:
        """`(the filter as a test of one event, the fields it reads, the filter as it
        was parsed)` for a restriction filter; `(None, None, None)` for no filter. The
        fields are None when the filter reads any field of an event: it holds a bare
        word or a field glob."""
        if not text:
            return None, None, None
        from trailgrep.query import ast, compile_predicate
        from trailgrep.query.provenance import referenced_fields, walk
        parse = self._parse
        if parse is None:
            from trailgrep.query import parse as parse_query
            parse = parse_query
        parsed = parse(text)
        if parsed.stages or parsed.indexes or getattr(parsed, "lets", ()):
            raise ValueError("a restriction filter is a filter, not a whole query")
        if isinstance(parsed.filter, ast.MatchAll):
            return None, None, None
        reads = [str(name).replace("`", "") for name in referenced_fields(parsed.filter)]
        if any("*" in name for name in reads) or any(
                isinstance(node, ast.Term) and node.field is None
                for node in walk(parsed.filter)):
            reads = None                    # type: ignore[assignment]
        return compile_predicate(parsed.filter), reads, parsed.filter

    def reads(self, index: str) -> bool:
        """True when the caller may read this index at all. A built-in index is read
        with its permission, by nobody through an index pattern."""
        if self.scope is None:
            return True
        if self.unrestricted and built_in_index(index) is None:
            return True
        return self._for(index) is not None

    def every_event(self, index: str, whole: bool = False) -> bool:
        """True when the caller sees every event of this index: they may read it and
        their roles put no restriction filter on it. With `whole`, every field of every
        event as well: no masked field either.

        A figure of an index as a whole (how many events it holds, how large it is,
        from when to when, how many events a filter matches) counts the events a
        restriction filter hides, so it is for a caller this is true for, and for
        nobody else. A scope that cannot be read gives False."""
        if self.unrestricted:
            return True
        try:
            scope = self.scope.for_index(index)
            return bool(scope.allowed) and not scope.restriction_filters \
                and not (whole and scope.mask_sets)
        except Exception:  # noqa: BLE001 - a scope that cannot be read sees a part
            return False

    def reads_whole(self, names: Any) -> bool:
        """True when the caller reads whole every index of `names`, as a rule names them
        (`trailgrep.detect.alerting.named_indexes`): every event of each, with every field.

        What the server keeps of a rule's own evaluation (the text of its last failure,
        what a first-seen rule remembers, what a catch-up found) is made from every
        event the rule read, as the system. It is for a caller this is true for. A
        built-in index is read whole with its permission and no filter and no masks
        (`_detections` by a caller who is not limited besides). `*`, and any other
        pattern, stands for indexes nobody can list here: only a caller who is not
        limited reads them all. No names at all, or a scope that cannot be read, gives
        False."""
        if self.scope is None:
            return True
        try:
            names = [name for name in names or ()]
        except TypeError:
            return False
        if not names:
            return False
        for name in names:
            if not isinstance(name, str) or not name:
                return False
            built_in = built_in_index(name)
            if built_in is not None:
                if not self._reads_whole(name) or (built_in == _DETECTIONS
                                                   and not self.unrestricted):
                    return False
            elif self.unrestricted:
                continue
            elif "*" in name or "?" in name or not self.every_event(name, whole=True):
                return False
        return True

    # -- events -------------------------------------------------------------------------

    def event(self, index: Optional[str], event: Dict[str, Any]) -> Optional[Dict[str, Any]]:
        """An event kept on a record (a sample, a piece of evidence) as the caller may see
        it: None when its index is unknown or unreadable or the caller's filter hides it,
        else the event without the masked fields. An event of a built-in index is
        for a caller who holds the permission of that index."""
        if self.scope is None:
            return event
        if not isinstance(index, str) or not index:
            index = event.get("_index") if isinstance(event, dict) else None
        if self.unrestricted and built_in_index(index) is None:
            return event
        if not isinstance(index, str) or not index:
            return None
        entry = self._for(index)
        if entry is None or (entry.passes is not None and not _passes(entry, event)):
            return None
        return related.strip(derived.mask_event(entry.scope, event),
                             related.hidden(entry.scope))

    # -- alerts -------------------------------------------------------------------------

    def alert(self, alert: Optional[Dict[str, Any]]) -> Optional[Dict[str, Any]]:
        """A stored alert as the caller may see it, or None. The result is a copy when
        anything was removed; `redacted` then lists what."""
        if alert is None or self.as_stored:
            return alert
        origin = alert.get("provenance")
        origin = origin if isinstance(origin, dict) else {}
        samples = [sample for sample in alert.get("samples") or [] if isinstance(sample, dict)]
        indexes = {str(name) for name in origin.get("indexes") or [] if isinstance(name, str)}
        indexes.update(sample["_index"] for sample in samples
                       if isinstance(sample.get("_index"), str))
        if self.unrestricted and all(self._reads_whole(name) for name in indexes):
            # Every ordinary index is theirs to read whole, and so is each built-in
            # one the alert names: the alert as it is stored. `*` among the names
            # stands for every ordinary index; a rule reads a built-in index only by
            # naming it, and then the alert names it too.
            return alert
        if not indexes:
            return None
        entries = [self._for(index) for index in sorted(indexes)]
        if any(entry is None for entry in entries):
            return None
        filtered = any(entry.passes is not None for entry in entries)
        if filtered and not samples:
            return None
        # A mask and a filter are rules about the stored event. `made` says whether the
        # samples are stored events, and if not, what the rule's query did to them.
        made = _samples_made(alert, origin)
        if filtered and made is _UNKNOWN:
            return None
        # The count and the text of an alert are made from every event of its group,
        # also from those it did not keep. A filter hides rows, so it has to hold for
        # each of them, not for the kept ones alone.
        if filtered and not all(entry.covers(alert.get("group"), origin.get("events"))
                                for entry in entries):
            return None
        # `_index` on a sample says which index's filter and masks are its own, when the
        # query did not write it (`eval _index = "lab"`). Else every index the alert
        # names judges every sample, and the alert has to name its indexes itself.
        placed = made is None or (made is not _UNKNOWN and not any(
            _same_place("_index", name) for name in made[0]))
        if not placed and not any(isinstance(name, str) and name
                                  for name in origin.get("indexes") or []):
            return None
        shown = []
        for sample in samples:
            own = sample.get("_index")
            mine = [self._for(own)] if placed and isinstance(own, str) else entries
            for entry in mine:
                if entry.passes is None:
                    continue
                if made is _UNKNOWN or (made is not None and not entry.judges(made[0])):
                    return None         # the query changed a field the filter reads
                if not _passes(entry, sample):
                    return None
            if made is _UNKNOWN:
                if any(entry.scope.mask_sets for entry in mine):
                    continue            # what it holds cannot be said: not shown
            elif made is not None:
                for entry in mine:
                    if entry.scope.mask_sets:
                        sample = _made_sample(entry, sample, made[0], made[1])
            else:
                for entry in mine:
                    sample = related.strip(derived.mask_event(entry.scope, sample),
                                           related.hidden(entry.scope))
            shown.append(sample)
        out = dict(alert)
        redacted = []  # type: List[str]
        if shown != samples:
            out["samples"] = shown
            redacted.append("sample_events")
        if any(entry.scope.mask_sets for entry in entries):
            # Only a stored event says that a field holds a plain value: one the query
            # wrote there says nothing about what the field held.
            self._withhold(alert, origin, entries, out, redacted, shown,
                           samples if made is None else [])
        if redacted:
            out["redacted"] = redacted
        return out

    @staticmethod
    def _withhold(alert: Dict[str, Any], origin: Dict[str, Any], entries: List[_Entry],
                  out: Dict[str, Any], redacted: List[str],
                  shown: List[Dict[str, Any]], samples: List[Dict[str, Any]]) -> None:
        """Remove the text of an alert that was made from fields the caller's roles mask.

        A field is hidden when it is masked itself. A masked field may also lie below it
        (`requestParameters` when `requestParameters.password` is masked, or any object
        when the mask is a glob such as `**.token`): then text made from the field is
        withheld too, unless the stored samples show that the field holds a plain value,
        which has nothing below it.

        `shown` is the alert's sample events as the caller sees them. Text made from a
        normalised field (`ecs.*`) needs it: such a value may be a copy of a masked field
        (`trailgrep.server.derived`), and the alert does not keep the events it came from.
        So a group value or a summary field made from one normalised field is shown only
        when a sample the caller sees carries that very value in that field; any other
        text made from a normalised field (the title, the runbook link, a list of values)
        is withheld."""
        def hidden(fields: Any, value: Any = _UNKNOWN) -> bool:
            if not isinstance(fields, list):
                return True                 # made from we do not know what
            names = [str(field) for field in fields]
            for name in names:
                plain = _plain_in(samples, name)
                for entry in entries:
                    if not entry.scope.mask_sets:
                        continue
                    if entry.scope.is_masked(name) or (not plain and entry.touches(name)):
                        return True
            if not any(derived.names_normalised(name) for name in names):
                return False
            if value is _UNKNOWN or len(names) != 1:
                return True
            return not _carried(shown, names[0], value)

        group = alert.get("group") or {}
        sources = origin.get("group") if isinstance(origin.get("group"), dict) else {}
        kept = {name: value for name, value in group.items()
                if not hidden(sources.get(name), value)}
        if len(kept) != len(group):
            out["group"] = kept
            redacted.append("group")
        title = alert.get("title")
        if title and title != alert.get("rule_name") and hidden(origin.get("title")):
            out["title"] = alert.get("rule_name")
            redacted.append("title")
        fields = [item for item in alert.get("fields") or []]
        made = origin.get("fields")
        if fields:
            if isinstance(made, list) and len(made) == len(fields):
                kept_fields = [item for item, uses in zip(fields, made)
                               if not hidden(uses, item.get("value") if isinstance(item, dict)
                                             else _UNKNOWN)]
            else:
                kept_fields = []
            if len(kept_fields) != len(fields):
                out["fields"] = kept_fields
                redacted.append("fields")
        if alert.get("runbook") and hidden(origin.get("runbook")):
            out["runbook"] = None
            redacted.append("runbook_url")

    def alert_in_full(self, store: Any, alert_id: Any) -> bool:
        """True when the caller may see the stored alert `alert_id` with nothing withheld.
        An alert that no longer exists has nothing to hide."""
        if self.as_stored:
            return True
        found = store.find("alerts", alert_id) if isinstance(alert_id, str) else None
        if found is None:
            return True
        shown = self.alert(dict(found.body, id=found.id))
        return shown is not None and not shown.get("redacted")

    def case(self, store: Any, record: Any) -> bool:
        """True when the caller may see this case (a store record of kind `cases`).

        A case keeps copies of things made from events: its linked alerts and its pinned
        events. A caller with a limited scope sees the case only when they may see every
        one of those in full (`_pinned` for an event); notes and tasks are written by
        people, and the permission `cases:read` is what grants them.

        A caller who is not limited sees every ordinary index whole, so for them only
        what came from a built-in index is in question: a linked alert that names one
        (`alert`), and a pinned event that says it is of one, wherever it says so."""
        if self.as_stored:
            return True
        body = getattr(record, "body", None) or {}
        for alert_id in body.get("alerts") or []:
            if not self.alert_in_full(store, alert_id):
                return False
        for pin in body.get("pins") or []:
            event = pin.get("event") if isinstance(pin, dict) else None
            if not isinstance(event, dict):
                continue
            if self.unrestricted and all(self._reads_whole(name)
                                         for name in _pin_indexes(pin, event)):
                continue
            if not self._pinned(pin, event):
                return False
        return True

    def read_from(self, index: Any) -> Optional[Dict[str, Any]]:
        """What is written beside a copy of an event that the server itself read from
        `index` as this caller (`stored` on a pinned event): the index, whether the copy
        is the whole stored event (the caller's roles mask nothing there) and the mark
        of the caller's scope for that index. None when the caller may not read it."""
        if not isinstance(index, str) or not index:
            return None
        if self.scope is None:          # the system principal: nothing is hidden from it
            return {"index": index, "whole": True, "scope": OPEN}
        try:
            scope = self._scope_of(index)
            if not scope.allowed:
                return None
            return {"index": index, "whole": not scope.mask_sets, "scope": scope_mark(scope)}
        except Exception:  # noqa: BLE001 - a scope that cannot be read has read nothing
            return None

    def _pinned(self, pin: Dict[str, Any], event: Dict[str, Any]) -> bool:
        """True when the caller may see the pinned event `event` in full.

        A mask is a path in the stored event and a filter reads its fields, so the copy
        is judged only when the server read it from an index itself and wrote down which
        (`stored`, from `read_from`). A copy that was sent in may be a row that a query
        changed (`rename userIdentity as actor`, `eval team = "a"`), and it may name an
        index it did not come from: nothing can be said about it, and the case is not
        shown. A copy read by someone whose role masks fields lacks those fields, so a
        filter cannot be asked of it: a caller with a filter sees it only when their
        scope for that index is the one it was read under, where the stored event
        passed that same filter."""
        read = pin.get("stored")
        if not isinstance(read, dict):
            return False
        try:
            index = read.get("index")
            entry = self._for(index) if isinstance(index, str) and index else None
            if entry is None:
                return False
            if read.get("whole") is True:
                return self.event(index, event) == event
            if entry.passes is not None and read.get("scope") != scope_mark(entry.scope):
                return False
            return related.strip(derived.mask_event(entry.scope, event),
                                 related.hidden(entry.scope)) == event
        except Exception:  # noqa: BLE001 - a pin that cannot be judged is not shown
            return False

    def alerts(self, alerts: Iterable[Dict[str, Any]]) -> List[Dict[str, Any]]:
        """The alerts of `alerts` the caller may see, each as they may see it."""
        if self.as_stored:
            return list(alerts)
        out = []
        for alert in alerts:
            shown = self.alert(alert)
            if shown is not None:
                out.append(shown)
        return out


def _pin_indexes(pin: Dict[str, Any], event: Dict[str, Any]) -> List[str]:
    """Every index a pinned event says it is of: where the server read it (`stored`),
    what the event itself carries and what whoever pinned it said (`origin`)."""
    found = []
    for holder, key in ((pin.get("stored"), "index"), (event, "_index"),
                        (pin.get("origin"), "index")):
        name = holder.get(key) if isinstance(holder, dict) else None
        if isinstance(name, str) and name and name not in found:
            found.append(name)
    return found


def _passes(entry: _Entry, event: Dict[str, Any]) -> bool:
    try:
        return bool(entry.passes(event))
    except Exception:  # noqa: BLE001 - an event the filter cannot judge is not shown
        return False


class _Nothing(object):
    """The scope of a caller about whom nothing is known: no index is readable."""

    def for_index(self, index: str) -> Any:
        return _Closed()


class _Closed(object):
    allowed = False
    restriction_filters = ()  # type: tuple
    mask_sets = ()  # type: tuple
    restriction_filter = None
