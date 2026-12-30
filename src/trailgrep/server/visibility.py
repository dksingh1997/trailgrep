"""What a caller may see of records made from events: alerts and what hangs off them.

Alerts are kept in the control store, not in an index, so the data scope that `App.query`
applies to a search does not reach them by itself. This module is that reach. A role's
data scope has three parts, and each has one rule here:

- **Indexes.** An alert is shown only when the caller may read every index its events
  came from. An alert that does not say where its events came from is not shown to a
  caller whose scope is limited.
- **Restriction filter.** An alert is shown only when every sample event it keeps passes
  the filter of the caller's roles for the index it came from. An alert with no sample
  event cannot be checked, and is not shown to a caller with a filter.
- **Masked fields.** Masked fields are removed from the sample events, together with the
  normalised (`ecs.*`) values that were computed from them (`trailgrep.server.derived`). Text
  the rule made from events (the title, the summary fields, the group values, the runbook
  link) is shown only when none of the fields it was made from is masked; a withheld
  title is replaced by the rule's name. Text made from a normalised field is shown only
  when a sample event the caller sees carries that very value. `redacted` on the result
  lists what was withheld. Masks hide values: they do not hide that an alert exists.

A caller whose roles read every index with no filter and no masks sees alerts as stored.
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

__all__ = ["Visibility", "REDACTED_NOTE", "OPEN"]

#: The fingerprint of a caller whose data scope is not limited.
OPEN = "open"

_UNKNOWN = object()
REDACTED_NOTE = ("Some details of this alert are hidden because your role hides fields the "
                 "rule uses.")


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


class _Entry(object):
    """The caller's scope for one index: the scope object and the compiled filter."""

    __slots__ = ("scope", "passes")

    def __init__(self, scope: Any, passes: Optional[Callable[[Dict[str, Any]], bool]]):
        self.scope = scope
        self.passes = passes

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
        are is limited."""
        try:
            whole = [grant for grant in scope.grants
                     if any(isinstance(pattern, str) and pattern and not pattern.strip("*")
                            for pattern in grant.indexes)]
            return (any(not grant.restriction_filter for grant in whole)
                    and any(not grant.masked_fields for grant in whole))
        except Exception:  # noqa: BLE001 - a scope that cannot be read is limited
            return False

    def fingerprint(self) -> Optional[str]:
        """A name for what this caller's data scope lets through: `"open"` for a caller
        who is not limited, else a hash of the scope's rules (indexes, filters, masks,
        without role names), or None when the scope cannot be read. Output made under one
        scope is shown to a limited caller only when their fingerprint is the same."""
        if self.unrestricted:
            return OPEN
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
        return "scope:" + hashlib.sha256(text.encode("utf-8")).hexdigest()

    def may_read_output(self, made_under: Any) -> bool:
        """True when output made under the scope named `made_under` (a `fingerprint`) may
        be shown to this caller: they are not limited, or their scope is that same one."""
        if self.unrestricted:
            return True
        mine = self.fingerprint()
        return bool(mine) and mine != OPEN and isinstance(made_under, str) and made_under == mine

    # -- per index ----------------------------------------------------------------------

    def _for(self, index: str) -> Optional[_Entry]:
        """The caller's entry for an index, or None when they may not read it or its
        restriction filter cannot be applied."""
        if index in self._entries:
            return self._entries[index]
        entry = None  # type: Optional[_Entry]
        try:
            scope = self.scope.for_index(index)
            if scope.allowed:
                entry = _Entry(scope, self._compiled(scope.restriction_filter))
        except Exception:  # noqa: BLE001 - whatever went wrong, the index is not shown
            entry = None
        self._entries[index] = entry
        return entry

    def _compiled(self, text: Optional[str]) -> Optional[Callable[[Dict[str, Any]], bool]]:
        if not text:
            return None
        from trailgrep.query import ast, compile_predicate
        parse = self._parse
        if parse is None:
            from trailgrep.query import parse as parse_query
            parse = parse_query
        parsed = parse(text)
        if parsed.stages or parsed.indexes or getattr(parsed, "lets", ()):
            raise ValueError("a restriction filter is a filter, not a whole query")
        if isinstance(parsed.filter, ast.MatchAll):
            return None
        return compile_predicate(parsed.filter)

    def reads(self, index: str) -> bool:
        """True when the caller may read this index at all."""
        return self.unrestricted or self._for(index) is not None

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

    # -- events -------------------------------------------------------------------------

    def event(self, index: Optional[str], event: Dict[str, Any]) -> Optional[Dict[str, Any]]:
        """An event kept on a record (a sample, a piece of evidence) as the caller may see
        it: None when its index is unknown or unreadable or the caller's filter hides it,
        else the event without the masked fields."""
        if self.unrestricted:
            return event
        if not isinstance(index, str) or not index:
            index = event.get("_index") if isinstance(event, dict) else None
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
        if alert is None or self.unrestricted:
            return alert
        origin = alert.get("provenance")
        origin = origin if isinstance(origin, dict) else {}
        samples = [sample for sample in alert.get("samples") or [] if isinstance(sample, dict)]
        indexes = {str(name) for name in origin.get("indexes") or [] if isinstance(name, str)}
        indexes.update(sample["_index"] for sample in samples
                       if isinstance(sample.get("_index"), str))
        if not indexes:
            return None
        entries = [self._for(index) for index in sorted(indexes)]
        if any(entry is None for entry in entries):
            return None
        filtered = any(entry.passes is not None for entry in entries)
        if filtered and not samples:
            return None
        shown = []
        for sample in samples:
            own = sample.get("_index")
            mine = [self._for(own)] if isinstance(own, str) else entries
            for entry in mine:
                if entry.passes is not None and not _passes(entry, sample):
                    return None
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
            self._withhold(alert, origin, entries, out, redacted, shown, samples)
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
        if self.unrestricted:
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
        one of those in full; notes and tasks are written by people, and the permission
        `cases:read` is what grants them."""
        if self.unrestricted:
            return True
        body = getattr(record, "body", None) or {}
        for alert_id in body.get("alerts") or []:
            if not self.alert_in_full(store, alert_id):
                return False
        for pin in body.get("pins") or []:
            event = pin.get("event") if isinstance(pin, dict) else None
            if isinstance(event, dict):
                origin = pin.get("origin") if isinstance(pin.get("origin"), dict) else {}
                if self.event(origin.get("index"), event) != event:
                    return False
        return True

    def alerts(self, alerts: Iterable[Dict[str, Any]]) -> List[Dict[str, Any]]:
        """The alerts of `alerts` the caller may see, each as they may see it."""
        if self.unrestricted:
            return list(alerts)
        out = []
        for alert in alerts:
            shown = self.alert(alert)
            if shown is not None:
                out.append(shown)
        return out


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
