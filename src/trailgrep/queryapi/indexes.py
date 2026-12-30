"""Index management: list, create, read, change retention, delete.

An index as the API shows it:

    {"name", "builtin", "profile", "retention_days", "retention_engine_days",
     "retention_applied", "retention_applied_at", "legal_hold", "description",
     "events", "size_bytes", "earliest_at", "latest_at", "sources", "created_at"}

`retention_days` is what was asked for here (null: keep for ever). The engine is what
removes events, so `retention_engine_days` is what the engine holds now (null: it keeps
everything, or it cannot say), `retention_applied` whether the two agree (false while a
change has not reached the engine and while a legal hold suspends the period; null for an
index whose period was never set here) and `retention_applied_at` when the engine last
took a change.
`legal_hold` is `{"on", "reason", "reference", "by", "at", "until"}`. The logic of both
is in `trailgrep.lifecycle`.

Where each part comes from:

- The list of indexes, and whether one exists: the engine.
- `profile`: `engine.index_caps(name)`. The engine is the only record of it (event-model.md
  section 7); an engine without profiles has `full`.
- `events`, `size_bytes` and the time span (`earliest_at`, `latest_at`):
  `engine.describe(name)` when the engine has it (Quickwit, the built-in engine).
  Otherwise they are counted
  with two queries as the caller, `size_bytes` is null, and `earliest_at` is null when
  the index is too large to read to its start. All four are null when they cannot be read.
  The engine's figures are for the whole index, so a caller whose roles put a
  restriction filter on the index is never given them: such a caller gets the counted
  ones, whatever the engine.
- `sources`: the source types (`_type`) of its events, most frequent first, from one
  `top` query as the caller, kept for five minutes for each data scope. Empty when it
  cannot be read.
- `retention_days`, `legal_hold`, `description`: the store kind `indexes`, keyed by name.

Built-in indexes (`_audit`, `_usage`, `_detections`) are listed under those names for
callers whose permissions let them read them. They cannot be created or deleted here.

Checks made here, after the route's permission: the index must be inside the caller's
data scope for every call; `delete` also refuses an index under legal hold; a retention
period shorter than the one in force removes events, so `update` wants `confirm` with the
name of the index beside it.
"""

import inspect
import re
import threading
from typing import Any, Dict, Iterable, List, Optional, Tuple

from ..core.timeutil import TimeError, from_epoch
from ..engine import INDEX_NAME, INDEX_PREFIX, PROFILES, EngineError, one_view
from ..query import QueryError
from .errors import bad_request, conflict, forbidden, not_found
from .fields import FieldCatalogue, field_hidden, scope_key
from .timerange import rfc3339

__all__ = ["IndexManager", "BUILTIN", "NEW_INDEX_PROFILE", "public_name", "readable_indexes",
           "searched_indexes", "shared_caps"]

#: The profile of an index the product creates when nobody chose one: the smallest that
#: still answers every query with the same result. The list price is the same for every
#: profile (docs/spec/pricing.md). An index made earlier keeps its own profile.
NEW_INDEX_PROFILE = "lean"

KIND = "indexes"
#: Query name -> the names the engine may know the index by (server.md section 5).
BUILTIN = {"_audit": ("audit", INDEX_PREFIX + "audit"), "_usage": ("usage", INDEX_PREFIX + "usage"),
           "_detections": ("detections", INDEX_PREFIX + "detections")}
_ENGINE_TO_PUBLIC = dict((engine, public) for public, names in BUILTIN.items() for engine in names)
MAX_RETENTION_DAYS = 36500
MAX_SOURCES = 20
SOURCES_SECONDS = 300.0
SOURCES_SCAN = 10000   # events read when the engine cannot count source types itself
_PATCHABLE = ("retention_days", "description", "confirm")
#: What a record says about a legal hold. Only `lifecycle.holds` changes these.
_HOLD_FIELDS = ("legal_hold", "hold", "last_hold")
RETENTION_SECONDS = 30.0   # how long what the engine holds is remembered between reads
_NO_STATS = {"events": None, "size_bytes": None, "earliest_at": None, "latest_at": None}


def public_name(engine_name: str) -> str:
    """The name an index goes by in queries and in the data scope."""
    return _ENGINE_TO_PUBLIC.get(engine_name, engine_name)


def readable_indexes(app: Any, request: Any) -> List[str]:
    """The ordinary indexes the caller may search, by name. Built-in indexes are left
    out: a query reads those only when it names one."""
    names = []
    for engine_name in app.engine.list_indexes():
        name = public_name(engine_name)
        if name not in BUILTIN and request.access.allowed("query:run", name):
            names.append(name)
    return sorted(names)


def searched_indexes(app: Any, request: Any, patterns: Iterable[Any]) -> List[Tuple[str, str]]:
    """`(name, engine name)` of every index a query with these `_index` names and patterns
    would search: the ones they name or match, else every ordinary index, inside the
    caller's data scope. A built-in index (`_audit` ...) is searched only when it is
    named outright. One call to the engine for its list of indexes; no event is read."""
    patterns = [name for name in patterns or () if isinstance(name, str)]
    access = getattr(request, "access", None)
    found = []
    for engine_name in app.engine.list_indexes():
        name = public_name(engine_name)
        if not patterns:
            hit = name not in BUILTIN
        else:
            hit = name in patterns or (name not in BUILTIN and any(
                "*" in pattern and re.match(".*".join(
                    re.escape(part) for part in pattern.split("*")) + r"\Z", name)
                for pattern in patterns))
        if hit and (access is None or access.allowed("query:run", name)):
            found.append((name, engine_name))
    return found


def shared_caps(app: Any, searched: List[Tuple[str, str]]) -> Any:
    """The capabilities every one of the indexes searched has (`trailgrep.engine.IndexCaps`),
    or None when there are none or the engine has no profiles (then every index is
    `full`)."""
    from ..engine import weakest_caps
    lookup = getattr(app.engine, "index_caps", None)
    if not callable(lookup) or not searched:
        return None
    return weakest_caps(lookup(engine_name) for _, engine_name in searched)


def _unreadable(err: Exception) -> bool:
    """True for a failure that means "this cannot be read" (a query the engine refused,
    an index outside the scope), as opposed to a fault."""
    return isinstance(err, (QueryError, EngineError)) \
        or getattr(err, "status", None) in (400, 403, 404)


def _accepts(function: Any, parameter: str) -> bool:
    """True when `function` takes the keyword `parameter` (by name or through `**`)."""
    try:
        parameters = inspect.signature(function).parameters
    except (TypeError, ValueError):
        return False
    return parameter in parameters or any(
        item.kind is inspect.Parameter.VAR_KEYWORD for item in parameters.values())


def _retention(body: Dict[str, Any]) -> Optional[int]:
    days = body.get("retention_days")
    if days is None:
        return None
    if isinstance(days, bool) or not isinstance(days, int) or not 1 <= days <= MAX_RETENTION_DAYS:
        raise bad_request("`retention_days` must be a whole number from 1 to %d, or null to "
                          "keep events for ever." % MAX_RETENTION_DAYS, "retention_days")
    return days


class IndexManager(object):
    def __init__(self, app: Any, catalogue: Optional[FieldCatalogue] = None):
        self.app = app
        self.catalogue = catalogue
        self._lock = threading.Lock()
        self._sources = {}  # type: Dict[Tuple[str, str], Tuple[float, List[str]]]
        self._held = {}  # type: Dict[str, Tuple[float, bool, Optional[int]]]

    # -- reading -----------------------------------------------------------------

    def _engine_name(self, name: str) -> Optional[str]:
        """The engine's name for `name` (a query name or an engine name), if it exists."""
        names = self.app.engine.list_indexes()
        for candidate in (name,) + BUILTIN.get(name, ()):
            if candidate in names:
                return candidate
        return None

    @staticmethod
    def _in_scope(request: Any, public: str) -> bool:
        scope = getattr(request.access, "scope", None)
        return scope is None or bool(scope.allows(public))

    def _require(self, request: Any, name: str, write: bool = False) -> str:
        """The engine name of an index the caller may see. Raises 403 before 404, so an
        index outside the scope looks the same whether or not it exists. The route has
        checked the permission; a write also needs the index inside the data scope."""
        public = public_name(name)
        inside = self._in_scope(request, public) if write \
            else request.access.allowed("indexes:read", public)
        if not inside:
            raise forbidden("The index %s is outside your data scope." % public, index=public)
        engine_name = self._engine_name(name)
        if engine_name is None:
            raise not_found("index")
        return engine_name

    def list(self, request: Any) -> Dict[str, Any]:
        """Every index the caller may read, by name. Not paged: indexes are few."""
        items = []
        with one_view(self.app.engine):     # one look at each index, not one per column
            for engine_name in self.app.engine.list_indexes():
                if request.access.allowed("indexes:read", public_name(engine_name)):
                    items.append(self.describe(request, engine_name))
        items.sort(key=lambda item: (item["builtin"], item["name"]))
        return {"items": items, "total": len(items), "next": None}

    def get(self, request: Any, name: str) -> Dict[str, Any]:
        with one_view(self.app.engine):
            return self.describe(request, self._require(request, name))

    def describe(self, request: Any, engine_name: str) -> Dict[str, Any]:
        engine = self.app.engine
        public = public_name(engine_name)
        record = self.app.store.find(KIND, engine_name)
        stored = record.body if record is not None else {}
        caps = getattr(engine, "index_caps", None)
        from .. import lifecycle
        from ..lifecycle import holds, retention
        known, held = self._engine_retention(engine_name)
        managed, _ = retention.target(stored)
        view = {"name": public, "builtin": public in BUILTIN,
                "profile": caps(engine_name).profile if callable(caps) else "full",
                "retention_days": stored.get("retention_days"),
                "retention_engine_days": held if known else None,
                # Is `retention_days` what the engine enforces now? False while a change
                # has not reached it and while a legal hold suspends the period; None
                # when no period was ever set here.
                "retention_applied": (held == stored.get("retention_days"))
                if known and managed else None,
                "retention_applied_at": stored.get("retention_applied_at"),
                "legal_hold": holds.view(stored),
                "description": stored.get("description"),
                "created_at": record.created_at if record is not None else None}
        if stored.get(retention.RESTORED):
            # The period a backup asked for and the restore did not apply, because the
            # engine kept events longer (`lifecycle.retention.keep_longer`).
            view["retention_restored"] = stored[retention.RESTORED]
        view.update(self._stats(request, engine_name, public))
        # The engine counts an event until it has applied its deletion: this many of
        # `events` are being removed and are in no query result any more. A count that
        # a query made (an engine that does not describe its indexes) has left them out
        # already, so none of that count is being removed.
        removing = 0
        if callable(getattr(engine, "describe", None)) and view["events"] \
                and self._sees_every_event(request, public):
            removing = min(lifecycle.pending_deletion_events(self.app).get(public, 0),
                           view["events"])
        view["pending_deletion_events"] = removing
        view["sources"] = self.sources(request, public) if view["events"] != 0 else []
        return view

    def _engine_retention(self, engine_name: str) -> Tuple[bool, Optional[int]]:
        """`(known, days)`: what the engine holds, read at most every
        `RETENTION_SECONDS` for each index."""
        from ..lifecycle import retention
        now = self.app.now()
        with self._lock:
            held = self._held.get(engine_name)
        if held is not None and held[0] > now:
            return held[1], held[2]
        known, days = retention.engine_days(self.app, engine_name)
        with self._lock:
            self._held[engine_name] = (now + RETENTION_SECONDS, known, days)
        return known, days

    def forget_retention(self, name: str) -> None:
        """Read the engine again the next time the index is shown."""
        with self._lock:
            for key in (name,) + BUILTIN.get(name, ()):
                self._held.pop(key, None)

    def engine_name(self, request: Any, name: str) -> Tuple[str, str]:
        """`(engine name, name in queries)` of an index the caller may change: 403
        outside the data scope, 404 when it does not exist."""
        return self._require(request, name, write=True), public_name(name)

    def _stats(self, request: Any, engine_name: str, public: str) -> Dict[str, Any]:
        """Event count, size and time span. They are null when they cannot be read, so
        one index the engine cannot describe does not take the whole list with it."""
        try:
            return self._read_stats(request, engine_name, public)
        except Exception as err:  # noqa: BLE001 - anything else is a fault and is raised
            if not _unreadable(err):
                raise
            self.app.log("index %s: its size and time span could not be read: %s: %s"
                         % (public, type(err).__name__, err))
            return dict(_NO_STATS)

    @staticmethod
    def _sees_every_event(request: Any, public: str) -> bool:
        """False for a caller whose roles put a restriction filter on the index: the
        engine's own figures count the events that filter hides, so such a caller gets
        figures counted by queries run as themselves."""
        from ..server.visibility import Visibility
        return Visibility.of(request).every_event(public)

    def _read_stats(self, request: Any, engine_name: str, public: str) -> Dict[str, Any]:
        describe = getattr(self.app.engine, "describe", None)
        if callable(describe) and self._sees_every_event(request, public):
            found = describe(engine_name) or {}
            return {"events": found.get("num_published_docs"),
                    "size_bytes": found.get("size_published_splits"),
                    "earliest_at": _moment(found.get("min_timestamp")),
                    "latest_at": _moment(found.get("max_timestamp"))}
        if not request.access.allowed("query:run", public):
            return dict(_NO_STATS)  # may list the index, may not read it: nothing to count
        source = getattr(request, "source", "api")
        newest = self.app.query(request, "_index=%s" % public, None, None, limit=1, source=source)
        events = newest.events or []
        stats = {"events": newest.meta.get("matched", len(events)), "size_bytes": None,
                 "earliest_at": None, "latest_at": events[0].get("_time") if events else None}
        if events:
            oldest = self.app.query(request, "_index=%s | sort _time | head 1" % public, None,
                                    None, limit=1, source=source)
            if oldest.events and not oldest.meta.get("partial"):
                stats["earliest_at"] = oldest.events[0].get("_time")
        return stats

    def sources(self, request: Any, public: str) -> List[str]:
        """The source types in the index, most frequent first (at most `MAX_SOURCES`).
        One `top` query as the caller, kept `SOURCES_SECONDS` for each data scope. Empty
        for a caller who may not search the index or whose role masks `_type`: no query
        is made that the server would only refuse and record."""
        access = request.access
        if not access.allowed("query:run", public) or field_hidden(access, "_type"):
            return []
        key = (public, scope_key(self.app, request))
        now = self.app.now()
        with self._lock:
            held = self._sources.get(key)
        if held is not None and held[0] > now:
            return list(held[1])
        try:
            result = self.app.query(request, "_index=%s | top %d _type" % (public, MAX_SOURCES),
                                    None, None, max_scan=SOURCES_SCAN,
                                    source=getattr(request, "source", "api"))
        except Exception as err:  # noqa: BLE001 - anything else is a fault and is raised
            if not _unreadable(err):
                raise
            self.app.log("index %s: its source types could not be read: %s: %s"
                         % (public, type(err).__name__, err))
            return []
        names = [row[0] for row in result.rows or [] if row and isinstance(row[0], str) and row[0]]
        with self._lock:
            for old in [k for k, entry in self._sources.items() if entry[0] <= now]:
                del self._sources[old]
            self._sources[key] = (now + SOURCES_SECONDS, names)
        return list(names)

    # -- changing ----------------------------------------------------------------

    def create(self, request: Any, body: Dict[str, Any]) -> Dict[str, Any]:
        engine = self.app.engine
        name = body.get("name")
        if not isinstance(name, str) or not INDEX_NAME.match(name):
            raise bad_request("`name` must start with a lower-case letter and use only "
                              "lower-case letters, digits and hyphens (at most 63 characters).",
                              "name")
        if name in _ENGINE_TO_PUBLIC or name in BUILTIN:
            raise conflict("%s is a built-in index and cannot be created." % name,
                           "builtin_index")
        profile = body.get("profile") or NEW_INDEX_PROFILE
        if profile not in PROFILES:
            raise bad_request("`profile` must be one of %s." % ", ".join(PROFILES), "profile")
        days = _retention(body)
        description = body.get("description")
        if description is not None and not isinstance(description, str):
            raise bad_request("`description` must be text.", "description")
        if not self._in_scope(request, name):
            raise forbidden("The index %s would be outside your data scope." % name, index=name)
        if engine.index_exists(name):
            raise conflict("An index named %s already exists." % name, "index_exists")
        options = {"retention_days": days, "exist_ok": False}  # type: Dict[str, Any]
        if _accepts(engine.create_index, "profile"):
            options["profile"] = profile
        elif profile != "full":
            raise bad_request("This search engine has no index profiles; create the index "
                              "with the profile full.", "profile", "unsupported_profile")
        from ..lifecycle import holds, retention
        # With the gate of the index (`lifecycle.holds`): a legal hold that is asked for
        # the moment the engine has the index waits until its record is written, so the
        # record is not written over the hold.
        with holds.gate(self.app, name):
            if engine.index_exists(name):       # made while this request waited
                raise conflict("An index named %s already exists." % name, "index_exists")
            left = self.app.store.find(KIND, name)
            if left is not None and left.body.get("legal_hold"):
                # The engine never holds the period of an index that is under hold,
                # not even for the moment until its record is written.
                options["retention_days"] = None
            engine.create_index(name, **options)
            # The period was chosen here, so from now on the record says what the engine
            # holds.
            stored = {"name": name, "retention_managed": True}  # type: Dict[str, Any]
            if days is not None:
                stored["retention_days"] = days
            if description:
                stored["description"] = description
            # A record left behind by an index that was removed elsewhere, in the engine
            # itself. Its legal hold stands: only a release ends a hold, so the index
            # made now is held as well and its period waits for the release.
            if left is not None:
                for kept in _HOLD_FIELDS:
                    if kept in left.body:
                        stored[kept] = left.body[kept]
            # One write of the record, so one event in the audit log (the store writes
            # `index.create` or `index.update` for it, with the body).
            if days is not None or stored.get("legal_hold"):
                retention.apply(self.app, name, actor=request.principal, body=stored,
                                base=left.body if left is not None else None)
            elif left is not None:
                self.app.store.update(KIND, name, stored, version=left.version,
                                      actor=request.principal)
            else:
                self.app.store.create(KIND, stored, actor=request.principal)
        _audited(request)
        self._invalidate(name)
        return self.describe(request, name)

    def update(self, request: Any, name: str, body: Dict[str, Any]) -> Dict[str, Any]:
        """Change `retention_days` (null keeps events for ever) or `description`.

        The new period is saved and pushed to the engine; the answer carries `applied`
        (the engine was read back and agrees) and `notes` when it is not. A shorter
        period removes events, so it needs `confirm` with the name of the index. Under a
        legal hold the period is saved and not applied.

        The retention of a built-in index cannot be changed here (409 `builtin_index`),
        as the index cannot be deleted: a period removes its events too."""
        from ..lifecycle import retention
        unknown = sorted(set(body) - set(_PATCHABLE))
        if unknown:
            raise bad_request("Only retention_days and description can be changed; an index "
                              "keeps its name and its profile for life. Remove: %s."
                              % ", ".join(unknown), unknown[0])
        if not set(body) - {"confirm"}:
            raise bad_request("Send `retention_days` or `description`.")
        engine_name = self._require(request, name, write=True)
        public = public_name(engine_name)
        if "retention_days" in body and public in BUILTIN:
            # The built-in indexes are the record of what happened here. A period for
            # one of them removes that record as surely as a deletion, a little later,
            # and this request needs no more than the right to change settings.
            raise conflict(
                "%s is a built-in index, and its retention cannot be changed through the "
                "API: a shorter period would remove the record it keeps. How long the "
                "built-in indexes keep events is the `sysindex` setting, which applies "
                "when an index is created." % public, "builtin_index")
        if "description" in body and body["description"] is not None \
                and not isinstance(body["description"], str):
            raise bad_request("`description` must be text.", "description")
        notes = []  # type: List[str]
        before = None  # type: Optional[int]
        changed = "retention_days" in body
        days = _retention(body) if changed else None
        applied = None
        from ..lifecycle import holds
        # With the gate of the index (`lifecycle.holds`), and the record read with it
        # held: a legal hold that is placed or released at the same moment is waited
        # for and then seen. What is written back is this change on top of the record
        # as it is then, so it neither removes a hold nor puts one back.
        with holds.gate(self.app, engine_name):
            if self._engine_name(engine_name) is None:
                raise not_found("index")        # deleted while this request waited
            record = self.app.store.find(KIND, engine_name)
            stored = dict(record.body) if record is not None else {"name": engine_name}
            if changed:
                known, held = retention.engine_days(self.app, engine_name)
                managed, _ = retention.target(stored)
                # What removes events today: the engine's period when it can be read,
                # else the one saved here.
                before = held if known and not stored.get("legal_hold") \
                    else stored.get("retention_days") if managed else None
                if days is not None and (before is None or days < before) \
                        and body.get("confirm") != public:
                    raise bad_request(
                        "A retention period of %d days is shorter than the one in force "
                        "(%s), so the search engine will remove every event older than "
                        "that. This cannot be undone. Send `confirm` with the name of the "
                        "index (%s) to go ahead."
                        % (days, "%d days" % before if before else "keep for ever", public),
                        "confirm", "confirm_required")
                if days is None:
                    stored.pop("retention_days", None)
                else:
                    stored["retention_days"] = days
                stored["retention_managed"] = True
                # Someone has decided the period since the restore that left this.
                stored.pop(retention.RESTORED, None)
            if "description" in body:
                if body["description"]:
                    stored["description"] = body["description"]
                else:
                    stored.pop("description", None)
            # The audit record of this request is the one the store writes for the
            # change of the record: `index.update` with `changed`, `before` and `after`.
            # So the record is written once. An index the server has stored nothing
            # about yet gets its record first (`index.create`, once in its life).
            if record is None:
                record = self.app.store.create(KIND, {"name": engine_name},
                                               actor=request.principal)
            if changed:
                held_now = bool(stored.get("legal_hold"))
                found = retention.apply(
                    self.app, engine_name, actor=request.principal, body=stored,
                    base=record.body,
                    detail=lambda result: {"retention_in_force": before,
                                           "legal_hold": held_now,
                                           "applied": result["applied"] and not held_now})
                applied = found["applied"] and not held_now
                if stored.get("legal_hold"):
                    notes.append(retention.HELD)
                elif found["note"]:
                    notes.append(found["note"])
                self.forget_retention(engine_name)
            else:
                self.app.store.mutate(KIND, engine_name, _describe(body["description"]),
                                      actor=request.principal)
        _audited(request)
        view = self.describe(request, engine_name)
        if changed:
            view["applied"] = applied
        if notes:
            view["notes"] = notes
        return view

    def delete(self, request: Any, name: str) -> Dict[str, Any]:
        """Remove the index and every event in it. This cannot be undone."""
        public = public_name(name)
        if public in BUILTIN:
            raise conflict("%s is a built-in index and cannot be deleted." % public,
                           "builtin_index")
        engine_name = self._require(request, name, write=True)
        from ..lifecycle import holds
        # With the gate of the index (`lifecycle.holds`), from the look at the hold to
        # the removal of the record: a legal hold cannot be written in between. One
        # that is asked for meanwhile waits and finds no index; one that was being
        # written is waited for here and then refuses this deletion.
        with holds.gate(self.app, engine_name):
            record = self.app.store.find(KIND, engine_name)
            # The hold as the store has it or as the index itself carries it: a store
            # that was restored from a backup may not know a hold placed since.
            holds.require_none(holds.held(self.app, engine_name), public,
                               "it cannot be deleted")
            try:
                self.app.engine.delete_index(engine_name, missing_ok=False)
            except EngineError as err:
                if err.status == 404:
                    raise not_found("index")
                raise
            if record is not None:
                self.app.store.delete(KIND, engine_name, actor=request.principal)
                _audited(request)       # the store wrote `index.delete` with the record
            else:
                self.app.audit(request, "index.delete", target=public)
        self._invalidate(public)
        return {"deleted": True, "name": public}

    def _invalidate(self, name: str) -> None:
        """Forget what is cached about an index that was created or removed."""
        if self.catalogue is not None:
            self.catalogue.invalidate(name)
        with self._lock:
            for key in [k for k in self._sources if k[0] == name]:
                del self._sources[key]
            self._held.pop(name, None)


def _describe(description: Any) -> Any:
    """For `Store.mutate`: set or remove the description of an index record, and leave
    every other field as the store has it at that moment."""
    def change(stored: Dict[str, Any]) -> None:
        if description:
            stored["description"] = description
        else:
            stored.pop("description", None)
    return change


def _audited(request: Any) -> None:
    """The store wrote the audit event of this request with the change itself, so the
    server writes no second one for the route."""
    try:
        request.audited = True
    except AttributeError:      # a principal, not a request
        pass


def _moment(value: Any) -> Optional[str]:
    """An engine timestamp (epoch seconds, or finer) as RFC 3339; None stays None."""
    if isinstance(value, bool) or not isinstance(value, (int, float)):
        return None
    try:
        return rfc3339(from_epoch(value).timestamp())
    except TimeError:
        return None
