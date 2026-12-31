"""Delete the events of an index that match a filter.

    POST /v1/indexes/{name}/deletions  {"query", "start", "end", "reason", "dry_run", "confirm"}

The engine removes events late: a delete task is applied to a split only once the split
is mature, 48 hours by default. So a deletion here has two halves.

1. **Hidden at once.** The deletion is stored as `pending` with an exclusion: its filter
   and its time range, in the query language. `exclusions` hands the pending exclusions
   of an index to whoever runs queries, and they are AND-NOT-ed into every query until
   the engine has caught up.
2. **Removed later.** `tick` reads the splits of the index. When every split has had the
   task (`delete_opstamp` at or past the task's opstamp), it counts what the task's query
   still matches. Nothing left: the deletion is `applied` and the exclusion is dropped.
   Something left (events that were not in a split yet when the task was made, or that
   arrived late): a further task is queued and the exclusion stays.

A deletion must remove exactly what its preview counted. Three things make that so:

- the filter must be one the engine answers exactly (`compile_engine_filter(...).exact`);
  a filter that needs a row check is refused;
- the engine query is rewritten in the engine's own query language, which is what a
  delete task takes, with the time range of the deletion inside it: the engine uses the
  time range of a delete task itself only to pick splits (`querytext.bounded`). Both
  forms are counted on the engine, the filter within the time range and the delete
  query over all time, alone and together. The three counts must be equal, which holds
  only when both match the same events;
- the caller must see the whole index: a role that hides rows or fields of it is refused
  before anything is counted, for the preview as for the deletion, and a caller who
  still sees a smaller count than the system is refused as well.

What happens when the engine fails. The events are never shown again on a guess:

- **The engine turns the request down** before it does anything: it answers with one of
  `REFUSALS` for the request itself. The deletion is `failed`, nothing is hidden and
  nothing was deleted.
- **The engine does not confirm the request**: it does not answer, its answer is lost,
  or it fails while it is at work. Some of the events may be gone and some not. The
  deletion stays `pending` and hidden, with `attempts` and a `note`. `tick` counts what
  is left: none on a complete count, and the deletion is `applied`; else the request is
  sent again, which is safe on every engine. After `MAX_ATTEMPTS` requests in a row
  that the engine did not confirm, the deletion is `stuck`: it stays hidden, the
  health page shows it for a person to look at, and the request is sent again only
  once every `RETRY_SECONDS`.
- **A check fails** in `tick` (the engine does not answer, or answers in part): nothing
  is changed and the log says so. A deletion becomes `applied` on two things only: the
  engine, asked for the index by name, says it does not exist; or a complete count of
  the matching events is exactly zero.

A legal hold stops a deletion where it stands. The request looks at the hold when it
comes in, and whatever sends a delete request looks again at that moment, with the
gate of the index held (`_send`, `holds.gate`): the request of a deletion that was on
its way when the hold was written, the next round of a pending one, and the request
the engine did not confirm. Under a hold none of them is sent. The gate holds between
the processes that share a data directory, so a hold placed in an API process keeps
back the requests of the worker too. The deletion stays
`pending` and says why,
its events stay hidden and stay in the index, and it goes on when the hold is released.
A count that finds nothing left still ends it: that removes nothing. What a hold cannot
do is take back a delete task an engine already has and applies late; `holds.place`
says so in its answer (`waiting`).

A deletion follows the name of its index. While it is pending, matching events inside
its time range are hidden and removed in an index that was deleted and made again
under the same name too, as events that arrive late are. What the engine reported
about the index that is gone (the opstamp) is not carried over to the new one. Once a
deletion is `applied` it is over: events that are ingested again later are new events.

Stored in the setting `lifecycle.deletions`: `{"items": [deletion, ...]}`, newest first.

The list is one stored value, and several server processes can share the data directory
it is in: the one that takes the requests and the one that checks the deletions in the
background, or two that take requests. So no change is made to a copy of the list. A
change (`_edit`) reads the list and writes it inside one transaction of the store,
which lets one writer work at a time among all those processes: a deletion another
process added a moment ago is in the list that is written, and a deletion another
process ended stays ended. What is decided on an older copy (`tick` reads the list
once and then asks the engine about each deletion) is written to a deletion, and sent
to the engine for it, only while the stored list still has it as pending.

A deletion goes on without its request from the moment it is stored, so a check can
send its delete request while the request that made it is still on its way: waiting
for the gate of the index, say. A check says so on the deletion (`taken_over`) in the
change of the store that finds it still pending, with the gate held and right before
the delete request leaves. A request that gives up ends its deletion as `failed`,
with a note that no delete request was sent, in one change of the store as well, and
only a deletion that is still pending and that no check took over (`_give_up`). So one
of the two is first. Either the request ends the deletion, and the check finds it
ended and sends nothing; or the check took it over, and the request does not end it:
it writes the audit event and answers with the deletion as it stands.

The audit event `events.delete` says who asked for a deletion, what it covers and why.
The request writes it when the engine has the delete request. A deletion owes that
event from the moment it is stored (`audit_owed`), because from then on it goes on
without its request: a request that is cut short after that, or that cannot write the
audit log at that moment, still leaves a deletion that hides and removes events. `tick`
writes the event such a deletion owes, from what the deletion keeps about who asked
(`asked_by`), with `recovered` in its detail. The event and the note that it is written
are one transaction of the store, so it is written once, whoever writes it. A deletion
that failed before anything was hidden or sent owes nothing: its request is answered
with the error.

A deletion that was pending in a backup is not sent again by a restore of that backup.
The restored list is as old as the backup: such a deletion may have been `applied`
since, and then the events that match it now came in afterwards and are new events. Its
delete request, sent again, would remove them. So `trailgrep restore` says on every
pending deletion of the list it puts back that it waits (`wait_after_restore`, the key
`restored` with the time of the restore and the backup), in the store it restores and
before the server starts. A deletion that waits sends nothing: no check takes it over
(`_take`). Its events stay hidden, as they were, because showing them would be a guess
too. A check still ends it on what removes nothing: the index is gone, or a complete
count finds no matching event; else it says what the deletion would remove now
(`would_remove`). It goes on when an administrator asks for it again, with the id of
the deletion in `again` and the count of that moment in `confirm`, or ends without a
delete request with `again` and `keep` (`_again`); both are audited.

A check cannot see whether the request of a deletion is still at work: it may run in
another process on the same data directory. An event it wrote for a request that was
only on its way would say `recovered` for a deletion nothing went wrong with, and
would lack the address and the session of the request. So a check leaves the event to
the request for `AUDIT_WAIT_SECONDS` from the moment the deletion was asked for
(`asked_epoch`), which is longer than a request takes, and writes it after that.
"""

import contextlib
import dataclasses
import os
import threading
import time
from typing import Any, Callable, Dict, Iterable, Iterator, List, Optional, Set, Tuple

from ..engine import EngineError
from ..engine.contract import exact_total
from ..query import QueryError, ast
from ..queryapi.errors import QueryApiError, bad_request, conflict, forbidden, not_found
from ..queryapi.timerange import resolve_range, rfc3339
from ..store.records import actor_dict, new_id
from . import holds
from .querytext import TIME_STYLES, Untranslatable, bounded, to_text

__all__ = ["Deletions", "SETTING", "FIELDS", "pending_counts", "waiting",
           "wait_after_restore", "RESTORED",
           "AUDIT_WAIT_VARIABLE", "DEFAULT_AUDIT_WAIT_SECONDS", "AUDIT_WAIT_SECONDS"]

SETTING = "lifecycle.deletions"
FIELDS = ("query", "start", "end", "reason", "dry_run", "confirm", "again", "keep")
SAMPLE = 5
MAX_REASON = 500
MAX_QUERY = 4000
MAX_PENDING = 20        # pending deletions of one index: each is a clause of every query
MAX_KEPT = 200          # finished deletions kept in the list
MAX_ROUNDS = 20         # delete tasks one deletion may queue before it is left for a person
MAX_ATTEMPTS = 5        # delete requests in a row the engine may leave unconfirmed, likewise
RETRY_SECONDS = 3600.0  # after that many: how long until the request is sent once more
#: What the engine answers when it turns a delete request down before it does anything:
#: it cannot read the request, will not take it from this caller, or has no such index.
#: Any other failure (no answer, a timeout, 409, 429, 5xx, an error of this process) may
#: have come after some of the events were removed.
REFUSALS = (400, 401, 403, 404, 405)
CACHE_SECONDS = 5.0     # how long the list is kept in memory between reads of the store
HARMLESS_SECONDS = 60.0
COPY_EVENTS = 10000     # events whose ids are looked for in alerts and cases
COPY_RECORDS = 5000     # records read of each kind
COPY_KINDS = ("alerts", "detections", "cases")
#: How the note of a pending deletion begins while a legal hold keeps its requests back.
HELD = "The index is under legal hold"
#: What a check leaves on a pending deletion right before it sends a delete request for
#: it: from then on the deletion is not its request's to end as one that sent nothing.
#: It stays on the deletion, also when the check was stopped before the request left:
#: the next check sends it.
TAKEN = "taken_over"
#: On a pending deletion that was in the list a restore put back: `{"at", "backup"}`.
#: It waits for an administrator and sends nothing (see the module text).
RESTORED = "restored"
WAITS = ("This deletion was pending in the backup the server was restored from%s. It may "
         "have been applied since, and then what matches it now are new events, so its "
         "delete request is not sent again by itself.%s The matching events stay hidden "
         "from queries. To send it, POST /v1/indexes/%s/deletions with `again` (the id of "
         "this deletion) and `confirm` (the count of a `dry_run` with `again`); to end it "
         "and show the events again, send `again` and `keep`: true.")
_UNRESOLVED = (ast.Subquery, ast.InSet, ast.TableVar, ast.Var, ast.ToScalar)
_SHAPE = ("Write a filter of field=value terms, words or quoted phrases, joined with and, "
          "or and not, for example user.email=\"alice@example.com\".")


#: How long a check leaves the audit event of a deletion to the request that asked for
#: it, counted from the moment the deletion was asked for. The default is the longest a
#: request takes from there with the settings as they come, and a minute: three writes
#: of the store that wait up to 10 seconds each for another writer, the wait for the
#: gate of the index (30 seconds, `holds.GATE_WAIT_SECONDS`) and the answer of the
#: engine (60 seconds). Nothing but the word `recovered` depends on it: the event is
#: written once whoever writes it, so a request that takes longer finds it written.
AUDIT_WAIT_VARIABLE = "TRAILGREP_DELETION_AUDIT_WAIT_SECONDS"
DEFAULT_AUDIT_WAIT_SECONDS = 180.0
AUDIT_WAIT_MOST = 86400.0


def _audit_wait_seconds() -> float:
    """`TRAILGREP_DELETION_AUDIT_WAIT_SECONDS`, read once when the program starts: from
    0 (the next check writes the event) to a day; the default when it is not set or is
    no number."""
    text = os.environ.get(AUDIT_WAIT_VARIABLE, "").strip()
    try:
        found = float(text) if text else DEFAULT_AUDIT_WAIT_SECONDS
    except ValueError:
        found = DEFAULT_AUDIT_WAIT_SECONDS
    if found != found:
        found = DEFAULT_AUDIT_WAIT_SECONDS
    return max(0.0, min(found, AUDIT_WAIT_MOST))


AUDIT_WAIT_SECONDS = _audit_wait_seconds()  # type: float

#: What a deletion keeps of the actor who asked for it, for an audit event that is
#: written late. The address and the session of the request are left out: the late event
#: is not written from there.
ASKER_KEYS = ("id", "type", "name", "user_id", "key_id", "via", "key_created_by")


class _Held(Exception):
    """A delete request was not sent: the index is under legal hold. `body` is the
    record of the index."""

    def __init__(self, body: Dict[str, Any]):
        Exception.__init__(self, "the index is under legal hold")
        self.body = body


class _Over(Exception):
    """A delete request was not sent: the deletion is no longer pending."""


class _Unasked(Exception):
    """A delete request was not sent: the deletion could not be looked at in the store
    right before it. The engine was not asked."""

    def __init__(self, err: BaseException):
        Exception.__init__(self, "the deletion could not be read and noted in the store, "
                                 "so no delete request was sent: %s: %s"
                                 % (type(err).__name__, err))


class _NotWritten(Exception):
    """The audit log did not take an event."""


class _Asker(object):
    """Who asked for a deletion, as the deletion keeps it: the actor of an audit event
    that is written after the request is gone."""

    def __init__(self, actor: Dict[str, Any]):
        self.actor = dict(actor)

    def audit_actor(self) -> Dict[str, Any]:
        return dict(self.actor)


def _lost(app: Any) -> Optional[int]:
    """How many audit events the server could not write so far, where it counts them.
    The server's `audit` does not raise for an event it lost: it logs it and counts
    it."""
    state = getattr(app, "audit_state", None)
    failed = state.get("failed") if isinstance(state, dict) else None
    return failed if isinstance(failed, int) and not isinstance(failed, bool) else None


def _mark_audited(request: Any) -> None:
    """Tell whoever serves `request` that its audit event is taken care of: it is
    written, or it is owed and `tick` writes it. Otherwise the route's own event would
    be written as a second one."""
    try:
        if hasattr(request, "principal"):
            request.audited = True
    except Exception:  # noqa: BLE001 - at worst the request leaves a second event
        pass


def _detail(item: Dict[str, Any]) -> Dict[str, Any]:
    """What the audit event `events.delete` says about a deletion."""
    copies = item.get("copies") if isinstance(item.get("copies"), dict) else {}
    return {"deletion_id": item.get("id"), "query": item.get("query"),
            "start": item.get("start"), "end": item.get("end"), "count": item.get("count"),
            "reason": item.get("reason"), "opstamp": item.get("opstamp"),
            "copies": {kind: copies.get(kind) for kind in COPY_KINDS}}


def _system() -> Any:
    from ..auth import Principal
    return Principal.system()


def _whole_index(request: Any, public: str) -> None:
    """Refuse a caller whose data scope hides a part of the index: rows (a restriction
    filter) or fields (a mask). It is asked before anything is counted, and the answer
    is the same whatever the filter of the deletion matches. A count made first, as the
    system, would tell such a caller how many of the events they may not see match a
    filter they wrote, and a refusal only where the two counts differ would still tell
    them that such events exist."""
    from ..server.visibility import Visibility
    if not Visibility.of(request).every_event(public, whole=True):
        raise forbidden("Your role shows you only a part of the index %s (a restriction "
                        "filter or masked fields), so you cannot delete events from it or "
                        "preview a deletion. Ask someone whose role reads the whole index."
                        % public, index=public)


def _left_to_its_request(item: Dict[str, Any], now: float) -> bool:
    """True while the request that asked for the deletion may still be at work and
    write the audit event itself: the deletion was asked for less than
    `AUDIT_WAIT_SECONDS` ago. A deletion that does not say when it was asked for (an
    older version stored it) and one that was asked for after `now` (the clock was
    set back) are not waited for: how long that would be is not known."""
    asked = item.get("asked_epoch")
    if isinstance(asked, bool) or not isinstance(asked, (int, float)):
        return False
    return 0 <= now - asked < AUDIT_WAIT_SECONDS


def _refused(err: BaseException) -> bool:
    """True when the engine turned a delete request down before it did anything (see
    `REFUSALS`). False leaves open whether some of the events were removed."""
    return isinstance(err, EngineError) and err.status in REFUSALS


def _whole(found: Any) -> int:
    """A count the engine gave, when it is one: a whole number from 0 up. Anything else
    is an `EngineError`, so that a deletion is never ended on an answer that is no
    count."""
    if isinstance(found, bool) or not isinstance(found, int) or found < 0:
        raise EngineError("the engine did not say how many matching events are left: %r"
                          % (found,))
    return found


def _uid_of(engine: Any, name: str) -> Optional[str]:
    """The identity of this creation of the index (`index_uid`, which an engine may
    have), or None when the engine cannot tell."""
    tell = getattr(engine, "index_uid", None)
    if not callable(tell):
        return None
    try:
        found = tell(name)
    except Exception:  # noqa: BLE001 - then it cannot tell
        return None
    return found if isinstance(found, str) and found else None


def _unconfirmed(err: BaseException, attempts: int) -> str:
    """The note of a deletion whose delete request the engine did not confirm."""
    what = "%s: %s" % (type(err).__name__, err)
    if attempts >= MAX_ATTEMPTS:
        return ("The search engine did not confirm the delete request %d times in a row "
                "(last: %s). Some of the matching events may still be in the index. They "
                "stay hidden. Look at the search engine: the server sends the request again "
                "once an hour, and ends the deletion when a count finds none of them left."
                % (attempts, what))
    return ("The search engine did not confirm the delete request (%s), so some of the "
            "matching events may be gone and some not. They stay hidden. The server "
            "counts what is left and sends the request again." % what)


def pending_counts(app: Any) -> Dict[str, int]:
    """Index name -> how many events its pending deletions cover: the sum of the counts
    of the requests. The engine still counts these events (in `GET /v1/indexes`) until it
    has applied the deletion; queries leave them out already. Reads the stored list, at
    most every `CACHE_SECONDS` once the lifecycle service runs."""
    service = (getattr(app, "services", None) or {}).get("lifecycle")
    deletions = getattr(service, "deletions", None)
    if deletions is not None:
        items = deletions.items()
    else:
        read = getattr(getattr(app, "store", None), "get_setting", None)
        value = read(SETTING, None) if callable(read) else None
        items = value.get("items") or [] if isinstance(value, dict) else []
    counts = {}  # type: Dict[str, int]
    for item in items:
        if isinstance(item, dict) and item.get("state") == "pending":
            name = str(item.get("index"))
            number = item.get("count")
            if isinstance(number, int) and not isinstance(number, bool) and number > 0:
                counts[name] = counts.get(name, 0) + number
    return counts


def waiting(app: Any, engine_name: str, public: str) -> Tuple[int, int]:
    """`(pending deletions of the index, those of them whose delete task the engine has
    taken and not applied to every split)`, from the stored list as it is now. For the
    answer of a hold: it keeps back every further request, and cannot take back a task
    an engine that applies late already has. An engine that cannot say counts as one
    that may still remove."""
    value = app.store.get_setting(SETTING, None)
    found = value.get("items") if isinstance(value, dict) else None
    pending = [item for item in found or []
               if isinstance(item, dict) and item.get("state") == "pending"
               and item.get("index") == public]
    sent = [item for item in pending if item.get("opstamp") is not None]
    if not sent:
        return len(pending), 0
    try:
        marks = [split["delete_opstamp"] for split in app.engine.splits(engine_name)]
    except Exception:  # noqa: BLE001 - then it is not known that the tasks are done
        return len(pending), len(sent)
    behind = [item for item in sent
              if any(not isinstance(mark, int) or isinstance(mark, bool)
                     or not isinstance(item["opstamp"], int) or mark < item["opstamp"]
                     for mark in marks)]
    return len(pending), len(behind)


def _waits(item: Dict[str, Any], left: Optional[int] = None) -> str:
    """The note of a deletion that waits since a restore; `left`: what it would
    remove now, when that was counted."""
    since = item.get(RESTORED) if isinstance(item.get(RESTORED), dict) else {}
    return WAITS % (" (%s)" % since["at"] if since.get("at") else "",
                    "" if left is None else " It would remove %d event%s that %s in the "
                    "index now." % (left, "" if left == 1 else "s",
                                    "is" if left == 1 else "are"),
                    item.get("index"))


def wait_after_restore(store: Any, restore: Dict[str, Any]) -> int:
    """For `trailgrep restore`, on the store it puts back and before that store gets
    its place: say on every pending deletion of the list that it waits (see the module
    text). `restore` is the note of the restore (`trailgrep.server.restored`). Returns
    how many wait. The caller's transaction of the store keeps it or undoes it."""
    value = store.get_setting(SETTING, None)
    found = value.get("items") if isinstance(value, dict) else None
    items = [dict(item) for item in found or [] if isinstance(item, dict)]
    marked = 0
    for item in items:
        if item.get("state") != "pending":
            continue
        item[RESTORED] = {"at": restore.get("restored_at"), "backup": restore.get("backup")}
        item.pop(TAKEN, None)
        item.update(note=_waits(item), stuck=False)
        marked += 1
    if marked:
        store.set_setting(SETTING, {"items": items})
    return marked


def _view(item: Dict[str, Any]) -> Dict[str, Any]:
    shown = dict(item)
    for private in ("exclusion", "start_epoch", "end_epoch", "engine_index", "index_uid",
                    "attempt_epoch", "audit_owed", "asked_by", "asked_epoch", TAKEN):
        shown.pop(private, None)
    return shown


class Deletions(object):
    def __init__(self, app: Any):
        self.app = app
        self._lock = threading.RLock()
        self._held = None  # type: Optional[Tuple[float, List[Dict[str, Any]]]]
        self._harmless = {}  # type: Dict[Tuple[str, Tuple[str, ...]], Tuple[float, bool]]
        self._nodes = {}  # type: Dict[str, Any]
        #: Ids of the deletions whose request is at work in this process.
        self._making = set()  # type: Set[str]

    # -- the stored list ---------------------------------------------------------

    def _read(self) -> List[Dict[str, Any]]:
        """The list as the store holds it at this moment."""
        value = self.app.store.get_setting(SETTING, None)
        found = value.get("items") if isinstance(value, dict) else None
        return [dict(item) for item in found or [] if isinstance(item, dict)]

    def items(self, fresh: bool = False) -> List[Dict[str, Any]]:
        with self._lock:
            held = self._held
            if held is not None and not fresh and held[0] > time.monotonic():
                return held[1]
            items = self._read()
            self._held = (time.monotonic() + CACHE_SECONDS, items)
            return items

    def _writing(self) -> Any:
        """One change of the stored list: a transaction of the store. The store lets
        one writer work at a time, among the threads of this process and among the
        processes that share its file, so whoever is in here reads the list as the
        last writer left it and no other writer comes between that read and the
        write. A store that has no transactions (a stand-in) has one user."""
        begin = getattr(self.app.store, "transaction", None)
        return begin() if callable(begin) else contextlib.nullcontext()

    @contextlib.contextmanager
    def _changing(self) -> Iterator[None]:
        """One change of the stored list, and of what belongs to it (an audit event):
        the lock of this service, then the transaction of the store. Whatever leaves
        it with an error has changed nothing in the store, so the copy this process
        keeps is dropped as well: it may hold what was not stored."""
        with self._lock:
            try:
                with self._writing():
                    yield
            except BaseException:
                self._held = None
                raise

    def _edit(self, edit: Callable[[List[Dict[str, Any]]], Any], actor: Any = None) -> Any:
        """Change the stored list, and return what `edit` returns. `edit` gets the list
        as the store holds it now and changes it in place; what it raises leaves the
        list as it was.

        The list is read here, inside the transaction that writes it, and never taken
        from a copy this process read earlier: a copy lacks what another process on
        the same data directory wrote since, and writing it back would drop a deletion
        that process had just taken, with its events shown again."""
        with self._changing():
            items = self._read()
            before = [dict(item) for item in items]
            out = edit(items)
            pending = [item for item in items if item.get("state") == "pending"]
            done = [item for item in items if item.get("state") != "pending"][:MAX_KEPT]
            kept = sorted(pending + done, key=lambda item: str(item.get("created_at")),
                          reverse=True)
            if kept != before:
                self.app.store.set_setting(SETTING, {"items": kept}, actor=actor)
            self._held = (time.monotonic() + CACHE_SECONDS, kept)
            self._harmless.clear()
            return out

    def _change(self, deletion_id: str, changes: Dict[str, Any], actor: Any = None,
                pending: bool = False) -> bool:
        """Write `changes` to one deletion of the stored list. `pending`: only while it
        is still pending, which is what a step decided on an older copy of the list
        asks for. Returns whether a deletion was changed."""
        def edit(items: List[Dict[str, Any]]) -> bool:
            found = False
            for item in items:
                if item.get("id") == deletion_id \
                        and (not pending or item.get("state") == "pending"):
                    item.update(changes)
                    found = True
            return found
        return self._edit(edit, actor=actor)

    def list(self, public: str) -> Dict[str, Any]:
        """`GET /v1/indexes/{name}/deletions`: newest first. Not paged."""
        found = [_view(item) for item in self.items(fresh=True) if item.get("index") == public]
        return {"items": found, "next": None}

    def any_pending(self) -> bool:
        return any(item.get("state") == "pending" for item in self.items())

    # -- what queries must leave out -----------------------------------------------

    def exclusions(self, names: Iterable[str]) -> Dict[str, Tuple[str, ...]]:
        """Index name -> the filters of its pending deletions (query language text).
        An index without one is absent. Cheap: the list is held in memory."""
        wanted = set(names)
        found = {}  # type: Dict[str, List[str]]
        for item in self.items():
            if item.get("state") == "pending" and item.get("index") in wanted \
                    and item.get("exclusion"):
                texts = found.setdefault(item["index"], [])
                if item["exclusion"] not in texts:
                    texts.append(item["exclusion"])
        return dict((name, tuple(texts)) for name, texts in found.items())

    def node(self, text: str) -> Any:
        """The filter node of an exclusion text."""
        node = self._nodes.get(text)
        if node is None:
            from ..query import parse
            if len(self._nodes) > 500:
                self._nodes.clear()
            node = self._nodes[text] = parse(text).filter
        return node

    def groups(self, names: Iterable[str]) -> List[Tuple[List[str], List[str]]]:
        """Split the indexes a query reads into groups that can each be searched with one
        list of filters to AND-NOT: `[(index names, filters), ...]`.

        One group in the usual cases: no deletion is pending, every index has the same
        ones, or the filter of a deletion matches nothing in the indexes it was not made
        for (then it hides nothing there and may be applied to all of them). Several
        groups only when a pending filter also matches live events of another index."""
        names = list(names)
        pending = self.exclusions(names)
        if not pending or not names:
            return [(names, [])]
        holders = {}  # type: Dict[str, List[str]]
        for name in names:
            for text in pending.get(name, ()):
                holders.setdefault(text, []).append(name)
        shared, apart = [], {}  # type: Tuple[List[str], Dict[str, List[str]]]
        for text, have in holders.items():
            others = tuple(name for name in names if name not in have)
            if not others or self._matches_nothing(text, others):
                shared.append(text)
            else:
                apart[text] = have
        if not apart:
            return [(names, shared)]
        buckets = {}  # type: Dict[Tuple[str, ...], List[str]]
        for name in names:
            key = tuple(sorted(text for text, have in apart.items() if name in have))
            buckets.setdefault(key, []).append(name)
        return [(members, shared + list(key)) for key, members in sorted(buckets.items())]

    def _matches_nothing(self, text: str, others: Tuple[str, ...]) -> bool:
        """True when no event of `others` matches the exclusion `text`. One count on the
        engine, kept for a minute. False when it cannot be shown."""
        key = (text, others)
        now = time.monotonic()
        held = self._harmless.get(key)
        if held is not None and held[0] > now:
            return held[1]
        from ..query import compile_engine_filter
        from ..engine import weakest_caps
        engine = self.app.engine
        try:
            caps = None
            if callable(getattr(engine, "index_caps", None)):
                caps = weakest_caps(engine.index_caps(name) for name in others)
            compiled = compile_engine_filter(self.node(text), caps)
            found = engine.search(list(others), {"size": 0, "track_total_hits": True,
                                                 "query": compiled.es_query})
            nothing = exact_total(found) == 0   # a superset when the filter is not exact
        except (EngineError, QueryError):
            nothing = False
        self._harmless[key] = (now + HARMLESS_SECONDS, nothing)
        return nothing

    # -- reading the request -------------------------------------------------------

    def _filter(self, body: Dict[str, Any]) -> Tuple[Any, str, bool]:
        """`(parsed, text, everything)` for the `query` of a request."""
        from ..query import format_query, parse
        from ..query.provenance import walk
        text = body.get("query")
        if not isinstance(text, str) or not text.strip() or len(text) > MAX_QUERY:
            raise bad_request("`query` is required: the filter of the events to delete, at "
                              "most %d characters. %s" % (MAX_QUERY, _SHAPE), "query")
        parsed = parse(text)
        if parsed.stages or parsed.lets:
            raise bad_request("A deletion takes a filter only: remove everything from the "
                              "first | on. %s" % _SHAPE, "query", "unsupported_filter")
        if parsed.indexes:
            raise bad_request("The index is in the address of this request; remove _index "
                              "from the query.", "query", "unsupported_filter")
        if any(isinstance(node, _UNRESOLVED) for node in walk(parsed)):
            raise bad_request("A deletion cannot use a subquery, a lookup table or a "
                              "variable. %s" % _SHAPE, "query", "unsupported_filter")
        everything = isinstance(parsed.filter, ast.MatchAll)
        return parsed, format_query(parsed), everything

    def _plan(self, engine_name: str, parsed: Any, start: Optional[int], end: int
              ) -> Tuple[Dict[str, Any], str, int]:
        """`(engine query, the same in the engine's query language, events it matches)`.
        Raises 400 when the engine cannot answer the filter exactly or cannot be told it
        as a delete task, and 409 when the two forms do not match the same events."""
        from ..query import compile_engine_filter
        from ..query.provenance import referenced_fields
        engine = self.app.engine
        for needed in ("delete_matching", "splits", "count_delete_query"):
            if not callable(getattr(engine, needed, None)):
                raise bad_request("This search engine cannot delete events by a filter.",
                                  code="unsupported_engine")
        caps = engine.index_caps(engine_name) if callable(getattr(engine, "index_caps", None)) \
            else None
        kinds = None
        if callable(getattr(engine, "field_types", None)):
            fields = sorted(set(referenced_fields(parsed)))
            kinds = engine.field_types([engine_name], fields, start, end) if fields else {}
        compiled = compile_engine_filter(parsed.filter, caps, kinds)
        if not compiled.exact and compiled.long_fields and caps is not None:
            plain = compile_engine_filter(parsed.filter, caps._replace(long_paths=False), kinds)
            if plain.exact:
                long_values = engine.search(
                    [engine_name], {"size": 0, "track_total_hits": True,
                                    "query": {"terms": {"_long": list(compiled.long_fields)}}},
                    start, end)
                if exact_total(long_values) == 0:
                    compiled = plain
        if not compiled.exact:
            why = "; ".join(compiled.notes) or "part of it is checked after the engine"
            raise bad_request(
                "This filter cannot be used for a deletion: the search engine cannot answer "
                "it exactly on this index (%s), and a deletion must remove exactly the events "
                "its preview counted. %s" % (why, _SHAPE), "query", "inexact_filter")
        try:
            plain = to_text(compiled.es_query)
            texts = [bounded(plain, start, end, style=style) for style in TIME_STYLES]
        except Untranslatable as err:
            raise bad_request("This filter cannot be written as a delete task for the search "
                              "engine (%s). %s" % (err, _SHAPE), "query", "unsupported_filter")
        body = {"size": 0, "track_total_hits": True, "query": compiled.es_query}
        ours = exact_total(engine.search([engine_name], body, start, end))
        refused, differs = None, None
        # The time range can be written in more than one way and it is not known which
        # the engine reads: the first one all three counts agree on is the one to use.
        for text in texts:
            try:
                # Counted over all time: the delete query has to hold its own range.
                theirs = engine.count_delete_query(engine_name, text)
                common = engine.count_delete_query(engine_name, text, start, end,
                                                   within=compiled.es_query)
            except EngineError as err:
                if err.status != 400:
                    raise
                refused = refused or err
                continue
            if ours == theirs == common:
                return compiled.es_query, text, ours
            differs = differs or (theirs, common)
        if differs is not None:
            raise conflict(
                "Nothing was deleted: the filter matches %d events, the delete task the "
                "engine would run matches %d, and %d are the same events. They must be the "
                "same. Use a simpler filter, such as field=value."
                % (ours, differs[0], differs[1]),
                "filter_mismatch", filter_count=ours, engine_count=differs[0],
                common=differs[1])
        raise bad_request("The search engine did not accept the delete query for this "
                          "filter (%s), so nothing was deleted. %s" % (refused, _SHAPE),
                          "query", "unsupported_filter")

    def _visible(self, request: Any, public: str, parsed: Any, start: Optional[int], end: int
                 ) -> Tuple[int, List[Dict[str, Any]], Any]:
        """`(count, samples, scan)`: the matching events a query shows now, counted as the
        system and as the caller. Refuses a caller who sees fewer."""
        from ..query import format_query
        from .guard import wrap
        app = wrap(self.app)
        scan = dataclasses.replace(parsed, indexes=(public,))
        counting = format_query(scan) + " | stats count() as n"
        source = getattr(request, "source", "api")

        def verified(caller: Any, text: str, limit: int = 100) -> Any:
            # Retry only the read that was refused or timed out. Replaying the
            # enclosing request could submit a deletion twice.
            try:
                result = app.query(caller, text, start, end, limit=limit, source=source)
            except Exception as err:
                if getattr(err, "status", None) not in (429, 504):
                    raise
                time.sleep(1.0 if err.status == 429 else 0.1)
                result = app.query(caller, text, start, end, limit=limit, source=source)
            if any(result.meta.get(key) for key in ("partial", "unacknowledged", "approximate")):
                raise conflict("The matching events could not be counted in full, so nothing was "
                               "deleted. Narrow the time range with `start` and `end`.",
                               "count_unavailable")
            return result

        def visible_count(caller: Any) -> int:
            rows = verified(caller, counting).rows
            if (not isinstance(rows, (list, tuple)) or len(rows) != 1
                    or not isinstance(rows[0], (list, tuple)) or len(rows[0]) != 1):
                raise conflict("No exact count was returned. Nothing was deleted.",
                               "count_unavailable")
            return _whole(rows[0][0])

        count = visible_count(_system())
        mine = visible_count(request)
        if mine != count:
            # No figures: the two counts apart are the number of events hidden from the
            # caller that the filter matches. `_whole_index` has refused the callers
            # this can happen to; this stays as the second fence.
            raise forbidden("Your role does not show you every event this filter matches, so "
                            "you cannot delete them. A restriction filter or a data scope "
                            "hides the rest.", index=public)
        samples = []  # type: List[Dict[str, Any]]
        if count:
            samples = verified(request, format_query(scan), limit=SAMPLE).events or []
        return count, samples[:SAMPLE], scan

    def _copies(self, scan: Any, start: Optional[int], end: int, count: int) -> Dict[str, Any]:
        """Stored copies of the events: alerts and detections keep sample events, cases
        keep pinned events. They are counted, never removed."""
        from ..query import format_query
        from .guard import wrap
        store = self.app.store
        out = {"alerts": 0, "detections": 0, "cases": 0, "events_checked": 0,
               "complete": True}  # type: Dict[str, Any]
        try:
            if not count or not any(store.count(kind) for kind in COPY_KINDS):
                return out
            events = wrap(self.app).query(_system(), format_query(scan), start, end,
                                          limit=COPY_EVENTS).events or []
            ids = set(event["_id"] for event in events if isinstance(event.get("_id"), str))
            out["events_checked"] = len(ids)
            out["complete"] = len(ids) >= count
            if not ids:
                return out
            for kind in COPY_KINDS:
                cursor, read = None, 0
                while read < COPY_RECORDS:
                    page = store.list(kind, None, 500, cursor)
                    for record in page.items:
                        if _holds(record.body, ids):
                            out[kind] += 1
                    read += len(page.items)
                    cursor = page.next_cursor
                    if cursor is None:
                        break
                else:
                    out["complete"] = False
        except Exception as err:  # noqa: BLE001 - a courtesy count must not block a deletion
            out["complete"] = False
            self.app.log("lifecycle: copies of deleted events could not be counted: %s: %s"
                         % (type(err).__name__, err))
        return out

    # -- the request ------------------------------------------------------------------

    def request(self, request: Any, engine_name: str, public: str, body: Any,
                may_delete: bool) -> Dict[str, Any]:
        """Preview (`dry_run`) or make a deletion. `may_delete`: the caller holds the
        permission a real deletion needs."""
        if not isinstance(body, dict):
            raise bad_request("Send a JSON object with: %s." % ", ".join(FIELDS))
        unknown = sorted(set(body) - set(FIELDS))
        if unknown:
            raise bad_request("`%s` is not a field of this endpoint, so nothing was deleted. "
                              "It takes: %s." % (unknown[0], ", ".join(FIELDS)), unknown[0])
        dry = body.get("dry_run", False)
        if not isinstance(dry, bool):
            raise bad_request("`dry_run` must be true or false.", "dry_run")
        app = self.app
        if body.get("again") is not None or "keep" in body:
            return self._again(request, engine_name, public, body, dry, may_delete)
        # The hold as the store has it or as the index itself carries it.
        holds.require_none(holds.seen(app, engine_name), public,
                           "no event in it can be deleted")
        parsed, text, everything = self._filter(body)
        now = app.now()
        start, end = resolve_range(body.get("start"), body.get("end"), now)
        if end is None or end > now:
            end = int(now) + 1  # nothing newer than this request is covered
        if start is not None and start >= end:
            raise bad_request("`start` must be before `end`, and `end` cannot be in the "
                              "future.", "start")
        if everything and body.get("start") in (None, "") and body.get("end") in (None, ""):
            raise bad_request("This would delete every event of the index. Give a filter, or "
                              "`start` and `end` to delete a time range, or delete the index.",
                              "query")
        _whole_index(request, public)
        engine_query, engine_text, matched = self._plan(engine_name, parsed, start, end)
        count, samples, scan = self._visible(request, public, parsed, start, end)
        copies = self._copies(scan, start, end, count)
        preview = {"index": public, "query": text, "start": rfc3339(start), "end": rfc3339(end),
                   "count": count, "already_pending": max(matched - count, 0),
                   "samples": samples, "copies": copies, "engine_query": engine_text}
        if dry:
            return dict(preview, dry_run=True)
        reason = body.get("reason")
        if not isinstance(reason, str) or not reason.strip() or len(reason) > MAX_REASON:
            raise bad_request("`reason` is required: say in a sentence why these events are "
                              "deleted (at most %d characters). It goes to the audit log."
                              % MAX_REASON, "reason")
        if not may_delete:
            raise forbidden("Your role may preview a deletion (`dry_run`: true) but not make "
                            "one. It needs the permission events:delete.",
                            needs=["events:delete"])
        confirm = body.get("confirm")
        if isinstance(confirm, bool) or not isinstance(confirm, int) or confirm != count:
            raise conflict("`confirm` must be the number of events the deletion removes, "
                           "which is %d now. Run it with `dry_run`: true, look at the "
                           "samples, and send that count." % count, "confirm_mismatch",
                           count=count)
        if count == 0:
            raise conflict("No event matches, so there is nothing to delete.",
                           "nothing_to_delete")
        return self._create(request, engine_name, parsed, start, end, reason.strip(), preview)

    def _again(self, request: Any, engine_name: str, public: str, body: Dict[str, Any],
               dry: bool, may_delete: bool) -> Dict[str, Any]:
        """The answer of an administrator to a deletion that waits since a restore
        (see the module text): `again` is its id. With `dry_run`, what it would remove
        now. With `confirm` equal to that count it goes on: the next check sends its
        delete request. With `keep` it ends, no delete request is sent and its events
        are shown again. `reason` is required for both, for the audit log."""
        app = self.app
        again, keep = body.get("again"), body.get("keep", False)
        if not isinstance(again, str) or not again:
            raise bad_request("`again` must be the id of a deletion of this index that "
                              "waits since a restore; `keep` goes with it.", "again")
        if not isinstance(keep, bool):
            raise bad_request("`keep` must be true or false.", "keep")
        for name in ("query", "start", "end"):
            if body.get(name) not in (None, ""):
                raise bad_request("`again` names a deletion that exists, with its filter "
                                  "and its time range: leave out `%s`." % name, name)
        item = next((found for found in self.items(fresh=True)
                     if found.get("id") == again and found.get("index") == public), None)
        if item is None:
            raise not_found("deletion")
        if item.get("state") != "pending" or not item.get(RESTORED):
            raise conflict("The deletion %s does not wait for an answer: it is %s, and no "
                           "restore holds it back. Nothing was changed."
                           % (again, item.get("state")), "not_waiting", deletion_id=again)
        _whole_index(request, public)
        name = item.get("engine_index") or engine_name
        left = _whole(app.engine.count_delete_query(
            name, item["engine_query"], item.get("start_epoch"), item.get("end_epoch")))
        since = item[RESTORED] if isinstance(item[RESTORED], dict) else {}
        preview = {"index": public, "deletion_id": again, "query": item.get("query"),
                   "start": item.get("start"), "end": item.get("end"), "count": left,
                   "waiting_since": since.get("at"), "backup": since.get("backup")}
        if dry:
            return dict(preview, dry_run=True)
        reason = body.get("reason")
        if not isinstance(reason, str) or not reason.strip() or len(reason) > MAX_REASON:
            raise bad_request("`reason` is required: say in a sentence why this deletion "
                              "is sent again or ended (at most %d characters). It goes to "
                              "the audit log." % MAX_REASON, "reason")
        if not may_delete:
            raise forbidden("Your role may look at a deletion that waits (`dry_run`: true) "
                            "but not answer it. It needs the permission events:delete.",
                            needs=["events:delete"])
        now = app.now()
        actor = actor_dict(request.principal)
        said = {"by": str(actor.get("name") or actor.get("id")), "at": rfc3339(now),
                "reason": reason.strip(), "restored_at": since.get("at")}
        if keep:
            changes = {"state": "failed", "exclusion": None, "audit_owed": False,
                       "stuck": False, "would_remove": None, "kept": said,
                       "note": "Ended by %s on %s without a delete request: it was pending "
                               "in the backup the server was restored from, and was not "
                               "sent again. The events that match are shown again."
                               % (said["by"], said["at"])}  # type: Dict[str, Any]
            action = "events.delete_kept"
        else:
            holds.require_none(holds.held(app, name), public,
                               "no event in it can be deleted")
            confirm = body.get("confirm")
            if isinstance(confirm, bool) or not isinstance(confirm, int) or confirm != left:
                raise conflict("`confirm` must be the number of events the deletion removes "
                               "now, which is %d. Run it with `again` and `dry_run`: true, "
                               "and send that count." % left, "confirm_mismatch", count=left)
            changes = {RESTORED: None, "note": None, "would_remove": None, "stuck": False,
                       "attempts": 0, "again": said}
            action = "events.delete_again"

        def edit(items: List[Dict[str, Any]]) -> Optional[Dict[str, Any]]:
            for found in items:
                if found.get("id") == again and found.get("state") == "pending" \
                        and found.get(RESTORED):
                    found.update(changes)
                    return dict(found)
            return None

        # One transaction of the store for the change and its audit event.
        with self._changing():
            stored = self._edit(edit, actor=request.principal)
            if stored is None:
                raise conflict("The deletion %s was answered or ended at the same moment. "
                               "Nothing was changed by this request." % again,
                               "not_waiting", deletion_id=again)
            app.audit(request, action, target=public,
                      detail={"deletion_id": again, "query": item.get("query"),
                              "start": item.get("start"), "end": item.get("end"),
                              "count": left, "reason": said["reason"],
                              "restored_at": since.get("at"), "backup": since.get("backup")})
        _mark_audited(request)
        return dict(_view(stored), dry_run=False)

    def _create(self, request: Any, engine_name: str, parsed: Any, start: Optional[int],
                end: int, reason: str, preview: Dict[str, Any]) -> Dict[str, Any]:
        from ..query import format_query
        app = self.app
        public = preview["index"]
        now = app.now()
        bounds = [] if isinstance(parsed.filter, ast.MatchAll) else \
            list(parsed.filter.children) if isinstance(parsed.filter, ast.And) \
            else [parsed.filter]
        if start is not None:
            bounds.append(ast.Term("_time", ">=", ast.Value(rfc3339(start), True)))
        bounds.append(ast.Term("_time", "<", ast.Value(rfc3339(end), True)))
        exclusion = format_query(ast.Query(
            bounds[0] if len(bounds) == 1 else ast.And(tuple(bounds)), (), ()))
        actor = actor_dict(request.principal)
        item = {"id": new_id("del", now), "index": public, "engine_index": engine_name,
                "query": preview["query"], "start": preview["start"], "end": preview["end"],
                "start_epoch": start, "end_epoch": end, "reason": reason,
                "count": preview["count"], "state": "pending", "opstamp": None,
                "rounds": 0, "engine_query": preview["engine_query"], "exclusion": exclusion,
                "copies": preview["copies"], "created_at": rfc3339(now),
                "created_by": str(actor.get("name") or actor.get("id")),
                "applied_at": None, "note": None, "attempts": 0, "stuck": False,
                "index_uid": _uid_of(app.engine, engine_name),
                # Stored with the deletion: from here on it goes on without this
                # request, and `tick` writes the audit event if the request does not,
                # once the request has had its time (`AUDIT_WAIT_SECONDS`).
                "audit_owed": True, "asked_epoch": now,
                "asked_by": {key: actor[key] for key in ASKER_KEYS
                             if actor.get(key) is not None}}
        self._making.add(item["id"])
        try:
            return self._make(request, engine_name, item, start, end, preview)
        finally:
            self._making.discard(item["id"])

    def _make(self, request: Any, engine_name: str, item: Dict[str, Any],
              start: Optional[int], end: int, preview: Dict[str, Any]) -> Dict[str, Any]:
        """Store the deletion `item`, send its delete request and write its audit
        event."""
        app = self.app
        public = item["index"]
        now = app.now()

        def add(items: List[Dict[str, Any]]) -> None:
            # Counted in the list as it is stored now, with what other processes added.
            waiting = [found for found in items
                       if found.get("index") == public and found.get("state") == "pending"]
            if len(waiting) >= MAX_PENDING:
                raise conflict("The index %s has %d deletions the search engine has not "
                               "applied yet. Wait for some to finish; each one is a clause of "
                               "every query." % (public, len(waiting)), "too_many_pending")
            items.insert(0, dict(item))

        self._edit(add, actor=request.principal)   # hidden from here on
        detail = _detail(item)
        try:
            task = self._send(engine_name, item, start, end)
            opstamp = task["opstamp"]
        except _Held as stopped:
            # The hold was written after this request came in and before its delete
            # request left. Nothing was sent, so nothing is hidden either.
            taken = self._give_up(request, item,
                                  "The index was put under legal hold while this deletion "
                                  "was being made. No delete request was sent, and no "
                                  "event was hidden or deleted.")
            if taken is None:
                holds.require_none(stopped.body, public, "no event in it can be deleted")
                raise
            # A check sent for it before the hold was written, which a hold cannot
            # take back: the deletion stays, and the hold keeps its next requests back.
            self._kept_back(taken, stopped.body)
            return self._goes_on(request, item, preview)
        except QueryApiError:
            # The gate of the index was not free in time (`holds.busy`): the index is
            # being deleted, held or changed. Nothing was sent, so nothing is hidden.
            # Or a check has the gate, and is sending for this very deletion.
            taken = self._give_up(request, item,
                                  "Another request was deciding about the index while "
                                  "this deletion was being made, and it did not finish in "
                                  "time. No delete request was sent, and no event was "
                                  "hidden or deleted.")
            if taken is None:
                raise
            return self._goes_on(request, item, preview)
        except Exception as err:  # noqa: BLE001 - told apart below
            if _refused(err) and self._give_up(
                    request, item,
                    "The search engine did not take the delete task: %s" % (err,)) is None:
                # The engine turned the request down before it did anything.
                raise
            # Anything else may have come after some of the events went, and so may
            # the request a check sent for a deletion it took over. They stay
            # hidden, and `tick` finds out what the engine holds.
            self._attempted(item, now, 1, err, actor=request.principal)
            self._audited(request, item,
                          dict(detail, unconfirmed="%s: %s" % (type(err).__name__, err)))
            raise QueryApiError(
                502, "deletion_unconfirmed",
                "The search engine did not confirm the deletion (%s), so it is not known "
                "whether some of the events were removed. They are hidden from every query "
                "now, and the server counts what is left and sends the request again. Do "
                "not make the deletion again: follow this one with GET "
                "/v1/indexes/%s/deletions." % (err, public),
                deletion_id=item["id"], index=public) from err
        # The engine has the delete request and the deletion is stored: from here on
        # this is a deletion that was made, whatever else fails, and it is answered so.
        try:
            self._change(item["id"], {"opstamp": opstamp, "rounds": 1},
                         actor=request.principal)
        except Exception as err:  # noqa: BLE001 - `tick` counts what is left
            app.log("lifecycle: the opstamp of the deletion %s could not be saved (%s: %s). "
                    "The deletion goes on: the next check counts what is left."
                    % (item["id"], type(err).__name__, err))
        item.update(opstamp=opstamp, rounds=1)
        self._audited(request, item, dict(detail, opstamp=opstamp))
        return dict(_view(item), samples=preview["samples"], dry_run=False)

    def _give_up(self, request: Any, item: Dict[str, Any], note: str
                 ) -> Optional[Dict[str, Any]]:
        """End the deletion `item` as `failed` for its request, which sent nothing for
        it: it hides nothing any more and owes no audit event. Only a deletion that
        is still pending and that no check took over is ended so, in one change of
        the store. A check takes a deletion over in one change of the store too
        (`_take`), so of a request that gives up and a check that is about to send
        for the same deletion one is first: the check finds the deletion ended and
        sends nothing, or the request finds `TAKEN` and ends nothing.

        None when the deletion is ended here, or was ended by a check that sent
        nothing for it (the index is gone, or a count found nothing left): the
        request is answered with its error. Else the deletion as it is stored: a
        check took it over, a delete request has left for it or is about to, and it
        is not this request's to end."""
        changes = {"state": "failed", "exclusion": None, "audit_owed": False, "note": note}

        def edit(items: List[Dict[str, Any]]) -> Optional[Dict[str, Any]]:
            for found in items:
                if found.get("id") != item["id"]:
                    continue
                if found.get(TAKEN) is True:
                    return dict(found)
                if found.get("state") == "pending":
                    found.update(changes)
            return None

        return self._edit(edit, actor=request.principal)

    def _goes_on(self, request: Any, item: Dict[str, Any], preview: Dict[str, Any]
                 ) -> Dict[str, Any]:
        """Answer the request of a deletion that a check took over while the request
        could not send for it. The deletion is made: its events are hidden and the
        check carries it out. The request writes the audit event, as the one who
        asked, and answers with the deletion as it is stored now."""
        stored = next((found for found in self.items(fresh=True)
                       if found.get("id") == item["id"]), item)
        self._audited(request, stored, dict(_detail(stored), sent_by_check=True))
        return dict(_view(stored), samples=preview["samples"], dry_run=False)

    # -- the audit event of a deletion -------------------------------------------------

    def _audited(self, who: Any, item: Dict[str, Any], detail: Dict[str, Any]) -> bool:
        """Write the audit event `events.delete` of a deletion, unless it is written.
        `who` is the request, or for `tick` the one who asked.

        The event and the note that the deletion no longer owes it are one transaction
        of the store: both are there or neither is, and whoever comes second finds the
        note. So the event is written once, by the request or by `tick`, in whichever
        process. False when it was not written here: it is there already, or the audit
        log did not take it. That never raises: the deletion is made either way, and
        the event stays owed until `tick` can write it."""
        app = self.app
        try:
            with self._changing():
                if not any(found.get("id") == item["id"] and found.get("audit_owed") is True
                           for found in self._read()):
                    _mark_audited(who)      # `tick` wrote it, in another process
                    return False
                lost = _lost(app)
                app.audit(who, "events.delete", target=item["index"], detail=detail)
                if _lost(app) != lost:
                    raise _NotWritten("the audit log did not take the event")
                # Written as the one who asked when the request writes it, so that
                # everything the request left in the audit log has its actor.
                self._change(item["id"], {"audit_owed": False},
                             actor=getattr(who, "principal", None))
            return True
        except Exception as err:  # noqa: BLE001 - the deletion is made; the event is owed
            _mark_audited(who)
            app.log("lifecycle: the audit event of the deletion %s could not be written "
                    "(%s: %s). It is written when the deletions are next checked."
                    % (item.get("id"), type(err).__name__, err))
            return False

    def _late(self, items: List[Dict[str, Any]], now: float) -> None:
        """Write the audit event of every deletion that still owes it: its request was
        cut short after the deletion was stored, or could not write the audit log. The
        request that is at work on a deletion in this process writes its own, and so
        does one in another process, which is not seen from here: a deletion is left
        to its request until that has had its time (`_left_to_its_request`)."""
        for item in items:
            if item.get("audit_owed") is not True or item.get("id") in self._making \
                    or _left_to_its_request(item, now):
                continue
            asked = item.get("asked_by")
            who = _Asker(asked) if isinstance(asked, dict) and asked.get("id") else _system()
            detail = dict(_detail(item), recovered=True, asked_at=item.get("created_at"))
            if self._audited(who, item, detail):
                self.app.log("lifecycle: the audit event of the deletion %s was written "
                             "late: its request did not write it" % item.get("id"))

    # -- catching up with the engine ---------------------------------------------------

    def tick(self, now: Optional[float] = None) -> Dict[str, int]:
        """Move pending deletions on. Returns how many are `applied` now, got a further
        task (`requeued`) or are still `pending`. A deletion that cannot be checked (the
        engine does not answer, or answers in part) stays as it is, hidden, and the log
        says why."""
        out = {"applied": 0, "requeued": 0, "pending": 0}
        moment = self.app.now() if now is None else now
        self._after_restore()
        items = self.items(fresh=True)
        self._late(items, moment)
        for item in items:
            if item.get("state") != "pending":
                continue
            try:
                step = self._advance(item, moment)
                if step is not None:
                    out[step] += 1
            except Exception as err:  # noqa: BLE001 - one deletion must not stop the others
                out["pending"] += 1
                self.app.log("lifecycle: the deletion %s could not be checked: %s: %s"
                             % (item.get("id"), type(err).__name__, err))
        return out

    def _after_restore(self) -> None:
        """The part `deletions` of the note a restore left in the store
        (`trailgrep.server.restored`): the restore itself said on the pending deletions
        of its list that they wait, so what is left to do here is to say how many
        do, once. What the store raises stops this check: nothing is sent then."""
        store = self.app.store
        if not callable(getattr(store, "get_setting", None)):
            return
        from trailgrep.server import restored   # here: that package loads the whole server
        if not restored.waits(store, "deletions"):
            return
        waiting = [item for item in self._read()
                   if item.get("state") == "pending" and item.get(RESTORED)]
        if restored.settle(store, "deletions"):
            self.app.log("lifecycle: after the restore, %d deletion%s that %s pending in "
                         "the backup %s for an administrator: none is sent again by itself"
                         % (len(waiting), "" if len(waiting) == 1 else "s",
                            "was" if len(waiting) == 1 else "were",
                            "waits" if len(waiting) == 1 else "wait"))

    def _advance(self, item: Dict[str, Any], now: float) -> Optional[str]:
        """One step for a pending deletion. It ends here (`applied`) only on what the
        engine says for sure: the index is gone, or a complete count of the matching
        events is zero. Whatever raises on the way leaves it as it is (`tick`).

        `item` is the deletion as `tick` read it. Another process on the same data
        directory may have ended it since (two processes can check the deletions at
        the same moment, around a change of the one that works in the background).
        None says so: nothing was changed and nothing was sent for it here."""
        engine = self.app.engine
        name = item.get("engine_index") or item["index"]
        start, end = item.get("start_epoch"), item.get("end_epoch")
        # Asked by name. A listing can leave out an index that exists (it may be a
        # moment old, or name only a part of what the engine holds), and such an index
        # still holds the events.
        if not engine.index_exists(name):
            if name in engine.list_indexes():
                raise EngineError("the engine lists the index %s and says that it does not "
                                  "exist" % name)
            done = self._finish(item, now, "The index was deleted, and its events with it.")
            return "applied" if done else None
        if item.get(RESTORED):
            # From a list a restore put back: counted, and never sent by itself.
            left = _whole(engine.count_delete_query(name, item["engine_query"], start, end))
            if left == 0:
                done = self._finish(item, now, "This deletion was pending in the backup "
                                    "the server was restored from, and a count found none "
                                    "of the matching events in the index.")
                return "applied" if done else None
            note = _waits(item, left)
            if item.get("note") != note or item.get("would_remove") != left:
                self._change(item["id"], {"note": note, "would_remove": left}, pending=True)
            return "pending"
        uid = _uid_of(engine, name)
        sent = item.get("opstamp") is not None
        # The index was deleted and made again: the opstamp is of the one that is gone
        # and says nothing about this one, which never had the task.
        remade = bool(sent and uid and item.get("index_uid") and uid != item["index_uid"])
        sent = sent and not remade
        progress = None  # type: Optional[Dict[str, int]]
        if sent:
            splits = engine.splits(name)
            behind = [split for split in splits if split["delete_opstamp"] < item["opstamp"]]
            progress = {"splits": len(splits), "splits_done": len(splits) - len(behind)}
            if behind:
                changes = {}  # type: Dict[str, Any]
                if item.get("progress") != progress:
                    changes["progress"] = progress
                if _stopped(item) and holds.held(self.app, name) is None:
                    changes["note"] = None      # the hold that kept it back is released
                if changes:
                    self._change(item["id"], changes, pending=True)
                return "pending"
        left = _whole(engine.count_delete_query(name, item["engine_query"], start, end))
        if left == 0:
            note = None
            if remade:
                note = ("The index was deleted and made again under the same name, and a "
                        "count found none of the matching events in it.")
            elif not sent:
                note = ("The search engine did not confirm a delete request for this "
                        "deletion, and a count found none of the matching events left.")
            return "applied" if self._finish(item, now, note, progress) else None
        rounds = int(item.get("rounds") or (1 if sent else 0))
        if rounds >= MAX_ROUNDS:
            note = ("%d matching events are still in the index after %d delete tasks. They "
                    "stay hidden. Look at the search engine, then make the deletion again."
                    % (left, rounds))
            if item.get("note") != note or not item.get("stuck"):
                self._change(item["id"], {"note": note, "progress": progress, "stuck": True},
                             pending=True)
            return "pending"
        attempts = int(item.get("attempts") or 0)
        if attempts >= MAX_ATTEMPTS \
                and now - float(item.get("attempt_epoch") or 0.0) < RETRY_SECONDS:
            return "pending"    # left for a person; sent again once in a while
        try:
            task = self._send(name, item, start, end, pending=True)
            opstamp = task["opstamp"]
        except _Over:
            # It was pending when this check began and is over now: another process
            # ended it, or its request gave up and said that nothing was sent. Events
            # that match and came after it ended are new events.
            return None
        except _Held as stopped:
            self._kept_back(item, stopped.body)
            return "pending"
        except (_Unasked, QueryApiError):
            # The engine was not asked: the gate of the index was not free in time
            # (`holds.busy`), or the store could not be written. That is no request
            # the engine left unconfirmed. The deletion stays as it is, and the
            # next check comes back to it (`tick` says so in the log).
            raise
        except Exception as err:  # noqa: BLE001 - it may have removed some of them
            self._attempted(item, now, attempts + 1, err)
            return "pending"
        changes = {"opstamp": opstamp, "rounds": rounds + 1, "attempts": 0,
                   "stuck": False}  # type: Dict[str, Any]
        if _stopped(item):
            changes["note"] = None      # a hold kept it back, and is released
        if uid:
            changes["index_uid"] = uid
        if progress is not None:
            changes["progress"] = progress
        if sent:
            changes["note"] = ("%d matching events reached the index after the delete task "
                               "was made; a further task was queued. They stay hidden "
                               "meanwhile." % left)
        elif remade:
            changes["note"] = ("The index was deleted and made again under the same name; "
                               "%d events in it match, and the delete request was sent for "
                               "them. They stay hidden meanwhile." % left)
        elif attempts:
            changes["note"] = ("The search engine did not confirm the delete request at "
                               "first; it was sent again and the engine took it.")
        self._change(item["id"], changes, pending=True)
        return "requeued"

    def _send(self, name: str, item: Dict[str, Any], start: Optional[int],
              end: Optional[int], pending: bool = False) -> Dict[str, Any]:
        """Send the delete request of a deletion: the one place a request that removes
        events leaves from. The hold is looked at here, with the gate held, whatever
        was checked when the deletion was asked for: `_Held` when the index is under
        legal hold now, and then nothing was sent.

        `pending`: the caller decided on a copy of the list it read a while ago
        (`tick`). The deletion is looked at again here, with the gate held and so
        after any wait for it: `_Over` when the stored list no longer has it as
        pending, and then nothing was sent. A deletion that is pending is taken
        over in the same look (`_take`), before the request leaves."""
        with holds.gate(self.app, name):
            body = holds.held(self.app, name)
            if body is not None:
                raise _Held(body)
            if pending and not self._take(item["id"]):
                raise _Over()
            return self.app.engine.delete_matching(name, item["engine_query"], start, end)

    def _kept_back(self, item: Dict[str, Any], body: Dict[str, Any]) -> None:
        """Say on a pending deletion that a legal hold keeps its delete requests back."""
        since = holds.view(body)["at"]
        note = ("%s%s, so no delete request is sent for this deletion. The matching events "
                "the index still holds stay there, hidden from queries. The deletion goes "
                "on when the hold is released." % (HELD, " since %s" % since if since else ""))
        if item.get("note") != note:
            self._change(item["id"], {"note": note}, pending=True)
            self.app.log("lifecycle: the deletion %s sends no delete request: the index %s "
                         "is under legal hold" % (item.get("id"), item.get("index")))

    def _attempted(self, item: Dict[str, Any], now: float, attempts: int, err: BaseException,
                   actor: Any = None) -> None:
        """Keep on the deletion that the engine did not confirm its delete request, for
        the `attempts`-th time in a row. Its events stay hidden."""
        changes = {"attempts": attempts, "attempt_epoch": now,
                   "note": _unconfirmed(err, attempts)}  # type: Dict[str, Any]
        if attempts >= MAX_ATTEMPTS:
            changes["stuck"] = True
        self._change(item["id"], changes, actor=actor, pending=True)
        self.app.log("lifecycle: the search engine did not confirm the delete request of the "
                     "deletion %s (%d in a row), its events stay hidden: %s: %s"
                     % (item.get("id"), attempts, type(err).__name__, err))

    def _take(self, deletion_id: str) -> bool:
        """Whether the stored list holds the deletion as pending at this moment, and
        if so, say on it that a check sends a delete request for it (`TAKEN`): one
        change of the store. The request that made the deletion may still be on its
        way, and may be about to give up and say that nothing was sent (`_give_up`).
        `_Unasked` when the store cannot be read or written: then nothing is sent."""
        def edit(items: List[Dict[str, Any]]) -> bool:
            for item in items:
                # A deletion that waits since a restore is nobody's to send.
                if item.get("id") == deletion_id and item.get("state") == "pending" \
                        and not item.get(RESTORED):
                    item[TAKEN] = True
                    return True
            return False

        try:
            return bool(self._edit(edit))
        except Exception as err:  # noqa: BLE001 - whatever it is, the engine is not asked
            raise _Unasked(err) from err

    def _finish(self, item: Dict[str, Any], now: float, note: Optional[str],
                progress: Optional[Dict[str, int]] = None) -> bool:
        """End a pending deletion. False when it was over already: another process
        ended it, and wrote the audit event."""
        changes = {"state": "applied", "applied_at": rfc3339(now), "exclusion": None,
                   "note": note, "stuck": False}  # type: Dict[str, Any]
        if progress is not None:
            changes["progress"] = progress
        # One transaction of the store for the change and its audit event: a process
        # that dies in between has done neither, and the next check does both.
        with self._changing():
            if not self._change(item["id"], changes, pending=True):
                return False
            try:
                self.app.audit(_system(), "events.delete_applied", target=item["index"],
                               detail={"deletion_id": item["id"], "query": item.get("query"),
                                       "count": item.get("count"), "rounds": item.get("rounds")})
            except Exception:  # noqa: BLE001 - the deletion is done either way
                pass
        return True


def _stopped(item: Dict[str, Any]) -> bool:
    """True when the note of the deletion is the one a legal hold left on it."""
    note = item.get("note")
    return isinstance(note, str) and note.startswith(HELD)


def _holds(value: Any, ids: Any, depth: int = 0) -> bool:
    """True when `value` holds an event (a mapping with `_id`) whose id is in `ids`."""
    if depth > 12:
        return False
    if isinstance(value, dict):
        ident = value.get("_id")
        if isinstance(ident, str) and ident in ids:
            return True
        return any(_holds(item, ids, depth + 1) for item in value.values())
    if isinstance(value, list):
        return any(_holds(item, ids, depth + 1) for item in value)
    return False
