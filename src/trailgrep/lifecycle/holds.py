"""Legal hold on an index.

While a hold is on:

- the engine is told to keep every event (its retention period is removed, and put back
  when the hold is released);
- the index cannot be deleted and no event in it can be deleted (409 `legal_hold`);
- a change of `retention_days` is saved but not applied.

A hold is placed and released by a person, with a reason, and both are audited. `until`
is a review date: it is shown, and the hold stays on after it until someone releases it,
because ending a hold lets data be removed.

The record of the index (store kind `indexes`) carries `legal_hold` (true or false) and
`hold`: `{"reason", "reference", "by", "at", "until"}`; after a release `hold` is gone
and `last_hold` keeps who held and who released.

A hold is looked at again at the moment something is removed, not only when the removal
is asked for. A deletion is asked for once and then sends delete requests for as long
as matching events are left, which can be hours; a hold placed in between has answered
200. And the index itself can be on its way out: its deletion looks at the hold and
then asks the engine, which can take a while, and a hold placed in between answered 200
for an index that was gone a moment later.

So everything that decides about the events or the record of one index does it with
the gate of that index held (`gate`), and reads the record again once it has the gate:

- `place` and `release` write the hold;
- the deletion of the index (`queryapi.indexes.IndexManager.delete`) looks at the hold,
  asks the engine and removes the record;
- whatever sends a request that removes events (`deletions`, the expiry of old events
  in `service`) looks at the hold and sends;
- a change of the record (`IndexManager.update`, `IndexManager.create`,
  `retention.apply`) reads it, tells the engine and writes it;
- whatever makes an index that is missing on its way to something else, a connection
  or the built-in indexes at the start of the server (`retention.create_index`), reads
  the record and decides from it which retention period the engine is given: none
  under hold;
- the removal of the demo (`demo.content.remove`) deletes the demo's own indexes: it
  takes the gates of all of them (`gates`) before it removes anything, and looks at
  their holds with the gates held.

Two of them cannot pass each other. A hold that is asked for while the index is being
deleted waits and is then refused, because there is no index any more; a deletion that
is asked for while a hold is written waits and is then refused, because of the hold. A
request that was already on its way comes back before the hold answers, and none
leaves after it. A change of another field never writes over a hold it did not see.

The gate is a lock in this process and, where the store is a file, a lock on a file
beside it (`GATE_FOLDER`), so that it holds between the processes that share a data
directory too: an API process and the worker, or two API processes. The file lock is
the system's (`fcntl.lockf`): it goes when its process ends, however it ends, and a
forked child does not hold it. Where the system has no such lock (Windows) the gate is
this process's alone, and another process is kept apart only by the look at the record
right before the request leaves. Whoever cannot get the gate in `GATE_WAIT_SECONDS`
gives up with 503 `index_busy` and has changed nothing.

A hold outlives the store. The record of the index is in the store, and the store can
be put back from a backup that was written before the hold: the record it then holds
knows of no hold, and whatever goes by it removes the events the hold was placed for.
So a hold is written down a second time, with the index itself, where the events are:
the engine keeps a mark in the settings of the index (`set_legal_hold`, an optional
method of the engine contract; the built-in engine has it for a folder and a bucket
alike). The mark is written when the hold is placed, before the record is, and taken
off when the hold is released, before the record is written, and by nothing else.
While an index carries it, the built-in engine removes nothing from it for anyone.

So there are two looks, and either says "held":

- `held` answers for the record and, when the record knows no hold, for the mark;
- `reconcile`, which the lifecycle service runs before anything that removes events,
  brings the two in line. A hold the index knows and the store does not is put back
  into the record with what the mark says, and audited as `index.hold` with
  `recovered`; a hold of the record whose index carries no mark (it was placed by an
  older release, which kept none, or the mark could not be written) gets its mark. `place`
  and `release` do the first themselves when they meet such an index.

An engine that keeps no mark (Quickwit) cannot say any of this: there a hold that
was placed after the backup is not known after a restore, and `trailgrep restore`
says so.
"""

import contextlib
import errno
import hashlib
import os
import re
import threading
import time
from typing import Any, Dict, Iterable, Iterator, List, Optional, Tuple

from ..engine import EngineError
from ..queryapi.errors import QueryApiError, bad_request, conflict, not_found
from ..queryapi.timerange import resolve_time, rfc3339
from ..store.records import actor_dict
from . import retention

try:
    import fcntl
except ImportError:  # pragma: no cover - a system without POSIX file locks
    fcntl = None  # type: ignore

__all__ = ["view", "place", "release", "require_none", "held", "seen", "gate", "gates",
           "busy", "exists", "OFF", "reconcile", "unknown", "MARK_FIELDS",
           "GATE_WAIT_VARIABLE", "DEFAULT_GATE_WAIT_SECONDS", "GATE_WAIT_SECONDS",
           "GATE_FOLDER"]

KIND = retention.KIND
#: How long a request waits for the gate of an index before it gives up with 503
#: `index_busy`: another request is deciding about the same index, in this process or
#: in another one that shares the data directory. The deletion of a large index and
#: the expiry of its old events can keep the gate for a while.
GATE_WAIT_VARIABLE = "TRAILGREP_INDEX_GATE_WAIT_SECONDS"
DEFAULT_GATE_WAIT_SECONDS = 30.0
GATE_WAIT_MOST = 3600.0
#: How often a waiting request asks for the file lock again.
GATE_POLL_SECONDS = 0.02
#: The folder beside the store's database that holds one lock file for each index. The
#: files are empty and are never removed: a lock file that is replaced while someone
#: holds it would let two processes in.
GATE_FOLDER = ".index-gates"


def _gate_wait_seconds() -> float:
    """`TRAILGREP_INDEX_GATE_WAIT_SECONDS`, read once when the program starts: from 0
    (do not wait) to an hour; the default when it is not set or is no number."""
    text = os.environ.get(GATE_WAIT_VARIABLE, "").strip()
    try:
        found = float(text) if text else DEFAULT_GATE_WAIT_SECONDS
    except ValueError:
        found = DEFAULT_GATE_WAIT_SECONDS
    if found != found:
        found = DEFAULT_GATE_WAIT_SECONDS
    return max(0.0, min(found, GATE_WAIT_MOST))


GATE_WAIT_SECONDS = _gate_wait_seconds()  # type: float
_GATES = {}  # type: Dict[Tuple[str, str], Any]
_GATES_LOCK = threading.Lock()
MAX_REASON = 500
MAX_REFERENCE = 200
OFF = {"on": False, "reason": None, "reference": None, "by": None, "at": None, "until": None}
_PLACE = ("reason", "reference", "until")
#: What the mark that is kept with the index says of a hold, besides `retention_days`.
MARK_FIELDS = ("reason", "reference", "by", "at", "until")
_RELEASE = ("reason",)


def view(body: Optional[Dict[str, Any]]) -> Dict[str, Any]:
    """`{"on", "reason", "reference", "by", "at", "until"}` for a record body."""
    body = body or {}
    if not body.get("legal_hold"):
        return dict(OFF)
    hold = body.get("hold") if isinstance(body.get("hold"), dict) else {}
    return {"on": True, "reason": hold.get("reason"), "reference": hold.get("reference"),
            "by": hold.get("by"), "at": hold.get("at"), "until": hold.get("until")}


def busy(engine_name: str, why: str = "") -> QueryApiError:
    """503 `index_busy`: the gate of the index was not free in time. Nothing was changed
    and nothing was sent."""
    return QueryApiError(
        503, "index_busy",
        "Another request is deciding about the index %s right now (its deletion, a legal "
        "hold, a change of its settings, or the removal of events), and it did not finish "
        "in time%s. Nothing was changed. Try again." % (engine_name, why), index=engine_name)


def _lock_file(app: Any, engine_name: str) -> Optional[str]:
    """Where the lock file of the index is: beside the database of the store. None for
    a store that is not a file, which no other process can share, and where the system
    has no file locks."""
    if fcntl is None:
        return None
    store = getattr(app, "store", None)
    path = getattr(store, "path", None)
    if not isinstance(path, str) or not path or path == ":memory:":
        return None
    folder = os.path.join(os.path.dirname(os.path.realpath(os.path.abspath(path))),
                          GATE_FOLDER)
    # The name is kept readable, and the digest keeps two names apart that differ only
    # in what a file name cannot hold.
    shown = re.sub(r"[^A-Za-z0-9_-]", "_", engine_name)[:80]
    digest = hashlib.sha256(engine_name.encode("utf-8")).hexdigest()[:16]
    return os.path.join(folder, "%s-%s.lock" % (shown, digest))


class _Gate(object):
    """The gate of one index of one data directory (see the module text). One object
    for each lock file in a process, so that the threads of the process share its lock
    and only one of them at a time has the file open: a POSIX lock belongs to the
    process, and closing any handle of the file gives it up."""

    def __init__(self, engine_name: str, path: Optional[str]):
        self.name = engine_name
        self.path = path
        self._lock = threading.RLock()
        self._depth = 0
        self._handle = None  # type: Any

    def __enter__(self) -> "_Gate":
        wait = GATE_WAIT_SECONDS
        deadline = time.monotonic() + wait
        if not (self._lock.acquire(timeout=wait) if wait > 0
                else self._lock.acquire(blocking=False)):
            raise busy(self.name)
        try:
            if self._depth == 0 and self.path is not None:
                self._handle = self._locked(deadline)
            self._depth += 1
        except BaseException:
            self._lock.release()
            raise
        return self

    def __exit__(self, *exc: Any) -> bool:
        try:
            self._depth -= 1
            if self._depth == 0 and self._handle is not None:
                handle, self._handle = self._handle, None
                try:
                    fcntl.lockf(handle, fcntl.LOCK_UN)
                finally:
                    handle.close()
        finally:
            self._lock.release()
        return False

    def _locked(self, deadline: float) -> Any:
        """The lock file, opened and locked for this process."""
        try:
            os.makedirs(os.path.dirname(self.path), mode=0o700, exist_ok=True)
            flags = os.O_RDWR | os.O_CREAT | getattr(os, "O_NOFOLLOW", 0) \
                | getattr(os, "O_CLOEXEC", 0)
            handle = os.fdopen(os.open(self.path, flags, 0o600), "r+b")
        except OSError as err:
            # A hold whose gate cannot be had must not answer 200.
            raise busy(self.name, ": its lock file could not be opened (%s)"
                       % (err.strerror or type(err).__name__))
        try:
            while True:
                try:
                    fcntl.lockf(handle, fcntl.LOCK_EX | fcntl.LOCK_NB)
                    return handle
                except OSError as err:
                    if err.errno not in (errno.EACCES, errno.EAGAIN):
                        raise busy(self.name, ": its lock file could not be locked (%s)"
                                   % (err.strerror or type(err).__name__))
                    if time.monotonic() >= deadline:
                        raise busy(self.name)
                    time.sleep(GATE_POLL_SECONDS)
        except BaseException:
            handle.close()
            raise


def gate(app: Any, engine_name: str) -> Any:
    """The gate of one index, held while its hold is written, while its record is read
    and written back, while it is deleted, and while a request that removes its events
    is decided and sent (see the module text): `with gate(app, name): ...`. The same
    thread may take it again inside. One for each index, so that a slow engine call for
    one index keeps no other index waiting. What needs the gates of several indexes at
    once takes them with `gates`; everything else takes one at a time."""
    path = _lock_file(app, engine_name)
    key = (path or "", engine_name)
    with _GATES_LOCK:
        found = _GATES.get(key)
        if found is None:
            found = _GATES[key] = _Gate(engine_name, path)
        return found


@contextlib.contextmanager
def gates(app: Any, engine_names: Iterable[str]) -> Iterator[None]:
    """The gates of several indexes at once, for what decides about all of them
    together: `with gates(app, names): ...`. They are taken in the order of the names,
    whatever order the caller has them in, so that two such requests never each hold
    what the other waits for; whatever takes one gate at a time never waits for a
    second one. Each is waited for like a single gate, and when one cannot be had
    (503 `index_busy`) the ones already taken are given back and nothing was done."""
    with contextlib.ExitStack() as taken:
        for name in sorted(set(engine_names)):
            taken.enter_context(gate(app, name))
        yield


def exists(app: Any, engine_name: str) -> bool:
    """Whether the engine has the index now. Asked with the gate held: an index that
    was deleted while the gate was waited for is gone."""
    engine = app.engine
    ask = getattr(engine, "index_exists", None)
    if callable(ask):
        return bool(ask(engine_name))
    return engine_name in engine.list_indexes()


def unknown(engine_name: str, err: BaseException) -> QueryApiError:
    """503 `hold_unknown`: the engine could not say whether the index carries the
    mark of a legal hold. Whoever asked removes nothing and changes nothing."""
    return QueryApiError(
        503, "hold_unknown",
        "The search engine could not say whether the index %s is under legal hold (%s), "
        "so nothing was removed and nothing was changed. Try again." % (engine_name, err),
        index=engine_name)


def _mark_of(app: Any, engine_name: str) -> Optional[Dict[str, Any]]:
    """The mark of a legal hold the engine keeps with the index, or None: the index
    carries none, there is no such index, or the engine keeps no marks. 503
    `hold_unknown` when the engine could not say."""
    read = getattr(app.engine, "legal_hold", None)
    if not callable(read):
        return None
    try:
        mark = read(engine_name)
    except EngineError as err:
        if err.status == 404:
            return None
        raise unknown(engine_name, err)
    return dict(mark) if isinstance(mark, dict) and mark else None


def _as_held(body: Optional[Dict[str, Any]], engine_name: str, mark: Dict[str, Any]
             ) -> Dict[str, Any]:
    """The record body `body` with the hold that `mark` says."""
    stored = dict(body) if body else {"name": engine_name}
    stored["legal_hold"] = True
    stored["hold"] = {name: mark.get(name) for name in MARK_FIELDS}
    return stored


def _mark(body: Dict[str, Any], now: float) -> Dict[str, Any]:
    """The mark for the hold of the record body `body`."""
    hold = body.get("hold") if isinstance(body.get("hold"), dict) else {}
    mark = {name: hold.get(name) for name in MARK_FIELDS}  # type: Dict[str, Any]
    if not mark.get("at"):
        mark["at"] = rfc3339(now)
    mark["retention_days"] = body.get("retention_days")
    return mark


def held(app: Any, engine_name: str) -> Optional[Dict[str, Any]]:
    """The record body of the index when it is under legal hold, else None. For the
    second look, taken with the gate of the index held.

    Under hold is what the store says, or what the index itself says: a record that
    knows no hold, of an index that carries the mark of one, is answered with the
    hold of the mark in it (see the module text). 503 `hold_unknown` when the record
    knows no hold and the engine could not say: then nothing may be removed."""
    record = app.store.find(KIND, engine_name)
    body = record.body if record is not None else None
    if (body or {}).get("legal_hold"):
        return body
    mark = _mark_of(app, engine_name)
    return _as_held(body, engine_name, mark) if mark is not None else None


def seen(app: Any, engine_name: str) -> Optional[Dict[str, Any]]:
    """What `held` answers, for the first look: the one a request takes when it comes
    in, before it has the gate. `held` is the look that counts."""
    record = app.store.find(KIND, engine_name)
    body = record.body if record is not None else None
    if (body or {}).get("legal_hold"):
        return body
    mark = _mark_of(app, engine_name)
    return _as_held(body, engine_name, mark) if mark is not None else None


def _log(app: Any, text: str) -> None:
    log = getattr(app, "log", None)
    if callable(log):
        log(text)


def _recover(app: Any, engine_name: str, mark: Dict[str, Any], record: Any,
             now: float) -> None:
    """Put the hold that the index carries the mark of back into its record, with the
    gate of the index held: the store did not know it. One write of the record, and
    the audit event `index.hold` with `recovered`."""
    body = record.body if record is not None else None
    stored = _as_held(body, engine_name, mark)
    stored["hold"]["recovered_at"] = rfc3339(now)
    if not stored.get("retention_managed"):
        # The period the record asked for when the hold was placed, for the release.
        if mark.get("retention_days") is not None:
            stored["retention_days"] = mark["retention_days"]
        stored["retention_managed"] = True
    hold = stored["hold"]
    applied = retention.apply(app, engine_name, now=now, body=stored, base=body,
                              detail=lambda result: {
                                  "legal_hold": "recovered", "reason": hold.get("reason"),
                                  "reference": hold.get("reference"),
                                  "engine_keeps_everything": result["applied"]})
    from ..auth import Principal
    from ..queryapi.indexes import public_name
    public = public_name(engine_name)
    _log(app, "lifecycle: the index %s is under a legal hold that the store did not know "
              "(placed %s by %s). The hold is recorded again, and nothing is removed from "
              "the index" % (public, hold.get("at"), hold.get("by")))
    app.audit(Principal.system(), "index.hold", target=public,
              detail={"recovered": True, "reason": hold.get("reason"),
                      "reference": hold.get("reference"), "until": hold.get("until"),
                      "held_since": hold.get("at"), "held_by": hold.get("by"),
                      "retention_days": stored.get("retention_days"),
                      "engine_keeps_everything": applied["applied"],
                      "why": "The index carries the mark of this hold and the store had "
                             "no record of it: the store was restored from a backup that "
                             "was written before the hold, or replaced."})


def _known(app: Any, engine_name: str, record: Any, now: float) -> Any:
    """The record of the index, with the gate held, after a hold that only the index
    knew was put back into it (`_recover`)."""
    if record is not None and record.body.get("legal_hold"):
        return record
    mark = _mark_of(app, engine_name)
    if mark is None:
        return record
    _recover(app, engine_name, mark, record, now)
    return app.store.find(KIND, engine_name)


def reconcile(app: Any, now: Optional[float] = None, whole: bool = True
              ) -> Dict[str, Any]:
    """Bring the holds of the store and the marks of the indexes in line (see the
    module text): a hold only the index knows is put back into the store, and a hold
    of the store gets its mark. Each index with its gate held.

    whole: look at every index of the engine, which is what finds a hold the store
    does not know. Else only at the indexes the store holds, which is one look each
    and finds a mark that could not be written.

    Returns `{"marks", "checked", "recovered", "marked", "failed"}`: whether the
    engine keeps marks at all, and lists of index names. An index is in `failed`
    when it could not be looked at or brought in line; the log says why. Raises
    what the engine raises when it cannot list its indexes: then nothing is known,
    and the caller removes nothing."""
    out = {"marks": True, "checked": [], "recovered": [], "marked": [],
           "failed": []}  # type: Dict[str, Any]
    engine = app.engine
    if not callable(getattr(engine, "legal_hold", None)) \
            or not callable(getattr(engine, "set_legal_hold", None)):
        out["marks"] = False
        return out
    moment = app.now() if now is None else now
    names = set(engine.list_indexes())
    if whole:
        wanted = sorted(names)  # type: List[str]
    else:
        wanted = sorted(record.id for record in app.store.list_all(KIND)
                        if record.body.get("legal_hold") and record.id in names)
    for name in wanted:
        out["checked"].append(name)
        try:
            with gate(app, name):
                step = _in_line(app, name, moment)
        except Exception as err:  # noqa: BLE001 - the other indexes are still looked at
            out["failed"].append(name)
            _log(app, "lifecycle: the legal hold of %s could not be checked against the "
                      "mark the search engine keeps: %s: %s" % (name, type(err).__name__, err))
            continue
        if step is not None:
            out[step].append(name)
    return out


def _in_line(app: Any, engine_name: str, now: float) -> Optional[str]:
    """`reconcile` for one index, with its gate held: `recovered`, `marked` or None."""
    engine = app.engine
    try:
        mark = engine.legal_hold(engine_name)
    except EngineError as err:
        if err.status == 404:
            return None         # deleted since the engine listed it
        raise
    record = app.store.find(KIND, engine_name)
    body = record.body if record is not None else {}
    if body.get("legal_hold"):
        if mark:
            return None
        engine.set_legal_hold(engine_name, _mark(body, now))
        _log(app, "lifecycle: the index %s is under legal hold and carried no mark of it. "
                  "The search engine keeps the mark with the index now" % engine_name)
        return "marked"
    if not mark:
        return None
    _recover(app, engine_name, dict(mark), record, now)
    return "recovered"


def require_none(body: Optional[Dict[str, Any]], public: str, what: str) -> None:
    """Raise 409 `legal_hold` when the index is held. `what` ends the sentence
    "The index x is under legal hold, so ..."."""
    if (body or {}).get("legal_hold"):
        held = view(body)
        raise conflict("The index %s is under legal hold%s, so %s. Release the hold first "
                       "(DELETE /v1/indexes/%s/legal-hold) if it no longer applies."
                       % (public, " since %s" % held["at"] if held["at"] else "", what, public),
                       "legal_hold", index=public, legal_hold=held)


def _text(body: Dict[str, Any], name: str, limit: int, required: bool) -> Optional[str]:
    value = body.get(name)
    if value is None or value == "":
        if required:
            raise bad_request("`%s` is required: say in a sentence why, for the audit log."
                              % name, name)
        return None
    if not isinstance(value, str) or not value.strip() or len(value) > limit:
        raise bad_request("`%s` must be text of at most %d characters." % (name, limit), name)
    return value.strip()


def _fields(body: Any, accepted: Any) -> Dict[str, Any]:
    if not isinstance(body, dict):
        raise bad_request("Send a JSON object with: %s." % ", ".join(accepted))
    unknown = sorted(set(body) - set(accepted))
    if unknown:
        raise bad_request("`%s` is not a field of this endpoint, so nothing was changed. It "
                          "takes: %s." % (unknown[0], ", ".join(accepted)), unknown[0])
    return body


def _who(request: Any) -> str:
    actor = actor_dict(getattr(request, "principal", request))
    return str(actor.get("name") or actor.get("id"))


def place(app: Any, request: Any, engine_name: str, public: str, body: Any) -> Dict[str, Any]:
    """Put the index under legal hold. Returns `{"legal_hold", "retention"}`."""
    body = _fields(body, _PLACE)
    reason = _text(body, "reason", MAX_REASON, True)
    reference = _text(body, "reference", MAX_REFERENCE, False)
    now = app.now()
    until = None
    if body.get("until") not in (None, ""):
        moment = resolve_time(body["until"], now, "until")
        if moment is not None and moment <= now:
            raise bad_request("`until` must be in the future: it is the date the hold is to "
                              "be reviewed.", "until")
        until = rfc3339(moment)
    store = app.store
    who = _who(request)
    # With the gate: a request that removes events and is on its way has come back by
    # the time the hold is written, and the next one finds the hold. So has the
    # deletion of the index, and then there is nothing left to hold.
    with gate(app, engine_name):
        if not exists(app, engine_name):
            raise not_found("index")
        # A hold that the index itself carries and the store does not know is put
        # back first: it is the hold in force, and this one would be a second.
        record = _known(app, engine_name, store.find(KIND, engine_name), now)
        stored = dict(record.body) if record is not None else {"name": engine_name}
        require_none(stored, public, "it cannot be held twice")
        if not stored.get("retention_managed"):
            # Keep what the engine holds now, so that the release can put it back.
            known, days = retention.engine_days(app, engine_name)
            if known and days is not None:
                stored["retention_days"] = days
            stored["retention_managed"] = True
        hold = {"reason": reason, "reference": reference, "by": who,
                "at": rfc3339(now), "until": until}
        stored["legal_hold"] = True
        stored["hold"] = hold
        # The mark first, with the index itself: a hold that answers 200 is one the
        # index knows, whatever happens to the store afterwards.
        marked, unmarked = _write_mark(app, engine_name, _mark(stored, now))
        try:
            # One write of the record: the hold and what the engine answered.
            applied = retention.apply(app, engine_name, actor=request.principal, now=now,
                                      body=stored,
                                      base=record.body if record is not None else None,
                                      detail=lambda result: {
                                          "legal_hold": "placed", "reason": reason,
                                          "reference": reference,
                                          "engine_keeps_everything": result["applied"]})
        except BaseException:
            if marked:
                _take_mark(app, engine_name, "the hold was not recorded")
            raise
    detail = {"reason": reason, "reference": reference, "until": until,
              "retention_days": stored.get("retention_days"),
              "engine_keeps_everything": applied["applied"]}
    notes = []
    if not applied["applied"]:
        notes.append("The hold is recorded, and the index and its events cannot be deleted "
                     "here. But the search engine still removes events older than its "
                     "retention period: %s" % (applied["note"] or retention.CANNOT))
    if unmarked:
        detail["mark"] = False
        notes.append(unmarked)
    waiting, with_engine = _waiting(app, engine_name, public)
    if waiting:
        detail.update(pending_deletions=waiting, engine_may_still_remove=with_engine)
        notes.append(_waiting_note(waiting, with_engine))
    app.audit(request, "index.hold", target=public, detail=detail)
    out = {"name": public, "legal_hold": view(stored),
           "retention": {"days": stored.get("retention_days"),
                         "engine_days": applied["engine_days"],
                         "applied": applied["applied"]}}
    if notes:
        out["notes"] = notes
    return out


def _write_mark(app: Any, engine_name: str, mark: Dict[str, Any]) -> Tuple[bool, Optional[str]]:
    """Have the engine keep `mark` with the index: `(written, note)`. An engine that
    keeps no marks is not asked. One that fails does not stop the hold, which the
    store still records: the note says so, and `reconcile` writes the mark later."""
    write = getattr(app.engine, "set_legal_hold", None)
    if not callable(write):
        return False, None
    try:
        write(engine_name, mark)
        return True, None
    except EngineError as err:
        _log(app, "lifecycle: the mark of the legal hold of %s could not be written with "
                  "the index: %s. It is tried again" % (engine_name, err))
        return False, ("The hold is recorded here. The search engine could not keep its "
                       "mark with the index (%s); it is written when the holds are next "
                       "checked. Until then a restore of an older backup would not know "
                       "of this hold." % (err,))


def _take_mark(app: Any, engine_name: str, why: str) -> None:
    """Take a mark off again that was written for a hold that did not come about.
    Never raises: a mark that stays is a hold `reconcile` records, which keeps
    events and removes none."""
    try:
        app.engine.set_legal_hold(engine_name, None)
    except Exception as err:  # noqa: BLE001 - said, and found again by `reconcile`
        _log(app, "lifecycle: %s, and its mark could not be taken off the index %s "
                  "again (%s: %s). The index stays under hold: release it if the hold "
                  "is not wanted" % (why, engine_name, type(err).__name__, err))


def _waiting(app: Any, engine_name: str, public: str) -> Any:
    """`(deletions of the index that were pending when the hold was written, those of
    them the engine may still act on)`. Never raises: the hold is placed either way."""
    try:
        from . import deletions
        return deletions.waiting(app, engine_name, public)
    except Exception as err:  # noqa: BLE001 - a courtesy count must not undo a hold
        log = getattr(app, "log", None)
        if callable(log):
            log("lifecycle: the pending deletions of %s could not be read for its hold: "
                "%s: %s" % (public, type(err).__name__, err))
        return 0, 0


def _waiting_note(waiting: int, with_engine: int) -> str:
    one = waiting == 1
    note = ("%d deletion%s of this index %s waiting when the hold was placed. While the hold "
            "is on, no further delete request is sent for %s, and the matching events the "
            "index still holds stay there, hidden from queries as before. %s on when the "
            "hold is released."
            % (waiting, "" if one else "s", "was" if one else "were",
               "it" if one else "them", "It goes" if one else "They go"))
    if with_engine:
        note += (" For %d of them the search engine already has a delete task that it has "
                 "not applied to every split. A hold cannot take such a task back: the "
                 "engine removes those events when it applies it." % with_engine)
    return note


def release(app: Any, request: Any, engine_name: str, public: str, body: Any) -> Dict[str, Any]:
    """Release the hold. The retention period of the record goes back to the engine."""
    body = _fields(body if body is not None else {}, _RELEASE)
    reason = _text(body, "reason", MAX_REASON, True)
    store = app.store
    # Who releases and when are found before the record is read: between the read and
    # the write there is nothing but the engine and the store.
    who, now = _who(request), app.now()
    # With the gate, and the record read with it held: a change of the record that is
    # being written is waited for, so the release does not write over it and it does
    # not put the hold back. A retention period saved while the hold was on is in the
    # record that is read here, and is the one the engine gets.
    with gate(app, engine_name):
        # A hold only the index knows is the one that is released: it is put back
        # into the record first, so that the release is of a hold the log knows.
        record = _known(app, engine_name, store.find(KIND, engine_name), now)
        stored = dict(record.body) if record is not None else {}
        if not stored.get("legal_hold"):
            raise conflict("The index %s is not under legal hold." % public, "no_legal_hold",
                           index=public)
        held = stored.pop("hold", None) or {}
        stored["legal_hold"] = False
        stored["last_hold"] = dict(held, released_by=who,
                                   released_at=rfc3339(now), release_reason=reason)
        # The mark goes first. A mark that stays behind a release would be taken for
        # a hold the store does not know, and put back.
        mark = _unmark(app, engine_name, public)
        try:
            applied = retention.apply(app, engine_name, actor=request.principal, now=now,
                                      body=stored,
                                      base=record.body if record is not None else None,
                                      detail=lambda result: {
                                          "legal_hold": "released", "reason": reason,
                                          "reference": held.get("reference"),
                                          "retention_applied": result["applied"]})
        except BaseException:
            if mark is not None:
                _remark(app, engine_name, mark)
            raise
    app.audit(request, "index.hold_release", target=public,
              detail={"reason": reason, "held_since": held.get("at"),
                      "held_by": held.get("by"), "hold_reason": held.get("reason"),
                      "reference": held.get("reference"),
                      "retention_days": stored.get("retention_days"),
                      "retention_applied": applied["applied"]})
    out = {"name": public, "legal_hold": view(stored),
           "retention": {"days": stored.get("retention_days"),
                         "engine_days": applied["engine_days"],
                         "applied": applied["applied"]}}
    if applied["note"]:
        out["notes"] = [applied["note"]]
    return out


def _unmark(app: Any, engine_name: str, public: str) -> Optional[Dict[str, Any]]:
    """Take the mark of the hold off the index for its release, and return it; None
    when the index carried none or the engine keeps no marks. 503 `hold_unknown`
    when the engine could not do it: then the hold is not released."""
    engine = app.engine
    if not callable(getattr(engine, "legal_hold", None)) \
            or not callable(getattr(engine, "set_legal_hold", None)):
        return None
    try:
        mark = engine.legal_hold(engine_name)
        if mark:
            engine.set_legal_hold(engine_name, None)
    except EngineError as err:
        if err.status == 404:
            return None
        raise QueryApiError(
            503, "hold_unknown",
            "The hold of the index %s was not released: the search engine could not take "
            "its mark off the index (%s). Nothing was changed. Try again." % (public, err),
            index=public)
    return dict(mark) if mark else None


def _remark(app: Any, engine_name: str, mark: Dict[str, Any]) -> None:
    """Put back the mark of a hold whose release was not recorded. Never raises: the
    record still holds the index, and `reconcile` writes the mark it lacks."""
    try:
        app.engine.set_legal_hold(engine_name, mark)
    except Exception as err:  # noqa: BLE001 - `reconcile` writes it
        _log(app, "lifecycle: the release of the hold of %s was not recorded, and its "
                  "mark could not be put back on the index (%s: %s). It is written when "
                  "the holds are next checked" % (engine_name, type(err).__name__, err))
