"""Retention that reaches the engine.

The store kind `indexes` holds what was asked for; the engine holds what happens. This
module pushes the first to the second and reads back what the engine then holds.

What an index record carries for it:

- `retention_days`: the period asked for, absent for "keep for ever";
- `retention_managed`: true once the period was set through the API (or adopted when a
  legal hold was placed). An index nobody set a period for here is left as the engine
  has it: a connection may have created it with its own period;
- `legal_hold`: while true the engine is told to keep everything, whatever
  `retention_days` says;
- `retention_engine_days`, `retention_applied_at`: what the engine held after the last
  change, and when the engine last agreed with the record;
- `retention_pending`: the last change did not reach the engine. `reconcile` tries again.

    apply(app, "main")         push one index now -> {"applied", "engine_days", "note"}
    reconcile(app, now)        every managed or held index whose engine differs
    create_index(app, "main", 30)   have the engine make an index that is missing
    may_expire(app, "main")    may old events of the index be removed now, and why not
"""

from typing import Any, Dict, List, Optional, Tuple

from ..engine import EngineError
from ..queryapi.errors import conflict
from ..queryapi.timerange import rfc3339

__all__ = ["KIND", "apply", "reconcile", "engine_days", "target", "may_expire", "CANNOT",
           "HELD", "create_index"]

KIND = "indexes"
CANNOT = ("The period is saved, but this search engine cannot change the retention of an "
          "existing index, so it is not enforced.")
HELD = ("The index is under legal hold, so nothing is removed. The period is saved and "
        "takes effect when the hold is released.")
#: For `apply`: the caller did not say which record body it read.
_UNSEEN = object()  # type: Any


def engine_days(app: Any, engine_name: str) -> Tuple[bool, Optional[int]]:
    """`(known, days)`: what the engine holds for the index. `known` is false when the
    engine cannot say."""
    read = getattr(app.engine, "retention", None)
    if not callable(read):
        return False, None
    try:
        return True, read(engine_name)
    except EngineError:
        return False, None


def target(body: Dict[str, Any]) -> Tuple[bool, Optional[int]]:
    """`(managed, days)`: what the engine should hold for a record body."""
    if body.get("legal_hold"):
        return True, None
    if body.get("retention_managed"):
        return True, body.get("retention_days")
    return False, None


def create_index(app: Any, engine_name: str, retention_days: Optional[int] = None,
                 **options: Any) -> Optional[int]:
    """Have the engine make the index when it does not have it (`create_index` of the
    engine, with `options`), and return the retention period it was asked to make it
    with. For whatever makes an index on the way to something else: a connection, the
    built-in indexes at the start of the server.

    A record can outlive its index: the engine lost the index, or was replaced by an
    empty one. What the record says still stands, so the period is decided from it,
    read with the gate of the index held (`holds.gate`):

    - under legal hold the index is made without a period, whatever the caller asked
      for. The engine removes old events by the period it holds, and Quickwit does so
      by itself, so a period that waits for the daily comparison to be taken off again
      is a day in which held events can go;
    - a record whose period was set here (`retention_managed`) gives that period;
    - otherwise the caller's period is used, as for a name without a record.

    A hold that is placed at the same moment waits for the gate: it finds the index
    made, and takes its period off. Raises what the engine raises, and 503
    `index_busy` when the gate is not free in time; then nothing was made."""
    from .holds import gate
    with gate(app, engine_name):
        record = app.store.find(KIND, engine_name)
        managed, days = target(record.body if record is not None else {})
        if not managed:
            days = retention_days
        app.engine.create_index(engine_name, retention_days=days, **options)
    return days


def apply(app: Any, engine_name: str, actor: Any = None, now: Optional[float] = None,
          body: Optional[Dict[str, Any]] = None, detail: Any = None,
          base: Any = _UNSEEN) -> Dict[str, Any]:
    """Make the engine hold what the record of `engine_name` asks for.

    Returns `{"applied", "managed", "engine_days", "note"}`. `applied` is true when the
    engine was read back and agrees. Never raises for an engine that refuses or cannot:
    the note says what happened and the record is marked `retention_pending`.

    `body` is the record as the caller changed it and has not saved yet. It is saved
    here, together with what the engine answered, in ONE store write: the store writes
    an audit event (`index.update`, with `changed`, `before` and `after`) for every
    write of an index record, so one request must make one write. `detail` goes into
    that audit event: a mapping, or a function of the result that returns one. The
    engine is asked first, so the write can say what it answered; when the write then
    fails, the engine gets back the period it held and the error is raised.

    All of it happens with the gate of the index held (`holds.gate`), and the record is
    read with it held: what the engine is told is what the record asks for at that
    moment, not what it asked for before a hold was placed or released. A caller that
    gives `body` made it from the record it read with the same gate held, and says in
    `base` which body it read (None: there was no record). Should the record have been
    changed all the same since then, or by the time it is written (by something that
    does not take the gate), nothing is written, the engine gets back what it held and
    409 `index_changed` is raised: a whole record is never written over a change its
    writer did not see."""
    from .holds import gate
    with gate(app, engine_name):
        return _apply(app, engine_name, actor, now, body, detail, base)


def _changed(engine_name: str) -> Exception:
    return conflict(
        "The settings of the index %s were changed by another request at the same moment. "
        "Nothing was changed by this one. Read the index again and repeat the request if "
        "it is still wanted." % engine_name, "index_changed", index=engine_name)


def _apply(app: Any, engine_name: str, actor: Any, now: Optional[float],
           body: Optional[Dict[str, Any]], detail: Any, base: Any) -> Dict[str, Any]:
    """`apply`, with the gate of the index held."""
    store = app.store
    record = store.find(KIND, engine_name)
    current = record.body if record is not None else {}
    if body is not None and base is not _UNSEEN and (base or {}) != current:
        raise _changed(engine_name)
    final = dict(current) if body is None else dict(body)
    managed, days = target(final)
    result = {"applied": False, "managed": managed, "engine_days": None, "note": None}
    setter = getattr(app.engine, "set_retention", None)
    moment = app.now() if now is None else now
    known, was = (False, None)  # type: Tuple[bool, Optional[int]]
    if not managed:
        known, held = engine_days(app, engine_name)
        result["engine_days"] = held if known else None
    else:
        if body is not None:
            known, was = engine_days(app, engine_name)   # to put back if the write fails
        if not callable(setter):
            result["note"] = CANNOT
            held, agreed = None, False
        else:
            try:
                held = setter(engine_name, days)
                agreed = held == days
                if not agreed:
                    result["note"] = ("The search engine holds %s after the change, not "
                                      "%s. It will be tried again."
                                      % (_words(held), _words(days)))
            except EngineError as err:
                held, agreed = final.get("retention_engine_days"), False
                result["note"] = ("The search engine did not take the retention period: "
                                  "%s. It is saved and will be tried again." % (err,))
        result["applied"], result["engine_days"] = agreed, held
        if agreed and final.get("legal_hold") and final.get("retention_days") is not None:
            result["note"] = HELD
        final["retention_engine_days"] = held
        final["retention_pending"] = not agreed
        if agreed:
            final["retention_applied_at"] = rfc3339(moment)
    shown = detail(result) if callable(detail) else detail

    def write(stored: Dict[str, Any]) -> Optional[Dict[str, Any]]:
        if body is not None:
            if stored != current:
                raise _changed(engine_name)
            return final        # the caller's change and the engine's answer
        for name in ("retention_engine_days", "retention_pending", "retention_applied_at"):
            if name in final:   # only what the engine answered: keep what others changed
                stored[name] = final[name]
        return None

    try:
        if record is None:
            if body is not None:
                store.create(KIND, final, actor=actor)
        elif body is not None or final != current:
            store.mutate(KIND, engine_name, write, actor=actor, detail=shown)
    except Exception:
        if managed and body is not None and known and callable(setter):
            try:
                setter(engine_name, was)
            except EngineError as err:
                app.log("lifecycle: the retention period of %s is %s in the engine and "
                        "was not saved: %s" % (engine_name, _words(days), err))
        raise
    return result


def _words(days: Optional[int]) -> str:
    return "no retention period" if days is None else "%d days" % days


def reconcile(app: Any, now: Optional[float] = None, only_pending: bool = False
              ) -> Dict[str, List[str]]:
    """Push the store to the engine wherever they differ. With `only_pending`, only the
    indexes whose last change did not reach the engine (cheap: no engine read for the
    others). Returns `{"checked", "changed", "failed"}`, each a list of index names."""
    out = {"checked": [], "changed": [], "failed": []}  # type: Dict[str, List[str]]
    try:
        names = set(app.engine.list_indexes())
    except EngineError as err:
        app.log("lifecycle: retention was not reconciled, the engine did not answer: %s" % err)
        return out
    for record in app.store.list_all(KIND):
        body = record.body
        managed, days = target(body)
        if not managed or record.id not in names:
            continue
        if only_pending and not body.get("retention_pending"):
            continue
        out["checked"].append(record.id)
        try:
            known, held = engine_days(app, record.id)
            if known and held == days and not body.get("retention_pending"):
                continue
            found = apply(app, record.id, now=now)
        except Exception as err:  # noqa: BLE001 - the other indexes are still looked at
            out["failed"].append(record.id)
            app.log("lifecycle: the retention period of %s could not be brought in line "
                    "with the search engine: %s: %s" % (record.id, type(err).__name__, err))
            _keep_trying(app, record)
            continue
        if found["applied"]:
            out["changed"].append(record.id)
            app.log("lifecycle: the engine now keeps the index %s for %s"
                    % (record.id, _words(days)))
        else:
            out["failed"].append(record.id)
    return out


def _keep_trying(app: Any, record: Any) -> None:
    """Mark the record of an index whose period could not be pushed, so that the next
    round tries again and does not wait for the daily comparison."""
    if record.body.get("retention_pending"):
        return

    def write(stored: Dict[str, Any]) -> None:
        stored["retention_pending"] = True

    try:
        from .holds import gate
        with gate(app, record.id):
            app.store.mutate(KIND, record.id, write)
    except Exception:  # noqa: BLE001 - the daily comparison still finds it
        pass


def may_expire(app: Any, engine_name: str) -> Tuple[bool, Optional[str]]:
    """`(yes, why not)`: may the engine be asked to remove the old events of the index
    now (`apply_retention`)? The engine removes by the period it holds, so that period
    has to be, for sure, the one the record of the index asks for:

    - an index nobody set a period for here is left as the engine has it: yes;
    - a period that has not reached the engine (`retention_pending`), one the engine
      holds differently, and one the engine cannot say: no, with the reason;
    - an index under legal hold: no. When the engine keeps everything, as it should,
      that is no news and the reason is None.

    Whatever is raised on the way (the store or the engine does not answer) is for the
    caller, who must then not remove anything either."""
    store = getattr(app, "store", None)
    if store is None:
        return True, None       # nothing here keeps a period for any index
    record = store.find(KIND, engine_name)
    body = record.body if record is not None else {}
    managed, days = target(body)
    if not managed:
        return True, None
    if body.get("retention_pending"):
        return False, ("its retention (%s) has not reached the search engine yet"
                       % _words(days))
    known, held = engine_days(app, engine_name)
    if not known:
        return False, "the search engine could not say which retention period it holds"
    if held != days:
        return False, ("the search engine holds %s and the record of the index asks for %s"
                       % (_words(held), _words(days)))
    if body.get("legal_hold"):
        return False, None
    return True, None
