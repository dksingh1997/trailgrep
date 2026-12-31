"""Buffer files that no list names.

A push request is answered 200 when its events are in buffer files in Trailgrep's own
store and the files are on the connection's list of what waits to be indexed, which is
a table of `connections.db`. A file that is in the store and not on the list is in one
of two states. They look the same in the store and call for opposite answers:

  * Nobody was told that the file is stored. The process was killed between the write
    and the list, or the request was refused and the file could not be removed. The
    sender sends the events again, so the file must not be indexed.
  * The request was answered 200 and the list lost the file afterwards:
    `connections.db` was put back from a backup that is older than the file, or was
    lost. The sender has thrown the events away, so the file must be indexed.

What tells them apart must not be in the database: a restore replaces the database
and leaves the files. It is the name of the file. A buffer object of a push request
is written under a provisional name, in a folder of its own that nothing reads
(`landed.PROVISIONAL_ROOT`, `runtime.Written`), then put on the list, and then moved
to its own name under `collect/`, as the last step before the answer:

    written        a provisional file. The request may still be refused.
    on the list    the list names the object; its file is provisional (`finishing`).
    final          the file has its own name: the request is accepted.
    answered       200.

A process can die between any two of them, and a database from before any of them
can be put back afterwards. What is found then is read like this:

    a provisional file            its request was refused, or its process died before
                                  the file was final. Nobody was told that it is
                                  stored, and the sender sends the events again. It is
                                  never indexed, and it is deleted when no request can
                                  be at work on it any more (`_left_behind`).
    on the list, provisional      the same, between the list and the final name. The
                                  object is taken off the list with its file, once no
                                  request can be at work on it (`finishing`).
    final, on the list            accepted. It is indexed.
    final, not on the list,       accepted, and the list lost the file. It is indexed,
    never read                    and the connection's health says so (`look`).

The one doubt that is left is a process that dies after a file was final and before
the answer was sent. Its events are stored and its sender sends them again: the
at-least-once of every push, which no order of the steps takes away. The final name
is the last step so that this is as short as it can be: a rename, then the answer.
A request of more than one buffer file (more than 8 MiB of events) is final when its
first file is, and so a process that dies between two of its renames has stored a
part of it.

Files of an earlier version have no provisional name: such a file was written under
its own name at once, and what told it apart was an announcement in the database
(`RuntimeState.arriving`), made before the file was written and ended in the
transaction that put it on the list. That is still gone by for a file under its own
name, and each object is still announced:

    final, announced, not on      a file of an earlier version that nobody was told
    the list                      of: its request was refused and the file could not
                                  be removed, or its process was killed. It is not
                                  indexed, and the next look removes it, once no
                                  request can be at work on it (`_given_up`): after
                                  that no database, however old, finds it.
    final, not announced, not     the database knows nothing of the file. Written by
    on the list, never read       this version, it was accepted. Written by an earlier
                                  one, under a database that is older than the file,
                                  that cannot be told any more. To lose events a
                                  sender was told are stored is the greater harm, so
                                  the file is indexed, and health says so.

`look` goes through the folder of a push connection, hour by hour from where the last
look ended, when the process first runs the connection and every `LOOK_SECONDS` after
that. It does not wait for a restore to be announced: a place on the list that was lost
for any reason is found. Of a file that is on no list and has no record of a read it
asks the index first: every event names its file (`_file`). What the index holds of the
file is written down as read, so that the file is read on after those events and not
from its start. A file the index holds nothing of is put on the list as it is.

Where each look ends is kept with the connection (`STATE_KEY`): everything in the hours
before `from` is on the list, read, or decided. It goes back with the database when
that is restored, and so the look after a restore covers what was written since the
backup. It never passes the oldest file that still waits, so a place on the list that
is lost later is found as well. Until a process has looked through a connection, the
retention of landed objects deletes nothing of it at or after that hour (`unsettled`).

`trailgrep restore` leaves a note in the store it restored
(`trailgrep.server.restored`), with the part `buffers` open. A request that was at work
while the backup was written is announced in the backup, and was answered 200 after it:
at the first look after a restore the announcements that came back with the database
are dropped, and their files are asked about like any file the database does not know.
Such a file has its own name when its request was accepted, and a provisional one when
it was not. That look comes before anything of the connection is indexed, and asks
about the files the restored list names as well: one that waited when the backup was
written may have been indexed since.
The part is settled when every push connection that runs has looked through its folder
to the end since the restore (`settle`). Until then health names the part by itself.

A pull and a stream connection are not looked through. Their position is saved in the
same database as their list, and goes back with it: the vendor is asked again from the
position before the page, and the stream is read again from before the batch. A file
of theirs that no list names holds events that come a second time, and it is left
where it is.

`TRAILGREP_CONNECTIONS_ARRIVING_SECONDS` (10 to 86400, default 600) is how long a
request may be at work between the announcement of a file and its final name, counted
from the end of the hour the file is in, and
`TRAILGREP_CONNECTIONS_UNLISTED_SECONDS` (60 to 604800, default 3600) how often a
folder is looked through. Both are read when the program starts. A provisional file
that no look reaches, because its connection is paused or deleted, is deleted by the
retention of landed objects, when that is on (`landed.sweep`).
"""

from __future__ import annotations

import os
import time
from datetime import datetime, timezone
from typing import Any, Dict, Iterable, List, Mapping, Optional, Tuple

from trailgrep.core.flatten import LONG_VALUE_BYTES
from trailgrep.engine import EngineError
from trailgrep.engine.contract import exact_total
from trailgrep.ingest import DONE, PARTIAL, FileRecord
from trailgrep.ingest.push import object_key

from . import landed
from .ingestrules import collect_prefix
from .state import GIVEN_UP

HOUR = 3600.0
#: How long a request may be at work between the announcement of a buffer object and
#: the list. An hour is settled for good only when it is over for that long.
ARRIVING_VARIABLE = "TRAILGREP_CONNECTIONS_ARRIVING_SECONDS"
DEFAULT_ARRIVING_SECONDS = 600.0
ARRIVING_LEAST, ARRIVING_MOST = 10.0, 86400.0
#: How often the folder of a push connection is looked through, after the look a
#: process makes when it first runs the connection.
LOOK_VARIABLE = "TRAILGREP_CONNECTIONS_UNLISTED_SECONDS"
DEFAULT_LOOK_SECONDS = 3600.0
LOOK_LEAST, LOOK_MOST = 60.0, 7 * 86400.0
#: What one run does of a look, so that a folder of years does not hold up the files
#: that wait: no further hour is begun after this many hours, after this many objects,
#: or when this many files were asked about. The look goes on in the next run from
#: where it stopped.
LOOK_HOURS = 24 * 14
LOOK_OBJECTS = 20000
ASK_PER_RUN = 500
#: File names in one question to the index.
ASK_FILES = 100
#: Where a connection's state keeps where its look ended: `{"from": the hour, as epoch
#: seconds, before which every file is settled, "at": when the folder was last looked
#: through to its end, "restore": the restore it last looked for (when that ran, as the
#: note says it), "open": true while the look for that restore has not reached the end,
#: "reached": the hour that look goes on from}`.
STATE_KEY = "unlisted"
#: Where it keeps what its health says of the files that were taken in: `{"at", "files",
#: "file"}` (`sentence`).
NOTE_KEY = "unlisted_taken"
NOTE_SECONDS = 24 * HOUR
#: Where it keeps the buffer objects that are on its list while their files have not
#: got their final names (`finishing`): the keys. They are not counted as waiting.
FINISHING_KEY = "finishing"
#: The part of a restore that is settled here (`trailgrep.server.restored`).
PART = "buffers"
#: Files named in one line of the log.
_NAMED = 3


def _seconds(variable: str, default: float, least: float, most: float) -> float:
    """A number of seconds from the environment: the default when the variable is not
    set, is no number or is outside `least` to `most`."""
    text = os.environ.get(variable, "").strip()
    try:
        found = float(text) if text else default
    except ValueError:
        return default
    return found if least <= found <= most else default


ARRIVING_SECONDS: float = _seconds(ARRIVING_VARIABLE, DEFAULT_ARRIVING_SECONDS,
                                   ARRIVING_LEAST, ARRIVING_MOST)
LOOK_SECONDS: float = _seconds(LOOK_VARIABLE, DEFAULT_LOOK_SECONDS, LOOK_LEAST, LOOK_MOST)


def _hour(when: float) -> float:
    return float(int(when) // int(HOUR) * int(HOUR))


def _names(keys: List[str]) -> str:
    more = len(keys) - _NAMED
    return ", ".join(keys[:_NAMED]) + (" and %d more" % (more,) if more > 0 else "")


# -- the restore that is being finished --------------------------------------------------

def _restore(svc: Any) -> Optional[str]:
    """The restore whose part `buffers` is open, by when it ran as its note says it;
    None when no restore waits for the buffers. Imported here: the server package
    imports the connections."""
    worker = getattr(svc, "worker", None)
    if getattr(worker, "restore_over", False):
        return None
    from trailgrep.server import restored
    found = restored.pending(svc.store)
    if found is None or PART not in found["open"]:
        # A restore needs the server stopped: none begins while this process runs.
        if worker is not None:
            worker.restore_over = True
        return None
    return found["restored_at"] or "at an unknown time"


def restoring(svc: Any, record: Any) -> bool:
    """Whether a restore waits for this connection to look through its folder. Until
    it has, nothing of the connection is indexed: the look writes down first what the
    index holds already."""
    name = _restore(svc)
    return name is not None and not _looked(svc.state.get(record.id).get(STATE_KEY), name)


def _looked(saved: Any, name: str) -> bool:
    """Whether a connection with this saved look has looked through its folder to the
    end for the restore `name`."""
    return isinstance(saved, dict) and saved.get("restore") == name \
        and not saved.get("open")


def settle(svc: Any) -> bool:
    """Say that the buffer files of a restore are taken in, once every push connection
    that runs has looked through its folder to the end since the restore. True when it
    was said now. A paused connection is not waited for: it looks through its folder
    when it runs again, with or without a note, and until then retention keeps what it
    has not looked at (`unsettled`)."""
    name = _restore(svc)
    if name is None:
        return False
    for record in svc.store.list_all("connections"):
        body = record.body
        if body.get("method") != "push" or body.get("status") == "paused":
            continue
        if not _looked(svc.state.get(record.id).get(STATE_KEY), name):
            return False
    from trailgrep.server import restored
    if not restored.settle(svc.store, PART):
        return False
    svc.app.log("connections: every push connection that runs has looked through its "
                "buffer files since the restore. What the restored database did not name "
                "and the index did not hold is on the lists of what waits to be indexed.")
    return True


def settle_safely(svc: Any) -> bool:
    """`settle` for the service tick: it never raises, and the next tick asks again."""
    try:
        return settle(svc)
    except Exception as err:  # noqa: BLE001 - the tick goes on
        svc.app.log("connections: whether the buffer files of the restore are taken in "
                    "could not be settled: %s: %s" % (type(err).__name__, err))
        return False


def unsettled(svc: Any) -> Dict[str, float]:
    """For the retention of landed objects: collect prefix of a push connection to the
    hour, as epoch seconds, from which its buffer files are not settled. A file at or
    after that hour may be one that no list names yet, and is not deleted.

    Only the connections that this process has not looked through to the end: the
    database may be older than their files, and nothing has compared the two yet. A
    connection that was never looked through has the hour 0. Once this process has
    looked through a connection, what is not on its list is read or decided."""
    looked = getattr(getattr(svc, "worker", None), "looked", None) or {}
    found: Dict[str, float] = {}
    for record in svc.store.list_all("connections"):
        body = record.body
        if body.get("method") != "push" or not body.get("collect_rule_id") \
                or record.id in looked:
            continue
        saved = svc.state.get(record.id).get(STATE_KEY)
        start = saved.get("from") if isinstance(saved, dict) else None
        if isinstance(start, bool) or not isinstance(start, (int, float)):
            start = 0.0
        found[collect_prefix(body["collect_rule_id"])] = float(start)
    return found


def sentence(state: Mapping[str, Any], now: float) -> Optional[str]:
    """What a connection's health says of buffer files that were taken in during the
    last day; None when there were none."""
    note = state.get(NOTE_KEY)
    if not isinstance(note, dict):
        return None
    try:
        files, at = int(note.get("files") or 0), float(note.get("at") or 0)
    except (TypeError, ValueError):
        return None
    if files <= 0 or now - at >= NOTE_SECONDS:
        return None
    return ("%d buffer file%s in Trailgrep's store that no list of this connection named "
            "%s put on the list and indexed in the last 24 hours%s. A database that is "
            "older than its buffer files (a restore, a lost `connections.db`) is what "
            "leaves such a file. If one of them was written for a request that was never "
            "answered and that its sender sent again, its events are stored twice."
            % (files, "" if files == 1 else "s", "was" if files == 1 else "were",
               " (%s is one)" % (note.get("file"),) if note.get("file") else ""))


# -- objects that the database does not know ---------------------------------------------

def due(worker: Any, record: Any, now: float) -> bool:
    """Whether the folder of this connection is to be looked through in this run: this
    process has not looked through it to its end yet, or did so `LOOK_SECONDS` ago."""
    last = worker.looked.get(record.id)
    return last is None or not 0 <= now - last < LOOK_SECONDS


def _folder(body: Any) -> Optional[str]:
    """`collect/<collect rule id>/<source folder>/`, under which the buffer files of a
    connection are written (`trailgrep.ingest.push.object_key`)."""
    rule_id = body.get("collect_rule_id")
    if not rule_id:
        return None
    key = object_key(collect_prefix(rule_id), body.get("source_type") or "",
                     datetime(2000, 1, 1, tzinfo=timezone.utc), "x")
    return "/".join(key.split("/")[:3]) + "/"


def _first_hour(store: Any, folder: str) -> Optional[float]:
    """The hour of the oldest buffer file in the folder. The hour is part of the key,
    and a listing is in key order, so it is the first file that is listed."""
    for info in store.list(folder):
        found = landed.landed_hour(info.key)
        if found is not None:
            return found[2]
    return None


def _held(search: Any, index: str, keys: List[str]) -> int:
    """How many events of these files the index holds. Exactly: an answer for a part
    of the index is an error, and the look is tried again."""
    try:
        return exact_total(search([index], {
            "size": 0, "track_total_hits": True,
            "query": {"bool": {"filter": [{"terms": {"_file": keys}}]}}}))
    except EngineError as err:
        if getattr(err, "status", None) == 404:
            return 0    # no such index yet: nothing was ever indexed into it
        raise


def _ask(svc: Any, index: str, infos: List[Any]) -> Dict[str, int]:
    """Ask the index how many events of each of these files it holds: key to count,
    for the files it holds events of.

    An engine that cannot be asked, and a name too long to be in an index as a whole,
    leave the question open; such a file is counted with those the index holds nothing
    of, because indexing it is the lesser harm."""
    search = getattr(svc.app.engine, "search", None)
    if search is None:
        return {}
    askable = [info.key for info in infos
               if len(info.key.encode("utf-8", "surrogatepass")) < LONG_VALUE_BYTES]
    found: Dict[str, int] = {}
    for at in range(0, len(askable), ASK_FILES):
        part = askable[at:at + ASK_FILES]
        total = _held(search, index, part)
        if not total:
            continue
        for key in part:
            count = total if len(part) == 1 else _held(search, index, [key])
            if count:
                found[key] = count
    return found


def _records(live: Any, infos: List[Any]) -> Dict[str, List[FileRecord]]:
    """What is on record for these objects, each under whatever etag the store had for
    it (see `Worker._earlier`): key to records."""
    inner, rule_id = live.files.inner, live.plan.rule.id
    many = getattr(inner, "versions_of", None)
    if many is not None:
        return many(rule_id, [info.key for info in infos])
    one = getattr(inner, "versions", None)
    found: Dict[str, List[FileRecord]] = {}
    for info in infos:
        seen = one(rule_id, info.key) if one is not None \
            else [inner.get(rule_id, info.key, info.etag)]
        seen = [item for item in seen if item is not None]
        if seen:
            found[info.key] = seen
    return found


def _furthest(worker: Any, live: Any, key: str,
              found: Iterable[FileRecord]) -> Optional[FileRecord]:
    """Of the records of one object the one that got furthest. An answer of the engine
    that is still outstanding is asked for first (`Worker._sent`)."""
    best: Optional[FileRecord] = None
    for seen in found:
        if seen.pending is not None:
            seen = worker._sent(live, key, seen.etag) or seen
        if best is None or (seen.status == DONE, seen.events) > (
                best.status == DONE, best.events):
            best = seen
    return best


def _left_behind(state: Any, record: Any, live: Any, folder: str, now: float) -> int:
    """Delete the files that push requests of this connection left under a provisional
    name, once their hour is over for `ARRIVING_SECONDS`: no request can be at work
    on them any more. Returns how many were deleted.

    None of them was accepted, whatever the database says or has forgotten. A request
    that is at work after all that time finds its file gone and is refused. A file
    whose object is on the list is left to the run that reads the list (`finishing`).
    One that cannot be deleted stays; it is not indexed, and the next look tries
    again."""
    names: Dict[str, str] = {}
    for info in live.store.list(landed.provisional_folder(folder)):
        key = landed.provisional_object(info.key)
        found = landed.landed_hour(key) if key is not None else None
        if found is not None and found[2] + HOUR + ARRIVING_SECONDS <= now:
            names[info.key] = key
    if not names:
        return 0
    listed = state.listed(record.id, sorted(names.values()))
    removed = 0
    for name in sorted(names):
        if names[name] in listed:
            continue
        try:
            live.store.delete(name)
        except Exception:  # noqa: BLE001 - it is not indexed; the next look
            continue
        removed += 1
    return removed


def _given_up(state: Any, record: Any, live: Any, now: float) -> int:
    """Remove the buffer files that the database knows were never accepted, under
    whatever name they are: those written down as given up, which are of requests
    that were refused and whose files could not be removed then; and those that were
    announced `HOUR + ARRIVING_SECONDS` ago and never put on the list, which are of
    requests whose process was killed. Returns how many files were removed.

    An earlier version wrote such a file under its own name, and only what is written
    down here tells it from a file that was accepted: a restore of an older database
    would take it in. So it is removed while that is still known.

    An object that is still on its way after all that time is given up first
    (`RuntimeState.withdraw`): from then on it cannot be put on the list, and a
    request that is at work on it after all is refused. That an object was given up
    is kept for a day (`RuntimeState.removed_arriving`). A file that cannot be removed
    stays as it is, and is tried again by the next look."""
    found = state.arrivals(record.id, before=now - HOUR - ARRIVING_SECONDS)
    late = [key for key, mark in found.items() if not mark]
    given = set(state.withdraw(record.id, late)) if late else set()
    keys = sorted(key for key, mark in found.items() if mark == GIVEN_UP or key in given)
    if not keys:
        return 0
    listed = state.listed(record.id, keys)
    store = live.store
    gone: List[str] = []
    removed = 0
    for key in keys:
        if key in listed:
            continue  # refused, and neither the list nor the file could be taken back
        try:
            for name in (landed.provisional_key(key), key):
                if store.exists(name):
                    store.delete(name)
                    removed += 1
        except Exception:  # noqa: BLE001 - written down as given up; the next look
            continue
        gone.append(key)
    state.removed_arriving(record.id, gone, now)
    return removed


def finishing(worker: Any, connection_id: str, live: Any, missing: List[str],
              now: float) -> List[str]:
    """Of the buffer objects that are on the list of a push connection and not in the
    store: those that are really missing. The others are there under their provisional
    names, and are left out of the run.

    Such an object is of a request that is between the list and the final name, at
    this moment, or was when its process was killed. It is not missing, and it is not
    indexed: nobody was told that it is stored. While its hour is not over for
    `ARRIVING_SECONDS` the request may be at work, and the object waits; they are
    noted on `live.finishing`, for the connection's health. After that it is given
    up. The provisional file is deleted first, which stops a request that is at work
    after all (`trailgrep.objstore.move`): an object that has its own name by then
    was accepted and stays on the list, and any other is taken off it.

    A request can take its step between the look for the object and this one. Then
    the provisional file is not there either: the object has its own name now, and
    the next run reads it; or the request was refused, which takes the object off the
    list before it deletes the file. Neither is missing."""
    store, state = live.store, worker.svc.state
    rest: List[str] = []
    waiting: List[str] = []
    dropped: List[str] = []
    for key in missing:
        found = landed.landed_hour(key)
        name = landed.provisional_key(key)
        if found is None:
            rest.append(key)
        elif not store.exists(name):
            if not store.exists(key) and state.listed(connection_id, [key]):
                rest.append(key)
        elif found[2] + HOUR + ARRIVING_SECONDS > now:
            waiting.append(key)
        else:
            store.delete(name)
            if not store.exists(key):
                dropped.append(key)
    if dropped:
        state.remove_pending(connection_id, dropped)
        worker.svc.app.log(
            "connections: %s: %d buffer file(s) were on the list of what waits to be "
            "indexed and never got their final names (%s): the request that wrote them "
            "was not answered, or was refused. They are taken off the list and out of "
            "the store, and nothing of them is indexed."
            % (connection_id, len(dropped), _names(dropped)))
    if live.finishing is not None:
        live.finishing.extend(key for key in waiting if key not in live.finishing)
    return rest


def note_finishing(svc: Any, connection_id: str, saved: Any, waiting: List[str]) -> None:
    """Keep, for the connection's health, which objects on its list wait for their
    final names (`FINISHING_KEY`): they are not counted as waiting to be indexed.
    Written only when it changed. Never raises: the count is then off by them until
    the next run."""
    before = sorted(str(key) for key in saved) if isinstance(saved, list) else []
    if before == sorted(waiting):
        return
    try:
        svc.state.update(connection_id, **{FINISHING_KEY: sorted(waiting) or None})
    except Exception:  # noqa: BLE001 - the next run writes it
        pass


def waiting_count(state: Any, connection_id: str, saved: Mapping[str, Any]) -> int:
    """How many buffer objects of a connection wait to be indexed: those on its list,
    without the ones whose files have not got their final names (`finishing`)."""
    noted = saved.get(FINISHING_KEY)
    count = state.pending_count(connection_id)
    if isinstance(noted, list) and noted and count:
        count -= len(state.listed(connection_id, noted))
    return max(0, count)


def _hour_settled(worker: Any, record: Any, live: Any, folder: str, hour: float,
                  restoring: bool, budget: Dict[str, int], counts: Dict[str, Any]) -> None:
    """Settle the buffer files of one hour: when this returns, every file of the hour
    is on the list, read, on its way or decided.

    restoring: this is the look after a restore. The restored database is then older
    than the index for the files it names as well: a file that waited when the backup
    was written, or was read in part, may have been indexed since. So every file that
    the database does not call done is asked about, also one that is on the list, and
    what the index holds of it is written down before it is read."""
    svc, state = worker.svc, worker.svc.state
    prefix = folder + time.strftime("%Y/%m/%d/%H/", time.gmtime(hour))
    infos = [info for info in live.store.list(prefix)
             if landed.landed_hour(info.key) is not None]
    budget["objects"] += len(infos)
    if not infos:
        return
    keys = [info.key for info in infos]
    # The announcements first: one that ends between the two questions has put its
    # object on the list.
    arriving = set(state.arrivals(record.id, keys))
    listed = set(state.listed(record.id, keys))
    rest = [info for info in infos
            if info.key not in arriving and (restoring or info.key not in listed)]
    if not rest:
        return
    records = _records(live, rest)
    back: List[Any] = []
    ask: List[Tuple[Any, Optional[FileRecord]]] = []
    for info in rest:
        seen = _furthest(worker, live, info.key, records.get(info.key) or ())
        if seen is not None and (seen.status == DONE or worker._tried_out(live, seen)):
            continue
        if seen is None or restoring:
            ask.append((info, seen))
        else:
            # Read in part, or failed, and not on the list: nothing would read it on.
            back.append(info)
    budget["asked"] += len(ask)
    holds = _ask(svc, live.plan.rule.index, [info for info, _ in ask]) if ask else {}
    taken: List[Any] = []
    inside: List[Any] = []
    for info, seen in ask:
        count = holds.get(info.key, 0)
        if count > (seen.events if seen is not None else 0):
            # What the index holds of the file was sent before the database forgot
            # it. The file is read on after those events (`FileRecord.events`).
            live.files.inner.put(FileRecord(
                rule_id=live.plan.rule.id, key=info.key, etag=info.etag, status=PARTIAL,
                events=count, raw_bytes=seen.raw_bytes if seen is not None else 0,
                bad_records=seen.bad_records if seen is not None else 0,
                rejected=seen.rejected if seen is not None else 0))
            if info.key in listed:
                counts["moved"] += 1
            else:
                inside.append(info)
        elif info.key not in listed:
            (taken if seen is None else back).append(info)
    if taken or back or inside:
        state.add_pending(record.id, [info.key for info in taken + back + inside])
    counts["taken"] += len(taken)
    counts["back"] += len(back)
    counts["held"] += len(inside)
    counts["files"].extend(info.key for info in taken)


def _note(body: Dict[str, Any], now: float, taken: int, example: Optional[str]) -> None:
    """Keep, for the connection's health, how many files were taken in during the last
    day (`sentence`)."""
    before = body.get(NOTE_KEY)
    if not isinstance(before, dict) or now - float(before.get("at") or 0) >= NOTE_SECONDS:
        before = {}
    files = int(before.get("files") or 0) + taken
    if not files:
        body.pop(NOTE_KEY, None)
        return
    body[NOTE_KEY] = {"at": now if taken or not before else before.get("at"),
                      "files": files, "file": example or before.get("file")}


def look(worker: Any, record: Any, live: Any, now: float) -> int:
    """Look through the folder of a push connection for buffer files that are on no
    list, from where the last look ended. Returns how many were put on the list.

    One call does a bounded part (`LOOK_HOURS`, `LOOK_OBJECTS`, `ASK_PER_RUN`), and
    where it stopped is saved, also when the engine or the store fails half way: the
    error goes on to the run, which is tried again like any other."""
    svc, state = worker.svc, worker.svc.state
    folder = _folder(record.body)
    if folder is None:
        return 0
    saved = state.get(record.id).get(STATE_KEY)
    saved = saved if isinstance(saved, dict) else {}
    start = saved.get("from")
    if isinstance(start, bool) or not isinstance(start, (int, float)):
        # Never looked through, or the database is a new one: from the oldest file.
        start = _first_hour(live.store, folder)
    last = _hour(now)
    start = last if start is None else min(_hour(float(start)), last)
    name = _restore(svc)
    waits = name is not None and not _looked(saved, name)
    if waits and saved.get("restore") == name:
        # The look after the restore goes on where its last run stopped, also past
        # files that wait: it has asked about those.
        reached = saved.get("reached")
        if isinstance(reached, (int, float)) and not isinstance(reached, bool):
            start = min(max(start, _hour(float(reached))), last)
    elif waits:
        # The first look since the restore. What is announced here came back with the
        # database: a request that was at work while the backup was written, and that
        # was answered after it. Its file is asked about like one the database does
        # not know. What a refused request left behind stays given up.
        state.forget_arriving(record.id, [key for key, mark in
                                          state.arrivals(record.id).items() if not mark])
    counts: Dict[str, Any] = {"taken": 0, "back": 0, "held": 0, "moved": 0, "files": [],
                              "left": 0}
    budget = {"objects": 0, "asked": 0}
    hour, hours = start, 0
    failed: Optional[BaseException] = None
    try:
        # What was never accepted goes first: by what the database knows of it, and
        # by its name. Neither is among the files that the hours below take in.
        counts["left"] += _given_up(state, record, live, now)
        counts["left"] += _left_behind(state, record, live, folder, now)
        while hour <= last and hours < LOOK_HOURS and budget["objects"] < LOOK_OBJECTS \
                and budget["asked"] < ASK_PER_RUN:
            _hour_settled(worker, record, live, folder, hour, waits, budget, counts)
            hour += HOUR
            hours += 1
    except Exception as err:  # noqa: BLE001 - raised below, once the place is saved
        failed = err
    complete = hour > last
    # An hour is settled for good only when no request can still write into it, and
    # when nothing of it or of a later hour waits: a place on the list that is lost
    # from now on is of a file at or after the mark.
    mark = min(hour, _hour(now - ARRIVING_SECONDS))
    try:
        oldest = landed.landed_hour(state.first_pending(record.id) or "")
        if oldest is not None:
            mark = min(mark, oldest[2])

        def change(body: Dict[str, Any]) -> None:
            kept: Dict[str, Any] = {"from": mark}
            at = now if complete else saved.get("at")
            if at is not None:
                kept["at"] = at
            restore = name if name is not None else saved.get("restore")
            if restore is not None:
                kept["restore"] = restore
            if waits and not complete:
                kept["open"], kept["reached"] = True, hour
            body[STATE_KEY] = kept
            _note(body, now, counts["taken"], (counts["files"] or [None])[0])
        state.mutate(record.id, change)
    except Exception:  # noqa: BLE001 - the next look starts where this one did
        if failed is None:
            raise
    if counts["taken"] or counts["back"] or counts["held"] or counts["moved"]:
        svc.app.log(
            "connections: %s (%s): %d buffer file(s) were in Trailgrep's store and on no "
            "list of what waits to be indexed. The index held events of %d of them, and "
            "those are written down as read that far. %d had been read in part and are "
            "read on. %d were not in the index and are put on the list%s. If one of "
            "those is of a request that was not answered and that its sender sent "
            "again, its events are stored twice.%s"
            % (record.body.get("name"), record.id,
               counts["taken"] + counts["back"] + counts["held"], counts["held"],
               counts["back"], counts["taken"],
               ": " + _names(counts["files"]) if counts["files"] else "",
               " Of %d file(s) on the list the index held more than the restored "
               "database had written down, and they are read on from there."
               % (counts["moved"],) if counts["moved"] else ""))
    if counts["left"]:
        svc.app.log(
            "connections: %s (%s): %d buffer file(s) of push requests that were never "
            "accepted were removed from Trailgrep's store: the requests were refused, "
            "or their process was killed before the answer. Nothing of them was indexed."
            % (record.body.get("name"), record.id, counts["left"]))
    if failed is not None:
        raise failed
    if complete:
        worker.looked[record.id] = now
    return counts["taken"] + counts["back"] + counts["held"]


__all__ = ["ARRIVING_SECONDS", "ARRIVING_VARIABLE", "ASK_FILES", "ASK_PER_RUN",
           "DEFAULT_ARRIVING_SECONDS", "DEFAULT_LOOK_SECONDS", "FINISHING_KEY", "LOOK_HOURS",
           "LOOK_OBJECTS", "LOOK_SECONDS", "LOOK_VARIABLE", "NOTE_KEY", "NOTE_SECONDS", "PART",
           "STATE_KEY", "due", "finishing", "look", "note_finishing", "restoring", "sentence",
           "settle", "settle_safely", "unsettled", "waiting_count"]
