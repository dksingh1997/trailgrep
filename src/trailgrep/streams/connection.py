"""One run of a stream connection: read the stream into buffer files, index the files.

`run_stream` is what the worker of the connections service calls for a connection whose
method is `stream` (`trailgrep.connections.runner.Worker._run_stream`). It holds what a
stream needs beyond a push: the reads, what a read failure may and may not stop, and
what happens to a buffer file that is lost before it was indexed.

    settle    once for each reader, before its first read: the buffer files a reader
              before it wrote down and did not get to save the positions of
              (`StreamRunner.reconcile`). It was stopped between the write of a file
              and the write of the positions after it, or the checkpoint store
              refused that second write. A file of them that waits to be indexed is
              kept, and its events are left out of what is read again; one that does
              not wait was never handed on, and is taken away.
    read      up to `STREAM_STEPS` reads. The error of one partition or shard (the
              source marks it `partial`) does not end them: the others are read on,
              and the worker runs the connection again as soon as after any first
              failure, however long that partition stays unreadable. Such an error
              that waits to be said when the reads end is said by this run, not by
              the next one; and a read that a limit of the stream cut short is
              followed by the next one at once.
    say       records the stream itself left unread (dropped by its retention before
              they were read, not decodable) are written to the server's log and kept
              with the connection for a day, where its health shows them (`LOSS_KEY`).
    restore   a buffer file whose events were read again is written again under its key.
    index     the files that wait are indexed, also when a read failed; not a file
              whose positions are not saved yet, which waits for the run that saves
              them. A file that is not in the store, or is not what was written, is
              read again from the stream: the reader goes back to the places of its
              events and takes exactly those (`StreamRunner.read_again`), so nothing is
              lost and nothing is stored twice. That holds too for a file the store
              still calls what it called it when it was written (the same etag) and
              that gives other events all the same, a file a disk filled with nothing
              after a power cut: the engine takes such a file to its end without an
              error, so the number of events it got is held against the number that
              was written. Where the stream cannot be read again from a position the
              file is looked for and given up as before, as a failed file.

A run that could not read, could not index, lost events or had to read a file again
ends as a failed run that says so; what it did store stays stored.

A run that is told to stop (`Live.stop` of the worker: the service stops, or the process
lost the worker lease) ends before its next read. What it read is in buffer files and
the positions behind them are committed; the next run indexes them.
"""

from __future__ import annotations

import os
from typing import Any, Dict, List, Optional

#: How many lost buffer files of one connection are read again from the stream at the
#: same time. Their events are held in memory until the files are written again.
REREAD_VARIABLE = "TRAILGREP_STREAM_REREAD_FILES"
DEFAULT_REREAD_FILES = 4
REREAD_FILES_MOST = 64
#: Where a connection's state keeps what its stream left unread, for its health:
#: `{"at", "records", "unknown", "text"}`.
LOSS_KEY = "stream_loss"
#: How long that is said, and within how long of each other such losses are added up.
LOSS_SECONDS = 24 * 3600.0
#: More than any connection has buffer files waiting: all of them are asked for.
_EVERY = 1 << 62


def _reread_files() -> int:
    """`TRAILGREP_STREAM_REREAD_FILES`, read once when the program starts: a whole
    number from 1 to `REREAD_FILES_MOST`; the default when it is not set or is no such
    number."""
    text = os.environ.get(REREAD_VARIABLE, "").strip()
    try:
        found = int(text) if text else DEFAULT_REREAD_FILES
    except ValueError:
        found = DEFAULT_REREAD_FILES
    if found < 1:
        found = DEFAULT_REREAD_FILES
    return min(found, REREAD_FILES_MOST)


REREAD_FILES: int = _reread_files()


def run_stream(worker: Any, record: Any, live: Any, now: float) -> None:
    """One run of the stream connection `record`. worker: the connections worker;
    live: what it built for the connection (`live.stream` is the `StreamRunner`)."""
    from trailgrep.connections import runner as running
    stream, buffer = live.stream, live.buffer
    failed: Optional[BaseException] = None
    stored, reads, idle = stream.stats.events, 0, 0
    if not stream.reconciled:
        try:
            with buffer.lock:
                stream.reconcile(worker.svc.state.pending(record.id, _EVERY))
        except Exception as err:  # noqa: BLE001 - raised at the end of the run
            failed = err  # nothing is read before this went through
    for _ in range(2 * running.STREAM_STEPS if failed is None else 0):
        if reads >= running.STREAM_STEPS or live.stop.is_set():
            break
        replays = stream.stats.replays
        try:
            with buffer.lock:
                added = stream.step()
        except Exception as err:  # noqa: BLE001 - raised at the end of the run
            failed = failed or err
            if getattr(err, "partial", False):
                # One partition or shard. The call that says so read nothing, so it
                # is not one of the reads of this run: the next one takes the others.
                continue
            break
        reads += 1
        if stream.blocked:
            failed = failed or IOError("the object store refused a write: %s"
                                       % (stream.stats.last_error,))
            break
        if added or stream.stats.replays != replays:
            idle = 0
            continue
        if failed is None and stream.failing:
            continue  # the error of one partition waits: this run says it, not the next
        if stream.more:
            continue  # a limit of the stream cut the read short: more is there now
        # A read that brought nothing ends the run. While a stretch is read a second
        # time one such read is passed over: the first one may only find where the
        # stretch begins now.
        idle += 1
        if idle > (1 if stream.reading_again else 0):
            break
    if getattr(failed, "partial", False) and stream.stats.events == stored:
        # Nothing else was read beside the part that failed: the run waits after it
        # like any run that failed (the worker waits less after one that is `partial`).
        try:
            failed.partial = False  # type: ignore[union-attr]
        except Exception:  # noqa: BLE001 - an error that takes no mark waits as it is
            pass
    _say_unread(worker.svc, record, stream, now)
    if live.stop.is_set():
        # The run was told to stop (`Live.stop`). What it read is in buffer files that
        # are on the list of what waits, and the positions behind them are committed:
        # the next run indexes them. This one writes no file again and indexes none.
        return
    # What waits is indexed whatever the reads met: it is stored, and a stream that
    # cannot be read may stay so for long. A failure here is the one the run reports.
    said = _restore(worker, record, live, stream, now)
    said.extend(_index(worker, record, live, stream, now))
    if failed is not None:
        raise failed
    if said:
        raise running.BufferGone(" ".join(said), running.BUFFER_FIX)


def _loss(svc: Any, record: Any, now: float, records: Optional[int], text: str) -> None:
    """Write down that events of the stream were not read, or not indexed, for good:
    in the server's log, and with the connection, where its health shows it."""
    svc.app.log("connections: %s (%s): %s" % (record.body.get("name"), record.id, text))

    def change(state: Dict[str, Any]) -> None:
        before = state.get(LOSS_KEY)
        if not isinstance(before, dict) or now - float(before.get("at") or 0) >= LOSS_SECONDS:
            before = {}
        earlier = int(before.get("records") or 0)
        total = earlier + int(records or 0)
        shown = text
        if earlier and records:
            shown += " That makes %d in the last 24 hours." % (total,)
        state[LOSS_KEY] = {"at": now, "records": total, "text": shown,
                           "unknown": bool(before.get("unknown")) or records is None}
    svc.state.mutate(record.id, change)


def _say_unread(svc: Any, record: Any, stream: Any, now: float) -> None:
    """Take the source's notes about records it left unread and write them down."""
    for note in stream.gaps():
        _loss(svc, record, now, note.get("records"), str(note.get("text") or ""))
        # One by one: when the next one cannot be written down, this one is not said,
        # and not counted, a second time by the next run.
        stream.gaps_taken(1)


def _give_up(worker: Any, record: Any, live: Any, stream: Any, key: str) -> None:
    """A buffer file whose events are gone for good: off the list, counted as a file
    that failed."""
    svc = worker.svc
    svc.state.remove_pending(record.id, [key])
    stream.forget([key])
    svc.state.mutate(record.id, lambda state: state.update(
        failed_objects=int(state.get("failed_objects") or 0) + 1))
    if live.quality is not None:
        live.quality["failed_objects"] += 1
        live.quality["examples"]["failed_objects"] = {"file": key}


def _holds(store: Any, key: str, found: Dict[str, Any]) -> Optional[List[bytes]]:
    """The ids of the events a buffer file in the store holds, when it holds, to its
    end, what its record says was written: as many events, with the same digest of
    their ids. None when it is not there, or is something else."""
    from trailgrep.connections.runtime import buffer_ids, unpack_ids
    from trailgrep.streams.runner import digest_of
    have = buffer_ids(store, key)
    if have is None:
        return None
    if "sum" not in found:
        # Written down by an earlier version, event by event; or not at all.
        ids = found.get("ids")
        return have if not isinstance(ids, str) or have == unpack_ids(ids) else None
    if len(have) != int(found.get("n") or 0) or digest_of(have) != found.get("sum"):
        return None
    return have


class _Item(dict):
    """One buffer file of a stream as `Worker._look` wants it: `key`, `etag`, and
    `ids`, the events it must hold to be the file that was written. The record of a
    stream's file does not list them (it would grow with every event that waits): it
    has their number and a digest. So `ids` is looked up when it is asked for, which is
    when the file is in the store under another etag or failed too often: what the
    file holds when that is what was written, and no events when it is not."""

    def __init__(self, store: Any, key: str, found: Dict[str, Any]):
        dict.__init__(self, key=key, etag=str(found.get("etag") or ""))
        self._store, self._found = store, found
        #: The engine's record of the file when it took it to its end and got another
        #: number of events than were written into it (`_short`).
        self.short: Any = None

    @property
    def written(self) -> int:
        """How many events were written into the file."""
        return int(self._found.get("n") or 0)

    def short_of(self, seen: Any) -> bool:
        """Whether the engine took the file to its end and has another number of
        events of it than were written into it."""
        from trailgrep.ingest.state import DONE
        return seen is not None and seen.status == DONE and "n" in self._found \
            and int(seen.events) != self.written

    def __getitem__(self, name: str) -> Any:
        if name == "ids" and not dict.__contains__(self, name):
            from trailgrep.connections.runtime import pack_ids
            have = _holds(self._store, dict.__getitem__(self, "key"), self._found)
            dict.__setitem__(self, name, pack_ids(have or []))
        return dict.__getitem__(self, name)


def _restore(worker: Any, record: Any, live: Any, stream: Any, now: float) -> List[str]:
    """Write again the buffer files whose events were read again from the stream.
    Returns what the run has to say: nothing for a file that came back whole."""
    from trailgrep.connections.runtime import event_id
    from trailgrep.streams.runner import digest_of
    svc = worker.svc
    said: List[str] = []
    for key in list(stream.restored):
        got = stream.restored[key]
        found = stream.described(key)
        if found is None or _holds(live.store, key, found) is not None:
            # It was indexed or given up since it was asked for, or it is in the store
            # again as it was written (a disk that was mounted again): it is not
            # written over with what the stream still had of it.
            stream.restored.pop(key, None)
            continue
        etag = str(found.get("etag") or "")
        # Raises while the engine cannot tell what it has of the file: the events
        # stay in `restored` and the next run comes back here.
        seen = worker._sent(live, key, etag) if etag else None
        have = seen.events if seen is not None else 0
        events, missing = got["events"], int(got["missing"])
        if not missing:
            # The same events in the same order: read on after what the engine has.
            made = worker._rewrite(live, {"key": key, "etag": etag, "ids": None,
                                          "events": have}, events)
            stream.describe(key, etag=made["etag"])
            svc.app.log(
                "connections: %s (%s): the buffer file %s was read again from the stream "
                "(%d events) and written again%s."
                % (record.body.get("name"), record.id, key, len(events),
                   "; the %d the engine has of it are not sent again" % (have,)
                   if have else ""))
        elif events:
            # Not all of them came again, so which of them the engine has cannot be
            # told: what came is indexed.
            made = worker._rewrite(live, {"key": key, "etag": etag, "ids": None, "events": 0},
                                   events)
            ids = [event_id(event) for event in events]
            stream.describe(key, etag=made["etag"], n=len(ids), sum=digest_of(ids))
            text = ("The buffer file %s was lost before it was indexed, and the stream "
                    "gave only %d of its %d events again: %d events are not indexed."
                    % (key, len(events), len(events) + missing, missing))
            if have:
                text += (" %d of its events were indexed before it was lost, and which "
                         "cannot be told, so up to %d events are stored twice."
                         % (have, min(have, len(events))))
            _loss(svc, record, now, missing, text)
            said.append(text)
        else:
            _give_up(worker, record, live, stream, key)
            text = ("The buffer file %s was lost before it was indexed, and the stream "
                    "does not give its events again (%s): %d events are not indexed%s. "
                    "The file is given up."
                    % (key, "it holds other events where they were, as a stream does "
                       "that was deleted and made again" if got.get("other")
                       else "it does not hold them any more", missing,
                       ", beyond the %d that were indexed before it was lost" % (have,)
                       if have else ""))
            _loss(svc, record, now, missing, text)
            said.append(text)
        stream.restored.pop(key, None)
    return said


def _index(worker: Any, record: Any, live: Any, stream: Any, now: float) -> List[str]:
    """Index the buffer files that wait. Returns what the run has to say: about files
    that are read again from the stream, and about files that are given up."""
    from dataclasses import replace

    from trailgrep.connections import runner as running
    from trailgrep.ingest.state import PARTIAL
    svc, connection_id = worker.svc, record.id
    keys = svc.state.pending(connection_id, running.PENDING_PER_RUN)
    if not keys:
        stream.forget()  # nothing waits, so nothing that is written down is needed
        return []
    ready: List[Any] = []
    items: Dict[str, Any] = {}
    finished: List[str] = []
    lost: List[Any] = []
    plain: List[str] = []
    back: set = set()
    said: List[str] = []
    try:
        for key in keys:
            if live.stop.is_set():
                return said  # told to stop: the files wait as they are, on the list
            found = stream.described(key)
            if found is None:
                plain.append(key)  # written before files were described: as it was
                continue
            if "etag" not in found:
                # The positions after its events are not saved yet. Indexed now, and
                # the reader stopped before they are, its events would be read again
                # with nothing left that says they are indexed.
                continue
            etag = str(found.get("etag") or "")
            item = _Item(live.store, key, found)
            info = worker._look(live, item)
            if item["etag"] != etag:
                stream.describe(key, etag=item["etag"])  # it was put back, as it is now
            if item["where"] == running.FINISHED:
                finished.append(key)
            elif item["where"] != running.READY:
                lost.append(item)
            else:
                ready.append(info)
                items[key] = item
        if finished:
            svc.state.remove_pending(connection_id, finished)
        if ready:
            try:
                worker._index(connection_id, live, ready, now)
            finally:
                for info in ready:
                    item = items[info.key]
                    seen = live.files.inner.get(live.plan.rule.id, info.key, item["etag"])
                    if worker._tried_out(live, seen):
                        # Given up as a file that cannot be read, and it is in the
                        # store and not what was written: read again instead.
                        again = worker._unreadable(live, item)
                    else:
                        # Taken to its end, without an error, with another number of
                        # events than were written into it: when it is not what was
                        # written (the store calls it the same), it is not indexed.
                        again = item.short_of(seen) and worker._unreadable(live, item)
                        item.short = seen if again else None
                    if again:
                        svc.state.add_pending(connection_id, [info.key])
                        back.add(info.key)
                        lost.append(item)
        asked: List[str] = []
        room = REREAD_FILES - len(stream.reading_again) - len(stream.restored)
        for item in lost:
            key = item["key"]
            waiting = key in stream.reading_again or key in stream.restored
            if not waiting and room <= 0:
                asked.append(key)  # in a later run; it stays on the list
            elif stream.read_again(key):
                asked.append(key)
                room -= 0 if waiting else 1
            elif item.short is not None:
                # This stream cannot go back, and the file is there: looked for as it
                # was before, it would be found, and taken for indexed.
                have = int(item.short.events)
                missing = max(0, item.written - have)
                _give_up(worker, record, live, stream, key)
                back.discard(key)
                text = ("The buffer file %s is in Trailgrep's store and does not hold what "
                        "was written into it: it gave %d of its %d events, and this stream "
                        "cannot be read again from where the others were: %d events are "
                        "not indexed. The file is given up." % (key, have, item.written,
                                                               missing))
                _loss(svc, record, now, missing, text)
                said.append(text)
                continue
            else:
                plain.append(key)  # this stream cannot go back: looked for, given up
                continue
            if item.short is not None:
                # The engine has it as a file that is at its end. It is not: what is
                # written again under its key is read on after what the engine has.
                live.files.inner.put(replace(item.short, status=PARTIAL, updated_at=0.0))
        if plain:
            worker._ingest(connection_id, live, plain, now)
    finally:
        # What left the list needs no description any more. A file that was put back
        # on it is at its end now, which can be past what one run looks at.
        still = set(svc.state.pending(connection_id, running.PENDING_PER_RUN)) | back
        stream.forget([key for key in keys if key not in still])
    if asked:
        said.append(
            "%d buffer file(s) of this stream are not in Trailgrep's store, or cannot be "
            "read to their end, or do not hold what was written (%s%s). Their events are "
            "read again from the stream, from the position before them, and only those "
            "events (%d files at a time): nothing is lost and nothing is stored twice."
            % (len(asked), asked[0],
               " and %d more" % (len(asked) - 1,) if len(asked) > 1 else "", REREAD_FILES))
    return said


__all__ = ["DEFAULT_REREAD_FILES", "LOSS_KEY", "LOSS_SECONDS", "REREAD_FILES",
           "REREAD_VARIABLE", "run_stream"]
