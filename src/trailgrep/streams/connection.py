"""One run of a stream connection: read the stream into buffer files, index the files.

`run_stream` is what the worker of the connections service calls for a connection whose
method is `stream` (`trailgrep.connections.runner.Worker._run_stream`). It holds what a
stream needs beyond a push: the reads, what a read failure may and may not stop, and
what happens to a buffer file that is lost before it was indexed.

    read      up to `STREAM_STEPS` reads. The error of one partition or shard (the
              source marks it `partial`) does not end them: the others are read on,
              and the worker runs the connection again as soon as after any first
              failure, however long that partition stays unreadable.
    say       records the stream itself left unread (dropped by its retention before
              they were read, not decodable) are written to the server's log and kept
              with the connection for a day, where its health shows them (`LOSS_KEY`).
    restore   a buffer file whose events were read again is written again under its key.
    index     the files that wait are indexed, also when a read failed. A file that is
              not in the store, or is not what was written, is read again from the
              stream: the reader goes back to the position before its events and takes
              exactly those events (`StreamRunner.read_again`), so nothing is lost and
              nothing is stored twice. Where the stream cannot be read again from a
              position the file is looked for and given up as before, as a failed file.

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
    for _ in range(2 * running.STREAM_STEPS):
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
    again = _index(worker, record, live, stream, now)
    if failed is not None:
        raise failed
    if again:
        said.append(again)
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


def _restore(worker: Any, record: Any, live: Any, stream: Any, now: float) -> List[str]:
    """Write again the buffer files whose events were read again from the stream.
    Returns what the run has to say: nothing for a file that came back whole."""
    from trailgrep.connections.runtime import event_id, pack_ids
    svc = worker.svc
    said: List[str] = []
    for key in list(stream.restored):
        got = stream.restored[key]
        found = stream.described(key)
        if found is None or not worker._unreadable(live, {
                "key": key, "ids": found["ids"] if isinstance(found.get("ids"), str) else None}):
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
            made = worker._rewrite(live, {"key": key, "etag": etag, "ids": found.get("ids"),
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
            made = worker._rewrite(live, {"key": key, "etag": etag, "ids": "", "events": 0},
                                   events)
            stream.describe(key, etag=made["etag"],
                            ids=pack_ids(event_id(event) for event in events))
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
                    "does not give its events again (it does not hold them any more): "
                    "%d events are not indexed%s. The file is given up."
                    % (key, missing, ", beyond the %d that were indexed before it was "
                       "lost" % (have,) if have else ""))
            _loss(svc, record, now, missing, text)
            said.append(text)
        stream.restored.pop(key, None)
    return said


def _index(worker: Any, record: Any, live: Any, stream: Any, now: float) -> Optional[str]:
    """Index the buffer files that wait. Returns what the run has to say about files
    that are read again from the stream, or None."""
    from trailgrep.connections import runner as running
    svc, connection_id = worker.svc, record.id
    keys = svc.state.pending(connection_id, running.PENDING_PER_RUN)
    if not keys:
        stream.forget()  # nothing waits, so nothing that is written down is needed
        return None
    ready: List[Any] = []
    items: Dict[str, Dict[str, Any]] = {}
    finished: List[str] = []
    lost: List[Dict[str, Any]] = []
    plain: List[str] = []
    back: set = set()
    try:
        for key in keys:
            if live.stop.is_set():
                return None  # told to stop: the files wait as they are, on the list
            found = stream.described(key)
            if found is None:
                plain.append(key)  # written before files were described: as it was
                continue
            etag = str(found.get("etag") or "")
            item = {"key": key, "etag": etag,
                    "ids": found["ids"] if isinstance(found.get("ids"), str) else None}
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
                    # Given up as a file that cannot be read, and it is in the store
                    # and not what was written: read again instead.
                    item = items[info.key]
                    seen = live.files.inner.get(live.plan.rule.id, info.key, item["etag"])
                    if worker._tried_out(live, seen) and worker._unreadable(live, item):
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
            else:
                plain.append(key)  # this stream cannot go back: looked for, given up
        if plain:
            worker._ingest(connection_id, live, plain, now)
    finally:
        # What left the list needs no description any more. A file that was put back
        # on it is at its end now, which can be past what one run looks at.
        still = set(svc.state.pending(connection_id, running.PENDING_PER_RUN)) | back
        stream.forget([key for key in keys if key not in still])
    if not asked:
        return None
    return ("%d buffer file(s) of this stream are not in Trailgrep's store, or cannot be "
            "read to their end (%s%s). Their events are read again from the stream, from "
            "the position before them, and only those events (%d files at a time): "
            "nothing is lost and nothing is stored twice."
            % (len(asked), asked[0],
               " and %d more" % (len(asked) - 1,) if len(asked) > 1 else "", REREAD_FILES))


__all__ = ["DEFAULT_REREAD_FILES", "LOSS_KEY", "LOSS_SECONDS", "REREAD_FILES",
           "REREAD_VARIABLE", "run_stream"]
