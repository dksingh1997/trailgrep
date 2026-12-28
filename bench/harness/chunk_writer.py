"""The two chunk writers of the built-in engine, through the engine.

One process ingests the events of a file into a new index in a local folder, once with
the Python writer (`TRAILGREP_CHUNK_NATIVE_WRITE=off`), once with the library on one
thread and once with the library on as many threads as it takes by itself. The three
take turns for `--rounds` rounds and the fastest ingest of each is kept.

What a turn is held to, and the run stops where one fails:

  * the writer that was asked for wrote every chunk of the ingest. A turn in which
    the library left a chunk to the Python writer is no measurement of the library;
  * the index answers the same questions as the indexes of the other turns;
  * every event, read back from the chunks that were written, is the same event in
    the same place as in the other turns;
  * the chunks are the same bytes as in the other turns (their SHA-256, not their
    sizes). Where the library compresses with another zlib than Python does, bytes
    that differ are recorded and do not stop the run: see `native/README.md`.

    native/build.sh
    PYTHONPATH=src:. python3 -m bench.harness.chunk_writer out.json events.jsonl ...

The files hold one event a line, as `python3 -m bench.harness.chunk_tradeoffs prepare`
writes them. Each ingest goes into a folder of its own that the run makes (in
`--scratch`, or where temporary files go) and removes again; nothing else is touched
there. See bench/results/chunk-writer-native.md.
"""

from __future__ import annotations

import argparse
import hashlib
import json
import os
import platform
import resource
import shutil
import sys
import tempfile
import time
import zlib
from typing import Any, Dict, List, Optional, Sequence

WRITE = "TRAILGREP_CHUNK_NATIVE_WRITE"
THREADS = "TRAILGREP_CHUNK_WRITE_THREADS"
#: (name in the record, what `engine.writer` must say, the settings).
MODES = (("python_writer", "python", {WRITE: "off"}),
         ("native_writer_one_thread", "native", {WRITE: "auto", THREADS: "1"}),
         ("native_writer_auto_threads", "native", {WRITE: "auto", THREADS: "auto"}))
INDEX = "events"


def events_of(path: str, most: int) -> List[Dict[str, Any]]:
    events = []
    with open(path, encoding="utf-8") as lines:
        for line in lines:
            if len(events) >= most:
                break
            if line.strip():
                events.append(json.loads(line))
    if not events:
        raise RuntimeError("%s holds no events" % path)
    return events


def _digest(found: Dict[str, Any]) -> str:
    sources = [hit["_source"] for hit in found["hits"]["hits"]]
    return hashlib.sha256(json.dumps(sources, sort_keys=True).encode("utf-8")).hexdigest()


def answers(engine: Any, events: Sequence[Dict[str, Any]]) -> List[Any]:
    """What an index is held to: the count of its events, the newest of them, and for
    the first text field of the first event its most frequent values and the events
    of one value."""
    first = events[0]
    field = next((key for key, value in first.items()
                  if type(value) is str and not key.startswith("_")), None)
    found = engine.search([INDEX], {"query": {"match_all": {}}, "size": 1000,
                                    "track_total_hits": True, "sort": [{"_time": "desc"}]})
    seen = [found["hits"]["total"]["value"], _digest(found)]
    if field is not None:
        found = engine.search([INDEX], {"size": 0, "aggs": {"top": {"terms": {
            "field": field, "size": 20}}}})
        seen.append(json.dumps(found["aggregations"], sort_keys=True))
        found = engine.search([INDEX], {"query": {"term": {field: first[field]}}, "size": 50,
                                        "track_total_hits": True, "sort": [{"_time": "desc"}]})
        seen.extend([found["hits"]["total"]["value"], _digest(found)])
    return seen


def ingest_once(events: Sequence[Dict[str, Any]], home: str, settings: Dict[str, str],
                wanted: str, batch: int) -> Dict[str, Any]:
    """One ingest into a new index under `settings`: its times, its sizes, what the
    index answers and what its chunks hold. The index is in a new folder in `home`,
    which is removed again. `wanted` is the writer that has to write every chunk."""
    from trailgrep.engine import open_engine
    from trailgrep.engine.chunk import native, rows, store

    visible = rows.visible
    spent = [0.0, 0.0, 0.0]
    asked = [0]
    blobs: List[bytes] = []
    inner, as_json, hashes = store.Formats.encode, rows._AS_JSON, native.ascii_hashes

    def encode(self: Any, *args: Any, **kwargs: Any) -> Any:
        began = time.perf_counter()
        try:
            blob = inner(self, *args, **kwargs)
        finally:
            spent[0] += time.perf_counter() - began
        blobs.append(blob)
        return blob

    def text(row: Any) -> str:
        # The JSON text of a row, which the engine takes as it prepares the event and
        # only where the library writes: a part of what that writer costs.
        began = time.perf_counter()
        try:
            return as_json(row)
        finally:
            spent[1] += time.perf_counter() - began

    def keys(values: Any) -> Any:
        # The keys of the word index for the ASCII values of a chunk, which the
        # library makes where it writes the chunks. The Python tokenizer makes them
        # as it prepares each event, and that time is not told apart here.
        began = time.perf_counter()
        try:
            return hashes(values)
        finally:
            spent[2] += time.perf_counter() - began
            asked[0] += 1

    kept = dict((name, os.environ.get(name)) for name in (WRITE, THREADS))
    folder = tempfile.mkdtemp(prefix="index-", dir=home)
    store.Formats.encode = encode       # type: ignore[assignment]
    rows._AS_JSON = text
    native.ascii_hashes = keys
    try:
        for name in kept:
            os.environ.pop(name, None)
        os.environ.update(settings)
        wrote = native.written()
        engine = open_engine("chunk", folder, scan_workers=0)
        try:
            if engine.writer != wanted:
                raise RuntimeError("the %s writer was asked for and the engine has the %s one"
                                   % (wanted, engine.writer))
            engine.create_index(INDEX)
            used = resource.getrusage(resource.RUSAGE_SELF)
            began = time.perf_counter()
            for at in range(0, len(events), batch):
                part = events[at:at + batch]
                result = engine.ingest(INDEX, part)
                if result["ingested"] != len(part) or result["rejected"]:
                    raise RuntimeError("an ingest call took %r of %d events" % (result, len(part)))
            seconds = time.perf_counter() - began
            now = resource.getrusage(resource.RUSAGE_SELF)
            after = native.written()
            storage = engine.storage(INDEX)
            if storage["events"] != len(events):
                raise RuntimeError("the index holds %d of %d events"
                                   % (storage["events"], len(events)))
            said = answers(engine, events)
            # Every event as the chunks give it back, in the order they hold them.
            stored, count = hashlib.sha256(), 0
            for blob in blobs:
                for row in engine.formats.decode(blob).rows():
                    stored.update(json.dumps(visible(row), sort_keys=True, ensure_ascii=False)
                                  .encode("utf-8", "surrogatepass") + b"\n")
                    count += 1
            if count != len(events):
                raise RuntimeError("the chunks hold %d of %d events" % (count, len(events)))
        finally:
            engine.close()
    finally:
        store.Formats.encode = inner    # type: ignore[assignment]
        rows._AS_JSON = as_json
        native.ascii_hashes = hashes
        for name, value in kept.items():
            os.environ.pop(name, None)
            if value is not None:
                os.environ[name] = value
        shutil.rmtree(folder, ignore_errors=True)
    by_library, left = after[0] - wrote[0], after[1] - wrote[1]
    if wanted == "native" and (by_library != len(blobs) or left):
        raise RuntimeError("the library wrote %d of the %d chunks of an ingest and left %d to "
                           "the Python writer: that measures no native writer"
                           % (by_library, len(blobs), left))
    if wanted != "native" and (by_library or asked[0]):
        raise RuntimeError("the library wrote %d chunks and made the keys of %d in an ingest "
                           "that the %s writer was asked for" % (by_library, asked[0], wanted))
    return {"ingest_seconds": round(seconds, 3),
            "ingest_cpu_seconds": round(now.ru_utime + now.ru_stime
                                        - used.ru_utime - used.ru_stime, 3),
            "writer_seconds": round(spent[0] + spent[1], 3),
            "row_text_seconds": round(spent[1], 3),
            "key_seconds": round(spent[2], 3),
            "chunks_with_keys_from_the_library": asked[0],
            "chunks_written_by_the_library": by_library,
            "chunks_left_to_python": left,
            "chunks": [hashlib.sha256(blob).hexdigest() for blob in blobs],
            "chunk_bytes": storage["chunks"], "word_index_bytes": storage["token_index"],
            "stored_events": stored.hexdigest(), "answers": said}


#: What is the same in every turn over a file whichever writer wrote, and what the
#: record says of it. The chunks themselves are held to it where both sides compress
#: with the same zlib.
SAME = (("answers", "same_answers"), ("stored_events", "same_stored_events"),
        ("word_index_bytes", "same_word_index_size"))
#: What the record keeps of the fastest turn of a writer. `writer_seconds` is the time
#: inside `store.Formats.encode` and, for the library, the time to take the JSON text of
#: each row as the event is prepared (`row_text_seconds`, which is part of it).
#: `key_seconds` is the time the library took to make the keys of the word index for
#: the ASCII values of the chunks, which it does where it writes them; it is not part
#: of `writer_seconds`, and the Python tokenizer's time for the same keys is inside
#: the preparation of the events and not told apart.
TIMES = ("ingest_seconds", "ingest_cpu_seconds", "writer_seconds", "row_text_seconds",
         "key_seconds", "chunks_with_keys_from_the_library",
         "chunks_written_by_the_library", "chunks_left_to_python")


def compare(paths: Sequence[str], most: int = 40000, batch: int = 8000, rounds: int = 3,
            scratch: Optional[str] = None, say: Any = None) -> Dict[str, Any]:
    """The record of a run over the files `paths`. The indexes are made in a folder of
    the run's own, in `scratch` when one is named, and that folder is removed at the
    end: nothing that was in `scratch` before is read, changed or removed."""
    from trailgrep.engine.chunk import native

    if not native.writes():
        raise RuntimeError("the native chunk writer is not in use: build the library with "
                           "native/build.sh, and leave TRAILGREP_CHUNK_NATIVE and %s unset"
                           % WRITE)
    one_zlib = native.zlib_version() == zlib.ZLIB_RUNTIME_VERSION
    if scratch is not None:
        os.makedirs(scratch, exist_ok=True)
    home = tempfile.mkdtemp(prefix="trailgrep-chunk-writer-", dir=scratch)
    rows = []
    try:
        for path in paths:
            events = events_of(path, most)
            name_of = os.path.basename(path)
            raw = sum(len(json.dumps(event, separators=(",", ":"))) for event in events)
            best: Dict[str, Dict[str, Any]] = {}
            first: Optional[Dict[str, Any]] = None
            same_bytes = True
            for _ in range(max(1, rounds)):
                for name, wanted, settings in MODES:
                    got = ingest_once(events, home, settings, wanted, batch)
                    first = first or got
                    for key, _ in SAME:
                        if first[key] != got[key]:
                            raise RuntimeError("%s: %s differs between the writers"
                                               % (name_of, key))
                    if first["chunks"] != got["chunks"]:
                        if one_zlib:
                            raise RuntimeError("%s: the bytes of the chunks differ between the "
                                               "writers" % name_of)
                        same_bytes = False
                    if name not in best or got["ingest_seconds"] < best[name]["ingest_seconds"]:
                        best[name] = got
            assert first is not None
            row = {"file": name_of, "events": len(events), "event_bytes": raw,
                   "chunks": len(first["chunks"]), "chunk_bytes": first["chunk_bytes"],
                   "word_index_bytes": first["word_index_bytes"],
                   "chunks_sha256": hashlib.sha256(
                       "".join(first["chunks"]).encode("ascii")).hexdigest(),
                   "same_chunk_bytes": same_bytes}
            row.update((label, True) for _, label in SAME)
            for name, _, _ in MODES:
                row[name] = dict((key, best[name][key]) for key in TIMES)
            rows.append(row)
            if say is not None:
                say("%s: %d events, %.1f MB" % (row["file"], len(events), raw / 1e6))
                for name, _, _ in MODES:
                    say("  %-27s ingest %6.2f s  cpu %6.2f s  writer %6.2f s" % (
                        name, row[name]["ingest_seconds"], row[name]["ingest_cpu_seconds"],
                        row[name]["writer_seconds"]))
    finally:
        shutil.rmtree(home, ignore_errors=True)
    return {"settings": {"events_at_most": most, "batch_events": batch, "rounds": rounds,
                         "scan_workers": 0,
                         "modes": dict((name, settings) for name, _, settings in MODES)},
            "runtime": {"python": platform.python_version(), "machine": platform.machine(),
                        "system": platform.system(), "zlib_python": zlib.ZLIB_RUNTIME_VERSION,
                        "zlib_library": native.zlib_version()},
            "rows": rows}


def main(argv: Optional[Sequence[str]] = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__.split("\n\n")[0])
    parser.add_argument("output", help="the JSON file to write the record to")
    parser.add_argument("files", nargs="+", help="files of events, one JSON object a line")
    parser.add_argument("--events", type=int, default=40000, help="events read from each file")
    parser.add_argument("--batch", type=int, default=8000, help="events in an ingest call")
    parser.add_argument("--rounds", type=int, default=3, help="turns of each writer")
    parser.add_argument("--scratch", default=None,
                        help="a folder in which the run makes a folder of its own for the "
                             "indexes, and removes it again (default: where temporary files go)")
    args = parser.parse_args(argv)
    record = compare(args.files, args.events, args.batch, args.rounds, args.scratch,
                     say=lambda line: print(line, flush=True))
    with open(args.output, "w", encoding="utf-8") as out:
        json.dump(record, out, indent=1, sort_keys=True)
        out.write("\n")
    return 0


if __name__ == "__main__":
    sys.exit(main())
