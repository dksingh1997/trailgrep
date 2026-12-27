"""The two chunk writers of the built-in engine, through the engine.

One process ingests the events of a file into a new index in a local folder, once with
the Python writer (`TRAILGREP_CHUNK_NATIVE_WRITE=off`), once with the library on one
thread and once with the library on as many threads as it takes by itself. The three
take turns for `--rounds` rounds and the fastest ingest of each is kept. After every
ingest the index is asked the same questions, and the run stops when an index answers
or weighs differently from the others.

    native/build.sh
    PYTHONPATH=src:. python3 -m bench.harness.chunk_writer out.json events.jsonl ...

The files hold one event a line, as `python3 -m bench.harness.chunk_tradeoffs prepare`
writes them. See bench/results/chunk-writer-native.md.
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


def ingest_once(events: Sequence[Dict[str, Any]], folder: str, settings: Dict[str, str],
                wanted: str, batch: int) -> Dict[str, Any]:
    """One ingest into a new index under `settings`: its times, its sizes and what the
    index answers."""
    from trailgrep.engine import open_engine
    from trailgrep.engine.chunk import native, store

    spent = [0.0]
    inner = store.Formats.encode

    def encode(self: Any, *args: Any, **kwargs: Any) -> Any:
        began = time.perf_counter()
        try:
            return inner(self, *args, **kwargs)
        finally:
            spent[0] += time.perf_counter() - began

    kept = dict((name, os.environ.get(name)) for name in (WRITE, THREADS))
    shutil.rmtree(folder, ignore_errors=True)
    store.Formats.encode = encode       # type: ignore[assignment]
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
            storage = engine.storage(INDEX)
            if storage["events"] != len(events):
                raise RuntimeError("the index holds %d of %d events"
                                   % (storage["events"], len(events)))
            said = answers(engine, events)
        finally:
            engine.close()
        after = native.written()
    finally:
        store.Formats.encode = inner    # type: ignore[assignment]
        for name, value in kept.items():
            os.environ.pop(name, None)
            if value is not None:
                os.environ[name] = value
    return {"ingest_seconds": round(seconds, 3),
            "ingest_cpu_seconds": round(now.ru_utime + now.ru_stime
                                        - used.ru_utime - used.ru_stime, 3),
            "writer_seconds": round(spent[0], 3),
            "chunks_written_by_the_library": after[0] - wrote[0],
            "chunks_left_to_python": after[1] - wrote[1],
            "chunk_bytes": storage["chunks"], "word_index_bytes": storage["token_index"],
            "answers": said}


def compare(paths: Sequence[str], most: int = 40000, batch: int = 8000, rounds: int = 3,
            scratch: Optional[str] = None, say: Any = None) -> Dict[str, Any]:
    """The record of a run over the files `paths`."""
    from trailgrep.engine.chunk import native

    if not native.writes():
        raise RuntimeError("the native chunk writer is not in use: build the library with "
                           "native/build.sh, and leave TRAILGREP_CHUNK_NATIVE and %s unset"
                           % WRITE)
    made = scratch is None
    scratch = scratch or tempfile.mkdtemp(prefix="trailgrep-chunk-writer-")
    rows = []
    try:
        for path in paths:
            events = events_of(path, most)
            raw = sum(len(json.dumps(event, separators=(",", ":"))) for event in events)
            best: Dict[str, Dict[str, Any]] = {}
            for _ in range(max(1, rounds)):
                for name, wanted, settings in MODES:
                    got = ingest_once(events, os.path.join(scratch, "index"), settings, wanted,
                                      batch)
                    for other in best.values():
                        for key in ("answers", "chunk_bytes", "word_index_bytes"):
                            if other[key] != got[key]:
                                raise RuntimeError("%s: %s differs between the writers"
                                                   % (os.path.basename(path), key))
                    if name not in best or got["ingest_seconds"] < best[name]["ingest_seconds"]:
                        best[name] = got
            row = {"file": os.path.basename(path), "events": len(events), "event_bytes": raw,
                   "chunk_bytes": best["python_writer"]["chunk_bytes"],
                   "word_index_bytes": best["python_writer"]["word_index_bytes"],
                   "same_answers": True, "same_chunk_and_word_index_bytes": True}
            for name, _, _ in MODES:
                row[name] = dict((key, value) for key, value in best[name].items()
                                 if key not in ("answers", "chunk_bytes", "word_index_bytes"))
            rows.append(row)
            if say is not None:
                say("%s: %d events, %.1f MB" % (row["file"], len(events), raw / 1e6))
                for name, _, _ in MODES:
                    say("  %-27s ingest %6.2f s  cpu %6.2f s  writer %6.2f s" % (
                        name, row[name]["ingest_seconds"], row[name]["ingest_cpu_seconds"],
                        row[name]["writer_seconds"]))
    finally:
        if made:
            shutil.rmtree(scratch, ignore_errors=True)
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
    parser.add_argument("--scratch", default=None, help="a folder for the index of each turn")
    args = parser.parse_args(argv)
    record = compare(args.files, args.events, args.batch, args.rounds, args.scratch,
                     say=lambda line: print(line, flush=True))
    with open(args.output, "w", encoding="utf-8") as out:
        json.dump(record, out, indent=1, sort_keys=True)
        out.write("\n")
    return 0


if __name__ == "__main__":
    sys.exit(main())
