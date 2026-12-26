"""Sizing experiments for the chunk engine: what a search costs with other sizes.

Three questions, each a subcommand, all against the S3 stand-in of `s3_standin.py`:

    readers   How many worker processes should a search node have? One node is started
              with 1, 2, 4, ... processes on the same index and the same searches run.
    layout    How many events should a chunk hold, and how many chunks a segment? The
              source is ingested with `TRAILGREP_CHUNK_ROWS` and
              `TRAILGREP_CHUNK_SEGMENT_CHUNKS` set, and the index is weighed and searched:
              bucket requests, bytes fetched, chunks read, seconds, with a filled cache
              and with an empty one, behind a stand-in with no added latency and behind
              one that adds latency to every request.
    (writers) How many worker processes should an ingest node have? That is
              `cluster.py ingest --nodes 1 --workers N`, run for several N.

Everything runs on one machine, so "more processes than cores" is measured against the
cores of that machine. Run from the repository root:

    PYTHONPATH=src:. python3 -m bench.harness.sizing layout --rows 8000 --segment-chunks 64 ...
"""

from __future__ import annotations

import argparse
import datetime
import json
import os
import shutil
import subprocess
import sys
import time
from typing import Any, Dict, List, Optional, Tuple

from bench.harness import cluster

#: label, query, whether it is bounded to the busiest day of the index.
LAYOUT_QUERIES = [
    ("one event by its id", "_index={index} _id={id}", False),
    ("a word in one event", '_index={index} "{rare}"', False),
    ("a word in 0.2% of the events", "_index={index} CreateKeyPair | stats count()", False),
    ("a field value in 6% of the events, counted",
     "_index={index} errorCode=AccessDenied | stats count()", False),
    ("newest 100 events with a common word", "_index={index} AccessDenied", False),
    ("top values, the busiest day",
     "_index={index} | stats count() as n by eventName | sort -n | head 10", True),
    ("top values, all events",
     "_index={index} | stats count() as n by eventName | sort -n | head 10", False),
]

READER_QUERIES = [
    ("top values, all events",
     "_index={index} | stats count() as n by eventName | sort -n | head 10"),
    ("a field value, counted", "_index={index} errorCode=AccessDenied | stats count()"),
    ("phrase", '_index={index} "not authorized to perform"'),
]


class Counted(object):
    """Counts the chunks the searches of this process open, here or in its workers: the
    chunks handed to the workers for a scan, and the chunks this process opened itself.
    A chunk a worker scanned and this process then read rows from counts twice."""

    def __init__(self) -> None:
        from trailgrep.engine.chunk import fanout, search

        self.sent = 0
        self.opened: set = set()
        fan_scan, view_init = fanout.Fan.scan, search._View.__init__
        counted = self

        def scan(fan: Any, body: Any, items: Any) -> Any:
            found = fan_scan(fan, body, items)
            if found is not None:
                counted.sent += len(items)
            return found

        def init(view: Any, chunk: Any, info: Any, index: str) -> None:
            counted.opened.add(id(info))
            view_init(view, chunk, info, index)

        fanout.Fan.scan = scan
        search._View.__init__ = init

    def take(self) -> int:
        chunks = self.sent + len(self.opened)
        self.sent = 0
        self.opened = set()
        return chunks


def _engine(url: str, cache: str, workers: int, **more: Any) -> Any:
    from trailgrep.engine import open_engine

    shutil.rmtree(cache, ignore_errors=True)
    return open_engine("chunk", url, scan_workers=workers, cache_dir=cache, **more)


def _use(standin: str) -> None:
    os.environ.update(cluster.environment(standin))


def _timed(query: Any, engine: Any, window: Optional[Tuple[int, int]]) -> Tuple[float, Any]:
    from trailgrep.query import execute

    start, end = window if window else (None, None)
    began = time.perf_counter()
    out = execute(query, engine, start, end, limit=100, max_scan=10 ** 9)
    return (time.perf_counter() - began) * 1000.0, out


def _matched(out: Any) -> Any:
    meta = out.meta if isinstance(out.meta, dict) else dict(vars(out.meta))
    return meta.get("matched")


def _facts(args: Any, cache: str) -> Dict[str, Any]:
    """An id, a word that is in one event, and the busiest day, found by searching."""
    from trailgrep.query import execute, parse

    _use(args.standin)
    engine = _engine(args.engine_url, cache, args.workers)
    try:
        found = execute(parse("_index=%s CreateKeyPair | head 1" % args.index), engine, None,
                        None, limit=1)
        event = found.events[0]
        days = execute(parse("_index=%s | timechart span=1d count() as n" % args.index),
                       engine, None, None, limit=5000, max_scan=10 ** 9)
        best = max(days.rows, key=lambda row: row[-1] or 0)
        day = str(best[0])[:10]
        start = int(datetime.datetime.strptime(day, "%Y-%m-%d").replace(
            tzinfo=datetime.timezone.utc).timestamp())
        return {"id": event["_id"], "rare": event.get("eventID") or event["_id"],
                "day": day, "day_events": best[-1], "window": (start, start + 86400)}
    finally:
        engine.close()


def _sweep(args: Any, cache: str) -> int:
    """Delete now the segments a merge replaced, which otherwise stay for the grace period:
    until they are gone a search on an empty cache reads the footer of each of them, and
    that would be counted here as a cost of the sizes. Gives the segments that are left."""
    _use(args.standin)
    engine = _engine(args.engine_url, cache, 0, grace_seconds=0)
    try:
        folder = engine._folder(args.index)
        with folder.locked() as held:
            if held:
                folder.sweep()
        return len(folder.segments())
    finally:
        engine.close()


def layout(args: Any) -> Dict[str, Any]:
    folder = os.path.abspath(args.scratch)
    shutil.rmtree(folder, ignore_errors=True)
    os.makedirs(folder)
    out: Dict[str, Any] = {"chunk_rows": args.rows, "segment_chunks": args.segment_chunks,
                           "workers": args.workers, "batch_events": args.batch_events}
    if not args.keep:
        # Written by ingest nodes that read the two sizes from their environment.
        env = cluster.environment(None, TRAILGREP_CHUNK_ROWS=str(args.rows),
                                  TRAILGREP_CHUNK_SEGMENT_CHUNKS=str(args.segment_chunks),
                                  PYTHONPATH="src:.")
        report = os.path.join(folder, "ingest.json")
        words = [sys.executable, "-m", "bench.harness.cluster", "ingest", "--source", args.source,
                 "--engine-url", args.engine_url, "--index", args.index, "--nodes", "1",
                 "--workers", str(args.ingest_workers), "--batch-events",
                 str(args.batch_events), "--scratch", os.path.join(folder, "ingest"), "--fresh",
                 "--compact", "--standin", args.standin, "--out", report]
        if args.expect:
            words += ["--expect", str(args.expect)]
        with open(os.path.join(folder, "ingest.log"), "wb") as log:
            code = subprocess.call(words, env=env, stdout=log, stderr=log)
        if code:
            raise SystemExit("the ingest failed: see %s" % folder)
        with open(report, encoding="utf-8") as handle:
            done = json.load(handle)
        out["ingest"] = dict((name, done.get(name)) for name in (
            "wall_seconds", "mb_per_second", "cpu_seconds_per_gb", "raw_bytes", "events_in_index",
            "events_twice", "segments_after_ingest", "merge_seconds", "segments_after_merge",
            "index_bytes_after_merge", "ok"))
        out["ingest"]["bucket_requests"] = done.get("requests")
    out["segment_objects"] = _sweep(args, os.path.join(folder, "cache-sweep"))
    _use(args.standin)
    engine = _engine(args.engine_url, os.path.join(folder, "cache-look"), 0)
    try:
        stored = engine.storage(args.index)
        live = engine._folder(args.index).live()
        rows = sorted(info.rows for segment in live for info in segment.chunks)
        raw = (out.get("ingest") or {}).get("raw_bytes") or args.raw_bytes
        out["index"] = dict(
            stored, raw_ratio=round(stored["total"] / float(raw), 4) if raw else None,
            chunks_per_segment=round(len(rows) / float(len(live) or 1), 1),
            events_per_chunk_median=rows[len(rows) // 2] if rows else 0,
            bytes_per_chunk=int(stored["chunks"] / float(len(rows) or 1)),
            token_index_bytes_per_segment=int(stored["token_index"] / float(len(live) or 1)))
    finally:
        engine.close()
    facts = _facts(args, os.path.join(folder, "cache-facts"))
    out["busiest_day"] = {"day": facts["day"], "events": facts["day_events"]}
    from trailgrep.query import parse

    counted = Counted()
    results = []
    for label, text, bounded in LAYOUT_QUERIES:
        text = text.replace("{index}", args.index).replace("{id}", facts["id"]) \
            .replace("{rare}", facts["rare"])
        query = parse(text)
        window = facts["window"] if bounded else None
        item: Dict[str, Any] = {"label": label, "query": text}
        # Empty cache, no added latency; then the same cache, filled.
        _use(args.standin)
        engine = _engine(args.engine_url, os.path.join(folder, "cache"), args.workers)
        try:
            cluster.standin_stats(args.standin, reset=True)
            counted.take()
            cold_ms, found = _timed(query, engine, window)
            cold = cluster.standin_stats(args.standin)
            item.update({"matched": _matched(found), "chunks_read": counted.take(),
                         "cold_ms": round(cold_ms, 1), "cold_requests": cold.get("get", 0)
                         + cold.get("list", 0), "cold_bytes": cold.get("bytes_out")})
            item["warm_ms"] = round(min(_timed(query, engine, window)[0]
                                        for _ in range(args.repeat)), 1)
        finally:
            engine.close()
        # Empty cache again, behind the stand-in that makes every request take time.
        if args.slow:
            _use(args.slow)
            engine = _engine(args.engine_url, os.path.join(folder, "cache"), args.workers)
            try:
                item["cold_slow_ms"] = round(_timed(query, engine, window)[0], 1)
            finally:
                engine.close()
        results.append(item)
        print(json.dumps(item), flush=True)
    out["queries"] = results
    return out


def readers(args: Any) -> Dict[str, Any]:
    from trailgrep.query import parse

    folder = os.path.abspath(args.scratch)
    shutil.rmtree(folder, ignore_errors=True)
    os.makedirs(folder)
    key = os.urandom(16).hex()      # for this run only
    wanted = [item for item in READER_QUERIES
              if not args.only or item[0] in args.only.split(",")]
    runs = []
    for count in [int(text) for text in args.counts.split(",")]:
        run: Dict[str, Any] = {"processes": count, "queries": []}
        for mode, standin in (("fast", args.standin), ("slow", args.slow)):
            if not standin:
                continue
            _use(standin)
            node_args = argparse.Namespace(nodes=1, workers=count, standin=standin,
                                           engine_url=args.engine_url)
            nodes = cluster.Readers(node_args, os.path.join(folder, "n%d-%s" % (count, mode)),
                                    key)
            nodes.start()
            engine = _engine(args.engine_url, os.path.join(folder, "cache-planner"), 0,
                             search_nodes=nodes.urls, cluster_key=key)
            try:
                for number, (label, text) in enumerate(wanted):
                    query = parse(text.replace("{index}", args.index))
                    if mode == "slow":
                        if number:
                            break       # one search on empty caches is what this mode is for
                        ms, _ = _timed(query, engine, None)
                        run["cold_slow_ms"] = round(ms, 1)
                        run["cold_slow_query"] = label
                        continue
                    first_ms, found = _timed(query, engine, None)
                    repeat = 1 if count <= 2 else args.repeat
                    warm = min(_timed(query, engine, None)[0] for _ in range(repeat))
                    item = {"label": label, "first_ms": round(first_ms, 1),
                            "warm_ms": round(warm, 1), "matched": _matched(found)}
                    run["queries"].append(item)
                    print(json.dumps(dict(item, processes=count)), flush=True)
            finally:
                engine.close()
                nodes.stop()
        runs.append(run)
    return {"cores": os.cpu_count(), "runs": runs}


def main(argv: Optional[List[str]] = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__.split("\n")[0])
    commands = parser.add_subparsers(dest="command", required=True)
    for name in ("layout", "readers"):
        sub = commands.add_parser(name)
        sub.add_argument("--engine-url", required=True, metavar="URL")
        sub.add_argument("--index", required=True)
        sub.add_argument("--standin", required=True, metavar="URL",
                         help="the S3 stand-in with no added latency")
        sub.add_argument("--slow", metavar="URL",
                         help="a stand-in on the same folder that adds latency")
        sub.add_argument("--scratch", required=True, metavar="FOLDER")
        sub.add_argument("--out", metavar="FILE")
        sub.add_argument("--repeat", type=int, default=2)
        if name == "layout":
            sub.add_argument("--rows", type=int, required=True, help="events in a chunk")
            sub.add_argument("--segment-chunks", type=int, required=True,
                             help="the most chunks in a merged segment")
            sub.add_argument("--source", metavar="URL")
            sub.add_argument("--expect", type=int, default=0, metavar="EVENTS")
            sub.add_argument("--ingest-workers", type=int, default=8)
            sub.add_argument("--batch-events", type=int, default=16000,
                             help="events in one write request; a chunk holds no more than "
                                  "a request, so this has to be at least --rows")
            sub.add_argument("--workers", type=int, default=8,
                             help="worker processes of the searches")
            sub.add_argument("--keep", action="store_true",
                             help="the index is there already: only weigh and search it")
            sub.add_argument("--raw-bytes", type=int, default=0)
        else:
            sub.add_argument("--counts", default="1,2,4,8", help="processes of the node")
            sub.add_argument("--only", metavar="LABELS")
    args = parser.parse_args(argv)
    result = {"layout": layout, "readers": readers}[args.command](args)
    text = json.dumps(result, indent=1, sort_keys=True)
    if args.out:
        with open(args.out, "w", encoding="utf-8") as handle:
            handle.write(text + "\n")
    print(text)
    return 0


if __name__ == "__main__":
    sys.exit(main())
