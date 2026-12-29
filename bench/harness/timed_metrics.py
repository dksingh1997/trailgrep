"""Recompute metrics.json from a paired-kill timed capture, never from paced drill rates.

Existing captures are read-only. Optionally wrap a fresh controller with --record. Nothing from the query payload, bucket, or application log
is copied to the result. See regression.md for the recording contract.
"""

from __future__ import annotations

import argparse
import collections
import json
import math
import os
import subprocess
import time
import re
import statistics
from pathlib import Path

from . import evidence
from . import regression as gate


def _load(raw):
    return json.loads(raw, object_pairs_hook=gate._unique_keys)


def _rows(path):
    return [_load(line) for line in path.read_text().splitlines() if line.strip()]


def _writes(path):
    # The two stderr writers can interleave their prefixes. Normalize only
    # known WRITE/TIDY boundaries, never infer a missing value or drop a call.
    text = path.read_text()
    text = re.sub(r'^WRITE TIDY [0-9]+[.][0-9]+\n(?=\{"t": )', 'WRITE ', text, flags=re.M)
    text = re.sub(r'^(WRITE \{"t": [^\n]+\})TIDY\n [0-9]+[.][0-9]+$', r'\1', text, flags=re.M)
    calls = [_load(line.split(' ', 1)[1]) for line in text.splitlines()
             if line.startswith(('WRITE ', 'WRITETIDY ', 'TIDYWRITE '))]
    gate._require(len(calls) == text.count("WRITE") and calls, "missing or damaged write log")
    return calls


def _dist(values):
    samples = sorted(v * 1000 for v in values)
    gate._require(samples and all(map(gate._positive, samples)), "invalid call durations")
    return dict(n=len(samples), p50_ms=round(statistics.median(samples), 2),
                p95_ms=round(samples[math.ceil(len(samples) * .95) - 1], 2),
                max_ms=round(max(samples), 2))


def _perf(rows):
    elapsed = max(r["at"] for r in rows) - min(r["t"] for r in rows)
    by_query = collections.defaultdict(list)
    for row in rows:
        gate._require(row.get("exact") is True and row.get("partial") is False
                      and "error" not in row and row["at"] >= row["t"], "unverified search")
        by_query[row["query"]].append(row["seconds"])
    return dict(_dist(r["seconds"] for r in rows), seconds=round(elapsed, 4),
                qps=round(len(rows) / elapsed, 4), partial=0, errors=0, inexact=0,
                queries={key: _dist(values) for key, values in sorted(by_query.items())})


def _check_answers(parts, source):
    expected = dict(source["groups"], count=source["events"], group=source["events"], id=1,
                    word=source["create"], filtered=source["denied"], recent=source["denied"])
    pages = {}
    for phase, rows in parts.items():
        for row in rows:
            key = row["query"]
            want = expected[key]
            gate._require(row["matched"] == want, "wrong oracle total")
            if key == "group":
                gate._require(len(row["groups"]) == row["rows"] == len(source["groups"])
                              and {r["eventName"]: r["n"] for r in row["groups"]} == source["groups"],
                              "wrong group counts")
            elif key in ("count", "filtered") or phase == "varied":
                gate._require(row["n"] == want and row["rows"] == 1, "wrong count result")
            else:
                gate._require(row["rows"] == min(100, want) and row["fingerprint"]
                              and pages.setdefault(key, row["fingerprint"]) == row["fingerprint"],
                              "wrong or unstable page")
    return len(pages)


def record(root: Path, oracle: Path, tree: Path, command: list[str]) -> None:
    """Run the lab controller against a clean checkout and bind inputs at recording time."""
    source = _load(oracle.read_text())
    commit = evidence.checkout(tree)
    root.mkdir(parents=True, exist_ok=False)
    (root / "revision").write_text(commit + "\n")
    event = dict(action="revision", commit=commit, t=time.time(), oracle=evidence.digest(source))
    events = root / "events.jsonl"
    events.write_text(json.dumps(event) + "\n")
    subprocess.run(command, cwd=tree, check=True, env=dict(
        os.environ, PYTHONPATH=os.pathsep.join([str(tree.resolve() / "src"), str(tree.resolve())]),
        TRAILGREP_CAPTURE_DIR=str(root.resolve()), TRAILGREP_ORACLE_FILE=str(oracle.resolve())))
    if evidence.checkout(tree) != commit or _load(oracle.read_text()) != source:
        raise gate.EvidenceError("checkout or inventory changed during recording")
    with (root / "capture.json").open("x") as stream:
        json.dump(evidence.capture(root, "revision", source), stream, sort_keys=True)


def _capture(root, source, events):
    commit = (root / "revision").read_text().strip()
    inputs = evidence.capture(root, "revision", source)
    gate._require(evidence.revision(commit) and events and events[0].get("action") == "revision"
                  and sum(e.get("action") == "revision" for e in events) == 1
                  and events[0]["commit"] == commit and events[0]["oracle"] == inputs["oracle"]
                  and _load((root / "capture.json").read_text()) == inputs,
                  "mismatched timed capture or revision")
    return commit, inputs


def analyze(root: Path, oracle: Path) -> dict:
    source = _load(oracle.read_text())
    gate._counts(source, "oracle", events=gate.EVENTS, files=gate.FILES, raw_bytes=gate.RAW_BYTES,
                 source_sha256_matches=gate.FILES)
    log = root / "logs"
    events = _rows(root / "events.jsonl")
    commit, inputs = _capture(root, source, events)
    codes = {e["role"]: e["rc"] for e in events if e["action"] == "exit"}

    def one(action, role=None):
        found = [e for e in events if e["action"] == action and (role is None or e["role"] == role)]
        gate._require(len(found) == 1, "missing or duplicate " + action)
        return found[0]

    def data(name, multiline=False):
        gate._require(codes[name] == 0, "unsuccessful recorded command")
        path = log / (name + ".out")
        return _load(path.read_text()) if multiline else _rows(path)

    def queries(name, count=None):
        rows = []
        for suffix in range(count or 1):
            series = [r for r in data(name + (str(suffix) if count else "")) if "query" in r]
            gate._require(series, "missing query stream")
            last = {}
            for row in series:
                key = row["query"]
                if name in ("mixed", "drill"):
                    gate._require(row["matched"] >= last.get(key, 0), "decreasing live counts")
                    last[key] = row["matched"]
            rows.extend(series)
        return rows

    for action in ("bench_complete", "steady_complete", "pressure_complete", "restarted", "stopped"):
        one(action)
    gate._require(one("field_audit")["rc"] == 0, "failed field audit")
    health = data("health")[-1]
    workers = [node["workers"] for node in health["checks"]]
    gate._require(all(node["ok"] is True for node in health["checks"]), "unhealthy readers")
    # This recording protocol uses six writers, fixed batching and job layout.
    cfg = dict(rows=health["rows"], compression=health["compression"], workers_per_reader=workers,
               writers=6, batch=16000, lease_seconds=30, partitions=64)
    start = min(one("start", "writer%d" % n)["t"] for n in range(cfg["writers"]))
    done = one("writers_complete")
    seconds = done["t"] - start
    mixed, drills = queries("mixed", 2), queries("drill", 2)
    kills = []
    for event in (e for e in events if e["action"] == "killed"):
        w, r, stamp = event["role"], event["reader"], event["t"]
        begin = one("kill_requested", w)["t"]
        recovery = one("start", r + "r")["t"]
        window = [row for row in mixed + drills if row["t"] <= recovery and row["at"] >= begin]
        reroutes = [dict(calls=x["fan"]["failed"], chunks=x["fan"]["moved_chunks"],
                         exact=x["exact"], partial=x["partial"])
                    for x in window if x.get("fan", {}).get("failed")]
        interrupted = sum(line.startswith("AT_SCAN ") for line in (log / (r + ".err")).read_text().splitlines())
        kills.append(dict(phase=event["phase"], writer=w, reader=r, writer_exit=codes[w],
                          reader_exit=codes[r], interrupted_scans=interrupted, window_queries=len(window),
                          overlapping_queries=sum(x["t"] <= stamp for x in window), reroutes=reroutes,
                          replacement_reader_start_s=round(recovery - stamp, 3)))
    calls = [row for name in ("writer", "replacement") for path in log.glob(name + "*.err")
             for row in _writes(path)]
    gate._require(all("error" not in r and r["rejected"] == 0 for r in calls), "write failures")
    write = dict(completed=True, seconds=round(seconds, 3), events_s=round(gate.EVENTS / seconds, 2),
                 writer_codes=done["codes"], successful_logged_events=sum(r["ingested"] for r in calls),
                 rejected=0, call_errors=0, calls=_dist(r["seconds"] for r in calls),
                 full_calls=_dist(r["seconds"] for r in calls if r["ingested"] == cfg["batch"]))
    parts = {key: queries(key) for key in ("known", "bench", "cold", "swept_check", "size", "runwarmer")}
    parts.update({k: queries(k, 4) for k in ("pressure", "varied", "runfresh", "runrepeat", "runsteady")})
    pages = _check_answers(parts, source)
    stable, live = sum(map(len, parts.values())), len(mixed) + len(drills)
    totals = dict(all=stable + live, stable=stable, in_flight_load=live, page_types=pages,
                  errors=0, partial=0, inexact=0, count_mismatches=0, shape_or_group_mismatches=0,
                  unstable_pages=0)
    stats = data("runendstats")[-1]["nodes"]
    nodes = dict(workers=[v["workers"] for v in stats], scans=sum(v["scans"] for v in stats),
                 failed=sum(v["failed"] for v in stats))
    idle = [data("restart%d" % i, True) for i in range(cfg["writers"])]
    gate._require(all(row["ok"] is True for row in idle), "replay failed")
    replay = {k: sum(r[k] for r in idle) for k in ("events", "objects", "failed", "bad_records", "rejected")}
    swept = one("inventory", "swept")
    storage = dict(live=data("size")[1]["storage"], swept={k: swept[k] for k in ("bytes", "total")},
                   additional_pct=round(100 * swept["total"] / gate.RAW_BYTES, 5))
    def status(name):
        row = data(name, True)
        return {key: row[key] for key in ("done", "failed", "partial", "left", "raw_bytes", "events", "held")}

    identity = data("verify")[-1]
    fields = _rows(log / "verified_fields.out")[-1]
    report = dict(commit=commit, issues=[], decreases=0, config=cfg,
                  status=status("status"), restatus=status("restatus"), restart=replay,
                  mixed=_perf(mixed), drills=_perf(drills), read={k: _perf(v) for k, v in parts.items()},
                  nodes=dict(runendstats=nodes), kills=kills, write=write, queries=totals, storage=storage,
                  id_audit={k: identity[k] for k in ("expected", "missing", "extra", "unexpected_files")},
                  field_audit={k: fields[k] for k in ("expected", "scanned", "missing", "extra", "changed", "fields")})
    gate._metrics(report)
    return evidence.seal(report, inputs)


def main(argv=None):
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--run", required=True, type=Path)
    parser.add_argument("--oracle", required=True, type=Path)
    parser.add_argument("--out", required=True, type=Path)
    parser.add_argument("--tree", type=Path, default=Path.cwd())
    parser.add_argument("--record", nargs=argparse.REMAINDER,
                        help="run a trusted timed controller in the measured checkout")
    args = parser.parse_args(argv)
    try:
        if args.record is not None:
            if not args.record:
                parser.error("--record requires a controller command")
            record(args.run, args.oracle, args.tree, args.record)
        encoded = json.dumps(analyze(args.run, args.oracle), allow_nan=False, sort_keys=True, indent=2)
        with args.out.open("x", encoding="utf-8") as stream:
            stream.write(encoded + "\n")
    except (OSError, ValueError, IndexError, KeyError, TypeError, ArithmeticError, AttributeError,
            subprocess.CalledProcessError) as exc:
        parser.error("cannot validate fresh timed evidence (%s)" % type(exc).__name__)
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
