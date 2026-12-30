"""Drive the scale workload. The fixed CloudTrail release gate remains independent."""

from __future__ import annotations

import argparse
import concurrent.futures
import contextlib
import hashlib
import json
import math
import os
import signal
import subprocess
import sys
import threading
import time
from pathlib import Path

from trailgrep.engine import open_engine
from trailgrep.objstore import open_store

from . import scale_audit, scale_data, scale_load, scale_metrics

INDEX = "scale"
SOAK_SECONDS = 28800
MAX_GAP = 120


class TrialError(Exception):
    """Fixed diagnostics only. Raw exception messages can include signed URLs."""


def require(ok, message):
    if not ok:
        raise TrialError(message)


def save(path, payload):
    tmp = path.with_suffix(".tmp")
    tmp.write_text(json.dumps(payload, sort_keys=True, indent=2, allow_nan=False) + "\n")
    tmp.replace(path)


def job(raw):
    return [raw, "--source", "custom:json", "--index", INDEX, "--all-files",
            "--partitions", "64", "--json"]


def node(command, raw, index, timeout):
    env = dict(os.environ, TRAILGREP_ENGINE="chunk", TRAILGREP_ENGINE_URL=index)
    cmd = [sys.executable, "-m", "trailgrep", "node", command, *job(raw)]
    if command == "ingest":
        cmd.extend(["--workers", "1", "--batch-events", "16000", "--lease-seconds", "30"])
    result = subprocess.run(cmd, env=env, capture_output=True, timeout=timeout)
    require(result.returncode == 0, "Could not read job status or replay the job")
    return json.loads(result.stdout)


@contextlib.contextmanager
def writers(raw, index, count, home):
    """Own only processes from this invocation. Cloud writers run independently."""
    children = []
    try:
        for i in range(count):
            env = dict(os.environ, TRAILGREP_ENGINE="chunk", TRAILGREP_ENGINE_URL=index,
                       TRAILGREP_DATA_DIR=str(home / ("writer-%d" % i)))
            cmd = [sys.executable, "-m", "trailgrep", "node", "ingest", *job(raw),
                   "--workers", "1", "--watch", "--interval", "0.3", "--lease-seconds", "30"]
            children.append(subprocess.Popen(cmd, env=env, start_new_session=True,
                                             stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL))
        yield children
    finally:
        for child in children:
            if child.poll() is None:
                child.terminate()
        for child in children:
            try:
                child.wait(timeout=125)
            except subprocess.TimeoutExpired:
                os.killpg(child.pid, signal.SIGKILL)
                child.wait()
        require(all(p.returncode in (0, -signal.SIGTERM) for p in children),
                "Local writer failed to drain")


def clients(text):
    try:
        counts = [int(s) for s in text.split(",")]
    except ValueError:
        raise argparse.ArgumentTypeError("Expected comma-separated client counts") from None
    if len(set(counts)) != len(counts) or not all(1 <= c <= 100 for c in counts):
        raise argparse.ArgumentTypeError("Use distinct counts between 1 and 100")
    return counts


def options(parser):
    parser.add_argument("--clients", type=clients, default="1,5,10,25,50,100")
    parser.add_argument("--mixed-clients", type=int, default=2)
    parser.add_argument("--seconds", type=float, default=60, help="seconds per warm concurrency")
    parser.add_argument("--query-timeout", type=float, default=120,
                        help="per-query budget in seconds for mixed, cold and warm searches")
    parser.add_argument("--duration-seconds", type=float, default=0,
                        help="spread source publication over this interval (0 = unpaced)")
    parser.add_argument("--timeout", type=float, default=7200,
                        help="extra time for ingest and visibility, beyond pacing")
    parser.add_argument("--allow-external-upload", action="store_true")


def validate(args, files):
    require(1 <= args.mixed_clients <= 100, "Choose 1 to 100 mixed clients")
    require(all(math.isfinite(v) and v > 0 for v in (args.seconds, args.timeout, args.query_timeout)),
            "Use positive, finite durations")
    duration = args.duration_seconds
    require(math.isfinite(duration) and duration >= 0, "Invalid pacing duration")
    require(files >= 2, "Need at least two shards for mixed load. Reduce --file-mb")
    require(duration / (files - 1) <= 60, "Reduce --file-mb to feed at least once per minute")


def coverage(samples, began, end, expected):
    """Check actual user-visible read and write progress, including both boundaries."""
    read_at = write_at = began
    read_gap = write_gap = reads = rows = 0
    for s in samples:
        at = s["elapsed"]
        if at <= began:
            reads, rows = s["successes"], s["max_seen"]
            continue
        if s["successes"] > reads:
            read_gap = max(read_gap, at - read_at)
            read_at, reads = at, s["successes"]
        if s["max_seen"] > rows:
            write_gap = max(write_gap, at - write_at)
            write_at, rows = at, s["max_seen"]
    return dict(read_gap_s=max(read_gap, end - read_at), write_gap_s=max(write_gap, end - write_at),
                final_visible=rows == expected, span_s=end - began)


def mixed(args, data, raw, index, nodes, out, manifest, children):
    store = open_store(raw)
    require(next(iter(store.list()), None) is None, "Use a fresh empty raw prefix")
    parts, expected = manifest["files"], manifest["rows"]
    started = time.monotonic()
    deadline = started + args.timeout + args.duration_seconds
    progress = {"max_seen": 0, "successes": 0}
    stop = threading.Event()

    def clock():
        require(all(p.poll() is None for p in children), "A local writer stopped")
        now = time.monotonic()
        require(now < deadline, "Ingest or visibility deadline exceeded")
        return now - started

    def publish(part):
        require(scale_data.stage_file(data, store, part), "Unexpected existing source object")

    def record(s):
        sample = dict(elapsed=time.monotonic() - started, at=time.time(),
                      **{k: s[k] for k in ("successes", "errors", "partial", "wrong",
                                           "max_seen", "latest_success", "completions")})
        with (out / "mixed.jsonl").open("a") as f:
            print(json.dumps(sample), file=f)
        progress.update(sample)

    # Commit one shard before querying an otherwise nonexistent index. Never
    # count preload or an idle post-ingestion hold towards an eight-hour soak.
    publish(parts[0])
    while True:
        clock()
        state = node("status", raw, index, args.timeout)
        require(not state["failed"] and state["objects"] == 1, "Initial source failed or changed")
        if state["done"] == 1:
            require(state["events"] == parts[0]["rows"], "First shard count differs")
            break
        time.sleep(2 if nodes else .2)
    interval = 5 if nodes else .5
    with concurrent.futures.ThreadPoolExecutor(1) as pool:
        reader = pool.submit(scale_load.run_phase, index, INDEX, nodes=nodes, phase="mixed",
                             query_timeout=args.query_timeout,
                             clients=args.mixed_clients, seconds=None, expected=expected,
                             stop=stop, on_sample=record, sample_seconds=interval)

        def wait_for(ready):
            while not ready():
                clock()
                if reader.done():
                    reader.result()
                    raise TrialError("Mixed readers exited before ingest completed")
                require(not any(progress.get(k, 0) for k in ("errors", "partial", "wrong")),
                        "A mixed query failed, was partial or was incorrect")
                time.sleep(.2)

        try:
            wait_for(lambda: progress["max_seen"] == parts[0]["rows"])
            began = clock()
            if args.duration_seconds:
                for i, part in enumerate(parts[1:], 1):
                    due = began + args.duration_seconds * i / (len(parts) - 1)
                    wait_for(lambda: clock() >= due)
                    publish(part)
            else:
                # Bound outstanding payloads even for a multi-terabyte input.
                # Avoid serializing every PUT behind the previous readback.
                with concurrent.futures.ThreadPoolExecutor(4) as uploads:
                    for start in range(1, len(parts), 4):
                        clock()
                        list(uploads.map(publish, parts[start:start + 4]))
            fed = clock()
            wait_for(lambda: progress["max_seen"] == expected)
            visible = clock()
        finally:
            stop.set()
        result = reader.result()
    with (out / "mixed.jsonl").open() as f:
        proof = coverage((json.loads(line) for line in f), began, visible, expected)
    proof.update(first_read_s=began, feed_span_s=fed - began, visibility_after_feed_s=visible - fed)
    paced = args.duration_seconds > 0
    qualifies = (args.duration_seconds >= SOAK_SECONDS and fed - began >= SOAK_SECONDS
                 and max(proof["read_gap_s"], proof["write_gap_s"]) <= MAX_GAP
                 and proof["final_visible"] and result["passed"])
    proof["eight_hour_progress"] = qualifies
    result["passed"] = bool(result["passed"] and proof["final_visible"]
                            and (args.duration_seconds < SOAK_SECONDS or qualifies))
    return result, dict(seconds=visible, events_s=expected / visible,
                        raw_MB_s=manifest["raw_bytes"] / visible / 1e6,
                        paced=paced, progress=proof)


def drive(args, raw, index, nodes, revision):
    data, out = args.data, args.out
    manifest = scale_data.load_manifest(data)
    scale_data.require_destination(manifest, raw, args.allow_external_upload)
    validate(args, len(manifest["files"]))
    out.mkdir(mode=0o750 if nodes else 0o700, parents=True, exist_ok=False)
    config = {k: manifest[k] for k in ("origin", "rows", "raw_bytes", "gzip_bytes", "manifest_sha256")}
    config["files"] = len(manifest["files"])
    planned = getattr(args, "targets", "none")
    report = dict(schema=1, passed=False, stage="starting", revision=revision,
                  upload_workers=1 if args.duration_seconds else 4,
                  targets=[] if planned == "none" else list(planned),
                  trial=hashlib.sha256(index.encode()).hexdigest(),
                  provider=raw.partition(":")[0], input=config, clients=args.clients,
                  writers=6 if nodes else args.writers, readers=3 if nodes else 0,
                  duration_seconds=args.duration_seconds, warm_seconds=args.seconds,
                  query_timeout_s=args.query_timeout, phases=[])
    save(out / "run.json", report)
    monitor = scale_metrics.Monitor(out / "nodes.jsonl", nodes)
    with writers(raw, index, 0 if nodes else args.writers, out) as processes, monitor:
        report["stage"] = "ingest"
        save(out / "run.json", report)
        reads, report["write"] = mixed(args, data, raw, index, nodes, out, manifest, processes)
        report["phases"].append(reads)
        report["stage"] = "search"
        save(out / "run.json", report)
        for phase, n in [("cold", 1)] + [("warm", n) for n in args.clients]:
            report["phases"].append(scale_load.run_phase(
                index, INDEX, nodes=nodes, phase=phase, clients=n, seconds=args.seconds,
                expected=manifest["rows"], query_timeout=args.query_timeout))
            save(out / "run.json", report)
    report["telemetry"] = monitor.summary
    report["stage"] = "awaiting_audit"
    save(out / "run.json", report)
    return report


def check_index(data, index, out, count):
    with contextlib.closing(open_engine("chunk", index, scan_workers=0)) as engine:
        deep = engine.verify_index(INDEX, deep=True)
        live = engine.storage(INDEX)
    audit = scale_audit.audit(index, INDEX, data, scratch=out)
    require(deep["events"] == live["events"] == count and not deep["unresolved"]
            and audit["ok"] and audit["events"] == count, "Deep verification or row audit failed")
    sizes = {"objects": 0, "bytes": 0}
    for obj in open_store(index).list():
        sizes["objects"] += 1
        sizes["bytes"] += obj.size
    return dict(deep=deep, live=live, audit=audit, inventory=sizes)


def check_faults(out, targets, expected):
    """Correlate A's mixed load timestamps with verified remote restart counters."""
    found = list(out.parent.glob("fault-*.json"))
    require({f.name for f in found} == {"fault-" + x + ".json" for x in targets},
            "Missing or unplanned failure evidence")
    if not targets:
        return []
    with (out / "mixed.jsonl").open() as f:
        samples = [json.loads(line) for line in f]
    evidence = []
    previous_end = 0
    for target in targets:
        item = json.loads((out.parent / ("fault-" + target + ".json")).read_text())
        start, end = item["start"], item["end"]
        active = item["in_flight"]
        require(active["ready"] and active["held"] > 0 and active["left"] > 0
                and 0 < active["events"] < expected and item["ready"] >= end,
                "Missing live write or readiness evidence")
        require(item["target"] == target and previous_end < start < end
                and set(item["roles"]) == {"reader", "writer1", "writer2"},
                "Invalid failure window or roles")
        for role in item["roles"].values():
            require(role["pid"] > 1 and role["after"] == role["before"] + 1 and role["started"],
                    "Missing restart confirmation")
        before = [s for s in samples if s["at"] <= start]
        after = [s for s in samples if s["at"] >= end]
        require(before and after and 0 < before[-1]["max_seen"] < expected
                and after[-1]["max_seen"] == expected and before[-1]["successes"] > 0,
                "Crash outside active ingest")
        require(any(s["successes"] > before[-1]["successes"] and start <= t <= end
                    for s in samples for t in s["completions"]),
                "No confirmed successful response during the fault")
        require(any((s.get("latest_success") or 0) > item["ready"] for s in after),
                "No confirmed successful response after the fault")
        item["restart_seconds"] = end - start
        item["ready_seconds"] = item["ready"] - start
        evidence.append(item)
        previous_end = item["ready"]
    return evidence


def finish(args, raw, index):
    """Only run against the quiesced job. Never compact an unaudited index."""
    path = args.out / "run.json"
    report = json.loads(path.read_text())
    require(report["stage"] == "awaiting_audit", "Expected a completed, unaudited load")
    require(report["trial"] == hashlib.sha256(index.encode()).hexdigest(),
            "Wrong run directory for this index")
    expected = report["input"]
    if report["readers"]:
        report["faults"] = check_faults(args.out, report["targets"], expected["rows"])
    verification = scale_data.run("verify", args.data, raw, args.allow_external_upload)
    require(verification["ok"] and verification["manifest_sha256"] == expected["manifest_sha256"],
            "Source changed since the load")
    status = node("status", raw, index, args.timeout)
    require(status["objects"] == status["done"] == expected["files"]
            and status["events"] == expected["rows"]
            and not any(status[k] for k in ("left", "failed", "partial", "held")),
            "Wait for writers to drain or investigate missing work")
    replay = node("ingest", raw, index, args.timeout)
    require(replay["ok"] and not any(replay[k] for k in
            ("events", "objects", "failed", "bad_records", "rejected", "changed")),
            "Idle replay did work or failed")
    report.update(source=verification, replay_events=replay["events"])
    report["before"] = check_index(args.data, index, args.out, expected["rows"])
    report["stage"] = "compaction"
    save(path, report)
    with contextlib.closing(open_engine("chunk", index, scan_workers=0)) as engine:
        report["merges"] = engine.compact(INDEX)
    report["after"] = check_index(args.data, index, args.out, expected["rows"])
    metrics = report["telemetry"]
    nodes_ok = not report["readers"] or (metrics["all_ready"] and metrics["active_readers"] == 3
                                         and metrics["active_writers"] > 0)
    report["stage"] = "complete"
    report["passed"] = nodes_ok and all(p["passed"] for p in report["phases"])
    save(path, report)
    return report


def local(args):
    require(1 <= args.writers <= 16, "Use 1 to 16 local writers")
    args.out = args.out.resolve()
    base = args.out.as_uri()
    raw, index = base + "/raw", base + "/index"
    # Fresh, private storage. Local mode must never inherit production addresses.
    for key in list(os.environ):
        if key.startswith("TRAILGREP_") and key not in (
                "TRAILGREP_CHUNK_NATIVE", "TRAILGREP_CHUNK_ROWS", "TRAILGREP_CHUNK_COMPRESSION"):
            del os.environ[key]
    os.environ["TRAILGREP_DATA_DIR"] = str(args.out / "controller")
    try:
        rev = subprocess.run(["git", "rev-parse", "HEAD"], text=True, capture_output=True)
        revision = rev.stdout.strip() if not rev.returncode else "local"
    except FileNotFoundError:
        revision = "local"
    drive(args, raw, index, "", revision)
    return finish(args, raw, index)


def main(argv=None):
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--data", required=True, type=Path)
    parser.add_argument("--out", required=True, type=Path)
    parser.add_argument("--writers", type=int, default=2)
    options(parser)
    args = parser.parse_args(argv)
    try:
        report = local(args)
    except Exception as exc:
        print(str(exc) if isinstance(exc, TrialError) else type(exc).__name__, file=sys.stderr)
        return 1
    print(json.dumps({"passed": report["passed"], "stage": report["stage"]}))
    return 0 if report["passed"] else 1


if __name__ == "__main__":
    sys.exit(main())
