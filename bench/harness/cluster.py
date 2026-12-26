"""Measure a deployment on several nodes: ingest nodes that write one index together,
and search nodes that read it for one planner.

    python3 -m bench.harness.cluster multiply --from bench/data/flaws/raw/flaws_cloudtrail_logs \\
        --to s3://cluster/raw --copies 10
    python3 -m bench.harness.cluster ingest --source s3://cluster/raw \\
        --engine-url s3://cluster/index --index flaws --nodes 4 --workers 2 --out ingest.json
    python3 -m bench.harness.cluster search --engine-url s3://cluster/index --index flaws \\
        --nodes 2 --workers 4 --out search.json

Every node is a process of its own, started the way a machine would start it
(`trailgrep node ingest`, `trailgrep node search`), with a data folder and a cache of
its own. With `--standin http://127.0.0.1:9444` the processes get what they need to
reach the S3 stand-in (`bench.harness.s3_standin`) and its two example keys; without
it the environment is passed on as it is.

On one machine the nodes share its processors, so this measures that the parts work
together and what the coordination costs, not what more machines would add. With
`--docker trailgrep:local --cpus 2` every node is a container of the image that
`deploy/docker/Dockerfile` builds, with a share of the processors and a file system
of its own (`bench.harness.containers`), which is closer to a machine of its own.

`multiply` makes copies of a folder of gzipped CloudTrail files that are told apart:
in copy N the first group of digits of every `eventID` and `requestID` is changed and
the most frequent account number is another one, as if N accounts had done the same
things. The first copy is the files as they are.
"""

from __future__ import annotations

import argparse
import gzip
import json
import multiprocessing
import os
import re
import shutil
import signal
import subprocess
import sys
import time
import urllib.request
from typing import Any, Dict, List, Optional, Tuple

from . import containers, s3_standin

_ID = re.compile(rb'("(?:eventID|requestID)":\s*")([0-9a-fA-F]{1,8})(?=-)')
_ACCOUNT = re.compile(rb"\b\d{12}\b")

QUERIES = [
    ("rare word", "_index={index} CreateKeyPair"),
    ("ip address", "_index={index} 5.205.62.253"),
    ("field value", "_index={index} eventName=RunInstances userIdentity.userName=backup"),
    ("common word, newest 100", "_index={index} AccessDenied"),
    ("phrase", '_index={index} "not authorized to perform"'),
    ("count of a filter", "_index={index} errorCode=AccessDenied | stats count()"),
    ("top values of a filter",
     "_index={index} errorCode=AccessDenied | stats count() as n by eventName | sort -n | head 10"),
    ("top values, all events",
     "_index={index} | stats count() as n by eventName | sort -n | head 10"),
    ("timechart, all events", "_index={index} | timechart span=1d count()"),
    ("one event by id", "_index={index} _id={id}"),
]


# --------------------------------------------------------------------------- the environment


def environment(standin: Optional[str], **more: str) -> Dict[str, str]:
    """What a node process is started with."""
    env = dict(os.environ)
    root = os.path.dirname(os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
    env["PYTHONPATH"] = os.path.join(root, "src")
    if standin:
        env.update({"AWS_ACCESS_KEY_ID": s3_standin.ACCESS_KEY,
                    "AWS_SECRET_ACCESS_KEY": s3_standin.SECRET_KEY,
                    "AWS_REGION": "us-east-1", "AWS_SHARED_CREDENTIALS_FILE": os.devnull,
                    "AWS_CONFIG_FILE": os.devnull, "TRAILGREP_S3_ENDPOINT": standin})
    env.update(more)
    return env


def standin_stats(standin: Optional[str], reset: bool = False) -> Dict[str, int]:
    if not standin:
        return {}
    with urllib.request.urlopen(standin + "/-/stats" + ("?reset=1" if reset else "")) as reply:
        return json.loads(reply.read().decode("utf-8"))


def trailgrep(*words: str) -> List[str]:
    return [sys.executable, "-m", "trailgrep"] + list(words)


# --------------------------------------------------------------------------- multiply


def rewritten(data: bytes, copy: int) -> bytes:
    """The text of one file as copy `copy` has it."""
    if not copy:
        return data
    salt = (copy * 0x9E3779B1) & 0xFFFFFFFF

    def swap(match: Any) -> bytes:
        digits = match.group(2)         # some ids of this data set have lost a digit
        changed = int(digits, 16) ^ (salt & ((1 << 4 * len(digits)) - 1))
        return match.group(1) + (b"%%0%dx" % len(digits)) % changed

    data = _ID.sub(swap, data)
    counts: Dict[bytes, int] = {}
    for number in _ACCOUNT.findall(data[:8 << 20]):
        counts[number] = counts.get(number, 0) + 1
    if counts:
        account = max(counts, key=lambda number: counts[number])
        data = data.replace(account, b"%012d" % ((int(account) + copy) % 10 ** 12))
    return data


def _multiply_one(task: Tuple[str, int, str, str]) -> Tuple[str, int, int]:
    from trailgrep.objstore import open_store

    path, copy, target, key = task
    with open(path, "rb") as handle:
        packed = handle.read()
    if copy:
        text = rewritten(gzip.decompress(packed), copy)
        size = len(text)
        packed = gzip.compress(text, 6)
    else:
        size = len(gzip.decompress(packed))
    open_store(target).put(key, packed)
    return key, len(packed), size


def multiply(args: Any) -> Dict[str, Any]:
    names = sorted(name for name in os.listdir(args.source) if name.endswith(".gz"))
    if args.files:
        names = names[:args.files]
    tasks = [(os.path.join(args.source, name), copy, args.to, "copy-%02d/%s" % (copy, name))
             for copy in range(args.first, args.first + args.copies) for name in names]
    os.environ.update(environment(args.standin))
    started = time.time()
    with multiprocessing.get_context("spawn").Pool(args.processes) as pool:
        done = pool.map(_multiply_one, tasks, 1)
    return {"objects": len(done), "gzip_bytes": sum(item[1] for item in done),
            "raw_bytes": sum(item[2] for item in done), "copies": args.copies,
            "seconds": round(time.time() - started, 1), "to": args.to}


# --------------------------------------------------------------------------- ingest


class Node(object):
    """One node, a process or a container (`container` is then its name), and where its
    output goes."""

    def __init__(self, words: List[str], env: Dict[str, str], log: str,
                 container: Optional[str] = None) -> None:
        self.log = log
        self.container = container
        self.out = open(log + ".out", "wb")
        self.err = open(log + ".err", "wb")
        self.started = time.time()
        # A session of its own, so that killing it takes its worker processes along,
        # as a machine that goes away does.
        self.process = subprocess.Popen(words, env=env, stdout=self.out, stderr=self.err,
                                        start_new_session=True)
        self.ended: Optional[float] = None

    def alive(self) -> bool:
        if self.process.poll() is None:
            return True
        if self.ended is None:
            self.ended = time.time()
        return False

    def _docker(self, *words: str) -> None:
        subprocess.run(["docker"] + list(words) + [self.container or ""],
                       stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)

    def kill(self) -> None:
        if self.container:
            self._docker("kill")            # everything in it goes at once
        else:
            try:
                os.killpg(self.process.pid, signal.SIGKILL)
            except OSError:
                pass
        self.process.wait()
        self.ended = time.time()

    def stop(self) -> None:
        if self.process.poll() is None:
            if self.container:
                self._docker("stop", "--time", "30")
            else:
                try:
                    os.killpg(self.process.pid, signal.SIGTERM)
                except OSError:
                    pass
            try:
                self.process.wait(40 if self.container else 30)
            except subprocess.TimeoutExpired:
                self.kill()
        self.ended = self.ended or time.time()

    def report(self) -> Optional[Dict[str, Any]]:
        self.out.close()
        self.err.close()
        try:
            with open(self.log + ".out", encoding="utf-8") as handle:
                return json.loads(handle.read())
        except ValueError:
            return None


def start_node(args: Any, words: List[str], env: Dict[str, str], home: str, log: str) -> Node:
    """One node: a process, or with `--docker IMAGE` a container of that image."""
    if not getattr(args, "docker", None):
        return Node(words, env, log)
    name = "trailgrep-%s-%s" % (os.path.basename(home), os.urandom(3).hex())
    after = words[len(trailgrep()):]            # the image starts `trailgrep` itself
    run = containers.run_words(args.docker, name, after, env, home, args.cpus, args.memory)
    return Node(run, dict(os.environ), log, container=name)


def _machines(args: Any) -> Dict[str, Any]:
    """What a result says about how its nodes were run."""
    if not getattr(args, "docker", None):
        return {"nodes_run_as": "processes"}
    return {"nodes_run_as": "containers", "image": args.docker,
            "cpus_per_node": args.cpus, "memory_per_node": args.memory}


def _ingest_node(args: Any, number: int, folder: str) -> Node:
    home = os.path.join(folder, "node-%d" % number)
    os.makedirs(home, exist_ok=True)
    env = environment(args.standin, TRAILGREP_CHUNK_CACHE_DIR=os.path.join(home, "cache"),
                      TRAILGREP_CHUNK_SCAN_WORKERS="0", TRAILGREP_ENGINE="chunk",
                      TRAILGREP_ENGINE_URL=args.engine_url)
    words = trailgrep("node", "ingest", args.source, "--source", args.source_type,
                      "--index", args.index, "--all-files",
                      "--workers", str(args.workers), "--partitions", str(args.partitions),
                      "--batch-events", str(args.batch_events),
                      "--lease-seconds", str(args.lease_seconds),
                      "--data-dir", os.path.join(home, "data"), "--json")
    return start_node(args, words, env, home, os.path.join(home, "ingest"))


def _job(args: Any, folder: str) -> Dict[str, Any]:
    """What `trailgrep node status` says of the job: what is written down in the bucket,
    also by a node that was killed and reported nothing."""
    env = environment(args.standin, TRAILGREP_CHUNK_CACHE_DIR=os.path.join(folder, "cache-status"),
                      TRAILGREP_ENGINE="chunk", TRAILGREP_ENGINE_URL=args.engine_url)
    words = trailgrep("node", "status", args.source, "--source", args.source_type,
                      "--index", args.index, "--all-files",
                      "--partitions", str(args.partitions),
                      "--data-dir", os.path.join(folder, "status-data"), "--json")
    done = subprocess.run(words, env=env, stdout=subprocess.PIPE, stderr=subprocess.PIPE)
    try:
        return json.loads(done.stdout.decode("utf-8"))
    except ValueError:
        return {"error": done.stderr.decode("utf-8", "replace")[-400:]}


def ingest(args: Any) -> Dict[str, Any]:
    from trailgrep.engine import open_engine

    os.environ.update(environment(args.standin))
    folder = os.path.abspath(args.scratch)
    shutil.rmtree(folder, ignore_errors=True)
    os.makedirs(folder)
    engine = open_engine("chunk", args.engine_url, scan_workers=0, search_nodes=(),
                         cache_dir=os.path.join(folder, "cache-harness"))
    if args.fresh:
        engine.delete_index(args.index)
        from trailgrep.objstore import LocalStore

        store = engine.bucket.store if engine.bucket is not None else LocalStore(engine.root)
        for info in list(store.list("_ingest/")):
            store.delete(info.key)
    standin_stats(args.standin, reset=True)
    started = time.time()
    nodes = [_ingest_node(args, number, folder) for number in range(args.nodes)]
    killed: List[Dict[str, Any]] = []
    while any(node.alive() for node in nodes):
        time.sleep(0.5)
        if args.kill_after and not killed and time.time() - started >= args.kill_after:
            for number in range(min(args.kill, len(nodes))):
                nodes[number].kill()
                killed.append({"node": number, "at_seconds": round(time.time() - started, 1)})
            for number in range(len(killed)):
                # Another machine takes the place of the one that went away.
                nodes.append(_ingest_node(args, args.nodes + number, folder))
    wall = time.time() - started
    requests = standin_stats(args.standin)
    reports = [node.report() for node in nodes]
    good = [report for report in reports if report]
    job = _job(args, folder)
    # A killed node reports nothing: what it read is in the job's records.
    raw = job.get("raw_bytes") or sum(report.get("raw_bytes", 0) for report in good)
    cpu = sum(report.get("cpu_seconds", 0.0) for report in good)
    stored = engine.storage(args.index)
    segments = len(engine._folder(args.index).live())
    counted = engine.search([args.index], {"query": {"match_all": {}}, "size": 0,
                                           "track_total_hits": True})["hits"]["total"]["value"]
    out: Dict[str, Any] = {
        "nodes": args.nodes, "workers_per_node": args.workers,
        "processes": args.nodes * args.workers, "partitions": args.partitions,
        "batch_events": args.batch_events, "wall_seconds": round(wall, 1),
        "objects": job.get("objects"), "objects_done": job.get("done"),
        "objects_failed": job.get("failed"), "objects_left": job.get("left"),
        "events_reported": sum(report.get("events", 0) for report in good),
        "raw_bytes": raw, "mb_per_second": round(raw / 1e6 / wall, 1) if wall else None,
        "cpu_seconds": round(cpu, 1),
        "cpu_seconds_per_gb": round(cpu / (raw / 1e9), 1) if raw else None,
        "events_in_index": counted, "index_bytes": stored.get("total"),
        "index_ratio": round(stored["total"] / float(raw), 4) if raw else None,
        "segments_after_ingest": segments, "requests": requests,
        "node_reports": [dict((name, report.get(name)) for name in (
            "objects", "events", "parts", "seconds", "cpu_seconds", "ok", "errors"))
            if report else None for report in reports],
        "ok": all(report and report.get("ok") for index, report in enumerate(reports)
                  if index not in [item["node"] for item in killed]),
    }
    out.update(_machines(args))
    if killed:
        out["killed"] = killed
        out["lease_seconds"] = args.lease_seconds
    if args.expect:
        out["events_expected"] = args.expect
        out["events_twice"] = counted - args.expect
    if args.compact:
        began = time.time()
        out["merges"] = engine.compact(args.index)
        out["merge_seconds"] = round(time.time() - began, 1)
        after = engine.storage(args.index)
        out["index_bytes_after_merge"] = after.get("total")
        out["segments_after_merge"] = len(engine._folder(args.index).live())
    engine.close()
    return out


# --------------------------------------------------------------------------- search


def _free_ports(count: int) -> List[int]:
    import socket

    held, ports = [], []
    for _ in range(count):
        sock = socket.socket()
        sock.bind(("127.0.0.1", 0))
        held.append(sock)
        ports.append(sock.getsockname()[1])
    for sock in held:
        sock.close()
    return ports


class Readers(object):
    """The search nodes of one run: started with empty caches, stopped at the end."""

    def __init__(self, args: Any, folder: str, key: str) -> None:
        self.args, self.folder, self.key = args, folder, key
        self.nodes: List[Node] = []
        self.urls: List[str] = []

    def start(self) -> None:
        self.stop()
        ports = _free_ports(self.args.nodes)
        self.urls = ["http://127.0.0.1:%d" % port for port in ports]
        for number, port in enumerate(ports):
            home = os.path.join(self.folder, "reader-%d" % number)
            shutil.rmtree(home, ignore_errors=True)
            os.makedirs(home)
            env = environment(self.args.standin, TRAILGREP_CLUSTER_KEY=self.key,
                              TRAILGREP_CHUNK_CACHE_DIR=os.path.join(home, "cache"),
                              TRAILGREP_ENGINE="chunk", TRAILGREP_ENGINE_URL=self.args.engine_url)
            env.pop("TRAILGREP_CHUNK_SEARCH_NODES", None)
            words = trailgrep("node", "search", "--listen", "127.0.0.1:%d" % port,
                              "--workers", str(self.args.workers),
                              "--data-dir", os.path.join(home, "data"))
            self.nodes.append(start_node(self.args, words, env, home,
                                         os.path.join(home, "search")))
        deadline = time.time() + 60
        for url in self.urls:
            while True:
                try:
                    urllib.request.urlopen(url + "/healthz", timeout=2).read()
                    break
                except Exception:  # noqa: BLE001 - not up yet
                    if time.time() > deadline:
                        raise RuntimeError("a search node did not start: see %s" % self.folder)
                    time.sleep(0.1)

    def stop(self) -> None:
        for node in self.nodes:
            node.stop()
            node.report()
        self.nodes = []


def _planner(args: Any, folder: str, key: str, urls: List[str], **options: Any) -> Any:
    from trailgrep.engine import open_engine

    cache = os.path.join(folder, "cache-planner")
    shutil.rmtree(cache, ignore_errors=True)
    return open_engine("chunk", args.engine_url, search_nodes=urls, cluster_key=key,
                       scan_workers=args.local_workers, cache_dir=cache, **options)


def _run(query: Any, engine: Any) -> Tuple[float, Any]:
    from trailgrep.query import execute

    began = time.perf_counter()
    out = execute(query, engine, None, None, limit=100, max_scan=10 ** 9)
    return (time.perf_counter() - began) * 1000.0, out


def _shape(out: Any) -> Dict[str, Any]:
    rows = out.rows if out.rows is not None else out.events
    meta = out.meta if isinstance(out.meta, dict) else dict(vars(out.meta))
    return {"rows": len(rows or []), "matched": meta.get("matched"),
            "first_row": json.dumps(rows[0], default=str, sort_keys=True)[:160] if rows else None}


def search(args: Any) -> Dict[str, Any]:
    from trailgrep.query import execute, parse

    os.environ.update(environment(args.standin))
    folder = os.path.abspath(args.scratch)
    shutil.rmtree(folder, ignore_errors=True)
    os.makedirs(folder)
    key = os.urandom(16).hex()      # for this run only
    readers = Readers(args, folder, key)
    wanted = [item for item in QUERIES if not args.only or item[0] in args.only.split(",")]
    results = []
    known = None
    try:
        for label, text in wanted:
            if args.nodes:
                readers.start()             # empty caches on every node
            engine = _planner(args, folder, key, readers.urls)
            try:
                if known is None:
                    found = execute(parse("_index=%s CreateKeyPair | head 1" % args.index),
                                    engine, None, None, limit=1)
                    known = found.events[0]["_id"]
                    engine.close()
                    if args.nodes:
                        readers.start()
                    engine = _planner(args, folder, key, readers.urls)
                query = parse(text.replace("{index}", args.index).replace("{id}", known))
                standin_stats(args.standin, reset=True)
                cold_ms, out = _run(query, engine)
                cold = standin_stats(args.standin)
                warm = [_run(query, engine)[0] for _ in range(args.repeat)]
                fan = engine._fan
                item = {"label": label, "query": text.replace("{index}", args.index),
                        "cold_ms": round(cold_ms, 1), "warm_ms": round(min(warm), 1),
                        "cold_bucket_gets": cold.get("get"),
                        "cold_bucket_bytes": cold.get("bytes_out")}
                item.update(_shape(out))
                if fan is not None and hasattr(fan, "counts"):
                    item["node_requests"] = fan.counts["requests"]
                    item["node_failures"] = fan.counts["failed"]
                    item["planner_bucket_bytes"] = engine.bucket.stats()["bytes_read"] \
                        if engine.bucket is not None else None
                results.append(item)
                print(json.dumps(item), flush=True)
            finally:
                engine.close()
    finally:
        readers.stop()
    out = {"nodes": args.nodes, "workers_per_node": args.workers,
           "local_workers": args.local_workers, "queries": results}
    out.update(_machines(args))
    return out


def drill(args: Any) -> Dict[str, Any]:
    """Kill a search node in the middle of a search that reads every chunk."""
    import threading

    from trailgrep.query import parse

    os.environ.update(environment(args.standin))
    folder = os.path.abspath(args.scratch)
    shutil.rmtree(folder, ignore_errors=True)
    os.makedirs(folder)
    key = os.urandom(16).hex()
    readers = Readers(args, folder, key)
    text = "_index=%s | stats count() as n by eventName | sort -n | head 10" % args.index
    query = parse(text)
    out: Dict[str, Any] = {"nodes": args.nodes, "workers_per_node": args.workers,
                           "local_workers": args.local_workers, "query": text}
    out.update(_machines(args))
    try:
        readers.start()
        engine = _planner(args, folder, key, readers.urls)
        whole_ms, whole = _run(query, engine)       # fills the caches of the nodes
        again_ms, again = _run(query, engine)
        out["without_failure_ms"] = round(again_ms, 1)
        out["first_run_ms"] = round(whole_ms, 1)

        def kill() -> None:
            time.sleep(args.kill_after)
            readers.nodes[0].kill()

        killer = threading.Thread(target=kill)
        killer.start()
        hit_ms, hit = _run(query, engine)
        killer.join()
        out["node_killed_after_seconds"] = args.kill_after
        out["with_a_node_killed_ms"] = round(hit_ms, 1)
        out["same_answer"] = _rows(hit) == _rows(again) == _rows(whole)
        out["planner_counts"] = dict(engine._fan.counts)
        after_ms, after = _run(query, engine)
        out["next_search_on_the_nodes_left_ms"] = round(after_ms, 1)
        out["same_answer_after"] = _rows(after) == _rows(again)
        for node in readers.nodes[1:]:
            node.kill()
        none_ms, none = _run(query, engine)
        out["with_every_node_gone_ms"] = round(none_ms, 1)
        out["same_answer_with_every_node_gone"] = _rows(none) == _rows(again)
        out["planner_counts_at_the_end"] = dict(engine._fan.counts)
        engine.close()
    finally:
        readers.stop()
    return out


def _rows(out: Any) -> str:
    rows = out.rows if out.rows is not None else out.events
    return json.dumps(rows, default=str, sort_keys=True)


# --------------------------------------------------------------------------- the command line


def main(argv: Optional[List[str]] = None) -> int:
    parser = argparse.ArgumentParser(prog="python3 -m bench.harness.cluster",
                                     description=__doc__.split("\n\n")[0])
    commands = parser.add_subparsers(dest="command")
    commands.required = True

    def common(name: str, help: str) -> Any:
        sub = commands.add_parser(name, help=help)
        sub.add_argument("--standin", metavar="URL",
                         help="the endpoint of the S3 stand-in, for s3:// addresses")
        sub.add_argument("--out", metavar="FILE", help="write the result here as JSON")
        return sub

    sub = common("multiply", "make copies of a folder of gzipped CloudTrail files")
    sub.add_argument("--from", dest="source", required=True, metavar="FOLDER")
    sub.add_argument("--to", required=True, metavar="URL")
    sub.add_argument("--copies", type=int, default=10)
    sub.add_argument("--first", type=int, default=0, help="the number of the first copy")
    sub.add_argument("--files", type=int, default=0, help="only the first N files")
    sub.add_argument("--processes", type=int, default=8)

    for name, help in (("ingest", "ingest a source with several ingest nodes"),
                       ("search", "time searches planned here and read by search nodes"),
                       ("drill", "kill a search node in the middle of a search")):
        sub = common(name, help)
        sub.add_argument("--engine-url", required=True, metavar="URL")
        sub.add_argument("--index", required=True)
        sub.add_argument("--nodes", type=int, default=2)
        sub.add_argument("--workers", type=int, default=2, help="processes of each node")
        sub.add_argument("--scratch", required=True, metavar="FOLDER",
                         help="data folders, caches and logs of the nodes (emptied first)")
        sub.add_argument("--docker", metavar="IMAGE",
                         help="run every node in a container of this image")
        sub.add_argument("--cpus", type=float, default=0.0,
                         help="processors of each container (0: no limit)")
        sub.add_argument("--memory", metavar="SIZE", help="memory of each container, as 4g")
        if name == "ingest":
            sub.add_argument("--source", required=True, metavar="URL")
            sub.add_argument("--source-type", default="aws:cloudtrail")
            sub.add_argument("--partitions", type=int, default=64)
            sub.add_argument("--batch-events", type=int, default=16000)
            sub.add_argument("--lease-seconds", type=float, default=60.0)
            sub.add_argument("--fresh", action="store_true",
                             help="delete the index and its jobs first")
            sub.add_argument("--compact", action="store_true",
                             help="merge the segments afterwards and time it")
            sub.add_argument("--expect", type=int, default=0, metavar="EVENTS")
            sub.add_argument("--kill-after", type=float, default=0.0, metavar="SECONDS")
            sub.add_argument("--kill", type=int, default=1, help="nodes to kill")
        else:
            sub.add_argument("--local-workers", type=int, default=0,
                             help="worker processes of the planner itself")
            sub.add_argument("--repeat", type=int, default=2)
            sub.add_argument("--only", metavar="LABELS", help="labels, separated by commas")
            sub.add_argument("--kill-after", type=float, default=2.0, metavar="SECONDS")

    args = parser.parse_args(argv)
    result = {"multiply": multiply, "ingest": ingest, "search": search,
              "drill": drill}[args.command](args)
    text = json.dumps(result, indent=1, sort_keys=True)
    if args.out:
        with open(args.out, "w", encoding="utf-8") as handle:
            handle.write(text + "\n")
    print(text)
    return 0


if __name__ == "__main__":
    sys.exit(main())
