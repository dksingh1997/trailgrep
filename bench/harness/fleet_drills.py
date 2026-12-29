"""Failure drills on a fleet in containers: nodes are killed, frozen, starved and cut
off while they ingest and while they are searched, and what the index holds afterwards
is compared with the files it was made from, event by event.

    python3 -m bench.harness.fleet_drills prepare --raw DIR --oracle DIR
    python3 -m bench.harness.fleet_drills run --raw DIR --oracle DIR --out DIR \\
        --library native/target/release/libtrailgrep_core.so
    python3 -m bench.harness.fleet_drills report --out DIR --oracle DIR

`--raw` is a folder of gzipped CloudTrail files one level down (`copy-00/x.json.gz`),
as `bench.harness.cluster multiply` writes them. `prepare` reads every file once and
writes down what an index of them has to hold: how many events each file has, a hash
of four fields of every event, and how often each event name and `AccessDenied` occur.

`run` starts, on a Docker network of its own that reaches nothing else:

- the S3 stand-in (`bench.harness.s3_standin`) with the files and the index;
- search nodes (`trailgrep node search`) and ingest nodes (`trailgrep node ingest
  --watch`), each with a share of the processors and of the memory, and restarted by
  Docker when they exit with an error, as an orchestrator restarts a pod;
- clients that plan searches the way a server does and write down every answer.

Then it plays a plan. While the files are ingested: a writer is killed and comes back,
is frozen for longer than its lease, is given a twentieth of a processor, is cut off
the network, is given too little memory, has one of its worker processes stopped, is
restarted, is replaced by a new one, loses a worker process to a kill; every writer
is killed at once; a reader is killed and another frozen; the store is frozen and
restarted. When every file is in:
the writers are started once more and must write nothing, a merge is killed twice and
then finished, and the readers go through the same failures one by one, then two at
once, then all of them, while the clients keep asking. One of the clients is killed
too and comes back.

What is checked:

- every answer a client got. Before the last file is in, a count may not be larger
  than the truth and may not go down. Afterwards it has to be the truth exactly;
- what the job says of itself (`trailgrep node status`): every file done, none failed;
- the index against the files, three times (after the ingest, after the merge, after
  the replaced segments were deleted): every event of every file exactly once, with
  the four fields it has in the file.

- that no search failed: a node, a client or the store that goes down may make a
  search slow, and may not make it fail. Only a search before the first writer has
  made the index is allowed to say that there is none.

Answers that took long are counted for every drill, so the report says what a failure
costs in availability and not only that nothing was lost. `report` writes
`report.json` again from what a run left in `--out`.

`--plan store-away` plays another plan: the store is killed and stays away for 20
seconds, and for 5, is frozen and is restarted, while the files go in and again when
they are in. A request to the store is sent five times unless a setting says otherwise,
with waits that add up to 3.75 to 7.5 seconds, so with the settings as they come a
search of those 20 seconds fails. `--set TRAILGREP_BUCKET_ATTEMPTS=8` gives every node
and client of the fleet eight attempts, whose waits add up to at least 25.75 seconds,
and the same checks then have to hold. `--set` takes any `TRAILGREP_` setting the
harness does not set itself, once for each.

The nodes run the code of this checkout (mounted read-only) in the image
`deploy/docker/Dockerfile` builds, or with `--code image` the code that image has.
"""

from __future__ import annotations

import argparse
import collections
import gzip
import hashlib
import json
import math
import multiprocessing
import os
import random
import re
import shutil
import signal
import subprocess
import sys
import threading
import time
from concurrent.futures import ThreadPoolExecutor
from pathlib import Path
from typing import Any, Dict, Iterable, List, Optional, Tuple

from . import evidence as provenance

__all__ = ["FIELDS", "fingerprint", "describe", "prepare", "truth", "judge", "plan_of",
           "INGEST_PLAN", "SEARCH_PLAN", "SMOKE_INGEST_PLAN", "SMOKE_SEARCH_PLAN",
           "AWAY_INGEST_PLAN", "AWAY_SEARCH_PLAN", "settings_of", "main"]

#: The fields of an event that are compared with the file.
FIELDS = ("eventID", "eventName", "eventTime", "errorCode")
BUCKET = "fleet"
INDEX_URL = "s3://%s/index" % BUCKET
SOURCE_URL = "s3://%s/raw" % BUCKET
STORE_PORT = 9444
READER_PORT = 8320
#: What a node may use. A writer has one worker, a reader eight.
WRITER_CPUS = 2.0
READER_CPUS = 4.0
WRITER_MEMORY = "4g"
READER_MEMORY = "6g"
#: The memory of the drill that gives a node too little.
SMALL_MEMORY = "64m"
#: Seconds a lease of a part is in force: a frozen writer is frozen for longer.
LEASE_SECONDS = 30
#: Seconds after the last file is in within which a client has to see every event.
CONVERGE_SECONDS = 60.0
#: A client that wrote nothing for this long counts as hung.
SILENT_SECONDS = 240.0
#: Seconds after a drill that still count as the drill.
SETTLE_SECONDS = 15.0
#: Seconds between two looks at what every container of the fleet holds in memory.
MEMORY_SECONDS = 15.0
#: The status of a node that SIGTERM stopped before it had begun: 128 and the signal.
STOPPED_AT_START = 143
_UNITS = {"B": 1, "KB": 1000, "MB": 1000 ** 2, "GB": 1000 ** 3, "TB": 1000 ** 4,
          "KIB": 1 << 10, "MIB": 1 << 20, "GIB": 1 << 30, "TIB": 1 << 40}


def memory_bytes(text: str) -> Optional[int]:
    """`413.7MiB` or `1.04GiB / 3GiB`, as `docker stats` writes what a container holds:
    the bytes of the first number. None: not such a text."""
    word = (text or "").split("/")[0].strip()
    digits = word.rstrip("abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ")
    unit = word[len(digits):].upper() or "B"
    try:
        return int(float(digits) * _UNITS[unit])
    except (ValueError, KeyError):
        return None

#: The drills while the files are ingested: seconds after the first writer started,
#: what is done, to whom, and with what. The last one comes well before six writers
#: have 24 GB in (about 450 seconds on the machine this was written on): a drill whose
#: time comes after the last file is not run, and the report says so.
INGEST_PLAN: List[Tuple[float, str, str, Dict[str, Any]]] = [
    (20, "kill", "writer1", {"back_after": 40}),
    (42, "pause", "writer2", {"hold": LEASE_SECONDS + 25}),
    (64, "kill", "reader2", {"back_after": 15}),
    (86, "starve", "writer3", {"hold": 60, "cpus": 0.05}),
    (108, "pause", "store", {"hold": 12}),
    (130, "disconnect", "writer4", {"hold": LEASE_SECONDS + 20}),
    (152, "pause", "reader3", {"hold": 40}),
    (174, "oom", "writer5", {"hold": 30}),
    (196, "stop_process", "writer6", {"hold": LEASE_SECONDS + 20}),
    (218, "restart", "writer1", {}),
    (252, "kill_all", "writers", {"back_after": 10}),
    (276, "restart", "store", {}),
    (298, "burn", "writer2", {"hold": 40, "processes": 6}),
    (320, "replace", "writer3", {}),
    (342, "pause", "writer4", {"hold": LEASE_SECONDS + 25}),
    (364, "kill", "writer5", {"back_after": 5}),
    (386, "kill_process", "writer6", {}),
]

#: The drills on the readers when every file is in, one after another.
SEARCH_PLAN: List[Tuple[str, str, Dict[str, Any]]] = [
    ("kill", "reader1", {"back_after": 20}),
    ("pause", "reader2", {"hold": 40}),
    ("starve", "reader3", {"hold": 40, "cpus": 0.1}),
    ("burn", "reader1", {"hold": 40, "processes": 16}),
    ("stop_process", "reader2", {"hold": 40}),
    ("kill_process", "reader1", {}),
    ("stall", "reader3", {"hold": 40}),
    ("disconnect", "reader1", {"hold": 30}),
    ("oom", "reader2", {"hold": 20}),
    ("restart", "reader3", {}),
    # The process that plans the searches, a server in a deployment: what it was asked
    # is lost with it, and it has to answer right when it is back.
    ("kill", "client2", {"back_after": 5}),
    ("kill", "reader1,reader2", {"back_after": 20}),
    ("kill", "reader1,reader2,reader3", {"back_after": 30}),
    ("pause", "store", {"hold": 15}),
    ("restart", "store", {}),
    ("rolling", "readers", {"between": 12}),
]

#: The store away for longer than five attempts of a request wait (3.75 to 7.5 seconds),
#: for a time they can cover, frozen, and restarted: while the files go in and when they
#: are in. For a fleet that was given more attempts (`--set TRAILGREP_BUCKET_ATTEMPTS=8`).
AWAY_INGEST_PLAN: List[Tuple[float, str, str, Dict[str, Any]]] = [
    (40, "kill", "store", {"back_after": 20}),
    (110, "kill", "store", {"back_after": 5}),
    (170, "pause", "store", {"hold": 15}),
    (240, "kill", "store", {"back_after": 20}),
    (320, "restart", "store", {}),
]
AWAY_SEARCH_PLAN: List[Tuple[str, str, Dict[str, Any]]] = [
    ("kill", "store", {"back_after": 20}),
    ("kill", "store", {"back_after": 5}),
    ("pause", "store", {"hold": 15}),
    ("restart", "store", {}),
    ("kill", "store", {"back_after": 20}),
]

#: Short plans for a few files: they show that the harness works.
SMOKE_INGEST_PLAN: List[Tuple[float, str, str, Dict[str, Any]]] = [
    (4, "kill", "writer1", {"back_after": 5}),
    (8, "pause", "writer2", {"hold": 8}),
    (12, "kill", "reader2", {"back_after": 5}),
]
SMOKE_SEARCH_PLAN: List[Tuple[str, str, Dict[str, Any]]] = [
    ("kill", "reader1", {"back_after": 6}),
    ("pause", "reader2", {"hold": 8}),
    ("stall", "reader3", {"hold": 8}),
    ("stop_process", "reader2", {"hold": 8}),
]


class DrillError(RuntimeError):
    """The harness could not do what the plan says."""


# --------------------------------------------------------------------------- the truth


def fingerprint(values: Iterable[Any]) -> bytes:
    """What stands for the compared fields of one event: 32 bytes."""
    text = json.dumps(list(values), ensure_ascii=True, separators=(",", ":"))
    return hashlib.sha256(text.encode("ascii")).digest()


def describe(body: bytes) -> Tuple[int, bytes, Dict[str, int], int]:
    """Of the text of one CloudTrail file: its events, the fingerprints of all of
    them in the order of the file, how often each event name occurs, and how many
    events have the error code `AccessDenied`."""
    events = json.loads(body)["Records"]
    names = collections.Counter(str(event.get("eventName")) for event in events)
    denied = sum(1 for event in events if event.get("errorCode") == "AccessDenied")
    prints = b"".join(fingerprint(event.get(name) for name in FIELDS) for event in events)
    return len(events), prints, dict(names), denied


def _describe_file(task: Tuple[str, str, str]) -> List[Any]:
    path, key, target = task
    with gzip.open(path, "rb") as stream:
        body = stream.read()
    count, prints, names, denied = describe(body)
    os.makedirs(os.path.dirname(target), exist_ok=True)
    with open(target, "wb") as out:
        out.write(prints)
    return [key, count, os.path.getsize(path), len(body), hashlib.sha256(body).hexdigest(),
            names, denied]


def _described(tasks: List[Tuple[str, str, str]], jobs: int) -> Iterable[List[Any]]:
    """What `_describe_file` says of every file, in order: with one job in this
    process, with more in that many processes."""
    if jobs <= 1:
        for task in tasks:
            yield _describe_file(task)
        return
    with multiprocessing.Pool(jobs) as pool:
        for found in pool.imap(_describe_file, tasks):
            yield found


def source_files(raw: str) -> List[str]:
    """The keys of the files below `raw`, as the nodes will name them."""
    found = []
    for folder in sorted(os.listdir(raw)):
        inner = os.path.join(raw, folder)
        if not os.path.isdir(inner):
            continue
        found.extend("%s/%s" % (folder, name) for name in sorted(os.listdir(inner))
                     if name.endswith(".gz"))
    return found


def prepare(args: Any) -> Dict[str, Any]:
    """Write the oracle of `--raw` into `--oracle`."""
    raw, oracle = os.path.abspath(args.raw), os.path.abspath(args.oracle)
    keys = source_files(raw)
    if not keys:
        raise DrillError("no gzipped file one level below %s" % (raw,))
    os.makedirs(oracle, exist_ok=True)
    tasks = [(os.path.join(raw, key), key, os.path.join(oracle, key + ".sha256"))
             for key in keys]
    names: Dict[str, int] = collections.Counter()
    files, rows, raw_bytes, gzip_bytes, denied = [], 0, 0, 0, 0
    for found in _described(tasks, args.jobs):
        key, count, zipped, size, digest, of_file, refused = found
        files.append([key, count, zipped, digest])
        rows += count
        raw_bytes += size
        gzip_bytes += zipped
        denied += refused
        names.update(of_file)
        print("%d of %d files, %d events" % (len(files), len(tasks), rows), flush=True)
    manifest = {"fields": list(FIELDS), "files": files, "rows": rows, "raw_bytes": raw_bytes,
                "gzip_bytes": gzip_bytes, "denied": denied,
                "names": dict(collections.Counter(names).most_common(40))}
    with open(os.path.join(oracle, "manifest.json"), "w") as out:
        json.dump(manifest, out)
    return {key: manifest[key] for key in ("rows", "raw_bytes", "gzip_bytes", "denied")}


def truth(manifest: Dict[str, Any]) -> Dict[str, Any]:
    """What the questions of a client have to be answered with when every file is in."""
    names = sorted(manifest["names"].items(), key=lambda pair: (-pair[1], pair[0]))
    out: Dict[str, Any] = {"count": manifest["rows"], "denied": manifest["denied"],
                           "group": [[name, count] for name, count in names[:10]],
                           "names": dict(names)}
    for name, count in names[:6]:
        out["name:" + name] = count
    return out


# --------------------------------------------------------------------------- in a container


def _meta(out: Any) -> Dict[str, Any]:
    return out.meta if isinstance(out.meta, dict) else dict(vars(out.meta))


def client(args: Any) -> int:
    """Ask the questions one after another until told to stop, and write down every
    answer. The planner is this process, as it is a server in a deployment."""
    from trailgrep.engine import open_engine
    from trailgrep.query import execute, parse

    stop: List[bool] = []
    signal.signal(signal.SIGTERM, lambda *_: stop.append(True))
    engine = open_engine("chunk", args.engine_url, search_nodes=args.nodes.split(","),
                         scan_workers=args.local_workers)
    # The two `fresh` questions are new each time (a name no event has is excluded),
    # so no cache of a node answers them: every chunk is read again.
    asked = [("count", "| stats count() as n"), ("word", "CreateKeyPair"),
             ("denied", "errorCode=AccessDenied | stats count() as n"),
             ("fresh:denied", "errorCode=AccessDenied NOT eventName=%s | stats count() as n"),
             ("count", "| stats count() as n"), ("id", ""),
             ("group", "| stats count() as n by eventName | sort -n | head 10"),
             ("fresh:group",
              "NOT eventName=%s | stats count() as n by eventName | sort -n | head 10")]
    for name in [name for name in args.names.split(",") if name]:
        asked.append(("name:" + name, "eventName=%s | stats count() as n" % (name,)))
        asked.append(("count", "| stats count() as n"))
    known: Optional[str] = None
    turn = args.offset
    with open(args.log, "a") as log:
        if log.tell():
            log.write("\n")         # a client that was killed left half a line
        while not stop:
            label, text = asked[turn % len(asked)]
            turn += 1
            if label == "id":
                if known is None:
                    continue
                text = "_id=" + known
            elif label.startswith("fresh:"):
                text = text % ("zz%s%d" % (args.name, turn),)
            fan = getattr(engine, "_fan", None)
            before = dict(getattr(fan, "counts", {}) or {})
            record: Dict[str, Any] = {"at": time.time(), "client": args.name, "query": label}
            began = time.perf_counter()
            try:
                out = execute(parse("_index=%s %s" % (args.index, text)), engine, None, None,
                              limit=100, max_scan=10 ** 9)
                rows = out.records()
                meta = _meta(out)
                record.update(seconds=time.perf_counter() - began, rows=len(rows),
                              partial=meta.get("partial"), exact=meta.get("exact"),
                              matched=meta.get("matched"))
                if label.endswith("group"):
                    record["groups"] = [[row.get("eventName"), row.get("n")] for row in rows]
                elif label in ("word", "id"):
                    text_of = json.dumps(rows, sort_keys=True, default=str)
                    record["fingerprint"] = hashlib.sha256(text_of.encode()).hexdigest()[:16]
                    if label == "word" and rows and known is None:
                        known = str(rows[0].get("_id"))
                    if label == "id":
                        # A new planner after a crash can choose a different ID.
                        # Check each result against what this process requested.
                        record["id_matches"] = (len(rows) == 1 and rows[0].get("_id") == known)
                else:
                    record["n"] = rows[0].get("n") if rows else None
            except Exception as err:  # noqa: BLE001 - every failure is an answer here
                record.update(seconds=time.perf_counter() - began,
                              error=type(err).__name__)
            fan = getattr(engine, "_fan", None)
            after = dict(getattr(fan, "counts", {}) or {})
            moved = {key: after[key] - before.get(key, 0) for key in after
                     if key != "requests" and after[key] != before.get(key, 0)}
            if moved:
                record["fan"] = moved
            log.write(json.dumps(record, default=str) + "\n")
            log.flush()
            until = time.monotonic() + args.pause
            while not stop and time.monotonic() < until:
                time.sleep(0.05)
    engine.close()
    return 0


def audit(args: Any) -> int:
    """Compare every event of the index in the folder `--data` with the oracle."""
    from trailgrep.core.timeutil import event_id
    from trailgrep.engine import open_engine
    from trailgrep.engine.chunk.rows import ID_PLACE

    with open(os.path.join(args.oracle, "manifest.json")) as stream:
        manifest = json.load(stream)
    expected, seen = {}, {}
    for key, count, _, _ in manifest["files"]:
        with open(os.path.join(args.oracle, key + ".sha256"), "rb") as stream:
            expected[key] = stream.read()
        seen[key] = bytearray(count)
    rows = extra = changed = by_id = 0
    numbers: Dict[str, Dict[str, int]] = {}
    began = time.monotonic()
    engine = open_engine("chunk", args.data, scan_workers=0)
    try:
        segments = engine._folder(args.index).live()
        for segment in segments:
            for number, info in enumerate(segment.chunks):
                chunk = engine.formats.decode(segment.chunk_bytes(number))
                columns = [chunk.leaves(name) for name in FIELDS]
                files, places, ids = (chunk.leaves("_file"), chunk.leaves(ID_PLACE),
                                      chunk.leaves("_id"))
                for at in range(info.rows):
                    rows += 1
                    name = files[at][0] if files and files[at] else None
                    if name not in seen:
                        extra += 1
                        continue
                    if places and places[at]:
                        ordinal = places[at][0]
                    elif ids and ids[at] and ids[at][0]:
                        if name not in numbers:
                            numbers[name] = {event_id(name, n): n
                                             for n in range(len(seen[name]))}
                        ordinal = numbers[name].get(ids[at][0], -1)
                        by_id += 1
                    else:
                        ordinal = -1
                    if not 0 <= ordinal < len(seen[name]) or seen[name][ordinal]:
                        extra += 1
                        continue
                    seen[name][ordinal] = 1
                    values = [column[at][0] if column and column[at] else None
                              for column in columns]
                    if fingerprint(values) != expected[name][32 * ordinal:32 * ordinal + 32]:
                        changed += 1
    finally:
        engine.close()
    missing = sum(marks.count(0) for marks in seen.values())
    out = {"expected": manifest["rows"], "events": rows, "missing": missing, "extra": extra,
           "changed": changed, "segments": len(segments), "found_by_id": by_id,
           "seconds": round(time.monotonic() - began, 1)}
    print(json.dumps(out), flush=True)
    return 0 if not (missing or extra or changed) and rows == manifest["rows"] else 1


def reader(args: Any) -> int:
    """`trailgrep` with the words given, for a search node whose scans can be held up:
    while the file `--stall` exists, the first scan that arrives waits, and only that
    one. One request of the node is stuck; the node answers every other."""
    from trailgrep.cli import main as trailgrep
    from trailgrep.cluster.searchnode import SearchNode

    scan = SearchNode.scan
    taken = threading.Lock()

    def held(self: Any, payload: Any) -> Any:
        if os.path.exists(args.stall) and taken.acquire(False):
            try:
                sys.stderr.write("drill: a scan waits\n")
                sys.stderr.flush()
                until = time.monotonic() + args.most
                while os.path.exists(args.stall) and time.monotonic() < until:
                    time.sleep(0.1)
            finally:
                taken.release()
        return scan(self, payload)

    SearchNode.scan = held  # type: ignore[method-assign]
    sys.argv = ["trailgrep"] + list(args.words)
    return int(trailgrep() or 0)


def sweep(args: Any) -> int:
    """Delete what the grace period allows: replaced segments and what no commit names."""
    from trailgrep.engine import open_engine

    engine = open_engine("chunk", args.engine_url, scan_workers=0)
    try:
        folder = engine._folder(args.index)
        with folder.locked():
            folder.sweep()
        print(json.dumps(engine.storage(args.index)), flush=True)
    finally:
        engine.close()
    return 0


_HEALTH = ("import json,sys,urllib.request\n"
           "bad=0\n"
           "for url in sys.argv[1:]:\n"
           "    try:\n"
           "        said=json.load(urllib.request.urlopen(url+'/healthz',timeout=3))\n"
           "        bad+=0 if said.get('ok') else 1\n"
           "    except Exception:\n"
           "        bad+=1\n"
           "sys.exit(1 if bad else 0)\n")
#: Sends a signal (its first word: SIGSTOP, SIGKILL) to the worker process of a
#: container that has used the most processor time. A worker is a process that
#: `multiprocessing` started with `spawn`: its command line names `spawn_main`, which
#: the first process, the resource tracker and this command do not.
_CHILD = ("import os,signal,sys\n"
          "kids=[]\n"
          "for name in os.listdir('/proc'):\n"
          "    if not name.isdigit() or name=='1' or int(name)==os.getpid(): continue\n"
          "    try:\n"
          "        stat=open('/proc/%s/stat'%name).read().rsplit(')',1)[1].split()\n"
          "        words=open('/proc/%s/cmdline'%name).read()\n"
          "    except OSError: continue\n"
          "    if 'spawn_main' not in words: continue\n"
          "    kids.append((int(stat[11])+int(stat[12]), int(name)))\n"
          "if not kids: sys.exit(3)\n"
          "os.kill(max(kids)[1], getattr(signal, sys.argv[1]))\n"
          "print(max(kids)[1])\n")
_BURN = ("import multiprocessing,sys,time\n"
         "def spin(seconds):\n"
         "    until=time.monotonic()+seconds\n"
         "    while time.monotonic()<until: pass\n"
         "jobs=[multiprocessing.Process(target=spin,args=(float(sys.argv[2]),))\n"
         "      for _ in range(int(sys.argv[1]))]\n"
         "[job.start() for job in jobs]\n"
         "[job.join() for job in jobs]\n"
         "if not all(job.exitcode == 0 for job in jobs): sys.exit(2)\n"
         "print('burn complete')\n")


# --------------------------------------------------------------------------- the fleet


def _crash_application(expected: List[str]) -> None:
    """Only inside this drill's --init container. Never select a PID on the host."""
    if (not os.path.isfile("/.dockerenv") or expected[:3] != ["-m", "trailgrep", "node"]
            or expected[3:4] not in (["search"], ["ingest"])):
        raise DrillError("not a drill application")

    def command(pid: int) -> List[str]:
        raw = Path("/proc/%d/cmdline" % pid).read_bytes()
        return [os.fsdecode(word) for word in raw.split(bytes(1))[:-1]]

    init = command(1)
    if not init or os.path.basename(init[0]) not in ("docker-init", "tini"):
        raise DrillError("container is missing Docker init")

    def direct(pid: int) -> bool:
        status = Path("/proc/%d/status" % pid).read_text()
        return bool(re.search(r"(?m)^PPid:[ \t]+1$", status))

    matches = []
    for child in os.listdir("/proc"):
        if not child.isdigit():
            continue
        pid = int(child)
        if pid <= 1 or pid == os.getpid():
            continue
        try:
            if not direct(pid):
                continue
            words = command(pid)
        except FileNotFoundError:
            continue
        if words == ["python"] + expected:
            matches.append(pid)
    if len(matches) != 1:
        raise DrillError("no unique direct Trailgrep application child")
    pid = matches[0]
    # Bind the signal to this process even if a PID is recycled while we check.
    fd = os.pidfd_open(pid)
    try:
        if not direct(pid) or command(pid) != ["python"] + expected:
            raise DrillError("application changed before signalling")
        # Docker may end the exec as soon as init exits. The supervisor also
        # requires a changed RestartCount and a fresh authenticated ready sample.
        print(json.dumps({"pid": pid, "at": time.time()}), flush=True)
        signal.pidfd_send_signal(fd, signal.SIGKILL)
    finally:
        os.close(fd)


def _running(state: Dict[str, Any]) -> bool:
    return (state.get("running") is True and state.get("oom_killed") is False
            and state.get("exit") == 0 and type(state.get("restarts")) is int
            and state["restarts"] >= 0)


def _ready(sample: Dict[str, Any]) -> bool:
    return sample.get("up") is True and sample.get("ready") is True and "error" not in sample


def _paired_plan(automatic: bool) -> List[Tuple[int, str, str, Dict[str, Any]]]:
    return [(at, "auto_crash" if automatic else "kill", f"writer{i},reader{i}",
             {} if automatic else {"back_after": 35}) for i, at in enumerate((20, 145), 1)]


class Fleet(object):
    """The containers of one run, and what is done to them."""

    def __init__(self, args: Any) -> None:
        self.args = args
        self.out = os.path.abspath(args.out)
        self.tag = args.tag or os.path.basename(self.out.rstrip("/"))
        self.prefix = "tgd-%s-" % (self.tag,)
        self.network = self.prefix + "net"
        self.tree = os.path.abspath(args.tree or os.path.join(os.path.dirname(__file__),
                                                              "..", ".."))
        self.raw = os.path.abspath(args.raw)
        self.oracle = os.path.abspath(args.oracle)
        self.logs = os.path.join(self.out, "logs")
        self.control = os.path.join(self.out, "control")
        self.bucket = os.path.join(self.out, "bucket")
        with open(os.path.join(self.oracle, "manifest.json")) as stream:
            self.manifest = json.load(stream)
        self.key = os.urandom(24).hex()         # the cluster key of this run only
        self._monitor = None
        self._auto_nodes: Dict[str, Tuple[str, List[str]]] = {}
        self._metrics_token = os.urandom(24).hex()
        self.made: List[str] = []
        self.writers: List[str] = []
        self.readers = ["reader%d" % (n + 1,) for n in range(args.readers)]
        self.clients: List[str] = []
        self.limits: Dict[str, Tuple[float, str]] = {}
        self.next_writer = 0
        self._lock = threading.Lock()
        self._events = os.path.join(self.out, "events.jsonl")
        self.rng = random.Random(args.seed)
        self._watched = threading.Event()
        self._watcher: Optional[threading.Thread] = None

    # -- words ---------------------------------------------------------------------------

    def mark(self, action: str, **more: Any) -> None:
        line = json.dumps(dict(t=time.time(), action=action, **more), default=str)
        with self._lock:
            with open(self._events, "a") as out:
                out.write(line + "\n")
        print(line, flush=True)

    def memory(self) -> Dict[str, int]:
        """What every container of this fleet holds in memory now, in bytes."""
        try:
            said = self.docker("stats", "--no-stream", "--format",
                               "{{.Name}}\t{{.MemUsage}}", check=False, timeout=60)
        except (subprocess.TimeoutExpired, OSError):
            return {}
        out: Dict[str, int] = {}
        for line in said.splitlines():
            name, _, used = line.partition("\t")
            held = memory_bytes(used)
            if name.startswith(self.prefix) and held is not None:
                out[name[len(self.prefix):]] = held
        return out

    def watch_memory(self) -> None:
        """Write down every `MEMORY_SECONDS` what the containers hold, until the end."""
        def look() -> None:
            while not self._watched.wait(MEMORY_SECONDS):
                held = self.memory()
                if held:
                    line = json.dumps({"t": time.time(), "action": "memory", "bytes": held})
                    with self._lock:
                        with open(self._events, "a") as out:
                            out.write(line + "\n")

        self._watcher = threading.Thread(target=look, name="drill-memory", daemon=True)
        self._watcher.start()

    def docker(self, *words: str, check: bool = True, timeout: float = 300.0) -> str:
        done = subprocess.run(["docker"] + list(words), stdout=subprocess.PIPE,
                              stderr=subprocess.STDOUT, text=True, timeout=timeout)
        if check and done.returncode:
            raise DrillError("docker %s: %s" % (" ".join(words[:3]), done.stdout.strip()[-400:]))
        return done.stdout.strip()

    def environment(self) -> Dict[str, str]:
        from . import s3_standin

        env = self._own_environment(s3_standin)
        if getattr(self.args, "monitor", False):
            env["TRAILGREP_METRICS_TOKEN"] = self._metrics_token
        given = settings_of(getattr(self.args, "set", None))
        taken = sorted(set(given) & set(env))
        if taken:
            raise DrillError("the harness sets %s itself" % (", ".join(taken),))
        env.update(given)
        return env

    def _own_environment(self, s3_standin: Any) -> Dict[str, str]:
        env = {"AWS_ACCESS_KEY_ID": s3_standin.ACCESS_KEY,
               "AWS_SECRET_ACCESS_KEY": s3_standin.SECRET_KEY, "AWS_REGION": "us-east-1",
               "AWS_SHARED_CREDENTIALS_FILE": "/dev/null", "AWS_CONFIG_FILE": "/dev/null",
               "TRAILGREP_S3_ENDPOINT": "http://store:%d" % (STORE_PORT,),
               "TRAILGREP_ENGINE": "chunk", "TRAILGREP_ENGINE_URL": INDEX_URL,
               "TRAILGREP_CLUSTER_KEY": self.key, "TRAILGREP_CHUNK_NATIVE": "require",
               "PYTHONDONTWRITEBYTECODE": "1", "NO_PROXY": "*", "no_proxy": "*"}
        if self.args.code == "tree":
            env["PYTHONPATH"] = "/work/src:/work"
            if self.args.library:
                env["TRAILGREP_NATIVE_LIB"] = "/native/libtrailgrep_core.so"
        else:
            env["PYTHONPATH"] = "/drill"
        return env

    def words(self, name: str, command: List[str], alias: Optional[str] = None,
              cpus: Optional[float] = None, memory: Optional[str] = None,
              restart: bool = False, detach: bool = True, network: bool = True,
              mounts: Iterable[str] = (), env: Optional[Dict[str, str]] = None,
              tree: bool = False) -> List[str]:
        """`docker run ...` for one container of the fleet."""
        out = ["docker", "run", "--pull=never", "--no-healthcheck", "--name",
               self.prefix + name, "-d" if detach else "--rm"]
        if restart:
            out += ["--restart", "on-failure"]
            if getattr(self.args, "paired_auto", False):
                out.append("--init")
        out += ["--network", self.network if network else "none"]
        if network and alias:
            out += ["--network-alias", alias]
        if cpus:
            out += ["--cpus", "%g" % (cpus,)]
        if memory:
            out += ["--memory", memory, "--memory-swap", memory]
        if self.args.code == "tree" or tree:
            out += ["-v", self.tree + ":/work:ro"]
            if self.args.library and self.args.code == "tree":
                out += ["-v", os.path.abspath(self.args.library)
                        + ":/native/libtrailgrep_core.so:ro"]
        else:
            out += ["-v", os.path.join(self.tree, "bench") + ":/drill/bench:ro"]
        for mount in mounts:
            out += ["-v", mount]
        merged = self.environment()
        if tree and self.args.code != "tree":
            merged["PYTHONPATH"] = "/work/src:/work"
            merged.pop("TRAILGREP_CHUNK_NATIVE", None)
        merged.update(env or {})
        for key in sorted(merged):
            out += ["-e", "%s=%s" % (key, merged[key])]
        return out + ["--entrypoint", "python", self.args.image] + command

    def start(self, name: str, command: List[str], **options: Any) -> None:
        output = self.docker(*self.words(name, command, **options)[1:])
        with self._lock:
            self.made.append(name)
            if options.get("restart") and getattr(self.args, "paired_auto", False):
                # Never exec against a name that might now belong to another run.
                container = output.splitlines()[-1] if output else ""
                if not re.fullmatch("[a-f0-9]{64}", container):
                    raise DrillError("missing Docker container ID")
                self._auto_nodes[name] = (container, list(command))
        if options.get("cpus") and options.get("memory"):
            self.limits[name] = (options["cpus"], options["memory"])
        self.mark("start", who=name)

    def once(self, name: str, command: List[str], timeout: float = 1800.0,
             **options: Any) -> Tuple[int, str]:
        """Run a container to its end: its exit status and what it wrote."""
        words = self.words(name, command, detach=False, **options)
        self.docker("rm", "-f", self.prefix + name, check=False)
        done = subprocess.run(words, stdout=subprocess.PIPE, stderr=subprocess.PIPE,
                              text=True, timeout=timeout)
        with open(os.path.join(self.logs, name + ".out"), "w") as out:
            out.write(done.stdout)
        with open(os.path.join(self.logs, name + ".err"), "w") as out:
            out.write(done.stderr)
        self.mark("ran", who=name, rc=done.returncode)
        return done.returncode, done.stdout

    def tool(self, *words: str, timeout: float = 120.0) -> Tuple[int, str]:
        """A command in the container that is there for looking at the fleet."""
        done = subprocess.run(["docker", "exec", self.prefix + "tools"] + list(words),
                              stdout=subprocess.PIPE, stderr=subprocess.DEVNULL, text=True,
                              timeout=timeout)
        return done.returncode, done.stdout

    def state(self, name: str) -> Dict[str, Any]:
        text = self.docker("inspect", "--format",
                           "{{.State.Running}} {{.State.ExitCode}} {{.RestartCount}} "
                           "{{.State.OOMKilled}}", self.prefix + name, check=False)
        parts = text.split()
        if len(parts) != 4:
            return {"running": False, "missing": True}
        return {"running": parts[0] == "true", "exit": int(parts[1]),
                "restarts": int(parts[2]), "oom_killed": parts[3] == "true"}

    # -- the nodes -----------------------------------------------------------------------

    def job_words(self) -> List[str]:
        return [SOURCE_URL, "--source", "aws:cloudtrail", "--index", self.args.index,
                "--all-files", "--partitions", str(self.args.partitions), "--json"]

    def setup(self) -> None:
        for folder in (self.logs, self.control, os.path.join(self.bucket, BUCKET)):
            os.makedirs(folder)
        self.docker("network", "create", "--internal", self.network)
        self.mark("network", name=self.network, code=self.args.code, image=self.args.image)
        self.watch_memory()
        self.start("store", ["-c", "from bench.harness.s3_standin import serve; "
                             "serve('/bucket', %d, host='0.0.0.0').serve_forever()"
                             % (STORE_PORT,)], alias="store", tree=True,
                   mounts=[self.bucket + ":/bucket",
                           self.raw + ":/bucket/%s/raw:ro" % (BUCKET,)])
        self.start("tools", ["-c", "import time; time.sleep(10**7)"])
        for number, name in enumerate(self.readers, 1):
            self.start_reader(name, number)
        if not self.wait_readers(60):
            raise DrillError("reader fleet did not become healthy")

    def start_reader(self, name: str, number: int) -> None:
        words = ["node", "search", "--listen", "0.0.0.0:%d" % (READER_PORT + number,),
                 "--workers", str(self.args.reader_workers)]
        env = {"TRAILGREP_CHUNK_CACHE_DIR": "/var/lib/trailgrep/cache",
               "TRAILGREP_CHUNK_CACHE_BYTES": "2GiB"}
        mounts: List[str] = []
        if number == len(self.readers) and not getattr(self.args, "paired_auto", False):
            # The last reader is the one whose scans the plan can hold up.
            words = ["-m", "bench.harness.fleet_drills", "reader", "--stall",
                     "/control/stall-" + name, "--"] + words
            mounts = [self.control + ":/control:ro"]
        else:
            words = ["-m", "trailgrep"] + words
        self.start(name, words, alias=name, cpus=READER_CPUS, memory=READER_MEMORY,
                   restart=True, env=env, mounts=mounts)

    def reader_urls(self) -> List[str]:
        return ["http://%s:%d" % (name, READER_PORT + number)
                for number, name in enumerate(self.readers, 1)]

    def wait_readers(self, seconds: float) -> bool:
        until = time.monotonic() + seconds
        while time.monotonic() < until:
            try:
                if self.tool("python", "-c", _HEALTH, *self.reader_urls(), timeout=30)[0] == 0:
                    return True
            except subprocess.TimeoutExpired:
                pass
            time.sleep(1.0)
        return False

    def start_writer(self, workers: int = 1) -> str:
        with self._lock:
            self.next_writer += 1
            name = "writer%d" % (self.next_writer,)
            self.writers.append(name)
        words = ["-m", "trailgrep", "node", "ingest"] + self.job_words() + [
            "--workers", str(workers), "--batch-events", "16000", "--lease-seconds",
            str(LEASE_SECONDS), "--watch", "--interval", "10"]
        env = {"TRAILGREP_NODE_METRICS_LISTEN": "0.0.0.0:8292"} if getattr(
            self.args, "monitor", False) else {}
        self.start(name, words, cpus=WRITER_CPUS, memory=WRITER_MEMORY, restart=True, env=env)
        return name

    def wait_index(self, seconds: float = 15.0) -> None:
        """Gate initial traffic on index publication, keeping the ingest timer running."""
        command = ("import sys; from trailgrep.engine import open_engine; "
                   "e=open_engine('chunk',sys.argv[1],scan_workers=0,search_nodes=()); "
                   "present=sys.argv[2] in e.list_indexes(); e.close(); sys.exit(0 if present else 3)")
        started = time.monotonic()
        while time.monotonic() - started < seconds:
            left = seconds - (time.monotonic() - started)
            try:
                rc, _ = self.tool("python", "-c", command, INDEX_URL, self.args.index,
                                  timeout=max(0.1, left))
            except subprocess.TimeoutExpired:
                break
            if rc == 0:
                self.mark("index_ready", seconds=round(time.monotonic() - started, 3))
                return
            if rc != 3:
                raise DrillError("index discovery failed before starting benchmark clients")
            time.sleep(0.2)
        raise DrillError("index was not published before the first fault window")

    def start_client(self) -> str:
        number = len(self.clients) + 1
        name = "client%d" % (number,)
        self.clients.append(name)
        names = ",".join(name for name, _ in truth(self.manifest)["group"][:6])
        self.start(name, ["-m", "bench.harness.fleet_drills", "client", "--name", name,
                          "--engine-url", INDEX_URL, "--index", self.args.index, "--nodes",
                          ",".join(self.reader_urls()), "--log", "/logs/%s.jsonl" % (name,),
                          "--offset", str(3 * number), "--names", names,
                          "--local-workers", "2"],
                   mounts=[self.logs + ":/logs"], cpus=2.0, memory="3g")
        return name

    def status(self) -> Optional[Dict[str, Any]]:
        try:
            code, said = self.tool("python", "-m", "trailgrep", "node", "status",
                                   *self.job_words(), timeout=90)
            return json.loads(said) if code == 0 else None
        except (subprocess.TimeoutExpired, ValueError):
            return None

    def finished(self, state: Optional[Dict[str, Any]]) -> bool:
        return bool(state) and state.get("done") == len(self.manifest["files"]) \
            and state.get("events") == self.manifest["rows"] and not state.get("left") \
            and not state.get("failed") and not state.get("partial")

    # -- what is done to a node ------------------------------------------------------------

    def targets(self, target: str) -> List[str]:
        if target == "writers":
            return list(self.writers)
        if target == "readers":
            return list(self.readers)
        return target.split(",")

    def drill(self, phase: str, kind: str, target: str, options: Dict[str, Any]) -> None:
        """One line of a plan, with what it took and whether it could be done."""
        names = self.targets(target)
        self.mark("drill_start", phase=phase, kind=kind, target=target, options=options,
                  targets=names)
        recovered = {}
        error = None
        try:
            replacement = getattr(self, "_" + kind)(names, **options)
            if kind == "replace":
                names = replacement
            if getattr(self.args, "monitor", False) and kind != "auto_crash":
                recovered = self._wait_targets(names)
        except Exception as err:  # noqa: BLE001 - the plan goes on, the report says it
            # Docker timeout exceptions can contain the full environment.
            error = type(err).__name__
        self.mark("drill_end", phase=phase, kind=kind, target=target, error=error,
                  states={name: self.state(name) for name in names}, recovered=recovered)

    def _wait_targets(self, names: List[str]) -> dict:
        # Store and planner recovery are checked via live client queries and Docker.
        targets = {k: v for k, v in self._metric_targets().items() if k in names}
        if not targets:
            return {}
        until = time.monotonic() + 90
        while time.monotonic() < until:
            try:
                rc, body = self.tool("python", "-m", "bench.harness.node_probe",
                                     json.dumps(targets), timeout=10)
                found = json.loads(body) if rc == 0 else {}
                if all(_ready(found.get(name, {})) for name in targets):
                    return found
            except (ValueError, OSError, subprocess.TimeoutExpired):
                pass
            time.sleep(.5)
        raise DrillError("node readiness did not recover")

    def _names(self, names: List[str]) -> List[str]:
        return [self.prefix + name for name in names]

    def _kill(self, names: List[str], back_after: float = 10.0) -> None:
        # One of them may be down already, by another drill or by itself. The others
        # are killed all the same, and every one of them is started again: a drill
        # that stopped here left the writers it had killed dead for the rest of a run.
        said = self.docker("kill", *self._names(names), check=False)
        wrong = [line for line in said.splitlines() if "Error" in line]
        if not set(self._names(names)).issubset(said.splitlines()):
            wrong.append("no kill acknowledgement for every target")
        try:
            time.sleep(back_after)
        finally:
            self.docker("start", *self._names(names))
        if wrong:
            raise DrillError("docker kill: %s" % ("; ".join(wrong)[-400:],))

    _kill_all = _kill

    def _auto_crash(self, names: List[str]) -> None:
        """Crash both applications together and leave recovery entirely to Docker."""
        target = ",".join(names)
        if target not in {pair[2] for pair in _paired_plan(True)}:
            raise DrillError("unexpected automatic drill targets")
        before = {name: self.state(name) for name in names}
        if not all(_running(before[name]) and name in self._auto_nodes for name in names):
            raise DrillError("paired applications were not running")

        def crash(name: str) -> Dict[str, Any]:
            container, command = self._auto_nodes[name]
            script = ("import json,sys; from bench.harness.fleet_drills import _crash_application; "
                      "_crash_application(json.loads(sys.argv[1]))")
            said = self.docker("exec", container, "python", "-c", script, json.dumps(command),
                               check=False, timeout=15)
            try:
                result = json.loads(said)
                if type(result["pid"]) is int and result["pid"] > 1 and result["at"] > 0:
                    return result
            except (ValueError, KeyError, TypeError):
                pass
            raise DrillError("no verified application signal for " + name)

        with ThreadPoolExecutor(max_workers=2) as pool:
            signals = dict(zip(names, pool.map(crash, names)))
        self.mark("paired_signals", target=target, before=before, signals=signals)
        deadline = time.monotonic() + 90
        while time.monotonic() < deadline:
            states = {name: self.state(name) for name in names}
            if all(_running(states[n]) and states[n]["restarts"] == before[n]["restarts"] + 1
                   for n in names):
                addresses = {n: self._metric_targets()[n] for n in names}
                try:
                    rc, body = self.tool("python", "-m", "bench.harness.node_probe",
                                         json.dumps(addresses), timeout=10)
                    nodes = json.loads(body) if not rc else {}
                except (ValueError, OSError, subprocess.TimeoutExpired):
                    nodes = {}
                if all(_ready(nodes.get(n, {})) for n in names):
                    self.mark("paired_recovered", target=target, states=states, nodes=nodes)
                    return
            time.sleep(0.5)
        raise DrillError("missing automatic restarts or readiness after 90 seconds")

    def _restart(self, names: List[str]) -> None:
        before = {name: self._inspect(name, ".State.StartedAt") for name in names}
        self.docker("restart", "--time", "10", *self._names(names))
        for name in names:
            if not before[name] or self._inspect(name, ".State.StartedAt") == before[name]:
                raise DrillError("restart did not change the container start time")

    def _inspect(self, name: str, field: str) -> str:
        return self.docker("inspect", "--format", "{{" + field + "}}", self.prefix + name)

    def _rolling(self, names: List[str], between: float = 12.0) -> None:
        for name in names:
            self._restart([name])
            time.sleep(between)

    def _pause(self, names: List[str], hold: float = 30.0) -> None:
        self.docker("pause", *self._names(names))
        try:
            if not all(self._inspect(n, ".State.Paused") == "true" for n in names):
                raise DrillError("pause was not observed")
            time.sleep(hold)
        finally:
            # A node that was killed meanwhile is no longer frozen: that is no error.
            for name in names:
                self.docker("unpause", self.prefix + name, check=False)

    def _starve(self, names: List[str], hold: float = 30.0, cpus: float = 0.05) -> None:
        for name in names:
            self.docker("update", "--cpus", "%g" % (cpus,), self.prefix + name)
        try:
            if not all(self._inspect(n, ".HostConfig.NanoCpus") == str(round(cpus * 1e9))
                       for n in names):
                raise DrillError("CPU limit did not change")
            time.sleep(hold)
        finally:
            for name in names:
                self.docker("update", "--cpus", "%g" % (self.limits[name][0],),
                            self.prefix + name)

    def _oom(self, names: List[str], hold: float = 20.0) -> None:
        # Docker may refuse an update, or accept it without killing a
        # process. Neither a low memory limit nor a timer proves an OOM.
        if not all(_running(self.state(name)) for name in names):
            raise DrillError("memory-pressure target was not running")
        since = "%.9f" % time.time()
        changed = []
        observed = set()
        try:
            for name in names:
                self.docker("update", "--memory", SMALL_MEMORY, "--memory-swap", SMALL_MEMORY,
                            self.prefix + name)
                changed.append(name)
            until = time.monotonic() + hold
            while time.monotonic() < until:
                for name in names:
                    state = self.state(name)
                    if state.get("oom_killed") is True:
                        observed.add(name)
                time.sleep(0.25)
        finally:
            for name in changed:
                memory = self.limits[name][1]
                self.docker("update", "--memory-swap", memory, "--memory", memory,
                            self.prefix + name)
                if not self.state(name).get("running"):
                    self.docker("start", self.prefix + name)
        # A quick restart can reset State.OOMKilled before the next poll.
        # A generic restart is not evidence of memory pressure.
        for name in set(names) - observed:
            events = self.docker("events", "--since", since, "--until", "%.9f" % time.time(),
                                 "--filter", "container=" + self.prefix + name, "--filter", "event=oom",
                                 "--format", "{{.Action}}", timeout=10)
            if "oom" not in events.splitlines():
                raise DrillError("no observed memory-pressure kill")
        self.mark("memory_pressure", targets=names)

    def _disconnect(self, names: List[str], hold: float = 30.0) -> None:
        for name in names:
            self.docker("network", "disconnect", self.network, self.prefix + name)
        try:
            for name in names:
                networks = self._inspect(name, "json .NetworkSettings.Networks")
                if not networks or self.network in json.loads(networks):
                    raise DrillError("network disconnect was not observed")
            time.sleep(hold)
        finally:
            for name in names:
                words = ["network", "connect"]
                if name in self.readers or name == "store":
                    words += ["--alias", name]
                self.docker(*(words + [self.network, self.prefix + name]))

    def _stop_process(self, names: List[str], hold: float = 30.0) -> None:
        stopped = []
        for name in names:
            said = self.docker("exec", self.prefix + name, "python", "-c", _CHILD, "SIGSTOP")
            stopped.append((name, said.split()[-1]))
        self.mark("stopped_process", processes=stopped)
        try:
            time.sleep(hold)
        finally:
            for name, process in stopped:
                self.docker("exec", self.prefix + name, "python", "-c",
                            "import os,signal; os.kill(%d, signal.SIGCONT)" % (int(process),),
                            check=False)

    def _kill_process(self, names: List[str]) -> None:
        """A worker process of a node is killed, as a system out of memory kills one:
        the node itself goes on."""
        killed = []
        for name in names:
            said = self.docker("exec", self.prefix + name, "python", "-c", _CHILD, "SIGKILL")
            killed.append((name, said.split()[-1]))
        self.mark("killed_process", processes=killed)
        time.sleep(SETTLE_SECONDS)

    def _burn(self, names: List[str], hold: float = 30.0, processes: int = 8) -> None:
        def burn(name: str) -> None:
            said = self.docker("exec", self.prefix + name, "python", "-c", _BURN,
                               str(processes), str(hold), timeout=hold + 30)
            if said.strip() != "burn complete":
                raise DrillError("CPU stress did not complete")
        with ThreadPoolExecutor(max_workers=len(names)) as pool:
            list(pool.map(burn, names))

    def _stall(self, names: List[str], hold: float = 30.0) -> None:
        if names != self.readers[-1:]:
            raise DrillError("the requested reader has no stall hook")

        def held() -> int:
            return self.docker("logs", self.prefix + names[0]).count("drill: a scan waits")
        before = held()
        paths = [os.path.join(self.control, "stall-" + name) for name in names]
        for path in paths:
            open(path, "w").close()
        try:
            time.sleep(hold)
        finally:
            for path in paths:
                os.unlink(path)
        if held() <= before:
            raise DrillError("no reader entered the stall hook")

    def _replace(self, names: List[str]) -> List[str]:
        replacements = []
        for name in names:
            self.docker("kill", self.prefix + name)
            self.keep_log(name)
            self.docker("rm", "-f", "-v", self.prefix + name)
            with self._lock:
                self.writers.remove(name)
                self.made.remove(name)
            if self.state(name).get("missing") is not True:
                raise DrillError("replaced writer is still present")
            new = self.start_writer()
            replacements.append(new)
            self.mark("replaced", who=name, by=new)
        return replacements

    # -- the phases ------------------------------------------------------------------------

    def ingest_phase(self, plan: List[Tuple[float, str, str, Dict[str, Any]]]) -> bool:
        for number in range(self.args.writers):
            # The last writer has two worker processes: one of them can be stopped.
            self.start_writer(2 if number == self.args.writers - 1 else 1)
        began = time.monotonic()
        self.mark("ingest_start")
        if getattr(self.args, "monitor", False):
            self._monitor = threading.Thread(target=self.monitor_nodes, daemon=True)
            self._monitor.start()
            self.wait_index()
        for _ in range(2):
            self.start_client()
        threads: List[threading.Thread] = []
        left = sorted(plan, key=lambda line: line[0])
        done = False
        last = 0.0
        while time.monotonic() - began < self.args.ingest_seconds:
            now = time.monotonic() - began
            while left and left[0][0] <= now:
                _, kind, target, options = left.pop(0)
                thread = threading.Thread(target=self.drill,
                                          args=("ingest", kind, target, options))
                thread.start()
                threads.append(thread)
            if now - last >= self.args.status_seconds:
                last = now
                state = self.status()
                if state is not None:
                    self.mark("status", seconds=round(now, 1), **{
                        key: state.get(key) for key in ("done", "events", "left", "failed",
                                                        "partial", "held")})
                if self.finished(state):
                    done = True
                    break
            time.sleep(0.5)
        self.mark("ingest_complete" if done else "ingest_incomplete",
                  seconds=round(time.monotonic() - began, 1),
                  skipped=[[kind, target] for _, kind, target, _ in left])
        for thread in threads:
            thread.join()
        return done

    def _metric_targets(self) -> Dict[str, str]:
        targets = {name: "%s%s:%s" % (self.prefix, name, READER_PORT + number)
                   for number, name in enumerate(self.readers, 1)}
        targets.update({name: self.prefix + name + ":8292" for name in list(self.writers)})
        return targets

    def monitor_nodes(self) -> None:
        while not self._watched.is_set():
            targets = self._metric_targets()
            try:
                rc, body = self.tool("python", "-m", "bench.harness.node_probe",
                                     json.dumps(targets), timeout=10)
                self.mark("node_sample", nodes=json.loads(body) if not rc else {}, rc=rc)
            except (ValueError, OSError, subprocess.TimeoutExpired) as err:
                self.mark("node_sample", nodes={}, error=type(err).__name__)
            if self._watched.wait(5):
                break

    def stop_writers(self) -> None:
        names = list(self.writers)
        self.mark("writers_stopping")
        self.docker("stop", "--time", "90", *self._names(names), check=False, timeout=400)
        self.mark("writers_stopped", states={name: self.state(name) for name in names})

    def idle_writers(self) -> None:
        """Every writer once more, without `--watch`: there is nothing left to write."""
        results: Dict[str, Any] = {}

        def one(number: int) -> None:
            name = "again%d" % (number,)
            code, said = self.once(name, ["-m", "trailgrep", "node", "ingest"]
                                   + self.job_words() + ["--workers", "1",
                                                         "--lease-seconds",
                                                         str(LEASE_SECONDS)],
                                   cpus=WRITER_CPUS, memory=WRITER_MEMORY)
            try:
                report = json.loads(said[said.index("{"):])
            except ValueError:
                report = {}
            results[name] = {"rc": code, "events": report.get("events"),
                             "objects": report.get("objects"), "ok": report.get("ok")}

        threads = [threading.Thread(target=one, args=(number,))
                   for number in range(1, self.args.writers + 1)]
        for thread in threads:
            thread.start()
        for thread in threads:
            thread.join()
        self.mark("writers_again", results=results, status=self.status())

    def audit(self, label: str) -> None:
        index = os.path.join(self.bucket, BUCKET, "index")
        code, said = self.once("audit-" + label,
                               ["-m", "bench.harness.fleet_drills", "audit", "--data", "/data",
                                "--oracle", "/oracle", "--index", self.args.index],
                               network=False, mounts=[index + ":/data:ro",
                                                      self.oracle + ":/oracle:ro"],
                               memory="6g")
        try:
            found = json.loads(said.strip().splitlines()[-1])
        except (ValueError, IndexError):
            found = {}
        self.mark("audit", label=label, rc=code, **found)

    def compaction_phase(self) -> None:
        words = ["-m", "trailgrep", "engine", "compact", "--index", self.args.index]
        for number, delay in enumerate(self.args.merge_kills, 1):
            name = "merge%d" % (number,)
            self.start(name, words, cpus=4.0, memory="6g")
            time.sleep(delay)
            self.docker("kill", self.prefix + name)
            state = self.state(name)
            if state.get("running") or state.get("exit") != 137:
                raise DrillError("merge was not interrupted")
            self.mark("merge_killed", who=name, after=delay, state=state)
        code, said = self.once("merge", words, cpus=4.0, memory="6g")
        self.mark("merged", rc=code, said=said[-300:])

    def search_phase(self, plan: List[Tuple[str, str, Dict[str, Any]]]) -> None:
        self.start_client()
        self.mark("search_start")
        time.sleep(self.args.quiet_seconds)
        self.mark("search_quiet_end")
        for kind, target, options in plan:
            self.drill("search", kind, target, options)
            if not self.wait_readers(90):
                raise DrillError("reader fleet did not recover after " + kind)
            time.sleep(SETTLE_SECONDS)
        self.mark("search_end")

    def sweep_phase(self, merged_at: float) -> None:
        wait = self.args.grace_seconds + 5 - (time.time() - merged_at)
        if wait > 0:
            self.mark("waiting_for_grace", seconds=round(wait, 1))
            time.sleep(wait)
        code, said = self.once("sweep", ["-m", "bench.harness.fleet_drills", "sweep",
                                         "--engine-url", INDEX_URL, "--index",
                                         self.args.index])
        self.mark("swept", rc=code, said=said[-300:])

    def keep_log(self, name: str) -> None:
        text = self.docker("logs", self.prefix + name, check=False, timeout=120)
        with open(os.path.join(self.logs, name + ".log"), "w") as out:
            out.write(text)

    def teardown(self) -> None:
        self._watched.set()
        if self._monitor:
            self._monitor.join(15)
        if self._watcher is not None:
            self._watcher.join(90)
        if self.clients:
            self.docker("stop", "--time", "20", *self._names(self.clients), check=False)
        states = {}
        for name in list(self.made):
            states[name] = self.state(name)
            try:
                self.keep_log(name)
            except (DrillError, subprocess.TimeoutExpired, OSError):
                pass
            self.docker("rm", "-f", "-v", self.prefix + name, check=False)
        self.docker("network", "rm", self.network, check=False)
        self.mark("stopped", states=states)
        if not self.args.keep_bucket:
            shutil.rmtree(self.bucket, ignore_errors=True)


def _length(options: Dict[str, Any]) -> float:
    """About how long a drill keeps its node, with the time the node needs afterwards."""
    return float(options.get("hold", options.get("back_after", 0.0))) + SETTLE_SECONDS


def plan_of(name: str, seed: int) -> Tuple[List[Tuple[float, str, str, Dict[str, Any]]],
                                           List[Tuple[str, str, Dict[str, Any]]]]:
    """The two plans of a run. `standard`: as written above. `smoke`: the short ones.
    `store-away`: the store goes away, for longer than five attempts of a request wait.
    `shuffled`: the standard drills in another order and on other nodes, by `seed`. Two
    drills on the same node never overlap (the later one waits for the earlier one to
    end), and a writer that was replaced is not named again; a drill on every writer
    can still fall into a drill on one of them, as two failures can."""
    if name == "smoke":
        return list(SMOKE_INGEST_PLAN), list(SMOKE_SEARCH_PLAN)
    if name == "standard":
        return list(INGEST_PLAN), list(SEARCH_PLAN)
    if name == "store-away":
        return list(AWAY_INGEST_PLAN), list(AWAY_SEARCH_PLAN)
    if name != "shuffled":
        raise DrillError("no plan is called %r" % (name,))
    rng = random.Random(seed)
    times = [line[0] for line in INGEST_PLAN]
    lines = [line[1:] for line in INGEST_PLAN]
    rng.shuffle(lines)
    ingest = []
    for at, (kind, target, options) in zip(times, lines):
        if target.startswith("writer") and target != "writers":
            # writer6 is the one with two processes; a replaced writer is gone.
            choice = ["writer%d" % (n,) for n in range(1, 6)]
            target = "writer6" if kind.endswith("_process") else rng.choice(choice)
        elif target.startswith("reader"):
            target = "reader%d" % (rng.randint(1, 3),)
        ingest.append((at + rng.uniform(-8, 8), kind, target, dict(options)))
    gone: List[str] = []
    busy: Dict[str, float] = {}
    kept = []
    every = ["writer%d" % (n,) for n in range(1, 7)]
    for at, kind, target, options in sorted(ingest, key=lambda line: line[0]):
        if target in gone:
            continue                # that writer is no longer there
        # All writers at once is a drill on each of them: it waits until none is in
        # another drill, and the drills after it wait for it.
        touched = every if target == "writers" else [target]
        at = round(max([at] + [busy.get(name, 0.0) for name in touched]), 1)
        for name in touched:
            busy[name] = at + _length(options)
        if kind == "replace":
            gone.append(target)
        kept.append((at, kind, target, options))
    kept.sort(key=lambda line: line[0])
    search = list(SEARCH_PLAN)
    rng.shuffle(search)
    return kept, search


def settings_of(words: Optional[Iterable[str]]) -> Dict[str, str]:
    """`--set NAME=VALUE`, as often as it was given: the settings of Trailgrep that every
    node and client of the fleet gets on top of those of the harness."""
    found: Dict[str, str] = {}
    for word in words or ():
        name, mark, value = str(word).partition("=")
        if not mark or not name.startswith("TRAILGREP_") or not name[10:].replace(
                "_", "").isalnum() or name != name.upper():
            raise DrillError("--set takes TRAILGREP_NAME=VALUE")
        if name in found:
            raise DrillError("--set names %s twice" % (name,))
        found[name] = value
    return found


def _public_settings(settings: Dict[str, str]) -> Dict[str, str]:
    """Keep common benchmark parameters, never arbitrary environment values."""
    numeric = {"TRAILGREP_CHUNK_ROWS", "TRAILGREP_CHUNK_SCAN_WORKERS",
               "TRAILGREP_BUCKET_ATTEMPTS", "TRAILGREP_BUCKET_RETRY_SECONDS",
               "TRAILGREP_BUCKET_REQUEST_SECONDS"}
    result = {}
    for name, value in settings.items():
        allowed = ((name in numeric and re.fullmatch(r"[0-9]+(?:\.[0-9]+)?", value))
                   or (name == "TRAILGREP_CHUNK_COMPRESSION"
                       and value in ("auto", "deflate", "zstd", "none")))
        result[name] = value if allowed else "[hidden]"
    return result


def only_kinds(ingest: List[Tuple[float, str, str, Dict[str, Any]]],
               search: List[Tuple[str, str, Dict[str, Any]]], kinds: str) -> Tuple[
                   List[Tuple[float, str, str, Dict[str, Any]]],
                   List[Tuple[str, str, Dict[str, Any]]]]:
    """The two plans with only the drills of the kinds named (`kill,pause`): a short
    round that looks at one way of failing. No kinds named: the plans as they are."""
    wanted = set(word.strip() for word in (kinds or "").split(",") if word.strip())
    if not wanted:
        return ingest, search
    known = set(line[1] for line in INGEST_PLAN) | set(line[0] for line in SEARCH_PLAN)
    if wanted - known:
        raise DrillError("no drill is called %s" % (", ".join(sorted(wanted - known)),))
    return ([line for line in ingest if line[1] in wanted],
            [line for line in search if line[0] in wanted])


def _runtime(fleet: Fleet) -> dict:
    args = fleet.args
    try:
        image = json.loads(fleet.docker("image", "inspect", "--format",
                                        "{{json .}}", args.image))
        image_id = image["Id"]
        if not re.fullmatch("sha256:[0-9a-f]{64}", image_id):
            raise DrillError("missing immutable image ID")
        if args.code == "tree":
            revision = provenance.checkout(fleet.tree)
        else:
            labels = image["Config"].get("Labels") or {}
            revision = labels.get("org.opencontainers.image.revision")
        if not provenance.revision(revision) or (args.revision and args.revision != revision):
            raise DrillError("revision does not match measured checkout or image label")
        args.image = image_id
        return dict(commit=revision, image_id=image_id,
                    library_sha256=(provenance.checksum(args.library)
                                    if args.library and args.code == "tree" else None))
    except (OSError, KeyError, TypeError, ValueError, subprocess.CalledProcessError) as exc:
        raise DrillError("cannot resolve a clean measured tree, image or library") from exc


def run(args: Any) -> int:
    ingest_plan, search_plan = only_kinds(*plan_of(args.plan, args.seed), kinds=args.only)
    given = settings_of(getattr(args, "set", None))
    automatic = getattr(args, "paired_auto", False)
    plan_name = args.plan
    if getattr(args, "paired", False) or automatic:
        if args.writers < 2 or args.readers < 2:
            raise DrillError("paired loss requires spare readers and writers")
        if "ingest-drills" not in args.phases.split(","):
            raise DrillError("paired loss requires the ingest-drills phase")
        args.monitor = True
        plan_name = "paired-auto" if automatic else "paired"
        ingest_plan, search_plan = _paired_plan(automatic), []
    fleet = Fleet(args)
    runtime = _runtime(fleet)
    revision = runtime["commit"]
    os.makedirs(args.out)
    fleet.environment()         # refuses a setting of the harness before anything starts
    phases = args.phases.split(",")
    with open(os.path.join(fleet.out, "plan.json"), "w") as out:
        json.dump({"plan": plan_name, **runtime, "merge_kills": args.merge_kills,
                   "monitor": getattr(args, "monitor", False), "seed": args.seed, "only": args.only,
                   "set": _public_settings(given),
                   "ingest": ingest_plan,
                   "search": search_plan, "phases": phases, "code": args.code,
                   "image": args.image, "writers": args.writers, "readers": args.readers},
                  out, indent=1)
    root = Path(fleet.out)
    fleet.mark("revision", commit=revision, plan_sha256=provenance.checksum(root / "plan.json"))
    try:
        fleet.setup()
        done = fleet.ingest_phase(ingest_plan if "ingest-drills" in phases else [])
        fleet.stop_writers()
        if done:
            fleet.idle_writers()
        fleet.audit("after_ingest")
        merged_at = time.time()
        if "merge" in phases:
            fleet.compaction_phase()
            merged_at = time.time()
            fleet.audit("after_merge")
        if "search" in phases:
            fleet.search_phase(search_plan)
        if "sweep" in phases:
            fleet.sweep_phase(merged_at)
            fleet.audit("after_sweep")
            time.sleep(args.quiet_seconds)
        fleet.mark("run_end")
    finally:
        fleet.teardown()
    if _runtime(fleet) != runtime:
        raise DrillError("runtime changed during benchmark")
    inputs = provenance.capture(root, "plan.json", fleet.manifest)
    with (root / "capture.json").open("x") as out:
        json.dump(inputs, out, sort_keys=True)
    report = judge(fleet.out, fleet.manifest)
    print(json.dumps({key: report[key] for key in ("passed", "hard_failures", "summary")},
                     indent=1))
    return 0 if report["passed"] else 1


# --------------------------------------------------------------------------- the verdict


def _quantile(values: List[float], share: float) -> Optional[float]:
    if not values:
        return None
    ordered = sorted(values)
    return round(ordered[min(len(ordered) - 1, int(share * len(ordered)))], 3)


def classify(record: Dict[str, Any], facts: Dict[str, Any], complete: Optional[float],
             seen_whole: Dict[str, bool], last_count: Dict[str, int]) -> str:
    """What one answer of a client is: `ok`, `error`, `partial`, `wrong` (it says
    something that is not so) or `stale` (after the last file was in, less than the
    truth, within the time a client is given to see it)."""
    if record.get("error"):
        # Before the first writer has made the index there is nothing to ask.
        early = "unknown index" in record["error"] and not last_count.get(record["client"])
        return "early" if early else "error"
    if record.get("partial") is not False or record.get("exact") is not True:
        return "partial"
    label, who = record["query"], record["client"]
    if label.startswith("fresh:"):
        label = label[len("fresh:"):]
    if label in ("word", "id"):
        if "matched" not in record:
            return "wrong"
        matched = record["matched"]
        if (type(matched) is not int or matched < 0 or type(record.get("rows")) is not int
                or record["rows"] != min(100, matched)):
            return "wrong"
        if label == "id":
            return "ok" if matched == 1 and record.get("id_matches") is True else "wrong"
        expected = facts["names"].get("CreateKeyPair")
        if expected is not None:
            if matched > expected:
                return "wrong"
            if complete is not None and record["at"] >= complete and matched != expected:
                if seen_whole.get(who) or record["at"] > complete + CONVERGE_SECONDS:
                    return "wrong"
                return "stale"
        return "ok"
    if label == "group":
        got = record.get("groups")
        # Older oracles retain only the 40 most frequent names. During
        # ingest a lower-ranked name can temporarily enter the top ten.
        names = facts["names"]
        unlisted = min(names.values()) if len(names) == 40 else 0
        if not isinstance(got, list) or len(got) > 10 or any(
                not isinstance(row, list) or len(row) != 2 or not isinstance(row[0], str)
                or type(row[1]) is not int or not 0 < row[1] <= names.get(row[0], unlisted)
                for row in got) or len({name for name, _ in got}) != len(got):
            return "wrong"
        if complete is not None and record["at"] >= complete and sorted(got) != sorted(facts["group"]):
            if seen_whole.get(who) or record["at"] > complete + CONVERGE_SECONDS:
                return "wrong"
            return "stale"
        return "ok"
    want = facts.get(label)
    got = record.get("n")
    if type(want) is not int or "n" not in record:
        return "wrong"
    if got is not None and (type(got) is not int or got < 0):
        return "wrong"
    if got is None:
        got = 0                     # a count over no events has no row
    if got > want:
        return "wrong"
    if label == "count":
        if got < last_count.get(who, 0):
            return "wrong"
        last_count[who] = got
        if got == want:
            seen_whole[who] = True
    if got == want:
        return "ok"
    if complete is None or record["at"] <= complete:
        return "ok"
    if record["at"] <= complete + CONVERGE_SECONDS and not seen_whole.get(who):
        return "stale"
    return "wrong"


def _window(records: List[Dict[str, Any]], begin: float, end: float) -> Dict[str, Any]:
    inside = [record for record in records
              if begin <= record["at"] <= end or begin <= record["at"] + record["seconds"] <= end
              or (record["at"] <= begin and record["at"] + record["seconds"] >= end)]
    kinds = collections.Counter(record["verdict"] for record in inside)
    seconds = [record["seconds"] for record in inside]
    errors = collections.Counter(record["error"][:160] for record in inside
                                 if record.get("error"))
    return {"answers": len(inside), "ok": kinds.get("ok", 0), "errors": kinds.get("error", 0),
            "partial": kinds.get("partial", 0), "wrong": kinds.get("wrong", 0),
            "stale": kinds.get("stale", 0), "p50_seconds": _quantile(seconds, 0.5),
            "p95_seconds": _quantile(seconds, 0.95),
            "slowest_seconds": round(max(seconds), 3) if seconds else None,
            "moved_chunks": sum((record.get("fan") or {}).get("moved_chunks", 0)
                                for record in inside),
            "local_chunks": sum((record.get("fan") or {}).get("local_chunks", 0)
                                for record in inside),
            "error_texts": dict(errors.most_common(3))}


def _check_pairs(plan: dict, events: dict, records: list, rows: int, hard: list) -> list:
    """The manual outage and automatic crash need different proof of recovery."""
    automatic = plan["plan"] == "paired-auto"
    prescribed = _paired_plan(automatic)
    starts, ends = events["drill_start"], events["drill_end"]
    samples = events["node_sample"]
    evidence = []
    if not plan.get("monitor"):
        hard.append("paired drills require node monitoring")
    if (len(starts) != 2 or len(ends) != 2
            or [e.get("target") for e in starts] != [p[2] for p in prescribed]):
        hard.append("both paired drills must run")
        return evidence
    if (len(events["ingest_start"]) != 1 or len(events["ingest_complete"]) != 1
            or events["ingest_complete"][0].get("skipped") != []):
        hard.append("paired drills need a complete ingest without skipped faults")
        return evidence
    begin = events["ingest_start"][0]["t"]
    complete = events["ingest_complete"][0]["t"]
    audits = {"after_ingest"} | {"after_" + phase for phase in ("merge", "sweep")
                                  if phase in plan.get("phases", [])}
    if not audits.issubset({a.get("label") for a in events["audit"]}):
        hard.append("missing paired event audit")
    for audit in events["audit"]:
        if (audit.get("events") != rows or audit.get("expected") != rows
                or any(type(audit.get(k)) is not int or audit[k] != 0
                       for k in ("rc", "missing", "extra", "changed"))):
            hard.append("incomplete paired audit evidence")
    again = (events["writers_again"] or [{}])[0]
    replay, status = again.get("results", {}), again.get("status") or {}
    if (len(events["writers_again"]) != 1 or set(replay) != {
            "again%d" % (i + 1) for i in range(plan["writers"])}
            or any(r.get("ok") is not True or r.get("objects") != 0 for r in replay.values())
            or any(status.get(k) != 0 for k in ("failed", "partial", "held", "left"))):
        hard.append("missing paired writer replay evidence")
    if any(r.get("exact") is not True or r.get("partial") is not False
           or r["verdict"] != "ok" for r in records):
        hard.append("paired client answers were not all exact and complete")
    for client in ("client1", "client2"):
        own = [r for r in records if r.get("client") == client]
        if (not any(r["at"] < complete for r in own)
                or not any(r["at"] >= complete and r.get("query") == "count"
                           and r.get("n") == rows and r["verdict"] == "ok"
                           and r["at"] + r["seconds"] <= complete + CONVERGE_SECONDS
                           for r in own)):
            hard.append("missing paired full-count convergence for " + client)
    for start, (offset, kind, target, options) in zip(starts, prescribed):
        matching = [end for end in ends if end.get("target") == target]
        if (len(matching) != 1 or start.get("options") != options
                or any(e.get("kind") != kind or e.get("phase") != "ingest"
                       for e in (start, *matching)) or matching[0].get("error", True) is not None
                or not begin + offset - 1 <= start["t"] < complete
                or matching[0]["t"] <= start["t"]):
            hard.append("missing or unsuccessful paired drill for " + target)
            continue
        end = matching[0]
        for client in ("client1", "client2"):
            own = [r for r in records if r.get("client") == client]
            if not _window(own, start["t"], end["t"])["ok"]:
                hard.append("no successful search during paired fault " + target + " by " + client)
        for name in target.split(","):
            if not _running(end.get("states", {}).get(name, {})):
                hard.append("paired node did not return running " + name)
            if not any(x["t"] < start["t"] and _ready(x["nodes"].get(name, {})) for x in samples):
                hard.append("no ready sample before paired fault " + name)
            if not automatic:
                lost = [x["t"] for x in samples if start["t"] <= x["t"] < start["t"] + 35
                        and x["nodes"].get(name, {}).get("up") is False]
                if (end["t"] - start["t"] < 35 or not lost or
                        not any(x["t"] > lost[0] and _ready(x["nodes"].get(name, {}))
                                for x in samples)):
                    hard.append("no observed loss and recovery for " + name)
        if not automatic:
            continue
        signals = [e for e in events["paired_signals"] if e.get("target") == target]
        recovered = [e for e in events["paired_recovered"] if e.get("target") == target]
        if (len(signals) != 1 or len(recovered) != 1 or not
                start["t"] <= signals[0]["t"] <= recovered[0]["t"] <= end["t"]):
            hard.append("missing automatic recovery evidence for " + target)
            continue
        sent, back = signals[0], recovered[0]
        delay = round(back["t"] - start["t"], 3)
        entry = {"target": target, "seconds_to_ready": delay, "restarts": {}}
        for name in target.split(","):
            signal_info = sent.get("signals", {}).get(name, {})
            old = sent.get("before", {}).get(name, {})
            new = back.get("states", {}).get(name, {})
            if (type(signal_info.get("pid")) is not int or signal_info["pid"] <= 1
                    or type(signal_info.get("at")) not in (float, int)
                    or not start["t"] - .25 <= signal_info["at"] <= sent["t"] + .25
                    or not _running(old) or not _running(new)
                    or new["restarts"] != old["restarts"] + 1
                    or end.get("states", {}).get(name, {}).get("restarts") != new["restarts"]
                    or not _ready(back.get("nodes", {}).get(name, {}))):
                hard.append("missing verified automatic restart and readiness for " + name)
            else:
                entry["restarts"][name] = {"before": old["restarts"], "after": new["restarts"]}
        if len(entry["restarts"]) == 2:
            stamps = [sent["signals"][n]["at"] for n in target.split(",")]
            entry["signal_skew_seconds"] = round(abs(stamps[0] - stamps[1]), 4)
            if entry["signal_skew_seconds"] > min(1, delay) or delay > 90:
                hard.append("paired signals or recovery outside timing budget " + target)
        evidence.append(entry)
    return evidence


def _check_plan(plan: dict, events: dict, records: list, manifest: dict, hard: list) -> None:
    """Reconstruct the requested run independently of the recorded outcomes."""
    if not provenance.revision(plan["commit"]):
        hard.append("missing tested revision")
    phases = set(plan["phases"])
    if not phases <= {"ingest-drills", "search", "merge", "sweep"}:
        hard.append("unknown phase")
    if plan["plan"] == "standard" and (
            plan["only"] or plan["monitor"] is not True
            or phases != {"ingest-drills", "merge", "search", "sweep"}
            or plan["merge_kills"] != [3.0, 9.0]):
        hard.append("standard requires all monitored phases, drills and both merge kills")
    if plan["plan"] in ("paired", "paired-auto"):
        ingest, search = _paired_plan(plan["plan"] == "paired-auto"), []
    else:
        ingest, search = only_kinds(*plan_of(plan["plan"], plan["seed"]), kinds=plan["only"])
    if json.loads(json.dumps([ingest, search])) != [plan["ingest"], plan["search"]]:
        hard.append("plan does not match its named drill schedule")
    expected = [("ingest", *x[1:]) for x in ingest if "ingest-drills" in phases]
    expected += [("search", *x) for x in search if "search" in phases]
    observed = [(e["phase"], e["kind"], e["target"], e["options"]) for e in events["drill_start"]]

    def schedule(rows):
        return collections.Counter(json.dumps(row, sort_keys=True) for row in rows)

    if schedule(expected) != schedule(observed):
        hard.append("missing or unexpected planned drills")
    labels = ["after_ingest"]
    stages = ["ingest_start", "ingest_complete", "writers_stopped", "writers_again"]
    if "merge" in phases:
        stages.append("merged")
        labels.append("after_merge")
        if ([e["after"] for e in events["merge_killed"]] != plan["merge_kills"]
                or any(e["state"].get("exit") != 137 for e in events["merge_killed"])):
            hard.append("missing merge interruption evidence")
    if "search" in phases:
        stages.extend(["search_start", "search_quiet_end", "search_end"])
    if "sweep" in phases:
        stages.append("swept")
        labels.append("after_sweep")
    stages += ["run_end", "stopped"]
    if any(len(events[key]) != 1 for key in stages):
        hard.append("missing or duplicate phase evidence")
        return
    stamps = [events[key][0]["t"] for key in stages]
    if stamps != sorted(stamps):
        hard.append("out-of-order phase evidence")
    if ([a["label"] for a in events["audit"]] != labels
            or any(a.get("expected") != manifest["rows"]
                   or any(type(a.get(k)) is not int or a[k] != 0
                          for k in ("rc", "missing", "extra", "changed")) for a in events["audit"])):
        hard.append("missing or incomplete event audit")
    again = events["writers_again"][0]
    if (set(again["results"]) != {"again%d" % n for n in range(1, plan["writers"] + 1)}
            or any(item.get("objects") != 0 or item.get("ok") is not True
                   for item in again["results"].values())):
        hard.append("incomplete writer replay")
    complete, end = events["ingest_complete"][0], events["run_end"][0]["t"]
    if (not math.isfinite(complete["seconds"]) or complete["seconds"] <= 0 or
            abs(complete["t"] - stamps[0] - complete["seconds"]) > .25):
        hard.append("ingest timing does not match the recorded events")
    for start in events["drill_start"]:
        if start["phase"] == "ingest" and not stamps[0] <= start["t"] < complete["t"]:
            hard.append("fault outside ingestion")
        if start["phase"] == "search" and not (
                events["search_quiet_end"][0]["t"] <= start["t"] < events["search_end"][0]["t"]):
            hard.append("fault outside search")
    if complete.get("skipped") != []:
        hard.append("incomplete ingest drill schedule")
    for who in ("client1", "client2", "client3") if "search" in phases else ("client1", "client2"):
        own = [r for r in records if r["client"] == who and r["verdict"] == "ok" and r["at"] <= end]
        if who != "client3" and not any(stamps[0] <= r["at"] < complete["t"] for r in own):
            hard.append(who + " has no verified ingest coverage")
        if not any(r["at"] >= complete["t"] and r["query"] == "count" and
                   r.get("n") == manifest["rows"] for r in own):
            hard.append(who + " did not verify the final count")
        if "search" in phases and not any(events["search_start"][0]["t"] <= r["at"] <= end for r in own):
            hard.append(who + " has no verified search coverage")


def _fleet_health(plan, events, hard):
    """Check the last known health of every member, including replacement writers."""
    samples = events["node_sample"]
    readers = {"reader%d" % n for n in range(1, plan["readers"] + 1)}
    writers = {"writer%d" % n for n in range(1, plan["writers"] + 1)}
    for replacement in events["replaced"]:
        writers.remove(replacement["who"])
        writers.add(replacement["by"])
    stopped = events["stopped"][0]["states"]
    shutdown = events["writers_stopped"][0]
    if set(shutdown["states"]) != writers:
        hard.append("missing or unexpected writers at shutdown")
    for name in readers | writers:
        state = stopped.get(name, {})
        if name in readers:
            if not _running(state):
                hard.append("reader not running at teardown " + name)
            end = events["run_end"][0]["t"]
        else:
            if (state != shutdown["states"].get(name) or state.get("running") is not False
                    or state.get("exit") not in (0, STOPPED_AT_START) or state.get("oom_killed") is not False):
                hard.append("writer did not exit cleanly " + name)
            end = (events["writers_stopping"] or [shutdown])[0]["t"]
        restarts = state.get("restarts")
        if type(restarts) is not int or not 0 <= restarts <= 3:
            hard.append("unexpected restart count for " + name)
        recent = [point for point in samples if end - 30 <= point["t"] <= end]
        if not recent or not _ready(recent[-1]["nodes"].get(name, {})):
            hard.append("no recent readiness before shutdown " + name)
    if not _running(stopped.get("store", {})):
        hard.append("store not running at teardown")


def _client_coverage(start, end, by_client, hard):
    """Every active planner must return a verified answer around each standard fault."""
    clients = ("client1", "client2", "client3") if start["phase"] == "search" else ("client1", "client2")
    for client in clients:
        # A deliberately killed planner has no requests until it restarts.
        targeted = client == start["target"]
        begin = end["t"] if targeted else start["t"]
        until = end["t"] + SETTLE_SECONDS if targeted else max(end["t"], begin + 5)
        if not _window(by_client.get(client, []), begin, until)["ok"]:
            hard.append(client + " silent around fault " + start["target"])


def _check_recovered(start, end, plan, events, hard):
    kind, target = start["kind"], start["target"]
    names = set(target.split(","))
    if target in ("readers", "writers"):
        names = {target[:-1] + str(i + 1) for i in range(plan[target])}
    if target == "writers" or kind == "replace":
        for replacement in events["replaced"]:
            if replacement["t"] <= end["t"] and replacement["who"] in names:
                names.remove(replacement["who"])
                names.add(replacement["by"])
        if kind == "replace" and names == {target}:
            hard.append("no verified replacement " + target)
    if set(end["states"]) != names or not all(_running(s) for s in end["states"].values()):
        hard.append("drill target not running after " + target)
    if kind != "auto_crash":
        for name in names:
            if name.startswith(("writer", "reader")) and not _ready(
                    end.get("recovered", {}).get(name, {})):
                hard.append("missing post-fault readiness for " + name)


def judge(out: str, manifest: Dict[str, Any]) -> Dict[str, Any]:
    """Rejudge evidence, replacing a stale pass even after an interrupted run."""
    try:
        report = _judge(out, manifest)
    except (OSError, ValueError, TypeError, KeyError, AttributeError, ArithmeticError, IndexError):
        report = {"passed": False, "hard_failures": ["malformed or unreadable fleet evidence"],
                  "summary": {}, "notes": [], "drills": []}
    with open(os.path.join(out, "report.json"), "w") as stream:
        json.dump(report, stream, indent=1)
    return report


def _judge(out: str, manifest: Dict[str, Any]) -> Dict[str, Any]:
    events = []
    with open(os.path.join(out, "events.jsonl")) as stream:
        for line in stream:
            events.append(json.loads(line))
    logs = os.path.join(out, "logs")
    records: List[Dict[str, Any]] = []
    incomplete = False
    for name in sorted(os.listdir(logs)):
        if name.startswith("client") and name.endswith(".jsonl"):
            with open(os.path.join(logs, name)) as stream:
                for line in stream:
                    if not line.strip():
                        continue
                    try:
                        row = json.loads(line)
                        if (not isinstance(row, dict) or row.get("client") != name[:-6]
                                or not isinstance(row.get("query"), str)
                                or any(type(row.get(k)) not in (int, float) or
                                       not math.isfinite(row[k]) or row[k] < 0 for k in ("at", "seconds"))):
                            incomplete = True
                            continue
                        records.append(row)
                    except ValueError:
                        incomplete = True  # expected only when a client is deliberately stopped
    records.sort(key=lambda record: record["at"])
    facts = truth(manifest)
    by_action: Dict[str, List[Dict[str, Any]]] = collections.defaultdict(list)
    for event in events:
        by_action[event["action"]].append(event)
    complete = by_action["ingest_complete"][0]["t"] if by_action["ingest_complete"] else None
    seen_whole: Dict[str, bool] = {}
    last_count: Dict[str, int] = {}
    for record in records:
        record["verdict"] = classify(record, facts, complete, seen_whole, last_count)
    hard: List[str] = []
    notes: List[str] = []

    if complete is None:
        hard.append("the ingest did not finish in the time given")
    plan = {}
    plan_path = os.path.join(out, "plan.json")
    if os.path.isfile(plan_path):
        with open(plan_path) as source:
            plan = json.load(source)
    if not isinstance(plan, dict):
        plan = {}
    if incomplete:
        hard.append("malformed or misattributed client evidence")
    try:
        _check_plan(plan, by_action, records, manifest, hard)
        if plan.get("monitor"):
            _fleet_health(plan, by_action, hard)
    except (KeyError, TypeError, ValueError, DrillError, IndexError):
        hard.append("missing or invalid plan or phase evidence")
    root = Path(out)
    inputs = {}
    try:
        inputs = provenance.capture(root, "plan.json", manifest)
        revision, = by_action["revision"]
        if (revision["commit"] != plan["commit"]
                or revision["plan_sha256"] != inputs["files"]["plan.json"]
                or inputs != json.loads((root / "capture.json").read_text())):
            hard.append("capture or revision has changed")
    except (KeyError, OSError, ValueError):
        hard.append("missing capture checksums or measured revision")
    # An index lookup failure is never a startup exception after publication.
    if plan.get("monitor") or by_action["index_ready"]:
        for record in records:
            if record["verdict"] == "early":
                record["verdict"] = "error"
            elif not record.get("error") and (record.get("exact") is not True or
                                               record.get("partial") is not False):
                record["verdict"] = "partial"
    partial = sum(record["verdict"] == "partial" for record in records)
    if partial:
        hard.append("%d partial or unverified answers" % partial)
    samples = by_action["node_sample"]
    if plan.get("monitor"):
        expected = {"%s%d" % (kind, i + 1) for kind, key in
                    (("writer", "writers"), ("reader", "readers")) for i in range(plan.get(key, 0))}
        observed = {name for point in samples for name, state in point["nodes"].items()
                    if state.get("up")}
        # All nodes should be observed more than once, and at least one
        # reader must still be serving near the end of the measured run.
        if (not samples or any(sum(point.get("nodes", {}).get(name, {}).get("up") is True
                                   for point in samples) < 2 for name in expected)
                or not any(any(name.startswith("reader") and _ready(state)
                               for name, state in point.get("nodes", {}).items())
                           for point in samples[-3:])):
            hard.append("node monitoring did not establish sustained coverage")
        if expected - observed:
            hard.append("missing metric endpoints " + ", ".join(sorted(expected - observed)))
    recovery = []
    if plan.get("plan") in ("paired", "paired-auto"):
        recovery = _check_pairs(plan, by_action, records, manifest["rows"], hard)
    for event in by_action["ingest_complete"][:1]:
        for kind, target in event.get("skipped") or []:
            hard.append("the drill %s on %s was not run: every file was in before its "
                         "time" % (kind, target))
    wrong = [record for record in records if record["verdict"] == "wrong"]
    if wrong:
        first = {key: wrong[0].get(key) for key in ("at", "client", "query", "n", "groups")}
        hard.append("%d answers were wrong, the first: %s" % (len(wrong), json.dumps(first)))
    # No drill of a plan takes away what a search needs for longer than it waits: the
    # chunks of a node that is gone are read by another, a read of the store that broke
    # is asked for again. Until the ninth round on 24 GB a search that failed was
    # counted and did not fail the run, and two searches that failed when the store
    # was restarted in the middle of a chunk went by in a round that passed.
    failed = [record for record in records if record["verdict"] == "error"]
    if failed:
        first = {key: failed[0].get(key) for key in ("at", "client", "query")}
        first["error"] = str(failed[0].get("error"))[:300]
        hard.append("%d searches failed, the first: %s" % (len(failed), json.dumps(first)))
    for event in by_action["audit"]:
        if event.get("rc") != 0 or event.get("missing") or event.get("extra") \
                or event.get("changed") or event.get("events") != manifest["rows"]:
            hard.append("the audit %s found: %s" % (event.get("label"), json.dumps(
                {key: event.get(key) for key in ("rc", "events", "missing", "extra",
                                                 "changed")})))
    for event in by_action["writers_again"]:
        for name, result in sorted(event["results"].items()):
            if result.get("rc") != 0 or result.get("events") != 0:
                hard.append("%s, started when nothing was left, said %s"
                            % (name, json.dumps(result)))
        state = event.get("status") or {}
        if state.get("events") != manifest["rows"] or state.get("failed") \
                or state.get("partial") or state.get("left"):
            hard.append("the job says of itself: %s" % (json.dumps(state),))
    for event in by_action["merged"] + by_action["swept"]:
        if event.get("rc") != 0:
            hard.append("%s ended with status %s: %s"
                        % (event["action"], event.get("rc"), event.get("said")))
    by_client: Dict[str, List[Dict[str, Any]]] = collections.defaultdict(list)
    for record in records:
        by_client[record["client"]].append(record)
    end = by_action["run_end"][0]["t"] if by_action["run_end"] else events[-1]["t"]
    for who, own in sorted(by_client.items()):
        gaps = [(later["at"] - (earlier["at"] + earlier["seconds"]), earlier["at"])
                for earlier, later in zip(own, own[1:])]
        gaps.append((end - (own[-1]["at"] + own[-1]["seconds"]), own[-1]["at"]))
        longest = max(gaps)
        if longest[0] > SILENT_SECONDS:
            hard.append("%s wrote nothing for %.0f seconds" % (who, longest[0]))
    if not records:
        hard.append("no client wrote an answer")
    stopped = by_action["stopped"][0]["states"] if by_action["stopped"] else {}
    # A node that the system killed for its memory, and was not brought back, was lost
    # without anyone doing it: no drill leaves a node like that at the end of a run.
    for name, state in sorted(stopped.items()):
        if state.get("oom_killed"):
            hard.append("%s was killed for its memory" % (name,))
        elif name.startswith("client") and state.get("exit"):
            hard.append("%s ended with status %s" % (name, state.get("exit")))
    # A writer that is told to stop writes down how far it got and leaves with 0. One
    # that was told while it started has nothing to write down: it leaves with 143
    # (`trailgrep.cli.entry`), which is no failure and is said.
    for event in by_action["writers_stopped"]:
        for name, state in sorted((event.get("states") or {}).items()):
            if state.get("exit") == STOPPED_AT_START and not state.get("running"):
                notes.append("%s was told to stop while it started and left with status %d"
                             % (name, STOPPED_AT_START))
            elif state.get("exit") or state.get("running"):
                hard.append("%s, told to stop, %s" % (
                    name, "still ran" if state.get("running")
                    else "left with status %s" % (state.get("exit"),)))
    peaks: Dict[str, int] = {}
    for event in by_action["memory"]:
        for name, held in (event.get("bytes") or {}).items():
            peaks[name] = max(peaks.get(name, 0), int(held))

    drills = []
    starts: Dict[Tuple[str, str, str], Dict[str, Any]] = {}
    for event in events:
        if event["action"] == "drill_start":
            key = (event["phase"], event["kind"], event["target"])
            if key in starts:
                hard.append("overlapping duplicate drill")
            starts[key] = event
        elif event["action"] == "drill_end":
            begun = starts.pop((event["phase"], event["kind"], event["target"]), None)
            if begun is None or event["t"] <= begun["t"]:
                hard.append("unmatched or invalid drill end")
                continue
            item = {"phase": event["phase"], "kind": event["kind"], "target": event["target"],
                    "options": begun.get("options"), "error": event.get("error"),
                    "seconds": round(event["t"] - begun["t"], 1), "states": event.get("states")}
            if plan.get("monitor"):
                _check_recovered(begun, event, plan, by_action, hard)
                item["ready"] = sorted(event.get("recovered", {}))
            if plan.get("plan") == "standard":
                _client_coverage(begun, event, by_client, hard)
            duration = event["t"] - begun["t"]
            options = begun["options"]
            minimum = options.get("hold", options.get("back_after", options.get("between", 0)))
            if duration < max(.01, minimum - .05):
                hard.append("drill shorter than requested " + event["target"])
            item.update(_window(records, begun["t"], event["t"] + SETTLE_SECONDS))
            if "error" not in event or event["error"] is not None or not item["ok"]:
                hard.append("the drill %s on %s could not be done as planned: %s"
                             % (event["kind"], event["target"], event["error"]))
            drills.append(item)
    if starts:
        hard.append("unfinished drills")
    if any(row["verdict"] == "stale" for row in records):
        hard.append("stale answers after completion")
    quiet = None
    if by_action["search_start"] and by_action["search_quiet_end"]:
        quiet = _window(records, by_action["search_start"][0]["t"],
                        by_action["search_quiet_end"][0]["t"])
    ingest_window = None
    if by_action["ingest_start"]:
        ingest_window = _window(records, by_action["ingest_start"][0]["t"],
                                complete if complete is not None else end)
    whole = _window(records, records[0]["at"], end) if records else None
    converged = None
    if complete is not None:
        # Measure the reply, not the start of a request. The status poll may
        # observe completion later than an earlier full-count query.
        firsts = [min((record["at"] + record["seconds"] for record in own
                       if record["at"] >= complete and record["query"] == "count"
                       and record["verdict"] == "ok"
                       and record.get("n") == facts["count"]), default=None)
                  for own in by_client.values() if own[0]["at"] < complete]
        if firsts and all(first is not None for first in firsts):
            converged = round(max(firsts) - complete, 1)
    traces: Dict[str, int] = {}
    writer_errors = {}
    for name in sorted(os.listdir(logs)):
        if name.endswith((".log", ".err")):
            with open(os.path.join(logs, name), errors="replace") as stream:
                text = stream.read()
                count = text.count("Traceback (most recent call last)")
                # Structured writer output may contain several reports after restarts.
                # Never copy exception text or paths into the public summary.
                if re.fullmatch(r"writer[0-9]+[.]log", name):
                    errors = len(re.findall(r'"errors"\s*:\s*\[\s*(?![\s\]])', text))
                    if errors:
                        writer_errors[name] = errors
            if count:
                traces[name] = count
    if writer_errors:
        hard.append("writer reported one or more errors")
    if traces:
        hard.append("tracebacks in container logs")
    summary = {
        "writer_error_reports": writer_errors,
        "merge_kills": [e.get("after") for e in by_action["merge_killed"]],
        "node_samples": len(samples),
        "paired_recovery": recovery,
        "ingest_seconds": by_action["ingest_complete"][0]["seconds"] if complete else None,
        "drills_skipped": (by_action["ingest_complete"] or by_action["ingest_incomplete"]
                           or [{}])[0].get("skipped"),
        "seconds_until_every_client_saw_every_event": converged,
        "answers": whole, "while_ingesting": ingest_window, "search_quiet": quiet,
        "audits": [{key: event.get(key) for key in ("label", "rc", "events", "missing",
                                                    "extra", "changed", "segments",
                                                    "seconds")}
                   for event in by_action["audit"]],
        "writers_at_the_stop": (by_action["writers_stopped"] or [{}])[0].get("states"),
        "restarts": {name: state.get("restarts") for name, state in sorted(stopped.items())
                     if state.get("restarts")},
        "tracebacks_in_logs": traces,
        "most_memory_bytes": dict(sorted(peaks.items())),
    }
    report = {"passed": not hard, "hard_failures": hard, "notes": notes, "summary": summary,
              "commit": plan.get("commit"), "plan": plan.get("plan"),
              "phases": plan.get("phases"), "only": plan.get("only"),
              "monitor": plan.get("monitor"), "truth": facts, "drills": drills}
    return provenance.seal(report, inputs)


# --------------------------------------------------------------------------- the command line


def _parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(description=__doc__.split("\n\n")[0])
    commands = parser.add_subparsers(dest="command", required=True)

    made = commands.add_parser("prepare", help="write the oracle of a folder of files")
    made.add_argument("--raw", required=True)
    made.add_argument("--oracle", required=True)
    made.add_argument("--jobs", type=int, default=6)

    fleet = commands.add_parser("run", help="start a fleet and play a plan")
    fleet.add_argument("--raw", required=True)
    fleet.add_argument("--oracle", required=True)
    fleet.add_argument("--out", required=True, help="a folder that does not exist yet")
    pair = fleet.add_mutually_exclusive_group()
    pair.add_argument("--paired", action="store_true",
                      help="stop two writer/reader pairs and manually start each after 35s")
    pair.add_argument("--paired-auto", action="store_true",
                      help="crash paired applications and require automatic Docker recovery")
    fleet.add_argument("--monitor", action="store_true",
                       help="scrape every expected node on the isolated Docker network")
    fleet.add_argument("--tag", default=None, help="in the names of the containers")
    fleet.add_argument("--image", default="trailgrep:local")
    fleet.add_argument("--revision", help="assert expected checkout SHA or OCI image revision")
    fleet.add_argument("--code", choices=("tree", "image"), default="tree",
                       help="the nodes run this checkout, or what the image has")
    fleet.add_argument("--tree", default=None, help="the checkout (default: this one)")
    fleet.add_argument("--library", default=None,
                       help="with --code tree: the native library built for Linux")
    fleet.add_argument("--index", default="flaws")
    fleet.add_argument("--partitions", type=int, default=64)
    fleet.add_argument("--writers", type=int, default=6)
    fleet.add_argument("--readers", type=int, default=3)
    fleet.add_argument("--reader-workers", type=int, default=8)
    fleet.add_argument("--plan", default="standard",
                       help="standard, shuffled (with --seed), store-away or smoke")
    fleet.add_argument("--set", action="append", default=[], metavar="NAME=VALUE",
                       help="a TRAILGREP_ setting for every node and client of the fleet, "
                            "as TRAILGREP_BUCKET_ATTEMPTS=8; may be given several times")
    fleet.add_argument("--seed", type=int, default=1)
    fleet.add_argument("--only", default="",
                       help="only the drills of these kinds, as kill_process,stall")
    fleet.add_argument("--phases", default="ingest-drills,merge,search,sweep")
    fleet.add_argument("--ingest-seconds", type=float, default=3600.0,
                       help="the ingest has failed when it takes longer")
    fleet.add_argument("--status-seconds", type=float, default=10.0)
    fleet.add_argument("--quiet-seconds", type=float, default=30.0)
    fleet.add_argument("--grace-seconds", type=float, default=300.0,
                       help="what TRAILGREP_CHUNK_GRACE_SECONDS is for the nodes")
    fleet.add_argument("--merge-kills", type=float, nargs="*", default=[3.0, 9.0],
                       help="seconds after which a merge is killed, one merge each")
    fleet.add_argument("--keep-bucket", action="store_true")

    told = commands.add_parser("report", help="judge a run again")
    told.add_argument("--out", required=True)
    told.add_argument("--oracle", required=True)

    asks = commands.add_parser("client")
    asks.add_argument("--name", required=True)
    asks.add_argument("--engine-url", required=True)
    asks.add_argument("--index", required=True)
    asks.add_argument("--nodes", required=True)
    asks.add_argument("--log", required=True)
    asks.add_argument("--offset", type=int, default=0)
    asks.add_argument("--names", default="")
    asks.add_argument("--pause", type=float, default=0.7)
    asks.add_argument("--local-workers", type=int, default=2)

    checks = commands.add_parser("audit")
    checks.add_argument("--data", required=True)
    checks.add_argument("--oracle", required=True)
    checks.add_argument("--index", required=True)

    reads = commands.add_parser("reader")
    reads.add_argument("--stall", required=True)
    reads.add_argument("--most", type=float, default=900.0)
    reads.add_argument("words", nargs=argparse.REMAINDER)

    sweeps = commands.add_parser("sweep")
    sweeps.add_argument("--engine-url", required=True)
    sweeps.add_argument("--index", required=True)
    return parser


def main(argv: Optional[List[str]] = None) -> int:
    args = _parser().parse_args(argv)
    if args.command == "prepare":
        print(json.dumps(prepare(args)))
        return 0
    if args.command == "run":
        return run(args)
    if args.command == "report":
        with open(os.path.join(args.oracle, "manifest.json")) as stream:
            report = judge(os.path.abspath(args.out), json.load(stream))
        print(json.dumps({key: report[key] for key in ("passed", "hard_failures", "notes",
                                                       "summary")}, indent=1))
        return 0 if report["passed"] else 1
    if args.command == "reader":
        if args.words and args.words[0] == "--":
            args.words = args.words[1:]
        return reader(args)
    return {"client": client, "audit": audit, "sweep": sweep}[args.command](args)


if __name__ == "__main__":
    sys.exit(main())
