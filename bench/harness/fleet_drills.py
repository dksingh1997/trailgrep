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

- what every writer said of itself when it ended, in its log and, for the writers
  that are started once more, in what they printed: each report has to be `ok`, and
  may name nothing in `errors` but a lease it lost (the plan makes that happen: a
  writer that is frozen or cut off for longer than its lease loses it, and another
  goes on from what is written down) and, in a run whose plan makes the store full, a
  write the store refused then. The report counts these notices by log
  (`writer_lease_notices`, `writer_store_full_notices`); any other error, a report
  that is not `ok` and a traceback in a log fail the run.

Answers that took long are counted for every drill, so the report says what a failure
costs in availability and not only that nothing was lost. Two things are kept apart
for every drill: the answers around it (`answers`, `ok`: any answer that touches its
time, also one that was on its way before it or came after it) and the answers while
it lasted (`asked_inside`, `answered_inside`), with the searches that were on their
way when it ended (`waited_out`, `longest_wait_seconds`). A fault on a node that lasts
20 seconds or more has to be lived through: every client that is not its target is
answered while it lasts, or the run fails. A fault on the store is waited out, as in a
deployment a search waits for a store that does not answer: nothing has to be
answered meanwhile, the report says how many searches were (`store_away` in the
summary), and a note says so when none was. `report` writes `report.json` again from
what a run left in `--out`.

`--plan store-away` plays another plan: the store is killed and stays away for 20
seconds, and for 5, is frozen and is restarted, while the files go in and again when
they are in. A request to the store is sent five times unless a setting says otherwise,
with waits that add up to 3.75 to 7.5 seconds, so with the settings as they come a
search of those 20 seconds fails. `--set TRAILGREP_BUCKET_ATTEMPTS=8` gives every node
and client of the fleet eight attempts, whose waits add up to at least 25.75 seconds,
and the same checks then have to hold. `--set` takes any `TRAILGREP_` setting the
harness does not set itself, once for each.

A run can also be short of something. Throughout, by what it is started with:

    --writer-memory 1g --reader-memory 2g     what a node may hold (4g and 6g)
    --writer-cpus 1 --reader-cpus 2           its processors (2 and 4)
    --store-latency-ms 40                     the store waits before every answer
    --store-mb-per-second 8                   and passes the bytes of each request slowly
    --writer-tmp-size 1g                      a writer's temporary files and
    --reader-cache-size 512m                  a reader's cache are on a disk of this size

and for a while, by the drills of `--plan shortage` (`shortage-smoke` on a few files),
which come with a kill, a freeze and a cut-off network in between:

- `throttle`: the store answers late and slowly, as a link with too little room does;
- `store_full`: the store refuses every write with 507, the error MinIO gives when
  its drives are full, and still answers every read, listing and delete;
- `fill_disk`: a file takes what is free on the disk of a node, to the last block;
- `squeeze`: a node is given little memory, enough that it should live.

Each of these writes down what shows that it happened (a write to the store that is
timed or refused, the write that found no room, the limit the kernel had), and the
report has it with the drill; a drill without it was not done, and says why. A node
that was killed for its memory while it was squeezed is a note in the report, and the
restarts Docker made of it for that are not counted against it at the end. Which
restarts those are is what Docker saw the node end with meanwhile (`left` in the
proof): an end with the status of a kill, after the kernel said it killed for memory.
A node that ended any other way while it was squeezed fails the run, and a squeeze
that did not write down how its node ended lets no restart off. What is
checked is what is checked of every run, and nothing less.

Every time a container of the fleet ends, and every kill for memory in one, is written
down as Docker says it, from before the first container starts until the run is over
(`left` in `events.jsonl`; `exits` in the summary). A node that leaves is started again
by Docker before anyone looks, and the count of restarts Docker keeps begins anew
when a drill starts the node, so a node that left by itself was not seen in a count
at the end. Each end of a writer, a reader, a client, the store or the container for
looking has to be the doing of a drill on it that ends containers (`kill`,
`kill_all`, `restart`, `rolling`, `replace`, `auto_crash`), a kill for memory in a
drill on it that makes memory scarce (`oom`, `squeeze`), or the stop of the writers:
any other fails the run, and so does a record that was not kept from its start to
its end. Limits other than the
usual ones are in `plan.json` and in the summary of the report. `--only` takes the
new kinds as well: `--plan shortage --only squeeze,kill,pause,disconnect` is a round
that is short of memory only, and needs no disk with a size.

The store is slow for each request by itself: six writers at 2 MB/s move 12 MB/s
between them. The answer to a write waits for the whole of it, so with
`--store-mb-per-second` the largest object has to pass within
`TRAILGREP_BUCKET_REQUEST_SECONDS` (60): at least 4 MB/s for a merged segment of
170 MiB, or `--set` the time. A disk with a size is a tmpfs, which is memory: what a
node keeps there counts as memory it holds, also while it is squeezed, and a plan
that fills a disk no smaller than the memory of its node is refused, because the
node would be killed before the disk was full. A node that starts again has a new
and empty disk. A writer stops taking work while its temporary files have less than
128 MiB and a batch for each worker free (192 MiB, 256 MiB for the writer with two),
so a disk for them is of use from about 512 MiB. A writer keeps parts of the segments
it wrote in a cache under its temporary files, up to `TRAILGREP_CHUNK_CACHE_BYTES`
(8 GiB when nothing says less). The cache leaves 256 MiB of its disk free
(`TRAILGREP_CHUNK_CACHE_MIN_FREE_BYTES`) and gives room back to a writer that lacks
it for a batch, so nothing has to be set for a disk with a size. The cache of a
reader may hold 2 GiB whatever its disk: on a smaller one the parts used longest ago
make room for new ones. The links between the nodes and the clients are
not made slow, only those to the store; the image has no `tc`.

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
           "AWAY_INGEST_PLAN", "AWAY_SEARCH_PLAN", "SHORTAGE_INGEST_PLAN",
           "SHORTAGE_SEARCH_PLAN", "SHORTAGE_SMOKE_INGEST_PLAN",
           "SHORTAGE_SMOKE_SEARCH_PLAN", "SHORTAGE_KINDS", "settings_of", "limits_of",
           "limit_bytes", "main"]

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
#: A fault that lasts at least this long has to be lived through and not waited out:
#: every client that is not its target is answered while it lasts (`_inside`). A
#: shorter one can be over before one answer of the usual length is.
LIVED_SECONDS = 20.0
#: The drills that take the store itself away. A search that needs the store waits for
#: it, so none has to be answered meanwhile: the report says how many were.
STORE_AWAY_KINDS = ("pause", "kill", "restart")
#: What `docker events` is asked to say of a node that was squeezed: when, what, and
#: for a container that ended, its status.
_LEFT_FORMAT = '{{.TimeNano}} {{.Action}} {{index .Actor.Attributes "exitCode"}}'
#: The status of a container whose first process the kernel killed: 128 and SIGKILL.
KILLED_STATUS = 137
#: What `docker events` is asked to say for the whole of a run: when, what, of which
#: container, and for one that ended, its status.
_EXITS_FORMAT = ('{{.TimeNano}} {{.Action}} {{index .Actor.Attributes "name"}} '
                 '{{index .Actor.Attributes "exitCode"}}')
#: The status of a container that is only there to be seen leaving, and the seconds
#: Docker is given to say that it left.
SEEN_STATUS = 7
SEEN_SECONDS = 30.0
#: The drills that end a container themselves, and those in which the kernel may: of
#: the second kind only a kill for memory is the drill's doing.
ENDING_KINDS = ("kill", "kill_all", "restart", "rolling", "replace", "auto_crash")
MEMORY_KINDS = ("oom", "squeeze")
#: Seconds before a drill and after it in which what ended is still its doing.
EXIT_SLACK = 2.0
#: The containers of a fleet that only a drill, the stop of the writers or the end of
#: the run may end. One that runs to its end (`again1`, `audit-after_merge`, `merge`,
#: `sweep`) says its own status and is judged by that.
_KEPT = re.compile(r"(?:writer|reader|client)[0-9]+|store|tools")
#: Seconds between two looks at what every container of the fleet holds in memory.
MEMORY_SECONDS = 15.0
#: The status of a node that SIGTERM stopped before it had begun: 128 and the signal.
STOPPED_AT_START = 143
#: The drills that make something scarce instead of taking a node away: the store slow
#: or without room, the disk of a node full, the memory of a node tight.
SHORTAGE_KINDS = ("throttle", "store_full", "fill_disk", "squeeze")
#: Where a writer and a reader keep what `--writer-tmp-size` and `--reader-cache-size`
#: give a size, and the user the image runs as, whose folders the two have to be.
WRITER_TMP = "/tmp"
READER_CACHE = "/var/lib/trailgrep/cache"
NODE_USER = 10001
#: The file in the control folder of a run that says how the store is for now, and the
#: file a drill fills a disk with.
STORE_CONTROL = "store.json"
PAD = ".drill-pad"
#: What a store without room answers a write with (`s3_standin.FULL_STATUS`).
STORE_FULL_STATUS = 507
#: The most a drill writes to the store to see how fast it is, and the shortest time
#: such a write has to take by the pace of a drill for the pace to be seen in it.
PROBE_BYTES = 4 << 20
PROVABLE_SECONDS = 0.05
_UNITS = {"B": 1, "KB": 1000, "MB": 1000 ** 2, "GB": 1000 ** 3, "TB": 1000 ** 4,
          "KIB": 1 << 10, "MIB": 1 << 20, "GIB": 1 << 30, "TIB": 1 << 40}


def limit_bytes(text: Any) -> Optional[int]:
    """`512m`, `1g` or `1.5GiB`, as `docker run --memory` takes an amount: its bytes,
    with 1024 to a `k`. None: not such an amount, or none at all."""
    found = re.fullmatch(r"([0-9]+(?:\.[0-9]+)?) ?([kmgt]?)i?b?", str(text).strip().lower())
    if found is None:
        return None
    size = int(float(found.group(1)) * (1 << (10 * " kmgt".index(found.group(2) or " "))))
    return size if size > 0 else None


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

#: Shortages while the files go in, with a writer killed, one frozen for longer than
#: its lease and one cut off in between: the store slow (a megabyte or two a second for
#: each request, and every answer late), the store without room for a write, the disk
#: of a writer and of a reader full, the memory of a writer and of a reader tight. A
#: tight memory is one a node should live with: most of what a writer (0.4 to 1.5 GiB)
#: and a reader (0.6 to 1.8 GiB) held at most in the rounds on 24 GB. The last one
#: comes before the fastest of those rounds had its files in (434 seconds).
SHORTAGE_INGEST_PLAN: List[Tuple[float, str, str, Dict[str, Any]]] = [
    (20, "throttle", "store", {"hold": 45, "mb_per_second": 2.0, "latency_ms": 100}),
    (50, "squeeze", "writer1", {"hold": 45, "memory": "768m"}),
    (80, "fill_disk", "writer2", {"hold": 40}),
    (110, "kill", "writer3", {"back_after": 20}),
    (140, "store_full", "store", {"hold": 30}),
    (185, "squeeze", "reader1", {"hold": 40, "memory": "1g"}),
    (210, "fill_disk", "reader2", {"hold": 40}),
    (235, "pause", "writer4", {"hold": LEASE_SECONDS + 25}),
    (260, "throttle", "store", {"hold": 40, "mb_per_second": 1.0, "latency_ms": 250}),
    (285, "disconnect", "writer5", {"hold": LEASE_SECONDS + 20}),
    (310, "fill_disk", "writer6", {"hold": 40}),
    (335, "squeeze", "writer2", {"hold": 40, "memory": "768m"}),
]

#: The same when every file is in, on the store and on the readers, one after another.
SHORTAGE_SEARCH_PLAN: List[Tuple[str, str, Dict[str, Any]]] = [
    ("throttle", "store", {"hold": 40, "mb_per_second": 2.0, "latency_ms": 100}),
    ("squeeze", "reader1", {"hold": 40, "memory": "1g"}),
    ("fill_disk", "reader2", {"hold": 40}),
    ("kill", "reader3", {"back_after": 20}),
    ("store_full", "store", {"hold": 30}),
    ("throttle", "store", {"hold": 40, "mb_per_second": 0.5, "latency_ms": 400}),
    ("pause", "reader1", {"hold": 40}),
    ("fill_disk", "reader1,reader2,reader3", {"hold": 40}),
    ("squeeze", "reader2,reader3", {"hold": 40, "memory": "1g"}),
    ("disconnect", "reader2", {"hold": 30}),
]

#: The shortages on a few files, with two writers and three readers: they show that
#: the harness can make each of them and can tell that it did. The writer that is
#: killed keeps a part for the rest of its lease, so the files are not in before the
#: last of these.
SHORTAGE_SMOKE_INGEST_PLAN: List[Tuple[float, str, str, Dict[str, Any]]] = [
    (3, "throttle", "store", {"hold": 6, "mb_per_second": 1.0, "latency_ms": 100}),
    (5, "squeeze", "writer1", {"hold": 6, "memory": "512m"}),
    (9, "fill_disk", "writer2", {"hold": 6}),
    (15, "kill", "writer1", {"back_after": 4}),
    (20, "store_full", "store", {"hold": 5}),
    (23, "fill_disk", "reader2", {"hold": 5}),
    (26, "squeeze", "reader1", {"hold": 5, "memory": "1g"}),
    (29, "pause", "writer2", {"hold": 6}),
]
SHORTAGE_SMOKE_SEARCH_PLAN: List[Tuple[str, str, Dict[str, Any]]] = [
    ("throttle", "store", {"hold": 6, "mb_per_second": 1.0, "latency_ms": 150}),
    ("fill_disk", "reader2", {"hold": 6}),
    ("squeeze", "reader1", {"hold": 6, "memory": "1g"}),
    ("store_full", "store", {"hold": 5}),
    ("kill", "reader3", {"back_after": 5}),
    ("fill_disk", "reader1,reader2,reader3", {"hold": 6}),
]


class DrillError(RuntimeError):
    """The harness could not do what the plan says."""


def limits_of(args: Any) -> Dict[str, Any]:
    """What the nodes and the store of a run are given, by the command line or as it
    always was: the memory and the processors of a writer and of a reader, the size of
    the disk a writer has its temporary files on and a reader its cache (None: the
    disk of the container, which has no size), and how slow the store is throughout."""
    def given(name: str, default: Any) -> Any:
        value = getattr(args, name, None)
        return default if value is None or value == "" else value

    found: Dict[str, Any] = {
        "writer_memory": str(given("writer_memory", WRITER_MEMORY)),
        "reader_memory": str(given("reader_memory", READER_MEMORY)),
        "writer_cpus": given("writer_cpus", WRITER_CPUS),
        "reader_cpus": given("reader_cpus", READER_CPUS),
        "store_latency_ms": given("store_latency_ms", 0.0),
        "store_mb_per_second": given("store_mb_per_second", 0.0),
        "writer_tmp_size": given("writer_tmp_size", None),
        "reader_cache_size": given("reader_cache_size", None)}
    for name in ("writer_memory", "reader_memory", "writer_tmp_size", "reader_cache_size"):
        if found[name] is not None:
            found[name] = str(found[name])
            if limit_bytes(found[name]) is None:
                raise DrillError("--%s takes an amount as 512m or 2g, not %r"
                                 % (name.replace("_", "-"), found[name]))
    for name, least in (("writer_cpus", None), ("reader_cpus", None),
                        ("store_latency_ms", 0.0), ("store_mb_per_second", 0.0)):
        value = found[name]
        if type(value) not in (int, float) or not math.isfinite(value) or (
                value <= 0 if least is None else value < least):
            raise DrillError("--%s takes a number%s, not %r"
                             % (name.replace("_", "-"),
                                " above 0" if least is None else " that is not below 0", value))
        found[name] = float(value)
    return found


def _fits(played: Iterable[Tuple[str, str, Dict[str, Any]]], limits: Dict[str, Any]) -> None:
    """Refuse drills that the limits of a run cannot play: a disk that is filled has to
    have a size, and a smaller one than the memory of its node, which it is part of; a
    node that is squeezed has to have had more; and only the store is made slow or
    full."""
    for kind, target, options in played:
        if kind in ("throttle", "store_full"):
            if target != "store":
                raise DrillError("only the store can be made slow or full, not %s" % (target,))
            continue
        if kind not in ("fill_disk", "squeeze"):
            continue
        for name in target.split(","):
            role = "writer" if name.startswith("writer") else \
                "reader" if name.startswith("reader") else None
            if role is None:
                raise DrillError("the drill %s is for writers and readers, not for %s"
                                 % (kind, name))
            if kind == "fill_disk":
                flag = "writer_tmp_size" if role == "writer" else "reader_cache_size"
                if not limits.get(flag):
                    raise DrillError("the plan fills the disk of %s, which has a size only "
                                     "with --%s" % (name, flag.replace("_", "-")))
                if limit_bytes(limits[flag]) >= (limit_bytes(limits[role + "_memory"]) or 0):
                    # The disk is memory of the node: it would be killed, not full.
                    raise DrillError("the plan fills the disk of %s, which is memory of the "
                                     "node: --%s %s is not less than the %s it has"
                                     % (name, flag.replace("_", "-"), limits[flag],
                                        limits[role + "_memory"]))
            else:
                wanted = limit_bytes(options.get("memory", ""))
                has = limits[role + "_memory"]
                if wanted is None or wanted >= (limit_bytes(has) or 0):
                    raise DrillError("the plan squeezes %s to %s, which is not less than "
                                     "the %s it has" % (name, options.get("memory"), has))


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


def store(args: Any) -> int:
    """What a drill asks the store, as one line of JSON: how it is (`weather`), or a
    write, a read or a delete of an object of the drill's own. The request is signed
    and sent once, so that what the store said is seen, and how long it took, and not
    what a client makes of it after its attempts."""
    from . import s3_standin

    if args.do == "weather":
        out = s3_standin.weather(args.endpoint)
    else:
        body = bytes(args.bytes) if args.do == "put" else b""
        status, seconds, said = s3_standin.ask(args.endpoint, args.do.upper(),
                                               "/%s/%s" % (BUCKET, args.key), body)
        out = {"status": status, "seconds": round(seconds, 3),
               "bytes": len(body) if args.do == "put" else len(said)}
        code = re.search(rb"<Code>([A-Za-z0-9]{1,60})</Code>", said) if status >= 300 else None
        if code is not None:
            out["code"] = code.group(1).decode("ascii")
    print(json.dumps(out), flush=True)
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
#: Fills the folder named with one file until the disk has no room, and says what it
#: wrote and what was free before. The file stays: `_EMPTY` deletes it and says how
#: large it still was.
_FILL = ("import errno,json,os,sys\n"
         "pad=os.path.join(sys.argv[1],sys.argv[2])\n"
         "block=bytes(1<<20)\n"
         "space=os.statvfs(sys.argv[1])\n"
         "before=space.f_bavail*space.f_frsize\n"
         "wrote,full=0,False\n"
         "fd=os.open(pad,os.O_WRONLY|os.O_CREAT|os.O_TRUNC,0o600)\n"
         "try:\n"
         "    for size in (1<<20,4096):\n"
         "        while True:\n"
         "            try:\n"
         "                wrote+=os.write(fd,block[:size])\n"
         "            except OSError as err:\n"
         "                if err.errno!=errno.ENOSPC: raise\n"
         "                full=True\n"
         "                break\n"
         "finally:\n"
         "    os.close(fd)\n"
         "space=os.statvfs(sys.argv[1])\n"
         "print(json.dumps({'enospc':full,'bytes':wrote,'free':space.f_bavail*space.f_frsize,\n"
         "                  'size':space.f_blocks*space.f_frsize,'before':before}))\n")
_EMPTY = ("import json,os,sys\n"
          "pad=os.path.join(sys.argv[1],sys.argv[2])\n"
          "try:\n"
          "    held=os.path.getsize(pad)\n"
          "    os.unlink(pad)\n"
          "except FileNotFoundError:\n"
          "    held=None\n"
          "space=os.statvfs(sys.argv[1])\n"
          "print(json.dumps({'held':held,'gone':not os.path.exists(pad),\n"
          "                  'free':space.f_bavail*space.f_frsize}))\n")
#: What the kernel says of the memory of a container: its limit, what it holds, and
#: how often it ran into the limit (`max`) and lost a process to it (`oom_kill`).
_CGROUP = ("import json\n"
           "def read(name):\n"
           "    try:\n"
           "        with open('/sys/fs/cgroup/'+name) as stream: return stream.read()\n"
           "    except OSError:\n"
           "        return ''\n"
           "def number(text):\n"
           "    return int(text) if text.strip().isdigit() else None\n"
           "events={}\n"
           "for line in read('memory.events').splitlines():\n"
           "    words=line.split()\n"
           "    if len(words)==2 and words[1].isdigit(): events[words[0]]=int(words[1])\n"
           "print(json.dumps({'limit':number(read('memory.max')),\n"
           "                  'used':number(read('memory.current')),'events':events}))\n")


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


def _exit_of(line: str, prefix: str) -> Optional[Dict[str, Any]]:
    """One line of `docker events` in `_EXITS_FORMAT`: who of the fleet with this
    prefix it is about, what (`die`, with the status, or `oom`) and when by Docker's
    clock. `unread` for a line about the fleet that is neither. None: not about it."""
    words = line.split()
    if len(words) < 3 or not words[2].startswith(prefix) or len(words[2]) == len(prefix):
        return None
    said: Dict[str, Any] = {"who": words[2][len(prefix):], "what": "unread"}
    if not words[0].isdigit():
        return said
    said["at"] = int(words[0]) / 1e9
    if words[1:2] == ["oom"] and len(words) == 3:
        said["what"] = "oom"
    elif words[1:2] == ["die"] and len(words) == 4 and words[3].isdigit():
        said.update(what="die", status=int(words[3]))
    return said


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

    #: Seconds the store is given to become what a drill told it to be.
    store_seconds = 30.0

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
        #: What a writer, a reader and the store are given throughout (`limits_of`).
        self.allowed = limits_of(args)
        #: Whether the store is started with a control file: `run` says so for a plan
        #: that makes the store slow or full.
        self.store_control = False
        self._store_busy = threading.Lock()
        self.next_writer = 0
        self._lock = threading.Lock()
        self._events = os.path.join(self.out, "events.jsonl")
        self.rng = random.Random(args.seed)
        self._watched = threading.Event()
        self._watcher: Optional[threading.Thread] = None
        #: `docker events` for the whole run, who reads it, whether it was told to end,
        #: and the containers that were seen leaving with the status they left with.
        self._exit_stream: Any = None
        self._exit_reader: Optional[threading.Thread] = None
        self._exits_over = threading.Event()
        self._seen: Dict[str, int] = {}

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

    def watch_exits(self) -> None:
        """Write down every time a container of this fleet ends, and every kill for
        memory in one, as Docker says it, from now until `keep_exits`. Docker starts a
        node that left again before anyone looks, and its count of restarts begins
        anew when a drill starts the node: only this says that a node left, and with
        what. A container is seen leaving before anything else starts, so what is
        written down is known to be what Docker says of this fleet."""
        stream = subprocess.Popen(
            ["docker", "events", "--filter", "type=container", "--filter", "event=die",
             "--filter", "event=oom", "--format", _EXITS_FORMAT],
            stdout=subprocess.PIPE, stderr=subprocess.DEVNULL, text=True)
        self._exit_stream = stream

        def read() -> None:
            for line in stream.stdout:
                said = _exit_of(line, self.prefix)
                if said is None or self._exits_over.is_set():
                    continue
                self.mark("left", **said)
                if said["what"] == "die":
                    with self._lock:
                        self._seen[said["who"]] = said["status"]
            if not self._exits_over.is_set():
                # Docker stopped saying it: what ended after this is not known.
                self.mark("exits_lost")

        self._exit_reader = threading.Thread(target=read, name="drill-exits", daemon=True)
        self._exit_reader.start()
        if not self._seen_leaving():
            raise DrillError("Docker did not say that a container of the fleet ended")
        self.mark("exits_watched")

    def _seen_leaving(self) -> bool:
        """A container of this fleet that leaves with a status of its own: whether
        what is written down has it within `SEEN_SECONDS`."""
        name = "seen-" + os.urandom(3).hex()
        self.docker("run", "--rm", "--pull=never", "--network", "none", "--name",
                    self.prefix + name, "--entrypoint", "python", self.args.image, "-c",
                    "import sys; sys.exit(%d)" % (SEEN_STATUS,), check=False, timeout=120)
        until = time.monotonic() + SEEN_SECONDS
        while True:
            with self._lock:
                if self._seen.get(name) == SEEN_STATUS:
                    return True
            alive = self._exit_reader is not None and self._exit_reader.is_alive()
            if not alive or time.monotonic() >= until:
                return False
            time.sleep(0.1)

    def keep_exits(self) -> None:
        """The end of what `watch_exits` writes down, before the fleet is taken apart:
        a last container is seen leaving, so nothing that ended before it is missing,
        and Docker is asked no more. What ends after this is the end of the run."""
        stream, self._exit_stream = self._exit_stream, None
        if stream is None:
            return
        try:
            if self._seen_leaving():
                self.mark("exits_recorded")
        except (DrillError, subprocess.TimeoutExpired, OSError):
            pass
        finally:
            self._exits_over.set()
            try:
                stream.kill()
            except OSError:
                pass
            if self._exit_reader is not None:
                self._exit_reader.join(15)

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
              tree: bool = False, tmpfs: Iterable[str] = ()) -> List[str]:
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
        for disk in tmpfs:
            out += ["--tmpfs", disk]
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
        self.watch_exits()
        self.watch_memory()
        command, mounts = self.store_words()
        self.start("store", command, alias="store", tree=True, mounts=mounts)
        self.start("tools", ["-c", "import time; time.sleep(10**7)"])
        for number, name in enumerate(self.readers, 1):
            self.start_reader(name, number)
        if not self.wait_readers(60):
            raise DrillError("reader fleet did not become healthy")

    def store_words(self) -> Tuple[List[str], List[str]]:
        """The command of the store and what is mounted into it. The store is as slow
        as the run was told (`--store-latency-ms`, `--store-mb-per-second`), and has a
        control file when a drill of the plan is to change how it is."""
        more = ""
        if self.allowed["store_latency_ms"]:
            more += ", latency_ms=%r" % (self.allowed["store_latency_ms"],)
        if self.allowed["store_mb_per_second"]:
            more += ", mb_per_second=%r" % (self.allowed["store_mb_per_second"],)
        mounts = [self.bucket + ":/bucket", self.raw + ":/bucket/%s/raw:ro" % (BUCKET,)]
        if self.store_control:
            more += ", control='/control/%s'" % (STORE_CONTROL,)
            mounts.append(self.control + ":/control:ro")
        return ["-c", "from bench.harness.s3_standin import serve; "
                      "serve('/bucket', %d, host='0.0.0.0'%s).serve_forever()"
                % (STORE_PORT, more)], mounts

    def disk(self, role: str) -> List[str]:
        """The disk with a size of a writer (its temporary files) or of a reader (its
        cache), as `docker run --tmpfs` takes it: none unless the run was given a size.
        It is memory: what a node keeps there counts as memory the node holds."""
        size = self.allowed["writer_tmp_size" if role == "writer" else "reader_cache_size"]
        if not size:
            return []
        folder, mode = (WRITER_TMP, "exec,mode=1777") if role == "writer" \
            else (READER_CACHE, "mode=0700")
        return ["%s:rw,%s,size=%d,uid=%d,gid=%d" % (folder, mode, limit_bytes(size),
                                                     NODE_USER, NODE_USER)]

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
        self.start(name, words, alias=name, cpus=self.allowed["reader_cpus"],
                   memory=self.allowed["reader_memory"], restart=True, env=env,
                   mounts=mounts, tmpfs=self.disk("reader"))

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
        self.start(name, words, cpus=self.allowed["writer_cpus"],
                   memory=self.allowed["writer_memory"], restart=True, env=env,
                   tmpfs=self.disk("writer"))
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
        more: Dict[str, Any] = {}
        self._held = None
        try:
            replacement = getattr(self, "_" + kind)(names, **options)
            if kind == "replace":
                names = replacement
            if getattr(self.args, "monitor", False) and kind != "auto_crash":
                recovered = self._wait_targets(names)
        except Exception as err:  # noqa: BLE001 - the plan goes on, the report says it
            # Docker timeout exceptions can contain the full environment.
            error = type(err).__name__
            if kind in SHORTAGE_KINDS and isinstance(err, DrillError) \
                    and not str(err).startswith("docker "):
                # What a shortage drill says of itself names nodes and amounts only.
                more["reason"] = str(err)[:200]
        if self._held is not None:
            # From when to when the targets were frozen or down for certain: a drill
            # begins a little before that and ends a little after it.
            more["held"] = self._held
        self.mark("drill_end", phase=phase, kind=kind, target=target, error=error,
                  states={name: self.state(name) for name in names}, recovered=recovered,
                  **more)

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
        down = time.time()
        try:
            time.sleep(back_after)
        finally:
            if not wrong:
                self._held = [down, time.time()]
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
        frozen = time.time()
        try:
            if not all(self._inspect(n, ".State.Paused") == "true" for n in names):
                raise DrillError("pause was not observed")
            time.sleep(hold)
            self._held = [frozen, time.time()]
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

    # -- what is made scarce ---------------------------------------------------------------

    def _asked(self, *words: str, timeout: float = 150.0) -> Dict[str, Any]:
        """What the store answered a question of a drill (`store` below), asked from
        the container that is there for looking at the fleet."""
        try:
            code, said = self.tool("python", "-m", "bench.harness.fleet_drills", "store",
                                   "--endpoint", "http://store:%d" % (STORE_PORT,), *words,
                                   timeout=timeout)
            found = json.loads(said.strip().splitlines()[-1]) if code == 0 else None
        except (subprocess.TimeoutExpired, ValueError, IndexError):
            found = None
        if not isinstance(found, dict):
            raise DrillError("the store did not answer the drill")
        return found

    def _weather(self, wanted: Any = None) -> Dict[str, Any]:
        """What the store says of itself, once `wanted` holds of it."""
        until = time.monotonic() + self.store_seconds
        while True:
            said = self._asked("--do", "weather")
            if wanted is None or wanted(said):
                return said
            if time.monotonic() >= until:
                raise DrillError("the store did not become what the drill told it to be")
            time.sleep(0.25)

    def _tell_store(self, said: Optional[Dict[str, Any]]) -> None:
        """Put the control file of the store in place, or take it away (None)."""
        path = os.path.join(self.control, STORE_CONTROL)
        if said is None:
            try:
                os.unlink(path)
            except FileNotFoundError:
                pass
            return
        with open(path + ".new", "w") as out:
            json.dump(said, out)
        os.replace(path + ".new", path)

    def _own_store(self, names: List[str]) -> str:
        """The store for one drill that changes how it is: the name of an object of
        the drill's own. The caller gives the store back (`_store_busy`)."""
        if names != ["store"]:
            raise DrillError("only the store can be made slow or full")
        if not self.store_control:
            raise DrillError("the store was started without a control file")
        if not self._store_busy.acquire(False):
            raise DrillError("the store is in another drill of its own")
        return "drill/probe-" + os.urandom(4).hex()

    def _throttle(self, names: List[str], hold: float = 30.0, mb_per_second: float = 0.0,
                  latency_ms: float = 0.0) -> None:
        """The store answers late and passes the bytes of every request slowly, as a
        link with too little room does, and is what it was after `hold` seconds. Never
        faster than the run has it throughout: of what the plan says and what the store
        was started with, the slower. That it was slower is seen in what the store says
        of itself and in a write of the drill's own, which is timed."""
        key = self._own_store(names)
        try:
            before = self._weather()
            if before.get("control") != "absent":
                raise DrillError("the store is not as it was started")
            latency = round(max(float(latency_ms), float(before["latency_ms"])), 3)
            rates = [rate for rate in (float(mb_per_second), float(before["mb_per_second"]))
                     if rate > 0]
            rate = min(rates) if rates else 0.0
            if (latency, rate) == (before["latency_ms"], before["mb_per_second"]):
                raise DrillError("the store is that slow without the drill")
            size = int(min(PROBE_BYTES, max(1.0, rate * (1 << 20)))) if rate else 1
            expected = latency / 1000.0 + (size / (rate * (1 << 20)) if rate else 0.0)
            if expected < PROVABLE_SECONDS:
                raise DrillError("a pace that cannot be told from none")
            first = self._asked("--do", "put", "--key", key, "--bytes", str(size))
            if first.get("status") != 200:
                raise DrillError("the store took no write before the drill")
            restored = False
            try:
                self._tell_store({"latency_ms": latency, "mb_per_second": rate})
                applied = self._weather(lambda said: (
                    said.get("control"), said.get("latency_ms"), said.get("mb_per_second"))
                    == ("applied", latency, rate))
                probe = self._asked("--do", "put", "--key", key, "--bytes", str(size))
                if probe.get("status") != 200 or not probe.get("seconds", 0) >= 0.8 * expected:
                    raise DrillError("the store was not seen to be slower")
                time.sleep(hold)
                after = self._weather()
                if (after.get("control"), after.get("latency_ms"), after.get("mb_per_second"),
                        after.get("changes")) != ("applied", latency, rate,
                                                  applied.get("changes")):
                    raise DrillError("the pace of the store did not last")
            finally:
                self._tell_store(None)
                try:
                    self._weather(lambda said: said.get("control") == "absent")
                    restored = True
                except DrillError:
                    pass
                try:
                    self._asked("--do", "delete", "--key", key)
                except DrillError:
                    pass
            if not restored:
                raise DrillError("the store kept the pace of the drill")
        finally:
            self._store_busy.release()
        # The requests of the fleet that waited: the write of the drill was one more.
        self.mark("shortage", kind="throttle", targets=names, proof={
            "applied": {"latency_ms": latency, "mb_per_second": rate},
            "probe_bytes": size, "seconds_before": first.get("seconds"),
            "seconds": probe["seconds"], "expected_seconds": round(expected, 3),
            "requests_slowed": after["slowed"] - applied["slowed"] - 1,
            "seconds_waited": round(max(0.0, after["slowed_seconds"]
                                        - applied["slowed_seconds"] - probe["seconds"]), 3),
            "restored": True})

    def _store_full(self, names: List[str], hold: float = 30.0) -> None:
        """The store has no room for `hold` seconds: every write is refused with 507
        and what is there is still read, listed and deleted. That it was full is seen
        in a write of the drill's own that is refused, and that it has room again in
        the same write when it is taken."""
        key = self._own_store(names)
        try:
            before = self._weather()
            if before.get("control") != "absent" or before.get("full") is not False:
                raise DrillError("the store is not as it was started")
            if self._asked("--do", "put", "--key", key, "--bytes", "16").get("status") != 200:
                raise DrillError("the store took no write before the drill")
            taken = None
            try:
                self._tell_store({"full": True})
                applied = self._weather(lambda said: said.get("control") == "applied"
                                        and said.get("full") is True)
                refused = self._asked("--do", "put", "--key", key, "--bytes", "16")
                read = self._asked("--do", "get", "--key", key)
                if (refused.get("status"), read.get("status")) != (STORE_FULL_STATUS, 200):
                    raise DrillError("the store was not seen to be full")
                time.sleep(hold)
                after = self._weather()
                if after.get("full") is not True or after.get("changes") != applied.get(
                        "changes"):
                    raise DrillError("the store did not stay full")
            finally:
                self._tell_store(None)
                try:
                    self._weather(lambda said: said.get("control") == "absent"
                                  and said.get("full") is False)
                    taken = self._asked("--do", "put", "--key", key, "--bytes",
                                        "16").get("status")
                except DrillError:
                    pass
                try:
                    self._asked("--do", "delete", "--key", key)
                except DrillError:
                    pass
            if taken != 200:
                raise DrillError("the store took no write after the drill")
        finally:
            self._store_busy.release()
        # The write of the drill itself is one the store refused.
        self.mark("shortage", kind="store_full", targets=names, proof={
            "refused_status": refused["status"], "refused_code": refused.get("code"),
            "read_status": read["status"], "restored_status": taken,
            "writes_refused": after["full_refused"] - applied["full_refused"] - 1})

    def _disk_of(self, name: str) -> str:
        """Where in the container the disk of a node is that has a size."""
        if name in self.writers and self.allowed["writer_tmp_size"]:
            return WRITER_TMP
        if name in self.readers and self.allowed["reader_cache_size"]:
            return READER_CACHE
        raise DrillError("%s has no disk with a size to fill" % (name,))

    def _in_node(self, name: str, script: str, *words: str, timeout: float = 120.0) -> Dict[
            str, Any]:
        """What a script that runs in a node says: its last line, which is JSON, or
        nothing when the node could not run it."""
        try:
            said = self.docker("exec", self.prefix + name, "python", "-c", script, *words,
                               check=False, timeout=timeout)
            found = json.loads(said.strip().splitlines()[-1])
        except (subprocess.TimeoutExpired, ValueError, IndexError):
            found = None
        return found if isinstance(found, dict) else {}

    def _fill_disk(self, names: List[str], hold: float = 30.0) -> None:
        """The disk of a node is full: a file takes what was free, to the last block,
        and is deleted after `hold` seconds. Only a disk that was given a size can be
        filled (`--writer-tmp-size`, `--reader-cache-size`). That it was full is what
        the write said that found no room, and that it stayed full is the file, which
        is as large when it is deleted as when it was written. A disk the node had
        filled itself is full as well: the file is then small, or empty."""
        folders = dict((name, self._disk_of(name)) for name in names)
        filled: Dict[str, Dict[str, Any]] = {}
        emptied: Dict[str, Dict[str, Any]] = {}
        try:
            for name in names:
                found = self._in_node(name, _FILL, folders[name], PAD, timeout=900)
                if found.get("enospc") is not True or type(found.get("bytes")) is not int \
                        or found["bytes"] < 0:
                    raise DrillError("the disk of %s was not seen to be full" % (name,))
                filled[name] = found
            time.sleep(hold)
        finally:
            for name in names:
                emptied[name] = self._in_node(name, _EMPTY, folders[name], PAD)
        for name in names:
            if emptied[name].get("gone") is not True:
                raise DrillError("the disk of %s was not given back" % (name,))
            if emptied[name].get("held") != filled[name]["bytes"]:
                raise DrillError("the disk of %s did not stay full" % (name,))
        self.mark("shortage", kind="fill_disk", targets=names, proof={"nodes": dict(
            (name, {"folder": folders[name], "enospc": True, "bytes": filled[name]["bytes"],
                    "size": filled[name].get("size"), "free_before": filled[name].get("before"),
                    "free_when_full": filled[name].get("free"),
                    "held": emptied[name]["held"], "gone": True,
                    "free_after": emptied[name].get("free")}) for name in names)})

    def _squeeze(self, names: List[str], hold: float = 30.0, memory: str = "512m") -> None:
        """A node is given little memory for `hold` seconds, enough that it should
        live, and then what it had. That the limit was in force is what Docker and the
        kernel say of the container; whether the node was killed for its memory
        meanwhile is written down and is no failure of the drill."""
        wanted = limit_bytes(memory)
        for name in names:
            if wanted is None or name not in self.limits or wanted >= (
                    limit_bytes(self.limits[name][1]) or 0):
                raise DrillError("%s cannot be squeezed to %s" % (name, memory))
        before = dict((name, self.state(name)) for name in names)
        if not all(_running(state) for state in before.values()):
            raise DrillError("memory target was not running")
        since = "%.9f" % time.time()
        changed: List[str] = []
        seen: Dict[str, Dict[str, Any]] = dict(
            (name, {"before": self._in_node(name, _CGROUP, timeout=30)}) for name in names)
        killed = set()
        lasted = True
        try:
            for name in names:
                self.docker("update", "--memory", memory, "--memory-swap", memory,
                            self.prefix + name)
                changed.append(name)
            for name in names:
                if self._inspect(name, ".HostConfig.Memory") != str(wanted):
                    raise DrillError("memory limit did not change")
                seen[name]["start"] = self._in_node(name, _CGROUP, timeout=30)
                if seen[name]["start"].get("limit") not in (None, wanted):
                    raise DrillError("the kernel did not take the memory limit")
            until = time.monotonic() + hold
            while time.monotonic() < until:
                for name in names:
                    if self.state(name).get("oom_killed") is True:
                        killed.add(name)
                time.sleep(1.0)
            for name in names:
                seen[name]["end"] = self._in_node(name, _CGROUP, timeout=30)
                lasted = lasted and self._inspect(name, ".HostConfig.Memory") == str(wanted)
        finally:
            failed = []
            for name in changed:
                had = self.limits[name][1]
                try:
                    self.docker("update", "--memory-swap", had, "--memory", had,
                                self.prefix + name)
                    if not self.state(name).get("running"):
                        self.docker("start", self.prefix + name)
                except DrillError:
                    failed.append(name)
        if failed or not all(self._inspect(name, ".HostConfig.Memory")
                             == str(limit_bytes(self.limits[name][1])) for name in names):
            raise DrillError("memory limit was not given back")
        if not lasted:
            raise DrillError("memory limit did not last")
        proof: Dict[str, Any] = {}
        for name in names:
            # A quick restart can reset State.OOMKilled before the next look, and a
            # count of restarts does not say why the node left. What Docker saw of the
            # node meanwhile is written down in its order.
            left = self._left(name, since)
            if left and ["oom"] in left:
                killed.add(name)
            start, end = seen[name].get("start") or {}, seen[name].get("end") or {}
            reached = None
            if name not in killed and "max" in (start.get("events") or {}) \
                    and "max" in (end.get("events") or {}):
                reached = end["events"]["max"] - start["events"]["max"]
            proof[name] = {
                "limit_bytes": wanted, "kernel_limit": start.get("limit"),
                "restored_bytes": limit_bytes(self.limits[name][1]),
                "used_before": (seen[name].get("before") or {}).get("used"),
                "used_at_start": start.get("used"), "used_at_end": end.get("used"),
                "times_at_the_limit": reached, "oom_killed": name in killed,
                "restarts": (self.state(name).get("restarts") or 0)
                - (before[name].get("restarts") or 0), "left": left}
        self.mark("shortage", kind="squeeze", targets=names, proof={"nodes": proof})

    def _left(self, name: str, since: str) -> Optional[List[List[Any]]]:
        """What Docker saw of a node from `since` until now, in its order: `["oom"]`
        for each kill for memory in the container and `["die", status]` each time the
        container ended. None: Docker did not say, or said what cannot be read."""
        try:
            said = self.docker("events", "--since", since, "--until", "%.9f" % time.time(),
                               "--filter", "container=" + self.prefix + name, "--filter",
                               "event=oom", "--filter", "event=die", "--format",
                               _LEFT_FORMAT, timeout=10)
        except (DrillError, subprocess.TimeoutExpired):
            return None
        found = []
        for line in said.splitlines():
            words = line.split()
            if not words:
                continue
            if not words[0].isdigit():
                return None
            if words[1:] == ["oom"]:
                found.append((int(words[0]), ["oom"]))
            elif len(words) == 3 and words[1] == "die" and words[2].isdigit():
                found.append((int(words[0]), ["die", int(words[2])]))
            else:
                return None
        return [what for _, what in sorted(found, key=lambda item: item[0])]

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
                                   cpus=self.allowed["writer_cpus"],
                                   memory=self.allowed["writer_memory"],
                                   tmpfs=self.disk("writer"))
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
        self.keep_exits()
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
    `shortage`: the store slow and without room, disks full and memory tight, with three
    of the standard drills in between; `shortage-smoke`: the same on a few files.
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
    if name == "shortage":
        return list(SHORTAGE_INGEST_PLAN), list(SHORTAGE_SEARCH_PLAN)
    if name == "shortage-smoke":
        return list(SHORTAGE_SMOKE_INGEST_PLAN), list(SHORTAGE_SMOKE_SEARCH_PLAN)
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
    known = set(line[1] for line in INGEST_PLAN) | set(line[0] for line in SEARCH_PLAN) \
        | set(SHORTAGE_KINDS)
    if wanted - known:
        raise DrillError("no drill is called %s" % (", ".join(sorted(wanted - known)),))
    return ([line for line in ingest if line[1] in wanted],
            [line for line in search if line[0] in wanted])


def _played(ingest: Iterable[Tuple[float, str, str, Dict[str, Any]]],
            search: Iterable[Tuple[str, str, Dict[str, Any]]],
            phases: Iterable[str]) -> List[Tuple[str, str, Dict[str, Any]]]:
    """The drills of the two plans that a run with these phases plays."""
    phases = list(phases)
    return ([tuple(line[1:]) for line in ingest] if "ingest-drills" in phases else []) \
        + ([tuple(line) for line in search] if "search" in phases else [])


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
    phases = args.phases.split(",")
    # A plan that the limits of the run cannot play is refused before anything starts.
    played = _played(ingest_plan, search_plan, phases)
    _fits(played, fleet.allowed)
    fleet.store_control = any(kind in ("throttle", "store_full") for kind, _, _ in played)
    runtime = _runtime(fleet)
    revision = runtime["commit"]
    os.makedirs(args.out)
    fleet.environment()         # refuses a setting of the harness before anything starts
    written = {"plan": plan_name, **runtime, "merge_kills": args.merge_kills,
               "monitor": getattr(args, "monitor", False), "seed": args.seed, "only": args.only,
               "set": _public_settings(given),
               "ingest": ingest_plan,
               "search": search_plan, "phases": phases, "code": args.code,
               "image": args.image, "writers": args.writers, "readers": args.readers,
               # What ended during this run is written down (`Fleet.watch_exits`), and
               # the report holds every end to a drill: a run from before says nothing.
               "exits": True}
    if fleet.allowed != limits_of(None):
        # A run with the limits it always had says nothing of them, as it always did.
        written["limits"] = fleet.allowed
    with open(os.path.join(fleet.out, "plan.json"), "w") as out:
        json.dump(written, out, indent=1)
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


def _inside(records: List[Dict[str, Any]], begin: float, end: float) -> Dict[str, Any]:
    """What the clients got while a fault lasted, which `_window` does not tell apart
    (it takes every answer that touches the time): the searches asked for after the
    fault began (`asked_inside`), those of them that were answered right before it
    ended (`answered_inside`), and those that were on their way when it ended and were
    answered right afterwards (`waited_out`), with the longest of them. Only an answer
    inside shows that searches went on during the fault. One that waited shows that
    the fault was lived through, which is less."""
    asked = [record for record in records if begin <= record["at"] <= end]
    answered = [record for record in asked if record["verdict"] == "ok"
                and record["at"] + record["seconds"] <= end]
    waited = [record["seconds"] for record in records if record["verdict"] == "ok"
              and record["at"] <= end < record["at"] + record["seconds"]]
    return {"asked_inside": len(asked), "answered_inside": len(answered),
            "waited_out": len(waited),
            "longest_wait_seconds": round(max(waited), 3) if waited else None}


def _span(start: Dict[str, Any], end: Dict[str, Any]) -> Tuple[float, float]:
    """From when to when a drill had its targets down or frozen for certain: what the
    drill wrote down (`held`), or else the whole of it, which begins a little earlier
    and ends a little later."""
    held = end.get("held")
    if (isinstance(held, list) and len(held) == 2
            and all(type(at) in (int, float) for at in held)
            and start["t"] <= held[0] <= held[1] <= end["t"]):
        return float(held[0]), float(held[1])
    return start["t"], end["t"]


def _on_store(start: Dict[str, Any]) -> bool:
    return "store" in (start.get("targets") or str(start.get("target")).split(","))


def _lived(start: Dict[str, Any], end: Dict[str, Any], own: List[Dict[str, Any]]) -> bool:
    """Whether a client was answered while a fault lasted, where that is asked of it:
    not of a fault on the store, which a search waits for, and not of one shorter than
    `LIVED_SECONDS`."""
    begin, until = _span(start, end)
    if _on_store(start) or until - begin < LIVED_SECONDS:
        return True
    return _inside(own, begin, until)["answered_inside"] > 0


def _memory_exits(left: Any) -> Tuple[int, List[int]]:
    """Of what Docker saw of a node while it was squeezed (`Fleet._left`): how often
    the node was killed for its memory, and the statuses it ended with that no such
    kill explains. A kill for memory is an end with the status of a kill that comes
    after the kernel said it killed for memory in that run of the container. Nothing
    that can be read: no kill is known, and nothing is explained."""
    killed, alone, said = 0, [], False
    if not isinstance(left, list):
        return 0, []
    for what in left:
        if what == ["oom"]:
            said = True
        elif (isinstance(what, list) and len(what) == 2 and what[0] == "die"
              and type(what[1]) is int):
            if said and what[1] == KILLED_STATUS:
                killed += 1
            else:
                alone.append(what[1])
            said = False
        else:
            return 0, []
    return killed, alone


def _doing(said: Dict[str, Any], for_memory: bool,
           pairs: List[Tuple[Dict[str, Any], Dict[str, Any]]],
           events: Dict[str, List[Dict[str, Any]]]) -> Optional[str]:
    """Whose doing it was that a container ended: the drill on it that was going on
    (`kill (search)`), `the stop of the writers`, or None. A drill that makes memory
    scarce is behind a kill for memory, and behind nothing else."""
    who, at = said["who"], said["t"]
    for start, end in pairs:
        if who not in (start.get("targets") or str(start.get("target")).split(",")):
            continue
        if not start["t"] - EXIT_SLACK <= at <= end["t"] + EXIT_SLACK:
            continue
        if start["kind"] in ENDING_KINDS or (start["kind"] in MEMORY_KINDS and for_memory):
            return "%s (%s)" % (start["kind"], start["phase"])
    if who.startswith("writer"):
        for stopping, stopped in zip(events["writers_stopping"], events["writers_stopped"]):
            if (stopping["t"] - EXIT_SLACK <= at <= stopped["t"] + EXIT_SLACK
                    and who in (stopped.get("states") or {})):
                return "the stop of the writers"
    return None


def _check_exits(events: Dict[str, List[Dict[str, Any]]],
                 pairs: List[Tuple[Dict[str, Any], Dict[str, Any]]],
                 hard: List[str]) -> Dict[str, Any]:
    """Hold every end of a writer, a reader, a client, the store and the container
    for looking to what did it, from what Docker said while the run went on (`left`).
    Until the review of 30 Dec a node could leave three times by itself in a run that
    passed, and more often when a drill started it in between: Docker counts restarts
    from the last time someone started the node. The summary has how many ended, by
    what, and each one that nothing explains."""
    watched, recorded = events["exits_watched"], events["exits_recorded"]
    if (len(watched) != 1 or len(recorded) != 1 or events["exits_lost"]
            or not watched[0]["t"] < recorded[0]["t"]):
        hard.append("what ended during the run was not written down from its start to "
                    "its end")
    by: Dict[str, int] = {}
    alone: List[Dict[str, Any]] = []
    ended = 0
    killing: Dict[str, bool] = {}       # the kernel killed for memory in it since it ended
    lines = [said for said in events["left"]
             if isinstance(said.get("who"), str) and _KEPT.fullmatch(said["who"])]
    # In Docker's order: the kill for memory comes before the end it made.
    for said in sorted(lines, key=lambda said: (
            said["at"] if type(said.get("at")) in (int, float) else said["t"], said["t"])):
        who = said["who"]
        if said.get("what") == "oom":
            killing[who] = True
            continue
        if said.get("what") != "die" or type(said.get("status")) is not int:
            hard.append("Docker said of %s what cannot be read" % (who,))
            continue
        ended += 1
        for_memory = killing.pop(who, False) and said["status"] == KILLED_STATUS
        doing = _doing(said, for_memory, pairs, events)
        if doing is not None:
            by[doing] = by.get(doing, 0) + 1
            continue
        alone.append({"who": who, "status": said["status"], "for_memory": for_memory})
        hard.append("%s %s and no drill did it" % (
            who, "was killed for its memory" if for_memory
            else "ended with status %d" % (said["status"],)))
    return {"ended": ended, "by": dict(sorted(by.items())), "not_explained": alone}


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
            elif not _lived(start, end, own):
                hard.append("%s was not answered while the paired fault %s lasted"
                            % (client, target))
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
    try:
        _fits(_played(ingest, search, phases), _limits(plan))
    except DrillError:
        hard.append("the plan does not fit the limits of the run")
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


def _limits(plan: Dict[str, Any]) -> Dict[str, Any]:
    """The limits a run had: what its plan wrote down, or, when it wrote nothing, what
    a run always had. DrillError: what it wrote down is not what a run writes."""
    written = plan.get("limits")
    if written is None:
        return limits_of(None)
    if not isinstance(written, dict) or set(written) != set(limits_of(None)):
        raise DrillError("not the limits of a run")
    found = limits_of(argparse.Namespace(**written))
    if found != written:
        raise DrillError("not the limits of a run")
    return found


def _proved(kind: str, proof: Dict[str, Any], options: Dict[str, Any],
            targets: List[str]) -> bool:
    """Whether what a drill wrote down shows the shortage its plan asked for."""
    if kind == "throttle":
        applied = proof["applied"]
        latency, rate = float(applied["latency_ms"]), float(applied["mb_per_second"])
        asked = float(options.get("mb_per_second", 0.0))
        expected = latency / 1000.0 + (proof["probe_bytes"] / (rate * (1 << 20))
                                       if rate > 0 else 0.0)
        return (latency >= float(options.get("latency_ms", 0.0))
                and (asked <= 0 or 0 < rate <= asked) and expected >= PROVABLE_SECONDS
                and proof["seconds"] >= 0.8 * expected
                and proof["seconds"] > proof["seconds_before"] and proof["restored"] is True)
    if kind == "store_full":
        return (proof["refused_status"] == STORE_FULL_STATUS and proof["read_status"] == 200
                and proof["restored_status"] == 200
                and type(proof["writes_refused"]) is int and proof["writes_refused"] >= 0)
    nodes = proof["nodes"]
    if sorted(nodes) != sorted(targets):
        return False
    if kind == "fill_disk":
        return all(node["enospc"] is True and type(node["bytes"]) is int and node["bytes"] >= 0
                   and node["held"] == node["bytes"] and node["gone"] is True
                   for node in nodes.values())
    wanted = limit_bytes(options["memory"])
    return wanted is not None and all(
        node["limit_bytes"] == wanted and node["kernel_limit"] in (None, wanted)
        and type(node["restored_bytes"]) is int and node["restored_bytes"] > wanted
        and type(node["oom_killed"]) is bool for node in nodes.values())


def _check_shortage(start: Dict[str, Any], end: Dict[str, Any], proofs: List[Dict[str, Any]],
                    hard: List[str]) -> Optional[Dict[str, Any]]:
    """A drill that makes something scarce writes down that it was scarce, once and
    while the drill ran: without that, or when it shows something else than the plan
    asked for, the drill was not done."""
    kind, targets = start["kind"], start.get("targets")
    own = [proof for proof in proofs if proof.get("kind") == kind
           and proof.get("targets") == targets and start["t"] <= proof["t"] <= end["t"]]
    if len(own) != 1 or not isinstance(own[0].get("proof"), dict):
        hard.append("no proof of the shortage %s on %s" % (kind, start["target"]))
        return None
    try:
        good = _proved(kind, own[0]["proof"], start["options"], targets)
    except (KeyError, TypeError, ValueError, AttributeError):
        good = False
    if not good:
        hard.append("the shortage %s on %s was not what the plan asked for"
                    % (kind, start["target"]))
        return None
    return own[0]["proof"]


def _shortages(drills: List[Dict[str, Any]]) -> Dict[str, Any]:
    """What the shortages of a run came to, of the drills whose proof held."""
    out: Dict[str, Any] = {"requests_the_store_slowed": 0, "seconds_they_waited": 0.0,
                           "writes_a_full_store_refused": 0, "bytes_that_filled_a_disk": {},
                           "squeezed": [], "killed_for_memory_while_squeezed": []}
    for item in drills:
        proof = item.get("shortage")
        if not isinstance(proof, dict):
            continue
        if item["kind"] == "throttle":
            if type(proof.get("requests_slowed")) is int:
                out["requests_the_store_slowed"] += proof["requests_slowed"]
            if type(proof.get("seconds_waited")) in (int, float):
                out["seconds_they_waited"] = round(
                    out["seconds_they_waited"] + proof["seconds_waited"], 3)
        elif item["kind"] == "store_full":
            out["writes_a_full_store_refused"] += proof["writes_refused"]
        else:
            for name, node in sorted(proof["nodes"].items()):
                if item["kind"] == "fill_disk":
                    filled = out["bytes_that_filled_a_disk"]
                    filled[name] = filled.get(name, 0) + node["bytes"]
                    continue
                out["squeezed"].append({
                    "node": name, "phase": item["phase"], "limit_bytes": node["limit_bytes"],
                    "used_before": node.get("used_before"),
                    "used_at_start": node.get("used_at_start"),
                    "used_at_end": node.get("used_at_end"),
                    "times_at_the_limit": node.get("times_at_the_limit"),
                    "oom_killed": node["oom_killed"], "restarts": node.get("restarts"),
                    "left": node.get("left")})
                if node["oom_killed"] and name not in out["killed_for_memory_while_squeezed"]:
                    out["killed_for_memory_while_squeezed"].append(name)
    return out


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
    # Docker restarts a node that was killed for its memory while it was squeezed. The
    # drill wrote those restarts down and the report has a note of the kill: they are
    # the drill's doing and do not count against the node. A restart that a squeeze
    # saw without a kill for memory is not explained by it, and counts.
    # Only what Docker saw the node end with says which of those restarts a kill for
    # memory made: until the review of 30 Dec every restart of a squeeze that saw one
    # kill was let off, and a node that also left for another reason went by with it.
    # A squeeze that did not write that down lets no restart off.
    squeezed: Dict[str, int] = {}
    for said in events["shortage"]:
        if said.get("kind") != "squeeze":
            continue
        for name, node in sorted(said["proof"]["nodes"].items()):
            killed, alone = _memory_exits(node.get("left"))
            for status in alone:
                hard.append("%s left with status %d while it was squeezed, and not "
                            "for its memory" % (name, status))
            if node.get("oom_killed") is True and type(node.get("restarts")) is int:
                squeezed[name] = squeezed.get(name, 0) + max(0, min(node["restarts"], killed))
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
        if type(restarts) is not int or not 0 <= restarts - squeezed.get(name, 0) <= 3:
            hard.append("unexpected restart count for " + name)
        recent = [point for point in samples if end - 30 <= point["t"] <= end]
        if not recent or not _ready(recent[-1]["nodes"].get(name, {})):
            hard.append("no recent readiness before shutdown " + name)
    if not _running(stopped.get("store", {})):
        hard.append("store not running at teardown")


def _client_coverage(start, end, by_client, hard):
    """Every active planner must return a verified answer around each standard fault,
    and one that it asked for and got while the fault lasted when the fault is long
    and is not on the store (`_lived`). An answer that only touches the time of the
    fault was on its way before it or came after it: until the review of 30 Dec that
    counted as an answer during the fault, and a store that was frozen for 12 seconds,
    in which nothing was answered, read as one that searches went on through."""
    clients = ("client1", "client2", "client3") if start["phase"] == "search" else ("client1", "client2")
    for client in clients:
        # A deliberately killed planner has no requests until it restarts.
        targeted = client == start["target"]
        begin = end["t"] if targeted else start["t"]
        until = end["t"] + SETTLE_SECONDS if targeted else max(end["t"], begin + 5)
        own = by_client.get(client, [])
        if not _window(own, begin, until)["ok"]:
            hard.append(client + " silent around fault " + start["target"])
        elif not targeted and not _lived(start, end, own):
            hard.append("%s was not answered while the fault %s on %s lasted"
                        % (client, start.get("kind"), start["target"]))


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


#: What a writer may say in the `errors` of its report and still have done its part: a
#: lease that ended while its holder was held up (paused, cut off, behind a slow store).
#: The part is another node's then, which goes on from what is written down, so the
#: writer stays `ok`. These are the texts of `trailgrep.cluster.ingestnode`: the part
#: that was lost, and what a batch says that was on its way when the lease ended.
LEASE_NOTICE = re.compile(
    r"the lease of part [0-9]+ was lost"
    r"|(?:ingest stopped at \S+: )?_Halted: the lease ended "
    r"(?:before|while saving) the publication checkpoint")
#: And, only in a run whose plan makes the store full, the write the store refused
#: then, as `trailgrep.aws.s3.S3Error` says it: the code and the status.
STORE_FULL_NOTICE = "XMinioStorageFull (HTTP %d)" % (STORE_FULL_STATUS,)
#: The logs that hold the reports of writers: of a writer of the fleet (`keep_log`),
#: and of one that was started once more when nothing was left (`once`).
_REPORT_LOG = re.compile(r"(?:writer|again)[0-9]+[.](?:log|out)")
#: A list of errors that is not empty, as text: what is asked where no report can be
#: read around it.
_ERRORS_SAID = re.compile(r'"errors"\s*:\s*\[\s*(?![\s\]])')


def _reports(text: str) -> List[Tuple[Dict[str, Any], int, int]]:
    """The reports in what a writer printed, each with where it begins and ends: a JSON
    object that has `errors`. A writer that was started again prints one more, and what
    it said on the standard error stands between them."""
    found, decoder = [], json.JSONDecoder()
    at = text.find("{")
    while at >= 0:
        try:
            value, end = decoder.raw_decode(text, at)
        except (ValueError, RecursionError):
            at = text.find("{", at + 1)
            continue
        if isinstance(value, dict) and "errors" in value:
            found.append((value, at, end))
        at = text.find("{", end)
    return found


def _writer_said(text: str, store_full: bool) -> Tuple[int, int, int]:
    """What the reports in the log of a writer come to: how many of them fail the run,
    and how many notices of a lost lease and of a full store they hold.

    A report fails the run when it is not `ok`, or when it names an error that is no
    such notice; a write the store refused is one only when `store_full`. So does a list
    of errors that is in no report that can be read: one that was cut short, or that
    stands inside something else."""
    bad = lease = full = 0
    last, apart = 0, []
    for report, begin, end in _reports(text):
        apart.append(text[last:begin])
        last = end
        errors = report["errors"]
        fine = (report.get("ok") is True and isinstance(errors, list)
                and len(_ERRORS_SAID.findall(text, begin, end)) == (1 if errors else 0))
        for said in errors if isinstance(errors, list) else ():
            if isinstance(said, str) and LEASE_NOTICE.fullmatch(said):
                lease += 1
            elif isinstance(said, str) and store_full and STORE_FULL_NOTICE in said:
                full += 1
            else:
                fine = False
        bad += not fine
    apart.append(text[last:])
    return bad + sum(len(_ERRORS_SAID.findall(piece)) for piece in apart), lease, full


def _makes_store_full(plan: Dict[str, Any]) -> bool:
    """Whether a drill that a run with this plan plays leaves the store without room."""
    try:
        return any(line[0] == "store_full" for line in
                   _played(plan["ingest"], plan["search"], plan["phases"]))
    except (KeyError, TypeError, IndexError):
        return False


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
    pairs: List[Tuple[Dict[str, Any], Dict[str, Any]]] = []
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
            pairs.append((begun, event))
            item = {"phase": event["phase"], "kind": event["kind"], "target": event["target"],
                    "options": begun.get("options"), "error": event.get("error"),
                    "seconds": round(event["t"] - begun["t"], 1), "states": event.get("states")}
            if plan.get("monitor"):
                _check_recovered(begun, event, plan, by_action, hard)
                item["ready"] = sorted(event.get("recovered", {}))
            if plan.get("plan") == "standard":
                _client_coverage(begun, event, by_client, hard)
            if event["kind"] in SHORTAGE_KINDS and event.get("error", True) is None:
                item["shortage"] = _check_shortage(begun, event, by_action["shortage"], hard)
                if event["kind"] == "squeeze" and item["shortage"]:
                    for name, node in sorted(item["shortage"]["nodes"].items()):
                        if node["oom_killed"]:
                            notes.append("%s was killed for its memory while it was squeezed "
                                         "to %s" % (name, begun["options"].get("memory")))
            duration = event["t"] - begun["t"]
            options = begun["options"]
            minimum = options.get("hold", options.get("back_after", options.get("between", 0)))
            if duration < max(.01, minimum - .05):
                hard.append("drill shorter than requested " + event["target"])
            item.update(_window(records, begun["t"], event["t"] + SETTLE_SECONDS))
            # And apart from that, what was asked and answered while the fault lasted.
            away = _span(begun, event)
            item.update(_inside(records, *away))
            if _on_store(begun) and event["kind"] in STORE_AWAY_KINDS:
                item["store_away_seconds"] = round(away[1] - away[0], 1)
                if not item["answered_inside"] and event.get("error", True) is None:
                    notes.append(
                        "no search was answered in the %.0f seconds the store was away "
                        "(%s, %s): %d waited for it%s"
                        % (away[1] - away[0], event["kind"], event["phase"],
                           item["waited_out"],
                           "" if item["longest_wait_seconds"] is None
                           else ", the longest for %.1f seconds" % item["longest_wait_seconds"]))
            if "error" not in event or event["error"] is not None or not item["ok"]:
                why = event["error"]
                if event["kind"] in SHORTAGE_KINDS and isinstance(event.get("reason"), str):
                    why = "%s (%s)" % (why, event["reason"][:200])
                    item["reason"] = event["reason"][:200]
                hard.append("the drill %s on %s could not be done as planned: %s"
                             % (event["kind"], event["target"], why))
            drills.append(item)
    if starts:
        hard.append("unfinished drills")
    exits = _check_exits(by_action, pairs, hard) if plan.get("exits") else None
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
    writer_errors: Dict[str, int] = {}
    lease_notices: Dict[str, int] = {}
    store_full_notices: Dict[str, int] = {}
    store_full = _makes_store_full(plan)
    for name in sorted(os.listdir(logs)):
        reports = bool(_REPORT_LOG.fullmatch(name))
        if not reports and not name.endswith((".log", ".err")):
            continue
        with open(os.path.join(logs, name), errors="replace") as stream:
            text = stream.read()
        if name.endswith((".log", ".err")):
            count = text.count("Traceback (most recent call last)")
            if count:
                traces[name] = count
        if reports:
            # A writer prints one report each time it ends, and a fleet writer may have
            # been started again. Every one is read: it has to be `ok`, and what it
            # names in `errors` has to be a notice that is expected of this run.
            # Never copy exception text or paths into the public summary: only counts.
            bad, lease, full = _writer_said(text, store_full)
            for counts, number in ((writer_errors, bad), (lease_notices, lease),
                                   (store_full_notices, full)):
                if number:
                    counts[name] = number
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
    # What only a run with other limits or with shortages has: a run without them says
    # what it always said, and nothing more.
    if plan.get("limits") is not None:
        summary["limits"] = plan["limits"]
    if any(item["kind"] in SHORTAGE_KINDS for item in drills):
        summary["shortage"] = _shortages(drills)
    # What the times without the store came to: a search that needs the store waits
    # for it, so what was answered meanwhile is said, and is not asked for.
    away_drills = [item for item in drills if "store_away_seconds" in item]
    if away_drills:
        summary["store_away"] = [
            {key: item[key] for key in ("phase", "kind", "store_away_seconds", "asked_inside",
                                        "answered_inside", "waited_out",
                                        "longest_wait_seconds")} for item in away_drills]
    # What ended while the run went on, in a run that wrote it down.
    if exits is not None:
        summary["exits"] = exits
    # The notices in the reports of writers, by log: a lease that was lost, and in a run
    # that made the store full, a write it refused. They fail nothing and are counted.
    if lease_notices:
        summary["writer_lease_notices"] = lease_notices
    if store_full_notices:
        summary["writer_store_full_notices"] = store_full_notices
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
                       help="standard, shuffled (with --seed), store-away, shortage, "
                            "smoke or shortage-smoke")
    fleet.add_argument("--writer-memory", default=WRITER_MEMORY, metavar="AMOUNT",
                       help="what a writer may hold, as docker run takes it (%(default)s)")
    fleet.add_argument("--reader-memory", default=READER_MEMORY, metavar="AMOUNT",
                       help="what a reader may hold (%(default)s)")
    fleet.add_argument("--writer-cpus", type=float, default=WRITER_CPUS,
                       help="the processors of a writer (%(default)s)")
    fleet.add_argument("--reader-cpus", type=float, default=READER_CPUS,
                       help="the processors of a reader (%(default)s)")
    fleet.add_argument("--store-latency-ms", type=float, default=0.0,
                       help="the store waits this long before every answer, throughout")
    fleet.add_argument("--store-mb-per-second", type=float, default=0.0,
                       help="the bytes of every request to the store pass at this rate, "
                            "throughout; 0 for no limit")
    fleet.add_argument("--writer-tmp-size", default=None, metavar="AMOUNT",
                       help="a writer has its temporary files on a disk of this size "
                            "(a tmpfs at %s)" % (WRITER_TMP,))
    fleet.add_argument("--reader-cache-size", default=None, metavar="AMOUNT",
                       help="a reader has its cache on a disk of this size (a tmpfs at "
                            "%s)" % (READER_CACHE,))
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

    stores = commands.add_parser("store")
    stores.add_argument("--endpoint", required=True)
    stores.add_argument("--do", required=True, choices=("weather", "put", "get", "delete"))
    stores.add_argument("--key", default="drill/probe")
    stores.add_argument("--bytes", type=int, default=1)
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
    return {"client": client, "audit": audit, "sweep": sweep, "store": store}[
        args.command](args)


if __name__ == "__main__":
    sys.exit(main())
