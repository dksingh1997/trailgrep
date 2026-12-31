"""A writer: one of any number of processes that ingest the objects of one source into
one index.

    trailgrep node ingest s3://raw-logs/AWSLogs --source aws:cloudtrail --index trail

Every process started with the same command works on the same job. They need no
address of each other and no service between them: what they share is kept in a few
small objects next to the index (or in the store `--state` names):

    _ingest/<job>/job.json                          the settings every process must agree
                                                    on, and the index the job writes into
    _ingest/<job>/parts/p0007.lease.<number>        who works on part 7 (`lease.py`)
    _ingest/<job>/parts/p0007.g<number>.state.json  which objects of part 7 are done, as
                                                    the holder of generation <number> wrote it
    _ingest/<job>/parts/p0007.g<number>.checkpoint.<epoch>
                                                    independent record of that checkpoint

The objects of the source are spread over `partitions` parts by a hash of their keys.
A process (a claimer; a node runs `workers` of them) looks for a part that has
objects left and no holder, takes its lease, ingests the objects with the ordinary
ingest pipeline (`ingest.IngestRunner`), writes down what is done and gives the lease
up. Then it looks again.

What happens when a claimer stops:

- Asked to stop (Ctrl-C, SIGTERM): it sends no further request, writes down how far
  the object it is reading has got and gives the lease up. Another claimer goes on
  with the part at once, after those events.
- When the engine says that a request may have been stored, its resolution token
  and the offsets of every affected file are written together before the first
  attempt to resolve it. Later holders resolve it before retrying those events.
- Killed, or its machine is gone: after the lease expires another claimer takes the
  part. A chunk index with receipts checkpoints the pending segment before it is
  published. The next holder verifies its receipt and resumes each affected file.
  A holder whose lease expires during that checkpoint cannot publish the segment.
  Engines without this capability can repeat one request per interrupted worker.

What happens when a file cannot be read to its end depends on what failed:

- What the file holds cannot be decoded. Reading it again gives the same, so it is
  tried `MAX_ATTEMPTS` times and then left; the status counts it as failed.
- The store failed: the file could not be opened, or its bytes stopped coming
  (`ingest.ObjectResult.store_failed`). That says nothing about the file and uses
  up none of its attempts. The state of the part notes the failure (`waits`), and
  the file is read again after a wait that doubles with every such failure in a row
  up to a longest one (`writerlimits.object_retry_wait`), by whichever node holds
  the part then and also after every node was started again. Until then the status
  counts the file as failed and as left. A run that ends when nothing is left
  (`once`) does not wait for a store: it reads such a file as often as a damaged
  one and ends, and the next run, or a node that watches, reads it again.

What happens when a claimer of a node that watches its source ends on its own. Such
a node is never done, so a claimer of it that ends was not sent away by anybody:

- The store or the engine failed. A claimer outlives that: while it starts
  (`Claimer._start`) as later (`Claimer._run`) it asks again with waits that grow
  to a minute, and is not ready meanwhile. It does not end.
- The job refused it (other settings, another release, an index that is not the one
  the job ingested into: `report["refused"]`). The next claimer would be refused as
  well. Its process leaves with status 0 and is not started again; the node says
  why, goes on with the workers it has, and is not `ok` at its end.
- Anything else, and a process that was killed or crashed: the node starts another
  in its place (`EXIT_AGAIN`, `_supervise`), `worker_restarts()` times at most in
  the seconds of `writerlimits.restart_window`. A node that may start none for now
  says so, is not ready, and starts the missing worker when it may again.

What the holder of a part writes down is not taken back by a holder before it.
Each holder writes a state object of its own, named with its lease number or,
when a restore reset lease numbering, one above the last generation that a state
object or a record with the index has. What the part has got to is what all of its
state objects say together: for each file the furthest that any holder wrote down
(`_PartState.load`). A write of a former holder that arrives late, after the next
holder has written, therefore changes nothing a reader sees: it can add what the
engine accepted, and cannot remove what the next holder added. A holder removes the
state objects it read once its own holds all they said. What a former holder writes
after the next holder has read its object and before that holder has written its
own goes with the object. A saved receipt lets the new holder resolve the request
even when the final progress write was never seen.

What is written down is true of one index. `job.json` holds what the engine says
the index is (`Engine.index_uid`: another text for every creation of the name) and
where the node was told to write. A node compares them when it starts, and looks at
the job and the index again each time it takes a part. When the index is gone
although files are written down as done, or is not the index they were written
down for (it was deleted and created again, or this node writes to another
engine), the node ingests nothing and says so (`StaleJob`): going on would leave
the files that are written down out of the new index. `forget_job`
(`trailgrep node ingest ... --forget`) is the way to start over: it removes what
the job wrote down, and the nodes started next read every file again. An engine
that cannot tell one creation of a name from another is trusted for as long as an
index of that name exists.

With the chunk engine a part is also held to what it last published. Its holder
keeps a record of that under the index itself (`indexprogress`), and a part whose
state, witness and record do not agree is refused: the job and the index are then
not from the same point in time. A part that a release before these records wrote
has none. Its first holder of this release writes one, and a checkpoint that names
it, before it ingests anything more (`_PartState.bind`).

A part that the job has nothing written down about is not taken for a new one on
that alone, with any engine. What a job wrote down can be lost, or be put back from a
copy older than the index, and a job of a release before these records, or of an
engine that keeps none, has nothing with the index that says so: the next node would
read every file of the part again and store every event of it twice. So the first
holder of such a part asks the index for events of its files before it reads one
(`Claimer._not_in_index`). An index that holds some is a `StaleJob`. One that holds
none gets the first checkpoint of the part, which is written before the first request
is sent: from then on something is written down, and the part is not asked about
again. `forget_job` leaves the time of the forgetting with the job, and the events
the index held by then do not count: they are the ones that are ingested again.

The engine is whatever the deployment uses. With the chunk engine each claimer
writes segments straight into the index; with another engine it sends the events to
that engine, and `--state` says where the job is kept.
"""

from __future__ import annotations

import hashlib
import json
import math
import multiprocessing
import os
import random
import re
import resource
import signal
import sys
import threading
import time
import zlib
from dataclasses import asdict, dataclass, field, replace
from typing import Any, Callable, Dict, Iterable, Iterator, List, Optional, Tuple
from urllib.parse import urlsplit

from ..core.flatten import LONG_VALUE_BYTES
from ..ingest import (DONE, FAILED, PARTIAL, FileRecord, IndexRule, IngestRunner, RunAborted,
                      compile_rule)
from ..objstore import ObjectInfo, open_listed, put_if_absent, read_current
from . import telemetry, writerlimits, writerwatch
from .indexprogress import NOTHING, IndexProgress
from ..objstore.lease import _PART as _LEASE_PART
from ..objstore.lease import LEASE_SECONDS, MARGIN_SECONDS, Lease, Renewer, new_owner

__all__ = ["NodeSettings", "Claimer", "StaleJob", "run_node", "job_status", "forget_job",
           "partition_of", "writer_threads", "DEFAULT_PARTITIONS", "DEFAULT_BATCH_EVENTS",
           "DEFAULT_BATCH_BYTES", "JOB_NAME", "WRITER_THREADS_VARIABLE", "WRITER_THREADS_MOST",
           "WRITER_THREADS_AUTO_VARIABLE", "usable_processors"]

#: Parts the objects of a source are spread over. More parts than claimers, so that
#: the last ones are not left to a few; few enough that looking at all of them is cheap.
DEFAULT_PARTITIONS = 64
#: Events and bytes of input in one request to the engine. Two chunks of the chunk
#: engine: its segments then need no rewriting when they are merged.
DEFAULT_BATCH_EVENTS = 16000
DEFAULT_BATCH_BYTES = 64 * 1024 * 1024
#: How old the listing of the source may be before it is made again.
DEFAULT_LIST_SECONDS = 30.0
#: What the chunk engine reads for the threads its native writer writes one chunk on
#: (`engine.chunk.store.WRITE_THREADS_VARIABLE`). Named here and not read from the
#: engine package: a node works with any engine.
WRITER_THREADS_VARIABLE = "TRAILGREP_CHUNK_WRITE_THREADS"
#: The most of those threads a claimer of a node with several is given when the
#: variable is not set: what a process on its own takes. The engine reads another
#: number for it from the second variable
#: (`engine.chunk.store.WRITE_AUTO_THREADS_VARIABLE`), and so does the node.
WRITER_THREADS_MOST = 4
WRITER_THREADS_AUTO_VARIABLE = "TRAILGREP_CHUNK_WRITE_THREADS_AUTO"
#: Where Linux says what a process may use of the machine's processors.
CGROUP_FOLDER = "/sys/fs/cgroup"
OWN_CGROUP = "/proc/self/cgroup"
MAX_ATTEMPTS = 3
#: Seconds a part that someone else holds is left alone before it is looked at again.
#: It is looked at sooner when its lease changes: the holder let go of it, or wrote it again.
BUSY_SECONDS = 5.0
#: Seconds between two looks when every part that is left is someone else's.
WAIT_SECONDS = 1.0
#: After this many passes in a row that failed or lost their lease a claimer gives up.
MAX_FAILURES = 5
RETRY_SECONDS = 5.0
#: Seconds the claimers of a node get to finish their object when the node stops.
STOP_SECONDS = 120.0
#: How often a node with several worker processes starts one again that ended without
#: being told to: the system killed it for its memory, the native library crashed, or
#: it ended with a failure nobody sent it away with (`EXIT_AGAIN`). A node counts the
#: starts of the last while (`writerlimits.restart_window`), so a worker that cannot
#: stay up is not started in a circle, and a node that runs for weeks is not left
#: short for good by the few workers it lost in that time. 0: a worker that ended is
#: not started again, as before 28 December 2026.
RESTARTS_VARIABLE = "TRAILGREP_INGEST_WORKER_RESTARTS"
DEFAULT_RESTARTS = 5
MOST_RESTARTS = 1000
#: Seconds between two such starts.
RESTART_SECONDS = 5.0
#: The status a worker process of a node that watches its source leaves with when it
#: ended on its own and is not done: such a node is never done. The node starts
#: another in its place, as for a worker that was killed. A worker that is done, was
#: told to stop, or was refused by the job (`report["refused"]`) leaves with 0 and is
#: not started again: asking again would find the same. `EX_TEMPFAIL` of sysexits.h.
EXIT_AGAIN = 75
#: 2: a job knows the index it writes into, and every holder of a part writes a state
#: object of its own. 3: a part also keeps a witness of its newest checkpoint and a
#: record with the index of what it last published (`indexprogress`), and a holder
#: refuses a part whose state, witness and record do not agree. A release refuses a
#: job of a version it does not know. That is what keeps a release that wrote 2 off a
#: job of 3: it would go on, remove the state object of this release and write one
#: that knows neither witness nor record, and this release would then refuse the part
#: for good although nothing was lost. This release goes on with a job of 1 or 2 and
#: makes it one of 3 when it opens it.
STATE_VERSION = 3
_KNOWN_VERSIONS = (1, 2, 3)
#: How the name of a state object ends. `p0007.state.json` is what version 1 wrote.
_STATE = ".state.json"
# A separate witness survives an accidentally omitted checkpoint on restore.
# It follows the same generation and epoch fencing as the state it protects.
_WITNESS = ".checkpoint."
#: How the publication begins that a holder gives a part of an earlier release: what
#: such a release ingested has no segment to name (`_PartState.bind`).
_LEGACY = "legacy."
#: What `forget_job` leaves in the folder of a job: when it was forgotten. The job
#: that is started next keeps it (`forgotten` in `job.json`).
_FORGOTTEN = "forgotten.json"
#: How to start over, said where a node refuses a job because the index holds events
#: that the job has not written down, and nothing may be left to put back.
_START_OVER = ("to start over instead, stop the nodes of the job, forget what it wrote "
               "down (`trailgrep node ingest` with the same arguments and --forget) and "
               "start them again: every file is then read again, and the events the "
               "index still holds of them are stored a second time unless the index "
               "is deleted first")
JOB_NAME = re.compile(r"[a-z0-9][a-z0-9._-]{0,62}\Z")

#: What a pass came to. `_LOST`: the lease of the part ended while the claimer worked on
#: it, because the process was held up for longer than the lease lasts or could not write
#: it again. Another node has the part or takes it: nothing is left to be put right
#: here, so a claimer that is told to stop after it leaves as one that worked.
_WORKED, _BUSY, _IDLE, _FAILED, _LOST = "worked", "busy", "idle", "failed", "lost"


@dataclass
class NodeSettings:
    """What one node is started with. Everything but `workers` has to be the same on
    every node of a job, and `partitions`, `source`, `prefix`, `rule` and the engine
    the events go to are checked.

    source: the URL of the store the raw objects are in (`objstore.open_store`).
    prefix: only objects whose keys start with it.
    rule: the fields of the `ingest.IndexRule` the objects are read with.
    engine, engine_url: the search engine; None: what the environment says.
    state: the URL of the store the job is kept in; None: where the chunk engine
        keeps the index.
    job: the name of the job; the default is made from the source and the index.
    """

    source: str
    rule: Dict[str, Any]
    job: str
    prefix: str = ""
    engine: Optional[str] = None
    engine_url: Optional[str] = None
    state: Optional[str] = None
    profile: Optional[str] = None
    partitions: int = DEFAULT_PARTITIONS
    workers: int = 1
    batch_events: int = DEFAULT_BATCH_EVENTS
    batch_bytes: int = DEFAULT_BATCH_BYTES
    lease_seconds: float = LEASE_SECONDS
    list_seconds: float = DEFAULT_LIST_SECONDS
    interval: float = 30.0
    once: bool = True
    options: Dict[str, Any] = field(default_factory=dict)

    def check(self) -> None:
        if not JOB_NAME.match(self.job or ""):
            raise ValueError("a job name is made of a-z, 0-9, dots, dashes and underscores, "
                             "starts with a letter or a digit and has at most 63 "
                             "characters: %r" % (self.job,))
        if not 1 <= int(self.partitions) <= 4096:
            raise ValueError("partitions must be between 1 and 4096")
        if not 1 <= int(self.workers) <= 64:
            raise ValueError("workers must be between 1 and 64")
        if int(self.batch_events) < 1 or int(self.batch_bytes) < 1:
            raise ValueError("a batch holds at least one event and one byte")
        if not math.isfinite(self.lease_seconds) or float(self.lease_seconds) < 3:
            raise ValueError("a lease must be finite and last 3 seconds or more")
        if not math.isfinite(self.interval) or self.interval <= 0:
            raise ValueError("interval must be finite and positive")
        writerlimits.batch_limit(self.workers, self.batch_bytes)
        writerlimits.reserve()
        writerlimits.stall_seconds()
        writerlimits.pressure_wait()
        writerlimits.check_merge_settings()
        writerlimits.check_retry_settings()
        writerlimits.restart_window()
        writerlimits.check_index()
        writerlimits.check_files()


def partition_of(key: str, partitions: int) -> int:
    """The part an object belongs to: the same on every machine."""
    return zlib.crc32(key.encode("utf-8", "surrogatepass")) % partitions


def _state_store(settings: NodeSettings, engine: Any) -> Tuple[Any, str]:
    """The store the job is kept in and the prefix of its keys there."""
    from ..objstore import LocalStore, open_store

    if settings.state:
        return open_store(settings.state), "ingest/%s/" % settings.job
    bucket = getattr(engine, "bucket", None)
    if bucket is not None:
        return bucket.store, "_ingest/%s/" % settings.job
    root = getattr(engine, "root", None)
    if getattr(engine, "name", None) == "chunk" and root:
        os.makedirs(root, exist_ok=True)
        return LocalStore(root), "_ingest/%s/" % settings.job
    raise ValueError("this search engine keeps no files the job could be kept with: "
                     "name a bucket or a folder every node sees with --state")


def _open_engine(settings: NodeSettings) -> Any:
    from ..engine import open_engine
    from ..engine.registry import resolve_provider

    options = dict(settings.options or {})
    if resolve_provider(settings.engine) == "chunk":
        from ..engine.chunk.engine import background_maintenance

        options.setdefault("search_nodes", ())      # a writer asks no reader
        # A worker tidies the index after its call has answered, unless the node is
        # told otherwise (`TRAILGREP_CHUNK_BACKGROUND_MAINTENANCE=0`).
        options.setdefault("background_maintenance", background_maintenance())
    return open_engine(settings.engine, settings.engine_url, **options)


def public_address(address: str) -> str:
    """Omit URL authority credentials, query options and fragments in reports."""
    if "://" not in address:
        return address
    public = address.split("?", 1)[0].split("#", 1)[0]
    scheme, rest = public.split("://", 1)
    host, slash, path = rest.partition("/")
    return scheme + "://" + host.rpartition("@")[2] + slash + path


def diagnostic(settings: NodeSettings, error: Any) -> str:
    """An exception may include verbatim store URLs, including signed options."""
    from ..server.logs import scrub

    message = str(error)
    for address in (settings.source, settings.state, settings.engine_url):
        if isinstance(address, str) and "://" in address:
            message = message.replace(address, public_address(address))
    return scrub(message)


def _destination(settings: NodeSettings) -> str:
    """Where a node was told to write: the engine and its address, as `_open_engine`
    finds them, without the parts of a URL that can hold a secret."""
    from ..engine.registry import URL_VARIABLE, default_url, resolve_provider

    try:
        provider = resolve_provider(settings.engine)
    except ValueError:
        provider = str(settings.engine or "")
    address = str(settings.engine_url or os.environ.get(URL_VARIABLE) or "").strip()
    if not address:
        try:
            address = default_url(provider)
        except ValueError:
            address = ""
    if "://" in address:
        parts = urlsplit(address)
        host = parts.netloc.rpartition("@")[2]
        if parts.scheme.lower() in ("http", "https"):
            host = host.lower()
        address = "%s://%s%s" % (parts.scheme.lower(), host, parts.path.rstrip("/"))
    elif address:
        address = os.path.abspath(os.path.expanduser(address))
    return "%s %s" % (provider, address)


class StaleJob(ValueError):
    """What a job wrote down is not true of the index the node would write into: the
    index is gone, or is another one. The node ingests nothing; see the top of this
    file."""


def _states(keys: Iterable[str], prefix: str) -> Dict[str, List[str]]:
    """The state objects among the keys of a job, by the part they belong to
    (`Claimer._part`)."""
    found: Dict[str, List[str]] = {}
    for key in keys:
        if key.endswith(_STATE):
            found.setdefault(key[:key.index(".", len(prefix))], []).append(key)
    return found


def _further(one: FileRecord, other: FileRecord) -> FileRecord:
    """Of what two holders wrote down about one object, the one that got further.

    Both are true: the engine has the events either of them counted. Done is the end.
    Before it, more events are further; of equal ones, more failed attempts; then the
    attempt that is under way and not the failure it follows. Records of two versions
    of the object (the etag differs) cannot be compared: the later one is kept."""
    if one.etag != other.etag:
        return one if one.updated_at >= other.updated_at else other

    def rank(record: FileRecord) -> Tuple[int, int, int, int, float]:
        return (1 if record.status == DONE else 0, record.events, record.attempts,
                1 if record.status == PARTIAL else 0, record.updated_at)

    return one if rank(one) >= rank(other) else other


def _moment(value: Any) -> Optional[float]:
    """Epoch seconds as a job keeps them; None for anything that is not a time with
    a year of four digits, which is all a search can be asked about."""
    if type(value) not in (int, float) or not math.isfinite(value) or value <= 0:
        return None
    try:
        if time.gmtime(_second_after(value)).tm_year > 9999:
            return None
    except (OverflowError, ValueError, OSError):
        return None
    return float(value)


def _second_after(forgotten: float) -> int:
    """The first whole second whose events were ingested after a job was forgotten,
    on any machine: the clocks of two machines may be `MARGIN_SECONDS` apart, and
    the node that ingested an event is not the one that forgot the job."""
    return int(forgotten + MARGIN_SECONDS) + 1


def _receipt_count(tokens: Iterable[Any]) -> int:
    # A segment can span many files. Never trust diagnostic fields to be
    # well-formed or hashable on a corrupted checkpoint.
    unique = set()
    for token in tokens:
        request = token.get("request") if isinstance(token, dict) else None
        if isinstance(request, dict):
            unique.add((str(request.get("segment")), str(request.get("written"))))
    return len(unique)


class _PartState(object):
    """Which objects of one part are done: the `ingest.FileState` of its holder.

    key: the name of the part's state as version 1 wrote it (`.../p0007.state.json`).
    generation: the number of the lease the holder has. Its state is kept in an object
    of its own (`.../p0007.g0000000003.state.json`), which no other holder writes.
    Without a generation the state is only read, as the status does; when it is
    written all the same it gets a name no one else has.
    epoch: the mark of the job (`job.json`). State with another mark was written for
    a job that was forgotten since, and is not read.
    protect: leased claimers leave a witness after the first checkpoint of
    their generation. An incomplete restore must not restart at offset zero.
    Older snapshots without witnesses still need an external backup inventory.
    """

    def __init__(self, store: Any, key: str, rule_id: str,
                 clock: Callable[[], float] = time.time, generation: int = 0,
                 epoch: str = "", protect: bool = False) -> None:
        self.store = store
        self.key = key
        self.rule_id = rule_id
        self.clock = clock
        self.epoch = epoch
        self.base = key[:-len(_STATE)] if key.endswith(_STATE) else key
        #: The object this holder writes; named at the first write when it has no lease.
        self.own: Optional[str] = \
            "%s.g%010d%s" % (self.base, generation, _STATE) if generation else None
        self.files: Dict[str, FileRecord] = {}
        #: False once the lease is lost: nothing is written any more.
        self.writable: Callable[[], bool] = lambda: True
        self._dirty = False
        self.monitor: Optional[writerwatch.Progress] = None
        self._staged_bytes = 0
        self._todo: Dict[str, int] = {}
        self._modified: Dict[str, float] = {}
        self._witnesses: List[str] = []
        self._witness_suffix = _WITNESS + (self.epoch.encode().hex() or "0")
        self._witnessed = False
        self._protect = protect
        self._index: Optional[IndexProgress] = None
        self._prior: List[str] = []
        self._publication: Optional[str] = None
        self._publishing: Optional[str] = None
        self._provisional = False
        #: Whether this generation has its own record with the index (`_claim_index`).
        self._claimed = False
        #: Whether the part has ingested files and no record with the index yet: what
        #: `matches` found, and `bind` puts right before anything more is ingested.
        self.unbound = False
        #: Whether `load` found no state object of this job for the part: nothing is
        #: written down about it. Its holder asks the index before it reads a file
        #: (`Claimer._not_in_index`) and then writes the first one (`begin`).
        self.blank = False
        #: The state objects of other holders that `load` read: removed once the own
        #: object holds what they said.
        self._others: List[str] = []
        #: The files whose last read failed because of the store, and not because of
        #: what they hold: key to `(etag, such failures in a row, when the last one
        #: was)`. Only a file that is recorded as failed has an entry. It decides when
        #: the file is read again (`waiting`), never whether.
        self.waits: Dict[str, Tuple[str, int, float]] = {}

    def names(self) -> List[str]:
        """The state objects of the part that are in the store now."""
        names = []
        self._witnesses = []
        for info in self.store.list(self.base + "."):
            if self.monitor:
                self.monitor.advancing()
            if info.key.endswith(_STATE):
                names.append(info.key)
            elif info.key.endswith(self._witness_suffix):
                self._witnesses.append(info.key)
        return sorted(names)

    def load(self, names: Optional[Iterable[str]] = None) -> "_PartState":
        """Read what every holder of the part wrote down, and keep for each object
        the furthest of it (`_further`).

        names: the state objects of the part as a listing the caller has says; None
        lists them now. An object of the listing that is gone when it is read was
        removed by a holder whose own object holds what it said: with `names` it is
        left out (the caller looks again later), without them the part is listed
        again."""
        for _ in range(4):
            listed = self.names() if names is None else sorted(names)
            if names is None and self.own and self._protect:
                # An offline copy may omit the leases. Never reuse a generation
                # whose state is still present, even if removal of its witness
                # fails. With the lease held, only this holder can advance it.
                prefix = self.base + ".g"
                for name in listed:
                    number = name[len(prefix):-len(_STATE)]
                    if name.startswith(prefix) and number.isdigit() and name >= self.own:
                        self.own = "%s%010d%s" % (prefix, int(number) + 1, _STATE)
            self.files, self._others, gone = {}, [], False
            loaded = set()
            waits: Dict[str, Tuple[str, int, float]] = {}
            self._publication = self._publishing = None
            for name in listed:
                if self.monitor:
                    self.monitor.advancing()
                found = self._read(name)
                if self.monitor:
                    self.monitor.advancing()
                if found is None:
                    gone = True
                    continue
                if name != self.own:
                    self._others.append(name)
                if str(found.get("epoch") or "") != self.epoch:
                    continue        # of a job that was forgotten since
                loaded.add(name)
                pending = found.get("pending", {})
                if not isinstance(pending, dict) or any(
                        key not in found["files"] or not isinstance(token, dict)
                        for key, token in pending.items()):
                    raise ValueError("cannot read pending ingest receipts in %s" % name)
                # State names are sorted. Only the newest generation speaks
                # for the publication, even if an older writer arrives late.
                self._publication = found.get("publication")
                self._publishing = found.get("publishing")
                if any(value is not None and (not isinstance(value, str) or not value)
                       for value in (self._publication, self._publishing)):
                    raise ValueError("cannot read ingest publication in %s" % name)
                if self._publishing and not any(
                        self._receipt(token) == self._publishing for token in pending.values()):
                    raise StaleJob("missing pending receipt in ingest checkpoint %s" % name)
                for key, item in found["files"].items():
                    try:
                        etag, status, events, raw, bad, rejected, error, attempts, updated = item
                        if not isinstance(item, list) or not isinstance(etag, str) \
                                or status not in (DONE, PARTIAL, FAILED) \
                                or (key in pending and status != PARTIAL) \
                                or any(type(value) is not int or value < 0 for value in
                                       (events, raw, bad, rejected, attempts)) \
                                or not math.isfinite(float(updated)):
                            raise ValueError("invalid progress")
                        record = FileRecord(
                            rule_id=self.rule_id, key=key, etag=etag, status=status,
                            events=int(events), raw_bytes=int(raw), bad_records=int(bad),
                            rejected=int(rejected), error=error, attempts=int(attempts),
                            updated_at=float(updated), pending=pending.get(key))
                    except (TypeError, ValueError, OverflowError) as err:
                        # Starting at offset zero here would duplicate the accepted
                        # prefix. An invalid status can also silently skip an object.
                        raise ValueError("cannot read ingest progress in %s" % name) from err
                    before = self.files.get(key)
                    self.files[key] = record if before is None else _further(before, record)
                for key, wait in self._waits(found).items():
                    if key not in waits or wait[2] >= waits[key][2]:
                        waits[key] = wait       # of two holders, the later failure
            # A wait belongs to the failed read of one version of a file. Whatever
            # else the holders say of the file by now, it is read without waiting.
            self.waits = dict(
                (key, wait) for key, wait in waits.items()
                if key in self.files and self.files[key].status == FAILED
                and self.files[key].etag == wait[0])
            self.blank = not loaded
            if not gone or names is not None:
                # Only the fresh, leased listing is authoritative. Preliminary
                # listings can race compaction by the previous holder.
                if names is None and self.own and self._witnesses:
                    newest = max(self._witnesses)
                    if newest[:-len(self._witness_suffix)] + _STATE not in loaded:
                        raise StaleJob("missing established ingest checkpoint for %s; "
                                       "restore the job and index from the same snapshot"
                                       % self.base)
                break
        else:
            # With a lease, never proceed using an incomplete set of offsets.
            raise ValueError("ingest progress changed during every read of %s" % self.key)
        return self

    @staticmethod
    def _receipt(token: Any) -> Optional[str]:
        request = token.get("request") if isinstance(token, dict) else None
        if isinstance(request, dict) and request.get("kind") == "receipt":
            return request.get("segment")
        return None

    @staticmethod
    def _waits(found: Dict[str, Any]) -> Dict[str, Tuple[str, int, float]]:
        """What a state object says of the files the store failed on (`waits`).

        Read leniently, unlike the progress of a file: an entry only says when a
        file is read again. One that cannot be read is left out, and its file is
        read without waiting. A state object of a release before these entries has
        none."""
        out: Dict[str, Tuple[str, int, float]] = {}
        said = found.get("waits")
        if not isinstance(said, dict):
            return out
        for key, item in said.items():
            if not isinstance(item, list) or len(item) != 3:
                continue
            etag, count, at = item
            try:
                when = float(at) if type(at) in (int, float) else math.nan
            except OverflowError:
                continue
            if isinstance(etag, str) and type(count) is int and count >= 1 \
                    and math.isfinite(when):
                out[key] = (etag, count, when)
        return out

    def _mark(self, segment: str) -> bytes:
        return (self.epoch + "/" + segment).encode()

    def matches(self, index: Optional[IndexProgress]) -> bool:
        """Compare a point-in-time copy with its job. An unleased check is
        advisory only: on any mismatch take the lease and read again."""
        if index is None:
            return True
        self._index = index
        self._prior = index.keys(self.base.rsplit("/", 1)[-1] + ".g")
        if self.own and self._protect:
            # The record of a generation is written before its first checkpoint
            # (`_claim_index`), so one can be there without a state object: its
            # holder stopped in between. A copy without the leases must not put
            # this holder's record below it, where the old one would outrank it.
            prefix = self.base + ".g"
            number = self.own[len(prefix):-len(_STATE)]
            newest = index.newest(self._prior)
            if number.isdigit() and newest >= int(number):
                self.own = "%s%010d%s" % (prefix, newest + 1, _STATE)
        try:
            actual = index.current(self._prior)
        except FileNotFoundError:
            return False  # another holder advanced the part while we looked
        if self._publishing:
            candidate = self._mark(self._publishing)
            if actual in (candidate, b"pending/" + candidate):
                self._publication = self._publishing
        self._publishing = None
        self.unbound = False
        if self._publication is None and self._ingested():
            identity = self._legacy(actual)
            if identity is not None:
                if not self.own or not self._protect:
                    return False    # only the holder of the part binds it: take the lease
                # What `bind` writes down, before anything more of the part is sent.
                self._publication, self.unbound, self._dirty = identity, True, True
                self._provisional = False
                return True
        expected = self._mark(self._publication) if self._publication else None
        # A pre-receipt copy of an index can name exactly the same segment
        # as a later, completed checkpoint. Only an unresolved checkpoint
        # still has the receipt token needed to recover that earlier copy.
        self._provisional = bool(expected and actual == b"pending/" + expected and any(
            self._receipt(record.pending) == self._publication for record in self.files.values()))
        return actual == expected or self._provisional

    def _ingested(self) -> bool:
        """Whether the checkpoint says that the index may hold something of the part:
        a file that is done, events that were counted, or a request that the engine
        may have stored."""
        return any(record.status == DONE or record.events or record.pending is not None
                   for record in self.files.values())

    def _legacy(self, actual: Optional[bytes]) -> Optional[str]:
        """The publication for a part whose checkpoint has ingested files and names
        none, when the part is one to bind (`bind`); None when it is not.

        Such a checkpoint was written by a release that kept no record with the
        index. Nothing ties it to the index then: with the job folder lost, or only
        its `parts/`, the next node would start the part again and store every event
        of it twice. So the first holder of this release gives the part a publication
        of its own, which names no segment: the number of its generation and a digest
        of what the checkpoint says of every file.

        There are two such parts. One has no record at all (not even the one that
        says "nothing published": a holder of this release writes that before its
        first checkpoint, so a part with it was never left without). The other has
        the record of a holder that stopped between the record and the checkpoint:
        it is taken up when the checkpoint still says exactly what that holder read
        (the digest), and refused when it does not, because the job was then put
        back from a copy older than the index."""
        digest = hashlib.sha256(json.dumps(sorted(
            [key, record.etag, record.status, record.events, record.pending]
            for key, record in self.files.items()), sort_keys=True,
            separators=(",", ":")).encode("utf-8")).hexdigest()[:16]
        if not self._prior:
            name = self.own.rsplit("/", 1)[-1][:-len(_STATE)] if self.own else ""
            return "%s%s.%s" % (_LEGACY, name.rsplit(".", 1)[-1], digest)
        start = self._mark(_LEGACY)
        if actual is not None and actual.startswith(start) \
                and actual.endswith(("." + digest).encode()):
            try:
                return actual[len(self._mark("")):].decode("ascii")
            except UnicodeDecodeError:
                return None
        return None

    def bind(self) -> bool:
        """Write down the publication that `matches` gave a part which had none: the
        record with the index first and then the checkpoint that names it (the order
        of `_claim_index`), both before anything more of the part is ingested, and
        also when nothing of it is left to ingest. False when the lease ended first:
        nothing was written then, or the record alone, which the next holder finds
        and completes (`_legacy`)."""
        if self.unbound:
            self.flush()
            self.unbound = self._dirty
        return not self.unbound

    def begin(self) -> bool:
        """Write the first checkpoint of a part that has none (`blank`), before
        anything of it is sent: it says that the part was taken, and of no file yet.

        A part without a checkpoint is one of which nothing was sent. That is what
        lets its holder ask the index about its files (`Claimer._not_in_index`): were
        a request sent first, a holder that stopped before the next write would
        leave events in the index and nothing written down, and the next holder
        could not tell that from a job whose progress was lost. False when the lease
        ended first: nothing was written then."""
        if self.blank:
            self._dirty = True
            self.flush()
            self.blank = self._dirty
        return not self.blank

    def _advance_index(self, segment: str, provisional: bool) -> None:
        assert self._index is not None and self.own is not None
        generation = self.own.rsplit("/", 1)[-1][:-len(_STATE)]
        mark = self._mark(segment)
        try:
            self._index.advance(generation, b"pending/" + mark if provisional else mark,
                                self._prior)
        except BaseException:
            # A lost reply or interrupted write leaves either phase possible. Keep the durable
            # pending checkpoint intact until the next holder can check it.
            self.writable = lambda: False
            raise
        self._provisional = provisional
        self._claimed = True
        if not self.writable():
            raise _Halted("the lease ended while saving the publication checkpoint")

    def _claim_index(self) -> None:
        """Give this generation its own record with the index, saying what the part
        was found to have published, before its first checkpoint is written.

        Until a holder has a record, the newest one is the former holder's. A write
        of that holder that arrives late (the reply was lost, the store was held up)
        would then be read as the publication of the part, although the checkpoint
        this holder wrote in the meantime no longer names it: every later holder
        would refuse the part for good. With this record the late write lands on a
        lower generation, which no reader looks at. It says nothing new, so a copy
        of the index from before it and one from after it read the same."""
        if self._index is None or self._claimed or not self.own or not self._protect:
            return
        if not self._publication:
            value = NOTHING
        else:
            value = (b"pending/" if self._provisional else b"") + self._mark(self._publication)
        generation = self.own.rsplit("/", 1)[-1][:-len(_STATE)]
        try:
            self._index.advance(generation, value, self._prior)
        except BaseException:
            # Written or not, it says what the part's checkpoint says now. Nothing
            # more is written by this holder: the next one reads both again.
            self.writable = lambda: False
            raise
        self._claimed = True

    def _read(self, name: str) -> Optional[Dict[str, Any]]:
        """What one state object says; None when it is not there."""
        # Separate storage failures from bad checkpoint contents. Never include
        # the body or provider error text in diagnostics.
        message = "the state of an ingest job cannot be read: %s" % name
        try:
            data = read_current(self.store, name)
        except FileNotFoundError:
            return None
        except ValueError as err:
            raise ValueError("%s (storage %s)" % (message, type(err).__name__)) from None
        try:
            found = json.loads(data.decode("utf-8"))
        except ValueError as err:
            raise ValueError("%s (%s, %d bytes)" % (
                message, type(err).__name__, len(data))) from None
        if not isinstance(found, dict) or not isinstance(found.get("files"), dict):
            raise ValueError("%s (invalid structure, %d bytes)" % (message, len(data)))
        return found

    # -- ingest.FileState ----------------------------------------------------------

    def get(self, rule_id: str, key: str, etag: str) -> Optional[FileRecord]:
        found = self.files.get(key)
        if found is None or found.etag != etag or rule_id != self.rule_id:
            return None
        return found

    def put(self, record: FileRecord) -> None:
        # Written with the next `progress`: once for each request, not for each object.
        record.updated_at = self.clock()
        self.files[record.key] = record
        if record.status == DONE:
            self._todo.pop(record.key, None)
            self._modified.pop(record.key, None)
        if record.status != FAILED:
            self.waits.pop(record.key, None)
        self._dirty = True

    def checkpoint(self, records: List[FileRecord]) -> None:
        """One state write for the whole unresolved request, before polling it."""
        pending = any(record.pending is not None for record in records)
        if pending and not self.writable():
            raise _Halted("the lease ended before the publication checkpoint")
        # Recovery can resolve only one of several files sharing a receipt
        # when another source object is absent. Its verdict covers the whole
        # segment, even if other files still carry the same pending token.
        if not pending and self._provisional and self._publication and any(
                r.key in self.files and self._receipt(self.files[r.key].pending) == self._publication
                for r in records):
            if not self.writable():
                raise _Halted("the lease ended before the publication checkpoint")
            self._advance_index(self._publication, provisional=False)
        for record in records:
            self.put(record)
        if pending:
            request = next((r.pending.get("request") for r in records
                            if isinstance(r.pending, dict)), None)
            if self._index is not None and isinstance(request, dict) \
                    and request.get("kind") == "receipt":
                self._publishing = request["segment"]
            try:
                self.flush()
                if self._publishing and self._index is not None:
                    if not self.writable():
                        raise _Halted("the lease ended while saving the publication checkpoint")
                    try:
                        self._advance_index(self._publishing, provisional=True)
                    except Exception:
                        if self.monitor:
                            self.monitor.inc("checkpoint_failures_total")
                        raise
                    self._publication, self._publishing = self._publishing, None
            except Exception:
                # A lost PUT reply at either store leaves the prior or new
                # checkpoint possible. Never overwrite it on the way out.
                self.writable = lambda: False
                raise
            # One checkpoint can cover many objects of the same segment.
            if self.monitor and isinstance(request, dict) and request.get("kind") == "receipt" \
                    and isinstance(request.get("size"), int):
                self._staged_bytes += request["size"]
            if not self.writable():
                raise _Halted("the lease ended while saving the publication checkpoint")
        # After a verdict, progress or the end of this pass flushes the resolved
        # offsets together. A takeover in between can still check the old token.

    # -- what the runner does not know of ------------------------------------------

    def progress(self, items: List[Tuple[str, str, int]]) -> None:
        """The engine accepted a request, and the objects it completed are settled.
        `items` are still being read: write down how many of their events the engine
        has, with what was settled, so that another holder goes on there."""
        for key, etag, events in items:
            before = self.get(self.rule_id, key, etag)
            if before is not None and before.status == DONE:
                continue
            self.files[key] = FileRecord(
                rule_id=self.rule_id, key=key, etag=etag, status=PARTIAL, events=events,
                attempts=before.attempts if before else 0,
                rejected=before.rejected if before else 0, updated_at=self.clock())
            # It got further than the read the store failed: the waits start again.
            self.waits.pop(key, None)
            self._dirty = True
        self.flush()
        if self.monitor and self._staged_bytes:
            self.monitor.inc("index_bytes_total", self._staged_bytes)
            self._staged_bytes = 0

    def settled(self, result: Any) -> None:
        """`IngestRunner.on_object`: the outcome of one file was recorded (`put`).

        A read that failed because of the store is noted with the time, and counted
        on top of the ones before it when nothing went through in between; any other
        outcome ends the waits of the file. Written with the next flush, as the
        record is: a holder that dies before it leaves a file that is read at once."""
        if result.status == FAILED and getattr(result, "store_failed", False):
            before = self.waits.get(result.key)
            count = before[1] + 1 if before is not None and before[0] == result.etag else 1
            self.waits[result.key] = (result.etag, count, self.clock())
            if self.monitor:
                self.monitor.inc("source_failures_total")
        elif self.waits.pop(result.key, None) is None:
            return
        self._dirty = True

    def flush(self) -> None:
        """Write what this holder knows into its own object, and then remove the
        objects of the holders before it that `load` read: all they said is in the
        one that was just written. One of them that is written again later (by a
        holder that was held up) is read with the others again and removed by the
        next holder."""
        if not self._dirty or not self.writable():
            return
        if self.own is None:
            self.own = "%s.w%s%s" % (self.base, os.urandom(6).hex(), _STATE)
        now = self.clock()
        files = dict(
            (key, [r.etag, r.status, r.events, r.raw_bytes, r.bad_records, r.rejected,
                   r.error, r.attempts, r.updated_at]) for key, r in self.files.items())
        data = {"v": STATE_VERSION, "written": now, "epoch": self.epoch, "files": files}
        if self._publication:
            data["publication"] = self._publication
        if self._publishing:
            data["publishing"] = self._publishing
        pending = {key: r.pending for key, r in self.files.items() if r.pending is not None}
        if pending:
            data["pending"] = pending
        if self.waits:
            # Beside the files and not in their lists: a release before these entries
            # reads a list of nine and nothing else, and reads such a file at once.
            data["waits"] = dict((key, list(wait)) for key, wait in self.waits.items())
        try:
            # The last receipt is settled before its offsets become durable.
            # Never infer this from the segment ID alone: the same ID was
            # already reserved before the engine acknowledged publication.
            if self._provisional and self._publication and not any(
                    self._receipt(token) == self._publication for token in pending.values()):
                self._advance_index(self._publication, provisional=False)
            # Before the first checkpoint of this generation: see `_claim_index`.
            self._claim_index()
            if not self.writable():
                return      # the lease ended meanwhile: as above, nothing is written
            self.store.put(self.own, json.dumps(
                data, sort_keys=True, separators=(",", ":")).encode("utf-8"))
            # Once per generation, after state is durable and before resolving
            # its pending publication. An old holder can only write its own
            # lower-generation witness. Legacy jobs without an epoch can
            # still be read and acquire witnesses on their next leased write.
            if self._protect and not self._witnessed:
                marker = self.own[:-len(_STATE)] + self._witness_suffix
                self.store.put(marker, b"1")
                self._witnessed = True
                for prior in self._witnesses:
                    if prior < marker:
                        try:
                            self.store.delete(prior)
                        except OSError:
                            pass  # only the greatest generation is authoritative
        except Exception:
            if self.monitor:
                self.monitor.inc("checkpoint_failures_total")
            raise
        if self.monitor:
            self.monitor.set("pending_objects", len(self._todo))
            self.monitor.set("pending_bytes", sum(self._todo.values()))
            self.monitor.set("oldest_pending", min(self._modified.values(), default=0))
            self.monitor.set("pending_receipts", _receipt_count(pending.values()))
            self.monitor.touch()
        self._dirty = False
        others, self._others = self._others, []
        for name in others:
            if name == self.own:
                continue
            try:
                self.store.delete(name)
            except Exception:  # noqa: BLE001 - it says nothing the own object does not
                pass

    def pending(self, infos: List[ObjectInfo]) -> List[ObjectInfo]:
        """The objects that still have to be read, as `IngestRunner` sees it. One
        whose read failed because of the store is among them for as long as that
        lasts: such a failure uses up no attempt."""
        out = []
        for info in infos:
            seen = self.get(self.rule_id, info.key, info.etag)
            if seen is None or seen.status == PARTIAL or (
                    seen.status == FAILED and seen.attempts < MAX_ATTEMPTS):
                out.append(info)
        return out

    def waiting(self, infos: List[ObjectInfo]
                ) -> Tuple[List[ObjectInfo], Optional[float]]:
        """Of objects that still have to be read: `(those to read now, when the first
        of the others is due)`; None when none of them waits.

        An object whose last read failed because of the store is due a while after
        that failure: `TRAILGREP_INGEST_OBJECT_RETRY_SECONDS`, twice as long after
        each further failure in a row, `TRAILGREP_INGEST_OBJECT_RETRY_MAX_SECONDS` at
        most (`writerlimits.object_retry_wait`). A failure that another machine noted
        with a clock further ahead of this one than clocks may differ
        (`MARGIN_SECONDS`) is no reason to wait here: when it was is not known."""
        now = self.clock()
        ready: List[ObjectInfo] = []
        first: Optional[float] = None
        for info in infos:
            wait = self.waits.get(info.key)
            if wait is not None and wait[0] == info.etag and wait[2] <= now + MARGIN_SECONDS:
                due = min(wait[2], now) + writerlimits.object_retry_wait(wait[1])
                if due > now:
                    first = due if first is None else min(first, due)
                    continue
            ready.append(info)
        return ready, first


class _Subset(object):
    """The source store as the runner of one part sees it: only the objects of the
    part, from the listing the claimer has, and none after `halt` says to stop.

    moving: called before each object is handed out. A claimer that goes from one
    object to the next is at work, also when none of them can be read and no request
    is sent meanwhile: a store that fails for a while must not make it look stuck
    (`writerwatch.Progress.advancing`). One read that never ends still does.
    """

    def __init__(self, store: Any, infos: List[ObjectInfo],
                 halt: Callable[[], bool],
                 moving: Optional[Callable[[], Any]] = None) -> None:
        self.store = store
        self.infos = infos
        self.halt = halt
        self.moving = moving

    def list(self, prefix: str = "") -> Iterator[ObjectInfo]:
        for info in self.infos:
            if self.halt():
                return
            if info.key.startswith(prefix):
                if self.moving is not None:
                    self.moving()
                yield info

    def open(self, key: str) -> Any:
        return self.store.open(key)

    def open_listed(self, info: ObjectInfo) -> Any:
        # Read as the object the listing described: the source store does that, or
        # is asked afterwards, and not this listing, which is the old one.
        return open_listed(self.store, info)

    def __getattr__(self, name: str) -> Any:
        return getattr(self.store, name)


class _Halted(Exception):
    """No further request is sent: the claimer was told to stop, or lost its lease."""


class _Guarded(object):
    """The engine as the runner of one part sees it: a request is only sent while
    `go` says so. The runner takes the refusal for an engine that failed, and writes
    down how far each object has got."""

    def __init__(self, engine: Any, go: Callable[[], bool]) -> None:
        self.engine = engine
        self.go = go
        self.halted = False
        self.monitor: Optional[writerwatch.Progress] = None

    def ingest(self, index: str, events: Any) -> Any:
        if not self.go():
            self.halted = True
            raise _Halted("stopped before the request was sent")
        monitor = self.monitor
        if monitor is None:
            return self.engine.ingest(index, events)
        monitor.set("busy_workers", 1)
        started = time.monotonic()
        confirmed = None
        try:
            reply = self.engine.ingest(index, events)
            if isinstance(reply, dict):
                accepted, rejected = reply.get("ingested", 0), reply.get("rejected", 0)
                if type(accepted) is int and type(rejected) is int and min(
                        accepted, rejected) >= 0 and accepted + rejected == len(events):
                    confirmed = accepted
            return reply
        finally:
            monitor.batch(started, confirmed)

    def resolve(self, index: str, pending: Any) -> Any:
        """What became of a request the engine could not tell of: asked only while
        `go` says so, as a request is sent only then."""
        if not self.go():
            self.halted = True
            raise _Halted("stopped before the engine said what became of the request")
        return self.engine.resolve(index, pending)

    def __getattr__(self, name: str) -> Any:
        return getattr(self.engine, name)


class _Halt(object):
    """What stops a claimer of a node: the node says so (`event`), the caller of the
    node says so (`other`), or the node is gone (a process whose parent died works
    for nobody)."""

    def __init__(self, event: Any, parent: Optional[int] = None, other: Any = None) -> None:
        self.event = event
        self.parent = parent
        self.other = other

    def is_set(self) -> bool:
        if self.event.is_set() or (self.other is not None and self.other.is_set()):
            return True
        return self.parent is not None and os.getppid() != self.parent

    def wait(self, seconds: float) -> bool:
        until = time.monotonic() + max(0.0, seconds)
        while not self.is_set():
            left = until - time.monotonic()
            if left <= 0:
                return False
            self.event.wait(min(left, 1.0))
        return True


def _new_report() -> Dict[str, Any]:
    return {"objects": 0, "events": 0, "raw_bytes": 0, "failed": 0, "bad_records": 0,
            "rejected": 0, "changed": 0, "parts": 0, "busy_seconds": 0.0, "errors": [],
            "files_seen": 0, "files_matching": 0}


def _one_line(text: Any) -> str:
    """What a claimer said of a failure, for a note: on one line."""
    return " ".join(str(text).split())


def _to_stderr(text: str) -> None:
    """A note of a node, as the command line writes its notes."""
    try:
        sys.stderr.write("note: %s\n" % (text,))
        sys.stderr.flush()
    except (OSError, ValueError):
        pass                        # nobody listens: the report says it as well


class Claimer(object):
    """One process's share of a job: takes parts, ingests them, until none is left
    (`once`) or until it is told to stop.

    stop: anything with `is_set()` and `wait(seconds)`.
    engine, source, state: stand-ins for tests; they are opened from the settings
    when left out.
    notice: called with one line when files of the source are left alone because of
    their names, once for each change of their number. A node that keeps running
    (`--watch`) would say nothing of them otherwise. None: nothing is said.
    trouble: called with the end of a sentence about this claimer ("cannot start:
    ...", "started after ...") when a claimer that watches cannot open its job, and
    when it then could (`_start`). It goes on meanwhile, so its report says nothing
    yet. None: nothing is said.
    """

    def __init__(self, settings: NodeSettings, stop: Any, engine: Any = None,
                 source: Any = None, state: Any = None,
                 clock: Callable[[], float] = time.time, owner: Optional[str] = None,
                 lease_options: Optional[Dict[str, Any]] = None,
                 notice: Optional[Callable[[str], None]] = None,
                 monitor: Optional[writerwatch.Progress] = None,
                 trouble: Optional[Callable[[str], None]] = None) -> None:
        settings.check()
        self.monitor = monitor or writerwatch.Progress(writerlimits.stall_seconds())
        self.settings = settings
        self.batch_bytes = writerlimits.batch_limit(settings.workers, settings.batch_bytes)
        self.stop = stop
        self.clock = clock
        self.owner = owner or new_owner()
        self.engine = engine
        self.source = source
        self.state_store: Any = None
        self.prefix = ""
        if state is not None:
            self.state_store, self.prefix = state
        self.lease_options = dict(lease_options or {})
        self.rule = IndexRule(**settings.rule)
        self.plan = compile_rule(self.rule)
        self._listed: Optional[Tuple[float, Dict[int, List[ObjectInfo]], Dict[int, int]]] = None
        #: Per part, what it looked like when it had nothing left to do.
        self._known: Dict[int, Tuple[Any, int]] = {}
        self._busy: Dict[int, Tuple[float, Any]] = {}
        #: When the first file is due that waits for a store which failed, as the last
        #: pass saw it; None: none waits. A node that watches looks again then.
        self._wake: Optional[float] = None
        #: A run that ends when nothing is left (`once`): how often it has read each
        #: file, by key and etag, that the store failed on (`_due`).
        self._tries: Dict[Tuple[str, str], int] = {}
        #: The files of the last listing, and those of them whose names the rule takes.
        self.files_seen = 0
        self.files_matching = 0
        self.notice = notice
        self.trouble = trouble
        self._said: Optional[Tuple[int, int]] = None
        #: What the engine says the index is (`Engine.index_uid`), as it was when the
        #: job was agreed on; None: the engine cannot tell.
        self.uid: Optional[str] = None
        self.index_progress: Optional[IndexProgress] = None
        #: The mark of the job, from `job.json`: state with another one is not read.
        self.epoch = ""
        #: When the job of this name was last forgotten (`forget_job`), from
        #: `job.json`; None: never. The events the index held by then are ingested
        #: again on purpose (`_not_in_index`).
        self.forgotten: Optional[float] = None
        #: Whether `job.json` says that the job was started by a release whose parts
        #: keep a record with the index, in a folder that held nothing of a job
        #: (`records`, written by `_agree`). False for a job of an earlier release
        #: and for one whose `job.json` was lost: those are asked about.
        self.recorded = False

    # -- opening ---------------------------------------------------------------------

    def open(self) -> None:
        from ..objstore import open_store

        settings = self.settings
        if self.engine is None:
            self.engine = _open_engine(settings)
        if hasattr(self.engine, "leaving"):
            # The chunk engine asks this before each merge nobody asked for: a node that
            # was told to stop starts none, so it ends within the time it is given.
            self.engine.leaving = self.stop.is_set
        if self.source is None:
            self.source = open_store(settings.source)
        if self.state_store is None:
            self.state_store, self.prefix = _state_store(settings, self.engine)
        # Before anything is made or written: a node with other settings than the job
        # makes no index, and a job that has ingested into an index that is gone does
        # not get a new, empty one to leave its files out of.
        found = self._read_job()
        if found is not None:
            self._same_settings(found)
        if not self.engine.index_exists(self.rule.index):
            if found is not None and self._has_progress():
                raise StaleJob(self._stale("does not exist"))
            try:
                if settings.profile:
                    self.engine.create_index(self.rule.index, profile=settings.profile)
                else:
                    self.engine.create_index(self.rule.index)
            except Exception:  # noqa: BLE001 - whatever the engine says of a second create
                # Another node made it in the same moment: an engine such as Quickwit
                # refuses the second create.
                if not self.engine.index_exists(self.rule.index):
                    raise
        self.uid = self._index_uid()
        self.index_progress = IndexProgress.for_job(
            self.engine, self.rule.index, self.uid, settings.job)
        if found is None and self.index_progress and self.index_progress.keys():
            # A competing node can create the job and publish between reads.
            found = self._read_job()
            if found is None:
                raise StaleJob("missing job for established ingest checkpoint; "
                               "restore the job and index from the same snapshot, or "
                               + _START_OVER)
        self._agree(found)

    def _job(self) -> Dict[str, Any]:
        rule = self.settings.rule
        return {"v": STATE_VERSION, "partitions": int(self.settings.partitions),
                "source": public_address(self.settings.source),
                "prefix": self.settings.prefix,
                # Not the pattern of the file names: a node that takes more names
                # works on the same job, and a file is still ingested once.
                "rule": dict((name, rule.get(name)) for name in (
                    "id", "index", "source_type", "prefix", "compression", "format")),
                # Where the events go. Two nodes that reach one engine at two
                # addresses are told apart from two engines by what the engine says
                # the index is (`_agree`).
                "destination": _destination(self.settings)}

    def _read_job(self) -> Optional[Dict[str, Any]]:
        """What `job.json` says; None when the job is new."""
        try:
            found = json.loads(read_current(self.state_store,
                                            self.prefix + "job.json").decode("utf-8"))
        except FileNotFoundError:
            return None
        except ValueError:
            found = None
        if not isinstance(found, dict):
            raise ValueError("the settings of the ingest job %s cannot be read"
                             % (self.settings.job,))
        return found

    def _read_forgotten(self) -> Any:
        """When `forget_job` says a job of this name was forgotten; None when it was
        not, or when what it left cannot be read: the job then counts as one that
        was never forgotten, which asks more of the index and not less."""
        try:
            data = read_current(self.state_store, self.prefix + _FORGOTTEN)
        except FileNotFoundError:
            return None
        try:
            found = json.loads(data.decode("utf-8"))
        except ValueError:
            return None
        return found.get("at") if isinstance(found, dict) else None

    def _has_progress(self) -> bool:
        """Whether a node of the job has written down anything it ingested."""
        for info in self.state_store.list(self.prefix + "parts/"):
            self.monitor.advancing()
            if info.key.endswith(_STATE) or _WITNESS in info.key[len(self.prefix):]:
                return True
        return False

    def _index_uid(self) -> Optional[str]:
        """What the engine says the index is: another text for every creation of the
        name. None when the engine cannot tell. An EngineError with status 404 when
        the index does not exist."""
        asked = getattr(self.engine, "index_uid", None)
        found = asked(self.rule.index) if asked is not None else None
        return None if found is None else str(found)

    def _stale(self, what: str) -> str:
        return ("the index %s %s, and the ingest job %s has written down files as "
                "ingested into it: the index was deleted (and created again), or this "
                "node writes to another engine than the job did. Nothing is ingested, "
                "because the files that are written down would be left out. To ingest "
                "every file again, stop the nodes of the job, forget what it wrote down "
                "(`trailgrep node ingest` with the same arguments and --forget) and "
                "start them again; to go on with the job as it is, start this node "
                "with the engine address the job was started with"
                % (self.rule.index, what, self.settings.job))

    def _check_job(self) -> None:
        """With a part held, before any of it is sent: the job is still the one this
        node agreed on, and the index the one the job ingests into. Raises StaleJob
        when the job was forgotten since, or the index is gone or is another one."""
        found = self._read_job()
        if found is None or str(found.get("epoch") or "") != self.epoch:
            raise StaleJob(
                "the ingest job %s was forgotten (--forget) while this node ran, and "
                "what this node knows of it is not true any more: it ingests nothing "
                "more. Start the node again to work on the job as it is now"
                % (self.settings.job,))
        try:
            uid = self._index_uid()
            gone = uid is None and not self.engine.index_exists(self.rule.index)
        except Exception as err:  # noqa: BLE001 - only "there is no such index" is told
            if getattr(err, "status", None) != 404:
                raise
            gone = True
        if gone:
            raise StaleJob(self._stale("does not exist any more"))
        recorded = found.get("index_uid")
        if recorded is not None and uid is not None and uid != str(recorded):
            raise StaleJob(self._stale("is not the one the job has ingested into"))

    def _not_in_index(self, number: int, todo: List[ObjectInfo]) -> bool:
        """With a part held that the job has nothing written down about, before any
        of its files is read: the index holds no event of them. Raises StaleJob when
        it does. False when the node was told to stop before every file was asked
        about: the part then stays as it is, with nothing written down.

        Such a part is new, or what the job wrote down about it is gone: the folder
        of the job or its `parts/` was lost, `job.json` was lost (what is written of
        the part then carries the mark of a job that is no more), or the folder was
        put back from a copy that is older than the index. Nothing in the job tells
        these apart. The index does: every event names its file (`_file`). A job of
        this release on a chunk index with receipts is refused sooner, by the record
        its parts keep with the index (`_PartState.matches`). A job of a release
        before that record, and a job on an engine that keeps none, are refused here.

        The count has to be exact (`exact_total`): an answer for a part of the index
        is an error, and the pass fails and is tried again like any other. One
        question holds `TRAILGREP_INGEST_CHECK_FILES` names. After `forget_job` only
        events ingested after the forgetting count (`_second_after`). A name of 255
        bytes or more is in no engine's index as a whole, and is not asked about.
        `TRAILGREP_INGEST_CHECK_INDEX=0` leaves the question out, 1 (the default)
        asks only where the records cannot tell (`_records_tell`), and 2 asks always.
        An engine without `search` cannot be asked and is trusted, as one without
        `index_uid` is."""
        mode = writerlimits.check_index()
        if mode == 0 or (mode == 1 and self._records_tell()):
            return True
        search = getattr(self.engine, "search", None)
        if search is None:
            return True
        from ..engine.contract import exact_total

        names = [info.key for info in todo
                 if len(info.key.encode("utf-8", "surrogatepass")) < LONG_VALUE_BYTES]
        since: List[Dict[str, Any]] = []
        if self.forgotten is not None:
            # In whole seconds: below one, engines cut a range on this field differently.
            since.append({"range": {"_ingest_time": {"gte": time.strftime(
                "%Y-%m-%dT%H:%M:%SZ", time.gmtime(_second_after(self.forgotten)))}}})
        step = writerlimits.check_files()
        for at in range(0, len(names), step):
            if self.stop.is_set():
                return False
            query = {"bool": {"filter": [{"terms": {"_file": names[at:at + step]}}] + since}}
            self.monitor.advancing()
            held = exact_total(search([self.rule.index], {
                "size": 0, "track_total_hits": True, "query": query}))
            self.monitor.advancing()
            if not held:
                continue
            one = ""
            try:
                hits = search([self.rule.index], {"size": 1, "query": query})["hits"]["hits"]
                one = " (%s is one)" % (hits[0]["_source"]["_file"],)
            except Exception:  # noqa: BLE001 - the refusal does not depend on the example
                pass
            raise StaleJob(
                "the index %s already holds %d event%s of files of part %d that the "
                "ingest job %s has nothing written down about%s: what the job wrote "
                "down was lost or put back from a copy that is older than the index, "
                "or a job of another name has ingested these files. The node ingests "
                "nothing more, because every such event would be stored twice. To go "
                "on where the job stood, stop its nodes and put what it wrote down "
                "(%s) back as it was when the index was last written; %s. To leave "
                "this question out, start the nodes with %s=0"
                % (self.rule.index, held, "" if held == 1 else "s", number,
                   self.settings.job, one, self.prefix.rstrip("/"), _START_OVER,
                   writerlimits.CHECK_INDEX))
        return True

    def _records_tell(self) -> bool:
        """Whether the records the job keeps with its index (`IndexProgress`) say all
        there is to say of what it stored there, so that the index need not be asked.

        They do for a job that this release started (`recorded`) on a chunk index
        that has gone by receipts since it was created: every part of it that stored
        an event has a record that names the publication, and a part whose state is
        gone is refused by it (`_PartState.matches`, `open`). They do not for an
        engine that keeps none, for an index without receipts, whose records never
        name a publication, and for a job of a release before the records. One loss
        is not seen: the whole folder of such an older job, gone before this release
        opened it, leaves nothing that tells it from a new job
        (`TRAILGREP_INGEST_CHECK_INDEX=2` asks all the same)."""
        if self.index_progress is None or not self.recorded:
            return False
        receipts = getattr(self.engine, "index_receipts", None)
        return bool(receipts is not None and receipts(self.rule.index))

    def _same(self, found: Dict[str, Any], name: str, value: Any) -> None:
        if found.get(name) != value:
            raise ValueError(
                "an ingest job named %s exists with another %s (%r, not %r): start "
                "every node of a job with the same settings, or give this one "
                "another name with --job" % (self.settings.job, name,
                                             found.get(name), value))

    def _same_settings(self, found: Dict[str, Any]) -> None:
        """Refuse a job that was started with other settings than this node has, or
        by a release this one does not know. Where the events go is looked at once
        the index is known (`_agree`)."""
        if isinstance(found.get("rule"), dict):
            # Written by a release that kept the pattern of the names there.
            found["rule"] = dict((name, value) for name, value in found["rule"].items()
                                 if name != "key_regex")
        if found.get("v") not in _KNOWN_VERSIONS:
            raise ValueError(
                "the ingest job %s was written by another release of Trailgrep (its "
                "version is %r, and this release knows %s): run every node of a job "
                "with the same release" % (self.settings.job, found.get("v"), " and ".join(
                    str(number) for number in _KNOWN_VERSIONS)))
        for name, value in self._job().items():
            if name not in ("v", "destination"):
                self._same(found, name, value)

    def _agree(self, found: Optional[Dict[str, Any]] = None) -> None:
        """Write the settings of the job when it is new, and refuse to work on a job
        that was started with other ones, or whose index is not the one it has
        ingested into. `found` is what `job.json` said before the index was looked at;
        None: there was no job."""
        key = self.prefix + "job.json"
        mine = self._job()
        if found is None:
            new = dict(mine, created=self.clock(), index_uid=self.uid,
                       epoch=os.urandom(8).hex())
            # A job of this name that was forgotten: the new one keeps when.
            forgotten = _moment(self._read_forgotten())
            if forgotten is not None:
                new["forgotten"] = forgotten
            if not self._has_progress():
                # Nothing of a job is in the folder: every part of this one that
                # stores an event has its record with the index from the start.
                new["records"] = True
            body = json.dumps(new, sort_keys=True).encode("utf-8")
            made = put_if_absent(self.state_store, key, body)
            if made is None and not self.state_store.exists(key):
                self.state_store.put(key, body)
            found = self._read_job()
            if found is None:
                raise ValueError("the settings of the ingest job %s cannot be read"
                                 % (self.settings.job,))
        self._same_settings(found)
        recorded = None if found.get("index_uid") is None else str(found["index_uid"])
        # The engine says it is the very index the job has ingested into: then the
        # address this node reaches it at does not matter.
        same = recorded is not None and recorded == self.uid
        if not same and found.get("destination") is not None:
            self._same(found, "destination", mine["destination"])
        if recorded is not None and self.uid is not None and not same \
                and self._has_progress():
            raise StaleJob(self._stale("is not the one the job has ingested into"))
        self.epoch = str(found.get("epoch") or "")
        self.forgotten = _moment(found.get("forgotten"))
        self.recorded = found.get("records") is True
        # What a job of version 1 did not know, and the index of a job that has
        # ingested nothing yet, are written down now.
        known = dict(found, v=STATE_VERSION)
        if known.get("destination") is None:
            known["destination"] = mine["destination"]
        if self.uid is not None:
            known["index_uid"] = self.uid
        if known != found:
            self.state_store.put(key, json.dumps(known, sort_keys=True).encode("utf-8"))

    # -- looking ---------------------------------------------------------------------

    def _part(self, number: int) -> str:
        return "%sparts/p%04d" % (self.prefix, number)

    def _parts(self) -> Tuple[Dict[int, List[ObjectInfo]], Dict[int, int]]:
        """The objects of the source by part, and a mark of each part's objects that
        changes when one of them does. Listed again when the listing is old."""
        now = self.clock()
        kept = self._listed
        if kept is not None and now - kept[0] < self.settings.list_seconds:
            return kept[1], kept[2]
        parts: Dict[int, List[ObjectInfo]] = {}
        marks: Dict[int, int] = {}
        count = int(self.settings.partitions)
        seen = matching = 0
        for info in self.source.list(self.rule.prefix):
            self.monitor.advancing()
            seen += 1
            if not self.plan.matches(info.key):
                continue
            matching += 1
            number = partition_of(info.key, count)
            parts.setdefault(number, []).append(info)
            marks[number] = zlib.crc32(("%s\n%s\n" % (info.key, info.etag)).encode(
                "utf-8", "surrogatepass"), marks.get(number, 0))
        self._listed = (now, parts, marks)
        self.files_seen, self.files_matching = seen, matching
        self._say_left_alone()
        return parts, marks

    def _say_left_alone(self) -> None:
        """One line about the files whose names the source type does not expect."""
        pair = (self.files_seen, self.files_matching)
        if self.notice is None or pair == self._said:
            return
        self._said = pair
        left = self.files_seen - self.files_matching
        if not left:
            return
        self.notice("%d of the %d file%s under %s %s a name the source type %s does "
                    "not expect and %s left alone. Start the nodes of the job with "
                    "--all-files (TRAILGREP_INGEST_ALL_FILES=1) to ingest them too."
                    % (left, self.files_seen, "" if self.files_seen == 1 else "s",
                       public_address(self.settings.source),
                       "has" if left == 1 else "have", self.rule.source_type,
                       "is" if left == 1 else "are"))

    def _full(self) -> bool:
        return writerlimits.disk_full(self.engine, self.state_store,
                                      self.batch_bytes * self.settings.workers)

    def _due(self, state: _PartState, infos: List[ObjectInfo]
             ) -> Tuple[List[ObjectInfo], Optional[float]]:
        """Of the files of a part that still have to be read (`_PartState.pending`):
        `(those this claimer reads now, when the first of the others is due)`; None
        when it waits for none.

        A file whose last read failed because of the store waits before it is read
        again (`_PartState.waiting`). A node that watches its source keeps to that,
        whoever noted the failure: another node, or this one before it was started
        again. A run that ends when nothing is left (`once`) does not wait for a
        store. It reads such a file `MAX_ATTEMPTS` times, as it reads a damaged one,
        and then leaves it: to the next run or to a node that watches, for which the
        file is still to be read."""
        if not self.settings.once:
            return state.waiting(infos)
        return [info for info in infos
                if self._tries.get((info.key, info.etag), 0) < MAX_ATTEMPTS], None

    def _pass(self, report: Dict[str, Any]) -> str:
        """Look at every part once and work on the first that can be taken."""
        # Never hold a part while waiting for capacity. Unstarted objects
        # stay at their replayable source and a different node may claim them.
        self._wake = None
        if telemetry.pressure() or self._full():
            return "paused"
        parts, marks = self._parts()
        listing = {}
        for info in self.state_store.list(self.prefix + "parts/"):
            self.monitor.advancing()
            listing[info.key] = info.etag
        leases: Dict[str, List[Tuple[str, str]]] = {}
        for key in sorted(listing):
            part, found, _ = key.partition(_LEASE_PART)
            if found:
                leases.setdefault(part, []).append((key, listing[key]))
        states = _states(sorted(listing), self.prefix)
        order = []
        for number in parts:
            # The state objects of the part and what each holds, as the listing has it.
            written = tuple((key, listing[key]) for key in states.get(self._part(number), ()))
            sign = (written or None, marks[number])
            if self._known.get(number) != sign:
                order.append((number, sign))
        random.shuffle(order)
        # Resolve an interrupted publication before starting another untouched
        # part. Otherwise an orphaned segment can keep searches partial for the
        # entire backfill, long after its lease expired. Keep the random order
        # within each group. After an error let other parts make progress too.
        if not report["errors"]:
            order.sort(key=lambda item: item[1][0] is None)
        busy = False
        for number, sign in order:
            if self.stop.is_set():
                return _BUSY
            # What the listing says of the lease of the part. A part that was held is
            # left alone for a while, unless that changed: then its holder may be done.
            held = leases.get(self._part(number))
            left = self._busy.get(number)
            if left is not None and left[0] > self.clock() and left[1] == held:
                busy = True
                continue
            state = _PartState(self.state_store, self._part(number) + _STATE,
                               self.rule.id, self.clock, epoch=self.epoch)
            state.monitor = self.monitor
            try:
                if sign[0] is not None:
                    state.load([key for key, _ in sign[0]])
            except ValueError:
                # This read only lets us skip finished parts. Another holder may
                # still be publishing. Discard the entire speculative state, even
                # if some files parsed, and require _work's fresh leased read.
                self.monitor.inc("checkpoint_rechecks_total")
            else:
                ready, wake = self._due(state, state.pending(parts[number]))
                if not ready and state.matches(self.index_progress):
                    if wake is None:
                        self._known[number] = sign
                    else:
                        # All that is left of the part waits for a store that
                        # failed: it is not taken, and looked at again each pass.
                        self._wake = wake if self._wake is None else min(self._wake, wake)
                    continue
            lease = Lease(self.state_store, self._part(number), self.owner,
                          seconds=self.settings.lease_seconds, clock=self.clock,
                          **self.lease_options)
            try:
                self.monitor.advancing()
                acquired = lease.take()
                self.monitor.advancing()
            except Exception:
                self.monitor.inc("lease_failures_total")
                raise
            if not acquired:
                self.monitor.inc("lease_contentions_total")
                self._busy[number] = (self.clock() + min(BUSY_SECONDS,
                                                         self.settings.lease_seconds / 4.0),
                                      held)
                busy = True
                continue
            self.monitor.acquired()
            outcome = None
            try:
                outcome = self._work(number, parts[number], lease, report)
                return outcome
            finally:
                try:
                    lease.release()
                except Exception:  # noqa: BLE001 - it runs out by itself
                    self.monitor.inc("lease_failures_total")
                # A pass that failed with the lease held, or that an error ended,
                # settled nothing: the receipts it found pending stay counted until
                # a pass settles them or finds the part in other hands.
                self.monitor.released(unsettled=outcome in (None, _FAILED))
        self.monitor.settled()
        return _BUSY if busy else _IDLE

    # -- working ---------------------------------------------------------------------

    def _work(self, number: int, infos: List[ObjectInfo], lease: Lease,
              report: Dict[str, Any]) -> str:
        """Ingest what is left of one part, with its lease held."""
        settings = self.settings
        started = self.clock()
        # The number of the lease, which names the state object this holder writes.
        # Taken before the lease is renewed: one that is lost has no number any more.
        generation = lease.generation
        with Renewer(lease, self.monitor.inc) as kept:
            # Read again with the lease held: what was looked at before may be old.
            state = _PartState(self.state_store, self._part(number) + _STATE,
                               self.rule.id, self.clock, generation=generation,
                               epoch=self.epoch, protect=True)
            state.monitor = self.monitor
            try:
                state.load()
            except ValueError:
                self.monitor.inc("checkpoint_failures_total")
                raise
            if not state.matches(self.index_progress):
                raise StaleJob("ingest checkpoint does not match the index for %s; "
                               "restore the job and index from the same snapshot" % state.base)
            # What is left of the part, for the gauges, and what of it is read now:
            # a file the store failed on waits its turn (`_due`).
            left = state.pending(infos)
            todo, _ = self._due(state, left)
            state._todo = {item.key: int(item.size or 0) for item in left}
            state._modified = {item.key: item.last_modified.timestamp() for item in left
                               if item.last_modified is not None}
            self.monitor.set("oldest_pending", min(state._modified.values(), default=0))
            self.monitor.set("pending_objects", len(left))
            self.monitor.set("pending_bytes", sum(state._todo.values()))
            self.monitor.set("pending_receipts", _receipt_count(
                r.pending for r in state.files.values() if r.pending is not None))
            if not todo and not state.unbound:
                return _WORKED
            self._check_job()
            ended: List[bool] = []

            def held() -> bool:
                """Whether the lease is ours. A pass that saw it ended once has lost
                its lease, also when the thread that writes the lease again finds
                it free a moment later and takes it once more."""
                if kept.held:
                    return True
                ended.append(True)
                return False

            state.writable = held
            # A part with nothing written down: the index must not hold its files
            # already, and its first checkpoint comes before its first request.
            if state.blank:
                if not self._not_in_index(number, todo):
                    return _BUSY        # told to stop: nothing was sent or written
                if not state.begin():
                    self.monitor.inc("lease_lost_total")
                    report["errors"].append("the lease of part %d was lost" % (number,))
                    return _LOST
            # A part of an earlier release gets its record with the index now, with
            # the lease held and before any of it is sent (`_PartState.bind`).
            if not state.bind():
                self.monitor.inc("lease_lost_total")
                report["errors"].append("the lease of part %d was lost" % (number,))
                return _LOST
            if not todo:
                return _WORKED
            subset = _Subset(self.source, todo,
                             lambda: bool(not held() or self.stop.is_set()),
                             self.monitor.advancing)
            guarded = _Guarded(self.engine,
                               lambda: bool(state.writable() and not self.stop.is_set()
                                            and not self._full()))
            guarded.monitor = self.monitor
            # A read that the store failed is none of the attempts of its file: the
            # file stays one to read, and `_due` says when.
            runner = IngestRunner(subset, guarded, [self.rule], state,
                                  batch_events=int(settings.batch_events),
                                  batch_bytes=self.batch_bytes,
                                  max_attempts=MAX_ATTEMPTS, retry_store_failures=True)
            runner.on_progress = state.progress

            def settled(result: Any) -> None:
                state.settled(result)
                if settings.once and result.status == FAILED and result.store_failed:
                    slot = (result.key, result.etag)
                    self._tries[slot] = self._tries.get(slot, 0) + 1

            runner.on_object = settled
            changed: List[Tuple[str, str]] = []
            runner.on_changed = lambda result: changed.append((result.key, result.etag))
            failure = None
            try:
                totals = runner.run_once()
            except RunAborted as err:
                totals = err.totals
                if not guarded.halted:
                    failure = str(err)
            finally:
                state.flush()
            lost = bool(ended) or not kept.held
            if lost:
                self.monitor.inc("lease_lost_total")
                failure = failure or "the lease of part %d was lost" % (number,)
        if totals is not None:
            self.monitor.inc("raw_bytes_total", totals.raw_bytes)
            self.monitor.inc("events_rejected_total", totals.rejected)
            for name in ("objects", "events", "raw_bytes", "failed", "bad_records",
                         "rejected", "changed"):
                report[name] += getattr(totals, name)
        if changed:
            self._leave_out(infos, changed)
        report["parts"] += 1
        report["busy_seconds"] += self.clock() - started
        if failure is not None:
            report["errors"].append(failure)
            return _LOST if lost else _FAILED
        return _WORKED

    def _leave_out(self, infos: List[ObjectInfo], changed: List[Tuple[str, str]]) -> None:
        """Files that were replaced or written to after they were listed: nothing is
        written down for them, and they are taken out of the listing this node has, so
        that it does not try them again as what they were. The next listing shows
        them as what they are then."""
        gone = set(changed)
        infos[:] = [info for info in infos if (info.key, info.etag) not in gone]
        if self.notice is not None:
            one = len(gone) == 1
            self.notice("%d file%s under %s %s replaced or written to after the source "
                        "was listed, and %s left out: nothing is written down for %s. %s"
                        % (len(gone), "" if one else "s",
                           public_address(self.settings.source),
                           "was" if one else "were", "was" if one else "were",
                           "it" if one else "them",
                           "Start the node again to ingest what is there now."
                           if self.settings.once else
                           "The next look at the source ingests what is there then."))

    # -- the loop ----------------------------------------------------------------------

    def run(self) -> Dict[str, Any]:
        """Work until nothing is left (`once`) or `stop` is set. Returns what was done:
        objects, events, raw_bytes, failed, bad_records, rejected, changed, parts,
        busy_seconds, errors, and `ok`."""
        owned = self.engine is None
        try:
            report = self._run()
            report["errors"] = [diagnostic(self.settings, text) for text in report["errors"]]
            return report
        finally:
            if owned and self.engine is not None:
                close = getattr(self.engine, "close", None)
                if close is not None:
                    close()

    @staticmethod
    def _again_in(failures: int) -> float:
        """Seconds a claimer that watches waits after `failures` tries in a row that a
        store or an engine failed: longer each time, a minute at most, and not the
        same for two claimers, so that they do not all ask in the same moment."""
        return random.uniform(RETRY_SECONDS, min(60, RETRY_SECONDS * (2 ** min(4, failures))))

    def _start(self, report: Dict[str, Any]) -> bool:
        """Open the job (`open`). False: this claimer does not work on it, and the
        report says why.

        The job is not this claimer's to work on (a `ValueError`: other settings,
        another release, an index that is not the one the job ingested into, an
        address that names no store): `refused` in the report. Asking again finds the
        same, so nobody does.

        Anything else is a store or an engine that failed. A run that ends when
        nothing is left (`once`) ends with it, as it always did: whoever started it
        sees the failure and starts it again. A claimer that watches outlives it, as
        it outlives a store that fails later (`_run`). It asks again with the same
        waits, is not ready meanwhile, and says so (`trouble`). It used to end, and
        nothing took its place: the node went on with one worker fewer, a node whose
        workers all ended that way did not ingest at all, and neither came back when
        the store did."""
        failures = 0
        while True:
            try:
                self.open()
            except Exception as err:  # noqa: BLE001 - said in the report, as every failure
                text = "%s: %s" % (type(err).__name__, err)
                report["errors"].append(text)
                del report["errors"][:-20]
                if isinstance(err, ValueError) or self.settings.once:
                    report["refused"] = isinstance(err, ValueError)
                    return False
                failures += 1
                if failures == 1 and self.trouble is not None:
                    self.trouble("cannot start: %s. It asks again until it can, with "
                                 "waits of up to a minute, and is not ready meanwhile"
                                 % (_one_line(diagnostic(self.settings, text)),))
                wait = self._again_in(failures)
                self.monitor.touch(wait, ready=False)
                self.stop.wait(wait)
                if self.stop.is_set():
                    return False            # sent away before it could start
                continue
            self.monitor.touch()
            if failures and self.trouble is not None:
                self.trouble("started after %d %s that failed"
                             % (failures, "try" if failures == 1 else "tries"))
            return True

    def _run(self) -> Dict[str, Any]:
        report = _new_report()
        report["owner"] = self.owner
        failures = 0        # passes in a row that did not go through
        unsettled = 0       # those of them that failed with the lease held
        gave_up = False
        paused_until = None
        if not self._start(report):
            report["ok"] = False
            return report
        while not self.stop.is_set():
            try:
                # Bound retained failure messages even on a long-lived watch.
                del report["errors"][:-20]
                outcome = self._pass(report)
                self.monitor.touch(ready=outcome not in (_FAILED, "paused"))
            except StaleJob as err:
                # Not a failure that passes: trying again would find the same.
                report["errors"].append("%s: %s" % (type(err).__name__, err))
                report["refused"] = True
                gave_up = True
                break
            except Exception as err:  # noqa: BLE001 - a store or an engine that failed
                report["errors"].append("%s: %s" % (type(err).__name__, err))
                outcome = _FAILED
            if outcome != "paused":
                paused_until = None
            if outcome == _WORKED:
                failures = unsettled = 0
            elif outcome in (_FAILED, _LOST):
                failures += 1
                if outcome == _FAILED:
                    unsettled += 1
                if failures >= MAX_FAILURES and self.settings.once:
                    gave_up = True
                    break
                # A watched source can outlive a transient store outage.
                # Persist uncertainty, stop reporting readiness, and retry
                # with backoff independent of the reserved renewal thread.
                wait = RETRY_SECONDS if self.settings.once else self._again_in(failures)
                self.monitor.touch(wait, ready=False)
                self.stop.wait(wait)
            elif outcome == "paused":
                self.monitor.inc("pressure_pauses_total")
                delay = RETRY_SECONDS
                if self.settings.once:
                    if paused_until is None:
                        paused_until = time.monotonic() + writerlimits.pressure_wait()
                    delay = min(delay, paused_until - time.monotonic())
                    if delay <= 0:
                        report["errors"].append("writer under resource pressure, retry this job")
                        gave_up = True
                        break
                self.monitor.touch(delay, ready=False)
                self.stop.wait(delay)
            elif outcome == _BUSY:
                self.monitor.touch(WAIT_SECONDS)
                self.stop.wait(WAIT_SECONDS)
            elif self.settings.once:
                break
            else:
                failures = unsettled = 0
                wait = self.settings.interval
                if self._wake is not None:
                    # Files wait for a store that failed: the next look is when the
                    # first of them is due, and not a whole interval later.
                    wait = min(wait, max(WAIT_SECONDS, self._wake - self.clock()))
                self.monitor.touch(wait)
                self.stop.wait(wait)
        del report["errors"][:-20]
        report["files_seen"], report["files_matching"] = self.files_seen, self.files_matching
        # Not ok: it gave up, or it was sent away with a failure it had not got past.
        # A lease that was lost is said in `errors` and is no such failure: the part is
        # another node's, and that node goes on from what is written down.
        report["ok"] = not gave_up and unsettled == 0
        report["busy_seconds"] = round(report["busy_seconds"], 3)
        return report


def _first_line(path: str) -> str:
    try:
        with open(path, encoding="ascii", errors="replace") as lines:
            return lines.readline().strip()
    except OSError:
        return ""


def _cpu_quota(folder: str = CGROUP_FOLDER, own: str = OWN_CGROUP) -> Optional[int]:
    """The CPU quota of this process's control group in whole processors, rounded
    down and one at least; None where there is none (not Linux, or no limit).

    `own` names the group. Control groups version 2 keep `<quota> <period>` in the
    file `cpu.max` of the group and of every group above it, with `max` for no
    quota; version 1 keeps the two numbers in `cpu.cfs_quota_us` (-1 for none) and
    `cpu.cfs_period_us`. The smallest quota on the way counts, as it does for the
    kernel."""
    try:
        with open(own, encoding="ascii", errors="replace") as lines:
            groups = [line.rstrip("\n").split(":", 2) for line in lines]
    except OSError:
        return None
    shares: List[float] = []

    def take(quota: str, period: str) -> None:
        if quota.isdigit() and period.isdigit() and int(quota) > 0 and int(period) > 0:
            shares.append(int(quota) / int(period))

    for group in groups:
        if len(group) != 3:
            continue
        names = [name for name in group[2].split("/") if name]
        if ".." in names:
            names = []              # a group outside what this process can see
        if group[1] == "":
            for depth in range(len(names), -1, -1):
                parts = _first_line(os.path.join(folder, *(names[:depth] + ["cpu.max"]))).split()
                if len(parts) == 2:
                    take(parts[0], parts[1])
        elif "cpu" in group[1].split(","):
            for mount in ("cpu", "cpu,cpuacct"):
                for depth in range(len(names), -1, -1):
                    where = os.path.join(folder, mount, *names[:depth])
                    take(_first_line(os.path.join(where, "cpu.cfs_quota_us")),
                         _first_line(os.path.join(where, "cpu.cfs_period_us")))
    return max(1, int(min(shares))) if shares else None


def usable_processors(folder: str = CGROUP_FOLDER, own: str = OWN_CGROUP) -> int:
    """The processors this process may use: those it is bound to, and no more than
    the CPU quota of its container. `os.cpu_count()` gives those of the machine: ten
    in a container that may use four of ten."""
    try:
        count = len(os.sched_getaffinity(0))
    except (AttributeError, OSError):
        count = os.cpu_count() or 1
    quota = _cpu_quota(folder, own)
    return max(1, count if quota is None else min(count, quota))


def _auto_threads() -> int:
    """`WRITER_THREADS_MOST`, or the number `WRITER_THREADS_AUTO_VARIABLE` holds. A
    value the engine does not take is left to the engine to refuse."""
    text = os.environ.get(WRITER_THREADS_AUTO_VARIABLE, "").strip()
    if text.isascii() and text.isdigit() and len(text) <= 3 and int(text) >= 1:
        return int(text)
    return WRITER_THREADS_MOST


def writer_threads(workers: int, processors: Optional[int] = None,
                   most: Optional[int] = None) -> int:
    """The threads each of `workers` claimers of a node writes a chunk on when nothing
    sets it: the processors the node may use (`usable_processors`) shared between
    them, `most` at most (`WRITER_THREADS_MOST`, or what
    `TRAILGREP_CHUNK_WRITE_THREADS_AUTO` says) and one at least. A node with as many
    claimers as processors then writes each chunk on one thread.

    A node whose operator sets `TRAILGREP_CHUNK_WRITE_THREADS` is given no share,
    and that holds for the word `auto` too: every claimer then takes by itself what
    a process on its own takes, which on a node with several claimers is more
    threads than processors."""
    processors = processors or usable_processors()
    most = most or _auto_threads()
    return max(1, min(most, processors // max(1, int(workers))))


def _claimer_main(settings: NodeSettings, stop: Any, results: Any,
                  speaks: bool = False, threads: int = 0,
                  monitor: Optional[writerwatch.Progress] = None,
                  slots: Any = None, number: int = 0) -> None:
    """Runs in a process of its own: one claimer. One claimer of a node `speaks`: it
    says on the standard error which files are left alone because of their names.
    `threads` is its share of the processors for writing a chunk (`writer_threads`),
    taken where the operator set none; 0 leaves it to the engine.

    The status the process leaves with tells the node whether to start another in
    its place (`_supervise`): `EXIT_AGAIN` when the claimer of a node that watches
    ended without being told to and was not refused by the job, 0 otherwise. The
    report is sent first in either case."""
    telemetry.attach_worker(slots, number)
    if threads and not os.environ.get(WRITER_THREADS_VARIABLE, "").strip():
        os.environ[WRITER_THREADS_VARIABLE] = str(int(threads))
    # The node tells it to stop. A signal that went to the whole process group (Ctrl-C
    # in a terminal, `systemctl stop`) must not end it in the middle of a request.
    for name in ("SIGINT", "SIGTERM"):
        try:
            signal.signal(getattr(signal, name), signal.SIG_IGN)
        except (AttributeError, ValueError, OSError):
            pass
    halt = _Halt(stop, os.getppid())

    def trouble(text: str) -> None:
        _to_stderr("worker process %d of this node %s" % (number + 1, text))

    try:
        report = Claimer(settings, halt, notice=_to_stderr if speaks else None,
                         monitor=monitor, trouble=trouble).run()
    except Exception as err:  # noqa: BLE001
        report = _new_report()
        text = "%s: %s" % (type(err).__name__, err)
        report["errors"].append(diagnostic(settings, text) if settings is not None else text)
        report["ok"] = False
        # What a claimer cannot be made with is told as a `ValueError`: the next one
        # would be told the same.
        report["refused"] = isinstance(err, ValueError)
    usage = resource.getrusage(resource.RUSAGE_SELF)
    report["cpu_seconds"] = round(usage.ru_utime + usage.ru_stime, 3)
    report["worker"] = number + 1
    # A node that watches is never done: a claimer of it that is back here was told to
    # stop (by the node, or because the node is gone), was refused, or ended on its
    # own. Only the last is to be started again.
    again = bool(settings is not None and not settings.once
                 and not report.get("refused") and not halt.is_set())
    if again:
        report["again"] = True
    if monitor:
        monitor.set("ready", 0)
    results.put(report)
    if again:
        sys.exit(EXIT_AGAIN)


def worker_restarts() -> int:
    """`TRAILGREP_INGEST_WORKER_RESTARTS`: how often a node starts a worker process
    again that ended on its own. Not a number: the default; outside 0 to 1000: the
    nearest end."""
    text = os.environ.get(RESTARTS_VARIABLE, "").strip()
    try:
        number = int(text) if text else DEFAULT_RESTARTS
    except ValueError:
        number = DEFAULT_RESTARTS
    return max(0, min(MOST_RESTARTS, number))


def _how_ended(code: Optional[int]) -> str:
    if code is not None and code < 0:
        try:
            return "signal %s" % (signal.Signals(-code).name,)
        except ValueError:
            return "signal %d" % (-code,)
    if code == EXIT_AGAIN:
        return "status %d, after a failure" % (code,)
    return "status %s" % (code,)


def _summed(reports: List[Dict[str, Any]], seconds: float, workers: int,
            restarted: int = 0) -> Dict[str, Any]:
    out = _new_report()
    out["cpu_seconds"] = 0.0
    for report in reports:
        for name in ("objects", "events", "raw_bytes", "failed", "bad_records", "rejected",
                     "changed", "parts", "busy_seconds", "cpu_seconds"):
            out[name] += report.get(name, 0)
        out["errors"].extend(report.get("errors") or [])
        # Every claimer lists the same source: the largest listing is the latest one.
        if report.get("files_seen", 0) >= out["files_seen"]:
            out["files_seen"] = report.get("files_seen", 0)
            out["files_matching"] = report.get("files_matching", 0)
    del out["errors"][:-20]
    out["busy_seconds"] = round(out["busy_seconds"], 3)
    out["cpu_seconds"] = round(out["cpu_seconds"], 3)
    out["seconds"] = round(seconds, 3)
    out["workers"] = workers
    # How often a worker process ended on its own and was started again. Such a worker
    # sends no report, or one that asks for another in its place (`again`), and the
    # one in its place sends the report that counts: a node whose workers were all
    # there at the end is ok, and says here that it was not so all the time. What a
    # worker that was replaced did and said is in the sums and the errors above.
    out["restarted"] = restarted
    last = [report for report in reports if not report.get("again")]
    out["ok"] = len(last) == workers and all(report.get("ok") for report in last)
    return out


def _run_here(settings: NodeSettings, stop: Any, engine: Any, watch: writerwatch.Watch,
              notice: Optional[Callable[[str], None]] = _to_stderr) -> Dict[str, Any]:
    """One claimer in a thread of this process. Ctrl-C tells it to stop, and it is
    waited for: it sends no further request and writes down how far it got."""
    started = time.monotonic()
    halt = threading.Event()
    ended = threading.Event()
    reports: List[Dict[str, Any]] = []

    def trouble(text: str) -> None:
        if notice is not None:
            notice("this node %s" % (text,))

    def work() -> None:
        try:
            reports.append(Claimer(settings, _Halt(halt, other=stop), engine=engine,
                                   notice=notice, monitor=watch.workers[0],
                                   trouble=trouble).run())
        finally:
            ended.set()

    thread = threading.Thread(target=work, name="trailgrep-ingest", daemon=True)
    thread.start()
    # Waited for with an event of its own and not with `Thread.join`. An interrupt that
    # arrives inside `join` makes some releases of Python (3.12 is one) take the thread
    # for ended while it still runs: the node then left at once, in the middle of a
    # request of its claimer, with a failure and without giving its lease back.
    try:
        while not ended.wait(0.5):
            pass
    except KeyboardInterrupt:
        watch.stopping = True
        halt.set()
        deadline = time.monotonic() + STOP_SECONDS
        while not ended.is_set() and time.monotonic() < deadline:
            try:
                ended.wait(0.5)
            except KeyboardInterrupt:
                break               # asked twice: do not wait
    usage = resource.getrusage(resource.RUSAGE_SELF)
    for report in reports:
        report["cpu_seconds"] = round(usage.ru_utime + usage.ru_stime, 3)
    return _summed(reports, time.monotonic() - started, 1)


def run_node(settings: NodeSettings, stop: Any = None, engine: Any = None,
             notice: Optional[Callable[[str], None]] = _to_stderr) -> Dict[str, Any]:
    """Run a node: `settings.workers` claimers. A watched job always supervises
    its child processes. A single one-shot claimer can run in this process.
    `stop` (anything with `is_set`) ends it early; so does Ctrl-C.
    Returns the sum of what the claimers did, with `seconds`, `cpu_seconds`,
    `workers`, `restarted`, `ok`, and `files_seen` and `files_matching`: the files of
    the source and those of them whose names the source type takes.

    A worker process that ends without being told to (killed, crashed, or a worker of
    a node that watches that ended with a failure) is started again,
    `worker_restarts()` times at most within `writerlimits.restart_window()` seconds
    and `RESTART_SECONDS` apart; the part it held is free when its lease runs out, as
    when a whole node is lost. A node that may start none for now goes on with the
    workers it has, is not ready, and starts the missing one when it may again; one
    that is still short at its end is not `ok` (`_supervise`).

    engine: a stand-in for tests; the node then has one claimer, in this process.
    notice: told once which files are left alone because of their names. A node with
    several processes says it on its standard error, whatever is given here."""
    settings.check()
    here = (settings.workers == 1 and settings.once) or engine is not None
    context = multiprocessing.get_context("spawn")
    watch = writerwatch.Watch(1 if here else settings.workers, writerlimits.stall_seconds(),
                              None if here else context)
    with telemetry.NodeMetrics("writer", watch.stats, watch.ready).serve():
        if here:
            return _run_here(settings, stop, engine, watch, notice)
        return _supervise(settings, stop, watch, context)


def _supervise(settings: NodeSettings, stop: Any, watch: writerwatch.Watch,
               context: Any, clock: Callable[[], float] = time.monotonic) -> Dict[str, Any]:
    """The worker processes of a node: starts them, starts one again that ended on
    its own, and ends them when the node is told to stop.

    Which worker is started again is read from the status it left with. 0: it is
    done, was told to stop, or was refused by the job (`_claimer_main`); another in
    its place would end the same way. Anything else: it was killed, crashed, or
    ended with a failure nobody sent it away with (`EXIT_AGAIN`). Such a worker is
    owed another in its place, `worker_restarts()` times at most within
    `writerlimits.restart_window()` seconds and `RESTART_SECONDS` apart. One that
    cannot be started now stays owed: it is started when an earlier start is long
    enough ago, for as long as another worker runs. A node none of whose workers runs,
    and that may start none now, ends.

    clock: a stand-in for tests."""
    started = clock()
    slots = telemetry.worker_slots(settings.workers)
    halt = writerwatch.StopFlag(context)
    results = context.Queue()

    def member(number: int) -> Any:
        watch.workers[number].reset()
        process = context.Process(target=_claimer_main,
                                  args=(settings, halt, results, number == 0,
                                        writer_threads(settings.workers), watch.workers[number],
                                        slots, number),
                                  name="trailgrep-ingest-%d" % (number,))
        process.start()
        return process

    crew: List[Any] = []
    reports: List[Dict[str, Any]] = []
    deadline: Optional[float] = None
    allowed = worker_restarts()
    window = writerlimits.restart_window()
    restarted = 0
    recent: List[float] = []        # when the starts were that still count
    again_at = 0.0
    short: List[int] = []           # the workers that are gone and may not be started
    left: Dict[int, float] = {}     # those that the job refused, and since when
    told: List[int] = []            # those of them the node has said so of

    def drain() -> None:
        while True:
            try:
                reports.append(results.get_nowait())
            except Exception:  # noqa: BLE001 - empty
                return

    def words(place: int) -> str:
        """What the worker that left a place with a report said last."""
        drain()
        for report in reversed(reports):
            if report.get("worker") == place + 1:
                said = report.get("errors") or []
                return ": %s" % (_one_line(said[-1]),) if said else ""
        return ""

    try:
        for number in range(settings.workers):
            crew.append(member(number))
        while True:
            # None is started again once the node is stopping.
            if deadline is None and stop is not None and stop.is_set():
                watch.stopping = True
                halt.set()
                deadline = clock() + STOP_SECONDS
            for place, process in enumerate(crew):
                progress = watch.workers[place]
                if process.exitcode is not None:
                    progress.set("alive", 0)
                elif deadline is None and progress.stale(writerwatch.shared_time()):
                    watch.stalls += 1
                    _to_stderr("worker process %d stopped making progress, "
                               "ending it for lease recovery" % (place + 1,))
                    process.kill()
                    progress.set("alive", 0)
                    process.join(0.1)
            finished = [process.exitcode for process in crew]
            now = clock()
            if window:
                recent = [at for at in recent if now - at < window]
            # The workers that are gone and should be there, and those of them that
            # may be started now. The others wait for an earlier start to be long
            # enough ago, which needs a window: without one they are not started.
            gone = [place for place, code in enumerate(finished)
                    if code not in (None, 0)] if deadline is None else []
            for place in gone:
                watch.workers[place].failed()
            may = (len(recent) if window else restarted) < allowed
            owed = gone if may else []
            if owed and now >= again_at:
                place = owed.pop(0)
                code = crew[place].exitcode
                restarted += 1
                recent.append(now)
                watch.restarts = restarted
                again_at = now + RESTART_SECONDS
                _to_stderr("worker process %d of this node ended on its own (%s%s); "
                           "another was started in its place (%d of at most %d times)%s"
                           % (place + 1, _how_ended(code),
                              words(place) if code == EXIT_AGAIN else "",
                              len(recent) if window else restarted, allowed,
                              "; the count covers the last %d seconds" % (window,)
                              if window else ""))
                crew[place] = member(place)
                finished[place] = None
                if place in short:
                    short.remove(place)
            for place in () if may else gone:
                # Said once for each worker: a node that is short says so when it
                # becomes so, and not only in the report at its end.
                if place not in short:
                    short.append(place)
                    code = crew[place].exitcode
                    _to_stderr(
                        "worker process %d of this node ended on its own (%s%s) and is "
                        "not started again%s: the node has started as many as it may "
                        "(%s=%d). It goes on with the workers it has and is not ready"
                        % (place + 1, _how_ended(code),
                           words(place) if code == EXIT_AGAIN else "",
                           " before one of the last %d seconds is over" % (window,)
                           if window and allowed else "", RESTARTS_VARIABLE, allowed))
            if deadline is None and not settings.once:
                # A worker of a node that watches that left with status 0 without
                # being told to: the job refused it. The node goes on with the others,
                # is not ready, and says why once it is clear that they do go on:
                # its report, which says it too, may be a long time away.
                for place, code in enumerate(finished):
                    if code == 0 and place not in told and None in finished \
                            and now - left.setdefault(place, now) >= RESTART_SECONDS:
                        told.append(place)
                        _to_stderr("worker process %d of this node ended on its own and "
                                   "is not started again%s. The node goes on with the "
                                   "workers it has, is not ready, and ends with status 1"
                                   % (place + 1, words(place)))
            if not owed and None not in finished:
                break
            try:
                reports.append(results.get(timeout=0.5))
            except Exception:  # noqa: BLE001 - nothing yet
                pass
            if deadline is not None and clock() > deadline:
                break
    except KeyboardInterrupt:
        watch.stopping = True
        halt.set()
        deadline = clock() + STOP_SECONDS
        while any(process.is_alive() for process in crew) and clock() < deadline:
            try:
                reports.append(results.get(timeout=0.5))
            except KeyboardInterrupt:
                break               # asked twice: do not wait for the objects
            except Exception:  # noqa: BLE001
                pass
    finally:
        drain()
        for process in crew:
            if process.is_alive():
                process.kill()      # it does not listen to SIGTERM (`_claimer_main`)
        for process in crew:
            process.join(5.0)
        drain()
        results.close()
        results.join_thread()
    return _summed(reports, clock() - started, settings.workers, restarted)


def job_status(settings: NodeSettings, engine: Any = None, source: Any = None,
               state: Any = None, clock: Callable[[], float] = time.time) -> Dict[str, Any]:
    """Where a job stands, read from the store it is kept in: nothing is taken or
    written. `objects` are those of the source now; `done`, `failed` and `partial`
    count them by what the state says, `left` is what a claimer would still read,
    `held` the parts someone works on right now and `holders` who. `retrying` are
    those of the failed ones that are read again: the store failed when they were
    read, or they have attempts left. They are among `left` as well; a failed file
    that is not among them was given up."""
    from ..objstore import open_store

    settings.check()
    claimer = Claimer(settings, threading.Event(), engine=engine, source=source, state=state,
                      clock=clock)
    if claimer.engine is None:
        claimer.engine = _open_engine(settings)
    if claimer.source is None:
        claimer.source = open_store(settings.source)
    if claimer.state_store is None:
        claimer.state_store, claimer.prefix = _state_store(settings, claimer.engine)
    try:
        # The parts are those the job was started with, whatever was asked for here.
        started = json.loads(read_current(claimer.state_store,
                                          claimer.prefix + "job.json").decode("utf-8"))
        claimer.epoch = str(started.get("epoch") or "")
        if 1 <= int(started.get("partitions") or 0) <= 4096:
            settings = replace(settings, partitions=int(started["partitions"]))
            claimer.settings = settings
    except (FileNotFoundError, ValueError, TypeError, AttributeError):
        pass
    parts, _ = claimer._parts()
    states = _states(sorted(info.key for info in
                            claimer.state_store.list(claimer.prefix + "parts/")),
                     claimer.prefix)
    out = {"job": settings.job, "partitions": int(settings.partitions), "objects": 0,
           "done": 0, "failed": 0, "retrying": 0, "partial": 0, "left": 0, "events": 0,
           "raw_bytes": 0, "held": 0, "holders": []}
    holders: Dict[str, int] = {}
    for number in sorted(parts):
        infos = parts[number]
        key = claimer._part(number)
        state_of = _PartState(claimer.state_store, key + _STATE, claimer.rule.id,
                              epoch=claimer.epoch)
        if key in states:
            state_of.load(states[key])
        out["objects"] += len(infos)
        out["left"] += len(state_of.pending(infos))
        for info in infos:
            seen = state_of.get(claimer.rule.id, info.key, info.etag)
            if seen is None:
                continue
            out["events"] += seen.events
            out["raw_bytes"] += seen.raw_bytes
            if seen.status == DONE:
                out["done"] += 1
            elif seen.status == FAILED:
                out["failed"] += 1
                if seen.attempts < MAX_ATTEMPTS:
                    out["retrying"] += 1
            else:
                out["partial"] += 1
        held = Lease(claimer.state_store, key, "status", seconds=settings.lease_seconds,
                     clock=clock).holder()
        if held is not None:
            out["held"] += 1
            name = str(held.get("owner") or "?")
            holders[name] = holders.get(name, 0) + 1
    out["holders"] = [{"owner": name, "parts": count} for name, count in sorted(holders.items())]
    return out


def forget_job(settings: NodeSettings, engine: Any = None, state: Any = None,
               clock: Callable[[], float] = time.time) -> Dict[str, Any]:
    """Forget what a job wrote down, so that the nodes started next read every object
    of the source again: the way to start over after the index was deleted, or when
    its events are to be ingested once more. The index's events are not touched.

    Every node of the job has to be stopped first. A part that is held (a node still
    runs, or was killed less than `lease_seconds` ago) is a ValueError, and nothing is
    removed. What a node that was held up writes after this is not read by the new
    job: `job.json` goes first, and the one the next node writes has another mark
    (`epoch`) than the state that node wrote down.

    The time of the forgetting stays in the folder of the job (`forgotten.json`) and
    goes into the `job.json` of the job that is started next. Its nodes ask the
    index about the files of a part before they read them, and without it they
    would take the events the index holds for ones whose progress was lost
    (`Claimer._not_in_index`): with it, only events ingested later count.

    Returns `{"job", "states"}`: the name and how many state objects were removed.
    """
    settings.check()
    claimer = Claimer(settings, threading.Event(), engine=engine, state=state, clock=clock)
    if claimer.state_store is None:
        if claimer.engine is None:
            claimer.engine = _open_engine(settings)
        claimer.state_store, claimer.prefix = _state_store(settings, claimer.engine)
    store, prefix = claimer.state_store, claimer.prefix
    listing = sorted(info.key for info in store.list(prefix + "parts/"))
    held = []
    for part in sorted(set(key.partition(_LEASE_PART)[0] for key in listing
                           if _LEASE_PART in key)):
        holder = Lease(store, part, "forget", seconds=settings.lease_seconds,
                       clock=clock).holder()
        if holder is not None:
            held.append(str(holder.get("owner") or "?"))
    if held:
        raise ValueError(
            "%d part%s of the ingest job %s %s held (by %s): stop every node of the job "
            "first; a node that was killed holds its parts for up to %d seconds more"
            % (len(held), "" if len(held) == 1 else "s", settings.job,
               "is" if len(held) == 1 else "are", ", ".join(sorted(set(held))[:5]),
               int(settings.lease_seconds + MARGIN_SECONDS)))
    # Before anything is removed: when the job was forgotten. The job that is started
    # next keeps it, and does not take the events the index holds by now for ones
    # whose progress was lost (`Claimer._not_in_index`).
    store.put(prefix + _FORGOTTEN, json.dumps({"at": clock()}).encode("utf-8"))
    if getattr(claimer.engine, "name", None) == "chunk" and claimer.engine.index_exists(
            claimer.rule.index):
        progress = IndexProgress.for_job(claimer.engine, claimer.rule.index,
                                         claimer._index_uid(), settings.job)
        if progress:
            progress.forget()
    store.delete(prefix + "job.json")
    removed = 0
    for key in listing:
        if _WITNESS in key[len(prefix):]:
            store.delete(key)
        elif key.endswith(_STATE):
            store.delete(key)
            removed += 1
    return {"job": settings.job, "states": removed}


def settings_dict(settings: NodeSettings) -> Dict[str, Any]:
    """Public job settings. Engine options and source rules may contain credentials."""
    report = asdict(settings)
    for key in ("source", "state", "engine_url"):
        if isinstance(report[key], str):
            report[key] = public_address(report[key])
    report.pop("options", None)
    report["rule"] = {key: report["rule"][key] for key in ("id", "index", "source_type")
                      if key in report["rule"]}
    return report
