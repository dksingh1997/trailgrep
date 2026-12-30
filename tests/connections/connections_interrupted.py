"""What the tests of an interrupted backfill share: a Trailgrep process over a data
folder, a chunk engine whose process is gone at one step of a publication, and the
question every such test ends with: what is stored, and how often.

It is a module of its own, and not part of a test file, because a process started by a
test (`multiprocessing`, with `spawn`) imports the function it runs by the name of its
module.
"""

import json
import multiprocessing
import os
import signal
import threading
import time

from connections_conftest import NOW, Clock
from trailgrep.api import Router
from trailgrep.api.routes import collect as collect_routes
from trailgrep.api.routes import connections as connection_routes
from trailgrep.api.testing import FakeApp, call
from trailgrep.connections import Clients, ConnectionsService, pieces
from trailgrep.engine.chunk.engine import ChunkEngine
from trailgrep.engine.contract import EngineError
from trailgrep.objstore import LocalStore

INDEX = "custom-json"
#: The steps of one publication at which a process can be gone.
#:
#:     before      nothing of the request is written
#:     stored      the segment is written, the positions to go on from are not saved
#:     saved       those positions are saved, the segment is not part of the index
#:     published   the segment is part of the index, the engine has not answered
#:
#: and one more, which is no step of the engine (`die_at_outcome`):
#:
#:     answered    the engine has answered, the outcome is not written down
ENGINE_STEPS = ("before", "stored", "saved", "published")
STEPS = ENGINE_STEPS + ("answered",)
#: What an engine answers that does not know what became of a segment
#: (`EngineError.unknown`), as steps of `Dying`: `unsure` when the segment is part of
#: the index all the same, `lost` when it is not.
UNKNOWN = ("unsure", "lost")
#: The exit code of a process that was ended on purpose.
GONE = 73
#: Set, in a process a test started, to its own process id: the one process its
#: workers may end (`Dying.gone`). The process that runs the tests never sets it.
MAY_END = "BACKFILL_TEST_MAY_END"
_PAGE = 1000                    # event numbers one search of `events_stored` asks for
_MOST = 10000                   # events one search returns at most


class Killed(BaseException):
    """The process is gone: nothing after this line runs. An exception that no handler
    of the product takes stands in for it where a test stays in one process."""


class Dying(object):
    """The chunk engine of a process that is gone at one step of one publication.

    root: the folder of the test. step: one of `ENGINE_STEPS`; one of `UNKNOWN`, where
    nothing is gone and the engine says that it does not know; `down`, where every
    request is refused; or None for an engine that works. at: which publication of
    new events of this process, from 1.
    how: what "gone" is. `raise`: see `Killed`. `exit`: this process ends, for real.
    `all`: the process that started this one is ended, then this one: a backfill and
    the worker that was publishing, together. `parent`: the process that started
    this one is ended and this one goes on: a worker that outlives its backfill.
    process_safe: what the engine says of itself, and so whether the workers of a
    backfill are processes or threads (`parallel.mode_for`).
    once: of all the processes that share the folder only the first to get there is
    gone; without it every worker process is, each at its own `at`.
    workers_only: nothing happens in the process this engine was made in, only in
    the copies its worker processes get.

    One request is written at a time, so that the publications of several threads
    have an order and `at` means the same in every run.

    While the file `silent` is in the folder, `resolve` answers that it cannot tell.
    """

    def __init__(self, root, step=None, at=1, how="raise", process_safe=False, once=True,
                 workers_only=False, copy=False):
        self.root, self.step, self.at, self.how = str(root), step, int(at), how
        self.process_safe, self.once = process_safe, once
        self.workers_only, self.copy = workers_only, copy
        self.count = 0
        # Made here and not when it is first asked for: two threads that asked at once
        # would each make one, and a request sent through one engine is not seen by a
        # checkpoint that was registered with the other.
        self.engine = ChunkEngine(os.path.join(self.root, "chunks"), scan_workers=0)
        self._one = threading.Lock()
        if copy:
            # A worker process: say that it is there, for `workers_left`.
            folder = os.path.join(self.root, "workers")
            os.makedirs(folder, exist_ok=True)
            open(os.path.join(folder, str(os.getpid())), "w").close()

    def __reduce__(self):
        # A copy in a worker process counts its own publications.
        return (Dying, (self.root, self.step, self.at, self.how, self.process_safe,
                        self.once, self.workers_only, True))

    def __getattr__(self, name):
        if name.startswith("__") or name == "engine":
            raise AttributeError(name)
        return getattr(self.engine, name)

    def resolve(self, name, pending):
        if os.path.exists(os.path.join(self.root, "silent")):
            return None
        return self.engine.resolve(name, pending)

    def hit(self):
        """True in the one process that the step is meant for."""
        if self.workers_only and not self.copy:
            return False
        if self.once:
            try:
                os.close(os.open(os.path.join(self.root, "gone"),
                                 os.O_CREAT | os.O_EXCL | os.O_WRONLY))
            except FileExistsError:
                return False            # another one was: this one goes on
        return True

    def gone(self):
        if not self.hit():
            return
        if self.how == "raise":
            raise Killed()
        if self.how in ("all", "parent"):
            backfill = multiprocessing.parent_process()
            if backfill is None or os.environ.get(MAY_END) != str(backfill.pid):
                raise AssertionError("only a process that a test started is ended")
            os.kill(backfill.pid, signal.SIGKILL)
            backfill.join(30)
            if self.how == "parent":
                return
        os._exit(GONE)

    def ingest(self, index, events, *args, **more):
        with self._one:
            return self._ingest(index, events, *args, **more)

    def _ingest(self, index, events, *args, **more):
        folder = self.engine._folder(index)
        write, publish = folder.write, folder._acknowledge
        mine = [False]

        def unknown(segment_id, size):
            # What `IndexFolder._acknowledge` raises when the receipt got no answer.
            error = EngineError("chunk engine: cannot confirm receipt %s: no answer"
                                % (segment_id,))
            error.unknown = True
            error.pending = {"kind": "receipt", "segment": segment_id, "size": size,
                             "written": time.time()}
            return error

        def written(segment_id, *given, **options):
            if "receipt" not in options:        # a merge, not a segment of new events
                return write(segment_id, *given, **options)
            if self.step == "down":
                raise EngineError("chunk engine: the store does not answer", status=503)
            self.count += 1
            mine[0] = self.count == self.at
            if mine[0] and self.step == "before":
                self.gone()
            save = options.get("before_receipt")

            def saved(*position):
                if mine[0] and self.step == "stored":
                    self.gone()
                if save is not None:
                    save(*position)
                if mine[0] and self.step == "saved":
                    self.gone()

            options["before_receipt"] = saved
            return write(segment_id, *given, **options)

        def published(segment_id, size, uid):
            if mine[0] and self.step == "lost" and self.hit():
                raise unknown(segment_id, size)
            publish(segment_id, size, uid)
            if mine[0] and self.step == "published":
                self.gone()
            if mine[0] and self.step == "unsure" and self.hit():
                raise unknown(segment_id, size)

        folder.write, folder._acknowledge = written, published
        try:
            return self.engine.ingest(index, events, *args, **more)
        finally:
            folder.write, folder._acknowledge = write, publish


class Site(object):
    """One Trailgrep process over the folder of a test: the app, its connections
    service and the routes. A second one over the same folder is the process that
    starts after the first is gone."""

    def __init__(self, root, engine=None, workers=None, split_kb=None, clock=None):
        self.root = root
        self.clock = clock or Clock(NOW)
        self.engine = engine if engine is not None else Dying(root)
        self.app = FakeApp(str(root / "data"), engine=self.engine, now=self.clock,
                           config={"public_url": "https://trailgrep.example.com"})
        if workers is not None:
            self.app.config["backfill_workers"] = workers
        if split_kb is not None:
            self.app.config["backfill_split_mb"] = split_kb / 1024.0
        clients = Clients(self.app.config, clock=self.clock, sleep=lambda seconds: None)
        # No rule packs: a connection is not made to wait for the thousand rule files
        # of the product to be read, which these tests have no use for.
        rules = root / "rules"
        rules.mkdir(parents=True, exist_ok=True)
        self.svc = ConnectionsService(self.app, clients=clients, rules_dir=str(rules))
        self.app.services["connections"] = self.svc
        self.router = Router()
        connection_routes.register(self.router)
        collect_routes.register(self.router)

    def api(self, method, url, body=None):
        return call(self.app, self.router, method, url, body)

    def connect(self, **more):
        """A connection that reads the JSON lines of the source folder, with a backfill
        that waits for the next tick. Returns the id of the backfill."""
        made = self.api("POST", "/v1/connections", dict({
            "source_type": "custom:json", "method": "s3", "name": "Audit", "prefix": "",
            "key_regex": r"\.log$", "backfill": True,
            "storage_account": {"type": "local", "path": str(self.root / "source")}}, **more))
        assert made.status == 201, made.json_body()
        return made.json_body()["backfill"]["id"]

    def tick(self):
        return self.svc.tick(self.clock.advance(10))

    def backfill(self, backfill_id):
        return self.api("GET", "/v1/backfills/%s" % backfill_id).json_body()

    def pick_up(self):
        """What a process does when it starts (`ConnectionsService.start`): a backfill
        an earlier process left half done waits again. Returns their ids."""
        left = [record.id for record in self.svc.store.list_all("backfills")
                if record.body.get("status") in ("scanning", "running")]
        for backfill_id in left:
            self.svc.store.patch("backfills", backfill_id, {"status": "pending"})
        return left

    def start_another(self):
        """What a person does after a backfill failed: start the next one. Returns
        its id."""
        connection = self.svc.store.list_all("connections")[0]
        made = self.api("POST", "/v1/backfills", {"connection_id": connection.id})
        assert made.status == 201, made.json_body()
        return made.json_body()["id"]

    def rows(self, rule_id):
        """The record of finished files of every object of the source, by key."""
        return {info.key: self.svc.file_state.get(rule_id, info.key, info.etag)
                for info in LocalStore(str(self.root / "source")).list("")}

    def close(self):
        for part in (self.svc.file_state, self.svc.state):
            closer = getattr(part, "close", None)
            if closer is not None:
                closer()


def write_source(root, files=2, per_file=5, name="part-%02d.log", pad=0, slim=False):
    """Files of JSON lines under `root/source`, numbered from 0 across the files.
    Returns the numbers. pad: this many more bytes in every line. slim: lines of a
    time and the number alone, so that a small file holds many events."""
    folder = root / "source"
    folder.mkdir(parents=True, exist_ok=True)
    number = 0
    for index in range(files):
        lines = []
        for _ in range(per_file):
            event = {"timestamp": "2026-12-20T11:%02d:%02dZ" % (number // 60 % 60, number % 60),
                     "n": number}
            if not slim:
                event.update(user="alice@example.com", note="x" * pad)
            lines.append(json.dumps(event, separators=(",", ":")))
            number += 1
        (folder / (name % index)).write_text("\n".join(lines) + "\n")
    return list(range(number))


def events_stored(root):
    """`(n, _id)` of every event the index holds, sorted: a number that is there twice
    was stored twice. Asked of an engine of its own, as a search would."""
    engine = ChunkEngine(str(root / "chunks"), scan_workers=0)
    if INDEX not in engine.list_indexes():
        return []
    total = engine.search([INDEX], {"size": 0, "track_total_hits": True,
                                    "query": {"match_all": {}}})["hits"]["total"]["value"]
    found, low = [], 0
    while len(found) < total:
        assert low < 1000 * _PAGE, "events without a number, or more than a test writes"
        page = engine.search([INDEX], {
            "size": _MOST, "track_total_hits": True,
            "query": {"range": {"n": {"gte": low, "lt": low + _PAGE}}}})["hits"]
        assert page["total"]["value"] == len(page["hits"]), "more copies than one search holds"
        found.extend((hit["_source"]["n"], hit["_source"]["_id"]) for hit in page["hits"])
        low += _PAGE
    return sorted(found)


def stored(root):
    """The number `n` of every event the index holds, sorted."""
    return [number for number, _id in events_stored(root)]


def is_outcome(record):
    """A row that says how the reading of an object or of a byte range went: not the
    mark an object gets while its ranges are read, and no position saved on the way."""
    return not pieces.unfinished(record) and record.pending is None


def die_at_outcome(site, number, gone):
    """End the process of `site` when it is about to write down its `number`-th
    outcome: the engine has answered, and the record of finished files does not have
    it yet. With 0 it never gets to write one: it waits, as a process does that is
    slower than its workers."""
    files = site.svc.file_state
    put = files.put
    seen = [0]

    def dying(record):
        if is_outcome(record):
            seen[0] += 1
            if not number:
                time.sleep(600)
            if seen[0] == number:
                gone()
        return put(record)

    files.put = dying


def die_at_checkpoint(site, number, gone):
    """End the process of `site` when it has written down the positions of its
    `number`-th request: they are saved, and whoever handed them over has no answer."""
    files = site.svc.file_state
    save = files.checkpoint
    seen = [0]

    def dying(records):
        save(records)
        seen[0] += 1
        if seen[0] == number:
            gone()

    files.checkpoint = dying


def run_and_die(root, options):
    """The body of a process that picks up or starts the backfill of the folder and
    is gone part-way: for real.

    options: `step`, `at`, `how`, `process_safe`, `once` and `workers_only` of
    `Dying`; `workers` and `split_kb` of `Site`; `outcome` and `checkpoint`: with a
    number, the process is gone at that outcome (`die_at_outcome`) or after that
    checkpoint (`die_at_checkpoint`)."""
    os.environ[MAY_END] = str(os.getpid())
    engine = Dying(root, options.get("step"), options.get("at", 1),
                   options.get("how", "exit"), options.get("process_safe", False),
                   options.get("once", True), options.get("workers_only", False))
    site = Site(root, engine, options.get("workers"), options.get("split_kb"))
    if options.get("outcome") is not None:
        die_at_outcome(site, options["outcome"], lambda: os._exit(GONE))
    if options.get("checkpoint") is not None:
        die_at_checkpoint(site, options["checkpoint"], lambda: os._exit(GONE))
    site.pick_up()
    site.tick()
    os._exit(0)     # it was not interrupted: the test sees that


def start_process(root, wait=120, **options):
    """Run `run_and_die` in a process of its own and return its exit code: `GONE`, or
    minus the number of the signal that ended it."""
    child = multiprocessing.get_context("spawn").Process(target=run_and_die,
                                                         args=(root, options))
    child.start()
    child.join(wait)
    if child.is_alive():
        child.terminate()
        child.join()
        raise AssertionError("the process that was to be gone is still there: %r" % (options,))
    return child.exitcode


def workers_left(root, within=30.0):
    """The worker processes of the folder's backfills that are still there, once
    `within` seconds have passed: none, when every worker ended with its backfill."""
    folder = root / "workers"
    until = time.monotonic() + within
    while True:
        alive = [pid for pid in (int(name) for name in os.listdir(str(folder)))
                 if _alive(pid)] if folder.is_dir() else []
        if not alive or time.monotonic() >= until:
            return alive
        time.sleep(0.05)


def _alive(pid):
    try:
        os.kill(pid, 0)
    except ProcessLookupError:
        return False
    except PermissionError:
        return True
    return True


__all__ = ["ENGINE_STEPS", "GONE", "INDEX", "STEPS", "UNKNOWN", "Dying", "Killed", "Site",
           "die_at_checkpoint", "die_at_outcome", "events_stored", "is_outcome",
           "run_and_die", "start_process", "stored", "workers_left", "write_source"]
