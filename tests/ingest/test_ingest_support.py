"""Helpers shared by the ingest tests: stub engines, a throwaway source, sample data.

There are no tests in this file. It is a module of its own (and not part of a test
file) because backfill worker processes must be able to import the stub engine.
"""

import gzip
import json
import os
import uuid

from trailgrep import sources
from trailgrep.objstore import LocalStore
from trailgrep.sources import SourceType


class RecordingEngine(object):
    """An engine stub that keeps what it is sent, in memory.

    fail_after: raise ConnectionError on every `ingest` call once this many events
        have been accepted. Set it back to None to "repair" the engine.
    """

    def __init__(self, fail_after=None, log=None):
        self.calls = []  # (index, [events]) per ingest call
        self.fail_after = fail_after
        self.log = log   # optional shared list, to check the order of calls

    def ingest(self, index, events):
        events = list(events)
        if self.fail_after is not None and self.count() + len(events) > self.fail_after:
            raise ConnectionError("engine is down")
        self.calls.append((index, events))
        if self.log is not None:
            self.log.extend(("ingest", event["_id"]) for event in events)
        return {"ingested": len(events), "rejected": 0}

    def events(self, index=None):
        return [event for name, batch in self.calls if index in (None, name) for event in batch]

    def count(self):
        return sum(len(batch) for _, batch in self.calls)


class FileEngine(object):
    """An engine stub that writes each batch to a folder, so it works across processes."""

    def __init__(self, folder):
        self.folder = str(folder)

    def ingest(self, index, events):
        events = list(events)
        name = "%s.%d.%s.json" % (index, os.getpid(), uuid.uuid4().hex)
        with open(os.path.join(self.folder, name), "w") as handle:
            json.dump(events, handle)
        return {"ingested": len(events), "rejected": 0}

    def batches(self):
        """Return `(index, pid, [events])` for every batch written."""
        out = []
        for name in sorted(os.listdir(self.folder)):
            index, pid, _ = name.split(".", 2)
            with open(os.path.join(self.folder, name)) as handle:
                out.append((index, int(pid), json.load(handle)))
        return out

    def events(self):
        return [event for _, _, batch in self.batches() for event in batch]


class CrashingEngine(object):
    """An engine stub whose `ingest` kills the process it runs in. Only for workers."""

    def ingest(self, index, events):
        os._exit(13)


class FileHook(object):
    """A picklable `on_event` hook: appends each event id to a file per process."""

    def __init__(self, folder):
        self.folder = str(folder)

    def __call__(self, event):
        with open(os.path.join(self.folder, "hook.%d.txt" % os.getpid()), "a") as handle:
            handle.write(event["_id"] + "\n")

    def seen(self):
        ids = []
        for name in os.listdir(self.folder):
            with open(os.path.join(self.folder, name)) as handle:
                ids.extend(handle.read().split())
        return ids


class PoisonedFileEngine(FileEngine):
    """A FileEngine that refuses every request holding an event of one object."""

    def __init__(self, folder, poison):
        FileEngine.__init__(self, folder)
        self.poison = poison

    def ingest(self, index, events):
        events = list(events)
        if self.poison and any(self.poison in event["_file"] for event in events):
            raise ConnectionError("engine is down")
        return FileEngine.ingest(self, index, events)


class DyingFileEngine(FileEngine):
    """A FileEngine that kills its process right after accepting its n-th request."""

    def __init__(self, folder, die_after):
        FileEngine.__init__(self, folder)
        self.die_after = die_after
        self.requests = 0

    def ingest(self, index, events):
        reply = FileEngine.ingest(self, index, events)
        self.requests += 1
        if self.requests == self.die_after:
            os._exit(13)
        return reply


class KillSwitch(object):
    """An `on_event` hook that kills its process when it sees one `sequence` number."""

    def __init__(self, sequence):
        self.sequence = sequence

    def __call__(self, event):
        if event.get("sequence") == self.sequence:
            os._exit(13)


def run_once_in_child(root, engine, state_path, rule, on_event, batch_events):
    """Body of a child process that runs `run_once` and may be killed part-way."""
    from trailgrep.ingest.runner import IngestRunner, SqliteFileState

    state = SqliteFileState(state_path)
    IngestRunner(LocalStore(root), engine, [rule], state, on_event=on_event,
                 batch_events=batch_events).run_once()
    state.close()


def use_source(monkeypatch, **fields):
    """Register a throwaway source type for the length of one test."""
    values = dict(id="test:ingest", title="Test source", category="custom", connection=("s3",))
    values.update(fields)
    source = SourceType(**values)
    monkeypatch.setitem(sources._REGISTRY, source.id, source)
    return source


class StubSource(object):
    """A source object that is not a SourceType: it also has the newer optional fields."""

    def __init__(self, **fields):
        values = dict(id="test:stub", title="Stub source", category="custom", connection=("s3",),
                      default_format="jsonl", default_compression="auto", key_regex=None,
                      timestamp_paths=(), normalize=None, setup="", samples=(),
                      parse_line=None, unwrap=())
        values.update(fields)
        self.__dict__.update(values)


def use_stub_source(monkeypatch, **fields):
    """Register a StubSource for the length of one test."""
    source = StubSource(**fields)
    monkeypatch.setitem(sources._REGISTRY, source.id, source)
    return source


def sample_event(number, when="2026-12-20T10:00:%02dZ"):
    """A small CloudTrail-shaped record. Synthetic; no real accounts or addresses."""
    return {
        "eventVersion": "1.09",
        "eventTime": when % (number % 60) if "%" in when else when,
        "eventSource": "iam.amazonaws.com",
        "eventName": "CreateAccessKey" if number % 2 else "GetUser",
        "awsRegion": "us-east-1",
        "sourceIPAddress": "198.51.100.%d" % (number % 250 + 1),
        "userIdentity": {"type": "IAMUser", "userName": "user-%d" % number,
                         "accountId": "111122223333"},
        "requestParameters": None,
        "readOnly": number % 2 == 0,
        "sequence": number,
    }


def jsonl(records):
    """Encode records as newline-delimited JSON bytes."""
    return b"".join(json.dumps(record).encode("utf-8") + b"\n" for record in records)


def cloudtrail_file(records):
    """Encode records the way CloudTrail delivers them: gzipped `{"Records": [...]}`."""
    return gzip.compress(json.dumps({"Records": records}).encode("utf-8"))


def put_object(root, key, data):
    """Write one object into a local store and return its ObjectInfo."""
    store = LocalStore(str(root))
    store.put(key, data)
    return next(info for info in store.list(key) if info.key == key)


def upper_message(event):
    """A Python transform step used by name (`test_ingest_support:upper_message`)."""
    event["message"] = str(event.get("message", "")).upper()
    return event


class DiesResolvingEngine(FileEngine):
    """Store a batch, return an uncertain outcome, and die during resolution."""

    def ingest(self, index, events):
        from trailgrep.engine import EngineError

        reply = super().ingest(index, events)
        error = EngineError("waiting for confirmation")
        error.unknown = True
        error.pending = {"kind": "test", "index": index, "accepted": reply["ingested"]}
        raise error

    def resolve(self, index, pending):
        import multiprocessing

        if multiprocessing.current_process().name != "MainProcess":
            os._exit(14)
        return True
