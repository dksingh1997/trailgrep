"""Shared helpers for the sysindex tests: an engine that can be switched off, and a clock."""

from trailgrep.engine import EngineError
from trailgrep.engine.fake import FakeEngine

T0 = 1798106700.0  # 2026-12-24T10:05:00Z


class FlakyEngine(FakeEngine):
    """A FakeEngine that refuses every write while `down` is true."""

    def __init__(self):
        FakeEngine.__init__(self)
        self.down = False
        self.ingest_calls = 0
        self.batches = []
        self.created = {}

    def ingest(self, name, events, commit="auto", retries=60):
        events = list(events)
        self.ingest_calls += 1
        if self.down:
            raise EngineError("cannot reach the engine at http://127.0.0.1:7280: refused")
        self.batches.append((name, len(events)))
        return FakeEngine.ingest(self, name, events, commit)

    def create_index(self, name, commit_timeout_secs=10, retention_days=None, exist_ok=True):
        if self.down:
            raise EngineError("cannot reach the engine at http://127.0.0.1:7280: refused")
        self.created.setdefault(name, retention_days)
        return FakeEngine.create_index(self, name, commit_timeout_secs, retention_days, exist_ok)


class Clock(object):
    def __init__(self, start=T0):
        self.time = float(start)

    def __call__(self):
        return self.time

    def advance(self, seconds):
        self.time += seconds
        return self.time


def usage(n, **extra):
    event = {"metric": "bytes_ingested", "amount": 1000 + n, "index": "main",
             "source_type": "aws:cloudtrail"}
    event.update(extra)
    return event
