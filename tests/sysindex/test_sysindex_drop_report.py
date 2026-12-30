"""A loss of system-index events is never silent, also when its report could not be
written at once.

The report of a loss is one audit event (`sysindex.drop`). Its id came from a number
that went up only after the report was written, and the report was made anew at every
tick with the counts of that moment. When the engine stored the first report and
could not say so, the next one, with more losses, had the same id: the writer took it
for a repeat of the stored one, and all the losses were marked as reported.
"""

import pytest

from trailgrep.engine import EngineError
from trailgrep.store import Store
from trailgrep.sysindex.service import SysIndexService

from sysindex_testlib import Clock, FlakyEngine, usage


class Reports(FlakyEngine):
    """Writes to `usage` fail. The first `unsure` writes to `audit` end with "I cannot
    tell whether this is stored" (stored when `stores`), the next `failing` ones fail
    outright; `resolve` answers from `verdicts`, the last one from then on."""

    def __init__(self, verdicts=(None,), unsure=1, stores=True, failing=0, refuse=0):
        FlakyEngine.__init__(self)
        self.verdicts = list(verdicts)
        self.unsure_left = unsure
        self.stores = stores
        self.failing = failing
        self.refuse = refuse
        self.usage_down = True

    def ingest(self, name, events, commit="auto", retries=60):
        events = list(events)
        if name == "usage":
            if self.usage_down:
                self.ingest_calls += 1
                raise EngineError("cannot reach the engine: refused")
            if self.refuse:
                refused, self.refuse = self.refuse, 0
                FlakyEngine.ingest(self, name, events[refused:], commit, retries)
                return {"ingested": len(events) - refused, "rejected": refused}
        if name == "audit" and self.failing:
            self.failing -= 1
            self.ingest_calls += 1
            raise EngineError("cannot reach the engine: refused")
        if name == "audit" and self.unsure_left:
            self.unsure_left -= 1
            if self.stores:
                FlakyEngine.ingest(self, name, events, commit, retries)
            else:
                self.ingest_calls += 1
            err = EngineError("the index could not be looked at after the write", status=503)
            err.unknown = True
            err.pending = {"kind": "index", "segments": ["s1"], "accepted": len(events),
                           "rejected": 0}
            raise err
        return FlakyEngine.ingest(self, name, events, commit, retries)

    def resolve(self, name, pending):
        return self.verdicts.pop(0) if len(self.verdicts) > 1 else self.verdicts[0]


def _reports(engine):
    return [event for event in engine.events("audit") if event["action"] == "sysindex.drop"]


def _reported(engine, what="dropped"):
    return sum(event["detail"].get(what, 0) for event in _reports(engine))


@pytest.fixture
def clock():
    return Clock()


@pytest.fixture
def store(clock):
    with Store(":memory:", secret_key="test-secret-key-not-real-000002", clock=clock) as made:
        yield made


def _service(store, engine, clock):
    service = SysIndexService(store, engine, now=clock, max_events=2, flush_events=100)
    service.start()
    return service


def test_drops_after_an_unsettled_loss_report_are_reported_too(store, clock):
    engine = Reports([None, True])
    service = _service(store, engine, clock)
    for n in range(5):
        service.write_usage(usage(n))                # 3 dropped, 2 wait
    # The report of the 3 is stored; the engine cannot say so yet.
    assert service.tick(clock.advance(5))["loss_reports"] == 0
    assert service.stats()["indexes"]["usage"]["unreported_dropped"] == 3
    for n in range(5, 9):
        service.write_usage(usage(n))                # 4 more dropped
    assert service.stats()["dropped"] == 7
    # Now the engine says that the first report is stored.
    for _ in range(3):
        service.tick(clock.advance(5))
    stats = service.stats()
    assert _reported(engine) == stats["dropped"] == 7, (
        "%d usage events were dropped; the _audit index reports %d of them in %d "
        "sysindex.drop event(s)" % (stats["dropped"], _reported(engine), len(_reports(engine))))
    assert stats["indexes"]["usage"]["unreported_dropped"] == 0
    assert [event["detail"]["dropped"] for event in _reports(engine)] == [3, 4]
    assert len({event["_id"] for event in _reports(engine)}) == 2


def test_a_report_the_engine_did_not_store_is_sent_again_as_it_was(store, clock):
    engine = Reports([None, False], stores=False)
    service = _service(store, engine, clock)
    for n in range(5):
        service.write_usage(usage(n))
    assert service.tick(clock.advance(5))["loss_reports"] == 0
    for n in range(5, 9):
        service.write_usage(usage(n))
    assert service.tick(clock.advance(5))["loss_reports"] == 2
    assert [event["detail"]["dropped"] for event in _reports(engine)] == [3, 4]
    assert service.stats()["indexes"]["usage"]["unreported_dropped"] == 0


def test_a_report_that_failed_outright_does_not_swallow_later_losses(store, clock):
    engine = Reports(unsure=0, failing=2)
    service = _service(store, engine, clock)
    dropped = 0
    for round_ in range(4):
        for n in range(round_ * 5, round_ * 5 + 5):
            service.write_usage(usage(n))
        dropped = service.stats()["dropped"]
        service.tick(clock.advance(5))
    assert dropped == 18 and _reported(engine) == 18
    assert service.stats()["indexes"]["usage"]["unreported_dropped"] == 0
    ids = [event["_id"] for event in _reports(engine)]
    assert len(ids) == len(set(ids)), "every report has an id of its own"


def test_events_the_engine_refused_meanwhile_are_reported_too(store, clock):
    engine = Reports([None, True])
    service = _service(store, engine, clock)
    for n in range(5):
        service.write_usage(usage(n))                # 3 dropped
    assert service.tick(clock.advance(5))["loss_reports"] == 0
    engine.usage_down, engine.refuse = False, 1      # usage works again and refuses one
    for _ in range(3):
        service.tick(clock.advance(5))
    assert (_reported(engine), _reported(engine, "rejected")) == (3, 1)
    stats = service.stats()["indexes"]["usage"]
    assert (stats["unreported_dropped"], stats["unreported_rejected"]) == (0, 0)


def test_nothing_is_reported_twice_when_the_ticks_go_on(store, clock):
    engine = Reports([None, None, True])
    service = _service(store, engine, clock)
    for n in range(5):
        service.write_usage(usage(n))
    for _ in range(8):
        service.tick(clock.advance(70))
    assert _reported(engine) == 3 and len(_reports(engine)) == 1
    assert service.tick(clock.advance(5))["loss_reports"] == 0


def test_losses_of_two_indexes_are_reported_apart(store, clock):
    engine = Reports([None, True])

    def ingest(name, events, commit="auto", retries=60, real=engine.ingest):
        if name == "detections":
            raise EngineError("cannot reach the engine: refused")
        return real(name, events, commit, retries)

    engine.ingest = ingest
    service = _service(store, engine, clock)
    for n in range(5):
        service.write_usage(usage(n))
        service.write_detection({"detection_id": "det-%d" % n, "rule_id": "rule-1",
                                 "title": "test detection %d" % n})
    for _ in range(4):
        service.tick(clock.advance(5))
    by_index = {}
    for event in _reports(engine):
        by_index.setdefault(event["target"]["id"], []).append(event["detail"]["dropped"])
    assert by_index == {"_usage": [3], "_detections": [3]}
