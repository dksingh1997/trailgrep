"""The engine check's events and bytes are the engine's, or the answer says that they
are not.

An engine that describes its indexes and has no `verify_index` (the Quickwit provider)
is asked about the first `MAX_INDEXES_DESCRIBED` indexes, one call each. The sums over
those were shown as the engine's: "Reachable, 201 indexes, 2,000 events" for an engine
that holds 2,010. So were the sums that left out an index which could not be described.
Sums over a part are now a floor and are marked: `partial` is true, `indexes_counted`
says how many indexes they cover, and the summary reads "at least".
"""

from trailgrep.api.testing import FakeApp
from trailgrep.health import HealthService, checks

NOW = 1797854400.0


class DescribingEngine(object):
    """The part of the engine contract the check uses, as the Quickwit provider has it:
    `health`, `list_indexes` and `describe`, and no `verify_index`."""

    name = "quickwit"

    def __init__(self, count, events_each=10, bytes_each=1000, broken=()):
        self.names = ["idx-%04d" % number for number in range(count)]
        self.events_each, self.bytes_each, self.broken = events_each, bytes_each, set(broken)
        self.described = []

    def health(self):
        return True

    def list_indexes(self):
        return list(self.names) + ["audit"]         # one of the product's own

    def describe(self, name):
        self.described.append(name)
        if name in self.broken:
            raise RuntimeError("index metadata cannot be read")
        return {"num_published_docs": self.events_each,
                "size_published_splits": self.bytes_each}


def check(engine):
    return checks.check_engine(FakeApp(engine=engine, now=lambda: NOW), NOW)


def test_exactly_the_cap_is_summed_whole():
    found = check(DescribingEngine(checks.MAX_INDEXES_DESCRIBED))
    assert found["indexes"] == 200 and found["events"] == 2000 and found["size_bytes"] == 200000
    assert found["partial"] is False and found["indexes_counted"] == 200
    assert found["summary"] == "Reachable, 200 indexes, 2,000 events, 200.0 kB"


def test_one_index_above_the_cap_makes_the_sums_a_floor_that_says_so():
    engine = DescribingEngine(checks.MAX_INDEXES_DESCRIBED + 1)
    found = check(engine)
    assert found["indexes"] == 201 and len(engine.described) == 200     # the work is capped
    assert (found["events"], found["size_bytes"]) == (2000, 200000)
    assert found["partial"] is True and found["indexes_counted"] == 200
    assert found["summary"] == ("Reachable, 201 indexes, at least 2,000 events, 200.0 kB "
                                "(counted in 200 of them)")
    assert len(found["per_index"]) == 200 and found["level"] == "ok"


def test_an_index_that_cannot_be_described_makes_the_sums_a_floor_too():
    found = check(DescribingEngine(3, broken=("idx-0001",)))
    assert (found["events"], found["size_bytes"]) == (20, 2000)
    assert found["partial"] is True and found["indexes_counted"] == 2
    assert "at least 20 events" in found["summary"] and "counted in 2 of them" in found["summary"]
    assert found["per_index"][1] == {"name": "idx-0001", "events": None, "size_bytes": None}


def test_no_index_and_no_figure_at_all_are_not_partial():
    empty = check(DescribingEngine(0))
    assert empty["indexes"] == 0 and empty["events"] is None and empty["partial"] is False
    assert empty["indexes_counted"] is None and empty["summary"] == "Reachable, 0 indexes"
    unknown = check(DescribingEngine(2, broken=("idx-0000", "idx-0001")))
    assert unknown["events"] is None and unknown["size_bytes"] is None
    assert unknown["partial"] is False and unknown["summary"] == "Reachable, 2 indexes"


def test_an_engine_that_verifies_sums_every_index_and_lists_the_first():
    class Verifying(DescribingEngine):
        name = "chunk"

        def verify_index(self, name):
            return {"segments": 1, "chunks": 1, "bytes": self.bytes_each,
                    "events": self.events_each, "unresolved": 0}
    found = check(Verifying(checks.MAX_INDEXES_DESCRIBED + 5))
    assert found["indexes"] == 205 and found["events"] == 2050 and found["size_bytes"] == 205000
    assert found["partial"] is False and found["indexes_counted"] == 205
    assert len(found["per_index"]) == 200
    assert found["summary"] == "Reachable, 205 indexes, 2,050 events, 205.0 kB"


def test_the_health_route_answer_carries_the_mark():
    """The other entry point: the service that `GET /v1/health/engine` asks."""
    app = FakeApp(engine=DescribingEngine(checks.MAX_INDEXES_DESCRIBED + 1), now=lambda: NOW)
    part = HealthService(app).check("engine")
    assert part["partial"] is True and part["indexes_counted"] == 200
    assert part["summary"].startswith("Reachable, 201 indexes, at least 2,000 events")
