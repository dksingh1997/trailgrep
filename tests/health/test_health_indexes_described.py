"""The engine check says how many indexes it lists, and how many is a setting.

`per_index` held a row for the first 200 indexes and nothing said so: with the built-in
engine the answer read `"indexes": 205` beside 200 rows, and a reader of the rows took
them for every index. An engine that describes nothing had a row for every index,
however many. The 200 was a constant: a deployment with more indexes on Quickwit could
not have its sums made whole.

Now the first so many indexes by name have a row with any engine, `indexes_listed` says
how many rows there are, and the number is `TRAILGREP_HEALTH_INDEXES_DESCRIBED`.
"""

import pytest
from test_health_engine_totals import NOW, DescribingEngine, check

from trailgrep.api.testing import FakeApp
from trailgrep.health import HealthService, checks

CAP = checks.DEFAULT_INDEXES_DESCRIBED


class Verifying(DescribingEngine):
    """As the built-in engine: every index is verified, and summed."""

    name = "chunk"
    unresolved = 0

    def verify_index(self, name):
        return {"segments": 1, "chunks": 1, "bytes": self.bytes_each,
                "events": self.events_each, "unresolved": self.unresolved}


class Bare(object):
    """An engine that answers and lists, and describes nothing."""

    def __init__(self, count):
        self.names = ["idx-%04d" % number for number in range(count)]

    def health(self):
        return True

    def list_indexes(self):
        return list(self.names)


@pytest.mark.parametrize("engine", [Verifying(CAP + 5), DescribingEngine(CAP + 5),
                                    Bare(CAP + 5)],
                         ids=["an engine that verifies", "an engine that describes",
                              "an engine that does neither"])
def test_the_answer_says_how_many_of_the_indexes_have_a_row(engine):
    found = check(engine)
    assert found["level"] == "ok" and found["indexes"] == CAP + 5
    assert [row["name"] for row in found["per_index"]] == engine.names[:CAP]
    assert found["indexes_listed"] == CAP


@pytest.mark.parametrize("engine", [Verifying(CAP), DescribingEngine(CAP), Bare(CAP),
                                    Verifying(0), DescribingEngine(3), Bare(1)],
                         ids=["verifies, 200", "describes, 200", "neither, 200",
                              "verifies, none", "describes, 3", "neither, 1"])
def test_up_to_the_cap_every_index_has_a_row_and_the_answer_says_that_too(engine):
    found = check(engine)
    assert found["indexes_listed"] == found["indexes"] == len(found["per_index"])
    assert found["indexes"] == len(engine.names)


def test_a_cut_in_the_rows_does_not_make_whole_sums_a_floor():
    found = check(Verifying(CAP + 5))
    assert (found["events"], found["size_bytes"]) == (10 * (CAP + 5), 1000 * (CAP + 5))
    assert found["partial"] is False and found["indexes_counted"] == CAP + 5
    assert found["indexes_listed"] == CAP


def test_an_answer_that_cannot_be_verified_says_how_many_rows_it_has_as_well():
    engine = Verifying(CAP + 5)
    engine.unresolved = 1
    found = check(engine)
    assert found["level"] == "fail" and found["indexes"] == CAP + 5
    assert len(found["per_index"]) == found["indexes_listed"] == CAP


def test_the_route_answer_carries_the_number_of_rows():
    app = FakeApp(engine=Verifying(CAP + 1), now=lambda: NOW)
    part = HealthService(app).check("engine")
    assert (part["indexes"], part["indexes_listed"], len(part["per_index"])) == (
        CAP + 1, CAP, CAP)


# ---------------------------------------------------------------------- the setting


@pytest.mark.parametrize("text, expected", [
    (None, 200), ("", 200), ("   ", 200),             # not set
    ("350", 350), (" 350 ", 350), ("1", 1), ("10000", 10000),
    ("0", 1), ("-5", 1),                                # below the range: the least
    ("10001", 10000), ("999999999999", 10000),          # above it: the most
    ("many", 200), ("1.5", 200), ("nan", 200), ("2e3", 200), ("0x10", 200),
])
def test_the_number_is_read_from_the_environment_within_its_range(monkeypatch, text,
                                                                   expected):
    if text is None:
        monkeypatch.delenv(checks.INDEXES_DESCRIBED_VARIABLE, raising=False)
    else:
        monkeypatch.setenv(checks.INDEXES_DESCRIBED_VARIABLE, text)
    assert checks._indexes_described() == expected


def test_the_variable_has_the_name_the_documentation_gives():
    assert checks.INDEXES_DESCRIBED_VARIABLE == "TRAILGREP_HEALTH_INDEXES_DESCRIBED"
    assert (checks.INDEXES_DESCRIBED_LEAST, checks.DEFAULT_INDEXES_DESCRIBED,
            checks.INDEXES_DESCRIBED_MOST) == (1, 200, 10000)


def test_a_smaller_number_asks_about_fewer_indexes_and_says_so(monkeypatch):
    monkeypatch.setattr(checks, "MAX_INDEXES_DESCRIBED", 3)
    engine = DescribingEngine(5)
    found = check(engine)
    assert engine.described == engine.names[:3]
    assert found["indexes"] == 5 and found["indexes_listed"] == 3
    assert found["partial"] is True and found["indexes_counted"] == 3
    assert found["summary"] == ("Reachable, 5 indexes, at least 30 events, 3.0 kB "
                                "(counted in 3 of them)")


def test_a_larger_number_makes_the_sums_of_a_large_engine_whole(monkeypatch):
    monkeypatch.setattr(checks, "MAX_INDEXES_DESCRIBED", CAP + 50)
    engine = DescribingEngine(CAP + 50)
    found = check(engine)
    assert len(engine.described) == CAP + 50
    assert found["indexes"] == found["indexes_listed"] == found["indexes_counted"] == CAP + 50
    assert found["partial"] is False
    assert found["summary"] == "Reachable, 250 indexes, 2,500 events, 250.0 kB"
