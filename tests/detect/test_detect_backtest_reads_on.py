"""A backtest reads a window past one read to its end with the service's own search.

A rule that is run through the engine at every evaluation time (its query holds a
subquery) reads a window on that holds more matching events than one read returns, when
the search of the backtest takes the place to read on from (`after`). The detection
service's own search took none. It is the search of the check that a refresh of a
threat-intelligence feed starts: such a window was evaluated on its newest events and
the check said `partial`, although every event could be read.

A search that says nothing about further events (no `meta["more"]`) was taken to have
none, whatever it returned: a window that held more events than one read returned was
reported whole, with the events past the first read missing. It is now read on until a
read returns nothing or, where it cannot be read on, asked for one event more than a
read that came back full.

A window that holds more events than the live rule reads of one window still says so.
"""

import os
import sys
import time

import pytest

sys.path.insert(0, os.path.dirname(__file__))

from detect_fixtures import T0, arn, engine_with, key_event, read_event  # noqa: E402
from test_detect_routes import Env  # noqa: E402

from trailgrep.detect import backtest  # noqa: E402
from trailgrep.detect import evaluator as evaluator_module  # noqa: E402
from trailgrep.detect.rules import validate_rule  # noqa: E402
from trailgrep.query import execute  # noqa: E402

READ = 4                    # the most events one search returns, in these tests
LIMIT = 8                   # the most events of one window that are read
END = T0 + 600              # the evaluation time whose window holds the reads
RULE = "test.read-by-key-maker"
LISTED = "test.read-from-a-listed-address"
ADDRESS = "203.0.113.9"
UNREAD = "could not read every matching event"
MAKERS = ("let makers = {{ _type=aws:cloudtrail eventName=CreateAccessKey "
          "| stats count() by userIdentity.arn | fields userIdentity.arn }};\n")
READS = "_type=aws:cloudtrail eventName=GetObject userIdentity.arn in $makers"

SIZES = [pytest.param(0, id="no event"),
         pytest.param(1, id="one event"),
         pytest.param(READ - 1, id="less than one read"),
         pytest.param(READ, id="exactly one read"),
         pytest.param(READ + 1, id="one read and one event"),
         pytest.param(2 * READ - 1, id="one less than the limit"),
         pytest.param(LIMIT, id="exactly the limit"),
         pytest.param(LIMIT + 1, id="one over the limit"),
         pytest.param(LIMIT + 3, id="three over the limit")]


def rule_doc(**changes):
    """Reads by a principal that made a key: run through the engine at every evaluation
    time, and its result is the matching events themselves."""
    found = {"id": RULE, "name": "Reads by a principal that made a key", "severity": "low",
             "status": "active", "window": "10m", "every": "5m", "dedup": "1h",
             "group_by": ["userIdentity.arn"], "query": MAKERS + READS}
    found.update(changes)
    return found


def reads(count, ip="198.51.100.4"):
    """Alice and bob made a key. Then bob read one object and, after him, alice the
    others: `count` reads in the window that ends at `END`, bob's the oldest of them."""
    events = [key_event(30, actor="alice", _id="k1"), key_event(31, actor="bob", _id="k2")]
    if count:
        events.append(read_event(310, actor="bob", key="b", _id="rb", sourceIPAddress=ip))
    events += [read_event(400 + n, actor="alice", key="a%d" % n, _id="ra%d" % n,
                          sourceIPAddress=ip) for n in range(count - 1)]
    return events


def expected(count, read=None):
    """The reads of each of the two, of `count` in all: every one or, with `read`, the
    newest `read` of them."""
    alice, bob = max(count - 1, 0), min(count, 1)
    if read is not None and read < count:
        alice, bob = min(alice, read), 0                 # bob's is the last to be read
    found = {arn("alice"): alice, arn("bob"): bob}
    return dict((who, number) for who, number in found.items() if number)


def counts(report):
    return dict((d["group"]["userIdentity.arn"], d["count"]) for d in report["detections"])


class Searches(object):
    """The service's own search, returning at most `READ` events for one search, as a
    server does that limits what one query returns. Without `says` its results carry no
    word on whether events remain and no count of the matching ones."""

    def __init__(self, service, says=True):
        self.calls = []
        self._says = says
        self._real = service._system_run
        service._system_run = self

    def __call__(self, query, engine, start, end, limit, **options):
        result = self._real(query, engine, start, end, min(limit, READ), **options)
        if not self._says:
            result.meta.pop("more", None)
            result.meta.pop("matched", None)
        self.calls.append({"on": options.get("after") is not None,
                           "events": 0 if result.is_table else len(result.records())})
        return result

    @property
    def returned(self):
        return sum(call["events"] for call in self.calls)


@pytest.fixture
def env(tmp_path, monkeypatch):
    monkeypatch.setattr(evaluator_module, "MAX_RULE_SCAN", LIMIT)
    env = Env(tmp_path)
    env.ok("POST", "/v1/rules", rule_doc(sinks=[]), status=201)
    env.rule, _ = env.service.rulebook.get(RULE)
    env.app.engine.create_index("main")
    return env


def check(report, searches, count):
    """What a backtest says of a window of `count` events, read `READ` at a time."""
    over = count > LIMIT
    assert report["mode"] == "query" and report["evaluations"] == 2
    assert counts(report) == expected(count, LIMIT if over else None)
    assert report["partial"] is over and report["lower_bound"] is over
    assert any(UNREAD in text for text in report["warnings"]) is over
    assert over or report["warnings"] == []
    assert all(call["events"] <= READ for call in searches.calls), searches.calls


# --------------------------------------------------------------------------- the service's search


def test_the_services_own_search_reads_a_window_past_one_read_to_its_end(env):
    """One read and one event more. It was `partial`, and bob's read was missing."""
    env.app.engine.add("main", reads(READ + 1))
    searches = Searches(env.service)
    report = env.service.backtest(env.rule, T0, END)
    assert counts(report) == {arn("alice"): READ, arn("bob"): 1}
    assert report["partial"] is False and report["lower_bound"] is False
    assert report["warnings"] == []
    # The window before it is empty. This one: a first read and one that goes on.
    assert [(call["on"], call["events"]) for call in searches.calls] == [
        (False, 0), (False, READ), (True, 1)]


@pytest.mark.parametrize("count", SIZES)
def test_every_size_of_window_with_the_services_own_search(env, count):
    env.app.engine.add("main", reads(count))
    searches = Searches(env.service)
    check(env.service.backtest(env.rule, T0, END), searches, count)
    # Every event is read once, and none past the limit: the engine counted them.
    assert searches.returned == min(count, LIMIT)


@pytest.mark.parametrize("count", SIZES)
def test_every_size_of_window_with_a_search_that_does_not_say_whether_events_remain(env, count):
    """It is read on until a read returns nothing. At the limit one more event is asked
    for: it is looked at, and not evaluated."""
    env.app.engine.add("main", reads(count))
    searches = Searches(env.service, says=False)
    check(env.service.backtest(env.rule, T0, END), searches, count)
    assert searches.returned == min(count, LIMIT + 1)
    # A read that came back with less than it was asked for is the end of the window.
    assert any(call["on"] for call in searches.calls) is (count >= READ)


def test_the_check_after_a_feed_refresh_reads_a_window_past_one_read(tmp_path):
    """A refresh of a threat-intelligence feed starts a check of the past days against
    the rules that read its table. It runs with the service's own search, and its
    result is read through the API."""
    env = Env(tmp_path)
    env.app.services["lookups"] = {"bad_ips": [{"indicator": ADDRESS}]}
    env.ok("POST", "/v1/rules", rule_doc(
        id=LISTED, sinks=[], name="Reads from a listed address by a principal that made a key",
        query="let bad = lookuptable(\"bad_ips\", \"indicator\");\n" + MAKERS + READS
              + " sourceIPAddress in $bad"), status=201)
    env.app.engine.create_index("main")
    env.app.engine.add("main", reads(READ + 1, ip=ADDRESS))
    env.clock.time = END
    env.service.threat_hunt_days = 1.0 / 24                # the hour before now
    searches = Searches(env.service)
    job_id = env.service.feed_refreshed("bad_ips", added=1)
    assert job_id
    deadline = time.time() + 120
    while not env.service.hunts.get(job_id).over:
        assert time.time() < deadline, "the check did not end"
        time.sleep(0.01)
    view = env.ok("GET", "/v1/rules/backtest/%s" % job_id)
    assert view["state"] == "done" and [row["rule_id"] for row in view["rules"]] == [LISTED]
    row = view["rules"][0]
    assert row["mode"] == "query" and not row["error"]
    assert row["would_raise"] == 2 and row["partial"] is False and row["lower_bound"] is False
    assert view["summary"]["rules_partial"] == 0
    assert any(call["on"] for call in searches.calls)


# --------------------------------------------------------------------------- a caller's search


def test_a_callers_search_that_takes_the_place_to_read_on_from_reads_the_window_whole(env):
    env.app.engine.add("main", reads(LIMIT))

    def run(query, low, high, limit, after=None):
        on = {} if after is None else {"after": after}
        return execute(query, env.app.engine, low, high, limit=min(limit, READ), now=high, **on)

    report = env.service.backtest(env.rule, T0, END, run=run)
    assert counts(report) == expected(LIMIT)
    assert report["partial"] is False and report["warnings"] == []


def test_a_callers_search_that_cannot_read_on_leaves_the_window_counted(env):
    """Evaluated on what one read returned, and said: never passed off as whole."""
    env.app.engine.add("main", reads(READ + 1))

    def run(query, low, high, limit):
        return execute(query, env.app.engine, low, high, limit=min(limit, READ), now=high)

    report = env.service.backtest(env.rule, T0, END, run=run)
    assert counts(report) == expected(READ + 1, READ)
    assert report["partial"] is True and "1 of 2 evaluations " + UNREAD in report["warnings"][-1]


# --------------------------------------------------------------------------- no word, no place


class Plain(object):
    """A search result that says nothing about further events and gives no place to
    read on from."""

    is_table = False

    def __init__(self, events):
        self._events = events

    def records(self):
        return list(self._events)


@pytest.mark.parametrize("count", [0, READ - 1, READ, READ + 1, LIMIT + 1])
def test_a_search_that_says_nothing_and_cannot_be_read_on_is_asked_for_one_event_more(
        monkeypatch, count):
    """As many events as were asked for is also what a window with exactly that many
    returns. One more is asked for, once, and only after a read that came back full."""
    monkeypatch.setattr(evaluator_module, "MAX_RULE_EVENTS", READ)
    engine, asked = engine_with(reads(count)), []

    def run(query, low, high, limit):
        asked.append(limit)
        return Plain(execute(query, engine, low, high, limit=limit, now=high).records())

    report = backtest(validate_rule(rule_doc()), None, T0, END, run=run)
    more = count > READ
    assert counts(report) == expected(count, READ if more else None)
    assert report["partial"] is more and report["lower_bound"] is more
    assert any(UNREAD in text for text in report["warnings"]) is more
    assert asked.count(READ + 1) == (1 if count >= READ else 0)
