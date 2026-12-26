"""Live tail against a live Quickwit 0.9.3 node, with events that come in through the
real ingest pipeline.

Creates the index `itest-tail` (commit timeout 5 seconds), starts a tail, then three
times: writes one gzipped CloudTrail-shaped object into a local object store, runs the
ingest runner over it and polls `GET /v1/query/tail` once a second until the events of
that object arrive. The second object carries event times a month old. The test asserts
that every event arrives exactly once, that the events arrive in ingest order (not event
order), that the answer is exact and takes one engine request, that the engine's range
on `_ingest_time` counts what the tail returned, and that the cursor is short again once
the look-back window (`settle_ms`: three commit timeouts plus 10 s, at least 30 s) has
passed. It prints, for each object, how long its events took from ingest time to the
answer that showed them, and the slowest of them next to the look-back window: that is
the measurement the window is sized by. A late event is shown as long as the first
number stays under the second; beyond that it is counted in `skipped` and the answer is
not exact, which fails this test. The index is deleted at the end.

The test runs in a child process under a random engine index prefix (`it<8 hex>-`,
printed), so it cannot touch the indexes of another deployment on the node: the first
test starts that process and shows its output.

Run (needs the node; skipped by default; takes about a minute and a half):

    cd <project root> && \\
        /usr/bin/python3 -m pytest tests/queryapi/test_queryapi_tail_live.py -m integration \\
        -p no:cacheprovider -o addopts="" -q -s

`TRAILGREP_LIVE_DRY_RUN=1` runs the same code against a `FakeEngine` instead of the node.
That proves nothing about Quickwit; it only checks that this file runs.
"""

import gzip
import json
import os
import time
from urllib.parse import quote

import pytest
from queryapi_testlib import data, in_live_child, run_under_own_prefix

from trailgrep.api import Router
from trailgrep.api.testing import FakeApp, call
from trailgrep.core.timeutil import parse_rfc3339
from trailgrep.engine import INDEX_PREFIX, open_engine
from trailgrep.engine.fake import FakeEngine
from trailgrep.ingest.pipeline import IndexRule
from trailgrep.ingest.runner import IngestRunner, SqliteFileState
from trailgrep.objstore import LocalStore

pytestmark = pytest.mark.integration

DRY_RUN = os.environ.get("TRAILGREP_LIVE_DRY_RUN") == "1"
INDEX = "itest-tail"
COMMIT = 5
PER_OBJECT = 5
WAIT = 60          # seconds to wait for the events of one object

PARENT = "test_the_live_tests_run_under_an_engine_prefix_of_their_own"


def test_the_live_tests_run_under_an_engine_prefix_of_their_own():
    """The tests below, in a child process with a random `TRAILGREP_ENGINE_INDEX_PREFIX`."""
    if in_live_child():
        pytest.skip("this is the child process")
    run_under_own_prefix(__file__)


@pytest.fixture(autouse=True)
def own_prefix(request):
    """Every other test runs only in that child process, under its prefix."""
    if request.node.name == PARENT:
        return
    if not in_live_child():
        pytest.skip("run by %s, in a process with its own engine prefix" % PARENT)
    assert INDEX_PREFIX == os.environ["TRAILGREP_ENGINE_INDEX_PREFIX"] != "trailgrep-"



def written(when):
    return time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime(when))


def record(number, when):
    """A small CloudTrail-shaped record. Synthetic; no real accounts or addresses."""
    return {"eventVersion": "1.09", "eventTime": written(when),
            "eventSource": "iam.amazonaws.com",
            "eventName": "CreateAccessKey" if number % 2 else "GetUser",
            "awsRegion": "us-east-1", "sourceIPAddress": "198.51.100.%d" % (number + 1),
            "userIdentity": {"type": "IAMUser", "userName": "user-%d" % number,
                             "accountId": "111122223333"},
            "sequence": number}


def seconds(text):
    return parse_rfc3339(text).timestamp()


def test_events_ingested_through_the_pipeline_arrive_once_and_in_ingest_order(tmp_path):
    from trailgrep.api.routes import query
    if DRY_RUN:
        engine = FakeEngine()
    else:
        engine = open_engine()  # the provider TRAILGREP_ENGINE names, the built-in one when unset
        assert engine.health(), \
            "no search engine answers (TRAILGREP_LIVE_DRY_RUN=1 runs without one)"
    engine.delete_index(INDEX)
    engine.create_index(INDEX, commit_timeout_secs=COMMIT)
    if DRY_RUN:
        engine.set_commit_timeout(INDEX, COMMIT)
    app = FakeApp(engine=engine)
    router = Router()
    query.register(router)
    store = LocalStore(str(tmp_path / "store"))
    state = SqliteFileState(str(tmp_path / "state.db"))
    rule = IndexRule(id="tail-live", name="Trail", index=INDEX, source_type="test:tail",
                     prefix="trail/", format="cloudtrail", compression="gzip",
                     steps=[{"type": "extract_timestamp", "fields": ["eventTime"]}])
    runner = IngestRunner(store, engine, [rule], state)

    def poll(after=None, limit=None):
        url = "/v1/query/tail?index=%s" % INDEX
        if after is not None:
            url += "&after=" + quote(after, safe="")
        if limit is not None:
            url += "&limit=%d" % limit
        response = call(app, router, "GET", url)
        assert response.status == 200, data(response)
        return data(response)

    try:
        first = poll()
        assert first["items"] == [] and first["more"] is False
        # The look-back window, from the commit timeout in the index config.
        assert first["settle_ms"] == max(30, 3 * COMMIT + 10) * 1000, first
        slowest = 0.0
        cursor = first["next"]
        arrived = []            # (sequence, _ingest_time, _id, number of the answer)
        answers = 0
        for batch in range(3):
            # The second object is back-dated by a month: its place in the tail is the
            # same, by ingest time.
            when = time.time() - (30 * 86400 if batch == 1 else 0)
            numbers = list(range(batch * PER_OBJECT, (batch + 1) * PER_OBJECT))
            body = gzip.compress(json.dumps(
                {"Records": [record(number, when - number) for number in numbers]}
            ).encode("utf-8"))
            store.put("trail/2026/12/24/object-%d.json.gz" % batch, body)
            assert runner.run_once().events == PER_OBJECT
            deadline = time.time() + WAIT
            got = []
            while time.time() < deadline and len(got) < PER_OBJECT:
                time.sleep(1.0)
                answer = poll(cursor)
                answers += 1
                cursor = answer["next"]
                assert answer["meta"]["exact"] is True and answer["meta"]["partial"] is False
                assert answer["meta"]["engine_queries"] == 1, answer["meta"]
                assert answer["skipped"] == 0 and answer["reset"] is False
                inside = [(item["_ingest_time"], item["_id"]) for item in answer["items"]]
                assert inside == sorted(inside), "one answer is in ingest order"
                for item in answer["items"]:
                    got.append(item["sequence"])
                    arrived.append((item["sequence"], item["_ingest_time"], item["_id"],
                                    answers))
                if answer["items"]:
                    took = time.time() - seconds(answer["items"][0]["_ingest_time"])
                    slowest = max(slowest, took)
                    print("object %d: %d events shown %.1f s after their ingest time "
                          "(commit timeout %d s, settle_ms %d, lag_ms %d)"
                          % (batch, len(answer["items"]), took, COMMIT, answer["settle_ms"],
                             answer["lag_ms"]))
            assert sorted(got) == numbers, \
                "object %d: got %r within %d s; an event that takes longer than settle_ms " \
                "to become searchable is counted in `skipped`, not shown" \
                % (batch, sorted(got), WAIT)
            time.sleep(2.1)     # the next object gets a later second of ingest time

        # Exactly once, and in ingest order over the whole tail: one index and one ingest
        # runner, so nothing commits out of turn here.
        shown = [item[0] for item in arrived]
        assert sorted(shown) == list(range(3 * PER_OBJECT)) and len(set(shown)) == len(shown)
        order = [(item[1], item[2]) for item in arrived]
        assert order == sorted(order), "the events arrived in ingest order"
        assert [item[0] // PER_OBJECT for item in arrived] == sorted(
            item[0] // PER_OBJECT for item in arrived), "the back-dated object kept its place"

        # The engine's range on `_ingest_time` (whole seconds) counts the same events.
        second = int(min(seconds(item[1]) for item in arrived if item[0] >= PER_OBJECT))
        counted = data(call(app, router, "POST", "/v1/query", {
            "query": '_index=%s _ingest_time>="%s" | stats count() as n'
                     % (INDEX, written(second)), "start": "all"}))
        assert counted["rows"] == [[2 * PER_OBJECT]], counted
        assert counted["meta"]["exact"] is True, counted["meta"]

        # A tail started now begins with the newest events, oldest first.
        again = poll(limit=3)
        assert [(item["_ingest_time"], item["_id"]) for item in again["items"]] == order[-3:]

        # The measurement the look-back window is sized by: how long ingest to shown took.
        print("slowest: %.1f s from ingest time to the answer that showed the events; the "
              "look-back window is %.0f s" % (slowest, first["settle_ms"] / 1000.0))
        assert slowest * 1000 < first["settle_ms"]

        # Once the look-back window has passed the cursor carries nothing and nothing
        # repeats.
        if not DRY_RUN:
            time.sleep(first["settle_ms"] / 1000.0 + 1)
            quiet = poll(cursor)
            assert quiet["items"] == [] and len(quiet["next"]) < 46, quiet
            assert quiet["meta"]["exact"] is True and quiet["skipped"] == 0, quiet
        audit = [item["action"] for item in app.audit_log]
        assert audit[0] == "query.tail" and audit.count("query.tail") <= 3, audit
    finally:
        found = app.services.get("queryapi")
        if found is not None:
            found.stop()
        state.close()
        engine.delete_index(INDEX)
