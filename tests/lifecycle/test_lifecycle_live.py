"""The lifecycle features against a live Quickwit 0.9.3 node.

Creates two small indexes (`itest-lifecycle-full`, `itest-lifecycle-lean`), then through
the API layer: sets, shortens and removes the retention period and reads it back from the
engine; places and releases a legal hold; previews and creates a deletion, checks that
the engine lists the delete task and that every query leaves the events out at once
(a preview with a time range shows whether the engine reads the range inside the delete
query as the search reads its own);
and prints each split's `delete_opstamp` (the engine applies the task to mature splits,
up to 48 hours later, so nothing here waits for that). A last test asks for a preview of
several filter forms and prints which the engine's query language takes: a form may be
refused, it may never be counted wrong. The indexes are deleted at the end.

The tests run in a child process under a random engine index prefix (`it<8 hex>-`,
printed), so they cannot touch the indexes of another deployment on the node, its
built-in ones included: the first test starts that process and shows its output.

Run (needs the node; skipped by default):

    cd <project root> && \\
        /usr/bin/python3 -m pytest tests/lifecycle/test_lifecycle_live.py -m integration \\
        -p no:cacheprovider -o addopts="" -q -s

`TRAILGREP_LIVE_DRY_RUN=1` runs the same code against a `FakeEngine` instead of the node.
That proves nothing about Quickwit; it only checks that this file runs.
"""

import os
import time

import pytest
from lifecycle_testlib import data, in_live_child, make_events, run_under_own_prefix, stamp

from trailgrep.api import Router
from trailgrep.api.testing import FakeApp, call
from trailgrep.core.flatten import all_values, long_value_paths
from trailgrep.engine import INDEX_PREFIX, engine_index_id, open_engine
from trailgrep.engine.fake import FakeEngine

pytestmark = pytest.mark.integration

DRY_RUN = os.environ.get("TRAILGREP_LIVE_DRY_RUN") == "1"
PROFILES = ["full", "lean"]
EVENTS = 30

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



def index_name(profile):
    return "itest-lifecycle-%s" % profile


def total(engine, name):
    found = engine.search([name], {"query": {"match_all": {}}, "size": 0,
                                   "track_total_hits": True})
    value = (found.get("hits") or {}).get("total")
    return value.get("value") if isinstance(value, dict) else value


def load(engine, name, events, profile):
    engine.delete_index(name)
    engine.create_index(name, commit_timeout_secs=5, profile=profile)
    docs = []
    for event in events:
        doc = dict(event)
        doc["_all"] = all_values(event)
        paths = long_value_paths(event)   # as ingest does
        if paths:
            doc["_long"] = paths
        docs.append(doc)
    assert engine.ingest(name, docs, commit="force") == {"ingested": len(docs), "rejected": 0}
    seen, deadline = None, time.time() + 60
    while time.time() < deadline:
        seen = total(engine, name)
        if seen == len(docs):
            return
        time.sleep(0.5)
    raise AssertionError("index %s shows %r of %d events after 60 seconds"
                         % (name, seen, len(docs)))


class Live(object):
    def __init__(self, engine):
        from trailgrep.api.routes import indexes, lifecycle, query
        self.engine = engine
        self.app = FakeApp(engine=engine)
        self.router = Router()
        for module in (query, indexes, lifecycle):
            module.register(self.router)

    def api(self, method, url, body=None):
        return call(self.app, self.router, method, url, body)

    def count(self, name, query="*"):
        found = data(self.api("POST", "/v1/query", {
            "query": "_index=%s (%s) | stats count() as n" % (name, query), "start": "all"}))
        assert "rows" in found, found
        return found["rows"][0][0]

    def raw_retention(self, name):
        """The `retention` block of the index config as the engine holds it. Quickwit
        is asked for the index config itself; another provider says the days through
        the engine contract, which is all it promises."""
        if DRY_RUN or getattr(self.engine, "name", "quickwit") != "quickwit":
            days = self.engine.retention(name)
            return None if days is None else {"period": "%d days" % days, "schedule": "daily"}
        found = self.engine._request("GET", "/indexes/" + engine_index_id(name))
        return found["index_config"].get("retention")


@pytest.fixture(scope="module")
def live():
    if DRY_RUN:
        engine = FakeEngine()
    else:
        engine = open_engine()  # the provider TRAILGREP_ENGINE names, the built-in one when unset
        assert engine.health(), \
            "no search engine answers (TRAILGREP_LIVE_DRY_RUN=1 runs without one)"
    # The newest event is a minute old: a deletion never reaches into the future.
    newest = int(time.time()) - 60
    events = make_events(EVENTS, newest=newest)
    made = Live(engine)
    made.newest = newest
    try:
        for profile in PROFILES:
            load(engine, index_name(profile), events, profile)
        yield made
    finally:
        service = made.app.services.get("queryapi")
        if service is not None:
            service.stop()
        for profile in PROFILES:
            engine.delete_index(index_name(profile))


@pytest.mark.parametrize("profile", PROFILES)
def test_retention_is_set_shortened_and_removed_in_the_engine(live, profile):
    name = index_name(profile)
    url = "/v1/indexes/%s" % name
    assert live.raw_retention(name) is None
    found = data(live.api("PATCH", url, {"retention_days": 90, "confirm": name}))
    assert found["applied"] is True, found
    assert found["retention_engine_days"] == 90 and found["retention_applied_at"]
    assert live.raw_retention(name) == {"period": "90 days", "schedule": "daily"}
    assert live.engine.retention(name) == 90

    refused = live.api("PATCH", url, {"retention_days": 30})          # shorter: needs the name
    assert refused.status == 400 and data(refused)["error"]["code"] == "confirm_required"
    assert live.engine.retention(name) == 90
    assert data(live.api("PATCH", url, {"retention_days": 30, "confirm": name}))["applied"] is True
    assert live.raw_retention(name) == {"period": "30 days", "schedule": "daily"}

    # A legal hold removes the period from the engine; the release puts it back.
    held = data(live.api("POST", url + "/legal-hold", {"reason": "integration test"}))
    assert held["retention"] == {"days": 30, "engine_days": None, "applied": True}, held
    assert live.raw_retention(name) is None
    released = data(live.api("DELETE", url + "/legal-hold", {"reason": "integration test"}))
    assert released["retention"] == {"days": 30, "engine_days": 30, "applied": True}, released
    assert live.raw_retention(name) == {"period": "30 days", "schedule": "daily"}

    # null keeps events for ever: the engine's config has no retention block again.
    forever = data(live.api("PATCH", url, {"retention_days": None}))
    assert forever["applied"] is True and forever["retention_engine_days"] is None
    assert live.raw_retention(name) is None
    assert total(live.engine, name) == EVENTS      # none of this removed an event


@pytest.mark.parametrize("profile", PROFILES)
def test_a_deletion_is_a_delete_task_and_is_hidden_at_once(live, profile):
    name = index_name(profile)
    url = "/v1/indexes/%s/deletions" % name
    assert live.count(name) == EVENTS and live.count(name, "user.name=alice") == 10
    response = live.api("POST", url, {"query": "user.name=alice", "dry_run": True})
    assert response.status == 200, data(response)
    preview = data(response)
    print("\n%s: preview %d events, delete query %s"
          % (name, preview["count"], preview["engine_query"]))
    assert preview["count"] == 10 and len(preview["samples"]) == 5
    assert live.engine.delete_tasks(name) == []

    # The time range is written into the delete query (the engine uses a delete task's own
    # range only to pick splits), so the engine has to read `_time:[a TO b}` in epoch
    # seconds as the search reads its range. A preview is refused when it does not. The
    # events are a minute apart; this start lies between two of them: six are newer, two
    # of those are alice's.
    response = live.api("POST", url, {"query": "user.name=alice",
                                      "start": stamp(live.newest - 330), "dry_run": True})
    assert response.status == 200, data(response)
    ranged = data(response)
    print("%s: preview with a start: %d events, delete query %s"
          % (name, ranged["count"], ranged["engine_query"]))
    assert ranged["count"] == 2, ranged
    assert "_time:[%d TO " % (live.newest - 330) in ranged["engine_query"]

    response = live.api("POST", url, {"query": "user.name=alice",
                                      "reason": "integration test", "confirm": 10})
    assert response.status == 201, data(response)
    deletion = data(response)
    assert deletion["state"] == "pending" and deletion["opstamp"] is not None
    tasks = live.engine.delete_tasks(name)
    print("%s: delete tasks %r" % (name, tasks))
    assert [task["opstamp"] for task in tasks] == [deletion["opstamp"]]

    # Hidden from every query now, whatever the engine has done so far.
    assert live.count(name) == EVENTS - 10
    assert live.count(name, "user.name=alice") == 0
    assert live.count(name, "alice") == 0
    events = data(live.api("POST", "/v1/query", {"query": "_index=%s" % name, "start": "all",
                                                 "limit": 1000}))["events"]
    assert sorted({event["user"]["name"] for event in events}) == ["bob", "carol"]
    chart = data(live.api("POST", "/v1/query/histogram", {"query": "_index=%s" % name,
                                                          "start": "-2h"}))
    assert chart["total"] == EVENTS - 10

    splits = live.engine.splits(name)
    print("%s: the engine still holds %d events; splits %r"
          % (name, total(live.engine, name),
             [(split["split_id"], split["state"], split["num_docs"], split["delete_opstamp"])
              for split in splits]))
    assert splits, "the engine lists no split for %s" % name

    ticked = live.app.services["lifecycle"].deletions.tick(live.app.now())
    listed = data(live.api("GET", url))["items"]
    print("%s: after a tick %r, deletion %s, progress %r, note %r"
          % (name, ticked, listed[0]["state"], listed[0].get("progress"), listed[0].get("note")))
    assert [item["id"] for item in listed] == [deletion["id"]]
    if listed[0]["state"] == "pending":
        # Not applied yet (the usual case: splits mature after 48 hours). Still hidden.
        assert live.count(name, "user.name=alice") == 0
    else:
        assert listed[0]["state"] == "applied" and total(live.engine, name) == EVENTS - 10

    # A second deletion counts only what is still visible.
    again = data(live.api("POST", url, {"query": "user.name=alice or user.name=bob",
                                        "dry_run": True}))
    assert again["count"] == 10, again


FORMS = [
    # (filter, events of the 30 that match)
    ("user.name=carol", 10),
    ('"carol@example.com"', 10),
    ('user.email="carol@example.com"', 10),
    ("GetObject", 15),
    ("status=500", 3),
    ("status>=500", 3),
    ("status<300", 27),
    ("sourceIPAddress=198.51.100.3", 7),
    ("user.name=carol or status=500", 12),
    ("user.name=carol eventName=GetObject", 5),
    ("user.name=carol not eventName=GetObject", 5),
    ("not user.name=carol", 20),
    ("user.name=*", 30),
    ("missing=*", 0),
]


@pytest.mark.parametrize("profile", PROFILES)
def test_a_filter_form_is_counted_right_or_refused(live, profile):
    name = index_name(profile)
    url = "/v1/indexes/%s/deletions" % name
    hidden = dict((item["query"], item) for item in data(live.api("GET", url))["items"]
                  if item["state"] == "pending")
    lines, wrong = [], []
    for text, expected in FORMS:
        # Events a pending deletion of the test above hides are not counted again.
        visible = live.count(name, text)
        response = live.api("POST", url, {"query": text, "start": "-1d", "dry_run": True})
        found = data(response)
        if response.status == 200:
            verdict = "ok, %d events, %s" % (found["count"], found["engine_query"])
            if found["count"] != visible:
                wrong.append((text, found["count"], visible))
        else:
            verdict = "refused %d %s: %s" % (response.status, found["error"]["code"],
                                             found["error"]["message"][:160])
        lines.append("  %-42s (%d in the corpus, %d visible) %s"
                     % (text, expected, visible, verdict))
    print("\n%s, %d deletions pending:\n%s" % (name, len(hidden), "\n".join(lines)))
    assert wrong == [], "counted differently from the query layer: %r" % (wrong,)
