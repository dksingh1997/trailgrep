"""A deletion, and its preview, say nothing about events the caller may not see.

A caller whose data scope hides a part of an index cannot delete from it. That used to
be found out by counting: the events the filter matches were counted as the system and
as the caller, and the caller was refused when the two differed, with both numbers in
the message. So for any filter the caller wrote, the preview told how many events they
may not see match it, and a refusal against a preview told a hidden match from none.

Now such a caller is refused before anything is counted, with the same answer whatever
the filter matches. On the real server app with the fake engine; no socket is opened.
"""

import re

import pytest
from lifecycle_testlib import Clock, data, error, make_events

from trailgrep.api.testing import call
from trailgrep.auth import Principal
from trailgrep.engine.fake import FakeEngine

server = pytest.importorskip("trailgrep.server")

URL = "/v1/indexes/main/deletions"
RIGHTS = ["query:run", "indexes:read", "indexes:hold", "events:delete", "settings:write"]
#: alice's events, which the filtered caller may not see; bob's, which they may; a
#: value no event holds; and every event of the index.
FILTERS = ("user.name=alice", "user.name=bob", "user.name=nobody", "status=500", "*")


class Counting(FakeEngine):
    """Says how often it was asked to count or to find events."""

    def __init__(self):
        FakeEngine.__init__(self)
        self.asked = 0

    def search(self, *args, **options):
        self.asked += 1
        return FakeEngine.search(self, *args, **options)

    def count_delete_query(self, *args, **options):
        self.asked += 1
        return FakeEngine.count_delete_query(self, *args, **options)


@pytest.fixture
def real(tmp_path):
    engine = Counting()
    engine.create_index("main", profile="lean")
    engine.add("main", make_events())
    app = server.App({"data_dir": str(tmp_path / "data")}, engine=engine, clock=Clock(),
                     log=[].append, route_modules=("query", "indexes", "lifecycle"),
                     service_modules=("trailgrep.queryapi.service", "trailgrep.lifecycle.service"),
                     auth_overrides={"password_iterations": 1000},
                     env={"TRAILGREP_SECRET_KEY": "test-only-secret-key-0123456789abcdef"})
    yield app
    found = app.services.get("queryapi")
    if found is not None:
        found.stop()
    app.close()


@pytest.fixture
def person(real):
    def make(username, **scope):
        body = {"name": "role-%s" % username, "permissions": RIGHTS, "indexes": ["main"]}
        body.update(scope)
        real.store.create("roles", body)
        record = real.auth.create_user(username, roles=[body["name"]])
        return Principal("user", user_id=record.id, username=username)
    return make


@pytest.fixture
def ask(real):
    def send(method, url, body=None, principal=None):
        return call(real, real.router, method, url, body, principal=principal)
    return send


def answers(ask, who, **more):
    """`{filter: (status, message)}` of a preview of each filter, as `who`."""
    found = {}
    for text in FILTERS:
        body = dict({"query": text, "dry_run": True, "start": "-2h"}, **more)
        got = ask("POST", URL, body, principal=who)
        found[text] = (got.status, (data(got).get("error") or {}).get("message"))
    return found


def test_someone_who_reads_the_whole_index_previews_and_deletes(real, ask, person):
    """The control: the count is theirs to see, and the deletion is made."""
    whole = person("sam")
    preview = ask("POST", URL, {"query": "user.name=alice", "dry_run": True}, principal=whole)
    assert preview.status == 200 and data(preview)["count"] == 10
    done = ask("POST", URL, {"query": "user.name=alice", "reason": "Erasure request 7",
                             "confirm": 10}, principal=whole)
    assert done.status == 201, data(done)


def test_a_filtered_caller_gets_one_answer_whatever_the_filter_matches(real, ask, person):
    partial = person("pat", restriction_filter="not user.name=alice")
    found = answers(ask, partial)
    assert len(set(found.values())) == 1, found
    status, message = found["user.name=alice"]
    assert status == 403 and "restriction filter" in message
    assert not re.search(r"\d", message.replace("main", "")), message
    assert real.engine.delete_tasks("main") == []


def test_nothing_is_counted_for_a_caller_who_sees_a_part(real, ask, person):
    partial = person("pat", restriction_filter="not user.name=alice")
    masked = person("max", masked_fields=["user.email"])
    for who in (partial, masked):
        before = real.engine.asked
        for text in FILTERS:
            for body in ({"query": text, "start": "-2h", "dry_run": True},
                         {"query": text, "start": "-2h", "reason": "Erasure request 7",
                          "confirm": 10}):
                refused = ask("POST", URL, body, principal=who)
                assert refused.status == 403 and error(refused)["index"] == "main"
        assert real.engine.asked == before, "the engine was asked about hidden events"
    assert real.engine.delete_tasks("main") == []


def test_a_mask_is_a_part_too(real, ask, person):
    """A free-text term matches inside a masked field for the system and not for the
    caller, so the two counts would differ for a value the caller may not see."""
    masked = person("max", masked_fields=["user.email"])
    found = answers(ask, masked)
    assert len(set(found.values())) == 1 and found["*"][0] == 403, found
    hidden = ask("POST", URL, {"query": "alice@example.com", "dry_run": True},
                 principal=masked)
    absent = ask("POST", URL, {"query": "nobody@example.com", "dry_run": True},
                 principal=masked)
    assert (hidden.status, error(hidden)["message"]) \
        == (absent.status, error(absent)["message"]) == (403, found["*"][1])


def test_several_roles_are_judged_together(real, ask, person):
    """A second role that reads the index without a filter lifts the first one's."""
    real.store.create("roles", {"name": "rows", "permissions": RIGHTS, "indexes": ["main"],
                                "restriction_filter": "not user.name=alice"})
    real.store.create("roles", {"name": "all-rows", "permissions": ["query:run"],
                                "indexes": ["ma*"]})
    record = real.auth.create_user("two", roles=["rows", "all-rows"])
    both = Principal("user", user_id=record.id, username="two")
    preview = ask("POST", URL, {"query": "user.name=alice", "dry_run": True}, principal=both)
    assert preview.status == 200 and data(preview)["count"] == 10


def test_what_is_wrong_with_the_request_is_still_said_first(real, ask, person):
    """The refusal is about the caller's scope, so it comes after the checks of the
    request itself and of the legal hold, which every reader of the index may know."""
    partial = person("pat", restriction_filter="not user.name=alice")
    bad = ask("POST", URL, {"query": "user.name=alice | stats count()", "dry_run": True},
              principal=partial)
    assert bad.status == 400
    whole = person("sam")
    held = ask("POST", "/v1/indexes/main/legal-hold", {"reason": "Matter 17"}, principal=whole)
    assert held.status == 200, data(held)
    for who in (partial, whole):
        refused = ask("POST", URL, {"query": "user.name=bob", "dry_run": True}, principal=who)
        assert refused.status == 409 and error(refused)["code"] == "legal_hold"
