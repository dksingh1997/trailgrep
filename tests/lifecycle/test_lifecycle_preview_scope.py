"""A deletion, and its preview, give a caller no number of events they may not see.

A caller may delete the events a filter matches only when their roles show them every
one of those events. That is found out by counting the matches as the system and as the
caller. The refusal used to carry both numbers ("0 of 10"), so for any filter the caller
wrote it told how many events they may not see match it. `already_pending` in a preview,
the matching events an earlier deletion hides already, was counted over the whole index
for every caller as well.

The refusal now says the same words whatever the two counts are, and `already_pending`
is 0 for a caller whose roles hide rows or fields of the index. On the real server app
with the fake engine; no socket is opened.
"""

import re

import pytest
from lifecycle_testlib import Clock, data, error, make_events

from trailgrep.api.testing import call
from trailgrep.auth import Principal
from trailgrep.engine.fake import FakeEngine

server = pytest.importorskip("trailgrep.server")

URL = "/v1/indexes/main/deletions"
RIGHTS = ["query:run", "indexes:read", "events:delete", "settings:write"]
#: Of the 30 events alice, bob and carol have 10 each, and one of each has status 500.
#: The filtered caller below sees bob's and carol's: 0 of 10, 2 of 3 and 20 of 30.
HIDING = ("user.name=alice", "status=500", "*")


@pytest.fixture
def real(tmp_path):
    engine = FakeEngine()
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
    def make(username, *more, **scope):
        body = {"name": "role-%s" % username, "permissions": RIGHTS, "indexes": ["main"]}
        body.update(scope)
        real.store.create("roles", body)
        record = real.auth.create_user(username, roles=[body["name"]] + list(more))
        return Principal("user", user_id=record.id, username=username)
    return make


@pytest.fixture
def ask(real):
    def send(body, who):
        return call(real, real.router, "POST", URL, dict({"start": "-2h"}, **body),
                    principal=who)
    return send


def refusal(response):
    """The refusal of a deletion as the caller reads it, after a check that it is one
    and that nothing in it is a number."""
    assert response.status == 403, data(response)
    found = error(response)
    assert found["index"] == "main"
    said = {name: value for name, value in found.items() if name != "request_id"}
    assert not re.search(r"\d", str(sorted(said.items()))), said
    return found["message"]


def test_someone_who_reads_the_whole_index_previews_and_deletes(real, ask, person):
    """The control: the count is theirs to see, and the deletion is made."""
    whole = person("sam")
    preview = ask({"query": "user.name=alice", "dry_run": True}, whole)
    assert preview.status == 200 and data(preview)["count"] == 10
    done = ask({"query": "user.name=alice", "reason": "Erasure request 7", "confirm": 10},
               whole)
    assert done.status == 201, data(done)


def test_a_refused_preview_names_no_number_of_events(real, ask, person):
    partial = person("pat", restriction_filter="not user.name=alice")
    said = {text: refusal(ask({"query": text, "dry_run": True}, partial)) for text in HIDING}
    assert len(set(said.values())) == 1, "the words do not depend on how many are hidden"
    assert "does not show you every event" in said["*"]


def test_a_refused_deletion_names_none_either(real, ask, person):
    """Sent with the number the caller sees, as a client does after a preview."""
    partial = person("pat", restriction_filter="not user.name=alice")
    said = set()
    for text, seen in (("user.name=alice", 0), ("status=500", 2), ("*", 20)):
        said.add(refusal(ask({"query": text, "reason": "Erasure request 7", "confirm": seen},
                             partial)))
    assert len(said) == 1
    assert real.engine.delete_tasks("main") == []


def test_a_masked_field_is_counted_to_nobody(real, ask, person):
    """A word is found inside a masked field by the system and not by the caller, so
    the two counts differ by the events that hold a value the caller may not see."""
    masked = person("max", masked_fields=["user.email"])
    held = refusal(ask({"query": "alice@example.com", "dry_run": True}, masked))
    more = refusal(ask({"query": "example.com", "dry_run": True}, masked))
    assert held == more


def test_several_roles_are_judged_together(real, ask, person):
    real.store.create("roles", {"name": "one-of-alice", "permissions": ["query:run"],
                                "indexes": ["ma*"],
                                "restriction_filter": "user.name=alice and status=500"})
    real.store.create("roles", {"name": "all-rows", "permissions": ["query:run"],
                                "indexes": ["ma*"]})
    # Two filters: an event is seen when one of them lets it through, 1 of alice's 10.
    two = person("two", "one-of-alice", restriction_filter="not user.name=alice")
    assert refusal(ask({"query": "user.name=alice", "dry_run": True}, two)) \
        == refusal(ask({"query": "*", "dry_run": True}, person(
            "pat", restriction_filter="not user.name=alice")))
    # A role that reads the index without a filter lifts the filter of the other.
    both = person("both", "all-rows", restriction_filter="not user.name=alice")
    preview = ask({"query": "user.name=alice", "dry_run": True}, both)
    assert preview.status == 200 and data(preview)["count"] == 10


def test_a_filtered_caller_still_deletes_what_they_see_all_of(real, ask, person):
    """The rule itself stays: bob's events are all shown to this caller."""
    partial = person("pat", restriction_filter="not user.name=alice")
    preview = ask({"query": "user.name=bob", "dry_run": True}, partial)
    assert preview.status == 200 and data(preview)["count"] == 10
    done = ask({"query": "user.name=bob", "reason": "Erasure request 8", "confirm": 10},
               partial)
    assert done.status == 201, data(done)


def test_events_an_earlier_deletion_hides_are_counted_for_readers_of_the_whole_index(
        real, ask, person):
    """`already_pending` is of the whole index: alice's events, being removed, are no
    more shown to a caller whose filter hides alice than they were before."""
    whole = person("sam")
    made = ask({"query": "user.name=alice", "reason": "Erasure request 7", "confirm": 10},
               whole)
    assert made.status == 201, data(made)
    again = data(ask({"query": "user.name=alice", "dry_run": True}, whole))
    assert (again["count"], again["already_pending"]) == (0, 10), "the control"
    for who in (person("pat", restriction_filter="not user.name=alice"),
                person("max", masked_fields=["user.email"])):
        for text in ("user.name=alice", "user.name=alice or user.name=nobody"):
            found = ask({"query": text, "dry_run": True}, who)
            assert found.status == 200, data(found)
            assert (data(found)["count"], data(found)["already_pending"]) == (0, 0), who.username
