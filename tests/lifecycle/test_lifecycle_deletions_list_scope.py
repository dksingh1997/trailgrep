"""The deletions of an index are told to a caller who reads the whole index, and to
nobody else.

A deletion keeps its filter and how many events of the whole index it matched. The list
of an index's deletions used to be given to every caller who may read the index, so one
whose restriction filter hides rows read what was deleted from the hidden part and how
many events that was, and one with masked fields read values of the masked field in the
filter. A deletion that does not finish is also listed on the health page and on Home,
with the name of the index and how many events are left: that was shown to callers who
may not read the index at all.

Now the list follows the rule of the deletion itself: sight of the whole index. On the
real server app with the fake engine; no socket is opened.
"""

import re

import pytest
from lifecycle_testlib import Clock, data, error, make_events

from trailgrep.api.testing import call
from trailgrep.auth import Principal
from trailgrep.engine import EngineError
from trailgrep.engine.fake import FakeEngine
from trailgrep.lifecycle import deletions
from trailgrep.lifecycle import get as lifecycle

server = pytest.importorskip("trailgrep.server")

URL = "/v1/indexes/main/deletions"
RIGHTS = ["query:run", "indexes:read", "indexes:hold", "events:delete", "settings:write",
          "health:read", "connections:read"]
#: A value of a masked field, and of a row the filtered caller may not see.
HIDDEN = "alice@example.com"


@pytest.fixture
def clock():
    return Clock()


@pytest.fixture
def real(tmp_path, clock):
    engine = FakeEngine()
    for name in ("main", "other"):
        engine.create_index(name, profile="lean")
        engine.add(name, make_events(tag=name))
    app = server.App({"data_dir": str(tmp_path / "data")}, engine=engine, clock=clock,
                     log=[].append, route_modules=("core", "query", "indexes", "lifecycle",
                                                   "health"),
                     service_modules=("trailgrep.queryapi.service", "trailgrep.lifecycle.service",
                                      "trailgrep.health.service"),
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


@pytest.fixture
def callers(person):
    """Who reads what of `main`: all of it, rows, fields, and nothing."""
    return {"whole": person("sam"),
            "rows": person("pat", restriction_filter="not user.name=alice"),
            "fields": person("max", masked_fields=["user.email"]),
            "elsewhere": person("eve", indexes=["other"])}


def text(response):
    body = response.body
    if not isinstance(body, (bytes, bytearray)):
        body = b"".join(body)
    return bytes(body).decode("utf-8", "replace")


def delete(ask, who, query):
    preview = ask("POST", URL, {"query": query, "dry_run": True}, principal=who)
    assert preview.status == 200, data(preview)
    done = ask("POST", URL, {"query": query, "reason": "Erasure request 7",
                             "confirm": data(preview)["count"]}, principal=who)
    return done


def test_the_list_is_for_a_caller_who_reads_the_whole_index(real, ask, callers):
    assert delete(ask, callers["whole"], "user.email=%s" % HIDDEN).status == 201
    listed = ask("GET", URL, principal=callers["whole"])
    assert listed.status == 200
    item, = data(listed)["items"]
    assert item["query"] == "user.email=%s" % HIDDEN and item["count"] == 10
    answers = []
    for name in ("rows", "fields"):
        refused = ask("GET", URL, principal=callers[name])
        assert refused.status == 403, (name, refused.status)
        assert HIDDEN not in text(refused), name
        message = error(refused)["message"]
        assert "only a part of the index main" in message and error(refused)["index"] == "main"
        # No figure of the hidden part: not the number of deletions, not of events.
        assert not re.search(r"\d", message), message
        answers.append(message)
    assert len(set(answers)) == 1


def test_the_answer_does_not_depend_on_what_was_deleted(real, ask, callers):
    """With no deletion, with one of rows the caller sees and with one of rows they do
    not, a caller who sees a part is told the same."""
    seen = []
    for query in (None, "user.name=bob", "user.name=alice"):
        if query is not None:
            assert delete(ask, callers["whole"], query).status == 201
        for name in ("rows", "fields"):
            refused = ask("GET", URL, principal=callers[name])
            seen.append((refused.status, text(refused)))
    assert len(set(seen)) == 1 and seen[0][0] == 403, set(seen)
    assert len(data(ask("GET", URL, principal=callers["whole"]))["items"]) == 2


def test_an_index_outside_the_scope_answers_as_before(real, ask, callers):
    assert delete(ask, callers["whole"], "user.name=alice").status == 201
    refused = ask("GET", URL, principal=callers["elsewhere"])
    assert refused.status in (403, 404) and "alice" not in text(refused)
    assert "only a part" not in text(refused), "that is said of an index the caller reads"
    # Their own index, which they read whole, is listed for them.
    own = ask("GET", "/v1/indexes/other/deletions", principal=callers["elsewhere"])
    assert own.status == 200 and data(own)["items"] == []


def test_several_roles_are_judged_together(real, ask, callers):
    """A second role that reads the index without a filter lifts the first one's."""
    assert delete(ask, callers["whole"], "user.name=alice").status == 201
    real.store.create("roles", {"name": "rows", "permissions": RIGHTS, "indexes": ["main"],
                                "restriction_filter": "not user.name=alice"})
    real.store.create("roles", {"name": "all-rows", "permissions": ["query:run"],
                                "indexes": ["ma*"]})
    record = real.auth.create_user("two", roles=["rows", "all-rows"])
    both = Principal("user", user_id=record.id, username="two")
    listed = ask("GET", URL, principal=both)
    assert listed.status == 200 and len(data(listed)["items"]) == 1


# ------------------------------------------------- a deletion that does not finish


@pytest.fixture
def stuck(real, ask, callers, clock, monkeypatch):
    """A deletion in `main` whose delete request the engine never confirms: after
    `MAX_ATTEMPTS` it is left for a person and listed where people look."""
    def broken(self, name, query, start=None, end=None):
        raise EngineError("engine returned 500: no space left on device", status=500)

    monkeypatch.setattr(FakeEngine, "delete_matching", broken)
    assert delete(ask, callers["whole"], "user.email=%s" % HIDDEN).status == 502
    life = lifecycle(real)
    for _ in range(2, deletions.MAX_ATTEMPTS + 1):
        clock.advance(60)
        life.tick()
    found = [item for item in life.health_items() if item["kind"] == "deletion_stuck"]
    assert len(found) == 1 and "main" in found[0]["title"]
    clock.advance(60)
    return found[0]


def stuck_items(ask, who):
    """The stuck deletions `who` is told of: on the health page and on Home."""
    health = ask("GET", "/v1/health?refresh=true", principal=who)
    assert health.status == 200, data(health)
    home = ask("GET", "/v1/home", principal=who)
    assert home.status == 200, data(home)
    attention = (data(home).get("needs_attention") or {}).get("items") or []
    return ([item for item in data(health)["lifecycle"]["items"]
             if item["kind"] == "deletion_stuck"],
            [item for item in attention if item["kind"] == "deletion_stuck"],
            text(health) + text(home))


def test_a_stuck_deletion_is_listed_for_a_caller_who_reads_the_whole_index(stuck, ask,
                                                                         callers):
    on_health, on_home, _ = stuck_items(ask, callers["whole"])
    assert len(on_health) == 1 and len(on_home) == 1
    assert on_health[0]["title"] == "A deletion in main is not finishing"
    assert on_health[0]["detail"] == stuck["detail"]
    # The answer has the keys it had: which index it is about is in the title and the link.
    assert sorted(on_health[0]) == ["action", "count", "detail", "kind", "link", "severity",
                                    "since", "title"]


def test_a_stuck_deletion_is_not_told_to_a_caller_who_sees_a_part_or_nothing(stuck, ask,
                                                                            callers):
    for name in ("rows", "fields", "elsewhere"):
        on_health, on_home, everything = stuck_items(ask, callers[name])
        assert on_health == [] and on_home == [], name
        assert "not finishing" not in everything and "no space left" not in everything, name
    # The index `main` is not named to the caller who reads `other` only.
    _, _, everything = stuck_items(ask, callers["elsewhere"])
    assert "/settings/indexes/main" not in everything
