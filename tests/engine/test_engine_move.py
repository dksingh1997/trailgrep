"""Moving indexes from one engine to another (`trailgrep.engine.move`), fake to fake.

The source is wrapped so that any method that writes fails the test: a move must leave
the source as it was.
"""

import copy

import pytest

from trailgrep.engine import PROFILES, EngineError
from trailgrep.engine.fake import FakeEngine
from trailgrep.engine.move import (MoveError, move_all, move_index, plan_move, same_engine,
                                   target_document)

READS = ("search", "list_indexes", "health", "index_exists", "index_caps", "field_types",
         "retention", "commit_timeout", "describe", "splits", "delete_tasks",
         "count_delete_query", "index_uid", "index_origins", "commits_immediately")


class ReadOnly(object):
    """An engine that only lets the reading methods through."""

    def __init__(self, engine):
        self._engine = engine

    def __getattr__(self, name):
        if name not in READS:
            raise AssertionError("the move called %s on the source" % name)
        return getattr(self._engine, name)


class OneSortValue(FakeEngine):
    """An engine without a tie-breaker: hits carry the timestamp as their only sort value,
    and `search_after` resumes after a timestamp."""

    def search(self, indexes, body, start=None, end=None):
        body = dict(body)
        if "sort" in body:
            body["sort"] = body["sort"][:1]
        return FakeEngine.search(self, indexes, body, start, end)


class DerivesNothing(FakeEngine):
    """Like a real engine: an event that arrives without `_all` has no text for a bare
    search term to find. (The plain fake builds `_all` itself when it is missing.)"""

    def ingest(self, name, events, commit="auto", retries=60):
        return FakeEngine.ingest(self, name, [dict(event, _all=event.get("_all", []))
                                              for event in events], commit, retries)


class Lossy(FakeEngine):
    """A target that accepts every event and silently keeps all but one in a hundred."""

    def ingest(self, name, events, commit="auto", retries=60):
        events = list(events)
        kept = [event for number, event in enumerate(events) if number % 100 != 7]
        FakeEngine.ingest(self, name, kept, commit, retries)
        return {"ingested": len(events), "rejected": 0}


def events(count, days=3):
    """`count` invented sign-in events spread over `days` days, several per timestamp,
    with the reserved fields the ingest pipeline adds apart from `_all`."""
    found = []
    for number in range(count):
        day = 20 + number % days
        event = {
            "_time": "2026-12-%02dT%02d:%02d:00Z" % (day, number % 24, (number // 7) % 60),
            "_type": "custom:json", "_id": "id-%05d" % number,
            "_file": "logs/2026/12/%02d/part-%d.json" % (day, number % 4),
            "_ingest_time": "2026-12-24T09:00:00Z",
            "user": {"name": "user%d" % (number % 5), "id": number % 5},
            "action": "sign-in failed" if number % 3 == 0 else "sign-in ok",
            "src_ip": "198.51.100.%d" % (number % 50),
            "bytes": number * 10,
            "seen_at": "2026-12-%02dT10:00:00.500+05:30" % day,
            "note": "x" * 300 if number % 11 == 0 else "short note %d" % number,
        }
        if number % 11 == 0:
            event["_long"] = ["note"]   # as ingest writes it for a value of 255 bytes or more
        found.append(event)
    return found


def filled(profile="full", count=120, name="main", retention=None):
    engine = FakeEngine()
    engine.create_index(name, profile=profile)
    engine.ingest(name, events(count))
    if retention is not None:
        engine.set_retention(name, retention)
    return engine


def answers(engine, name, profile):
    """What a handful of different queries return, in a form that can be compared."""
    def run(body, start=None, end=None):
        found = engine.search([name], dict(body, track_total_hits=True), start, end)
        hits = sorted((hit["_source"]["_id"], sorted(hit["_source"].items(), key=str))
                      for hit in found["hits"]["hits"])
        return found["hits"]["total"]["value"], hits, found.get("aggregations")

    out = {
        "everything": run({"query": {"match_all": {}}, "size": 1000}),
        "bare phrase": run({"query": {"match_phrase": {"_all": {"query": "sign in failed"}}},
                            "size": 1000}) if PROFILES[profile].all_positions else None,
        "bare term": run({"query": {"match_phrase": {"_all": {"query": "user3"}}},
                          "size": 1000}),
        "stored timestamp": run({"query": {"match_phrase": {"_all": {
            "query": "2026-12-21T04:30:00.5Z"}}}, "size": 1000})
        if PROFILES[profile].all_positions else None,
        "time range": run({"query": {"range": {"_time": {"gte": "2026-12-21T00:00:00Z",
                                                          "lt": "2026-12-21T12:00:00Z"}}},
                           "size": 1000}),
        "number range": run({"query": {"range": {"bytes": {"gte": 200, "lt": 600}}},
                             "size": 1000}),
        "exists": run({"query": {"exists": {"field": "note"}}, "size": 0}),
        "long values": run({"query": {"term": {"_long": {"value": "note"}}}, "size": 1000}),
        "by user": run({"size": 0, "aggs": {"users": {"terms": {"field": "user.name",
                                                                 "size": 20}}}}),
        "by type": run({"size": 0, "aggs": {"types": {"terms": {"field": "_type"}}}}),
        "per day": run({"size": 0, "aggs": {"days": {"date_histogram": {
            "field": "_time", "fixed_interval": "1d"}}}}),
        "sum": run({"size": 0, "aggs": {"total": {"sum": {"field": "bytes"}}}}),
        "window": run({"query": {"match_all": {}}, "size": 1000}, 1797811200, 1797897600),
    }
    if PROFILES[profile].field_tokens:
        out["term filter"] = run({"query": {"term": {"user.name": {"value": "user2"}}},
                                  "size": 1000})
        out["field phrase"] = run({"query": {"match_phrase": {"action": {
            "query": "sign in ok"}}}, "size": 1000})
    return out


# ------------------------------------------------------------------------------ the plan


def test_the_plan_lists_every_index_with_its_count_settings_and_the_target_state():
    source = filled("lean", 50, retention=30)
    source.create_index("empty", profile="compact")
    source.set_commit_timeout("empty", 45)
    target = FakeEngine()
    target.create_index("main", profile="lean")
    before = copy.deepcopy(source.events("main"))

    plan = plan_move(ReadOnly(source), target)

    assert [entry["index"] for entry in plan] == ["empty", "main"]
    assert plan[0] == {"index": "empty", "documents": 0, "profile": "compact",
                       "retention_days": None, "commit_timeout_secs": 45,
                       "on_target": False, "target_documents": None, "action": "copy",
                       "reason": ""}
    assert plan[1]["documents"] == 50 and plan[1]["profile"] == "lean"
    assert plan[1]["retention_days"] == 30
    assert plan[1]["on_target"] is True and plan[1]["target_documents"] == 0
    assert plan[1]["action"] == "copy"
    assert target.list_indexes() == ["main"] and target.events("main") == []
    assert source.events("main") == before


def test_the_plan_says_skip_for_a_moved_index_and_differs_for_a_half_copied_one():
    source = filled(count=60)
    target = FakeEngine()
    move_all(ReadOnly(source), target)
    assert plan_move(source, target)[0]["action"] == "skip"

    target.delete_index("main")
    target.create_index("main")
    target.ingest("main", events(60)[:10])
    entry = plan_move(source, target)[0]
    assert entry["action"] == "differs" and entry["target_documents"] == 10
    assert "different number of events" in entry["reason"]


def test_a_dry_run_writes_nothing():
    source = filled(count=30)
    target = FakeEngine()
    found = move_all(ReadOnly(source), target, dry_run=True)
    assert found["dry_run"] is True and found["ok"] is True
    assert [entry["action"] for entry in found["indexes"]] == ["copy"]
    assert target.list_indexes() == []


# ------------------------------------------------------------------------------ the move


@pytest.mark.parametrize("profile", ["full", "lean", "compact"])
def test_after_a_move_both_engines_give_the_same_answers(profile):
    source = filled(profile, 240, retention=90)
    source.set_commit_timeout("main", 10)
    before = copy.deepcopy(source.events("main"))
    target = DerivesNothing()
    seen = []

    found = move_all(ReadOnly(source), target, page=50,
                     progress=lambda name, copied, total: seen.append((name, copied, total)))

    report = found["indexes"][0]
    assert found["ok"] is True and report["ok"] is True, report
    assert report["status"] == "moved" and report["differences"] == []
    assert report["source_documents"] == report["target_documents"] == 240
    assert report["copied"] == 240 and report["rejected"] == 0
    assert report["days_compared"] == 3 and report["day_differences"] == []
    assert target.index_caps("main") == source.index_caps("main")
    assert target.index_caps("main").profile == profile
    assert target.retention("main") == 90
    assert seen[-1] == ("main", 240, 240)
    assert [copied for _, copied, _ in seen] == sorted(copied for _, copied, _ in seen)
    assert len(seen) >= 240 // 50
    # The stored events are the same, field for field, and so is every answer.
    key = lambda event: event["_id"]  # noqa: E731
    assert sorted(target.events("main"), key=key) == sorted(source.events("main"), key=key)
    assert answers(target, "main", profile) == answers(source, "main", profile)
    assert answers(source, "main", profile)["bare term"][0] == 48
    assert answers(source, "main", profile)["long values"][0] == 22
    assert source.events("main") == before


def test_every_index_is_moved_and_an_empty_one_is_created_with_its_settings():
    source = filled("lean", 40)
    source.create_index("audit", profile="full")
    source.ingest("audit", events(25, days=1))
    source.create_index("quiet", profile="compact")
    source.set_retention("quiet", 7)
    target = FakeEngine()

    found = move_all(ReadOnly(source), target)

    assert found["ok"] is True
    assert [(report["index"], report["status"], report["target_documents"])
            for report in found["indexes"]] == [("audit", "moved", 25), ("main", "moved", 40),
                                                ("quiet", "moved", 0)]
    assert target.list_indexes() == ["audit", "main", "quiet"]
    assert target.index_caps("quiet").profile == "compact" and target.retention("quiet") == 7
    assert target.index_caps("main").profile == "lean"


def test_only_the_named_indexes_are_moved_and_an_unknown_name_is_an_error():
    source = filled(count=20)
    source.create_index("other")
    target = FakeEngine()
    found = move_all(ReadOnly(source), target, names=["main"])
    assert [report["index"] for report in found["indexes"]] == ["main"]
    assert target.list_indexes() == ["main"]
    with pytest.raises(MoveError) as caught:
        move_all(ReadOnly(source), target, names=["main", "nosuch"])
    assert "nosuch" in str(caught.value)


def test_many_events_with_one_timestamp_are_each_copied_once():
    source = FakeEngine()
    source.create_index("main")
    same = [{"_time": "2026-12-20T10:00:00Z", "_type": "custom:json", "_id": "id-%04d" % n,
             "n": n} for n in range(530)]
    source.ingest("main", same)
    target = FakeEngine()
    report = move_index(ReadOnly(source), target, "main", page=100)
    assert report["ok"] is True and report["copied"] == 530
    assert sorted(event["n"] for event in target.events("main")) == list(range(530))


def test_an_engine_that_returns_one_sort_value_is_read_without_loss():
    source = OneSortValue()
    source.create_index("main")
    source.ingest("main", events(400))
    target = FakeEngine()
    report = move_index(ReadOnly(source), target, "main", page=37)
    assert report["ok"] is True, report
    assert sorted(event["_id"] for event in target.events("main")) == \
        sorted(event["_id"] for event in source.events("main"))


def test_a_second_run_skips_what_is_there_and_copies_nothing():
    source = filled(count=90)
    target = FakeEngine()
    move_all(ReadOnly(source), target)
    again = move_all(ReadOnly(source), target)
    report = again["indexes"][0]
    assert again["ok"] is True and report["status"] == "skipped" and report["copied"] == 0
    assert len(target.events("main")) == 90


def test_a_move_that_stopped_between_two_days_goes_on_with_the_missing_days():
    source = filled(count=90)
    target = FakeEngine()
    target.create_index("main")
    first_day = [event for event in source.events("main")
                 if event["_time"].startswith("2026-12-20")]
    target.ingest("main", [target_document(event) for event in first_day])

    report = move_index(ReadOnly(source), target, "main")

    assert report["ok"] is True and report["status"] == "moved"
    assert report["copied"] == 90 - len(first_day)
    assert len(target.events("main")) == 90
    assert answers(target, "main", "full") == answers(source, "main", "full")


def test_a_half_copied_day_is_reported_and_left_alone_until_force_recreates_the_index():
    source = filled(count=90)
    target = FakeEngine()
    target.create_index("main")
    target.ingest("main", [target_document(event) for event in source.events("main")[:10]])

    found = move_all(ReadOnly(source), target)
    report = found["indexes"][0]
    assert found["ok"] is False and report["status"] == "differs" and report["ok"] is False
    assert report["copied"] == 0 and len(target.events("main")) == 10
    assert "force" in report["differences"][0]
    assert report["day_differences"][0]["day"] == "2026-12-20"

    forced = move_all(ReadOnly(source), target, force=True)
    assert forced["ok"] is True and forced["indexes"][0]["status"] == "moved"
    assert len(target.events("main")) == 90
    assert answers(target, "main", "full") == answers(source, "main", "full")


def test_an_index_with_another_profile_on_the_target_is_not_written_to():
    source = filled("lean", 20)
    target = FakeEngine()
    target.create_index("main", profile="full")
    report = move_index(ReadOnly(source), target, "main")
    assert report["status"] == "differs" and "profile" in report["differences"][0]
    assert target.events("main") == []
    assert move_index(ReadOnly(source), target, "main", force=True)["ok"] is True
    assert target.index_caps("main").profile == "lean"


def test_events_the_target_did_not_keep_are_found_by_the_verification():
    source = filled(count=300)
    target = Lossy()
    waits = []
    found = move_all(ReadOnly(source), target, settle_seconds=3, sleep=waits.append)
    report = found["indexes"][0]
    assert waits == [1.0, 1.0, 1.0]     # the count stood still for the three seconds
    assert found["ok"] is False and report["ok"] is False and report["status"] == "moved"
    assert report["source_documents"] == 300 and report["target_documents"] == 297
    assert "300" in report["differences"][0] and "297" in report["differences"][0]
    assert sum(row["source"] - row["target"] for row in report["day_differences"]) == 3


def test_the_count_is_asked_again_while_the_target_is_still_catching_up():
    class Slow(FakeEngine):
        """Events become searchable only after the count was asked a few times."""
        asked = 0

        def search(self, indexes, body, start=None, end=None):
            found = FakeEngine.search(self, indexes, body, start, end)
            if body.get("size") == 0 and "aggs" not in body:
                self.asked += 1
                if self.asked < 4:
                    found["hits"]["total"]["value"] = 0
            return found

    source = filled(count=40)
    target = Slow()
    waits = []
    report = move_index(ReadOnly(source), target, "main", settle_seconds=30,
                        sleep=waits.append)
    assert report["ok"] is True and waits == [1.0, 1.0, 1.0]


def test_a_failure_on_one_index_does_not_stop_the_others():
    class Refuses(FakeEngine):
        def ingest(self, name, events, commit="auto", retries=60):
            if name == "audit":
                raise EngineError("engine returned 500 for POST /audit/ingest: no space")
            return FakeEngine.ingest(self, name, events, commit, retries)

    source = filled(count=20)
    source.create_index("audit")
    source.ingest("audit", events(5))
    found = move_all(ReadOnly(source), Refuses())
    assert found["ok"] is False
    assert [(report["index"], report["status"]) for report in found["indexes"]] == \
        [("audit", "failed"), ("main", "moved")]
    assert "no space" in found["indexes"][0]["differences"][0]


def test_the_same_engine_object_is_refused():
    engine = filled(count=5)
    with pytest.raises(MoveError):
        move_all(engine, engine)


@pytest.mark.parametrize("force", [False, True])
def test_one_engine_reached_under_two_addresses_is_refused_before_anything_is_deleted(force):
    engine = filled(count=40)
    other_address = FakeEngine()
    other_address.__dict__ = engine.__dict__     # a second client of the same engine
    before = copy.deepcopy(engine.events("main"))

    with pytest.raises(MoveError) as caught:
        move_all(ReadOnly(engine), other_address, force=force)
    assert "same engine" in str(caught.value)
    with pytest.raises(MoveError):
        move_index(ReadOnly(engine), other_address, "main", force=True)

    assert engine.list_indexes() == ["main"]     # the index made for the check is gone
    assert engine.events("main") == before


def test_two_engines_are_told_apart_and_the_check_leaves_nothing_behind():
    source, target = filled(count=3), FakeEngine()
    assert same_engine(ReadOnly(source), target) is False
    assert source.list_indexes() == ["main"] and target.list_indexes() == []


# ------------------------------------------------------------------------- the document


def test_a_copied_event_is_the_stored_event_with_the_search_text_built_again():
    source = filled(count=12)
    stored = source.events("main")[0]
    made = target_document(stored)
    assert dict((key, value) for key, value in made.items() if key != "_all") == stored
    assert "_all" not in stored and "sign-in failed" in made["_all"]
    assert "x" * 300 in made["_all"] and made["_long"] == ["note"]
    assert made is not stored and "_all" not in source.events("main")[0]


def test_a_timestamp_is_found_by_its_stored_spelling_and_no_longer_as_it_was_written():
    # The engine stores `2026-12-20T10:00:00.500+05:30` as `2026-12-20T04:30:00.5Z` and
    # hands only that back, so the spelling as written cannot be copied into `_all`.
    source = filled(count=12)
    target = DerivesNothing()
    assert move_index(ReadOnly(source), target, "main")["ok"] is True

    def bare(engine, text):
        found = engine.search(["main"], {"query": {"match_phrase": {"_all": {"query": text}}},
                                         "size": 0, "track_total_hits": True})
        return found["hits"]["total"]["value"]

    assert bare(source, "2026-12-20T04:30:00.5Z") == bare(target, "2026-12-20T04:30:00.5Z") == 4
    assert bare(source, "20T10:00:00.500+05:30") == 4
    assert bare(target, "20T10:00:00.500+05:30") == 0
    by_field = {"query": {"range": {"seen_at": {"gte": "2026-12-20T04:30:00Z",
                                                "lt": "2026-12-20T04:30:01Z"}}}, "size": 0}
    assert source.search(["main"], by_field)["hits"]["total"]["value"] == 4
    assert target.search(["main"], by_field)["hits"]["total"]["value"] == 4


def test_long_value_paths_are_built_for_an_index_made_before_they_existed():
    source = FakeEngine()
    source.create_index("old")
    source.set_caps("old", PROFILES["full"]._replace(long_paths=False))
    source.ingest("old", [{"_time": "2026-12-20T10:00:00Z", "_id": "a", "note": "y" * 400},
                          {"_time": "2026-12-20T10:00:01Z", "_id": "b", "note": "short"}])
    assert all("_long" not in event for event in source.events("old"))
    target = FakeEngine()

    report = move_index(ReadOnly(source), target, "old")

    assert report["ok"] is True
    assert target.index_caps("old").long_paths is True
    found = target.search(["old"], {"query": {"term": {"_long": {"value": "note"}}}})
    assert [hit["_source"]["_id"] for hit in found["hits"]["hits"]] == ["a"]
