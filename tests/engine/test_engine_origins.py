"""`Engine.index_origins`: an index that is a copy says which index it is a copy of.

A copy made by `trailgrep.engine.move` is another index than its source: the engines
give them different identities (`index_uid`). Whoever wrote down how far it had got
with the source would take the copy for an index that holds nothing of it. So a copy
that verified is told what it is a copy of, and as of when, and keeps that with its
settings. A copy that did not verify is told nothing.

The move is run fake to fake; what an engine keeps is checked on the in-memory engine
and on the built-in one, in a folder and in a bucket.
"""

import os
import sys
import time

import pytest

from trailgrep.engine import EngineError
from trailgrep.engine.contract import MAX_ORIGINS, checked_origins
from trailgrep.engine.fake import FakeEngine
from trailgrep.engine.move import move_all, move_index

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
from test_chunk_faults import Place, event, ids  # noqa: E402
from test_engine_move import ReadOnly, events  # noqa: E402

ONE = [{"uid": "index-a", "at": 1798106400.5}]


class Fake(object):
    """The in-memory engine as a place: `open()` gives the one engine there is."""

    def __init__(self):
        self.engine = FakeEngine()

    def open(self):
        return self.engine


@pytest.fixture(params=["fake", "folder", "bucket"])
def place(request, tmp_path):
    return Fake() if request.param == "fake" else Place(tmp_path, request.param)


# ------------------------------------------------------------ what an engine keeps


def test_an_index_that_was_not_copied_names_no_origin(place):
    engine = place.open()
    engine.create_index("t")
    assert engine.index_origins("t") == []


def test_what_an_index_is_told_is_what_it_answers_from_then_on(place):
    engine = place.open()
    engine.create_index("t")
    engine.ingest("t", [event(1), event(2)])
    uid = engine.index_uid("t")

    engine.set_index_origins("t", ONE)
    assert engine.index_origins("t") == ONE
    assert place.open().index_origins("t") == ONE        # another process reads it too
    assert place.open().index_uid("t") == uid            # its own identity is as it was
    assert ids(place.open()) == ["1", "2"]               # and so are its events

    two = [{"uid": "index-b", "at": 1798106500.0}] + ONE
    place.open().set_index_origins("t", two)             # told again: in place of before
    assert place.open().index_origins("t") == two


def test_the_other_settings_stay_and_changing_them_keeps_the_origins(place):
    engine = place.open()
    engine.create_index("t", profile="lean")
    engine.set_retention("t", 30)
    engine.set_index_origins("t", ONE)
    assert engine.retention("t") == 30 and engine.index_caps("t").profile == "lean"
    place.open().set_retention("t", 90)
    assert place.open().index_origins("t") == ONE and place.open().retention("t") == 90


def test_an_index_that_is_deleted_and_created_again_names_no_origin(place):
    engine = place.open()
    engine.create_index("t")
    engine.set_index_origins("t", ONE)
    engine.delete_index("t")
    engine.create_index("t")
    assert place.open().index_origins("t") == []


def test_an_index_that_does_not_exist_is_a_404(place):
    engine = place.open()
    for call in (lambda: engine.index_origins("nosuch"),
                 lambda: engine.set_index_origins("nosuch", ONE)):
        with pytest.raises(EngineError) as failed:
            call()
        assert failed.value.status == 404
    assert not engine.index_exists("nosuch")             # asking made nothing


@pytest.mark.parametrize("origins", [
    "index-a", {"uid": "index-a", "at": 1.0}, ["index-a"], [{"uid": "index-a"}],
    [{"uid": "", "at": 1.0}], [{"uid": 7, "at": 1.0}], [{"uid": "index-a", "at": "now"}],
    [{"uid": "index-a", "at": True}], [{"uid": "index-a", "at": float("nan")}]],
    ids=["a text", "one entry", "a list of texts", "no time", "an empty text",
         "a number for the text", "a text for the time", "a truth for the time",
         "no number for the time"])
def test_what_is_no_list_of_origins_is_refused_and_nothing_is_changed(place, origins):
    engine = place.open()
    engine.create_index("t")
    engine.set_index_origins("t", ONE)
    with pytest.raises(EngineError) as failed:
        engine.set_index_origins("t", origins)
    assert failed.value.status == 400
    assert place.open().index_origins("t") == ONE


def test_the_nearest_origins_are_kept_and_no_more_than_the_limit(place):
    many = [{"uid": "index-%d" % number, "at": 1000.0 - number}
            for number in range(MAX_ORIGINS + 5)]
    assert checked_origins(many) == many[:MAX_ORIGINS]
    assert checked_origins([{"uid": "index-a", "at": 5}]) == [{"uid": "index-a", "at": 5.0}]
    engine = place.open()
    engine.create_index("t")
    engine.set_index_origins("t", many)
    assert place.open().index_origins("t") == many[:MAX_ORIGINS]


def test_settings_that_hold_something_else_there_name_no_origin(tmp_path):
    """Settings a person edited, or a later release wrote another way: no origin is
    made up from them, and the index is read as before."""
    place = Place(tmp_path, "folder")
    engine = place.open()
    engine.create_index("t")
    engine.ingest("t", [event(1)])
    engine.set_index_origins("t", ONE)
    import json
    from trailgrep.engine.chunk.store import META_FILE
    path = next((tmp_path / "chunks").rglob(META_FILE))
    settings = json.loads(path.read_text(encoding="utf-8"))
    assert settings["origins"] == ONE
    settings["origins"] = {"uid": "index-a"}
    path.write_text(json.dumps(settings), encoding="utf-8")
    assert place.open().index_origins("t") == [] and ids(place.open()) == ["1"]


# ---------------------------------------------------------------- what a move tells


def source_of(count=30, name="main"):
    engine = FakeEngine()
    engine.commits_immediately = True       # what the fake does, said for the move
    engine.create_index(name)
    engine.ingest(name, events(count))
    return engine


def test_a_copy_that_verified_is_told_its_source_and_the_moment_it_was_read_from():
    source, target = source_of(), FakeEngine()
    before = time.time()
    report = move_index(ReadOnly(source), target, "main")
    after = time.time()

    assert report["ok"] is True and report["origins_kept"] is True
    told = target.index_origins("main")
    assert [entry["uid"] for entry in told] == [source.index_uid("main")]
    assert before <= told[0]["at"] <= after
    assert report["origins"] == told and report["target_uid"] == target.index_uid("main")
    assert target.index_uid("main") != source.index_uid("main")
    assert source.index_origins("main") == []            # the source is as it was


def test_a_source_that_holds_events_back_is_taken_as_of_one_commit_timeout_earlier():
    """Such an engine may have accepted events, in the seconds before the move, that
    the move did not find. What was sent to it in that time is not said to be in
    the copy."""
    source, target = source_of(), FakeEngine()
    del source.commits_immediately
    source.set_commit_timeout("main", 45)
    before = time.time()
    assert move_index(ReadOnly(source), target, "main")["ok"] is True
    assert target.index_origins("main")[0]["at"] <= before - 45 + 1
    assert target.index_origins("main")[0]["at"] >= before - 46


def test_a_copy_of_a_copy_names_both_nearest_first():
    first, second, third = source_of(), FakeEngine(), FakeEngine()
    second.commits_immediately = True
    assert move_all(ReadOnly(first), second)["ok"] is True
    assert move_all(ReadOnly(second), third)["ok"] is True
    told = third.index_origins("main")
    assert [entry["uid"] for entry in told] == [second.index_uid("main"),
                                                first.index_uid("main")]
    assert told[0]["at"] >= told[1]["at"]
    assert told[1] == second.index_origins("main")[0]


def test_a_copy_that_did_not_verify_is_told_nothing():
    class Lossy(FakeEngine):
        def ingest(self, name, found, commit="auto", retries=60):
            found = list(found)
            FakeEngine.ingest(self, name, found[1:], commit, retries)
            return {"ingested": len(found), "rejected": 0}

    source, target = source_of(), Lossy()
    report = move_index(ReadOnly(source), target, "main", settle_seconds=0)
    assert report["ok"] is False and target.index_origins("main") == []
    assert "origins" not in report and "origins_kept" not in report


def test_an_index_with_other_events_on_the_target_is_told_nothing():
    source, target = source_of(), FakeEngine()
    target.create_index("main")
    target.ingest("main", events(7))
    report = move_index(ReadOnly(source), target, "main")
    assert (report["status"], report["ok"]) == ("differs", False)
    assert target.index_origins("main") == []


def test_an_index_that_is_found_there_and_compared_is_told_again_and_later():
    source, target = source_of(), FakeEngine()
    move_index(ReadOnly(source), target, "main")
    first = target.index_origins("main")
    again = move_index(ReadOnly(source), target, "main")
    assert (again["status"], again["ok"]) == ("skipped", True)
    told = target.index_origins("main")
    assert [entry["uid"] for entry in told] == [source.index_uid("main")]
    assert told[0]["at"] >= first[0]["at"]


def test_an_index_that_is_copied_whole_again_is_a_new_copy():
    source, target = source_of(), FakeEngine()
    move_index(ReadOnly(source), target, "main")
    first = target.index_uid("main")
    assert move_index(ReadOnly(source), target, "main", force=True)["ok"] is True
    assert target.index_uid("main") != first
    assert [entry["uid"] for entry in target.index_origins("main")] == [
        source.index_uid("main")]


def test_a_dry_run_tells_nothing():
    source, target = source_of(), FakeEngine()
    target.create_index("main")
    target.ingest("main", events(30))
    assert move_all(ReadOnly(source), target, dry_run=True)["ok"] is True
    assert target.index_origins("main") == []


def test_a_target_with_no_place_for_it_leaves_it_to_the_caller():
    class Plain(FakeEngine):
        index_origins = None
        set_index_origins = None

    source, target = source_of(), Plain()
    report = move_index(ReadOnly(source), target, "main")
    assert report["ok"] is True and report["origins_kept"] is False
    assert [entry["uid"] for entry in report["origins"]] == [source.index_uid("main")]
    assert report["target_uid"] == target.index_uid("main")


def test_a_target_that_cannot_write_it_down_has_an_index_that_did_not_verify():
    """The events are all there. The index is not called verified, so that nobody
    switches over to a copy that an ingest command would fill a second time; the
    next move compares it and tells it then."""
    class Refuses(FakeEngine):
        refuse = True

        def set_index_origins(self, name, origins):
            if self.refuse:
                raise EngineError("the settings cannot be written", status=503)
            FakeEngine.set_index_origins(self, name, origins)

    source, target = source_of(), Refuses()
    found = move_all(ReadOnly(source), target)
    report = found["indexes"][0]
    assert found["ok"] is False and report["ok"] is False
    assert report["target_documents"] == 30 and "could not be told" in report["differences"][0]
    assert target.index_origins("main") == []

    target.refuse = False
    again = move_all(ReadOnly(source), target)["indexes"][0]
    assert (again["status"], again["ok"], again["copied"]) == ("skipped", True, 0)
    assert [entry["uid"] for entry in target.index_origins("main")] == [
        source.index_uid("main")]


def test_a_source_that_cannot_say_what_its_index_is_hands_nothing_on():
    class Nameless(FakeEngine):
        index_uid = None

    source = Nameless()
    source.create_index("main")
    source.ingest("main", events(30))
    target = FakeEngine()
    report = move_index(source, target, "main")
    assert report["ok"] is True and "origins" not in report
    assert target.index_origins("main") == [] and report["notes"] == []


def test_the_built_in_engine_is_told_by_a_move_and_keeps_it(tmp_path):
    source = source_of()
    place = Place(tmp_path, "folder")
    report = move_index(ReadOnly(source), place.open(), "main")
    assert report["ok"] is True and report["origins_kept"] is True
    assert [entry["uid"] for entry in place.open().index_origins("main")] == [
        source.index_uid("main")]
    # And from the built-in engine on to the next one, with what it was told behind it.
    last = FakeEngine()
    assert move_index(place.open(), last, "main")["ok"] is True
    assert [entry["uid"] for entry in last.index_origins("main")] == [
        place.open().index_uid("main"), source.index_uid("main")]
