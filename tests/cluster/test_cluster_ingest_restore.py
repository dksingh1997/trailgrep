"""A job whose progress is gone is not a new job (`cluster.ingestnode`).

What a job wrote down can be lost, or be put back from a copy that is older than the
index. A job of this release on a chunk index with receipts keeps a record with the
index that says so. A job of a release before that record has none, and neither has a
job on an index without receipts or on another engine: a node took such a job for a
new one, read every file again, and stored every event a second time.

Each test says what must never happen. The holder of a part that has nothing written
down asks the index for events of its files before it reads one, and writes the first
checkpoint of the part before it sends the first request.
"""

import json
import os
import shutil
import threading
import time

import pytest

from trailgrep.cluster import ingestnode, writerlimits
from trailgrep.cluster.ingestnode import Claimer, job_status, run_node
from trailgrep.engine import EngineError
from trailgrep.engine.chunk import store as chunk_store
from trailgrep.engine.fake import FakeEngine
from trailgrep.objstore import LocalStore

from test_cluster_faults import (JOB, _states, apart, as_the_release_before, make_old, numbers,
                                 records, refused, run)
from test_cluster_ingest import (BATCH, INDEX, RULE, Clock, Counting, Killed, Mortal, engine_of,
                                 fill, killed_claimer, one_part, sequences, settings_of)
from test_ingest_support import cloudtrail_file, sample_event

ROOT = os.path.dirname(os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
SWITCH = "TRAILGREP_INGEST_CHECK_INDEX"
NAMES = "TRAILGREP_INGEST_CHECK_FILES"


def lose(folder, damage):
    """Lose what a job wrote down: its whole store, the state of its parts, or `job.json`."""
    if damage == "whole_job_store":
        shutil.rmtree(folder.parent)
    elif damage == "parts":
        shutil.rmtree(folder / "parts")
    else:
        (folder / "job.json").unlink()


class Listening(Counting):
    """An engine in front of another that keeps the searches it is asked."""

    def __init__(self, engine, **hooks):
        Counting.__init__(self, engine, **hooks)
        self.asked = []

    def search(self, indexes, body, *more, **options):
        self.asked.append((list(indexes), body))
        return self.engine.search(indexes, body, *more, **options)

    def names(self):
        """The file names of each question about a part, in the order they were asked."""
        found = []
        for _, body in self.asked:
            clauses = body["query"]["bool"]["filter"]
            if body.get("size") == 0 and "terms" in clauses[0]:
                found.append(clauses[0]["terms"]["_file"])
        return found


_RUNNER = ingestnode.IngestRunner


def ingested_at(monkeypatch, when):
    """Every event a node ingests from now on carries this ingest time."""
    monkeypatch.setattr(ingestnode, "IngestRunner",
                        lambda *given, **options: _RUNNER(*given, now=when, **options))


# ------------------------------------------------------------ what was lost before


@pytest.mark.parametrize("damage", ["whole_job_store", "parts", "job"])
def test_a_job_of_the_release_before_that_lost_its_progress_is_not_a_new_job(
        tmp_path, monkeypatch, damage):
    """Never: the events of a job that the release before ingested stored twice,
    because what it wrote down was lost before this release first opened it.

    Nothing with the index says that such a job wrote into it. The index itself
    does: it holds events of the files. What is left of the job says that it is an
    older one (`job.json`, or state without it), and the node asks. With the whole
    folder gone nothing says so, and only a node that always asks (2) refuses."""
    if damage == "whole_job_store":
        monkeypatch.setenv(SWITCH, "2")
    wanted = fill(tmp_path, objects=4, per_object=BATCH)
    settings = settings_of(tmp_path, partitions=2)
    assert run(settings)["events"] == len(wanted)
    as_the_release_before(tmp_path)
    assert records(tmp_path) == {}
    folder = tmp_path / "chunks" / "_ingest" / JOB
    lose(folder, damage)
    left = sorted(path.name for path in folder.glob("parts/*.state.json"))
    for _ in range(2):
        said = refused(run(settings), "StaleJob", "already holds", "nothing written down",
                       "--forget", SWITCH + "=0", "_ingest/" + JOB)
        assert "trail/2026/12/" in said, "it names a file the index holds"
        assert sequences(tmp_path) == wanted, "no event twice"
        assert sorted(path.name for path in folder.glob("parts/*.state.json")) == left, \
            "and nothing more is written down"


@pytest.mark.parametrize("damage", ["whole_job_store", "parts", "job"])
def test_a_job_of_version_one_that_lost_its_progress_is_not_a_new_job(tmp_path, damage):
    """The same for the oldest jobs, which knew neither their index nor a mark of
    their own, and for an engine that keeps nothing with its indexes."""
    wanted = fill(tmp_path, objects=4, per_object=BATCH)
    engine = FakeEngine()
    settings = apart(tmp_path, partitions=2)
    assert run(settings, engine)["events"] == len(wanted)
    make_old(tmp_path)
    lose(tmp_path / "state" / "ingest" / JOB, damage)
    for _ in range(2):
        refused(run(settings, engine), "StaleJob", "already holds", "--forget")
        assert numbers(engine) == wanted


@pytest.mark.parametrize("damage", ["whole_job_store", "parts", "job"])
def test_an_engine_without_records_refuses_a_job_that_lost_its_progress(tmp_path, damage):
    """Never: a job of this release on an engine that keeps no record with the index
    read again from the start after its state store was lost."""
    wanted = fill(tmp_path, objects=4, per_object=BATCH)
    engine = FakeEngine()
    settings = apart(tmp_path, partitions=2)
    assert run(settings, engine)["events"] == len(wanted)
    lose(tmp_path / "state" / "ingest" / JOB, damage)
    refused(run(settings, engine), "StaleJob", "already holds")
    assert numbers(engine) == wanted


def test_an_index_without_receipts_refuses_a_job_whose_parts_are_lost(tmp_path, monkeypatch):
    """Never: a part of a chunk index that has no receipts stored twice. The record
    such a part keeps with its index never names a publication, so a part without
    state looked like one that had published nothing."""
    monkeypatch.setattr(chunk_store, "RECEIPTS", False)
    wanted = fill(tmp_path, objects=4, per_object=BATCH)
    settings = settings_of(tmp_path, partitions=2)
    assert run(settings)["events"] == len(wanted)
    assert set(records(tmp_path).values()) == {ingestnode.NOTHING}
    shutil.rmtree(tmp_path / "chunks" / "_ingest" / JOB / "parts")
    refused(run(settings), "StaleJob", "already holds")
    assert sequences(tmp_path) == wanted


def test_a_job_folder_from_before_some_parts_were_started_is_refused(tmp_path):
    """A job folder of the release before, put back from a copy that is older than
    the index: the parts that were not started at the time of the copy have nothing
    written down, and the index holds their files."""
    wanted = fill(tmp_path, objects=8, per_object=BATCH)
    settings = settings_of(tmp_path, partitions=4)
    assert run(settings)["events"] == len(wanted)
    as_the_release_before(tmp_path)
    parts = tmp_path / "chunks" / "_ingest" / JOB / "parts"
    started = sorted(set(path.name.split(".")[0] for path in parts.glob("*.state.json")))
    assert len(started) >= 2, started
    for path in sorted(parts.glob(started[-1] + ".*")):
        path.unlink()
    report = run(settings)
    assert report["ok"] is False and report["events"] == 0, report
    assert any("StaleJob" in text and "already holds" in text for text in report["errors"])
    assert sequences(tmp_path) == wanted


# ------------------------------------------------------------------- the ways out


def test_the_job_goes_on_when_what_it_wrote_down_is_put_back(tmp_path, monkeypatch):
    """The refusal changes nothing that the way back needs: with the folder of the
    job as it was, the nodes go on, every event once."""
    monkeypatch.setenv(SWITCH, "2")     # the whole folder is lost: see above
    wanted = fill(tmp_path, objects=4, per_object=BATCH)
    settings = settings_of(tmp_path, partitions=2)
    assert run(settings)["events"] == len(wanted)
    as_the_release_before(tmp_path)
    root = tmp_path / "chunks" / "_ingest"
    shutil.copytree(root, tmp_path / "copy")
    shutil.rmtree(root)
    refused(run(settings), "StaleJob", "already holds")
    shutil.rmtree(root)
    shutil.copytree(tmp_path / "copy", root)
    fill(tmp_path, objects=1, start=4, per_object=BATCH)
    report = run(settings)
    assert report["ok"] is True and report["events"] == BATCH, report
    assert sequences(tmp_path) == wanted + list(range(4 * BATCH, 5 * BATCH))
    # Every part that holds events is held to the index from here on.
    assert records(tmp_path) and ingestnode.NOTHING not in records(tmp_path).values()


def test_forgetting_the_job_is_the_way_to_ingest_again_all_the_same(tmp_path, monkeypatch):
    """`--forget` says that every file is to be read again: the events the index held
    when the job was forgotten are not what the next nodes are stopped by. Events
    that were ingested after it are: a job that loses its progress once more is
    refused again."""
    wanted = fill(tmp_path, objects=4, per_object=BATCH)
    engine = FakeEngine()
    settings = apart(tmp_path, partitions=2)
    now = time.time()
    ingested_at(monkeypatch, now - 100)
    assert run(settings, engine)["events"] == len(wanted)
    shutil.rmtree(tmp_path / "state" / "ingest" / JOB / "parts")
    refused(run(settings, engine), "StaleJob", "already holds")

    found = ingestnode.forget_job(settings, engine=engine, clock=lambda: now - 50)
    assert found == {"job": JOB, "states": 0}
    folder = tmp_path / "state" / "ingest" / JOB
    assert json.loads((folder / "forgotten.json").read_text()) == {"at": now - 50}
    ingested_at(monkeypatch, now)
    report = run(settings, engine)
    assert report["ok"] is True and report["events"] == len(wanted), report
    assert numbers(engine) == sorted(wanted * 2), "twice, as it was asked for"
    assert json.loads((folder / "job.json").read_text())["forgotten"] == now - 50
    assert run(settings, engine)["events"] == 0

    # The progress of the job that was started over is lost as well.
    shutil.rmtree(folder / "parts")
    refused(run(settings, engine), "StaleJob", "already holds")
    assert numbers(engine) == sorted(wanted * 2)
    # So is `job.json`. What `--forget` left is still there, and still speaks only
    # for the events the index held when the job was forgotten.
    (folder / "job.json").unlink()
    refused(run(settings, engine), "StaleJob", "already holds")
    assert numbers(engine) == sorted(wanted * 2)


@pytest.mark.parametrize("switch", ["0", "1"])
@pytest.mark.parametrize("damage", ["whole_job_store", "parts", "job"])
def test_a_job_of_this_release_that_lost_its_progress_can_be_forgotten(
        tmp_path, monkeypatch, damage, switch):
    """A job of this release on an index with receipts is refused by the records it
    keeps with the index, whatever it lost, without a question to the index (also
    with the question switched off). The refusal says how to start over, and that
    way works whatever is left of the job."""
    monkeypatch.setenv(SWITCH, switch)
    wanted = fill(tmp_path, objects=4, per_object=BATCH)
    settings = settings_of(tmp_path, partitions=2)
    assert run(settings)["events"] == len(wanted)
    lose(tmp_path / "chunks" / "_ingest" / JOB, damage)
    engine = Listening(engine_of(tmp_path))
    try:
        said = refused(run(settings, engine), "StaleJob", "restore")
    finally:
        engine.close()
    assert engine.asked == [] and sequences(tmp_path) == wanted
    if damage != "parts":
        assert "--forget" in said and "stored a second time" in said
    ingestnode.forget_job(settings)
    assert records(tmp_path) == {}
    report = run(settings)
    assert report["ok"] is True and report["events"] == len(wanted), report
    assert sequences(tmp_path) == sorted(wanted * 2)


def test_a_job_of_another_name_over_the_same_files_has_to_be_told(tmp_path, monkeypatch):
    """A second job over files the index holds is what a job with lost progress looks
    like. It ingests them when it is told to: forgotten once, or started without the
    question."""
    monkeypatch.setenv(SWITCH, "2")     # under the default it ingests: see below
    wanted = fill(tmp_path, objects=2, per_object=BATCH)
    assert run(one_part(tmp_path))["ok"]
    second, third = one_part(tmp_path, job="second"), one_part(tmp_path, job="third")
    refused(run(second), "StaleJob", "a job of another name has ingested these files")
    ingestnode.forget_job(second)
    assert run(second)["events"] == len(wanted)
    refused(run(third), "StaleJob", "already holds")
    monkeypatch.setenv(SWITCH, "0")
    assert run(third)["events"] == len(wanted)
    assert sequences(tmp_path) == sorted(wanted * 3)
    # Asked or not, the part now has its checkpoint: it is not asked about again.
    monkeypatch.setenv(SWITCH, "2")
    assert run(third)["ok"] is True


def test_by_default_a_job_on_an_index_with_receipts_asks_nothing(tmp_path):
    """The records such a job keeps with its index tell what it stored: a new job
    is not asked about, and neither is a second job of another name over files the
    index holds, which ingests them as it always did."""
    wanted = fill(tmp_path, objects=4, per_object=BATCH)
    engine = Listening(engine_of(tmp_path))
    try:
        for job, partitions in ((JOB, 2), ("second", 4)):
            report = run(settings_of(tmp_path, job=job, partitions=partitions), engine)
            assert report["ok"] is True and report["events"] == len(wanted), report
    finally:
        engine.close()
    assert engine.asked == [], "not one search"
    assert sequences(tmp_path) == sorted(wanted * 2)


# -------------------------------------------------------------- a job that is new


def test_a_new_job_starts_on_an_index_that_holds_other_files(tmp_path, monkeypatch):
    """Only the files of the part count: an index that other jobs fill does not stop
    a job whose files it does not hold. A node that always asks (2) asks on an
    index with receipts too."""
    monkeypatch.setenv(SWITCH, "2")
    wanted = fill(tmp_path, objects=10, per_object=BATCH)
    first = settings_of(tmp_path, job="first", rule=dict(RULE, prefix="trail/2026/12/00/"))
    assert run(first)["events"] == 2 * BATCH
    engine = Listening(engine_of(tmp_path))
    try:
        other = settings_of(tmp_path, job="other", rule=dict(RULE, prefix="trail/2026/12/01/"))
        report = run(other, engine)
    finally:
        engine.close()
    assert report["ok"] is True and report["events"] == 2 * BATCH, report
    assert sorted(name for names in engine.names() for name in names) == [
        "trail/2026/12/01/file-001.json.gz", "trail/2026/12/01/file-006.json.gz"]
    assert len(sequences(tmp_path)) == 4 * BATCH == len(set(sequences(tmp_path)))
    assert len(wanted) == 10 * BATCH


def test_a_part_is_asked_about_once_and_never_after_its_first_checkpoint(tmp_path, monkeypatch):
    """The question holds the names of the files of one part, `TRAILGREP_INGEST_
    CHECK_FILES` at a time, and asks for an exact count. A part that has a checkpoint
    is not asked about: not for the files that arrive later, and not after its
    holder stopped."""
    monkeypatch.setenv(NAMES, "2")
    wanted = fill(tmp_path, objects=5, per_object=BATCH)
    engine = Listening(FakeEngine())
    settings = apart(tmp_path, partitions=1)
    assert run(settings, engine)["events"] == len(wanted)
    names = engine.names()
    assert [len(part) for part in names] == [2, 2, 1]
    assert sorted(name for part in names for name in part) == sorted(
        info.key for info in LocalStore(str(tmp_path / "source")).list("trail/"))
    for indexes, body in engine.asked:
        assert indexes == [INDEX]
        assert body["size"] == 0 and body["track_total_hits"] is True
        asked = body["query"]["bool"]
        assert list(asked) == ["filter"] and len(asked["filter"]) == 1
    del engine.asked[:]
    more = fill(tmp_path, objects=3, start=5, per_object=BATCH)
    assert run(settings, engine)["events"] == len(more)
    assert engine.asked == [], "the part has a checkpoint"
    assert numbers(engine) == wanted + more


def test_the_first_checkpoint_of_a_part_is_written_before_its_first_request(tmp_path):
    """What makes the question safe: a part without a checkpoint is one of which
    nothing was sent."""
    fill(tmp_path, objects=1, per_object=2 * BATCH)
    seen = []
    engine = Counting(engine_of(tmp_path), before={
        1: lambda: seen.append((_states(tmp_path), records(tmp_path), sorted(
            path.name for path in (tmp_path / "chunks" / "_ingest" / JOB / "parts").iterdir()
            if ".checkpoint." in path.name)))})
    try:
        assert run(one_part(tmp_path), engine)["ok"] is True
    finally:
        engine.close()
    (states, with_index, witnesses), = seen
    state, = states
    assert state["files"] == {} and state["v"] == ingestnode.STATE_VERSION
    assert "pending" not in state and "publication" not in state
    assert list(with_index.values()) == [ingestnode.NOTHING]
    assert len(witnesses) == 1
    status = job_status(one_part(tmp_path))
    assert (status["objects"], status["done"], status["partial"], status["left"]) == (1, 1, 0, 0)


# ------------------------------------------------- what must not look like a loss


def test_a_holder_that_dies_before_its_first_request_leaves_a_part_to_go_on_with(tmp_path):
    """Never: a part refused because its first holder stopped between its first
    checkpoint and its first request."""
    wanted = fill(tmp_path, objects=3, per_object=BATCH)
    clock = Clock()
    claimer, engine, _ = killed_claimer(tmp_path, clock, before=[1])
    claimer.open()
    with pytest.raises(Killed):
        claimer._pass(ingestnode._new_report())
    engine.close()
    assert sequences(tmp_path) == []
    clock.now += 70
    report = run(one_part(tmp_path), clock=clock)
    assert report["ok"] is True and report["events"] == len(wanted), report
    assert sequences(tmp_path) == wanted


def test_a_holder_that_dies_after_its_first_request_is_not_taken_for_a_loss(tmp_path):
    """Never: a refusal after an ordinary crash. An engine without receipts has
    stored the first request of a part when its holder dies before it wrote that
    down. The next holder finds events of the part's files in the index, and the
    first checkpoint of the part: it goes on, and sends that one request again as
    such an engine always could."""
    wanted = fill(tmp_path, objects=3, per_object=BATCH)
    clock = Clock()
    fake = FakeEngine()
    settings = apart(tmp_path, partitions=1)
    store = Mortal(LocalStore(str(tmp_path / "state")))

    def cut():
        store.dead = True

    claimer = Claimer(settings, threading.Event(), engine=Counting(fake, after={1: cut}),
                      state=(store, "ingest/%s/" % JOB), clock=clock)
    claimer.open()
    with pytest.raises(Killed):
        claimer._pass(ingestnode._new_report())
    assert len(numbers(fake)) == BATCH, "the first request is stored"
    states = sorted((tmp_path / "state" / "ingest" / JOB / "parts").glob("*.state.json"))
    assert [json.loads(path.read_text())["files"] for path in states] == [{}]

    clock.now += 70
    report = run(settings, fake, clock=clock)
    assert report["ok"] is True and report["events"] == len(wanted), report
    assert not any("StaleJob" in text for text in report["errors"])
    found = numbers(fake)
    assert sorted(set(found)) == wanted and len(found) == len(wanted) + BATCH


def test_a_part_whose_files_hold_no_event_is_not_taken_for_a_loss(tmp_path):
    """A part that lost its checkpoint and has nothing in the index is tried again,
    as before: there is nothing to store twice."""
    whole = cloudtrail_file([sample_event(number) for number in range(50)])
    LocalStore(str(tmp_path / "source")).put("trail/2026/12/00/broken.json.gz", whole[:16])
    assert run(one_part(tmp_path))["failed"] >= 1
    shutil.rmtree(tmp_path / "chunks" / "_ingest" / JOB / "parts")
    report = run(one_part(tmp_path))
    assert not any("StaleJob" in text for text in report["errors"]), report
    assert report["failed"] >= 1 and report["events"] == 0


# ------------------------------------------------------------ asking the index


def test_an_index_that_cannot_answer_is_not_taken_for_one_that_holds_nothing(tmp_path):
    """Never: a part read again because the index could not be asked, or answered
    for a part of itself. The pass fails like any other and is tried again."""
    wanted = fill(tmp_path, objects=2, per_object=BATCH)
    fake = FakeEngine()
    settings = apart(tmp_path, partitions=1)

    class Away(Counting):
        def search(self, indexes, body, *more, **options):
            raise EngineError("the engine is away", status=503)

    class InPart(Counting):
        def search(self, indexes, body, *more, **options):
            return dict(self.engine.search(indexes, body, *more, **options), partial=True)

    for kind, word in ((Away, "the engine is away"), (InPart, "a part of the index only")):
        claimer = Claimer(settings, threading.Event(), engine=kind(fake))
        claimer.open()
        with pytest.raises(EngineError, match=word):
            claimer._pass(ingestnode._new_report())
        assert numbers(fake) == []
        assert not list((tmp_path / "state" / "ingest" / JOB / "parts").glob("*.state.json"))
    assert run(settings, fake)["events"] == len(wanted)


def test_a_node_that_is_told_to_stop_while_it_asks_writes_nothing_down(tmp_path, monkeypatch):
    """Never: a first checkpoint for a part that was asked about in part. The next
    holder would not ask again."""
    monkeypatch.setenv(NAMES, "1")
    wanted = fill(tmp_path, objects=3, per_object=BATCH)
    fake = FakeEngine()
    stop = threading.Event()

    class Stopping(Listening):
        def search(self, indexes, body, *more, **options):
            stop.set()
            return Listening.search(self, indexes, body, *more, **options)

    engine = Stopping(fake)
    settings = apart(tmp_path, partitions=1)
    report = Claimer(settings, stop, engine=engine).run()
    assert report["ok"] is True and (report["events"], report["parts"]) == (0, 0), report
    assert len(engine.names()) == 1, "one question, and no more once it was told"
    assert not list((tmp_path / "state" / "ingest" / JOB / "parts").glob("*.state.json"))
    assert numbers(fake) == []
    assert run(settings, fake)["events"] == len(wanted)


def test_an_engine_that_cannot_be_searched_is_trusted(tmp_path):
    """As an engine that cannot tell what an index is (`index_uid`)."""
    wanted = fill(tmp_path, objects=2, per_object=BATCH)
    fake = FakeEngine()

    class Mute(Counting):
        search = None

    assert run(apart(tmp_path, partitions=1), Mute(fake))["events"] == len(wanted)
    assert numbers(fake) == wanted


def test_a_name_no_index_holds_as_a_whole_is_not_asked_about(tmp_path):
    """A file name of 255 bytes or more is in no engine's index as one word."""
    long_name = "trail/" + "/".join("d%02d-%s" % (n, "x" * 40) for n in range(7)) + "/a.json.gz"
    assert len(long_name) >= 255
    store = LocalStore(str(tmp_path / "source"))
    store.put(long_name, cloudtrail_file([sample_event(n) for n in range(5)]))
    store.put("trail/short.json.gz", cloudtrail_file([sample_event(5 + n) for n in range(5)]))
    engine = Listening(FakeEngine())
    assert run(apart(tmp_path, partitions=1), engine)["events"] == 10
    assert engine.names() == [["trail/short.json.gz"]]


# ----------------------------------------------------------------- the settings


@pytest.mark.parametrize("name, value", [(SWITCH, "3"), (SWITCH, "-1"), (SWITCH, "yes"),
                                         (NAMES, "0"), (NAMES, "10001"), (NAMES, "many")])
def test_a_setting_that_cannot_be_read_stops_the_node_before_it_does_anything(
        tmp_path, monkeypatch, name, value):
    fill(tmp_path, objects=1)
    monkeypatch.setenv(name, value)
    with pytest.raises(ValueError, match=name):
        run_node(settings_of(tmp_path))
    with pytest.raises(ValueError, match=name):
        Claimer(settings_of(tmp_path), threading.Event())
    assert not (tmp_path / "chunks").exists()


def test_the_settings_are_what_the_documents_say(monkeypatch):
    with open(os.path.join(ROOT, "docs", "architecture", "cluster-settings.json"),
              encoding="utf-8") as handle:
        documented = json.load(handle)["writers"]["worker_processes"]
    with open(os.path.join(ROOT, "docs", "site", "operations", "several-machines.md"),
              encoding="utf-8") as handle:
        page = handle.read()
    readers = {writerlimits.CHECK_INDEX: lambda: int(writerlimits.check_index()),
               writerlimits.CHECK_FILES: writerlimits.check_files}
    assert sorted(readers) == sorted([SWITCH, NAMES])
    for name, read in readers.items():
        monkeypatch.delenv(name, raising=False)
        entry = documented[name]
        assert read() == entry["default"], name
        assert "| `%s` | %d |" % (name, entry["default"]) in page, name
        low, high = entry["range"]
        for value in (low, high):
            monkeypatch.setenv(name, str(value))
            assert read() == value, name
        for value in (low - 1, high + 1):
            monkeypatch.setenv(name, str(value))
            with pytest.raises(ValueError, match=name):
                read()
        monkeypatch.delenv(name)
