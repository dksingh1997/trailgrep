"""What an ingest node (`cluster.ingestnode`) does when what it wrote down is not true
any more, and when a node that was held up writes late.

Each test says what must never happen. They came out of a review of failure modes: a
job reported success and ingested nothing into an index that had been deleted and
created again, a node that wrote to another engine skipped every file, a late write of
a former holder took back what the next holder had written down, and a file was
recorded as done on the word of an answer that did not account for its events. A
second review added: the content that replaced a file between its listing and its
read was ingested for the etag of the listing, and then again for its own.
"""

import json
import os
import shutil
import sys
import threading

import pytest

from trailgrep.cluster import ingestnode
from trailgrep.cluster.ingestnode import Claimer, job_status, partition_of
from trailgrep.engine import EngineError, open_engine
from trailgrep.engine.fake import FakeEngine
from trailgrep.ingest import DONE, FAILED, PARTIAL, FileRecord
from trailgrep.objstore import LocalStore, read_current
from trailgrep.objstore.lease import Lease

from test_cluster_ingest import (BATCH, INDEX, PER_OBJECT, RULE, Clock, Counting, Killed,
                                 engine_of, fill, killed_claimer, one_part, sequences,
                                 settings_of)
from test_ingest_support import cloudtrail_file, sample_event

HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.append(os.path.join(os.path.dirname(HERE), "cli"))     # for `cli_testlib`

JOB = "trail-job"


def apart(tmp_path, **changes):
    """Settings of a job that is kept in a store of its own, for an engine in memory."""
    return settings_of(tmp_path, state="file://" + str(tmp_path / "state"), **changes)


def run(settings, engine=None, **options):
    return Claimer(settings, threading.Event(), engine=engine, **options).run()


def job_folder(tmp_path, where="state"):
    folder = "ingest" if where == "state" else "_ingest"
    return os.path.join(str(tmp_path / where), folder, JOB)


def job_of(tmp_path, where="state"):
    with open(os.path.join(job_folder(tmp_path, where), "job.json"), encoding="utf-8") as handle:
        return json.load(handle)


def state_files(tmp_path, where="state"):
    """The state objects of the job: name to what it holds, as bytes."""
    root = os.path.join(job_folder(tmp_path, where), "parts")
    found = {}
    for name in sorted(os.listdir(root)) if os.path.isdir(root) else []:
        if name.endswith(".state.json"):
            with open(os.path.join(root, name), "rb") as handle:
                found[name] = handle.read()
    return found


def numbers(engine):
    """The `sequence` of every event of the index, sorted; [] when there is no index."""
    if not engine.index_exists(INDEX):
        return []
    found = engine.search([INDEX], {"query": {"match_all": {}}, "size": 10000,
                                    "track_total_hits": True})
    return sorted(hit["_source"]["sequence"] for hit in found["hits"]["hits"])


def refused(report, *words):
    """The report of a node that ingested nothing and said why."""
    assert report["ok"] is False and report["events"] == 0 and report["objects"] == 0, report
    assert report["errors"], report
    for word in words:
        assert word in report["errors"][0], report["errors"][0]
    return report["errors"][0]


class Blind(Counting):
    """An engine that cannot tell an index from one created again under its name:
    it has no `index_uid`."""

    index_uid = None


class Silent(Counting):
    """An engine whose `index_uid` answers that it cannot tell."""

    def index_uid(self, name):
        if not self.engine.index_exists(name):
            raise EngineError("index %r not found" % (name,), status=404)
        return None


# ----------------------------------------------------- the identity of an index (contract)


def test_the_engine_in_memory_gives_every_creation_of_an_index_another_identity():
    engine = FakeEngine()
    engine.create_index("trail")
    first = engine.index_uid("trail")
    assert isinstance(first, str) and first and engine.index_uid("trail") == first
    engine.ingest("trail", [{"_time": "2026-12-20T10:00:00Z", "_id": "1"}])
    assert engine.index_uid("trail") == first, "events do not change what the index is"
    engine.delete_index("trail")
    with pytest.raises(EngineError) as caught:
        engine.index_uid("trail")
    assert caught.value.status == 404
    engine.create_index("trail")
    assert engine.index_uid("trail") != first, "created again: another index"
    other = FakeEngine()
    other.add("trail", [])
    assert other.index_uid("trail") not in (first, engine.index_uid("trail"))


# ------------------------------------------------------- C01: the index was deleted


def test_a_job_does_not_report_success_for_an_index_that_is_gone(tmp_path):
    """Never: `ok` with nothing ingested, and a new, empty index, when the index the
    job wrote down its files for was deleted."""
    wanted = fill(tmp_path, objects=3)
    engine = FakeEngine()
    settings = apart(tmp_path)
    assert run(settings, engine)["events"] == len(wanted)
    before = (job_of(tmp_path), state_files(tmp_path))
    engine.delete_index(INDEX)

    said = refused(run(settings, engine), "StaleJob", "does not exist", "--forget", JOB)
    assert INDEX in said
    assert not engine.index_exists(INDEX), "no empty index is made for the job"
    assert (job_of(tmp_path), state_files(tmp_path)) == before, "nothing is written"
    status = job_status(settings, engine=engine)
    assert (status["done"], status["left"]) == (3, 0), "the status can still be read"


def test_a_job_does_not_trust_what_it_wrote_down_for_an_index_created_again(tmp_path):
    """Never: the files of a job left out of an index that was deleted and created
    again under the same name, with the job saying all is well."""
    wanted = fill(tmp_path, objects=3)
    engine = FakeEngine()
    settings = apart(tmp_path)
    assert run(settings, engine)["events"] == len(wanted)
    assert job_of(tmp_path)["index_uid"] == engine.index_uid(INDEX)
    engine.delete_index(INDEX)
    engine.create_index(INDEX)
    before = (job_of(tmp_path), state_files(tmp_path))

    refused(run(settings, engine), "StaleJob", "is not the one the job has ingested into",
            "--forget")
    assert numbers(engine) == [] and (job_of(tmp_path), state_files(tmp_path)) == before


def test_the_chunk_engine_job_of_an_index_that_was_deleted(tmp_path):
    """The check of the review, on the engine a deployment has by default."""
    wanted = fill(tmp_path, objects=1, per_object=3)
    settings = settings_of(tmp_path)
    assert run(settings)["events"] == len(wanted)
    engine_of(tmp_path).delete_index(INDEX)
    refused(run(settings), "StaleJob", "does not exist")
    assert not engine_of(tmp_path).index_exists(INDEX)
    status = job_status(settings)
    assert (status["done"], status["left"]) == (1, 0)


def test_the_chunk_engine_job_of_an_index_that_was_created_again(tmp_path):
    """Never: a chunk index that was deleted and created again taken for the one the
    job ingested into. Runs once the chunk engine can tell them apart."""
    engine = engine_of(tmp_path)
    if not callable(getattr(engine, "index_uid", None)):
        pytest.skip("the chunk engine has no index_uid: it cannot tell yet")
    wanted = fill(tmp_path, objects=2, per_object=3)
    settings = settings_of(tmp_path)
    assert run(settings)["events"] == len(wanted)
    first = engine.index_uid(INDEX)
    assert first is not None and job_of(tmp_path, "chunks")["index_uid"] == first
    engine.delete_index(INDEX)
    engine.create_index(INDEX)
    assert engine_of(tmp_path).index_uid(INDEX) != first
    refused(run(settings), "StaleJob", "--forget")
    assert sequences(tmp_path) == []
    ingestnode.forget_job(settings)
    assert run(settings)["events"] == len(wanted) and sequences(tmp_path) == wanted


def test_the_chunk_engine_job_and_an_index_of_the_same_name_under_another_root(tmp_path):
    """Never: an index of the same name in another folder taken for the one the job
    ingested into. Runs once the chunk engine can tell them apart."""
    if not callable(getattr(engine_of(tmp_path), "index_uid", None)):
        pytest.skip("the chunk engine has no index_uid: it cannot tell yet")
    wanted = fill(tmp_path, objects=2, per_object=3)
    state = "file://" + str(tmp_path / "state")
    assert run(settings_of(tmp_path, state=state))["events"] == len(wanted)
    elsewhere = str(tmp_path / "second")
    other = open_engine("chunk", elsewhere, scan_workers=0, search_nodes=())
    other.create_index(INDEX)
    refused(run(settings_of(tmp_path, state=state, engine_url=elsewhere)))
    found = other.search([INDEX], {"query": {"match_all": {}}, "size": 0,
                                   "track_total_hits": True})
    assert found["hits"]["total"]["value"] == 0


@pytest.mark.parametrize("kind", [Blind, Silent])
def test_an_engine_that_cannot_tell_still_refuses_an_index_that_is_gone(tmp_path, kind):
    """Never: success for a missing index, whatever the engine can tell. An engine
    that cannot tell one creation from another is trusted while the index exists:
    that is what it was before, and is said in the contract."""
    wanted = fill(tmp_path, objects=3)
    inner = FakeEngine()
    engine = kind(inner)
    settings = apart(tmp_path)
    assert run(settings, engine)["events"] == len(wanted)
    assert job_of(tmp_path)["index_uid"] is None
    inner.delete_index(INDEX)
    refused(run(settings, engine), "StaleJob", "does not exist")
    assert not inner.index_exists(INDEX)
    inner.create_index(INDEX)
    report = run(settings, engine)
    assert report["ok"] is True and report["events"] == 0, "it cannot know"


def test_a_job_that_has_ingested_nothing_gets_its_index_made_again(tmp_path):
    """Refusing is for what is written down as done. A job without that loses nothing
    when the index is made again, and takes the new one for its own."""
    engine = FakeEngine()
    settings = apart(tmp_path)
    assert run(settings, engine)["ok"] is True          # no file yet: nothing written down
    first = job_of(tmp_path)["index_uid"]
    engine.delete_index(INDEX)
    wanted = fill(tmp_path, objects=3)
    report = run(settings, engine)
    assert report["ok"] is True and report["events"] == len(wanted)
    assert numbers(engine) == wanted
    assert job_of(tmp_path)["index_uid"] == engine.index_uid(INDEX) != first


def test_an_index_that_is_replaced_while_a_node_runs_stops_the_node(tmp_path):
    """Never: a node that goes on taking parts after the index was replaced under it.
    It looks each time it takes a part, and stops at once: trying again finds the same."""
    fill(tmp_path, objects=12)
    engine = FakeEngine()
    settings = apart(tmp_path, partitions=4, batch_events=10000)
    keys = [info.key for info in LocalStore(str(tmp_path / "source")).list("trail/")]
    assert len(set(partition_of(key, 4) for key in keys)) >= 2

    def replace():
        engine.delete_index(INDEX)
        engine.create_index(INDEX)

    counting = Counting(engine, after={1: replace})
    report = run(settings, counting)
    assert report["ok"] is False and report["parts"] == 1, report
    assert len(report["errors"]) == 1 and "StaleJob" in report["errors"][0]
    assert "is not the one the job has ingested into" in report["errors"][0]
    assert counting.requests == 1 and numbers(engine) == []

    # And an index that is deleted and not made again.
    ingestnode.forget_job(settings, engine=engine)
    counting = Counting(engine, after={1: lambda: engine.delete_index(INDEX)})
    report = run(settings, counting)
    assert report["ok"] is False and "does not exist any more" in report["errors"][0]
    assert counting.requests == 1 and not engine.index_exists(INDEX)


# ------------------------------------------------- state written before this was known


def make_old(tmp_path):
    """Turn the job in the state store into one as the release before wrote it: no
    index, no destination and no mark in `job.json`, one `pNNNN.state.json` a part."""
    root = job_folder(tmp_path)
    job = job_of(tmp_path)
    old = dict((name, job[name]) for name in ("partitions", "source", "prefix", "rule",
                                                "created"))
    old["v"] = 1
    with open(os.path.join(root, "job.json"), "w", encoding="utf-8") as handle:
        json.dump(old, handle)
    for name, body in state_files(tmp_path).items():
        said = json.loads(body.decode("utf-8"))
        del said["epoch"]
        said["v"] = 1
        os.unlink(os.path.join(root, "parts", name))
        with open(os.path.join(root, "parts", name.split(".")[0] + ".state.json"), "w",
                  encoding="utf-8") as handle:
            json.dump(said, handle)


def test_a_job_of_the_release_before_goes_on_and_learns_its_index(tmp_path):
    """Never: a job that was running before the upgrade ingested twice, or refused."""
    wanted = fill(tmp_path, objects=6)
    engine = FakeEngine()
    settings = apart(tmp_path, partitions=2)
    assert run(settings, engine)["events"] == len(wanted)
    make_old(tmp_path)
    assert sorted(state_files(tmp_path)) == ["p0000.state.json", "p0001.state.json"]

    report = run(settings, engine)
    assert report["ok"] is True and (report["events"], report["parts"]) == (0, 0)
    job = job_of(tmp_path)
    assert job["v"] == ingestnode.STATE_VERSION
    assert job["index_uid"] == engine.index_uid(INDEX)
    assert job["destination"].startswith("chunk ")
    status = job_status(settings, engine=engine)
    assert (status["done"], status["left"], status["events"]) == (6, 0, len(wanted))

    # What it wrote down then is read by the holder that goes on, and replaced by its own.
    more = fill(tmp_path, objects=6, start=6)
    report = run(settings, engine)
    assert report["ok"] is True and report["events"] == len(more)
    assert numbers(engine) == wanted + more
    assert all(".g0" in name for name in state_files(tmp_path)), sorted(state_files(tmp_path))
    assert job_status(settings, engine=engine)["done"] == 12

    # From now on it is held to the index it has learnt.
    engine.delete_index(INDEX)
    engine.create_index(INDEX)
    refused(run(settings, engine), "StaleJob")


def test_a_job_of_the_release_before_whose_index_is_gone_is_refused(tmp_path):
    wanted = fill(tmp_path, objects=3)
    engine = FakeEngine()
    settings = apart(tmp_path)
    assert run(settings, engine)["events"] == len(wanted)
    make_old(tmp_path)
    engine.delete_index(INDEX)
    refused(run(settings, engine), "StaleJob", "does not exist")
    assert job_of(tmp_path)["v"] == 1 and not engine.index_exists(INDEX)


def test_a_job_of_a_later_release_is_left_alone(tmp_path):
    fill(tmp_path, objects=2)
    engine = FakeEngine()
    settings = apart(tmp_path)
    assert run(settings, engine)["ok"] is True
    later = ingestnode.STATE_VERSION + 1
    job = dict(job_of(tmp_path), v=later)
    with open(os.path.join(job_folder(tmp_path), "job.json"), "w", encoding="utf-8") as handle:
        json.dump(job, handle)
    before = state_files(tmp_path)
    refused(run(settings, engine), "another release", "its version is %d" % later)
    assert job_of(tmp_path)["v"] == later and state_files(tmp_path) == before


def tree(folder):
    """Every file under a folder: its path from there to what it holds."""
    return dict((str(path.relative_to(folder)), path.read_bytes())
                for path in sorted(folder.rglob("*")) if path.is_file())


def records(tmp_path):
    """The records a job keeps with its chunk index: name to value."""
    return dict((path.name, path.read_bytes())
                for path in sorted((tmp_path / "chunks").rglob("ingested.*")))


def as_the_release_before(tmp_path):
    """Turn the job under `chunks/_ingest` into one as the public release before this
    one left it (version 2): `job.json` says 2, a state object names no publication,
    and there is neither a witness of a checkpoint nor a record with the index."""
    chunks = tmp_path / "chunks"
    root = chunks / "_ingest" / JOB
    job = json.loads((root / "job.json").read_text(encoding="utf-8"))
    (root / "job.json").write_text(json.dumps(dict(job, v=2), sort_keys=True),
                                   encoding="utf-8")
    for path in sorted((root / "parts").iterdir()):
        if path.name.endswith(".state.json"):
            said = json.loads(path.read_text(encoding="utf-8"))
            said["v"] = 2
            for name in ("publication", "publishing"):
                said.pop(name, None)
            path.write_text(json.dumps(said, sort_keys=True, separators=(",", ":")),
                            encoding="utf-8")
        elif ".checkpoint." in path.name:
            path.unlink()
    for path in list(chunks.rglob("ingested.*")):
        path.unlink()


def test_a_job_says_which_release_wrote_it_in_every_object(tmp_path):
    """Version 3: what the public release before this one (it knows 1 and 2) reads in
    `job.json` before it does anything else."""
    fill(tmp_path, objects=1, per_object=3 * BATCH)
    _ingest_batches(tmp_path, 1)
    root = tmp_path / "chunks" / "_ingest" / JOB
    assert ingestnode.STATE_VERSION == 3 and ingestnode._KNOWN_VERSIONS == (1, 2, 3)
    assert json.loads((root / "job.json").read_text(encoding="utf-8"))["v"] == 3
    states = list((root / "parts").glob("*.state.json"))
    assert states and all(json.loads(path.read_text(encoding="utf-8"))["v"] == 3
                          for path in states)


def test_the_release_before_refuses_a_job_this_release_has_worked_on(tmp_path, monkeypatch):
    """Never: a node of the release before going on with a job of this one.

    It would remove the state object of this release and write one that names no
    publication, next to a witness and a record with the index it knows nothing of:
    this release would then refuse the part for good, although nothing was lost.
    What stops it is the version in `job.json`: the release before knows 1 and 2.
    Here as a roll-back goes: this release, the release before, this release."""
    wanted = fill(tmp_path, objects=1, per_object=4 * BATCH + 3)
    _ingest_batches(tmp_path, 2)
    chunks = tmp_path / "chunks"
    before = tree(chunks / "_ingest"), records(tmp_path)
    with monkeypatch.context() as earlier:
        earlier.setattr(ingestnode, "_KNOWN_VERSIONS", (1, 2))
        refused(run(one_part(tmp_path)), "another release",
                "its version is 3, and this release knows 1 and 2")
    assert (tree(chunks / "_ingest"), records(tmp_path)) == before, "it changed nothing"
    assert sequences(tmp_path) == wanted[:2 * BATCH]

    report = run(one_part(tmp_path))
    assert report["ok"] is True and report["events"] == len(wanted) - 2 * BATCH, report
    assert run(one_part(tmp_path))["events"] == 0
    assert sequences(tmp_path) == wanted, "every event once"


def test_a_job_of_the_public_release_before_becomes_one_of_this_release(tmp_path):
    """A job of version 2 is taken over as it is, and says 3 from the first start
    on: from then the release before refuses it."""
    wanted = fill(tmp_path, objects=1, per_object=3 * BATCH + 7)
    _ingest_batches(tmp_path, 1)
    as_the_release_before(tmp_path)
    root = tmp_path / "chunks" / "_ingest" / JOB
    assert json.loads((root / "job.json").read_text(encoding="utf-8"))["v"] == 2
    report = run(one_part(tmp_path))
    assert report["ok"] is True and report["events"] == len(wanted) - BATCH, report
    assert json.loads((root / "job.json").read_text(encoding="utf-8"))["v"] == 3
    state, = (root / "parts").glob("*.state.json")
    assert json.loads(state.read_text(encoding="utf-8"))["v"] == 3
    assert sequences(tmp_path) == wanted


# ------------------------------------------------------------------- starting over


def test_forgetting_a_job_is_the_way_to_ingest_everything_again(tmp_path):
    wanted = fill(tmp_path, objects=6)
    engine = FakeEngine()
    settings = apart(tmp_path)
    assert run(settings, engine)["events"] == len(wanted)
    old = job_of(tmp_path)
    engine.delete_index(INDEX)
    refused(run(settings, engine), "--forget")

    found = ingestnode.forget_job(settings, engine=engine)
    assert found == {"job": JOB, "states": len(set(
        partition_of(info.key, 8) for info in LocalStore(str(tmp_path / "source")).list()))}
    assert state_files(tmp_path) == {}
    assert not os.path.exists(os.path.join(job_folder(tmp_path), "job.json"))
    assert not engine.index_exists(INDEX), "the index is not its business"

    report = run(settings, engine)
    assert report["ok"] is True and report["events"] == len(wanted)
    assert numbers(engine) == wanted
    new = job_of(tmp_path)
    assert new["epoch"] and new["epoch"] != old["epoch"]
    assert new["index_uid"] == engine.index_uid(INDEX) != old["index_uid"]
    # Forgetting what is not there is fine.
    assert ingestnode.forget_job(apart(tmp_path, job="never"), engine=engine)["states"] == 0


def test_a_job_is_not_forgotten_while_a_node_works_on_it(tmp_path):
    """Never: the progress of a job removed under a node that is writing it."""
    fill(tmp_path, objects=3)
    engine = FakeEngine()
    settings = apart(tmp_path, partitions=1)
    assert run(settings, engine)["ok"] is True
    before = (job_of(tmp_path), state_files(tmp_path))
    store = LocalStore(str(tmp_path / "state"))
    lease = Lease(store, "ingest/%s/parts/p0000" % JOB, "a-node-at-work")
    assert lease.take()
    with pytest.raises(ValueError) as caught:
        ingestnode.forget_job(settings, engine=engine)
    assert "a-node-at-work" in str(caught.value) and "stop every node" in str(caught.value)
    assert (job_of(tmp_path), state_files(tmp_path)) == before
    lease.release()
    assert ingestnode.forget_job(settings, engine=engine)["states"] == 1


def test_what_a_held_up_node_writes_after_the_job_was_forgotten_is_not_read(tmp_path):
    """Never: files left out of the index because a node that was held up wrote its
    old progress back after the job was forgotten."""
    wanted = fill(tmp_path, objects=6)
    engine = FakeEngine()
    settings = apart(tmp_path, partitions=1)
    assert run(settings, engine)["events"] == len(wanted)
    late = state_files(tmp_path)
    assert len(late) == 1
    engine.delete_index(INDEX)
    ingestnode.forget_job(settings, engine=engine)
    for name, body in late.items():         # the write that was on its way arrives
        with open(os.path.join(job_folder(tmp_path), "parts", name), "wb") as handle:
            handle.write(body)

    report = run(settings, engine)
    assert report["ok"] is True and report["events"] == len(wanted)
    assert numbers(engine) == wanted
    left = state_files(tmp_path)
    assert len(left) == 1, "the holder removed what the old job had written"
    assert json.loads(list(left.values())[0].decode("utf-8"))["epoch"] == \
        job_of(tmp_path)["epoch"]


def test_a_node_that_was_left_running_when_its_job_was_forgotten_stops(tmp_path):
    """Never: a node that knows the job as it was removes or ignores what the nodes
    of the job as it is now wrote down, and ingests the files again."""
    wanted = fill(tmp_path, objects=6)
    engine = FakeEngine()
    settings = apart(tmp_path, partitions=2)
    left_running = Claimer(settings, threading.Event(), engine=engine)
    left_running.open()
    ingestnode.forget_job(settings, engine=engine)
    assert run(settings, engine)["events"] == len(wanted)       # the job as it is now
    before = state_files(tmp_path)

    with pytest.raises(ingestnode.StaleJob) as caught:
        left_running._pass(ingestnode._new_report())
    assert "was forgotten" in str(caught.value) and "Start the node again" in str(caught.value)
    assert state_files(tmp_path) == before and numbers(engine) == wanted
    # Started again it reads the job as it is now, and finds nothing left to do.
    report = left_running.run()
    assert report["ok"] is True and report["events"] == 0


def test_the_command_line_says_how_to_start_over_and_does_it(tmp_path):
    from cli_testlib import Cli, one_error
    from trailgrep.cli.context import _default_engine

    folder = tmp_path / "logs"
    from test_ingest_support import cloudtrail_file, sample_event
    for number in range(4):
        path = folder / ("file-%03d.json.gz" % number)
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_bytes(cloudtrail_file([sample_event(number * 10 + offset)
                                          for offset in range(10)]))
    cli = Cli(tmp_path, engine_factory=_default_engine)
    cli.env.update({"TRAILGREP_ENGINE": "chunk", "TRAILGREP_CHUNK_SCAN_WORKERS": "0",
                    "TRAILGREP_INGEST_WORKERS": "1"})
    words = ("node", "ingest", str(folder), "--source", "aws:cloudtrail", "--index", "trail",
             "--all-files")

    def count():
        engine = open_engine("chunk", os.path.join(cli.data_dir, "chunks"), scan_workers=0,
                             search_nodes=())
        if not engine.index_exists("trail"):
            return None
        return engine.search(["trail"], {"query": {"match_all": {}}, "size": 0,
                                         "track_total_hits": True})["hits"]["total"]["value"]

    assert "Ingested 4 files, 40 events" in cli.ok(*words).out and count() == 40
    open_engine("chunk", os.path.join(cli.data_dir, "chunks"), scan_workers=0,
                search_nodes=()).delete_index("trail")
    said = one_error(cli.run(*words), 1, "The node stopped: the index trail does not exist",
                     "--forget")
    assert "start the node again to go on" not in said, "it would find the same"
    assert count() is None, "no empty index is made"

    result = cli.ok(*(words + ("--forget",)))
    assert "Forgot what the job" in result.out and "Nothing was ingested" in result.out
    assert count() is None, "--forget ingests nothing"
    assert "Ingested 4 files, 40 events" in cli.ok(*words).out and count() == 40
    # With nothing wrong, --forget still only forgets: the files are read again after it.
    forgot = cli.ok(*(words + ("--forget", "--json"))).json()
    assert forgot["states"] >= 1 and forgot["index"] == "trail" and count() == 40


# ------------------------------------------------- C02: a node that writes elsewhere


def test_a_node_that_writes_to_another_engine_does_not_share_the_job(tmp_path):
    """Never: a node that was pointed at another engine skips every file because the
    job wrote them down as done for the first one."""
    wanted = fill(tmp_path, objects=3)
    first, second = FakeEngine(), FakeEngine()
    settings = apart(tmp_path)
    assert run(settings, first)["events"] == len(wanted)
    before = (job_of(tmp_path), state_files(tmp_path))

    # The index is not there at all.
    refused(run(settings, second), "StaleJob", "does not exist")
    assert not second.index_exists(INDEX), "nothing is made in the other engine"
    # An index of that name is there: it is not the one the job ingested into.
    second.create_index(INDEX)
    refused(run(settings, second), "StaleJob", "is not the one the job has ingested into")
    assert numbers(second) == [] and (job_of(tmp_path), state_files(tmp_path)) == before
    # The first engine is still the job's.
    report = run(settings, first)
    assert report["ok"] is True and report["events"] == 0


def test_the_chunk_engine_job_and_a_node_with_another_folder(tmp_path):
    """The check of the review: the same state, another address of the chunk engine."""
    wanted = fill(tmp_path, objects=1, per_object=3)
    state = "file://" + str(tmp_path / "state")
    assert run(settings_of(tmp_path, state=state))["events"] == len(wanted)
    elsewhere = str(tmp_path / "second")
    refused(run(settings_of(tmp_path, state=state, engine_url=elsewhere)), "StaleJob")
    assert not os.path.isdir(os.path.join(elsewhere, INDEX)), "no index is made there"


@pytest.mark.parametrize("kind", [Blind, Silent])
def test_where_a_node_writes_is_part_of_what_the_nodes_agree_on(tmp_path, kind):
    """Never: two nodes with two engine addresses on one job, when the engine cannot
    say that both reach the same index."""
    wanted = fill(tmp_path, objects=3)
    first, second = FakeEngine(), FakeEngine()
    second.create_index(INDEX)
    assert run(apart(tmp_path), kind(first))["events"] == len(wanted)
    assert job_of(tmp_path)["destination"] == "chunk " + str(tmp_path / "chunks")
    report = run(apart(tmp_path, engine_url=str(tmp_path / "other")), kind(second))
    said = refused(report, "another destination", "--job")
    assert "ValueError" in said and numbers(second) == []
    # Another kind of engine at the same address is another destination too.
    report = run(apart(tmp_path, engine="quickwit", engine_url="http://search.example:7280"),
                 kind(second))
    refused(report, "another destination")


def test_the_address_does_not_matter_when_the_engine_says_it_is_the_same_index(tmp_path):
    """Two nodes may reach one engine at two addresses. Never: a node refused although
    the engine says its index is the one the job ingested into."""
    wanted = fill(tmp_path, objects=3)
    engine = FakeEngine()
    assert run(apart(tmp_path), engine)["events"] == len(wanted)
    more = fill(tmp_path, objects=2, start=3)
    report = run(apart(tmp_path, engine_url=str(tmp_path / "the-same-by-another-name")),
                 engine)
    assert report["ok"] is True and report["events"] == len(more)
    assert job_of(tmp_path)["destination"] == "chunk " + str(tmp_path / "chunks")


def test_what_is_written_of_the_destination_holds_no_secret(tmp_path):
    settings = apart(tmp_path, engine="quickwit",
                     engine_url="https://writer:a-secret@Search.Example:7280/?token=abc")
    assert ingestnode._destination(settings) == "quickwit https://search.example:7280"
    settings = apart(tmp_path, engine_url="s3://bucket/chunks/?region=eu-west-1")
    assert ingestnode._destination(settings) == "chunk s3://bucket/chunks"


def test_a_node_with_other_settings_makes_no_index(tmp_path):
    """The settings are compared before anything is made: never an index left behind
    by a node that was refused."""
    fill(tmp_path, objects=2)
    engine = FakeEngine()
    assert run(apart(tmp_path), engine)["ok"] is True
    report = run(apart(tmp_path, rule=dict(RULE, index="other")), engine)
    refused(report, "another rule", "--job")
    assert engine.list_indexes() == [INDEX]


# ------------------------------------------------ C06: a write that arrives late


def part_state(store, generation=0, key="parts/p0000.state.json"):
    return ingestnode._PartState(store, key, "r1", generation=generation)


class Held(object):
    """A store whose next `put` arrives only after `first` has happened: the write of
    a holder that was held up between deciding to write and the store taking it."""

    def __init__(self, store):
        self.store = store
        self.first = None

    def put(self, key, data):
        first, self.first = self.first, None
        if first is not None:
            first()
        return self.store.put(key, data)

    def __getattr__(self, name):
        return getattr(self.store, name)


def test_a_late_write_cannot_take_back_what_was_written_after_it(tmp_path):
    """The check of the review, as it stands there: two writers of one part without a
    lease between them. Never: progress of 20 events read as 10 afterwards."""
    store = Held(LocalStore(str(tmp_path / "state")))
    old = ingestnode._PartState(store, "part.json", "r")
    new = ingestnode._PartState(store, "part.json", "r")
    store.first = lambda: new.progress([("object", "etag", 20)])
    old.progress([("object", "etag", 10)])
    seen = ingestnode._PartState(store, "part.json", "r").load()
    assert seen.get("r", "object", "etag").events == 20


@pytest.mark.parametrize("order", ["the old write last", "the new write last"])
def test_a_former_holder_cannot_undo_the_next_holder(tmp_path, order):
    """Never: what the holder of a part wrote down replaced by what the holder before
    it knew, when that one's write arrives late. In both orders."""
    plain = LocalStore(str(tmp_path / "state"))
    store = Held(plain)
    old = part_state(store, 1).load()
    old.progress([("a", "e1", 10)])                 # written while it had the lease
    new = part_state(plain, 2).load()               # the next holder starts from there
    assert new.get("r1", "a", "e1").events == 10

    def next_holder():
        new.put(FileRecord(rule_id="r1", key="a", etag="e1", status=DONE, events=30))
        new.put(FileRecord(rule_id="r1", key="b", etag="e2", status=DONE, events=5))
        new.progress([("c", "e3", 7)])

    if order == "the old write last":
        store.first = next_holder
        old.progress([("a", "e1", 20)])             # on its way when the lease ran out
    else:
        old.progress([("a", "e1", 20)])
        next_holder()

    seen = part_state(plain).load()
    assert (seen.get("r1", "a", "e1").status, seen.get("r1", "a", "e1").events) == (DONE, 30)
    assert seen.get("r1", "b", "e2").status == DONE, "a file the old holder never knew of"
    assert seen.get("r1", "c", "e3").events == 7
    # Each wrote its own object. The new holder removed the old one's once its own
    # held what it had read there; a late write puts it back, beside the new one.
    names = [info.key.split("/")[-1] for info in plain.list("parts/")]
    late = ["p0000.g0000000001.state.json"] if order == "the old write last" else []
    assert names == late + ["p0000.g0000000002.state.json"]
    # The next holder to come reads what is there, and leaves one object: its own.
    third = part_state(plain, 3).load()
    third.progress([("c", "e3", 9)])
    assert [info.key for info in plain.list("parts/")] == ["parts/p0000.g0000000003.state.json"]
    seen = part_state(plain).load()
    assert seen.get("r1", "a", "e1").status == DONE and seen.get("r1", "c", "e3").events == 9


def test_a_holder_that_lost_its_lease_writes_nothing(tmp_path):
    store = LocalStore(str(tmp_path / "state"))
    old = part_state(store, 1).load()
    old.writable = lambda: False
    old.progress([("a", "e1", 10)])
    assert list(store.list("parts/")) == []


def test_what_two_holders_wrote_of_one_file_is_the_further_of_the_two():
    def record(status, events, attempts=0, etag="e1", updated=100.0):
        return FileRecord(rule_id="r1", key="a", etag=etag, status=status, events=events,
                          attempts=attempts, updated_at=updated)

    further = ingestnode._further
    done, partial = record(DONE, 30), record(PARTIAL, 40, updated=200.0)
    assert further(done, partial) is done and further(partial, done) is done
    assert further(record(PARTIAL, 10), record(PARTIAL, 20)).events == 20
    assert further(record(PARTIAL, 20), record(PARTIAL, 10)).events == 20
    # A failed attempt after the same events is later than the attempt before it,
    # and the attempt that follows a failure is later than the failure.
    assert further(record(PARTIAL, 20, 1), record(FAILED, 20, 2)).status == FAILED
    assert further(record(FAILED, 20, 1), record(PARTIAL, 20, 1)).status == PARTIAL
    # Another version of the file: the record that was written later.
    newer = record(PARTIAL, 3, etag="e2", updated=200.0)
    assert further(done, newer) is newer and further(newer, done) is newer


def test_a_state_object_that_cannot_be_read_is_an_error_and_not_an_empty_part(tmp_path):
    """Never: a part read from its first file again because one of its state objects
    is damaged."""
    store = LocalStore(str(tmp_path / "state"))
    part_state(store, 1).load().progress([("a", "e1", 10)])
    store.put("parts/p0000.g0000000002.state.json", b"{ not json")
    with pytest.raises(ValueError):
        part_state(store, 3).load()


def test_each_holder_of_a_part_writes_a_state_object_of_its_own(tmp_path):
    wanted = fill(tmp_path)
    clock = Clock()
    claimer, engine, _ = killed_claimer(tmp_path, clock, before=[4])
    claimer.open()
    with pytest.raises(Killed):
        claimer._pass(ingestnode._new_report())
    assert sorted(state_files(tmp_path, "chunks")) == ["p0000.g0000000001.state.json"]
    clock.now += 70
    report = run(one_part(tmp_path), clock=clock)
    assert report["ok"] is True and report["events"] == len(wanted) - 3 * BATCH
    assert sorted(state_files(tmp_path, "chunks")) == ["p0000.g0000000002.state.json"]
    assert sequences(tmp_path) == wanted


def test_a_node_that_died_and_writes_late_does_not_make_the_job_ingest_twice(tmp_path):
    """Never: files ingested a second time because the state a former holder wrote
    arrived after the next holder had finished the part."""
    wanted = fill(tmp_path)
    clock = Clock()
    claimer, engine, _ = killed_claimer(tmp_path, clock, before=[4])
    claimer.open()
    with pytest.raises(Killed):
        claimer._pass(ingestnode._new_report())
    late = state_files(tmp_path, "chunks")          # what the first holder last wrote
    clock.now += 70
    assert run(one_part(tmp_path), clock=clock)["ok"] is True
    assert sequences(tmp_path) == wanted

    for name, body in late.items():                 # ... arrives now
        with open(os.path.join(job_folder(tmp_path, "chunks"), "parts", name), "wb") as handle:
            handle.write(body)
    status = job_status(one_part(tmp_path), clock=clock)
    assert (status["done"], status["partial"], status["left"]) == (24, 0, 0)
    report = run(one_part(tmp_path), clock=clock)
    assert report["ok"] is True and (report["events"], report["parts"]) == (0, 0)
    assert sequences(tmp_path) == wanted, "nothing twice"


# ------------------------------------------- S01: what the engine says of a request


def test_an_answer_that_accounts_for_nothing_is_not_written_down_as_done(tmp_path, monkeypatch):
    """Never: a file written down as done by a node when the engine did not say what
    became of its events."""
    wanted = fill(tmp_path, objects=3)
    monkeypatch.setattr(ingestnode, "RETRY_SECONDS", 0.0)

    class Mute(Counting):
        def ingest(self, index, events):
            self.requests += 1
            return {"ingested": 0, "rejected": 0}

    settings = apart(tmp_path, partitions=1)
    engine = FakeEngine()
    report = run(settings, Mute(engine))
    assert report["ok"] is False and report["objects"] == 0
    assert "accounts for 0" in report["errors"][0]
    status = job_status(settings, engine=engine)
    assert (status["done"], status["left"]) == (0, 3)
    # With an engine that answers, the same job ingests every file.
    report = run(settings, engine)
    assert report["ok"] is True and report["events"] == len(wanted)
    assert numbers(engine) == wanted


@pytest.mark.parametrize("status", [429, 503])
def test_a_node_asks_an_engine_that_was_busy_again(tmp_path, monkeypatch, status):
    """Never: a file written down as done, or left for good, because the engine
    refused one request under load."""
    wanted = fill(tmp_path, objects=4)
    monkeypatch.setattr(ingestnode, "RETRY_SECONDS", 0.0)

    class Busy(Counting):
        def ingest(self, index, events):
            self.requests += 1
            if self.requests == 2:
                raise EngineError("the engine is busy", status=status)
            return self.engine.ingest(index, events)

    engine = FakeEngine()
    settings = apart(tmp_path, partitions=1)
    report = run(settings, Busy(engine))
    assert report["ok"] is True, "the pass after the failure went through"
    assert len(report["errors"]) == 1 and "the engine is busy" in report["errors"][0]
    assert report["events"] == len(wanted) and numbers(engine) == wanted
    assert job_status(settings, engine=engine)["done"] == 4


def test_a_node_goes_on_after_the_events_the_engine_took_before_it_failed(tmp_path, monkeypatch):
    """Never: events the engine said it had stored sent again by the node."""
    wanted = fill(tmp_path, objects=4)
    monkeypatch.setattr(ingestnode, "RETRY_SECONDS", 0.0)

    class Cut(Counting):
        def ingest(self, index, events):
            self.requests += 1
            if self.requests != 2:
                return self.engine.ingest(index, events)
            self.engine.ingest(index, events[:15])
            error = EngineError("the engine went away", status=503)
            error.accepted = 15
            raise error

    engine = FakeEngine()
    settings = apart(tmp_path, partitions=1)
    report = run(settings, Cut(engine))
    assert report["ok"] is True and report["events"] == len(wanted)
    assert numbers(engine) == wanted, "every event once"
    assert PER_OBJECT * 4 == len(wanted)


# ------------------------------------------------ a file that changed after it was listed
#
# Second review, item 6.


class Replacing(LocalStore):
    """A folder in which files are replaced right after they were listed: the listing
    still says what they were."""

    def __init__(self, root):
        LocalStore.__init__(self, root)
        self.after_listing = {}

    def list(self, prefix=""):
        for info in LocalStore.list(self, prefix):
            data = self.after_listing.pop(info.key, None)
            if data is not None:
                self.put(info.key, data)
            yield info


class Unheld(object):
    """A source that cannot hold a read to a listing: an `open` of its own, and every
    other name handed on to the store it wraps."""

    def __init__(self, store):
        self._store = store

    def __getattr__(self, name):
        return getattr(self._store, name)

    def open(self, key):
        return self._store.open(key)


@pytest.mark.parametrize("held", [True, False], ids=["a folder", "a source that cannot hold"])
@pytest.mark.parametrize("list_seconds", [0.0, 3600.0], ids=["listed again", "listing kept"])
def test_a_file_replaced_after_the_node_listed_it_is_ingested_once(tmp_path, held,
                                                                   list_seconds):
    """Never: a node ingests the content that replaced a file for the etag of its
    listing, writes that etag down as done, and ingests the content a second time
    when the next listing shows it. And never does the node try the file again and
    again as what it was, or stop over it."""
    wanted = fill(tmp_path, objects=3)
    key = "trail/2026/12/01/file-001.json.gz"
    others = [number for number in wanted if not PER_OBJECT <= number < 2 * PER_OBJECT]
    source = Replacing(str(tmp_path / "source"))
    source.after_listing[key] = cloudtrail_file(
        [sample_event(1000 + number) for number in range(7)])
    said = []
    engine = FakeEngine()
    settings = apart(tmp_path, partitions=1, list_seconds=list_seconds)

    report = run(settings, engine, source=source if held else Unheld(source),
                 notice=said.append)
    assert (report["ok"], report["failed"], report["errors"]) == (True, 0, [])
    if list_seconds:
        # The node keeps its listing for a while: the file waits for the next one.
        assert numbers(engine) == others, "nothing of the file that changed"
        assert (report["objects"], report["events"]) == (2, len(others))
        status = job_status(settings, engine=engine)
        assert (status["done"], status["left"]) == (2, 1)
        assert said[0].endswith("Start the node again to ingest what is there now.")
        again = run(settings, engine)
        assert (again["ok"], again["changed"], again["objects"]) == (True, 0, 1)
    else:
        assert report["objects"] == 3
    assert numbers(engine) == sorted(others + list(range(1000, 1007))), "every event once"
    status = job_status(settings, engine=engine)
    assert (status["done"], status["left"]) == (3, 0)
    assert report["changed"] == 1
    assert len(said) == 1 and "1 file under " in said[0]
    assert "was replaced or written to after the source was listed" in said[0]


def test_the_files_a_node_left_out_are_counted_over_its_worker_processes():
    one = dict(ingestnode._new_report(), changed=2, ok=True)
    other = dict(ingestnode._new_report(), changed=1, ok=True)
    assert ingestnode._summed([one, other], 1.0, 2)["changed"] == 3



@pytest.mark.parametrize("damage", ["short", "unknown", "negative", "bad_type", "pending",
                                    "done_pending", "nan_updated", "number_etag"])
def test_corrupt_progress_cannot_silently_repeat_or_skip_an_object(tmp_path, damage):
    store = LocalStore(str(tmp_path / "state"))
    first = part_state(store, 1)
    first.progress([("a", "e1", 10)])
    with store.open(first.own) as file:
        data = json.load(file)
    if damage == "short":
        data["files"]["a"].pop()
    elif damage == "unknown":
        data["files"]["a"][1] = "unknown"
    elif damage == "negative":
        data["files"]["a"][2] = -1
    elif damage == "bad_type":
        data["files"]["a"][2] = 1.5
    elif damage == "done_pending":
        data["files"]["a"][1] = DONE
        data["pending"] = {"a": {"request": {}}}
    elif damage == "nan_updated":
        data["files"]["a"][-1] = float("nan")
    elif damage == "number_etag":
        data["files"]["a"][0] = 5
    else:
        data["pending"] = {"missing": {}}
    store.put(first.own, json.dumps(data).encode())
    with pytest.raises(ValueError, match="cannot read"):
        part_state(store, 2).load()


def test_unstable_checkpoint_listing_never_becomes_an_empty_partition(tmp_path):
    state = part_state(LocalStore(str(tmp_path / "state")), 1)
    state.names = lambda: ["parts/p0000.g0000000003.state.json"]
    with pytest.raises(ValueError, match="every read"):
        state.load()


def test_publication_checkpoint_rechecks_lease_after_flush(tmp_path, monkeypatch):
    clock = Clock()
    state = part_state(LocalStore(str(tmp_path / "state")), 1)
    deadline = clock.now + 10
    state.writable = lambda: clock.now < deadline
    original = state.flush

    def slow_flush():
        original()
        clock.now = deadline

    monkeypatch.setattr(state, "flush", slow_flush)
    record = FileRecord(rule_id="r1", key="a", etag="e1", status=PARTIAL,
                        events=10, pending={"request": {}})
    with pytest.raises(ingestnode._Halted, match="while saving"):
        state.checkpoint([record])


def test_established_part_missing_its_checkpoint_cannot_replay(tmp_path):
    wanted = fill(tmp_path, objects=4)
    settings = one_part(tmp_path)
    stop = threading.Event()
    engine = Counting(engine_of(tmp_path), after={3: stop.set})
    try:
        first = Claimer(settings, stop, engine=engine).run()
        assert first["events"] == 3 * BATCH < len(wanted)
    finally:
        engine.close()
    original = sequences(tmp_path)
    checkpoint, = (tmp_path / "chunks").rglob("*.state.json")
    data = checkpoint.read_bytes()
    checkpoint.unlink()
    refused = Claimer(settings, threading.Event()).run()
    assert not refused["ok"] and not refused["events"]
    assert "restore" in refused["errors"][0] and "checkpoint" in refused["errors"][0]
    assert sequences(tmp_path) == original
    checkpoint.write_bytes(data)
    assert Claimer(settings, threading.Event()).run()["ok"]
    assert sequences(tmp_path) == wanted
    assert len(list((tmp_path / "chunks").rglob("*.checkpoint.*"))) == 1


def test_lease_ends_after_first_batch_before_second_send(tmp_path, monkeypatch):
    fill(tmp_path, objects=1, per_object=3 * BATCH)
    clock = Clock()
    attempts = []
    # Count calls before the engine can independently reject publication. A
    # later checkpoint failure does not excuse sending a batch after expiry.
    engine = Counting(engine_of(tmp_path), before={1: lambda: attempts.append(1),
                                                   2: lambda: attempts.append(2)})
    claimer = Claimer(one_part(tmp_path), threading.Event(), engine=engine, clock=clock)
    original = ingestnode._PartState.progress

    def commit_then_expire(state, items):
        original(state, items)
        clock.now += 120

    monkeypatch.setattr(ingestnode._PartState, "progress", commit_then_expire)
    try:
        claimer.open()
        assert claimer._pass(ingestnode._new_report()) == "lost"
        assert attempts == [1]
        assert engine.requests == 1
        assert engine.events == BATCH
    finally:
        engine.close()


def test_writer_passes_only_its_share_of_input_bytes_to_the_runner(tmp_path, monkeypatch):
    fill(tmp_path, objects=1, per_object=1)
    monkeypatch.setenv("TRAILGREP_INGEST_MAX_INFLIGHT_BYTES", str(4 << 20))
    seen = []
    original = ingestnode.IngestRunner

    def capture(*args, **kwargs):
        seen.append(kwargs["batch_bytes"])
        return original(*args, **kwargs)

    monkeypatch.setattr(ingestnode, "IngestRunner", capture)
    settings = one_part(tmp_path, workers=4, batch_bytes=16 << 20)
    assert Claimer(settings, threading.Event()).run()["ok"]
    assert seen == [1 << 20]


def test_source_and_state_listing_advance_the_stall_watchdog(tmp_path, monkeypatch):
    from trailgrep.cluster import writerwatch

    fill(tmp_path, objects=7, per_object=2)
    monkeypatch.setattr(ingestnode, "MAX_FAILURES", 1)
    clock = Clock()
    monkeypatch.setattr(writerwatch, "shared_time", clock)
    progress = writerwatch.Progress(3)

    class SlowStore(LocalStore):
        def list(self, prefix=""):
            for info in super().list(prefix):
                clock.now += 1.25
                assert not progress.stale(clock.now), "an advancing listing was declared stalled"
                yield info

    state = SlowStore(str(tmp_path / "state"))
    # Include the leased part's own prefix. Its fresh listing must keep
    # advancing even after the earlier all-parts listing has completed.
    for number in range(6):
        state.put("shared/parts/p0000.unused-%03d" % number, b"1")
    source = SlowStore(str(tmp_path / "source"))
    report = Claimer(one_part(tmp_path), threading.Event(), source=source, monitor=progress,
                     state=(state, "shared/")).run()
    assert report["ok"] and report["events"] == 14
    assert progress.stale(clock.now + 4), "a genuinely idle worker must still expire"


def test_pending_age_is_source_age_and_clears_on_commit(tmp_path):
    from trailgrep.cluster import writerwatch

    fill(tmp_path, objects=1, per_object=2)
    source, = (tmp_path / "source").rglob("*.json.gz")
    os.utime(source, (1000000000.0, 1000000000.0))
    watch = writerwatch.Watch(1, 60)
    seen = []
    engine = Counting(engine_of(tmp_path), before={1: lambda: seen.append(watch.stats())})
    try:
        assert Claimer(one_part(tmp_path), threading.Event(), engine=engine,
                       monitor=watch.workers[0]).run()["ok"]
        assert seen[0]["writer_oldest_pending_seconds"] > 1000000
        assert seen[0]["writer_pending_objects"] == 1
        assert watch.stats()["writer_oldest_pending_seconds"] == 0
    finally:
        engine.close()


def test_writer_retains_latest_errors_per_worker_and_in_aggregate(tmp_path, monkeypatch):
    worker = Claimer(one_part(tmp_path), threading.Event())
    monkeypatch.setattr(worker, "open", lambda: None)

    def report_errors(report):
        report["errors"].extend("failure %d" % n for n in range(23))
        return ingestnode._IDLE

    monkeypatch.setattr(worker, "_pass", report_errors)
    report = worker.run()
    assert report["errors"] == ["failure %d" % n for n in range(3, 23)]
    result = ingestnode._summed([report, {"errors": ["newest"]}], 10, 2)
    assert result["errors"] == report["errors"][1:] + ["newest"]


def _ingest_batches(tmp_path, batches, settings=None):
    stop = threading.Event()
    engine = Counting(engine_of(tmp_path), after={batches: stop.set})
    try:
        report = Claimer(settings or one_part(tmp_path), stop, engine=engine).run()
        assert report["ok"] and report["events"] == batches * BATCH, report
    finally:
        engine.close()


def test_lease_missing_from_restore_keeps_checkpoint_generations_increasing(tmp_path):
    wanted = fill(tmp_path, objects=1, per_object=4 * BATCH + 3)
    _ingest_batches(tmp_path, 1)
    _ingest_batches(tmp_path, 1)
    lease, = (tmp_path / "chunks").rglob("*.lease.*")
    lease.unlink()
    _ingest_batches(tmp_path, 1)
    _ingest_batches(tmp_path, 1)
    assert run(one_part(tmp_path))["events"] == 3
    assert run(one_part(tmp_path))["events"] == 0
    assert sequences(tmp_path) == wanted
    marker, = (tmp_path / "chunks").rglob("*.checkpoint.*")
    assert ".g0000000005." in marker.name


def test_a_newer_checkpoint_witness_cannot_be_satisfied_by_an_older_state(tmp_path):
    fill(tmp_path, objects=1, per_object=3 * BATCH)
    _ingest_batches(tmp_path, 1)
    marker, = (tmp_path / "chunks").rglob("*.checkpoint.*")
    marker.with_name(marker.name.replace(".g0000000001.", ".g0000000002.")).write_bytes(b"1")
    refused(run(one_part(tmp_path)), "StaleJob", "missing established ingest checkpoint")
    assert sequences(tmp_path) == list(range(BATCH))


@pytest.mark.parametrize("damage", ["state_and_marker", "whole_job_store", "job", "parts",
                                    "lease_only", "external_store", "index_marker"])
def test_index_rejects_lost_ingest_progress(tmp_path, damage):
    fill(tmp_path, objects=1, per_object=4 * BATCH)
    external = damage == "external_store"
    settings = one_part(tmp_path, state=(tmp_path / "external").as_uri() if external else None)
    _ingest_batches(tmp_path, 2, settings)
    root = tmp_path / "chunks" / "_ingest"
    if damage == "whole_job_store":
        shutil.rmtree(root)
    elif damage == "external_store":
        shutil.rmtree(tmp_path / "external")
    elif damage == "parts":
        shutil.rmtree(root / JOB / "parts")
    elif damage == "job":
        (root / JOB / "job.json").unlink()
    elif damage == "index_marker":
        marker, = (tmp_path / "chunks").rglob("ingested.*")
        marker.unlink()
    else:
        for f in root.rglob("*"):
            if f.is_file() and ".lease." not in f.name:
                if damage == "lease_only" or f.name != "job.json":
                    f.unlink()
    for _ in range(2):
        refused(run(settings), "StaleJob", "checkpoint", "restore")
        assert sequences(tmp_path) == list(range(2 * BATCH))
        if damage in ("whole_job_store", "job"):
            assert not (root / JOB / "job.json").exists(), "no new job over the old index"


@pytest.mark.parametrize("later_index", [True, False])
@pytest.mark.parametrize("completed", [True, False])
def test_index_and_progress_must_be_from_the_same_snapshot(tmp_path, later_index, completed):
    count = 3 * BATCH + (0 if completed else 5)
    fill(tmp_path, objects=1, per_object=count)
    _ingest_batches(tmp_path, 1)
    chunks, saved = tmp_path / "chunks", tmp_path / "saved"
    shutil.copytree(chunks, saved)
    _ingest_batches(tmp_path, 2)
    if completed:
        # Exercise the fast path that would otherwise accept a completed part.
        assert run(one_part(tmp_path))["events"] == 0
    for folder in saved.iterdir():
        if (folder.name == "_ingest") == later_index and folder.is_dir():
            shutil.rmtree(chunks / folder.name)
            shutil.copytree(folder, chunks / folder.name)
    refused(run(one_part(tmp_path)), "StaleJob", "checkpoint", "restore")
    assert sequences(tmp_path) == list(range((3 if later_index else 1) * BATCH))


@pytest.mark.parametrize("as_bucket", [False, True])
@pytest.mark.parametrize("written", [False, True])
@pytest.mark.parametrize("failure", [Killed, OSError])
@pytest.mark.parametrize("cut_at", [1, 2, 3, 4],
                         ids=["claim", "reservation", "settle", "next-reservation"])
def test_recover_interrupted_index_progress_write(tmp_path, monkeypatch, failure, written,
                                                  as_bucket, cut_at):
    """The record a holder keeps with the index is written four times before its
    second segment: its own record before the first checkpoint, the reservation
    of the first segment, its settlement, and the next reservation. Cut at any of
    them, written or not, the next holder goes on and every event is there once."""
    wanted = fill(tmp_path, objects=1, per_object=3 * BATCH + 5)
    published = BATCH if cut_at > 2 else 0
    settings = one_part(tmp_path)
    settings.options.update(as_bucket=as_bucket, cache_dir=str(tmp_path / "cache"), lease_settle=0)
    clock = Clock()
    claimer = Claimer(settings, threading.Event(), clock=clock)
    claimer.open()
    advance = ingestnode.IndexProgress.advance
    attempts = []

    def fail(self, generation, value, prior):
        attempts.append(value)
        if len(attempts) != cut_at or written:
            advance(self, generation, value, prior)
        if len(attempts) == cut_at:
            raise failure("interrupted index checkpoint")

    try:
        with monkeypatch.context() as cut:
            cut.setattr(ingestnode.IndexProgress, "advance", fail)
            try:
                claimer._pass(ingestnode._new_report())
            except failure:
                pass
        assert len(attempts) == cut_at
        assert attempts[0] == ingestnode.NOTHING, "the holder's own record comes first"
        assert [value.startswith(b"pending/") for value in attempts[1:]] \
            == [True, False, True][:cut_at - 1]
        assert sequences(tmp_path) == wanted[:published]
    finally:
        claimer.engine.close()
    clock.now += 70
    again = run(settings, clock=clock)
    assert again["ok"] and again["events"] == len(wanted) - published, again
    assert sequences(tmp_path) == wanted
    assert len(list((tmp_path / "chunks").rglob("ingested.*"))) == 1


def test_forget_clears_only_its_jobs_index_progress(tmp_path, monkeypatch):
    wanted = fill(tmp_path, objects=1, per_object=3)
    first, second = one_part(tmp_path), one_part(tmp_path, job=JOB + ".other")
    assert run(first)["ok"]
    # A second job over files the index holds is refused unless it is told not to
    # ask (tests/cluster/test_cluster_ingest_restore.py): here it is told.
    monkeypatch.setenv("TRAILGREP_INGEST_CHECK_INDEX", "0")
    assert run(second)["ok"]
    monkeypatch.delenv("TRAILGREP_INGEST_CHECK_INDEX")
    assert len(list((tmp_path / "chunks").rglob("ingested.*"))) == 2
    assert ingestnode.forget_job(first)["states"] == 1
    assert not list((tmp_path / "chunks" / "_ingest" / JOB).rglob("*.checkpoint.*"))
    assert len(list((tmp_path / "chunks").rglob("ingested.*"))) == 1
    assert run(second)["events"] == 0
    assert run(first)["events"] == len(wanted)
    assert sequences(tmp_path) == sorted(wanted * 3)


@pytest.mark.parametrize("written", [False, True])
def test_checkpoint_store_failure_before_the_index_mark_is_recoverable(tmp_path, monkeypatch, written):
    wanted = fill(tmp_path, objects=1, per_object=3 * BATCH)
    settings = one_part(tmp_path)
    claimer = Claimer(settings, threading.Event())
    claimer.open()
    store = claimer.state_store
    put = store.put
    attempts = []

    def fail(key, data):
        if key.endswith(".state.json") and "publishing" in json.loads(data):
            attempts.append(key)
            if len(attempts) == 2:
                if written:
                    put(key, data)
                raise OSError("lost checkpoint reply")
        put(key, data)

    try:
        monkeypatch.setattr(store, "put", fail)
        try:
            claimer._pass(ingestnode._new_report())
        except OSError:
            pass
        assert len(attempts) == 2
    finally:
        claimer.engine.close()
    assert sequences(tmp_path) == wanted[:BATCH]
    again = run(settings)
    assert again["ok"] and again["events"] == len(wanted) - BATCH, again
    assert sequences(tmp_path) == wanted


def test_witness_alone_prevents_recreating_a_lost_index(tmp_path):
    fill(tmp_path, objects=1, per_object=3)
    settings = one_part(tmp_path)
    assert run(settings)["ok"]
    checkpoint, = (tmp_path / "chunks").rglob("*.state.json")
    checkpoint.unlink()
    engine = engine_of(tmp_path)
    try:
        engine.delete_index(INDEX)
        refused(run(settings), "StaleJob", "does not exist")
        assert not engine.index_exists(INDEX)
    finally:
        engine.close()


@pytest.mark.parametrize("as_bucket", [False, True])
def test_settled_job_rejects_index_from_before_its_last_receipt(tmp_path, monkeypatch, as_bucket):
    """Both snapshots name the same segment. Only one has its committed receipt."""
    wanted = fill(tmp_path, objects=1, per_object=BATCH)
    settings = one_part(tmp_path)
    settings.options.update(as_bucket=as_bucket, cache_dir=str(tmp_path / "cache"), lease_settle=0)
    chunks, copy = tmp_path / "chunks", tmp_path / "before-receipt"
    advance = ingestnode.IndexProgress.advance

    def snapshot(self, generation, value, prior):
        advance(self, generation, value, prior)
        # The holder's own record comes first and names no segment: the copy is
        # the one that has the reservation and not yet the segment.
        if not copy.exists() and value.startswith(b"pending/"):
            shutil.copytree(chunks, copy)

    with monkeypatch.context() as patch:
        patch.setattr(ingestnode.IndexProgress, "advance", snapshot)
        assert run(settings)["ok"]
    assert sequences(tmp_path) == wanted
    for folder in copy.iterdir():
        if folder.name != "_ingest" and folder.is_dir():
            shutil.rmtree(chunks / folder.name)
            shutil.copytree(folder, chunks / folder.name)
    assert sequences(tmp_path) == []
    marker, = chunks.rglob("ingested.*")
    assert marker.read_bytes().startswith(b"pending/")
    refused(run(settings), "StaleJob", "checkpoint", "restore")
    assert sequences(tmp_path) == []


def test_resolving_one_file_settles_the_whole_shared_receipt(tmp_path, monkeypatch):
    wanted = fill(tmp_path, objects=2, per_object=BATCH // 2)
    settings = one_part(tmp_path)
    advance = ingestnode.IndexProgress.advance

    reserved = []

    def interrupt_settlement(self, generation, value, prior):
        if reserved and not value.startswith(b"pending/"):
            raise Killed("after acknowledgement")
        reserved.extend([value] if value.startswith(b"pending/") else [])
        advance(self, generation, value, prior)

    clock = Clock()
    worker = Claimer(settings, threading.Event(), clock=clock)
    worker.open()
    try:
        with monkeypatch.context() as patch:
            patch.setattr(ingestnode.IndexProgress, "advance", interrupt_settlement)
            with pytest.raises(Killed):
                worker._pass(ingestnode._new_report())
    finally:
        worker.engine.close()
    clock.now += 70
    assert sequences(tmp_path) == wanted
    chunks = tmp_path / "chunks"
    state, = chunks.rglob("*.state.json")
    assert len(json.loads(state.read_bytes())["pending"]) == 2
    marker, = chunks.rglob("ingested.*")
    assert marker.read_bytes().startswith(b"pending/")
    # One source object is temporarily absent. Recovery settles the common
    # receipt when it resolves the other, before saving that file's offset.
    missing = next((tmp_path / "source").rglob("file-001.json.gz"))
    missing.rename(tmp_path / "moved")
    assert run(settings, clock=clock)["ok"]
    marker, = chunks.rglob("ingested.*")
    assert not marker.read_bytes().startswith(b"pending/")
    (tmp_path / "moved").rename(missing)
    assert run(settings, clock=clock)["ok"]
    assert sequences(tmp_path) == wanted


def _holder(settings, clock, **options):
    """What a claimer of the job reports when it runs after the lease of the holder
    before it has run out."""
    clock.now += 70
    return run(settings, clock=clock, **options)


@pytest.mark.parametrize("as_bucket", [False, True])
@pytest.mark.parametrize("published", [True, False])
def test_a_late_index_record_of_a_former_holder_does_not_take_the_part_back(
        tmp_path, monkeypatch, published, as_bucket):
    """Never: a part that no holder can work on again, because a write of a former
    holder reached the store late.

    A holder saves the checkpoint of the segment it is about to publish, and its
    record with the index is still on its way when the node stops: it has an error,
    the store applies the write later. The next holder finds the segment was never
    published, writes that down and stops before it publishes anything itself. Then
    the late write arrives. It lands on the generation of the former holder, which
    is not the newest record any more, because the next holder wrote its own before
    its first checkpoint."""
    wanted = fill(tmp_path, objects=1, per_object=3 * BATCH)
    settings = one_part(tmp_path)
    settings.options.update(as_bucket=as_bucket, cache_dir=str(tmp_path / "cache"), lease_settle=0)
    clock = Clock()
    before = 0
    if published:
        stop = threading.Event()
        send = ingestnode._Guarded.ingest

        def once(self, index, events):
            reply = send(self, index, events)
            stop.set()
            return reply

        with monkeypatch.context() as first:
            first.setattr(ingestnode._Guarded, "ingest", once)
            report = Claimer(settings, stop, clock=clock).run()
        assert report["ok"] and report["events"] == BATCH, report
        before = BATCH

    advance = ingestnode.IndexProgress.advance
    late = []
    stop = threading.Event()

    def held_up(self, generation, value, prior):
        if value.startswith(b"pending/") and not late:
            late.append((self.store, self.prefix + generation, value))
            stop.set()                      # the node is stopped while its write is under way
            raise OSError("timed out")
        advance(self, generation, value, prior)

    clock.now += 70
    with monkeypatch.context() as former:
        former.setattr(ingestnode.IndexProgress, "advance", held_up)
        report = Claimer(settings, stop, clock=clock).run()
    assert not report["ok"] and report["events"] == 0 and len(late) == 1, report
    assert sequences(tmp_path) == wanted[:before]

    stop = threading.Event()

    def not_sent(self, index, events):
        stop.set()
        raise OSError("stopped before its own publication")

    clock.now += 70
    with monkeypatch.context() as next_holder:
        next_holder.setattr(ingestnode._Guarded, "ingest", not_sent)
        report = Claimer(settings, stop, clock=clock).run()
    assert report["events"] == 0, report
    state, = (tmp_path / "chunks").rglob("*.state.json")
    assert "pending" not in json.loads(state.read_bytes()), "the receipt is settled"

    store, key, value = late[0]
    store.put(key, value)                   # the write of the former holder arrives
    assert len(list((tmp_path / "chunks").rglob("ingested.*"))) == 2

    for expected in (len(wanted) - before, 0, 0):
        report = _holder(settings, clock)
        assert report["ok"] and report["events"] == expected, report
    assert sequences(tmp_path) == wanted
    assert len(list((tmp_path / "chunks").rglob("ingested.*"))) == 1


def test_a_holder_writes_its_own_index_record_before_its_first_checkpoint(tmp_path, monkeypatch):
    """The order that keeps a late write of a former holder below the newest record:
    the record of the generation, then its checkpoint. And only a holder that has
    something to write down leaves one."""
    fill(tmp_path, objects=1, per_object=2 * BATCH)
    settings = one_part(tmp_path)
    clock = Clock()
    order = []
    advance = ingestnode.IndexProgress.advance
    put = LocalStore.put

    def record(self, generation, value, prior):
        order.append(("index", generation.rsplit(".g", 1)[-1], value))
        advance(self, generation, value, prior)

    def write(self, key, data, *more, **options):
        if key.endswith(".state.json"):
            order.append(("state", key.rsplit(".g", 1)[-1][:10], None))
        return put(self, key, data, *more, **options)

    monkeypatch.setattr(ingestnode.IndexProgress, "advance", record)
    monkeypatch.setattr(LocalStore, "put", write)
    _ingest_batches(tmp_path, 1, settings)
    assert order[0] == ("index", "0000000001", ingestnode.NOTHING)
    assert order[1][:2] == ("state", "0000000001")
    # That was the first checkpoint of the part, written before its first request
    # (`_PartState.begin`). The one of the request follows, and then its record.
    assert order[2][:2] == ("state", "0000000001")
    assert order[3][0] == "index" and order[3][2].startswith(b"pending/")
    del order[:]
    assert _holder(settings, clock)["events"] == BATCH
    kind, generation, value = order[0]
    assert (kind, generation) == ("index", "0000000002")
    assert value != ingestnode.NOTHING and not value.startswith(b"pending/"), \
        "it says what the part was found to have published"
    assert order[1][:2] == ("state", "0000000002")
    del order[:]
    # Nothing is left: a holder that writes nothing down leaves no record either.
    assert _holder(settings, clock)["events"] == 0
    assert order == []


def test_index_records_stay_ahead_after_a_copy_without_leases(tmp_path, monkeypatch):
    """A holder can stop between its own index record and its first checkpoint.
    Its record then has a generation no checkpoint has. A copy of the stores that
    leaves the leases out starts their numbers again: the next holder must not
    write below that record, or the old one would be read as the newest for ever."""
    wanted = fill(tmp_path, objects=1, per_object=3 * BATCH)
    settings = one_part(tmp_path)
    clock = Clock()
    _ingest_batches(tmp_path, 1, settings)
    advance = ingestnode.IndexProgress.advance

    def die_after(self, generation, value, prior):
        advance(self, generation, value, prior)
        raise Killed("between the index record and the checkpoint")

    for _ in range(2):
        claimer = Claimer(settings, threading.Event(), clock=clock)
        claimer.open()
        clock.now += 70
        try:
            with monkeypatch.context() as cut:
                cut.setattr(ingestnode.IndexProgress, "advance", die_after)
                with pytest.raises(Killed):
                    claimer._pass(ingestnode._new_report())
        finally:
            claimer.engine.close()
    chunks = tmp_path / "chunks"
    marker, = chunks.rglob("ingested.*")
    assert marker.name.endswith(".g0000000003")
    state, = chunks.rglob("*.state.json")
    assert ".g0000000001." in state.name
    for lease in list(chunks.rglob("*.lease.*")):
        lease.unlink()
    report = _holder(settings, clock)
    assert report["ok"] and report["events"] == len(wanted) - BATCH, report
    marker, = chunks.rglob("ingested.*")
    assert marker.name.endswith(".g0000000004")
    witness, = chunks.rglob("*.checkpoint.*")
    assert ".g0000000004." in witness.name
    for _ in range(2):
        report = _holder(settings, clock)
        assert report["ok"] and report["events"] == 0, report
    assert sequences(tmp_path) == wanted


# ------------------------------------------- a part that the release before wrote


def _states(tmp_path):
    """What every state object of the job says, in the order of their names."""
    parts = tmp_path / "chunks" / "_ingest" / JOB / "parts"
    return [json.loads(path.read_text(encoding="utf-8"))
            for path in sorted(parts.glob("*.state.json"))]


@pytest.mark.parametrize("damage", ["whole_job_store", "parts", "job"])
def test_a_part_of_the_release_before_is_bound_to_its_index_at_the_first_run(tmp_path, damage):
    """Never: a job that the release before ingested stored twice, because its
    progress was lost after this release had seen it.

    The release before kept no record with the index, so nothing says of such a part
    that the index holds its files. A run of this release that finds nothing left to
    ingest must still write that down: afterwards a job folder that is gone is a
    refusal, and not a new job that starts every file again."""
    wanted = fill(tmp_path, objects=3, per_object=BATCH)
    assert run(one_part(tmp_path))["events"] == len(wanted)
    as_the_release_before(tmp_path)
    chunks = tmp_path / "chunks"
    assert records(tmp_path) == {} and not list(chunks.rglob("*.checkpoint.*"))

    report = run(one_part(tmp_path))
    assert report["ok"] is True and (report["events"], report["parts"]) == (0, 0), report
    (name, value), = records(tmp_path).items()
    epoch = json.loads((chunks / "_ingest" / JOB / "job.json").read_text())["epoch"]
    assert value.startswith((epoch + "/legacy.g").encode()), value
    state, = _states(tmp_path)
    assert state["v"] == 3 and epoch + "/" + state["publication"] == value.decode()
    assert len(state["files"]) == 3 and "pending" not in state
    assert len(list(chunks.rglob("*.checkpoint.*"))) == 1
    # Bound once: the next run takes no lease and writes nothing.
    before = tree(chunks / "_ingest"), records(tmp_path)
    assert run(one_part(tmp_path))["events"] == 0
    assert (tree(chunks / "_ingest"), records(tmp_path)) == before

    root = chunks / "_ingest"
    if damage == "whole_job_store":
        shutil.rmtree(root)
    elif damage == "parts":
        shutil.rmtree(root / JOB / "parts")
    else:
        (root / JOB / "job.json").unlink()
    for _ in range(2):
        refused(run(one_part(tmp_path)), "StaleJob", "checkpoint", "restore")
        assert sequences(tmp_path) == wanted
        if damage != "parts":
            assert not (root / JOB / "job.json").exists(), "no new job over the old index"


def test_a_part_of_the_release_before_is_bound_before_anything_more_is_ingested(tmp_path):
    """A job of the release before that is half done goes on, every event once. Its
    part gets a record with the index, and then a checkpoint that names it, before
    the first request is sent: a node that stops after that request leaves a part
    which is held to its index."""
    wanted = fill(tmp_path, objects=1, per_object=4 * BATCH + 3)
    _ingest_batches(tmp_path, 2)
    as_the_release_before(tmp_path)
    seen = []
    engine = Counting(engine_of(tmp_path), before={
        1: lambda: seen.append((records(tmp_path), _states(tmp_path)))})
    try:
        report = run(one_part(tmp_path), engine)
    finally:
        engine.close()
    assert report["ok"] is True and report["events"] == len(wanted) - 2 * BATCH, report
    (found, states), = seen
    (name, value), = found.items()
    state, = states
    assert b"/legacy.g" in value and value.decode().endswith("/" + state["publication"])
    assert name.endswith(".p0000.g0000000002"), name

    (name, value), = records(tmp_path).items()
    assert b"legacy" not in value, "the last segment it published, from then on"
    assert run(one_part(tmp_path))["events"] == 0
    assert sequences(tmp_path) == wanted, "every event once"
    shutil.rmtree(tmp_path / "chunks" / "_ingest" / JOB / "parts")
    refused(run(one_part(tmp_path)), "StaleJob", "does not match the index")
    assert sequences(tmp_path) == wanted


def test_a_part_that_has_ingested_nothing_is_not_bound_to_its_index(tmp_path):
    """Only what the index may hold is bound to it. A part of the release before
    whose checkpoint counts no event has published nothing: a record that said
    otherwise would turn the loss of that checkpoint, which loses nothing, into a
    part no node can work on."""
    whole = cloudtrail_file([sample_event(number) for number in range(50)])
    LocalStore(str(tmp_path / "source")).put("trail/2026/12/00/broken.json.gz",
                                             whole[:16])    # cut off before any event
    report = run(one_part(tmp_path))
    assert report["events"] == 0 and report["failed"] >= 1, report
    as_the_release_before(tmp_path)
    state, = _states(tmp_path)
    assert [item[1:3] for item in state["files"].values()] == [[FAILED, 0]]

    parts = tmp_path / "chunks" / "_ingest" / JOB / "parts"
    before = tree(parts)
    report = run(one_part(tmp_path))
    assert report["ok"] is True and report["events"] == 0, report
    assert records(tmp_path) == {}, "nothing was published: there is nothing to name"
    assert tree(parts) == before
    # And so the loss of the checkpoint is no refusal: the file is tried again.
    shutil.rmtree(parts)
    report = run(one_part(tmp_path))
    assert not any("StaleJob" in text for text in report["errors"]), report
    assert report["failed"] >= 1


@pytest.mark.parametrize("changed", [False, True])
def test_a_holder_that_stops_while_it_binds_a_part_leaves_it_to_the_next(
        tmp_path, monkeypatch, changed):
    """The record is written first, so a holder can stop with the record written and
    the checkpoint not. That is not a part to refuse: the next holder takes up the
    same publication, when the checkpoint still says what the first one read. When
    it says something else, the job folder was put back from an older copy than the
    index, and that is refused as it always is."""
    wanted = fill(tmp_path, objects=1, per_object=3 * BATCH)
    settings = one_part(tmp_path)
    clock = Clock()
    _ingest_batches(tmp_path, 2, settings)
    as_the_release_before(tmp_path)
    advance = ingestnode.IndexProgress.advance

    def die_after(self, generation, value, prior):
        advance(self, generation, value, prior)
        raise Killed("between the index record and the checkpoint")

    claimer = Claimer(settings, threading.Event(), clock=clock)
    claimer.open()
    clock.now += 70
    try:
        with monkeypatch.context() as cut:
            cut.setattr(ingestnode.IndexProgress, "advance", die_after)
            with pytest.raises(Killed):
                claimer._pass(ingestnode._new_report())
    finally:
        claimer.engine.close()
    (name, value), = records(tmp_path).items()
    assert b"/legacy.g" in value
    state, = _states(tmp_path)
    assert "publication" not in state and state["v"] == 2, "the checkpoint is as it was"
    assert sequences(tmp_path) == wanted[:2 * BATCH]

    if changed:
        path, = (tmp_path / "chunks").rglob("*.state.json")
        (key, item), = state["files"].items()
        item[2] = BATCH     # as an older copy of the job has it: one request less
        path.write_text(json.dumps(state, sort_keys=True), encoding="utf-8")
        for _ in range(2):
            refused(_holder(settings, clock), "StaleJob", "does not match the index")
            assert sequences(tmp_path) == wanted[:2 * BATCH]
        return
    seen = []
    engine = Counting(engine_of(tmp_path), before={
        1: lambda: seen.append((records(tmp_path), _states(tmp_path)))})
    try:
        report = _holder(settings, clock, engine=engine)
    finally:
        engine.close()
    assert report["ok"] is True and report["events"] == BATCH, report
    (found, states), = seen
    (later, same), = found.items()
    assert same == value and later > name, "the same publication, in its own record"
    assert states[-1]["publication"] == value.decode().split("/", 1)[1]
    assert _holder(settings, clock)["events"] == 0
    assert sequences(tmp_path) == wanted


def test_the_way_out_by_hand_when_the_release_before_wrote_to_a_job_of_this_one(tmp_path):
    """A node of the release before that was running when this release first opened
    the job is not held off by the version: it read `job.json` before. What it
    leaves is a state object that names no publication, next to the witness and the
    record of this release. This release refuses the part, and nothing was lost.

    The way out the guides give, with every node stopped: remove the witnesses of the
    part and its records with the index, both. Either alone is still refused. Then
    the part is one of the release before again, and goes on, every event once."""
    wanted = fill(tmp_path, objects=1, per_object=4 * BATCH + 3)
    settings = one_part(tmp_path)
    _ingest_batches(tmp_path, 2, settings)
    chunks = tmp_path / "chunks"
    kept = dict((path, path.read_bytes()) for path in
                list(chunks.rglob("*.checkpoint.*")) + list(chunks.rglob("ingested.*")))
    assert len(kept) == 2
    # The release before: its request is in the index, and its state object says so.
    _ingest_batches(tmp_path, 1, settings)
    as_the_release_before(tmp_path)
    job = chunks / "_ingest" / JOB / "job.json"
    job.write_text(json.dumps(dict(json.loads(job.read_text(encoding="utf-8")), v=3),
                              sort_keys=True), encoding="utf-8")
    for path, body in kept.items():
        path.write_bytes(body)
    refused(run(settings), "StaleJob", "missing established ingest checkpoint")
    saved = tmp_path / "saved"
    shutil.copytree(chunks, saved)

    def remove(*patterns):
        shutil.rmtree(chunks)
        shutil.copytree(saved, chunks)
        for pattern in patterns:
            for path in list(chunks.rglob(pattern)):
                path.unlink()

    remove("p0000.*.checkpoint.*")
    refused(run(settings), "StaleJob", "does not match the index")
    remove("ingested.*.p0000.g*")
    refused(run(settings), "StaleJob", "missing established ingest checkpoint")
    assert sequences(tmp_path) == wanted[:3 * BATCH]

    remove("p0000.*.checkpoint.*", "ingested.*.p0000.g*")
    report = run(settings)
    assert report["ok"] is True and report["events"] == len(wanted) - 3 * BATCH, report
    assert run(settings)["events"] == 0
    assert sequences(tmp_path) == wanted, "every event once"
    assert len(records(tmp_path)) == 1 and len(list(chunks.rglob("*.checkpoint.*"))) == 1


@pytest.mark.parametrize("held", [True, False])
def test_bad_advisory_checkpoint_needs_an_authoritative_leased_read(tmp_path, monkeypatch, held):
    expected = fill(tmp_path, objects=2)
    engine = FakeEngine()
    settings = apart(tmp_path, partitions=1)
    assert run(settings, engine)["ok"]
    before = state_files(tmp_path)
    claimer = Claimer(settings, threading.Event(), engine=engine)
    claimer.open()
    part = claimer._part(0)
    owner = ingestnode.Lease(claimer.state_store, part, "other", seconds=60)
    if held:
        assert owner.take()
    read = ingestnode.read_current
    calls = []

    def race(store, key):
        if key.endswith(".state.json"):
            calls.append(key)
            if len(calls) == 1:
                return b'{"files":'
        return read(store, key)

    monkeypatch.setattr(ingestnode, "read_current", race)
    report = ingestnode._new_report()
    try:
        result = claimer._pass(report)
        assert result == (ingestnode._BUSY if held else ingestnode._WORKED)
        assert len(calls) == (1 if held else 2)
        assert claimer.monitor.get("checkpoint_rechecks_total") == 1
        assert not claimer._known
        assert not report["errors"] and report["events"] == 0
    finally:
        if held:
            owner.release()
    assert state_files(tmp_path) == before
    assert numbers(engine) == expected
    assert run(settings, engine)["events"] == 0


@pytest.mark.parametrize("damaged", [b"", b'{"files":', b'{"files":42}', b"\xff"])
def test_unreadable_checkpoint_under_lease_still_stops_the_writer(tmp_path, damaged):
    expected = fill(tmp_path, objects=1)
    engine = FakeEngine()
    settings = apart(tmp_path, partitions=1)
    assert run(settings, engine)["ok"]
    name, = state_files(tmp_path)
    with open(os.path.join(job_folder(tmp_path), "parts", name), "wb") as f:
        f.write(damaged)
    claimer = Claimer(settings, threading.Event(), engine=engine)
    claimer.open()
    with pytest.raises(ValueError, match="state of an ingest job cannot be read"):
        claimer._pass(ingestnode._new_report())
    assert claimer.monitor.get("checkpoint_rechecks_total") == 1
    assert claimer.monitor.get("checkpoint_failures_total") == 1
    assert state_files(tmp_path) == {name: damaged}
    assert numbers(engine) == expected


def test_bad_checkpoint_diagnostics_never_include_provider_details_or_content(monkeypatch):
    state = part_state(None, 1)

    def failed(store, key):
        raise ValueError("sensitive-provider-details")

    monkeypatch.setattr(ingestnode, "read_current", failed)
    with pytest.raises(ValueError, match="storage ValueError") as problem:
        state._read("part")
    assert "sensitive" not in str(problem.value)
    monkeypatch.setattr(ingestnode, "read_current", lambda store, key: b"sensitive")
    with pytest.raises(ValueError, match="JSONDecodeError, 9 bytes") as problem:
        state._read("part")
    assert "sensitive" not in str(problem.value)


# ------------------------------------- the checkpoint and its record, rule by rule
#
# Each of these fails when one rule of `_PartState` or `IndexProgress` is taken out.
# A review that changed the code one rule at a time found them unguarded.


def test_a_holder_does_not_reuse_the_generation_of_a_state_object_that_is_there(tmp_path):
    """A copy of the stores that leaves the leases out starts their numbers again, so
    the next holder is given the number of the state object it reads. It writes the
    next one. (With a chunk index its record says the same; this is the rule for a
    job without one.)"""
    wanted = fill(tmp_path, objects=1, per_object=2 * BATCH + 3)
    settings = apart(tmp_path, partitions=1)
    engine = FakeEngine()

    def one_request():
        stop = threading.Event()
        report = Claimer(settings, stop, engine=Counting(engine, after={1: stop.set})).run()
        assert report["ok"] and report["events"] == BATCH, report

    one_request()
    assert sorted(state_files(tmp_path)) == ["p0000.g0000000001.state.json"]
    parts = os.path.join(job_folder(tmp_path), "parts")
    lease, = [name for name in os.listdir(parts) if ".lease." in name]
    os.unlink(os.path.join(parts, lease))
    one_request()
    assert sorted(state_files(tmp_path)) == ["p0000.g0000000002.state.json"]
    assert run(settings, engine)["events"] == 3
    assert numbers(engine) == wanted


def test_only_the_newest_index_record_of_a_part_speaks_for_it(tmp_path, monkeypatch):
    """A holder removes the records of the generations before it, and that can fail.
    What is left over says what the part had published then, and is not read."""
    wanted = fill(tmp_path, objects=1, per_object=2 * BATCH)
    _ingest_batches(tmp_path, 1)
    delete = LocalStore.delete

    def keep_index_records(self, key):
        if "/ingested." in key:
            raise OSError("delete refused")
        return delete(self, key)

    with monkeypatch.context() as patch:
        patch.setattr(LocalStore, "delete", keep_index_records)
        _ingest_batches(tmp_path, 1)
    first, second = records(tmp_path).values()
    assert first != second and b"pending/" not in first + second
    again = run(one_part(tmp_path))
    assert again["ok"] and again["events"] == 0, again
    assert sequences(tmp_path) == wanted


def test_a_checkpoint_that_publishes_without_its_pending_receipt_is_refused(
        tmp_path, monkeypatch):
    """Never: a checkpoint that names a segment on its way and has lost the receipt
    that says which events it holds, read as one that has published nothing. The
    files would be sent again, and the segment is in the index."""
    wanted = fill(tmp_path, objects=1, per_object=BATCH)
    settings = one_part(tmp_path)
    advance = ingestnode.IndexProgress.advance

    def settle_then_die(self, generation, value, prior):
        advance(self, generation, value, prior)
        if value != ingestnode.NOTHING and not value.startswith(b"pending/"):
            raise Killed("after the index record was settled")

    clock = Clock()
    worker = Claimer(settings, threading.Event(), clock=clock)
    worker.open()
    try:
        with monkeypatch.context() as patch:
            patch.setattr(ingestnode.IndexProgress, "advance", settle_then_die)
            with pytest.raises(Killed):
                worker._pass(ingestnode._new_report())
    finally:
        worker.engine.close()
    assert sequences(tmp_path) == wanted
    state, = (tmp_path / "chunks").rglob("*.state.json")
    found = json.loads(state.read_bytes())
    assert found["publishing"] and found.pop("pending")
    state.write_bytes(json.dumps(found).encode())
    refused(_holder(settings, clock), "StaleJob", "missing pending receipt")
    assert sequences(tmp_path) == wanted


@pytest.mark.parametrize("field, value", [
    ("publication", 7), ("publication", ""), ("publication", ["s"]),
    ("publishing", 7), ("publishing", ""), ("publishing", True)])
def test_a_checkpoint_with_an_unreadable_publication_stops_the_writer(tmp_path, field, value):
    fill(tmp_path, objects=1, per_object=2 * BATCH)
    _ingest_batches(tmp_path, 1)
    state, = (tmp_path / "chunks").rglob("*.state.json")
    found = json.loads(state.read_bytes())
    assert found["publication"]
    found[field] = value
    damaged = json.dumps(found).encode()
    state.write_bytes(damaged)
    claimer = Claimer(one_part(tmp_path), threading.Event())
    claimer.open()
    try:
        with pytest.raises(ValueError, match="cannot read ingest publication"):
            claimer._pass(ingestnode._new_report())
        assert claimer.monitor.get("checkpoint_failures_total") == 1
    finally:
        claimer.engine.close()
    assert state.read_bytes() == damaged
    assert sequences(tmp_path) == list(range(BATCH))


def test_an_index_record_that_vanishes_while_it_is_read_is_not_a_match(tmp_path, monkeypatch):
    """Another holder replaced the record between the listing and the read. That says
    nothing of what the part has published: the node looks again with the lease."""
    fill(tmp_path, objects=1, per_object=2 * BATCH)
    _ingest_batches(tmp_path, 1)

    def vanished(self, keys):
        raise FileNotFoundError("advanced by another holder")

    monkeypatch.setattr(ingestnode.IndexProgress, "current", vanished)
    refused(run(one_part(tmp_path)), "StaleJob", "does not match the index")
    assert sequences(tmp_path) == list(range(BATCH))


RECEIPT = {"request": {"kind": "receipt", "segment": "seg-1", "size": 10}, "end": 5}
OWN_RECORD = "main/ingested.tag.6a6f62.p0000.g0000000001"


def _file(pending=None, status=PARTIAL):
    return FileRecord(rule_id="r1", key="a", etag="e1", status=status, events=0,
                      pending=None if pending is None else dict(pending))


def _reserving(tmp_path):
    """The state of a holder as `Claimer._work` makes it (generation 1, with a
    witness), and the records of an index that has none for the part yet."""
    index = ingestnode.IndexProgress(LocalStore(str(tmp_path / "index")),
                                     "main/ingested.tag.6a6f62.")
    state = ingestnode._PartState(LocalStore(str(tmp_path / "state")),
                                  "parts/p0000.state.json", "r1", generation=1,
                                  protect=True).load()
    assert state.matches(index) and index.keys() == []
    return state, index


def test_no_segment_is_reserved_once_the_lease_ended_during_the_checkpoint(tmp_path):
    """The lease is looked at again between the checkpoint and the record that lets
    the engine publish. A holder that lost it there leaves its own record, which
    says that nothing was published, and no reservation."""
    state, index = _reserving(tmp_path)
    # Held at the start, at the flush and after the holder's own record; then not.
    answers = [True, True, True]
    state.writable = lambda: bool(answers and answers.pop(0))
    with pytest.raises(ingestnode._Halted):
        state.checkpoint([_file(RECEIPT)])
    assert not answers
    assert "parts/p0000.g0000000001.state.json" in [
        info.key for info in state.store.list("parts/")]
    assert index.keys() == [OWN_RECORD]
    assert read_current(index.store, OWN_RECORD) == ingestnode.NOTHING


def test_a_shared_receipt_is_not_settled_in_the_index_without_the_lease(tmp_path):
    state, index = _reserving(tmp_path)
    state.checkpoint([_file(RECEIPT)])
    assert index.current(index.keys()) == b"pending//seg-1"
    state.writable = lambda: False
    with pytest.raises(ingestnode._Halted):
        state.checkpoint([_file(None, DONE)])
    assert index.current(index.keys()) == b"pending//seg-1"


def test_offsets_are_not_saved_once_the_lease_ended_while_the_index_was_settled(tmp_path):
    state, index = _reserving(tmp_path)
    state.checkpoint([_file(RECEIPT)])
    saved = read_current(state.store, state.own)
    state.put(_file(None, DONE))            # the receipt was resolved after a takeover
    answers = [True]
    state.writable = lambda: bool(answers and answers.pop(0))
    with pytest.raises(ingestnode._Halted):
        state.flush()
    assert read_current(state.store, state.own) == saved


def test_a_flush_does_not_settle_the_index_while_the_receipt_is_pending(tmp_path):
    state, index = _reserving(tmp_path)
    state.checkpoint([_file(RECEIPT)])
    state.progress([("b", "e2", 3)])
    assert index.current(index.keys()) == b"pending//seg-1"
