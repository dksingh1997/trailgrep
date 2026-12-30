"""A file of the source that the store failed on is read again (`cluster.ingestnode`).

A review of the ingest node found that three reads of a file that failed marked it as
failed for good, whatever had failed: a store that was away for some seconds, a
connection that broke off, a permission that was missing for a while. No node read the
file again, not when the store answered and not after it was started again, and the
job said that nothing was left. Each test here says what must never happen.
"""

import json
import os
import threading

import pytest

from trailgrep.cluster import ingestnode, node_samples, writerlimits, writerwatch
from trailgrep.cluster.ingestnode import Claimer, job_status
from trailgrep.objstore import LocalStore, ObjectInfo, open_listed

from test_cluster_ingest import (PER_OBJECT, Clock, fill, one_part, sequences, settings_of,
                                 state_of)
from test_ingest_support import cloudtrail_file, sample_event

ROOT = os.path.dirname(os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
KEY = "trail/2026/12/02/file-002.json.gz"
FIRST = "TRAILGREP_INGEST_OBJECT_RETRY_SECONDS"
LONGEST = "TRAILGREP_INGEST_OBJECT_RETRY_MAX_SECONDS"


@pytest.fixture(autouse=True)
def default_waits(monkeypatch):
    monkeypatch.delenv(FIRST, raising=False)
    monkeypatch.delenv(LONGEST, raising=False)


class Breaks(object):
    """A stream that hands out its first `left` bytes and then fails as a connection
    does that was reset."""

    def __init__(self, stream, left):
        self.stream = stream
        self.left = left

    def read(self, size=-1):
        if self.left <= 0:
            raise ConnectionResetError("the connection was reset")
        data = self.stream.read(self.left if size is None or size < 0
                                else min(size, self.left))
        self.left -= len(data)
        return data

    def close(self):
        self.stream.close()


class Flaky(object):
    """The source of a job in front of a folder, which fails the way a store does.

    down: the keys that cannot be opened for now. cut: key to the bytes of it that
    arrive before its stream breaks off. opened: every key that was asked for.
    """

    def __init__(self, store, down=(), cut=None):
        self.store = store
        self.down = set(down)
        self.cut = dict(cut or {})
        self.opened = []
        self.on_open = None

    def list(self, prefix=""):
        return self.store.list(prefix)

    def open_listed(self, info):
        self.opened.append(info.key)
        if self.on_open is not None:
            self.on_open(info.key)
        if info.key in self.down:
            raise ConnectionError("the store did not answer")
        stream, confirm = open_listed(self.store, info)
        if info.key in self.cut:
            stream = Breaks(stream, self.cut[info.key])
        return stream, confirm


class Sleeper(object):
    """What a claimer that watches is stopped with, on the clock of the test: a wait
    is over at once and adds its seconds to the clock, so hours of waiting take no
    time. `then` is called after each wait and may `set()` it."""

    def __init__(self, clock, then=None):
        self.clock = clock
        self.then = then
        self.waits = []
        self.stopped = False
        self.looks = 0

    def is_set(self):
        self.looks += 1
        assert self.looks < 100000, "the claimer goes round without ever waiting"
        return self.stopped

    def set(self):
        self.stopped = True

    def wait(self, seconds=None):
        self.waits.append(seconds)
        self.clock.now += seconds
        if self.then is not None:
            self.then(self)
        return self.stopped


def source_of(tmp_path, **failing):
    return Flaky(LocalStore(str(tmp_path / "source")), **failing)


def standing(settings, source):
    status = job_status(settings, source=source)
    return status["done"], status["failed"], status["left"]


def state_objects(tmp_path, job="trail-job"):
    """What every state object of the job holds, by its name."""
    root = os.path.join(str(tmp_path / "chunks"), "_ingest", job, "parts")
    out = {}
    for name in sorted(os.listdir(root)):
        if name.endswith(".state.json"):
            with open(os.path.join(root, name)) as handle:
                out[name] = json.load(handle)
    return out


def watching(tmp_path, **changes):
    values = dict(once=False, interval=60.0)
    values.update(changes)
    return one_part(tmp_path, **values)


# --------------------------------------------------------------------------- a run that ends


def test_a_file_the_store_failed_on_is_read_by_the_next_run(tmp_path):
    """Never: a file that no node reads any more, and a job that says nothing is left,
    because the store did not answer three times."""
    wanted = fill(tmp_path, objects=4)
    source = source_of(tmp_path, down=[KEY])
    settings = settings_of(tmp_path)
    report = Claimer(settings, threading.Event(), source=source).run()
    assert report["ok"] is True, "a store that fails for one file is not a failure of the node"
    # A run that ends when nothing is left reads it as often as a damaged file.
    assert (report["objects"], report["failed"]) == (3, 3)
    assert source.opened.count(KEY) == 3
    assert standing(settings, source) == (3, 1, 1), "it is failed, and it is left"
    # Started again while the store is still away: it is read again, and still left.
    report = Claimer(settings, threading.Event(), source=source).run()
    assert (report["objects"], report["failed"], report["ok"]) == (0, 3, True)
    assert source.opened.count(KEY) == 6
    assert standing(settings, source) == (3, 1, 1)
    # The store answers.
    source.down.clear()
    report = Claimer(settings, threading.Event(), source=source).run()
    assert (report["objects"], report["failed"]) == (1, 0)
    assert sequences(tmp_path) == wanted, "every event once"
    assert standing(settings, source) == (4, 0, 0)


def test_the_status_says_which_failed_files_are_read_again(tmp_path):
    fill(tmp_path, objects=4)
    whole = cloudtrail_file([sample_event(number) for number in range(9000, 9050)])
    LocalStore(str(tmp_path / "source")).put("trail/2026/12/00/broken.json.gz",
                                             whole[:len(whole) // 2])   # damaged
    source = source_of(tmp_path, down=[KEY])
    settings = settings_of(tmp_path)
    assert job_status(settings, source=source)["retrying"] == 0
    Claimer(settings, threading.Event(), source=source).run()
    status = job_status(settings, source=source)
    # Two failed: the damaged one was given up, the other is read again.
    assert (status["done"], status["failed"], status["retrying"], status["left"]) == (3, 2, 1, 1)
    source.down.clear()
    Claimer(settings, threading.Event(), source=source).run()
    status = job_status(settings, source=source)
    assert (status["done"], status["failed"], status["retrying"], status["left"]) == (4, 1, 0, 0)


def test_a_damaged_file_is_still_given_up_after_three_reads(tmp_path):
    """What the file holds cannot be decoded: reading it again gives the same."""
    fill(tmp_path, objects=2)
    whole = cloudtrail_file([sample_event(number) for number in range(9000, 9050)])
    source = source_of(tmp_path)
    source.store.put("trail/2026/12/00/broken.json.gz", whole[:len(whole) // 2])
    settings = settings_of(tmp_path)
    report = Claimer(settings, threading.Event(), source=source).run()
    assert (report["objects"], report["failed"]) == (2, 3)
    assert standing(settings, source) == (2, 1, 0)
    report = Claimer(settings, threading.Event(), source=source).run()
    assert (report["objects"], report["failed"]) == (0, 0), "it is not read a fourth time"
    assert source.opened.count("trail/2026/12/00/broken.json.gz") == 3
    assert all("waits" not in found for found in state_objects(tmp_path).values())


def test_a_read_that_broke_off_goes_on_after_what_was_sent(tmp_path):
    """Never: the rest of a file is lost because its connection broke three times, or
    its start is in the index twice because it was read again."""
    wanted = fill(tmp_path, objects=3)
    key = "trail/2026/12/00/plain.json.gz"
    # Stored unpacked: its records are handed out as the bytes arrive.
    data = json.dumps({"Records": [sample_event(9000 + number)
                                   for number in range(PER_OBJECT)]}).encode("utf-8")
    source = source_of(tmp_path, cut={key: len(data) * 6 // 10})
    source.store.put(key, data)
    settings = settings_of(tmp_path)
    report = Claimer(settings, threading.Event(), source=source).run()
    assert (report["objects"], report["failed"]) == (3, 3)
    sent = [number for number in sequences(tmp_path) if number >= 9000]
    assert 0 < len(sent) < PER_OBJECT and sent == list(range(9000, 9000 + len(sent)))
    assert state_of(tmp_path)[key] == ["failed", len(sent)]
    source.cut.clear()
    report = Claimer(settings, threading.Event(), source=source).run()
    assert (report["objects"], report["events"]) == (1, PER_OBJECT - len(sent))
    assert sequences(tmp_path) == wanted + list(range(9000, 9000 + PER_OBJECT))


# --------------------------------------------------------------------------- a node that watches


def test_a_node_that_watches_reads_it_again_by_itself(tmp_path):
    """Never: a node that runs on beside a file it gave up when the store was away for
    a minute. It waits 5 seconds, then twice as long each time, and reads it when the
    store answers, without being started again."""
    wanted = fill(tmp_path, objects=3)
    source = source_of(tmp_path, down=[KEY])
    clock = Clock()

    def then(sleeper):
        if len(sleeper.waits) == 4:
            source.down.clear()             # the store answers again
        elif len(sleeper.waits) == 5:
            sleeper.set()

    stop = Sleeper(clock, then)
    report = Claimer(watching(tmp_path), stop, source=source, clock=clock).run()
    assert report["ok"] is True and report["errors"] == []
    assert sequences(tmp_path) == wanted, "the file was read once the store answered"
    assert stop.waits == [5, 10, 20, 40, 60.0], "5 s, doubled, and then the interval"
    assert source.opened.count(KEY) == 5, "once at each of its turns, and not in between"
    assert (report["objects"], report["failed"]) == (3, 4)
    assert standing(watching(tmp_path), source) == (3, 0, 0)
    assert all("waits" not in found for found in state_objects(tmp_path).values())


def test_the_waits_grow_to_a_longest_one_and_both_are_settings(tmp_path, monkeypatch):
    monkeypatch.setenv(FIRST, "2")
    monkeypatch.setenv(LONGEST, "5")
    wanted = fill(tmp_path, objects=3)
    source = source_of(tmp_path, down=[KEY])
    clock = Clock()

    def then(sleeper):
        if len(sleeper.waits) == 6:
            source.down.clear()
        elif len(sleeper.waits) == 7:
            sleeper.set()

    stop = Sleeper(clock, then)
    Claimer(watching(tmp_path), stop, source=source, clock=clock).run()
    assert stop.waits == [2, 4, 5, 5, 5, 5, 60.0]
    assert sequences(tmp_path) == wanted


def test_a_node_that_watches_does_not_sleep_longer_than_its_interval(tmp_path, monkeypatch):
    """New files are looked for as often as before while one waits for the store."""
    monkeypatch.setenv(FIRST, "600")
    monkeypatch.setenv(LONGEST, "600")
    fill(tmp_path, objects=3)
    source = source_of(tmp_path, down=[KEY])
    clock = Clock()
    stop = Sleeper(clock, lambda sleeper: len(sleeper.waits) == 3 and sleeper.set())
    Claimer(watching(tmp_path, interval=45.0), stop, source=source, clock=clock).run()
    assert stop.waits == [45.0, 45.0, 45.0] and source.opened.count(KEY) == 1


def test_the_wait_is_written_down_and_kept_by_the_node_that_is_started_next(tmp_path):
    """Never: a node that is started again and again reads the file at every start."""
    wanted = fill(tmp_path, objects=3)
    source = source_of(tmp_path, down=[KEY])
    clock = Clock()
    stop = threading.Event()
    source.on_open = lambda key: key == KEY and stop.set()      # stopped at that file
    report = Claimer(watching(tmp_path), stop, source=source, clock=clock).run()
    assert report["failed"] == 1 and source.opened.count(KEY) == 1
    found = [state for state in state_objects(tmp_path).values() if "waits" in state]
    info = next(item for item in source.list("trail/") if item.key == KEY)
    assert len(found) == 1 and found[0]["waits"] == {KEY: [info.etag, 1, clock.now]}
    # What an earlier release reads of a file is what it was: a list of nine.
    assert all(len(item) == 9 for state in state_objects(tmp_path).values()
               for item in state["files"].values())
    assert found[0]["files"][KEY][1] == "failed" and found[0]["files"][KEY][7] == 0
    assert found[0]["v"] == ingestnode.STATE_VERSION == 3

    # Another node, or this one started again. The store answers by now, which the
    # node cannot know: it reads the other files and this one when its wait is over.
    source.down.clear()
    source.on_open = None
    clock.now += 1
    second = Sleeper(clock, lambda sleeper: len(sleeper.waits) == 2 and sleeper.set())
    report = Claimer(watching(tmp_path), second, source=source, clock=clock).run()
    assert second.waits == [4, 60.0], "the rest of the 5 seconds, then the interval"
    assert source.opened.count(KEY) == 2
    assert sequences(tmp_path) == wanted


def test_a_part_whose_files_all_wait_is_not_taken(tmp_path):
    """A node holds a part to work on it. One that only waits takes no lease and
    writes nothing, however often it looks."""
    fill(tmp_path, objects=1, start=2)
    source = source_of(tmp_path, down=[KEY])
    clock = Clock()
    stop = Sleeper(clock, lambda sleeper: sleeper.set())
    Claimer(watching(tmp_path), stop, source=source, clock=clock).run()
    before = state_objects(tmp_path)
    leases = sorted(os.listdir(os.path.join(str(tmp_path / "chunks"), "_ingest", "trail-job",
                                            "parts")))
    clock.now -= 4      # one second after the failure: four more to wait

    def then(sleeper):
        sleeper.clock.now -= sleeper.waits[-1]      # time stands still
        if len(sleeper.waits) == 3:
            sleeper.set()

    stop = Sleeper(clock, then)
    Claimer(watching(tmp_path), stop, source=source, clock=clock).run()
    assert stop.waits == [4, 4, 4] and source.opened.count(KEY) == 1
    assert state_objects(tmp_path) == before
    assert sorted(os.listdir(os.path.join(str(tmp_path / "chunks"), "_ingest", "trail-job",
                                          "parts"))) == leases


# --------------------------------------------------------------------------- what is written down


def part_state(tmp_path, clock, source):
    """The state of the one part of the job, read as a node that looks at it does."""
    names = [os.path.join("_ingest", "trail-job", "parts", name).replace(os.sep, "/")
             for name in state_objects(tmp_path)]
    state = ingestnode._PartState(LocalStore(str(tmp_path / "chunks")),
                                  "_ingest/trail-job/parts/p0000.state.json", "r1", clock,
                                  epoch=job_epoch(tmp_path))
    return state.load(names)


def job_epoch(tmp_path):
    with open(os.path.join(str(tmp_path / "chunks"), "_ingest", "trail-job", "job.json")) as handle:
        return json.load(handle)["epoch"]


def failed_once(tmp_path):
    """A job of one part in which the store failed once on KEY: `(source, clock)`."""
    fill(tmp_path, objects=1, start=2)
    source = source_of(tmp_path, down=[KEY])
    clock = Clock()
    stop = Sleeper(clock, lambda sleeper: sleeper.set())
    Claimer(watching(tmp_path), stop, source=source, clock=clock).run()
    clock.now -= stop.waits[0]      # the moment of the failure again
    return source, clock


def rewrite(tmp_path, change):
    """Change what the state objects of the job hold, as bytes on the disk."""
    root = os.path.join(str(tmp_path / "chunks"), "_ingest", "trail-job", "parts")
    for name, found in state_objects(tmp_path).items():
        change(found)
        with open(os.path.join(root, name), "w") as handle:
            json.dump(found, handle)


def test_when_a_file_is_due(tmp_path):
    source, clock = failed_once(tmp_path)
    infos = list(source.list("trail/"))
    state = part_state(tmp_path, clock, source)
    assert state.pending(infos) == infos, "it is left, however long it waits"
    assert state.waiting(infos) == ([], clock.now + 5)
    clock.now += 4
    assert state.waiting(infos) == ([], clock.now + 1)
    clock.now += 1
    assert state.waiting(infos) == (infos, None)
    # Another version of the file under its key has not failed: it is read at once.
    other = [ObjectInfo(infos[0].key, infos[0].size, "another", infos[0].last_modified)]
    clock.now -= 5
    assert state.waiting(other) == (other, None)


def test_a_failure_noted_by_a_clock_that_is_ahead_does_not_hold_the_file_back(tmp_path):
    """Never: a file that waits for hours because the clock of the machine that noted
    the failure was hours ahead. Clocks may differ by a few seconds (as leases allow):
    within that the wait counts from now, beyond it the file is read."""
    source, clock = failed_once(tmp_path)
    infos = list(source.list("trail/"))
    state = part_state(tmp_path, clock, source)
    clock.now -= 3                  # this machine is three seconds behind
    assert state.waiting(infos) == ([], clock.now + 5)
    clock.now -= 3600               # or an hour
    assert state.waiting(infos) == (infos, None)


@pytest.mark.parametrize("waits", [
    None, "soon", [], {KEY: "soon"}, {KEY: ["etag", 1]}, {KEY: ["etag", "1", 5.0]},
    {KEY: ["etag", 0, 5.0]}, {KEY: ["etag", True, 5.0]}, {KEY: ["etag", 1, "5"]},
    {KEY: ["etag", 1, None]}, {KEY: [7, 1, 5.0]}, {KEY: ["etag", 1, 10 ** 400]},
    {KEY: ["etag", 1, 5.0, 5.0]}, {KEY: ["another", 1, 5.0]},
    {"trail/another": ["etag", 1, 5.0]}])
def test_waits_that_cannot_be_read_hold_nothing_back(tmp_path, waits):
    """They say when a file is read again, never whether: a state object of a release
    before them has none, and one that is damaged there reads the file at once."""
    source, clock = failed_once(tmp_path)
    infos = list(source.list("trail/"))
    etag = infos[0].etag

    def write(said):
        def change(found):
            found.pop("waits", None)
            if said is not None:
                # "etag" stands for the one the file has.
                found["waits"] = json.loads(json.dumps(said).replace('"etag"', json.dumps(etag)))
        rewrite(tmp_path, change)

    write(waits)
    state = part_state(tmp_path, clock, source)
    assert state.waits == {} and state.waiting(infos) == (infos, None)
    assert state.pending(infos) == infos
    # The same with an entry that can be read: the file waits.
    write({KEY: ["etag", 2, clock.now]})
    state = part_state(tmp_path, clock, source)
    assert state.waits == {KEY: (etag, 2, clock.now)}
    assert state.waiting(infos) == ([], clock.now + 10)


def test_a_wait_of_a_file_that_got_further_since_is_dropped(tmp_path):
    """Of what two holders say the furthest counts. A holder that was held up can
    write its failure after the next one read the file: that is no reason to wait."""
    source, clock = failed_once(tmp_path)
    infos = list(source.list("trail/"))

    def done(found):
        found["files"][KEY][1] = "done"

    rewrite(tmp_path, done)
    state = part_state(tmp_path, clock, source)
    assert state.waits == {} and state.pending(infos) == []


def test_of_two_holders_the_later_failure_counts(tmp_path):
    source, clock = failed_once(tmp_path)
    infos = list(source.list("trail/"))
    root = os.path.join(str(tmp_path / "chunks"), "_ingest", "trail-job", "parts")
    name, found = next(iter(state_objects(tmp_path).items()))
    later = json.loads(json.dumps(found))
    later["waits"][KEY] = [infos[0].etag, 3, clock.now + 2]
    with open(os.path.join(root, name.replace(".g0000000001.", ".g0000000002.")), "w") as handle:
        json.dump(later, handle)
    assert len(state_objects(tmp_path)) == 2
    state = part_state(tmp_path, clock, source)
    assert state.waits == {KEY: (infos[0].etag, 3, clock.now + 2)}
    assert state.waiting(infos) == ([], clock.now + 20), "5 s, 10 s, and now 20 s"


# --------------------------------------------------------------------------- settings


def test_the_waits_double_from_the_first_to_the_longest():
    assert [writerlimits.object_retry_wait(count) for count in range(1, 10)] == \
        [5, 10, 20, 40, 80, 160, 300, 300, 300]
    assert writerlimits.object_retry_wait(0) == 5 and writerlimits.object_retry_wait(10 ** 9) == 300


@pytest.mark.parametrize("name, text", [
    (FIRST, "soon"), (FIRST, "0"), (FIRST, "3601"), (FIRST, "2.5"), (FIRST, "-5"),
    (LONGEST, "never"), (LONGEST, "0"), (LONGEST, "86401")])
def test_a_wait_that_is_no_number_of_its_range_is_refused_when_the_node_starts(
        tmp_path, monkeypatch, name, text):
    monkeypatch.setenv(name, text)
    with pytest.raises(ValueError, match=name):
        settings_of(tmp_path).check()
    with pytest.raises(ValueError, match=name):
        Claimer(settings_of(tmp_path), threading.Event())


def test_a_longest_wait_below_the_first_is_refused_when_the_node_starts(tmp_path, monkeypatch):
    monkeypatch.setenv(FIRST, "120")
    monkeypatch.setenv(LONGEST, "60")
    with pytest.raises(ValueError, match="%s must not be less than %s" % (LONGEST, FIRST)):
        settings_of(tmp_path).check()
    monkeypatch.setenv(LONGEST, "120")
    settings_of(tmp_path).check()
    assert writerlimits.object_retry_wait(4) == 120


@pytest.mark.parametrize("name, default, low, high", [
    (FIRST, 5, 1, 3600), (LONGEST, 300, 1, 86400)])
def test_the_waits_are_documented_as_the_code_reads_them(monkeypatch, name, default, low, high):
    read = {FIRST: writerlimits.object_retry_seconds,
            LONGEST: writerlimits.object_retry_max_seconds}[name]
    assert read() == default
    for value in (low, high):
        monkeypatch.setenv(name, str(value))
        assert read() == value
    monkeypatch.delenv(name)
    with open(os.path.join(ROOT, "docs", "architecture", "cluster-settings.json"),
              encoding="utf-8") as handle:
        entry = json.load(handle)["writers"]["worker_processes"][name]
    assert entry["default"] == default and entry["range"] == [low, high]
    with open(os.path.join(ROOT, "docs", "site", "operations", "several-machines.md"),
              encoding="utf-8") as handle:
        row = next(line for line in handle if line.startswith("| `%s` |" % name))
    assert row.split("|")[2].strip() == str(default)
    assert "{:,}".format(high) in row or str(high) in row
    with open(os.path.join(ROOT, "docs", "site", "operations", "configuration.md"),
              encoding="utf-8") as handle:
        assert name in handle.read(), "the settings page names it and says where it is described"


# --------------------------------------------------------------------------- what a node shows


def test_the_writer_counts_the_reads_the_store_failed(tmp_path):
    fill(tmp_path, objects=4)
    whole = cloudtrail_file([sample_event(number) for number in range(9000, 9050)])
    source = source_of(tmp_path, down=[KEY])
    source.store.put("trail/2026/12/00/broken.json.gz", whole[:len(whole) // 2])
    watch = writerwatch.Watch(1, 600)
    Claimer(settings_of(tmp_path), threading.Event(), source=source,
            monitor=watch.workers[0]).run()
    stats = watch.stats()
    assert stats["writer_source_failures_total"] == 3, "not the reads of the damaged file"
    samples = dict((sample.name, sample) for sample in node_samples.application("writer", stats))
    counter = samples["trailgrep_writer_source_failures_total"]
    assert counter.kind == "counter" and counter.values == [({}, 3)]
    with open(os.path.join(ROOT, "docs", "site", "operations", "metrics.md"),
              encoding="utf-8") as handle:
        assert "trailgrep_writer_source_failures_total" in handle.read()


def test_a_claimer_that_goes_from_file_to_file_is_not_taken_for_stuck(tmp_path):
    """A node ends a worker that made no progress for a while. One that reads file
    after file that the store fails on sends no request and writes nothing meanwhile:
    it says that it is at work each time it goes on to the next file."""
    fill(tmp_path, objects=6)
    infos = list(LocalStore(str(tmp_path / "source")).list("trail/"))
    moved = []
    subset = ingestnode._Subset(None, infos, lambda: False, lambda: moved.append(1))
    assert list(subset.list("trail/")) == infos and len(moved) == 6

    class Watched(writerwatch.Progress):
        def advancing(self):
            moved.append("advancing")
            writerwatch.Progress.advancing(self)

    source = source_of(tmp_path, down=[item.key for item in infos])
    Claimer(one_part(tmp_path), threading.Event(), source=source, monitor=Watched(600)).run()
    opened = len(source.opened)
    assert opened == 18 and moved.count("advancing") >= opened


def test_the_job_of_many_claimers_reads_it_once_the_store_answers(tmp_path):
    """Two nodes of one job: whichever of them holds the part when the wait is over."""
    wanted = fill(tmp_path, objects=6)
    source = source_of(tmp_path, down=[KEY])
    clock = Clock()
    first = Sleeper(clock, lambda sleeper: sleeper.set())
    Claimer(watching(tmp_path), first, source=source, clock=clock, owner="one").run()
    assert first.waits == [5] and source.opened.count(KEY) == 1
    source.down.clear()
    second = Sleeper(clock, lambda sleeper: sleeper.set())
    report = Claimer(watching(tmp_path), second, source=source, clock=clock, owner="two").run()
    assert report["objects"] == 1 and source.opened.count(KEY) == 2
    assert sequences(tmp_path) == wanted
