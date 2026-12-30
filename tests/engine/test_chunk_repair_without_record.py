"""`engine repair --without-record` and the segments of new events.

When the commit record of an index is gone, `repair` stops, and with
`without_record` it writes a record from the segments that are stored. Of the
segments of new events it took every one, whatever its receipt said, and reported
none of them.

A receipt that is void is the proof that a publication was cancelled: its caller
was told to send the events again, and did. A receipt that is a reservation is of
a segment whose writer has not been told anything yet. Neither was named by the
record that is lost, so neither is taken in now: the events of a cancelled batch
are no longer there twice after the repair.

A segment with no receipt at all is another matter. The lost record named the
segments it had taken over, and their receipts went with that, so such a segment is
either one of those or one whose writer was stopped, and nothing that is stored
says which. It is taken in, as before, and the answer now lists it (`"assumed"`),
so that whoever runs the command knows which events to look at.
"""

import os

import pytest

from trailgrep.engine import EngineError
from trailgrep.engine.chunk import store
from trailgrep.engine.chunk.engine import ChunkEngine
from trailgrep.engine.chunk.receipt import PENDING, VOID
from trailgrep.engine.chunk.segment import SUFFIX


def events(tag, number):
    return [{"_time": "2026-12-20T10:00:%02dZ" % (place % 60), "_type": "custom:json",
             "tag": tag, "n": place} for place in range(number)]


def total(engine, tag=None):
    """The exact number of events of the index, or of those with `tag`."""
    query = {"match_all": {}} if tag is None else {"term": {"tag": tag}}
    answer = engine.search(["main"], {"size": 0, "track_total_hits": True, "query": query})
    assert answer["hits"]["total"]["relation"] == "eq" and not answer.get("partial")
    return answer["hits"]["total"]["value"]


class Place(object):
    """A folder or a bucket; `open()` is another process on it each time."""

    def __init__(self, tmp_path, kind):
        self.root, self.kind, self.count = tmp_path, kind, 0

    def open(self):
        self.count += 1
        options = {"scan_workers": 0}
        if self.kind == "bucket":
            options.update(as_bucket=True, lease_settle=0, list_seconds=0,
                           cache_dir=str(self.root / ("cache-%d" % self.count)))
        return ChunkEngine(str(self.root / "chunks"), **options)

    def files(self, start="", end=""):
        """The paths of the files of the index whose names start and end so."""
        return sorted(path for path in (self.root / "chunks").rglob(start + "*" + end)
                      if path.is_file())

    def lose_the_record(self):
        """What a copy that came without its commit record is."""
        for path in self.files("commit."):
            path.unlink()
        assert not self.files("commit.")


@pytest.fixture(params=["folder", "bucket"])
def place(request, tmp_path):
    return Place(tmp_path, request.param)


@pytest.fixture(autouse=True)
def no_long_wait(monkeypatch):
    """A repair that finds no commit record lists the folder again for a while before
    it believes that (`test_chunk_repair_listed_late.py`). Here the record is gone."""
    monkeypatch.setattr(store, "RECEIPT_WAIT_SECONDS", 0.02, raising=False)


def refused(save):
    raise RuntimeError("the checkpoint store does not answer")


def test_a_publication_that_was_cancelled_is_not_taken_in(place):
    engine = place.open()
    engine.create_index("main")
    engine.ingest("main", events("a", 7))
    # The segment is stored and its checkpoint cannot be saved: the publication is
    # cancelled, and a void receipt is kept as the proof.
    with pytest.raises(RuntimeError):
        with engine.checkpoint_publication(lambda pending, accepted, rejected: refused(pending)):
            engine.ingest("main", events("b", 5))
    (void,) = [path for path in place.files("added.") if path.stat().st_size == len(VOID)]
    assert total(engine) == 7, "a cancelled publication is not part of the index"
    engine.ingest("main", events("b", 5))            # the caller sends the batch again
    assert total(engine) == 12 and total(engine, "b") == 5
    before = len(place.files(end=SUFFIX))

    place.lose_the_record()
    with pytest.raises(EngineError) as stopped:
        place.open().repair("main")
    assert stopped.value.status == 409 and not place.files("commit.")
    assert void.read_bytes() == VOID, "the proof of the cancellation is still stored"
    done = place.open().repair("main", without_record=True)
    assert done["lost_segments"] == [] and done["record_rewritten"]
    assert done["unacknowledged"] == []
    for reader in (engine, place.open()):
        assert total(reader) == 12 and total(reader, "b") == 5
    verified = place.open().verify_index("main", deep=True)
    assert (verified["events"], verified["unresolved"]) == (12, 0)
    # What the lost record had named is listed: in a folder both batches, whose
    # receipts went with the record; in a bucket a receipt stays for a minute.
    taken = sorted(item["events"] for item in done.get("assumed") or [])
    assert taken == ([5, 7] if place.kind == "folder" else [])
    assert len(place.files(end=SUFFIX)) == before, "nothing was removed"


def test_a_segment_without_any_receipt_is_taken_in_and_said(tmp_path, monkeypatch):
    monkeypatch.setattr(store, "UNACKED_AFTER", 0.0)    # no wait for a writer to finish
    monkeypatch.setattr(store, "SEAL_SECONDS", 60)      # as in a bucket: receipts stay
    place = Place(tmp_path, "folder")
    engine = place.open()
    engine.create_index("main")
    engine.ingest("main", events("a", 7))
    engine.ingest("main", events("b", 5))
    receipts = place.files("added.")
    assert len(receipts) == 2
    # The writer of the second batch was stopped before its receipt: its caller got
    # no answer and sends the batch again.
    receipts[1].unlink()
    engine.ingest("main", events("b", 5))
    counted = place.open().repair("main")
    assert [item["events"] for item in counted["unacknowledged"]] == [5]
    (bare,) = [item["segment"] for item in counted["unacknowledged"]]

    place.lose_the_record()
    done = place.open().repair("main", without_record=True)
    # Nothing that is stored tells this segment from one the lost record had named.
    # It is part of the index now, and the answer names it.
    assert done["assumed"] == [{"segment": bare, "events": 5,
                                "bytes": os.path.getsize(str(place.files(bare)[0]))}]
    assert done["unacknowledged"] == [] and done["record_rewritten"]
    assert total(place.open()) == 17 and total(place.open(), "b") == 10
    # Once is enough: the record that was written names the segment.
    again = place.open().repair("main", without_record=True)
    assert "assumed" not in again and not again["record_rewritten"]


def test_a_segment_whose_receipt_is_reserved_is_left_to_its_writer(tmp_path, monkeypatch):
    monkeypatch.setattr(store, "SEAL_SECONDS", 60)      # the receipt of a batch stays
    place = Place(tmp_path, "folder")
    engine = place.open()
    engine.create_index("main")
    engine.ingest("main", events("a", 7))
    before = place.files("added.")
    engine.ingest("main", events("b", 5))
    (receipt,) = [path for path in place.files("added.") if path not in before]
    # As while the writer of the second batch is between its segment and its receipt.
    receipt.write_bytes(PENDING)
    assert total(place.open()) == 7

    place.lose_the_record()
    done = place.open().repair("main", without_record=True)
    assert done["record_rewritten"] and "assumed" not in done
    assert receipt.read_bytes() == PENDING and total(place.open()) == 7
    # The writer goes on and publishes: the events are there, once.
    receipt.write_bytes(b"")
    assert total(place.open()) == 12 and total(place.open(), "b") == 5


def test_an_index_without_events_and_without_its_record_gets_one(place):
    engine = place.open()
    engine.create_index("main")
    place.lose_the_record()
    done = place.open().repair("main", without_record=True)
    assert done == {"index": "main", "lost_segments": [], "record_rewritten": True,
                    "unacknowledged": [], "unacknowledged_action": None}
    engine = place.open()
    engine.ingest("main", events("a", 7))
    assert total(place.open()) == 7
