"""A stream connection that is stopped, or built again, after the object store refused
a write stores every event once.

One read of a busy topic can hold more than a buffer file takes, so a file is written
in the middle of what was read. A position is saved only for a read that is stored
whole. A stop used to write the first part of such a read to a file and save nothing
for it, so the whole read came again after the start and its first part was indexed
twice. And a reader that was built again (the connection was changed through another
process) took over the buffer of the one before it, with the events that one could not
write, and read the same events in beside them.
"""

import pytest

from streams_flows import *  # noqa: F401,F403 - the fixtures and helpers of this folder
from streams_flows import connect, indexed, kafka, offset_of, produce, restarted, run

from trailgrep.connections import runner as running

PAD = "x" * 200


def small_files(monkeypatch, events):
    """Make a buffer file hold this many of the padded events."""
    line = len('{"n":10,"pad":"%s"}' % PAD) + 1
    monkeypatch.setattr(running, "MAX_BYTES", line * events)


class Store(object):
    """Lets the service's own object store refuse writes."""

    def __init__(self, svc, monkeypatch):
        self.refuse = 0          # how many writes to refuse from now on
        self.left = None         # how many writes to take before every one is refused
        self.refused = self.written = 0
        store = svc.clients.system_store()
        real = store.put

        def put(key, data):
            if self.refuse or self.left == 0:
                self.refuse = max(0, self.refuse - 1)
                self.refused += 1
                raise OSError("503 Slow Down")
            if self.left is not None:
                self.left -= 1
            self.written += 1
            return real(key, data)
        monkeypatch.setattr(store, "put", put)


def test_a_normal_stop_after_a_refused_write_stores_no_event_twice(
        app, api, svc, clock, monkeypatch):
    cluster = kafka(svc)
    store = Store(svc, monkeypatch)
    small_files(monkeypatch, 77)
    made = connect(api)
    produce(cluster, range(100), pad=PAD)
    # The store refuses the write that falls in the middle of what was read.
    store.refuse = 1
    svc.tick(clock.advance(1000))
    assert (store.refused, store.written) == (1, 0)
    assert offset_of(svc, made) is None
    # The store is back. The server is stopped normally and started again.
    again = restarted(app, svc, cluster, clock)
    run(again, clock, 4)
    assert indexed(app, made) == list(range(100))
    assert offset_of(again, made) == "100"


def test_a_stop_while_the_store_is_still_down_stores_no_event_twice(
        app, api, svc, clock, monkeypatch):
    """The first file of a read is written and indexed, the second one is refused, and
    the store is still away when the server stops: the read is not saved, comes again
    after the start, and what the first file holds of it is left out."""
    cluster = kafka(svc)
    store = Store(svc, monkeypatch)
    small_files(monkeypatch, 60)
    made = connect(api)
    produce(cluster, range(100), pad=PAD)
    store.left = 1
    svc.tick(clock.advance(1000))
    assert store.written == 1 and store.refused >= 1
    first = indexed(app, made)
    assert first == list(range(len(first))) and 50 < len(first) < 70, \
        "the file that was written is indexed"
    assert offset_of(svc, made) is None, "the read is not stored whole"
    again = restarted(app, svc, cluster, clock)        # the stop cannot write either
    store.left = None
    run(again, clock, 4)
    assert indexed(app, made) == list(range(100))
    assert offset_of(again, made) == "100"


@pytest.mark.parametrize("edited", [False, True], ids=["not_edited", "edited"])
def test_a_reader_built_again_while_the_store_is_down_stores_nothing_twice(
        app, api, svc, clock, monkeypatch, edited):
    """With two processes on one data directory an edit arrives, in the process that
    runs the connections, as a new version of the stored record, and the reader is
    built again."""
    cluster = kafka(svc)
    store = Store(svc, monkeypatch)
    made = connect(api)
    produce(cluster, range(5))
    store.left = 0
    svc.tick(clock.advance(1000))            # the five events are read; the write is refused
    assert store.refused >= 1
    if edited:
        # What the worker process sees of a rename made through the API process.
        app.store.patch("connections", made["id"], {"name": "Audit topic, renamed"})
    svc.tick(clock.advance(1000))            # the store is still down
    store.left = None
    run(svc, clock, 3)
    assert indexed(app, made) == [0, 1, 2, 3, 4]
    assert offset_of(svc, made) == "5"


def test_a_reader_built_again_in_the_middle_of_a_read_leaves_out_what_is_stored(
        app, api, svc, clock, monkeypatch):
    """The same edit when a part of the read is in a file already."""
    cluster = kafka(svc)
    store = Store(svc, monkeypatch)
    small_files(monkeypatch, 60)
    made = connect(api)
    produce(cluster, range(100), pad=PAD)
    store.left = 1
    svc.tick(clock.advance(1000))
    assert store.written == 1 and offset_of(svc, made) is None
    app.store.patch("connections", made["id"], {"name": "Audit topic, renamed"})
    svc.tick(clock.advance(1000))            # built again; the store is still down
    store.left = None
    run(svc, clock, 4)
    assert indexed(app, made) == list(range(100))
    assert offset_of(svc, made) == "100"
