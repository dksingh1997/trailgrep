"""A TCP or TLS connection whose next line does not fit the listener's buffer waits.

A listener's buffer is full when it holds 20,000 lines or 16 MB. A buffer that is full
by its bytes nearly always has one byte to spare, so a connection that asked only
"is there any room" was told yes, found that its line still did not fit, and went
round again at once: its thread never waited, for as long as storage was slow or the
connection was paused. The connection waits for room for the line it holds.

Nothing here sleeps or measures time: a stand-in for the wait counts the waits, or
events say when a thread waits.
"""

import threading

import pytest

from intake_testlib import Clock, FakeLayer, FakeSocket, no_threads
from trailgrep.intake.buffer import LineBuffer
from trailgrep.intake.listener import LINE_OVERHEAD, POLL_SECONDS, Listener, Session

PEER = "192.0.2.7"
ROUNDS = 500
LINE = b"<134>1 2026-12-20T11:59:50Z fw-1 cef - - - " + b"k=v " * 150   # about 640 bytes


def waiting_connection(buffer, held, line, wait=None):
    """A listener whose buffer already holds `held`, and a connection that has read
    `line` from its sender. Returns `(listener, session, waits)`; `waits` grows by one
    each time the connection waits for room."""
    clock = Clock()
    listener = Listener("lsn_1", "tcp", "0.0.0.0", 5514, 262144, "cr_1", layer=FakeLayer(),
                        clock=clock, spawn=no_threads)
    listener.buffer = buffer
    for text in held:
        assert listener.offer(text, PEER, clock())
    waits = []

    def counting(timeout=None):
        waits.append(timeout)   # the real one blocks up to `timeout`; nobody frees room
        return False
    buffer._room.wait = wait or counting
    session = Session(listener, FakeSocket(line + b"\n"), PEER)
    assert session.step() is True           # reads the line; it does not fit
    assert len(session.pending) == 1
    return listener, session, waits


@pytest.mark.parametrize("full_by", ["bytes", "lines"])
def test_a_connection_whose_line_does_not_fit_waits_for_room(full_by):
    if full_by == "bytes":
        # Room for bytes is gone (the waiting line needs len + 96), room for lines is not.
        buffer = LineBuffer(max_lines=1000, max_bytes=2000)
    else:
        buffer = LineBuffer(max_lines=1, max_bytes=16 * 1024 * 1024)
    listener, session, waits = waiting_connection(buffer, [b"x" * 1500], LINE)
    assert not buffer.offer("probe", len(LINE) + LINE_OVERHEAD)

    for _ in range(ROUNDS):
        assert session.step() is True        # still waiting: nothing was stored
    assert len(session.pending) == 1
    assert waits == [POLL_SECONDS] * ROUNDS


def test_a_line_larger_than_the_whole_buffer_waits_until_it_is_empty():
    buffer = LineBuffer(max_lines=1000, max_bytes=500)
    listener, session, waits = waiting_connection(buffer, [b"x" * 100, b"y" * 100],
                                                  b"<13>" + b"z" * 1000)
    assert session.step() is True and len(waits) == 1
    assert buffer.drop(1) == 1               # one line stored: still not empty
    assert session.step() is True and len(waits) == 2
    assert buffer.drop(1) == 1               # empty: an empty buffer takes any line
    assert session.step() is True
    assert not session.pending and len(buffer) == 1 and len(waits) == 2


def test_the_wait_ends_when_there_is_room_for_the_line_and_not_before():
    """The real wait, with a thread: room for less than the line does not end it with
    a yes, room for the line does."""
    buffer = LineBuffer(max_lines=1000, max_bytes=2000)
    for _ in range(3):
        assert buffer.offer("held", 600)
    real, waiting = buffer._room.wait, threading.Event()

    def wait(timeout=None):
        waiting.set()                        # the lock is held here; `real` lets it go
        return real(timeout)
    buffer._room.wait = wait
    answers = []

    def ask(size):
        waiting.clear()
        thread = threading.Thread(target=lambda: answers.append(buffer.wait_room(30, size)))
        thread.start()
        assert waiting.wait(10)
        buffer.drop(1)                       # taken only once the waiter lets the lock go
        thread.join(10)
        assert not thread.is_alive()

    ask(1500)                                # 1200 held: 1500 more do not fit
    ask(1500)                                # 600 held: they still do not
    assert answers == [False, False]
    assert buffer.offer("held", 600) and buffer.offer("held", 600)
    ask(700)                                 # 1200 held: 700 fit
    assert answers == [False, False, True]
    assert buffer.wait_room(30, 700) is True and buffer.wait_room(30) is True   # no wait


def test_a_connection_that_waits_for_room_notices_a_stop():
    """The listener stops while a connection waits for room: its thread ends."""
    buffer = LineBuffer(max_lines=1000, max_bytes=2000)
    waiting, go_on = threading.Event(), threading.Event()

    def wait(timeout=None):
        waiting.set()
        go_on.wait(10)
        return False
    listener, session, _ = waiting_connection(buffer, [b"x" * 1500], LINE, wait)
    thread = threading.Thread(target=session.run)
    thread.start()
    try:
        assert waiting.wait(10), "the connection never waited for room"
        listener._stop.set()
    finally:
        listener._stop.set()
        go_on.set()
        thread.join(10)
    assert not thread.is_alive()
    assert session.conn.closed and listener.sessions == []
