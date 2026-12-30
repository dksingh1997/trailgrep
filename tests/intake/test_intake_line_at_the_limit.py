"""The size limit of a TCP line counts the line without its ending, however it was cut.

Where a read ends is decided by the network and by what was sent before the line on
the same connection, not by the sender. A line of exactly the limit that ends in CR LF
is a message when the CR and the LF arrive in one read, so it is one too when a read
ends between them.
"""

import random

import pytest

from intake_testlib import Clock, FakeLayer, FakeSocket, no_threads
from trailgrep.intake import syslog
from trailgrep.intake.listener import Listener, Session
from trailgrep.intake.listeners import DEFAULT_TCP_BYTES

PEER = "192.0.2.7"
HEAD = b"<134>1 2026-12-20T11:59:50Z fw-1 app - - - "
LINE = HEAD + b"x" * (DEFAULT_TCP_BYTES - len(HEAD))      # exactly the limit


def counted(reads):
    listener = Listener("lsn_1", "tcp", "0.0.0.0", 5514, DEFAULT_TCP_BYTES, "cr_1",
                        layer=FakeLayer(), clock=Clock(), spawn=no_threads)
    session = Session(listener, FakeSocket(*(list(reads) + [b""])), PEER)
    for _ in range(100):
        if not session.step():
            break
    counters = listener.counters.view()
    return counters["accepted"], counters["dropped"]["too_large"]


@pytest.mark.parametrize("reads,lines", [
    pytest.param([LINE + b"\r", b"\n"], 1, id="a read ends between CR and LF"),
    pytest.param([LINE + b"\r", b"\n" + LINE + b"\r", b"\n"], 2,
                 id="twice on one connection"),
    pytest.param([LINE + b"\x00", b"\r", b"\n"], 1, id="NUL, CR and LF in three reads"),
    pytest.param([LINE + b"\r\n"], 1, id="CR and LF in one read"),
    pytest.param([LINE, b"\r\n"], 1, id="a read ends before CR"),
    pytest.param([LINE + b"\r"], 1, id="the sender closes after CR"),
])
def test_a_line_of_exactly_the_limit_is_kept_however_it_was_cut(reads, lines):
    assert len(LINE) == DEFAULT_TCP_BYTES
    assert counted(reads) == (lines, 0)


@pytest.mark.parametrize("reads", [
    pytest.param([LINE + b"x\r", b"\n"], id="a read ends between CR and LF"),
    pytest.param([LINE + b"x\r\n"], id="CR and LF in one read"),
    pytest.param([LINE + b"\r", b"x\n"], id="text after the CR"),
])
def test_a_line_one_byte_over_the_limit_is_too_large_however_it_was_cut(reads):
    assert counted(reads) == (0, 1)


def framed(pieces, limit):
    framer = syslog.Framer(limit)
    results = []
    for piece in pieces:
        results.extend(framer.feed(piece))
        assert len(framer._buffer) <= limit + 1 + len(piece)
    results.extend(framer.finish())
    # What is compared: which lines are messages and which are too large. The size
    # reported for a line that is too large is not part of it.
    return [(kind, payload if kind == syslog.MESSAGE else None) for kind, payload in results]


def test_the_same_bytes_give_the_same_messages_wherever_the_reads_fall():
    """Streams of lines around the limit, with CR and NUL at their ends and inside,
    each cut after every byte and at random places."""
    chance = random.Random(20261230)
    limit = 6
    for _ in range(400):
        stream = b"<" + bytes(chance.choice(b"ab \r\x00\n\r\n") for _ in range(
            chance.randint(0, 28)))
        whole = framed([stream], limit)
        for at in range(1, len(stream)):
            assert framed([stream[:at], stream[at:]], limit) == whole, (stream, at)
        for _ in range(4):
            cuts = sorted(chance.sample(range(len(stream) + 1), min(4, len(stream))))
            pieces = [stream[a:b] for a, b in zip([0] + cuts, cuts + [len(stream)])]
            assert framed([piece for piece in pieces if piece], limit) == whole, (
                stream, cuts)


def test_a_sender_that_sends_only_line_endings_cannot_fill_the_memory():
    """After a line of the limit a sender goes on with CR and NUL and no LF. The framer
    holds the line and one byte, however much arrives; the line is still a message when
    its LF comes, and too large when text comes instead."""
    limit = 64
    line = b"<13>" + b"y" * (limit - 4)
    for last, expected in ((b"\n", [(syslog.MESSAGE, line)]), (b"z\n", [syslog.TOO_LARGE])):
        framer = syslog.Framer(limit)
        assert framer.feed(line) == []
        for _ in range(200):
            assert framer.feed(b"\r\x00" * 500) == []
            assert len(framer._buffer) <= limit + 1
        results = framer.feed(last)
        assert [result if result[0] == syslog.MESSAGE else result[0]
                for result in results] == expected
        assert framer.feed(b"<13>next\n") == [(syslog.MESSAGE, b"<13>next")]
