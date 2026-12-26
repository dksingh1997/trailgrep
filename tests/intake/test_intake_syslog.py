"""Syslog framing, datagrams and allow lists, with bytes and no sockets."""

import random

import pytest

from trailgrep.intake import syslog
from trailgrep.intake.syslog import MALFORMED, MESSAGE, TOO_LARGE, Framer

A = b"<34>Oct 11 22:14:15 mymachine su: 'su root' failed for lonvick on /dev/pts/8"
B = b"<165>1 2026-12-20T11:59:50.003Z web-1 app 4242 ID47 - An application event"
C = b"<13>Dec 20 11:59:51 fw-1 kernel: DROP IN=eth0 SRC=203.0.113.9"


def counted(*messages):
    return b"".join(b"%d %s" % (len(message), message) for message in messages)


def lines(*messages):
    return b"".join(message + b"\n" for message in messages)


def feed_all(framer, data, step=None):
    """Everything a framer yields for `data`, fed whole or in pieces of `step` bytes."""
    results = []
    if step is None:
        results += framer.feed(data)
    else:
        for start in range(0, len(data), step):
            results += framer.feed(data[start:start + step])
    return results + framer.finish()


def messages(results):
    return [payload for kind, payload in results if kind == MESSAGE]


# -- which framing -----------------------------------------------------------------------


def test_newline_framing_is_detected_and_split():
    framer = Framer(1024)
    assert messages(framer.feed(lines(A, B, C))) == [A, B, C]
    assert framer.mode == syslog.NEWLINE


def test_octet_counting_is_detected_and_split():
    framer = Framer(1024)
    assert messages(framer.feed(counted(A, B, C))) == [A, B, C]
    assert framer.mode == syslog.OCTET_COUNTED


def test_a_counted_message_may_hold_newlines():
    multi = b"<13>1 - host app - - - line one\nline two\nline three"
    framer = Framer(1024)
    assert messages(framer.feed(counted(multi, A))) == [multi, A]


@pytest.mark.parametrize("step", [1, 2, 3, 7, 64, 1000])
def test_the_result_does_not_depend_on_how_the_bytes_were_cut(step):
    assert messages(feed_all(Framer(1024), lines(A, B, C), step)) == [A, B, C]
    assert messages(feed_all(Framer(1024), counted(A, B, C), step)) == [A, B, C]


def test_detection_waits_for_enough_bytes():
    framer = Framer(1024)
    assert framer.feed(b"7") == [] and framer.mode is None
    assert framer.feed(b"8") == [] and framer.mode is None
    assert framer.feed(b" ") == [] and framer.mode is None   # a count and a space: not yet
    assert framer.feed(b"<") == [] and framer.mode == syslog.OCTET_COUNTED


@pytest.mark.parametrize("first", [
    b"200 OK from a web log\n",            # digits and a space, but no <PRI> after them
    b"2026-12-20 11:59:50 a dated line\n",
    b"12345678901234567890 too many digits to be a count\n",
    b"0 <13>zero is not a count\n",
    b"plain text\n",
    b"\xff\xfe not text at all\n",
])
def test_lines_that_only_look_like_a_count_are_newline_framed(first):
    framer = Framer(1024)
    assert messages(framer.feed(first + A + b"\n")) == [first.rstrip(b"\n"), A]
    assert framer.mode == syslog.NEWLINE


def test_blank_lines_and_line_endings_are_not_messages():
    data = b"\n\r\n" + A + b"\r\n\n\n" + B + b"\x00\n   \n" + C
    assert messages(feed_all(Framer(1024), data)) == [A, B, C]


def test_a_last_line_without_a_newline_is_a_message_when_the_sender_closes():
    framer = Framer(1024)
    assert messages(framer.feed(A + b"\n" + B)) == [A]
    assert messages(framer.finish()) == [B]
    assert framer.closed and framer.feed(C + b"\n") == []


def test_a_sender_that_puts_newlines_between_counted_frames_is_read():
    data = counted(A) + b"\n" + counted(B) + b"\r\n" + counted(C)
    assert messages(feed_all(Framer(1024), data, 5)) == [A, B, C]


# -- size --------------------------------------------------------------------------------


@pytest.mark.parametrize("step", [None, 1, 10, 4096])
def test_an_overlong_line_is_dropped_whole_and_the_next_one_is_read(step):
    big = b"<13>" + b"x" * 5000
    results = feed_all(Framer(1024), lines(A, big, B), step)
    assert results == [(MESSAGE, A), (TOO_LARGE, len(big)), (MESSAGE, B)]


@pytest.mark.parametrize("step", [None, 1, 10, 4096])
def test_an_overlong_counted_frame_is_skipped_by_its_count(step):
    big = b"<13>" + b"x\n" * 3000          # newlines inside must not resynchronise
    results = feed_all(Framer(1024), counted(A, big, B), step)
    assert results == [(MESSAGE, A), (TOO_LARGE, len(big)), (MESSAGE, B)]


def test_the_buffer_stays_bounded_while_a_huge_message_streams_through():
    for framer, head in ((Framer(1024), b"<13>"), (Framer(1024), b"9000000 <13>")):
        framer.feed(head)
        for _ in range(200):
            assert framer.feed(b"y" * 8192) == []
            assert len(framer._buffer) <= 1024 + 8192
        assert len(framer._buffer) <= 1024 + 8192


def test_a_message_of_exactly_the_limit_is_kept():
    exact = b"<13>" + b"z" * 1020
    assert messages(feed_all(Framer(1024), lines(exact))) == [exact]
    assert messages(feed_all(Framer(1024), counted(exact))) == [exact]
    assert feed_all(Framer(1024), counted(exact + b"z")) == [(TOO_LARGE, 1025)]


def test_an_overlong_message_cut_off_by_the_close_is_still_counted():
    framer = Framer(100)
    framer.feed(b"<13>" + b"x" * 500)
    assert framer.finish() == [(TOO_LARGE, 504)]
    framer = Framer(100)
    framer.feed(b"5000 <13>" + b"x" * 500)
    assert framer.finish() == [(TOO_LARGE, 5000)]


# -- framing that is broken --------------------------------------------------------------


def test_a_wrong_count_ends_the_connection_with_the_reason():
    # The count is two bytes short, so the next frame starts in the middle of this one.
    framer = Framer(1024)
    data = b"%d %s" % (len(A) - 2, A) + counted(B)
    results = framer.feed(data)
    assert results[0] == (MESSAGE, A[:-2])
    assert results[1][0] == MALFORMED and "length and a space" in results[1][1]
    assert framer.closed and framer.feed(counted(C)) == [] and framer.finish() == []


def test_a_count_too_long_or_too_large_is_malformed():
    framer = Framer(1024)
    framer.feed(counted(A))
    (kind, why), = framer.feed(b"123456789012 <13>x")
    assert kind == MALFORMED and framer.closed
    framer = Framer(1024)
    framer.feed(counted(A))
    (kind, why), = framer.feed(b"%d <13>x" % (syslog.MAX_SKIP_BYTES + 1,))
    assert kind == MALFORMED and "not a syslog message" in why


def test_a_counted_frame_cut_short_by_the_close_is_reported():
    framer = Framer(1024)
    assert messages(framer.feed(counted(A) + b"50 <13>only the start")) == [A]
    (kind, why), = framer.finish()
    assert kind == MALFORMED and "cut short" in why


def test_tls_sent_to_a_plain_listener_is_named():
    framer = Framer(1024)
    (kind, why), = framer.feed(b"\x16\x03\x01\x02\x00\x01\x00\x01\xfc\x03\x03")
    assert kind == MALFORMED and "TLS" in why and framer.closed


def test_random_streams_never_raise_and_never_buffer_more_than_a_message():
    rng = random.Random(514)
    alphabet = [b"\n", b" ", b"<13>", b"5 ", b"70000 ", b"\x00", b"\xff", b"9", b"abc",
                b"\r\n", b"12 <34>hello you", b"x" * 300]
    for _ in range(400):
        framer = Framer(256)
        for _ in range(rng.randrange(1, 60)):
            chunk = b"".join(rng.choice(alphabet) for _ in range(rng.randrange(1, 6)))
            for kind, payload in framer.feed(chunk):
                assert kind in (MESSAGE, TOO_LARGE, MALFORMED)
                if kind == MESSAGE:
                    assert 0 < len(payload) <= 256
            assert len(framer._buffer) <= 256 + len(chunk) + 16
        framer.finish()


# -- datagrams and text ------------------------------------------------------------------


def test_one_datagram_is_one_message():
    assert syslog.datagram(A, 1024) == (MESSAGE, A)
    assert syslog.datagram(A + b"\n", 1024) == (MESSAGE, A)
    assert syslog.datagram(A + b"\r\n\x00", 1024) == (MESSAGE, A)
    two_lines = A + b"\n" + B
    assert syslog.datagram(two_lines, 1024) == (MESSAGE, two_lines)


def test_a_datagram_over_the_limit_or_with_nothing_in_it_is_not_a_message():
    assert syslog.datagram(b"x" * 1025, 1024) == (TOO_LARGE, 1025)
    assert syslog.datagram(b"x" * 1024, 1024)[0] == MESSAGE
    for empty in (b"", b"\n", b"\x00\x00", b"  \r\n"):
        assert syslog.datagram(empty, 1024)[0] == MALFORMED


def test_bytes_that_are_not_utf8_are_kept_as_replacement_characters():
    assert syslog.text(b"<13>caf\xc3\xa9") == "<13>caf\u00e9"
    assert syslog.text(b"<13>caf\xe9 \xff") == "<13>caf\ufffd \ufffd"
    assert syslog.text(b"\xef\xbb\xbf<13>bom") == "\ufeff<13>bom"


# -- who may send ------------------------------------------------------------------------


def test_an_empty_allow_list_lets_everyone_in():
    assert syslog.is_allowed([], "203.0.113.9") and syslog.is_allowed([], "") \
        and syslog.is_allowed([], None)


def test_cidr_blocks_and_single_addresses():
    allow = syslog.parse_allow(["10.0.0.0/8", "192.0.2.10", "fd00::/8", " 172.16.5.4/32 "])
    for inside in ("10.1.2.3", "192.0.2.10", "fd12::1", "172.16.5.4", "::ffff:10.9.9.9",
                   "fd00::5%eth0"):
        assert syslog.is_allowed(allow, inside), inside
    for outside in ("11.0.0.1", "192.0.2.11", "fe80::1", "::ffff:11.0.0.1", "", None,
                    "not an address", "10.0.0.1:514"):
        assert not syslog.is_allowed(allow, outside), outside


def test_a_block_with_host_bits_is_read_as_its_network():
    (network,) = syslog.parse_allow(["10.1.2.3/8"])
    assert str(network) == "10.0.0.0/8"


@pytest.mark.parametrize("entry", ["10.0.0.0/33", "ten.zero", "", "   ", 5, None, "10.0.0.0/8/8"])
def test_an_entry_that_is_no_block_is_named(entry):
    with pytest.raises(ValueError) as caught:
        syslog.parse_allow(["10.0.0.0/8", entry])
    assert repr(entry) in str(caught.value)
