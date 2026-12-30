"""Syslog on the wire, without a socket: framing, datagrams, who may send.

Everything here takes bytes and returns values, so it is tested with bytes.

TCP framing (RFC 6587) comes in two kinds, and a sender uses one of them for the whole
connection:

    newline-delimited   <34>Oct 11 22:14:15 host app: text\\n
    octet-counted       58 <34>1 2026-12-24T10:00:00Z host app - - - text

`Framer` decides from the first bytes of the connection: a count, a space and the `<`
of a priority mean octet-counted, anything else means one message per line. It then yields
whole messages however the bytes were cut up on the way.

Size. A message longer than `max_bytes` is skipped and reported, never buffered: an
over-long line is discarded up to its newline, an over-long counted frame is skipped by
its count. The buffer therefore never holds more than one message and one read. The
limit counts a line without its ending (the CR, NUL and LF bytes at its end), and it
counts the same wherever the reads fall: a line of exactly `max_bytes` that ends in
CR LF is a message also when one read ends after the CR.

A count that makes no sense (a letter where the count should be, or a frame larger than
`MAX_SKIP_BYTES`) means the two ends disagree about where messages start. There is no
way back in step, so the framer says so and the caller closes the connection; the
sender reconnects and starts cleanly.
"""

from __future__ import annotations

import ipaddress
from typing import Any, List, Optional, Sequence, Tuple

NEWLINE = "newline"
OCTET_COUNTED = "octet_counted"

#: Kinds of result a framer yields: `(kind, payload)`.
MESSAGE = "message"        # payload: the message bytes
TOO_LARGE = "too_large"    # payload: its size in bytes
MALFORMED = "malformed"    # payload: a sentence that says what is wrong

#: An octet count above this is taken for a framing fault, not for a message to skip.
MAX_SKIP_BYTES = 64 * 1024 * 1024
MAX_COUNT_DIGITS = 10
_DIGITS = b"0123456789"
_STRIP = b"\r\n\x00"

Result = Tuple[str, Any]


class Framer(object):
    """Cuts the byte stream of one TCP connection into syslog messages.

        framer = Framer(max_bytes=262144)
        for kind, payload in framer.feed(chunk): ...
        for kind, payload in framer.finish(): ...     # when the sender closed

    After a `MALFORMED` result `closed` is true and further bytes are ignored.
    """

    def __init__(self, max_bytes: int):
        self.max_bytes = int(max_bytes)
        self.mode: Optional[str] = None
        self.closed = False
        self._buffer = bytearray()
        self._skip = 0            # bytes of an over-long counted frame still to discard
        self._skip_size = 0       # the size that frame said it has
        self._discarding = False  # inside an over-long line, up to its newline
        self._discarded = 0

    def feed(self, data: bytes) -> List[Result]:
        """The messages completed by `data`, in order."""
        results: List[Result] = []
        if self.closed or not data:
            return results
        self._buffer += data
        if self.mode is None and not self._detect(results):
            return results
        if self.mode == OCTET_COUNTED:
            self._counted(results)
        else:
            self._lines(results)
        return results

    def finish(self) -> List[Result]:
        """What is left when the sender closes: a last line without a newline is a
        message; a counted frame that was cut short is reported."""
        results: List[Result] = []
        if self.closed:
            return results
        self.closed = True
        rest = bytes(self._buffer)
        self._buffer = bytearray()
        if self.mode == OCTET_COUNTED:
            if self._skip:
                results.append((TOO_LARGE, self._skip_size))
            elif rest.strip(b" " + _STRIP):
                results.append((MALFORMED, "The connection closed in the middle of an "
                                           "octet-counted message; the last message "
                                           "was cut short."))
            return results
        if self._discarding:
            results.append((TOO_LARGE, self._discarded + len(rest)))
            return results
        self._line(rest, results)
        return results

    # -- which framing ---------------------------------------------------------------

    def _detect(self, results: List[Result]) -> bool:
        """Decide the framing from the first bytes. False while more are needed."""
        if self._buffer[:1] and self._buffer[0] in _STRIP:
            self._buffer = self._buffer.lstrip(_STRIP)  # blank lines before the first
        head = bytes(self._buffer[:MAX_COUNT_DIGITS + 2])
        if not head:
            return False
        if head[:2] == b"\x16\x03":
            self._fail(results, "The sender started a TLS handshake but this listener "
                                "is plain TCP. Create the listener with protocol tls, "
                                "or turn TLS off in the sender.")
            return False
        digits = 0
        while digits < len(head) and head[digits] in _DIGITS:
            digits += 1
        if digits == 0 or head[:1] == b"0" or digits > MAX_COUNT_DIGITS:
            self.mode = NEWLINE
        elif digits == len(head):
            return False  # only digits so far: wait for what follows them
        elif head[digits:digits + 1] != b" ":
            self.mode = NEWLINE
        elif digits + 1 == len(head):
            return False  # a count and a space: the next byte decides
        else:
            # RFC 6587: the count, a space, then the message, which starts with <PRI>.
            self.mode = OCTET_COUNTED if head[digits + 1:digits + 2] == b"<" else NEWLINE
        return True

    def _fail(self, results: List[Result], why: str) -> None:
        results.append((MALFORMED, why))
        self.closed = True
        self._buffer = bytearray()

    # -- newline-delimited -----------------------------------------------------------

    def _line(self, line: bytes, results: List[Result]) -> None:
        line = line.rstrip(_STRIP)
        if not line.strip():
            return
        if len(line) > self.max_bytes:
            results.append((TOO_LARGE, len(line)))
        else:
            results.append((MESSAGE, line))

    def _lines(self, results: List[Result]) -> None:
        buffer = self._buffer
        start = 0
        while True:
            end = buffer.find(b"\n", start)
            if end < 0:
                break
            if self._discarding:
                results.append((TOO_LARGE, self._discarded + end - start))
                self._discarding = False
                self._discarded = 0
            else:
                self._line(bytes(buffer[start:end]), results)
            start = end + 1
        if start:
            del buffer[:start]
        if self._discarding:
            self._discarded += len(buffer)
            del buffer[:]
        elif len(buffer) > self.max_bytes:
            # No newline within the limit. The limit counts the line without its
            # ending (`_line` takes CR, NUL and LF off the end), so it is counted the
            # same way here, wherever a read ended: between a CR and its LF too.
            if len(buffer.rstrip(_STRIP)) > self.max_bytes:
                # The rest of this line is thrown away as it arrives, and counted
                # once when its newline does.
                self._discarding = True
                self._discarded = len(buffer)
                del buffer[:]
            else:
                # Only its ending is over the limit so far. One byte of the ending is
                # kept beyond the limit and no more, so a sender that goes on sending
                # CR or NUL cannot make the buffer grow; a byte of text after them
                # makes the line too long, as it would in one read.
                del buffer[self.max_bytes + 1:]

    # -- octet-counted ---------------------------------------------------------------

    def _counted(self, results: List[Result]) -> None:
        buffer = self._buffer
        position = 0
        size = len(buffer)
        while position < size and not self.closed:
            if self._skip:
                gone = min(self._skip, size - position)
                position += gone
                self._skip -= gone
                if self._skip:
                    break
                results.append((TOO_LARGE, self._skip_size))
                continue
            while position < size and buffer[position] in _STRIP:
                position += 1  # a sender may put a newline between frames
            if position >= size:
                break
            digits = position
            while digits < size and digits - position <= MAX_COUNT_DIGITS \
                    and buffer[digits] in _DIGITS:
                digits += 1
            if digits == size and digits - position <= MAX_COUNT_DIGITS:
                break  # the count is not complete yet
            if digits == position or digits - position > MAX_COUNT_DIGITS \
                    or buffer[digits:digits + 1] != b" ":
                self._fail(results, "An octet-counted message must start with its "
                                    "length and a space, and this one does not. The "
                                    "sender mixes framings or miscounts; set it to "
                                    "octet-counted or to newline framing, not both.")
                return
            length = int(bytes(buffer[position:digits]))
            if length > MAX_SKIP_BYTES:
                self._fail(results, "An octet count of %d bytes is not a syslog message. "
                                    "The sender's framing does not match; check that it "
                                    "counts bytes, not characters." % (length,))
                return
            body = digits + 1
            if length > self.max_bytes:
                available = min(length, size - body)
                position = body + available
                self._skip = length - available
                self._skip_size = length
                if not self._skip:
                    results.append((TOO_LARGE, length))
                continue
            if size - body < length:
                break  # the message is not complete yet
            message = bytes(buffer[body:body + length]).rstrip(_STRIP)
            if message.strip():
                results.append((MESSAGE, message))
            position = body + length
        if not self.closed and position:
            del buffer[:position]


def datagram(data: bytes, max_bytes: int) -> Result:
    """One UDP datagram is one message. Returns `(MESSAGE, bytes)`, `(TOO_LARGE, size)`
    or `(MALFORMED, why)` for a datagram with nothing in it."""
    if len(data) > max_bytes:
        return TOO_LARGE, len(data)
    message = data.rstrip(_STRIP)
    if not message.strip():
        return MALFORMED, "An empty datagram."
    return MESSAGE, message


def text(message: bytes) -> str:
    """The message as text. Syslog is UTF-8 by standard and anything in practice, so
    bytes that are not UTF-8 become the replacement character and the line is kept."""
    return message.decode("utf-8", "replace")


# -- who may send ----------------------------------------------------------------------


def parse_allow(entries: Sequence[Any]) -> List[Any]:
    """The `allow` list as networks. An entry is a CIDR block (`10.0.0.0/8`,
    `fd00::/8`) or one address. Raises `ValueError` naming the entry that is neither."""
    networks = []
    for entry in entries:
        if not isinstance(entry, str) or not entry.strip():
            raise ValueError("%r is not a CIDR block or an address" % (entry,))
        try:
            networks.append(ipaddress.ip_network(entry.strip(), strict=False))
        except ValueError:
            raise ValueError("%r is not a CIDR block such as 10.0.0.0/8 or an address "
                             "such as 192.0.2.10" % (entry,))
    return networks


def is_allowed(networks: Sequence[Any], address: Optional[str]) -> bool:
    """Whether `address` may send. An empty list allows everyone. An IPv4 sender seen
    through an IPv6 socket (`::ffff:192.0.2.10`) is matched as IPv4."""
    if not networks:
        return True
    try:
        peer = ipaddress.ip_address(str(address or "").split("%", 1)[0])
    except ValueError:
        return False
    mapped = getattr(peer, "ipv4_mapped", None)
    if mapped is not None:
        peer = mapped
    return any(peer.version == network.version and peer in network for network in networks)


__all__ = ["Framer", "MALFORMED", "MAX_SKIP_BYTES", "MESSAGE", "NEWLINE", "OCTET_COUNTED",
           "TOO_LARGE", "datagram", "is_allowed", "parse_allow", "text"]
