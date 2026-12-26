"""One connection to one Kafka broker: framing, version check and authentication.

Requests use the oldest versions that every broker from Kafka 0.11 to 4.x still accepts
(the Apache Kafka 4.0 baseline): ApiVersions 0, Metadata 4, ListOffsets 1, Fetch 4,
SaslHandshake 1 and SaslAuthenticate 0 or 1. None of them is a "flexible" version, so the
encoding stays simple.
"""

from __future__ import annotations

import logging
import socket
import ssl
import struct
from typing import Any, Callable, Dict, Optional, Tuple

from .kafka_sasl import KafkaSecurity, SaslError, oauthbearer_message
from .kafka_wire import KafkaProtocolError, Reader, Writer

log = logging.getLogger("trailgrep.streams.kafka")

API_FETCH = 1
API_LIST_OFFSETS = 2
API_METADATA = 3
API_SASL_HANDSHAKE = 17
API_VERSIONS = 18
API_SASL_AUTHENTICATE = 36

# The request version this client speaks, per API.
VERSIONS = {API_FETCH: 4, API_LIST_OFFSETS: 1, API_METADATA: 4, API_SASL_HANDSHAKE: 1,
            API_VERSIONS: 0}
API_NAMES = {API_FETCH: "Fetch", API_LIST_OFFSETS: "ListOffsets", API_METADATA: "Metadata",
             API_SASL_HANDSHAKE: "SaslHandshake", API_VERSIONS: "ApiVersions",
             API_SASL_AUTHENTICATE: "SaslAuthenticate"}
MAX_FRAME_BYTES = 256 * 1024 * 1024

ERRORS = {
    1: "OFFSET_OUT_OF_RANGE", 2: "CORRUPT_MESSAGE", 3: "UNKNOWN_TOPIC_OR_PARTITION",
    5: "LEADER_NOT_AVAILABLE", 6: "NOT_LEADER_OR_FOLLOWER", 7: "REQUEST_TIMED_OUT",
    9: "REPLICA_NOT_AVAILABLE", 13: "NETWORK_EXCEPTION", 29: "TOPIC_AUTHORIZATION_FAILED",
    31: "CLUSTER_AUTHORIZATION_FAILED", 33: "UNSUPPORTED_SASL_MECHANISM",
    34: "ILLEGAL_SASL_STATE", 35: "UNSUPPORTED_VERSION", 56: "KAFKA_STORAGE_ERROR",
    58: "SASL_AUTHENTICATION_FAILED", 74: "FENCED_LEADER_EPOCH", 76: "UNKNOWN_LEADER_EPOCH",
    78: "OFFSET_NOT_AVAILABLE", 100: "UNKNOWN_TOPIC_ID",
}


class KafkaError(Exception):
    """A broker answered with an error code. `code` is the number, `name` its name."""

    def __init__(self, code: int, context: str, detail: Optional[str] = None):
        self.code = code
        self.name = ERRORS.get(code, "error %d" % (code,))
        Exception.__init__(self, "%s: %s%s" % (context, self.name,
                                              " (%s)" % detail if detail else ""))


class KafkaConnectionError(Exception):
    """The connection to a broker failed or was closed."""


SocketFactory = Callable[[str, int, float], Any]


def tls_context(security: KafkaSecurity) -> ssl.SSLContext:
    """The TLS settings for broker connections: TLS 1.2 or later, certificates checked."""
    context = ssl.create_default_context(cafile=security.cafile)
    try:
        context.minimum_version = ssl.TLSVersion.TLSv1_2
    except (AttributeError, ValueError):  # an ssl module that cannot set a floor this way
        context.options |= ssl.OP_NO_TLSv1 | ssl.OP_NO_TLSv1_1
    if security.certfile:
        context.load_cert_chain(security.certfile, security.keyfile)
    if not security.verify:
        context.check_hostname = False
        context.verify_mode = ssl.CERT_NONE
    return context


def open_socket(host: str, port: int, timeout: float,
                security: Optional[KafkaSecurity] = None) -> Any:
    """Open a TCP connection, wrapped in TLS when the security settings ask for it."""
    raw = socket.create_connection((host, port), timeout=timeout)
    try:
        raw.setsockopt(socket.IPPROTO_TCP, socket.TCP_NODELAY, 1)
        if security is not None and security.tls:
            return tls_context(security).wrap_socket(raw, server_hostname=host)
        return raw
    except BaseException:
        raw.close()
        raise


class BrokerConnection(object):
    """A request-and-reply channel to one broker. Not safe to share between threads."""

    def __init__(self, host: str, port: int, security: Optional[KafkaSecurity] = None,
                 client_id: str = "trailgrep", timeout: float = 30.0,
                 socket_factory: Optional[SocketFactory] = None):
        self.host = host
        self.port = port
        self.security = security or KafkaSecurity()
        self.client_id = client_id
        self.timeout = timeout
        self._factory = socket_factory
        self._socket: Any = None
        self._correlation = 0
        self.api_versions: Dict[int, Tuple[int, int]] = {}
        self.session_lifetime_ms = 0

    def __repr__(self) -> str:
        return "BrokerConnection(%s:%d)" % (self.host, self.port)

    @property
    def connected(self) -> bool:
        return self._socket is not None

    def connect(self) -> None:
        """Open the connection, check the broker's API versions and authenticate."""
        if self._socket is not None:
            return
        try:
            if self._factory is not None:
                self._socket = self._factory(self.host, self.port, self.timeout)
            else:
                self._socket = open_socket(self.host, self.port, self.timeout, self.security)
        except (OSError, ssl.SSLError) as err:
            self._socket = None
            raise KafkaConnectionError("cannot connect to %s:%d: %s" % (self.host, self.port,
                                                                       err))
        try:
            self._check_versions()
            if self.security.mechanism:
                self._authenticate()
        except BaseException:
            self.close()
            raise

    def close(self) -> None:
        if self._socket is not None:
            try:
                self._socket.close()
            except OSError:
                pass
            self._socket = None

    # -- framing ---------------------------------------------------------------------

    def _read_exactly(self, size: int) -> bytes:
        parts = []
        while size > 0:
            piece = self._socket.recv(min(size, 1 << 20))
            if not piece:
                raise KafkaConnectionError("%s:%d closed the connection" % (self.host,
                                                                            self.port))
            parts.append(piece)
            size -= len(piece)
        return b"".join(parts)

    def request(self, api_key: int, version: int, body: bytes,
                timeout: Optional[float] = None) -> Reader:
        """Send one request and return a reader positioned at the reply body."""
        if self._socket is None:
            raise KafkaConnectionError("not connected to %s:%d" % (self.host, self.port))
        self._correlation = (self._correlation + 1) & 0x7FFFFFFF
        header = Writer().int16(api_key).int16(version).int32(self._correlation).string(
            self.client_id).build()
        try:
            self._socket.settimeout(timeout or self.timeout)
            self._socket.sendall(struct.pack(">i", len(header) + len(body)) + header + body)
            size = struct.unpack(">i", self._read_exactly(4))[0]
            if size < 4 or size > MAX_FRAME_BYTES:
                raise KafkaProtocolError("reply frame of %d bytes" % (size,))
            reply = self._read_exactly(size)
        except (OSError, ssl.SSLError, KafkaProtocolError, KafkaConnectionError) as err:
            self.close()  # the stream position is unknown after a failure
            if isinstance(err, KafkaConnectionError):
                raise
            raise KafkaConnectionError("%s request to %s:%d failed: %s" % (
                API_NAMES.get(api_key, api_key), self.host, self.port,
                err or type(err).__name__))
        reader = Reader(reply)
        if reader.int32() != self._correlation:
            self.close()
            raise KafkaConnectionError("%s:%d answered a different request" % (self.host,
                                                                               self.port))
        return reader

    # -- handshake -------------------------------------------------------------------

    def _check_versions(self) -> None:
        reader = self.request(API_VERSIONS, 0, b"")
        code = reader.int16()
        if code:
            raise KafkaError(code, "ApiVersions")
        for _ in range(reader.int32()):
            key, low, high = reader.int16(), reader.int16(), reader.int16()
            self.api_versions[key] = (low, high)
        for key, version in VERSIONS.items():
            low, high = self.api_versions.get(key, (0, -1))
            if key in (API_SASL_HANDSHAKE,) and not self.security.mechanism:
                continue
            if not low <= version <= high:
                raise KafkaConnectionError(
                    "broker %s:%d does not support %s version %d (it offers %d to %d); "
                    "Trailgrep needs Kafka 0.11 or later" % (
                        self.host, self.port, API_NAMES[key], version, low, high))

    def _sasl_step(self, version: int, message: bytes) -> bytes:
        reader = self.request(API_SASL_AUTHENTICATE, version, Writer().bytes_(message).build())
        code = reader.int16()
        detail = reader.string()
        reply = reader.bytes_() or b""
        if code:
            # The broker's text is safe to show; the secret we sent is not included.
            raise SaslError("authentication with %s:%d failed: %s%s" % (
                self.host, self.port, ERRORS.get(code, "error %d" % code),
                ": " + detail if detail else ""))
        if version >= 1 and reader.remaining() >= 8:
            self.session_lifetime_ms = reader.int64()
        return reply

    def _authenticate(self) -> None:
        security = self.security
        mechanism = security.wire_mechanism()
        reader = self.request(API_SASL_HANDSHAKE, 1, Writer().string(mechanism).build())
        code = reader.int16()
        offered = reader.array(lambda r: r.string())
        if code:
            raise SaslError("broker %s:%d does not accept SASL mechanism %s; it offers: %s"
                            % (self.host, self.port, mechanism, ", ".join(
                                str(name) for name in offered) or "none"))
        low, high = self.api_versions.get(API_SASL_AUTHENTICATE, (0, 0))
        version = 1 if low <= 1 <= high else 0
        if mechanism == "PLAIN":
            self._sasl_step(version, security.plain())
        elif mechanism == "OAUTHBEARER":
            self._sasl_step(version, oauthbearer_message(security.bearer_token()))
        else:
            scram = security.scram()
            challenge = self._sasl_step(version, scram.first())
            scram.verify(self._sasl_step(version, scram.final(challenge)))
        log.debug("authenticated to %s:%d with %s", self.host, self.port, security.mechanism)


__all__ = ["API_FETCH", "API_LIST_OFFSETS", "API_METADATA", "BrokerConnection", "ERRORS",
           "KafkaConnectionError", "KafkaError", "VERSIONS", "open_socket", "tls_context"]
