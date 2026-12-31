"""A test-only Kafka: its own encoder for the wire format, and brokers behind fake sockets.

Nothing here is imported from `trailgrep.streams`. The encoder, the varint code and the
CRC-32C are written a second time, independently (the CRC bit by bit instead of with a
table), so a mistake in the consumer's own primitives cannot hide behind the same mistake
in the test.
"""

import base64
import gzip
import hashlib
import hmac
import socket
import struct


def i8(value):
    return struct.pack(">b", value)


def i16(value):
    return struct.pack(">h", value)


def i32(value):
    return struct.pack(">i", value)


def i64(value):
    return struct.pack(">q", value)


def string(value):
    if value is None:
        return i16(-1)
    data = value.encode("utf-8")
    return i16(len(data)) + data


def nbytes(value):
    return i32(-1) if value is None else i32(len(value)) + value


def array(items):
    return i32(len(items)) + b"".join(items)


def uvarint(value):
    out = bytearray()
    while True:
        low = value & 0x7F
        value >>= 7
        if value:
            out.append(low | 0x80)
        else:
            out.append(low)
            return bytes(out)


def varint(value):
    return uvarint((value << 1) ^ (value >> 63))  # zigzag


def crc32c_bitwise(data):
    """CRC-32C computed one bit at a time: slow, simple, independent of any table."""
    crc = 0xFFFFFFFF
    for byte in data:
        crc ^= byte
        for _ in range(8):
            crc = (crc >> 1) ^ 0x82F63B78 if crc & 1 else crc >> 1
    return crc ^ 0xFFFFFFFF


def encode_record(offset_delta, value, key=None, timestamp_delta=0, headers=()):
    body = i8(0) + varint(timestamp_delta) + varint(offset_delta)
    body += varint(-1) if key is None else varint(len(key)) + key
    body += varint(-1) if value is None else varint(len(value)) + value
    body += varint(len(headers))
    for name, header_value in headers:
        name = name.encode("utf-8")
        body += varint(len(name)) + name
        body += varint(-1) if header_value is None else varint(len(header_value)) + header_value
    return varint(len(body)) + body


def encode_batch(base_offset, values, codec=0, base_timestamp=1798113600000, control=False,
                 transactional=False, log_append_time=False, magic=2, keys=None, headers=(),
                 offset_step=1, compressor=None):
    """One record batch of message format 2. `values` are record values (bytes or None)."""
    records = b"".join(
        encode_record(n * offset_step, value, key=(keys or {}).get(n), timestamp_delta=n * 10,
                      headers=headers)
        for n, value in enumerate(values))
    if codec == 1:
        records = gzip.compress(records)
    elif compressor is not None:
        records = compressor(records)
    attributes = codec | (0x08 if log_append_time else 0) | (0x10 if transactional else 0) | (
        0x20 if control else 0)
    last_delta = (len(values) - 1) * offset_step if values else 0
    after_crc = (i16(attributes) + i32(last_delta) + i64(base_timestamp)
                 + i64(base_timestamp + 10 * max(0, len(values) - 1) + 5)
                 + i64(-1) + i16(-1) + i32(-1) + i32(len(values)) + records)
    crc = struct.pack(">I", crc32c_bitwise(after_crc))
    rest = i32(0) + i8(magic) + crc + after_crc  # leader epoch, magic, crc, ...
    return i64(base_offset) + i32(len(rest)) + rest


class Parser(object):
    """Reads request fields; the mirror image of the encoder above."""

    def __init__(self, data):
        self.data, self.at = data, 0

    def take(self, fmt):
        size = struct.calcsize(fmt)
        value = struct.unpack(fmt, self.data[self.at:self.at + size])[0]
        self.at += size
        return value

    def string(self):
        size = self.take(">h")
        if size < 0:
            return None
        self.at += size
        return self.data[self.at - size:self.at].decode("utf-8")

    def nbytes(self):
        size = self.take(">i")
        if size < 0:
            return None
        self.at += size
        return self.data[self.at - size:self.at]


class ScramServer(object):
    """The server side of SCRAM (RFC 5802), for one user."""

    def __init__(self, hash_name, password, iterations=4096, salt=b"0123456789abcdef"):
        self.hash_name, self.iterations, self.salt = hash_name, iterations, salt
        salted = hashlib.pbkdf2_hmac(hash_name, password.encode(), salt, iterations)
        client_key = hmac.new(salted, b"Client Key", hash_name).digest()
        self.stored_key = hashlib.new(hash_name, client_key).digest()
        self.server_key = hmac.new(salted, b"Server Key", hash_name).digest()
        self.first_bare = self.server_first = None

    def challenge(self, client_first):
        text = client_first.decode()
        assert text.startswith("n,,")
        self.first_bare = text[3:]
        client_nonce = dict(p.split("=", 1) for p in self.first_bare.split(","))["r"]
        self.server_first = "r=%sSERVERNONCE,s=%s,i=%d" % (
            client_nonce, base64.b64encode(self.salt).decode(), self.iterations)
        return self.server_first.encode()

    def finish(self, client_final):
        text = client_final.decode()
        without_proof, _, proof = text.rpartition(",p=")
        auth = ",".join([self.first_bare, self.server_first, without_proof]).encode()
        signature = hmac.new(self.stored_key, auth, self.hash_name).digest()
        client_key = bytes(a ^ b for a, b in zip(base64.b64decode(proof), signature))
        if hashlib.new(self.hash_name, client_key).digest() != self.stored_key:
            return None
        return b"v=" + base64.b64encode(hmac.new(self.server_key, auth, self.hash_name).digest())


class FakeSocket(object):
    """The client's end of a connection to one fake broker."""

    def __init__(self, cluster, node):
        self.cluster, self.node = cluster, node
        self.inbox, self.outbox = b"", b""
        self.closed = False
        self.authenticated = not cluster.mechanisms
        self.scram = None
        self.mechanism = None

    def settimeout(self, seconds):
        self.timeout = seconds

    def close(self):
        self.closed = True

    def sendall(self, data):
        if self.closed or self.node in self.cluster.down:
            raise ConnectionResetError("connection reset by peer")
        self.inbox += data
        while len(self.inbox) >= 4:
            size = struct.unpack(">i", self.inbox[:4])[0]
            if len(self.inbox) < 4 + size:
                return
            frame, self.inbox = self.inbox[4:4 + size], self.inbox[4 + size:]
            reply = self.cluster.handle(self, frame)
            if reply is None:
                self.closed = True  # the broker hangs up
                return
            self.outbox += i32(len(reply)) + reply

    def recv(self, size):
        if not self.outbox:
            if self.closed:
                return b""
            raise socket.timeout("timed out")
        piece = self.outbox[:min(size, self.cluster.recv_chunk)]
        self.outbox = self.outbox[len(piece):]
        return piece


class FakeCluster(object):
    """Brokers, topics and partition logs, reachable through `socket_factory`.

    mechanisms: SASL mechanisms the brokers require (empty: no authentication).
    users: {name: password} for PLAIN and SCRAM. check_token: for OAUTHBEARER.
    """

    def __init__(self, brokers=None, mechanisms=(), users=None, check_token=None):
        self.brokers = brokers or {1: ("b-1.kafka.example.com", 9092)}
        self.topics = {}
        self.mechanisms = list(mechanisms)
        self.users = users or {}
        self.check_token = check_token or (lambda token: False)
        self.down = set()
        self.requests = []
        self.fetch_errors = {}
        self.truncate = False
        self.recv_chunk = 1 << 20
        self.connections = 0
        self.session_lifetime_ms = 0
        self.scram_iterations = 4096
        self.tokens_seen = []
        self.api_versions = {1: (4, 17), 2: (1, 10), 3: (4, 13), 17: (0, 1), 18: (0, 4),
                             36: (0, 2)}

    # -- building the cluster ----------------------------------------------------------

    def create_topic(self, topic, partitions=1, leaders=None):
        nodes = sorted(self.brokers)
        self.topics[topic] = {
            number: {"leader": (leaders or {}).get(number, nodes[number % len(nodes)]),
                     "log": [], "next": 0, "start": 0}
            for number in range(partitions)}

    def append(self, topic, partition, values, **options):
        """Append one batch of record values. Returns its base offset."""
        log = self.topics[topic][partition]
        base = log["next"]
        step = options.get("offset_step", 1)
        batch = encode_batch(base, values, **options)
        last = base + max(0, len(values) - 1) * step
        log["log"].append((base, last, batch))
        log["next"] = last + 1
        # When each record was written, for a ListOffsets request that asks by time.
        written = options.get("base_timestamp", 1798113600000)
        log.setdefault("times", {}).update(
            (base + number * step, written + number * 10) for number in range(len(values)))
        return base

    def append_raw(self, topic, partition, data, count=1):
        log = self.topics[topic][partition]
        log["log"].append((log["next"], log["next"] + count - 1, data))
        log["next"] += count

    def names(self, kind=None):
        return [name for _, name, _ in self.requests if kind is None or name == kind]

    def socket_factory(self, host, port, timeout):
        for node, address in self.brokers.items():
            if address == (host, port):
                if node in self.down:
                    raise ConnectionRefusedError("connection refused")
                self.connections += 1
                return FakeSocket(self, node)
        raise OSError("no such host %s:%d" % (host, port))

    # -- request handling --------------------------------------------------------------

    def handle(self, sock, frame):
        request = Parser(frame)
        api, version, correlation = request.take(">h"), request.take(">h"), request.take(">i")
        client_id = request.string()
        assert client_id == "trailgrep"
        reply = i32(correlation)
        if api == 18:
            assert version == 0
            self.requests.append((sock.node, "ApiVersions", None))
            return reply + i16(0) + array([i16(k) + i16(lo) + i16(hi)
                                           for k, (lo, hi) in sorted(self.api_versions.items())])
        if api == 17:
            assert version == 1
            mechanism = request.string()
            self.requests.append((sock.node, "SaslHandshake", mechanism))
            code = 0 if mechanism in self.mechanisms else 33
            sock.mechanism = mechanism if not code else None
            return reply + i16(code) + array([string(name) for name in self.mechanisms])
        if api == 36:
            self.requests.append((sock.node, "SaslAuthenticate", version))
            return reply + self._authenticate(sock, version, request.nbytes())
        if not sock.authenticated:
            return None  # a broker closes a connection that skips authentication
        if api == 3:
            assert version == 4
            return reply + self._metadata(sock, request)
        if api == 2:
            assert version == 1
            return reply + self._list_offsets(sock, request)
        if api == 1:
            assert version == 4
            return reply + self._fetch(sock, request)
        raise AssertionError("unexpected api key %d" % api)

    def _authenticate(self, sock, version, message):
        ok, reply = False, b""
        if sock.mechanism == "PLAIN":
            _, user, password = message.split(b"\x00")
            ok = self.users.get(user.decode()) == password.decode()
        elif sock.mechanism == "OAUTHBEARER":
            assert message.startswith(b"n,,\x01auth=Bearer ") and message.endswith(b"\x01\x01")
            token = message[len(b"n,,\x01auth=Bearer "):-2].decode()
            self.tokens_seen.append(token)
            ok = bool(self.check_token(token))
        elif sock.mechanism in ("SCRAM-SHA-256", "SCRAM-SHA-512"):
            if sock.scram is None:
                user = dict(p.split("=", 1) for p in message.decode()[3:].split(","))["n"]
                hash_name = "sha256" if sock.mechanism.endswith("256") else "sha512"
                sock.scram = ScramServer(hash_name, self.users.get(user, "no such user"),
                                         self.scram_iterations)
                tail = i64(0) if version >= 1 else b""
                return i16(0) + string(None) + nbytes(sock.scram.challenge(message)) + tail
            reply = sock.scram.finish(message)
            ok, reply = reply is not None, reply or b""
        tail = i64(self.session_lifetime_ms if ok else 0) if version >= 1 else b""
        if not ok:
            return i16(58) + string("Authentication failed: invalid credentials") + nbytes(b"") + tail
        sock.authenticated = True
        return i16(0) + string(None) + nbytes(reply) + tail

    def _metadata(self, sock, request):
        count = request.take(">i")
        topics = [request.string() for _ in range(count)]
        assert request.take(">b") == 0  # never ask the broker to create topics
        self.requests.append((sock.node, "Metadata", topics))
        brokers = [i32(node) + string(host) + i32(port) + string(None)
                   for node, (host, port) in sorted(self.brokers.items())]
        entries = []
        for topic in topics:
            if topic not in self.topics:
                entries.append(i16(3) + string(topic) + i8(0) + array([]))
                continue
            partitions = [i16(0) + i32(number) + i32(info["leader"]) + array([i32(info["leader"])])
                          + array([i32(info["leader"])])
                          for number, info in sorted(self.topics[topic].items())]
            entries.append(i16(0) + string(topic) + i8(0) + array(partitions))
        return i32(0) + array(brokers) + string("fake-cluster") + i32(1) + array(entries)

    def _list_offsets(self, sock, request):
        assert request.take(">i") == -1
        assert request.take(">i") == 1
        topic = request.string()
        assert request.take(">i") == 1
        partition, timestamp = request.take(">i"), request.take(">q")
        self.requests.append((sock.node, "ListOffsets", (topic, partition, timestamp)))
        info = self.topics[topic][partition]
        code = 0 if info["leader"] == sock.node else 6
        offset = info["start"] if timestamp == -2 else info["next"]
        if timestamp >= 0:
            # The first record still in the log that was written at or after that time.
            later = sorted(at for at, written in info.get("times", {}).items()
                           if at >= info["start"] and written >= timestamp)
            offset = later[0] if later else -1
        return array([string(topic) + array([i32(partition) + i16(code) + i64(-1)
                                             + i64(offset if not code else -1)])])

    def _fetch(self, sock, request):
        assert request.take(">i") == -1          # replica id of a normal consumer
        wait, min_bytes, max_bytes = request.take(">i"), request.take(">i"), request.take(">i")
        assert min_bytes == 1 and request.take(">b") == 0  # read_uncommitted
        asked, responses = {}, []
        for _ in range(request.take(">i")):
            topic = request.string()
            parts = []
            for _ in range(request.take(">i")):
                number, offset, limit = request.take(">i"), request.take(">q"), request.take(">i")
                asked[(topic, number)] = (offset, limit)
                parts.append(self._fetch_partition(sock, topic, number, offset, limit))
            responses.append(string(topic) + array(parts))
        self.requests.append((sock.node, "Fetch", asked))
        return i32(0) + array(responses)

    def _fetch_partition(self, sock, topic, number, offset, limit):
        info = self.topics[topic][number]
        queued = self.fetch_errors.get((topic, number))
        code = queued.pop(0) if queued else 0
        if not code and info["leader"] != sock.node:
            code = 6
        if not code and not info["start"] <= offset <= info["next"]:
            code = 1
        records = b""
        if not code:
            for base, last, data in info["log"]:
                if last < offset:
                    continue
                if records and len(records) + len(data) > limit and not self.truncate:
                    break
                records += data
            if self.truncate:
                records = records[:limit]
        high = info["next"]
        return (i32(number) + i16(code) + i64(high if not code else -1) + i64(high) + i32(-1)
                + nbytes(records))
