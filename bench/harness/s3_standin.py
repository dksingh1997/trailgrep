"""A stand-in for an S3 bucket on this machine, for trying and measuring the chunk
engine in object storage without a cloud account.

    python3 -m bench.harness.s3_standin --root /data/standin --port 9444 \\
        --latency-ms 20 --mb-per-second 100

    export AWS_ACCESS_KEY_ID=AKIAIOSFODNN7EXAMPLE
    export AWS_SECRET_ACCESS_KEY=wJalrXUtnFEMI/K7MDENG/bPxRfiCYEXAMPLEKEY
    export TRAILGREP_S3_ENDPOINT=http://127.0.0.1:9444
    export TRAILGREP_ENGINE=chunk TRAILGREP_ENGINE_URL=s3://standin/trailgrep

It speaks the part of the S3 protocol Trailgrep's own client uses, in path style
(`/bucket/key`): ListObjectsV2 with prefix, delimiter and continuation, GET with a
`Range`, HEAD, PUT and DELETE. Every request must be signed (Signature Version 4) with
the two keys above, which are the example keys of the AWS documentation and open
nothing anywhere; a request signed otherwise is refused, as the service would. Objects
are files under `--root`, one folder per bucket.

What it adds to a folder is what makes a bucket slow: every request waits
`--latency-ms` before its first byte, and bytes pass at `--mb-per-second` per request.
With both at 0 it answers as fast as the disk. `GET /-/stats` returns the requests and
bytes it has served as JSON (`missing` counts the answers that an object is not
there, `refused` every other refusal, `connections` the connections those requests
came over: one for each request from a client that keeps none), and
`GET /-/stats?reset=1` starts the count again; the count includes the requests of every
process, which a single engine object cannot see.

With `--control FILE` how the store is can be changed while it runs. While the file is
there and says so, the store answers later, passes bytes more slowly, or has no room:

    {"latency_ms": 250, "mb_per_second": 1, "full": true}

Each of the three may be left out and is then what the stand-in was started with. A
store that is full answers every PUT with 507 and the error MinIO gives when its drives
are full (`XMinioStorageFull`), which is counted with `refused`; GET, HEAD, a listing
and DELETE are answered as before. The file is looked at five times a second at most
(its time, size and number: it is read again only when one of them changed), so write
it under another name and rename it. A file that is not such an object, or names
something else, changes nothing, and neither does one that is taken away again.
`GET /-/weather` says what is in force and what came of it: how many requests waited
because the file said so and for how long, and how many writes were refused for room.
A request that waits for its bytes looks at the file again every quarter of a second,
so a pace that is taken away lets go of the requests it held.

It listens on 127.0.0.1 only and is not a server to keep data in.
"""

from __future__ import annotations

import argparse
import hashlib
import http.client
import json
import math
import os
import re
import sys
import tempfile
import threading
import time
from datetime import datetime, timezone
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from typing import Any, Dict, List, Optional, Tuple
from urllib.parse import parse_qsl, quote_plus, unquote, urlsplit
from xml.sax.saxutils import escape

from trailgrep.aws.sigv4 import Credentials, sign_headers

ACCESS_KEY = "AKIAIOSFODNN7EXAMPLE"
SECRET_KEY = "wJalrXUtnFEMI/K7MDENG/bPxRfiCYEXAMPLEKEY"
NS = 'xmlns="http://s3.amazonaws.com/doc/2006-03-01/"'
PAGE = 1000
PIECE = 1 << 20
_AUTH = re.compile(r"AWS4-HMAC-SHA256 Credential=([^/]+)/(\d{8})/([^/]+)/([^/]+)/aws4_request, ?"
                   r"SignedHeaders=([^,]+), ?Signature=([0-9a-f]+)\Z")
_COUNTS = ("list", "get", "head", "put", "delete", "missing", "refused", "bytes_out",
           "bytes_in", "connections", "disconnects")
#: Seconds between two looks at the control file.
CONTROL_SECONDS = 0.2
#: The most that is read of a control file: one that is longer is not one.
CONTROL_BYTES = 1 << 16
#: The longest a request that is paced by a control file sleeps before it looks again
#: at how the store is: a pace that is taken away lets go of the requests it held.
SLICE_SECONDS = 0.25
#: What a store without room answers a write with, as MinIO does when its drives are full.
FULL_STATUS = 507
FULL_CODE = "XMinioStorageFull"
FULL_MESSAGE = ("Storage backend has reached its minimum free drive threshold. "
                "Please delete a few objects to proceed.")
_SEEN = ("changes", "damaged", "slowed", "slowed_seconds", "full_refused")


def control_of(text: bytes, latency: float, rate: float) -> Optional[Tuple[float, float, bool]]:
    """What a control file with this text makes of a store that was started with
    `latency` seconds and `rate` bytes a second: `(latency, rate, full)`. None: the text
    is not a control file, and nothing of it is taken."""
    try:
        said = json.loads(text.decode("utf-8"))
    except ValueError:
        return None
    if not isinstance(said, dict) or set(said) - {"latency_ms", "mb_per_second", "full"}:
        return None
    for name in ("latency_ms", "mb_per_second"):
        value = said.get(name, 0)
        if type(value) not in (int, float) or not math.isfinite(value) or value < 0:
            return None
    if type(said.get("full", False)) is not bool:
        return None
    return (said["latency_ms"] / 1000.0 if "latency_ms" in said else latency,
            said["mb_per_second"] * float(1 << 20) if "mb_per_second" in said else rate,
            said.get("full", False))


class Standin(ThreadingHTTPServer):
    daemon_threads = True
    request_queue_size = 128

    def __init__(self, address: Tuple[str, int], root: str, latency: float = 0.0,
                 rate: float = 0.0, keys: Optional[Credentials] = None,
                 control: Optional[str] = None) -> None:
        ThreadingHTTPServer.__init__(self, address, Handler)
        self.root = os.path.realpath(root)
        self.latency = latency          # seconds before the first byte of an answer
        self.rate = rate                # bytes a second for one request; 0: no limit
        self.keys = keys or Credentials(ACCESS_KEY, SECRET_KEY)
        self.counts = dict((name, 0) for name in _COUNTS)
        self.lock = threading.Lock()
        self.swap = threading.Lock()    # scans and changes to visible object names
        self.control = control          # a file that says how the store is for now
        self.seen: Dict[str, Any] = dict((name, 0) for name in _SEEN)
        self.seen["slowed_seconds"] = 0.0
        self._found: Optional[Tuple[float, float, bool]] = None    # what that file says
        self._stamp: Optional[Tuple[int, int, int]] = None         # the file that was read
        self._looked = -CONTROL_SECONDS
        self._state = "none" if control is None else "absent"

    def handle_error(self, request: Any, client_address: Any) -> None:
        # Killing a client interrupts a keepalive socket in the stand-in.
        if isinstance(sys.exc_info()[1], (BrokenPipeError, ConnectionResetError)):
            self.count("disconnects")
            return
        super().handle_error(request, client_address)

    def count(self, name: str, amount: int = 1) -> None:
        with self.lock:
            self.counts[name] += amount

    def _look(self) -> None:
        """Read the control file again when it is another file than the one that was
        read. Called with the lock held."""
        try:
            stat = os.stat(self.control or "")
            stamp: Optional[Tuple[int, int, int]] = (stat.st_mtime_ns, stat.st_size,
                                                     stat.st_ino)
        except OSError:
            stamp = None
        if stamp == self._stamp:
            return
        found, state = None, "absent"
        if stamp is not None:
            try:
                with open(self.control or "", "rb") as stream:
                    text = stream.read(CONTROL_BYTES + 1)
            except OSError:
                stamp = None            # gone this moment: not there, and looked at again
            else:
                if len(text) <= CONTROL_BYTES:
                    found = control_of(text, self.latency, self.rate)
                state = "damaged" if found is None else "applied"
                if found is None:
                    self.seen["damaged"] += 1
        if found != self._found:
            self.seen["changes"] += 1
        self._stamp, self._found, self._state = stamp, found, state

    def weather(self) -> Tuple[float, float, bool]:
        """How the store is now: the seconds before the first byte of an answer, the
        bytes a second of one request, and whether it has no room for a write. What the
        control file says while it is there, otherwise what the stand-in was started
        with."""
        return self.told()[:3]

    def told(self) -> Tuple[float, float, bool, bool]:
        """`weather()`, and whether a control file says it."""
        if self.control is None:
            return self.latency, self.rate, False, False
        now = time.monotonic()
        with self.lock:
            if now - self._looked >= CONTROL_SECONDS:
                self._looked = now
                self._look()
            found = self._found
        if found is None:
            return self.latency, self.rate, False, False
        return found[0], found[1], found[2], True

    def slept(self, seconds: float, first: bool) -> None:
        """A request waited this long because a control file said so: for the `first`
        time, or once more."""
        with self.lock:
            self.seen["slowed"] += 1 if first else 0
            self.seen["slowed_seconds"] += seconds

    def report(self) -> Dict[str, Any]:
        """What `GET /-/weather` answers."""
        latency, rate, full = self.weather()
        with self.lock:
            out = dict(self.seen, control=self._state, latency_ms=round(latency * 1000.0, 3),
                       mb_per_second=rate / float(1 << 20), full=full)
        out["slowed_seconds"] = round(out["slowed_seconds"], 3)
        return out


class Handler(BaseHTTPRequestHandler):
    protocol_version = "HTTP/1.1"
    server_version = "trailgrep-s3-standin"

    def log_message(self, *args: Any) -> None:   # one line per request is too much
        pass

    _slowed = False         # whether this request has waited for a control file

    def handle_one_request(self) -> None:
        self._slowed = False
        super().handle_one_request()

    def _held(self, seconds: float) -> None:
        self.server.slept(seconds, not self._slowed)
        self._slowed = True

    # -- plumbing ---------------------------------------------------------------------

    def _send(self, status: int, headers: Dict[str, str], body: bytes = b"",
              head: bool = False) -> None:
        self.send_response(status)
        for name, value in headers.items():
            self.send_header(name, value)
        if "Content-Length" not in headers:
            self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        if body and not head:
            self.wfile.write(body)
            self.server.count("bytes_out", len(body))

    def _refuse(self, status: int, code: str, message: str) -> None:
        self.server.count("missing" if status == 404 else "refused")
        body = ('<?xml version="1.0" encoding="UTF-8"?>\n<Error><Code>%s</Code><Message>%s'
                "</Message><RequestId>standin</RequestId></Error>"
                % (code, escape(message))).encode("utf-8")
        self._send(status, {"Content-Type": "application/xml"}, body,
                   head=self.command == "HEAD")

    _counted = False        # whether this connection is in the count

    def _signed(self) -> bool:
        """Whether the request carries the signature its headers and address give with
        the keys of this server. Answers the refusal itself."""
        if not self._counted:
            # The first request of a connection to the store (not one for the count).
            self._counted = True
            self.server.count("connections")
        found = _AUTH.match(self.headers.get("Authorization", ""))
        if found is None:
            self._refuse(403, "AccessDenied", "The request is not signed.")
            return False
        access, _, region, service, signed, _ = found.groups()
        if access != self.server.keys.access_key:
            self._refuse(403, "InvalidAccessKeyId", "The access key is not the stand-in's.")
            return False
        headers = dict((name, self.headers.get(name, "")) for name in signed.split(";"))
        url = "http://%s%s" % (self.headers.get("Host", ""), self.path)
        again = sign_headers(self.command, url, headers, self.server.keys, region, service,
                             self.headers.get("x-amz-content-sha256"), s3=True)
        if again["Authorization"].replace(", ", ",") != \
                self.headers["Authorization"].replace(", ", ","):
            self._refuse(403, "SignatureDoesNotMatch", "The signature does not match.")
            return False
        return True

    def _place(self) -> Optional[Tuple[str, str, Dict[str, str]]]:
        """`(bucket, key, query)` of the request, or None after refusing it."""
        parts = urlsplit(self.path)
        path = unquote(parts.path)
        bucket, _, key = path.lstrip("/").partition("/")
        pieces = [bucket] + (key.split("/") if key else [])
        if not bucket or any(piece in ("", ".", "..") or "\x00" in piece or os.sep in piece
                             for piece in pieces):
            self._refuse(400, "InvalidRequest", "Not a bucket and a key.")
            return None
        return bucket, key, dict(parse_qsl(parts.query, keep_blank_values=True))

    def _file(self, bucket: str, key: str) -> str:
        return os.path.join(self.server.root, bucket, *key.split("/"))

    def _wait(self, sent: int = 0) -> None:
        if self.server.control is not None:
            self._paced(sent)
        elif sent and self.server.rate > 0:
            time.sleep(sent / self.server.rate)
        elif not sent and self.server.latency > 0:
            time.sleep(self.server.latency)

    def _paced(self, sent: int) -> None:
        """`_wait` for a stand-in with a control file: the pace is the one in force
        when the wait begins and is looked at again every `SLICE_SECONDS`, so that a
        request does not keep a pace that was taken away."""
        server = self.server
        if not sent:
            latency, _, _, told = server.told()
            if latency > 0:
                time.sleep(latency)
                if told:
                    self._held(latency)
            return
        left, waited = float(sent), 0.0
        while left > 0:
            _, rate, _, told = server.told()
            if rate <= 0:
                break
            pause = min(left / rate, SLICE_SECONDS)
            time.sleep(pause)
            left -= pause * rate
            if told:
                waited += pause
        if waited:
            self._held(waited)

    # -- operations -------------------------------------------------------------------

    def do_GET(self) -> None:  # noqa: N802 - the name http.server asks for
        if self.path.startswith("/-/stats"):
            with self.server.lock:
                body = json.dumps(self.server.counts, sort_keys=True).encode("utf-8")
                if "reset=1" in self.path:
                    for name in self.server.counts:
                        self.server.counts[name] = 0
            self._send(200, {"Content-Type": "application/json"}, body)
            return
        if self.path.startswith("/-/weather"):
            # Not through `_send` with a body: what is said of the store is not counted
            # with the bytes the store served.
            body = json.dumps(self.server.report(), sort_keys=True).encode("utf-8")
            self._send(200, {"Content-Type": "application/json",
                             "Content-Length": str(len(body))}, head=True)
            self.wfile.write(body)
            return
        place = self._place() if self._signed() else None
        if place is None:
            return
        bucket, key, query = place
        self._wait()
        if not key:
            self._list(bucket, query)
        else:
            self._object(bucket, key, head=False)

    def do_HEAD(self) -> None:  # noqa: N802
        place = self._place() if self._signed() else None
        if place is None:
            return
        self._wait()
        self._object(place[0], place[1], head=True)

    def _object(self, bucket: str, key: str, head: bool) -> None:
        self.server.count("head" if head else "get")
        try:
            handle = open(self._file(bucket, key), "rb")
        except (FileNotFoundError, NotADirectoryError, IsADirectoryError):
            self._refuse(404, "NoSuchKey", "The specified key does not exist.")
            return
        with handle:
            stat = os.fstat(handle.fileno())
            size = stat.st_size
            headers = {"ETag": '"%x-%x"' % (size, stat.st_mtime_ns),
                       "Last-Modified": self.date_time_string(stat.st_mtime),
                       "Content-Type": "binary/octet-stream", "Accept-Ranges": "bytes"}
            match = self.headers.get("If-Match")
            if match and match.strip() not in ("*", headers["ETag"]):
                self._refuse(412, "PreconditionFailed", "Object version changed.")
                return
            status, start, stop = 200, 0, size - 1
            wanted = self.headers.get("Range")
            if wanted and not head:
                first, _, last = wanted[len("bytes="):].partition("-")
                try:
                    start = int(first)
                    stop = min(int(last), size - 1) if last else size - 1
                except ValueError:
                    start = size
                if start >= size or stop < start:
                    self._refuse(416, "InvalidRange", "The requested range is not satisfiable")
                    return
                status = 206
                headers["Content-Range"] = "bytes %d-%d/%d" % (start, stop, size)
            length = stop - start + 1 if size else 0
            headers["Content-Length"] = str(length)
            self._send(status, headers, head=True)
            if head:
                return
            handle.seek(start)
            left = length
            while left > 0:
                piece = handle.read(min(left, PIECE))
                if not piece:
                    break
                self.wfile.write(piece)
                self._wait(len(piece))
                left -= len(piece)
            self.server.count("bytes_out", length - left)

    def _keys(self, bucket: str, prefix: str) -> List[Tuple[str, os.stat_result]]:
        found = []
        base = os.path.join(self.server.root, bucket)
        def scan_error(err: OSError) -> None:
            if not isinstance(err, FileNotFoundError):
                raise err

        for folder, names, files in os.walk(base, onerror=scan_error):
            names.sort()
            inside = os.path.relpath(folder, base).replace(os.sep, "/")
            inside = "" if inside == "." else inside + "/"
            if not (inside.startswith(prefix) or prefix.startswith(inside)):
                del names[:]
                continue
            for name in files:
                key = inside + name
                if key.startswith(prefix) and not name.endswith(".standin-tmp"):
                    found.append((key, os.stat(os.path.join(folder, name))))
        found.sort(key=lambda item: item[0])
        return found

    def _list(self, bucket: str, query: Dict[str, str]) -> None:
        self.server.count("list")
        if query.get("list-type") != "2":
            self._refuse(400, "InvalidRequest", "Only ListObjectsV2 is answered.")
            return
        prefix = query.get("prefix", "")
        delimiter = query.get("delimiter", "")
        after = query.get("continuation-token") or query.get("start-after") or ""
        try:
            limit = max(1, min(int(query.get("max-keys", PAGE)), PAGE))
        except ValueError:
            limit = PAGE
        entries: List[Tuple[str, Optional[os.stat_result]]] = []   # a key, or a common prefix
        folded = set()
        # Directory iteration during renames may silently omit unrelated keys
        # on a bind mount. Take the snapshot under the publication lock. A failed
        # scan is a failed request, never a successful but incomplete page.
        try:
            with self.server.swap:
                keys = self._keys(bucket, prefix)
        except OSError as err:
            self._refuse(500, "InternalError", str(err))
            return
        for key, stat in keys:
            at = key.find(delimiter, len(prefix)) if delimiter else -1
            if at >= 0:
                common = key[:at + len(delimiter)]
                if common not in folded:
                    folded.add(common)
                    entries.append((common, None))
            else:
                entries.append((key, stat))
        entries = [entry for entry in entries if entry[0] > after]
        page, rest = entries[:limit], entries[limit:]
        encoded = query.get("encoding-type") == "url"
        name = (lambda value: quote_plus(value, safe="/")) if encoded else escape
        parts = ['<?xml version="1.0" encoding="UTF-8"?>\n<ListBucketResult %s>' % NS,
                 "<Name>%s</Name><Prefix>%s</Prefix>" % (escape(bucket), name(prefix)),
                 "<KeyCount>%d</KeyCount><MaxKeys>%d</MaxKeys>" % (len(page), limit)]
        if encoded:
            parts.append("<EncodingType>url</EncodingType>")
        parts.append("<IsTruncated>%s</IsTruncated>" % ("true" if rest else "false"))
        if rest:
            parts.append("<NextContinuationToken>%s</NextContinuationToken>"
                         % escape(page[-1][0]))
        for key, stat in page:
            if stat is None:
                parts.append("<CommonPrefixes><Prefix>%s</Prefix></CommonPrefixes>" % name(key))
                continue
            modified = datetime.fromtimestamp(stat.st_mtime, timezone.utc)
            parts.append(
                "<Contents><Key>%s</Key><LastModified>%s</LastModified>"
                "<ETag>&quot;%x-%x&quot;</ETag><Size>%d</Size>"
                "<StorageClass>STANDARD</StorageClass></Contents>"
                % (name(key), modified.strftime("%Y-%m-%dT%H:%M:%S.000Z"), stat.st_size,
                   stat.st_mtime_ns, stat.st_size))
        parts.append("</ListBucketResult>")
        self._send(200, {"Content-Type": "application/xml"}, "".join(parts).encode("utf-8"))

    def do_PUT(self) -> None:  # noqa: N802
        try:
            length = int(self.headers.get("Content-Length") or 0)
        except ValueError:
            length = 0
        # The body is read whatever comes of the request, so the connection stays in step.
        digest = hashlib.sha256()
        pieces = []
        left = length
        while left > 0:
            piece = self.rfile.read(min(left, PIECE))
            if not piece:
                break
            digest.update(piece)
            pieces.append(piece)
            left -= len(piece)
        place = self._place() if self._signed() else None
        if place is None:
            return
        bucket, key, _ = place
        if not key:
            self._refuse(400, "InvalidRequest", "Buckets are made by writing an object.")
            return
        claimed = self.headers.get("x-amz-content-sha256", "")
        if left or (claimed != "UNSIGNED-PAYLOAD" and claimed != digest.hexdigest()):
            self._refuse(400, "XAmzContentSHA256Mismatch", "The body is not what was signed.")
            return
        if self.server.weather()[2]:
            # No room: nothing is written, whatever the request was to replace.
            self._wait()
            with self.server.lock:
                self.server.seen["full_refused"] += 1
            self._refuse(FULL_STATUS, FULL_CODE, FULL_MESSAGE)
            return
        self.server.count("put")
        self.server.count("bytes_in", length)
        self._wait()
        self._wait(length)
        path = self._file(bucket, key)
        # Stage outside the bucket so that a slow upload never changes the
        # directory being listed. Only publication needs the lock.
        temporary = ""
        try:
            with tempfile.NamedTemporaryFile(dir=self.server.root, delete=False) as out:
                temporary = out.name
                for piece in pieces:
                    out.write(piece)
            wanted = (self.headers.get("If-Match") or "").strip().strip('"')
            absent = (self.headers.get("If-None-Match") or "").strip() == "*"
            with self.server.swap:
                os.makedirs(os.path.dirname(path), exist_ok=True)
                if wanted:
                    found = os.stat(path)
                    if wanted != "%x-%x" % (found.st_size, found.st_mtime_ns):
                        raise FileExistsError("conditional replacement refused")
                    made = os.stat(temporary)
                    if (made.st_size, made.st_mtime_ns) == (found.st_size, found.st_mtime_ns):
                        os.utime(temporary, ns=(made.st_atime_ns, found.st_mtime_ns + 1000))
                if absent:
                    os.link(temporary, path)
                else:
                    os.replace(temporary, path)
                    temporary = ""
        except FileNotFoundError:
            self._refuse(404, "NoSuchKey", "The specified key does not exist.")
            return
        except FileExistsError:
            self._refuse(412, "PreconditionFailed",
                         "At least one of the pre-conditions you specified did not hold.")
            return
        except OSError as err:
            self._refuse(500, "InternalError", str(err))
            return
        finally:
            if temporary:
                try:
                    os.unlink(temporary)
                except FileNotFoundError:
                    pass
        self._send(200, {"ETag": '"%s"' % hashlib.md5(b"".join(pieces)).hexdigest()})

    def do_DELETE(self) -> None:  # noqa: N802
        place = self._place() if self._signed() else None
        if place is None:
            return
        bucket, key, _ = place
        self.server.count("delete")
        self._wait()
        if key:
            try:
                with self.server.swap:
                    os.unlink(self._file(bucket, key))
            except FileNotFoundError:
                pass
            except OSError as err:
                self._refuse(500, "InternalError", str(err))
                return
        self._send(204, {})


def serve(root: str, port: int, latency_ms: float = 0.0, mb_per_second: float = 0.0,
          host: str = "127.0.0.1", control: Optional[str] = None) -> Standin:
    """A stand-in that is listening; call `serve_forever()` on it. `control`: a file
    that changes how it is while it runs, as the text at the top says."""
    os.makedirs(root, exist_ok=True)
    return Standin((host, port), root, latency_ms / 1000.0, mb_per_second * (1 << 20),
                   control=control)


def ask(endpoint: str, method: str, path: str, body: bytes = b"",
        timeout: float = 120.0) -> Tuple[int, float, bytes]:
    """One request to the stand-in at `endpoint`, signed with its keys and sent once:
    the status, the seconds until the whole answer was read, and the answer. A client
    of a bucket sends a request that failed again and waits in between; whoever has to
    see what the store itself said, and how long it took, asks with this."""
    parts = urlsplit(endpoint)
    headers = sign_headers(method, endpoint.rstrip("/") + path, None,
                           Credentials(ACCESS_KEY, SECRET_KEY), "us-east-1", "s3",
                           hashlib.sha256(body).hexdigest(), s3=True)
    link = http.client.HTTPConnection(parts.hostname or "127.0.0.1", parts.port or 80,
                                      timeout=timeout)
    began = time.monotonic()
    try:
        link.request(method, path, body=body or None, headers=headers)
        reply = link.getresponse()
        said = reply.read()
        return reply.status, time.monotonic() - began, said
    finally:
        link.close()


def weather(endpoint: str, timeout: float = 30.0) -> Dict[str, Any]:
    """What `GET /-/weather` of the stand-in at `endpoint` says."""
    parts = urlsplit(endpoint)
    link = http.client.HTTPConnection(parts.hostname or "127.0.0.1", parts.port or 80,
                                      timeout=timeout)
    try:
        link.request("GET", "/-/weather")
        said = json.loads(link.getresponse().read().decode("utf-8"))
    finally:
        link.close()
    if not isinstance(said, dict):
        raise ValueError("not the weather of a stand-in")
    return said


def main(argv: Optional[List[str]] = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__.split("\n\n")[0])
    parser.add_argument("--root", required=True, help="the folder the buckets are kept in")
    parser.add_argument("--port", type=int, default=9444)
    parser.add_argument("--latency-ms", type=float, default=0.0,
                        help="wait before the first byte of every answer")
    parser.add_argument("--mb-per-second", type=float, default=0.0,
                        help="bytes pass at this rate per request; 0 for no limit")
    parser.add_argument("--control", default=None, metavar="FILE",
                        help="a file that changes the two above, or makes the store full, "
                             "while it is there")
    args = parser.parse_args(argv)
    server = serve(args.root, args.port, args.latency_ms, args.mb_per_second,
                   control=args.control)
    print("s3 stand-in on http://127.0.0.1:%d, buckets in %s, %g ms and %g MB/s a request"
          % (server.server_address[1], server.root, args.latency_ms, args.mb_per_second))
    sys.stdout.flush()
    try:
        server.serve_forever()
    except KeyboardInterrupt:
        pass
    return 0


if __name__ == "__main__":
    sys.exit(main())
