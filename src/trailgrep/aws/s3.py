"""An Amazon S3 client on the standard library, for S3 and S3-compatible stores.

It covers what Trailgrep needs: list (version 2), get (streamed, with ranges), head, put and
delete. The method names, keyword arguments and reply dictionaries follow the AWS SDK for
Python, so code written against that SDK's client keeps working with this one.

Limits: one PUT per object (no multipart upload, so at most 5 GB), no bucket management,
no object versions, no server-side encryption headers, no checksum trailers.
"""

from __future__ import annotations

import hashlib
import io
import logging
import random
import re
import tempfile
import time
from datetime import datetime, timezone
from email.utils import parsedate_to_datetime
from typing import Any, BinaryIO, Callable, Dict, Iterator, List, Mapping, Optional, Tuple
from urllib.parse import unquote_plus, urlsplit

from .credentials import as_source, aws_host, default_credentials, parse_time, resolve_region
from .http import Request, Response, Transport, TransportError
from .pool import pooled_transport
from .retries import (DEFAULT_ATTEMPTS, DEFAULT_BODY_RESUMES, DEFAULT_RETRY_MAX_SECONDS,
                      DEFAULT_RETRY_SECONDS, Retries, settings as retry_settings)
from .sigv4 import presign_url, sha256_hex, sign_headers, uri_encode
from .xmlutil import XmlError, children, parse_xml, text

log = logging.getLogger("trailgrep.aws.s3")

RETRY_STATUSES = frozenset([429, 500, 502, 503, 504])
RETRY_CODES = frozenset(["SlowDown", "InternalError", "ServiceUnavailable", "RequestTimeout",
                         "Throttling", "ThrottlingException"])
EXPIRED_CODES = frozenset(["ExpiredToken", "ExpiredTokenException", "RequestExpired"])
REDIRECT_CODES = frozenset(["PermanentRedirect", "AuthorizationHeaderMalformed",
                            "IllegalLocationConstraintException", "TemporaryRedirect"])
#: What a client retries with when nothing is set. The numbers themselves are settings
#: of the environment (`trailgrep.aws.retries`); these names are kept for code that reads
#: them.
MAX_ATTEMPTS = DEFAULT_ATTEMPTS
BACKOFF_BASE = DEFAULT_RETRY_SECONDS
BACKOFF_CAP = DEFAULT_RETRY_MAX_SECONDS
SPOOL_BYTES = 8 * 1024 * 1024
BODY_RESUMES = DEFAULT_BODY_RESUMES
_DNS_BUCKET = re.compile(r"^[a-z0-9][a-z0-9-]{1,61}[a-z0-9]$")
_CONTENT_RANGE = re.compile(r"^bytes (\d+)-(\d+)/(\d+|\*)$")
_REGION = re.compile(r"^[a-z0-9-]{1,40}$")


class S3Error(Exception):
    """The store answered with an error.

    code: the error code from the reply (`NoSuchKey`, `AccessDenied`, ...), or the HTTP
        status as text when the reply has no body, as with HEAD.
    status: the HTTP status. response: the same information in the AWS SDK's layout.
    """

    def __init__(self, code: str, message: str, status: int, request_id: Optional[str] = None,
                 region: Optional[str] = None):
        Exception.__init__(self, "%s (HTTP %d): %s" % (code, status, message))
        self.code = code
        self.message = message
        self.status = status
        self.request_id = request_id
        self.region = region
        self.response = {"Error": {"Code": code, "Message": message},
                         "ResponseMetadata": {"HTTPStatusCode": status,
                                              "RequestId": request_id}}


class IncompleteBody(OSError):
    """The connection ended before the whole object arrived, and resuming did not help."""


def body_span(status: int, length: Optional[int],
              content_range: Optional[str]) -> Optional[Tuple[int, int, str]]:
    """Where the body of a GET lies in its object: the first byte, the last byte, and the
    size of the object as the store wrote it (`*` when it did not say). None when that
    cannot be told, and a body that breaks cannot be asked for again.

    A whole object (status 200) starts at byte 0. A range (status 206) lies where
    `Content-Range` says, when that agrees with the length of the body: what was asked
    for is not what was sent when the object is shorter, or the range counted from its
    end."""
    if length is None:
        return None
    if status != 206:
        return 0, length - 1, str(length)
    said = _CONTENT_RANGE.match((content_range or "").strip())
    if said is None:
        return None
    first, last = int(said.group(1)), int(said.group(2))
    if last - first + 1 != length:
        return None
    return first, last, said.group(3)


def rest_of(span: Tuple[int, int, str], offset: int, whole: bool) -> Tuple[str, str]:
    """For a body that broke after `offset` bytes: the `Range` to ask for the rest with,
    and the `Content-Range` the answer has to carry."""
    first, last, size = span
    return ("bytes=%d-%s" % (first + offset, "" if whole else last),
            "bytes %d-%d/%s" % (first + offset, last, size))


class StreamingBody(io.RawIOBase):
    """The body of an object, read piece by piece.

    The number of bytes delivered is checked against the length the store announced, so a
    connection that drops is never mistaken for the end of the object. When that happens
    the body asks for the rest with a range request, a few times, before giving up.
    resumes: how many times (`TRAILGREP_BUCKET_BODY_RESUMES` for the clients of a bucket).
    """

    def __init__(self, stream: BinaryIO, length: Optional[int],
                 reopen: Optional[Callable[[int], BinaryIO]] = None,
                 resumes: int = BODY_RESUMES):
        io.RawIOBase.__init__(self)
        self._stream = stream
        self._length = length
        self._reopen = reopen
        self._position = 0
        self._resumes = 0
        self._most_resumes = max(0, resumes)

    def readable(self) -> bool:
        return True

    def _resume(self, cause: str) -> None:
        if self._reopen is None or self._resumes >= self._most_resumes:
            raise IncompleteBody("object body ended after %d of %s bytes: %s"
                                 % (self._position, self._length, cause))
        self._resumes += 1
        try:
            self._stream.close()
        except OSError:
            pass
        log.info("resuming an interrupted object body at byte %d", self._position)
        try:
            self._stream = self._reopen(self._position)
        except (S3Error, TransportError) as err:
            raise IncompleteBody("object body ended after %d of %s bytes and could not be "
                                 "resumed: %s" % (self._position, self._length, err))

    def read(self, size: Optional[int] = -1) -> bytes:
        if size is None or size < 0:
            parts = []
            while True:
                piece = self.read(1 << 20)
                if not piece:
                    return b"".join(parts)
                parts.append(piece)
        if size == 0:
            return b""
        while True:
            if self._length is not None and self._position >= self._length:
                return b""
            try:
                data = self._stream.read(size)
            except Exception as err:  # socket errors, http.client.IncompleteRead, ...
                self._resume(type(err).__name__)
                continue
            if data:
                self._position += len(data)
                return data
            if self._length is None or self._position >= self._length:
                return b""
            self._resume("connection closed early")

    def readinto(self, buffer: Any) -> int:
        data = self.read(len(buffer))
        buffer[:len(data)] = data
        return len(data)

    def close(self) -> None:
        if not self.closed:
            try:
                self._stream.close()
            except OSError:
                pass
        io.RawIOBase.close(self)


def _http_time(value: Optional[str]) -> Optional[datetime]:
    """An HTTP date header as an aware datetime, or None."""
    if not value:
        return None
    try:
        when = parsedate_to_datetime(value)
    except (TypeError, ValueError):
        return None
    return when if when.tzinfo else when.replace(tzinfo=timezone.utc)


def _copy_listing(page: Dict[str, Any]) -> Dict[str, Any]:
    # The API returns mutable dictionaries. Their scalar fields (including
    # timestamps and continuation tokens) are immutable.
    copied = page.copy()
    for key in ("Contents", "CommonPrefixes"):
        copied[key] = [item.copy() for item in page[key]]
    return copied


def _iso_time(value: Optional[str]) -> Optional[datetime]:
    seconds = parse_time(value)
    return None if seconds is None else datetime.fromtimestamp(seconds, timezone.utc)


def _prepare_body(body: Any) -> Tuple[Any, int, str]:
    """Return (bytes or rewindable stream, length, SHA-256 hex) for an upload body."""
    if body is None:
        body = b""
    if isinstance(body, (bytes, bytearray, memoryview)):
        data = bytes(body)
        return data, len(data), sha256_hex(data)
    # A stream is copied to a spool file (memory up to 8 MB, then disk) while it is
    # hashed, because the hash must be signed before the first byte is sent.
    spool = tempfile.SpooledTemporaryFile(max_size=SPOOL_BYTES)
    digest = hashlib.sha256()
    length = 0
    while True:
        piece = body.read(1 << 20)
        if not piece:
            break
        digest.update(piece)
        spool.write(piece)
        length += len(piece)
    spool.seek(0)
    return spool, length, digest.hexdigest()


class _Paginator(object):
    """`client.get_paginator("list_objects_v2").paginate(...)`, as in the AWS SDK."""

    def __init__(self, client: "S3Client"):
        self._client = client

    def paginate(self, **kwargs: Any) -> Iterator[Dict[str, Any]]:
        token = None
        while True:
            page = self._client.list_objects_v2(ContinuationToken=token, **kwargs)
            yield page
            token = page.get("NextContinuationToken")
            if not page.get("IsTruncated") or not token:
                return


class S3Client(object):
    """Talks to Amazon S3 or to any store that speaks the same protocol.

    region: the bucket's region; `AWS_REGION`, `AWS_DEFAULT_REGION` or the profile when
        omitted, then `us-east-1`. For AWS a wrong region is corrected from the reply.
    credentials: `Credentials`, or anything with `get()`; the default chain when omitted.
    endpoint: base URL of an S3-compatible store, for example `https://minio.example.com:9000`.
    addressing_style: `virtual` (`bucket.host/key`), `path` (`host/bucket/key`) or `auto`:
        virtual for AWS when the bucket name allows it, path for a custom endpoint.
    retries: how often a request is sent and how long the client waits in between
        (`trailgrep.aws.retries`). When omitted the numbers are read from the environment:
        `TRAILGREP_BUCKET_ATTEMPTS`, `TRAILGREP_BUCKET_RETRY_SECONDS`,
        `TRAILGREP_BUCKET_RETRY_MAX_SECONDS`, `TRAILGREP_BUCKET_REQUEST_SECONDS` and
        `TRAILGREP_BUCKET_BODY_RESUMES`.
    max_attempts, timeout: the number of attempts and the seconds one attempt may wait
        for the store. Given here, they come before `retries` and the environment.
    transport, sleep, clock, rand: replaceable in tests.
    """

    def __init__(self, region: Optional[str] = None, credentials: Any = None,
                 endpoint: Optional[str] = None, addressing_style: str = "auto",
                 transport: Optional[Transport] = None, max_attempts: Optional[int] = None,
                 timeout: Optional[float] = None,
                 environ: Optional[Mapping[str, str]] = None,
                 sleep: Callable[[float], None] = time.sleep,
                 clock: Callable[[], float] = time.time,
                 rand: Callable[[], float] = random.random,
                 retries: Optional[Retries] = None):
        if addressing_style not in ("auto", "virtual", "path"):
            raise ValueError("addressing_style must be auto, virtual or path: %r"
                             % (addressing_style,))
        if endpoint:
            parts = urlsplit(endpoint)
            if parts.scheme not in ("http", "https") or not parts.netloc:
                raise ValueError("an S3 endpoint must look like https://host[:port]: %r"
                                 % (endpoint,))
            endpoint = "%s://%s" % (parts.scheme, parts.netloc)
        self.region = region or resolve_region(None, environ) or "us-east-1"
        self.endpoint = endpoint
        self.addressing_style = addressing_style
        self.retries = retry_settings(environ) if retries is None else retries
        self.max_attempts = max(1, self.retries.attempts if max_attempts is None
                                else max_attempts)
        self.timeout = self.retries.request_seconds if timeout is None else timeout
        self._credentials = (as_source(credentials) if credentials is not None
                             else default_credentials(region=self.region, environ=environ))
        # Connections to the store are kept and used again (`trailgrep.aws.pool`).
        if transport is None:
            from trailgrep.aws.capacity import limits
            limits()
        self._transport = transport or pooled_transport
        self._sleep = sleep
        self._clock = clock
        self._rand = rand
        self._bucket_regions: Dict[str, str] = {}
        self._decoded_listing: Optional[Tuple[bytes, Dict[str, Any]]] = None

    def __repr__(self) -> str:
        return "S3Client(region=%r, endpoint=%r)" % (self.region, self.endpoint)

    # -- addressing ------------------------------------------------------------------

    def _virtual(self, bucket: str) -> bool:
        if self.addressing_style != "auto":
            return self.addressing_style == "virtual"
        # A dot in the name would not match the wildcard TLS certificate.
        return self.endpoint is None and bool(_DNS_BUCKET.match(bucket))

    def url(self, bucket: str, key: str = "", query: str = "") -> str:
        """The URL of a bucket or object, in the configured addressing style."""
        if not bucket or "/" in bucket:
            raise ValueError("invalid bucket name %r" % (bucket,))
        if self.endpoint:
            parts = urlsplit(self.endpoint)
            scheme, host = parts.scheme, parts.netloc
        else:
            scheme = "https"
            host = aws_host("s3", self._bucket_regions.get(bucket, self.region))
        path = "/" + uri_encode(key, keep_slash=True)
        if self._virtual(bucket):
            host = "%s.%s" % (bucket, host)
        else:
            path = "/" + uri_encode(bucket) + path
        return "%s://%s%s%s" % (scheme, host, path, "?" + query if query else "")

    def presigned_url(self, method: str, bucket: str, key: str, expires: int = 3600) -> str:
        """A URL that lets its holder make one kind of request without credentials."""
        now = datetime.fromtimestamp(self._clock(), timezone.utc)
        return presign_url(method, self.url(bucket, key), self._credentials.get(),
                           self._bucket_regions.get(bucket, self.region), "s3", expires, now,
                           s3=True)

    # -- request loop ----------------------------------------------------------------

    def _error(self, response: Response, method: str) -> S3Error:
        """Turn an error reply into an S3Error. Reads and closes the body."""
        try:
            body = response.read(1 << 20)
        except (TransportError, OSError):
            body = b""
        code, message, request_id, region = str(response.status), "", None, None
        if body and method != "HEAD":
            try:
                root = parse_xml(body)
                code = text(root, "Code") or code
                message = text(root, "Message") or ""
                request_id = text(root, "RequestId")
                region = text(root, "Region")
            except XmlError:
                message = "the reply was not XML"
        if code == "404":
            code, message = "404", "Not Found"
        region = response.header("x-amz-bucket-region") or region
        return S3Error(code, message or "HTTP %d" % response.status, response.status,
                       request_id or response.header("x-amz-request-id"), region)

    def _backoff(self, attempt: int, response: Optional[Response]) -> float:
        delay = self.retries.delay(attempt, self._rand())
        if response is not None:
            delay = self.retries.asked(delay, response.header("retry-after", ""))
        return delay

    def _call(self, method: str, bucket: str, key: str = "", query: str = "",
              headers: Optional[Dict[str, str]] = None, body: Any = None, length: int = 0,
              payload_hash: Optional[str] = None, ok: Tuple[int, ...] = (200,)) -> Response:
        """Send one signed request, retrying and following a region correction."""
        attempt, redirects = 0, 0
        while True:
            url = self.url(bucket, key, query)
            region = self._bucket_regions.get(bucket, self.region)
            now = datetime.fromtimestamp(self._clock(), timezone.utc)
            signed = sign_headers(method, url, headers, self._credentials.get(), region, "s3",
                                  payload_hash, now, s3=True)
            if body is not None and not isinstance(body, bytes):
                body.seek(0)
            request = Request(method, url, signed, body, self.timeout,
                              length if body is not None else None)
            response: Optional[Response] = None
            try:
                response = self._transport(request)
            except TransportError as err:
                failure: Exception = err
            else:
                if response.status in ok:
                    return response
                failure = self._error(response, method)
                if self._redirect(bucket, failure) and redirects < 2:
                    redirects += 1
                    continue
                if failure.code in EXPIRED_CODES and hasattr(self._credentials, "invalidate"):
                    self._credentials.invalidate()  # sign again with new credentials
                elif not (response.status in RETRY_STATUSES or failure.code in RETRY_CODES):
                    raise failure
            attempt += 1
            if attempt >= self.max_attempts:
                raise failure
            delay = self._backoff(attempt - 1, response)
            log.info("S3 %s failed (%s), retry %d in %.1fs", method,
                     getattr(failure, "code", type(failure).__name__), attempt, delay)
            from trailgrep.aws.capacity import operation, retry
            retry(operation(method, url), self._sleep, delay)

    def _redirect(self, bucket: str, failure: S3Error) -> bool:
        """Learn the bucket's real region from an error. True when the call should repeat."""
        if self.endpoint is not None or failure.status not in (301, 307, 400):
            return False
        if failure.status == 400 and failure.code not in REDIRECT_CODES | {"400"}:
            return False
        region = failure.region
        if not region or not _REGION.match(region):
            return False
        if region == self._bucket_regions.get(bucket, self.region):
            return False
        log.info("bucket %s is in region %s; using it from now on", bucket, region)
        self._bucket_regions[bucket] = region
        return True

    # -- operations ------------------------------------------------------------------

    def list_objects_v2(self, Bucket: str, Prefix: str = "", StartAfter: Optional[str] = None,
                        ContinuationToken: Optional[str] = None,
                        MaxKeys: Optional[int] = None, Delimiter: Optional[str] = None
                        ) -> Dict[str, Any]:
        """One page of a listing, in key order.

        Returns `Contents` (a list of `Key`, `Size`, `ETag`, `LastModified`), `KeyCount`,
        `IsTruncated`, `NextContinuationToken` when there is another page, and
        `CommonPrefixes` when a delimiter was given.
        """
        params = [("list-type", "2"), ("encoding-type", "url")]
        if Prefix:
            params.append(("prefix", Prefix))
        if StartAfter:
            params.append(("start-after", StartAfter))
        if ContinuationToken:
            params.append(("continuation-token", ContinuationToken))
        if MaxKeys is not None:
            params.append(("max-keys", str(int(MaxKeys))))
        if Delimiter:
            params.append(("delimiter", Delimiter))
        query = "&".join("%s=%s" % (uri_encode(k), uri_encode(v)) for k, v in sorted(params))
        response = self._call("GET", Bucket, "", query)
        document = response.read()
        # Always issue the signed LIST. Reuse only the parsing of an identical
        # successful response, never a previous view of the bucket. Publish
        # bytes and decoded data together so concurrent callers see one pair.
        cached = self._decoded_listing
        if cached is not None and document == cached[0]:
            return _copy_listing(cached[1])
        try:
            root = parse_xml(document)
        except XmlError as err:
            raise S3Error("InvalidListing", str(err), response.status)
        # Keys are percent-encoded only when the store confirms it honoured the request.
        encoded = (text(root, "EncodingType") or "").lower() == "url"
        decode = unquote_plus if encoded else (lambda value: value)
        contents = []
        for item in children(root, "Contents"):
            contents.append({
                "Key": decode(text(item, "Key") or ""),
                "Size": int(text(item, "Size") or 0),
                "ETag": text(item, "ETag") or "",
                "LastModified": _iso_time(text(item, "LastModified")),
                "StorageClass": text(item, "StorageClass"),
            })
        page: Dict[str, Any] = {
            "Contents": contents,
            "KeyCount": int(text(root, "KeyCount") or len(contents)),
            "IsTruncated": (text(root, "IsTruncated") or "").lower() == "true",
            "CommonPrefixes": [{"Prefix": decode(text(item, "Prefix") or "")}
                               for item in children(root, "CommonPrefixes")],
        }
        token = text(root, "NextContinuationToken")
        if token:
            page["NextContinuationToken"] = token
        if len(document) <= 64 * 1024 and len(contents) + len(page["CommonPrefixes"]) <= 256:
            self._decoded_listing = (document, _copy_listing(page))
        return page

    def get_paginator(self, name: str) -> _Paginator:
        """A paginator for `list_objects_v2`, as in the AWS SDK."""
        if name != "list_objects_v2":
            raise ValueError("only list_objects_v2 can be paginated")
        return _Paginator(self)

    def iter_objects(self, Bucket: str, Prefix: str = "", StartAfter: Optional[str] = None
                     ) -> Iterator[Dict[str, Any]]:
        """Every object under a prefix, across all pages, in key order."""
        for page in self.get_paginator("list_objects_v2").paginate(
                Bucket=Bucket, Prefix=Prefix, StartAfter=StartAfter):
            for item in page["Contents"]:
                yield item

    def _metadata(self, response: Response) -> Dict[str, Any]:
        length = response.header("content-length")
        return {
            "ContentLength": int(length) if length and length.isdigit() else None,
            "ContentType": response.header("content-type"),
            "ContentRange": response.header("content-range"),
            "ETag": response.header("etag") or "",
            "LastModified": _http_time(response.header("last-modified")),
            # Of Google Cloud Storage, which names the condition of a write by it.
            "Generation": response.header("x-goog-generation") or "",
        }

    def get_object(self, Bucket: str, Key: str, Range: Optional[str] = None,
                   IfMatch: Optional[str] = None) -> Dict[str, Any]:
        """Open an object. `Body` in the reply is a stream; close it when done.

        Range: an HTTP range such as `bytes=0-1023` or `bytes=4096-`.
        IfMatch: an ETag, in its quotes; the request then fails with status 412
        (`PreconditionFailed`) when the object is not the one with that ETag any more.
        Raises S3Error with code `NoSuchKey` when the object does not exist.
        """
        headers = {"Range": Range} if Range else {}
        if IfMatch:
            headers["If-Match"] = IfMatch
        response = self._call("GET", Bucket, Key, headers=headers or None, ok=(200, 206))
        reply = self._metadata(response)
        etag = reply["ETag"]

        # A whole object, or the range the store says it sent: a ranged read that
        # breaks is asked for again as well. Until 28 December 2026 only a whole
        # object was, and a search failed when the connection to the bucket dropped
        # in the middle of a chunk.
        span = body_span(response.status, reply["ContentLength"], reply["ContentRange"])

        def reopen(offset: int) -> BinaryIO:
            # Ask for the rest of what was sent, of the same version.
            wanted, expected = rest_of(span, offset, response.status != 206)
            again = self._call("GET", Bucket, Key, ok=(206,), headers={
                "Range": wanted, "If-Match": etag})
            # Some compatible services ignore If-Match or serve the wrong
            # range. Never join that response to the previously delivered bytes.
            meta = self._metadata(again)
            if ((meta["ETag"] and meta["ETag"] != etag)
                    or (meta["ContentRange"] and meta["ContentRange"] != expected)
                    or meta["ContentLength"] not in (None, reply["ContentLength"] - offset)):
                again.close()
                raise IncompleteBody("resumed object version or range changed")
            return again.stream

        resumable = bool(etag) and span is not None
        reply["Body"] = StreamingBody(response.stream, reply["ContentLength"],
                                      reopen if resumable else None,
                                      self.retries.body_resumes)
        return reply

    def head_object(self, Bucket: str, Key: str) -> Dict[str, Any]:
        """Size, ETag and modification time of an object, without its content.

        Raises S3Error with code `404` when the object does not exist.
        """
        response = self._call("HEAD", Bucket, Key)
        response.close()
        return self._metadata(response)

    def put_object(self, Bucket: str, Key: str, Body: Any = b"",
                   ContentType: Optional[str] = None, IfNoneMatch: Optional[str] = None,
                   Headers: Optional[Dict[str, str]] = None,
                   IfMatch: Optional[str] = None) -> Dict[str, Any]:
        """Store an object from bytes or a binary stream, in one request.

        IfNoneMatch: `"*"` makes the request fail with status 412 when an object is
        already stored under the key. IfMatch: an ETag, in its quotes; the request
        then fails with status 412 when the object under the key is not the one with
        that ETag, and with 404 when there is none. Headers: more request headers,
        signed with the rest (a service that names its condition differently)."""
        body, length, digest = _prepare_body(Body)
        # Without an explicit type urllib would label the body as a web form.
        headers = {"Content-Type": ContentType or "application/octet-stream"}
        if IfNoneMatch:
            headers["If-None-Match"] = IfNoneMatch
        if IfMatch:
            headers["If-Match"] = IfMatch
        if Headers:
            headers.update(Headers)
        try:
            response = self._call("PUT", Bucket, Key, headers=headers, body=body,
                                  length=length, payload_hash=digest, ok=(200, 201))
        finally:
            if not isinstance(body, bytes):
                body.close()
        response.close()
        return {"ETag": response.header("etag") or ""}

    def delete_object(self, Bucket: str, Key: str) -> Dict[str, Any]:
        """Delete an object. Deleting a missing object succeeds, as S3 defines it."""
        self._call("DELETE", Bucket, Key, ok=(200, 204)).close()
        return {}


__all__ = ["IncompleteBody", "S3Client", "S3Error", "StreamingBody"]
