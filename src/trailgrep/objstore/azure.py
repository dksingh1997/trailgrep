"""Azure Blob Storage on the standard library: Shared Key signing and SAS tokens.

Written from Microsoft's REST API reference ("Authorize with Shared Key", "List Blobs",
"Get Blob", "Put Blob"). Two ways to authenticate are built: the storage account key
(Shared Key, HMAC-SHA256) and a shared access signature (SAS) token. Microsoft Entra ID,
managed identities and user delegation are not built.

Limits: block blobs only, one Put Blob request per object (no block upload, so at most
5000 MiB), no snapshots, versions or leases.
"""

from __future__ import annotations

import base64
import binascii
import hashlib
import hmac
import logging
import os
import random
import time
from email.utils import formatdate, parsedate_to_datetime
from typing import Any, BinaryIO, Callable, Dict, Iterator, List, Mapping, Optional, Tuple
from urllib.parse import parse_qsl, quote, unquote, urlsplit

from trailgrep.aws.http import Request, TransportError
from trailgrep.aws.pool import pooled_transport
from trailgrep.aws.retries import DEFAULT_ATTEMPTS, Retries, settings as retry_settings
from trailgrep.aws.s3 import IncompleteBody, StreamingBody, _prepare_body, body_span, rest_of
from trailgrep.aws.xmlutil import XmlError, parse_xml, text

from . import Data, InvalidKey, ObjectChanged, ObjectInfo, ObjectStoreError, _plain_etag

log = logging.getLogger("trailgrep.objstore.azure")

API_VERSION = "2021-08-06"
ENV_ACCOUNT = "TRAILGREP_AZURE_STORAGE_ACCOUNT"
ENV_KEY = "TRAILGREP_AZURE_STORAGE_KEY"
ENV_SAS = "TRAILGREP_AZURE_SAS_TOKEN"
ENV_ENDPOINT = "TRAILGREP_AZURE_ENDPOINT"
RETRY_STATUSES = frozenset([408, 429, 500, 502, 503, 504])
#: The attempts of a client when nothing is set (`trailgrep.aws.retries`).
MAX_ATTEMPTS = DEFAULT_ATTEMPTS
_SIGNED_HEADERS = ("content-encoding", "content-language", "content-length", "content-md5",
                   "content-type", "date", "if-modified-since", "if-match", "if-none-match",
                   "if-unmodified-since", "range")


class AzureError(Exception):
    """Azure Blob Storage answered with an error. `code` is its error code."""

    def __init__(self, code: str, message: str, status: int):
        Exception.__init__(self, "%s (HTTP %d): %s" % (code, status, message))
        self.code = code
        self.message = message
        self.status = status


def canonicalized_headers(headers: Mapping[str, str]) -> str:
    """Every `x-ms-` header as `name:value\\n`, lower-case and sorted by name."""
    found = sorted((name.lower(), " ".join(str(value).split()))
                   for name, value in headers.items() if name.lower().startswith("x-ms-"))
    return "".join("%s:%s\n" % pair for pair in found)


def canonicalized_resource(account: str, url: str) -> str:
    """`/account/path`, then each query parameter as `\\nname:value`, sorted by name."""
    parts = urlsplit(url)
    grouped: Dict[str, List[str]] = {}
    for name, value in parse_qsl(parts.query, keep_blank_values=True):
        grouped.setdefault(name.lower(), []).append(value)
    lines = ["/%s%s" % (account, parts.path or "/")]
    for name in sorted(grouped):
        lines.append("%s:%s" % (name, ",".join(sorted(grouped[name]))))
    return "\n".join(lines)


def string_to_sign(method: str, url: str, headers: Mapping[str, str], account: str) -> str:
    """The Shared Key signature string for the Blob service, version 2015-02-21 and later."""
    lower = {name.lower(): str(value) for name, value in headers.items()}
    values = []
    for name in _SIGNED_HEADERS:
        value = lower.get(name, "")
        if name == "content-length" and value == "0":
            value = ""  # an empty body is signed as an empty string
        if name == "date" and "x-ms-date" in lower:
            value = ""
        values.append(value)
    return "\n".join([method.upper()] + values) + "\n" + (
        canonicalized_headers(headers) + canonicalized_resource(account, url))


def shared_key_signature(account_key: str, text: str) -> str:
    """Base64 of HMAC-SHA256 over the signature string, keyed with the decoded account key."""
    try:
        key = base64.b64decode(account_key, validate=True)
    except (binascii.Error, ValueError):
        raise ObjectStoreError("the Azure storage account key is not valid base64")
    digest = hmac.new(key, text.encode("utf-8"), hashlib.sha256).digest()
    return base64.b64encode(digest).decode("ascii")


class AzureBlobClient(object):
    """Calls the Blob service REST API for one storage account.

    key: the storage account key (base64), for Shared Key. sas_token: a SAS token, with
        or without the leading `?`. Give one of the two.
    endpoint: defaults to `https://<account>.blob.core.windows.net`.
    retries: how often a request is sent and how long the client waits in between
        (`trailgrep.aws.retries`). When omitted the numbers are read from `environ`, the
        environment of the process when that is omitted too: the `TRAILGREP_BUCKET_*`
        settings the S3 client reads.
    max_attempts, timeout: the number of attempts and the seconds one attempt may wait
        for the service. Given here, they come before `retries` and the environment.
    """

    def __init__(self, account: str, key: Optional[str] = None,
                 sas_token: Optional[str] = None, endpoint: Optional[str] = None,
                 transport: Any = None, max_attempts: Optional[int] = None,
                 timeout: Optional[float] = None,
                 sleep: Callable[[float], None] = time.sleep,
                 clock: Callable[[], float] = time.time,
                 rand: Callable[[], float] = random.random,
                 environ: Optional[Mapping[str, str]] = None,
                 retries: Optional[Retries] = None):
        if not account:
            raise ObjectStoreError("Azure Blob Storage needs a storage account name: set %s"
                                   % (ENV_ACCOUNT,))
        if not key and not sas_token:
            raise ObjectStoreError(
                "Azure Blob Storage needs an account key or a SAS token: set %s or %s "
                "(Microsoft Entra ID sign-in is not supported)" % (ENV_KEY, ENV_SAS))
        self.account = account
        self._key = key
        self._sas = (sas_token or "").lstrip("?") or None
        if key:
            shared_key_signature(key, "")  # refuse a malformed key now
        self.endpoint = (endpoint or "https://%s.blob.core.windows.net" % account).rstrip("/")
        if urlsplit(self.endpoint).scheme not in ("http", "https"):
            raise ObjectStoreError("an Azure endpoint must be an http or https URL")
        self.retries = retry_settings(environ) if retries is None else retries
        self.max_attempts = max(1, self.retries.attempts if max_attempts is None
                                else max_attempts)
        self.timeout = self.retries.request_seconds if timeout is None else timeout
        # Connections to the store are kept and used again (`trailgrep.aws.pool`).
        if transport is None:
            from trailgrep.aws.capacity import limits
            limits()
        self._transport = transport or pooled_transport
        self._sleep = sleep
        self._clock = clock
        self._rand = rand

    def __repr__(self) -> str:
        return "AzureBlobClient(%r, auth=%s)" % (
            self.account, "shared-key" if self._key else "sas")

    def url(self, container: str, blob: str = "", query: str = "") -> str:
        """The URL of a container or blob, without credentials."""
        path = "/" + quote(container, safe="")
        if blob:
            path += "/" + quote(blob, safe="/-_.~")
        return self.endpoint + path + ("?" + query if query else "")

    def _send(self, method: str, url: str, headers: Dict[str, str], body: Any, length: int
              ) -> Any:
        headers = dict(headers)
        headers["x-ms-date"] = formatdate(self._clock(), usegmt=True)
        headers["x-ms-version"] = API_VERSION
        if body is not None:
            headers["Content-Length"] = str(length)
            headers.setdefault("Content-Type", "application/octet-stream")
        if self._key:
            signature = shared_key_signature(
                self._key, string_to_sign(method, url, headers, self.account))
            headers["Authorization"] = "SharedKey %s:%s" % (self.account, signature)
        else:
            url += ("&" if "?" in url else "?") + self._sas
        if body is not None and not isinstance(body, bytes):
            body.seek(0)
        return self._transport(Request(method, url, headers, body, self.timeout,
                                       length if body is not None else None))

    def _error(self, response: Any, method: str) -> AzureError:
        try:
            body = response.read(1 << 20)
        except (TransportError, OSError):
            body = b""
        code = response.header("x-ms-error-code") or str(response.status)
        message = ""
        if body and method != "HEAD":
            try:
                root = parse_xml(body)
                code = text(root, "Code") or code
                message = (text(root, "Message") or "").split("\n")[0]
            except XmlError:
                pass
        return AzureError(code, message or "HTTP %d" % response.status, response.status)

    def _call(self, method: str, container: str, blob: str = "", query: str = "",
              headers: Optional[Dict[str, str]] = None, body: Any = None, length: int = 0,
              ok: Tuple[int, ...] = (200,)) -> Any:
        """Send one request, retrying server errors and timeouts with backoff."""
        url = self.url(container, blob, query)
        attempt = 0
        while True:
            try:
                response = self._send(method, url, headers or {}, body, length)
            except TransportError as err:
                failure: Exception = err
            else:
                if response.status in ok:
                    return response
                failure = self._error(response, method)
                if response.status not in RETRY_STATUSES:
                    raise failure
            attempt += 1
            if attempt >= self.max_attempts:
                raise failure
            delay = self.retries.delay(attempt - 1, self._rand())
            log.info("Azure %s failed (%s), retry %d in %.1fs", method,
                     getattr(failure, "code", type(failure).__name__), attempt, delay)
            from trailgrep.aws.capacity import operation, retry
            retry(operation(method, url), self._sleep, delay)

    # -- operations ------------------------------------------------------------------

    def list_blobs(self, container: str, prefix: str = "", marker: Optional[str] = None,
                   max_results: Optional[int] = None, delimiter: Optional[str] = None
                   ) -> Dict[str, Any]:
        """One page of List Blobs: `Blobs` (Name, Size, ETag, LastModified) and `NextMarker`.
        With a delimiter, the blobs whose names hold it after the prefix are left out."""
        params = [("restype", "container"), ("comp", "list")]
        if delimiter:
            params.append(("delimiter", delimiter))
        if prefix:
            params.append(("prefix", prefix))
        if marker:
            params.append(("marker", marker))
        if max_results is not None:
            params.append(("maxresults", str(int(max_results))))
        query = "&".join("%s=%s" % (name, quote(value, safe="-_.~")) for name, value in params)
        response = self._call("GET", container, "", query)
        try:
            root = parse_xml(response.read())
        except XmlError as err:
            raise AzureError("InvalidListing", str(err), response.status)
        blobs = []
        for item in root.findall("Blobs/Blob"):
            if (text(item, "Properties/ResourceType") or "") == "directory":
                continue  # a folder entry of a hierarchical-namespace account
            name_element = item.find("Name")
            name = (name_element.text or "") if name_element is not None else ""
            if name_element is not None and name_element.get("Encoded") == "true":
                name = unquote(name)
            modified = text(item, "Properties/Last-Modified")
            blobs.append({
                "Name": name,
                "Size": int(text(item, "Properties/Content-Length") or 0),
                "ETag": (text(item, "Properties/Etag") or "").strip('"'),
                "LastModified": parsedate_to_datetime(modified) if modified else None,
            })
        return {"Blobs": blobs, "NextMarker": text(root, "NextMarker") or None}

    def iter_blobs(self, container: str, prefix: str = "", delimiter: Optional[str] = None
                   ) -> Iterator[Dict[str, Any]]:
        """Every blob under a prefix, across all pages."""
        marker = None
        while True:
            page = self.list_blobs(container, prefix, marker, delimiter=delimiter)
            for blob in page["Blobs"]:
                yield blob
            marker = page["NextMarker"]
            if not marker:
                return

    @staticmethod
    def _metadata(response: Any) -> Dict[str, Any]:
        length = response.header("content-length")
        modified = response.header("last-modified")
        return {"ContentLength": int(length) if length and length.isdigit() else None,
                "ETag": (response.header("etag") or "").strip('"'),
                "ContentRange": response.header("content-range"),
                "LastModified": parsedate_to_datetime(modified) if modified else None}

    def get_blob(self, container: str, blob: str, range: Optional[str] = None,
                 if_match: Optional[str] = None) -> Dict[str, Any]:
        """Open a blob. `Body` is a stream. range: for example `bytes=0-1023`.
        if_match: an ETag, in its quotes; the request then fails with status 412 when
        the blob is not the one with that ETag any more."""
        headers = {"x-ms-range": range} if range else {}
        if if_match:
            headers["If-Match"] = if_match
        response = self._call("GET", container, blob, headers=headers, ok=(200, 206))
        reply = self._metadata(response)
        etag = response.header("etag")

        # A whole blob, or the range the service says it sent (see `S3Client.get_object`).
        span = body_span(response.status, reply["ContentLength"], reply["ContentRange"])

        def reopen(offset: int) -> BinaryIO:
            wanted, expected = rest_of(span, offset, response.status != 206)
            again = self._call("GET", container, blob, ok=(206,), headers={
                "x-ms-range": wanted, "If-Match": etag})
            meta = self._metadata(again)
            if ((meta["ContentRange"] and meta["ContentRange"] != expected)
                    or meta["ContentLength"] not in (None, reply["ContentLength"] - offset)):
                again.close()
                raise IncompleteBody("resumed blob range changed")
            return again.stream

        resumable = bool(etag) and span is not None
        reply["Body"] = StreamingBody(response.stream, reply["ContentLength"],
                                      reopen if resumable else None,
                                      self.retries.body_resumes)
        return reply

    def get_blob_properties(self, container: str, blob: str) -> Dict[str, Any]:
        """Size, ETag and modification time of a blob."""
        response = self._call("HEAD", container, blob)
        response.close()
        return self._metadata(response)

    def put_blob(self, container: str, blob: str, body: Any = b"",
                 content_type: Optional[str] = None,
                 if_none_match: Optional[str] = None,
                 if_match: Optional[str] = None) -> Dict[str, Any]:
        """Create or replace a block blob from bytes or a binary stream, in one request.
        `if_none_match="*"` makes the request fail when the blob exists. if_match: an
        ETag, in its quotes; the request then fails with status 412 when the blob is
        not the one with that ETag."""
        data, length, _ = _prepare_body(body)
        headers = {"x-ms-blob-type": "BlockBlob",
                   "Content-Type": content_type or "application/octet-stream"}
        if if_none_match:
            headers["If-None-Match"] = if_none_match
        if if_match:
            headers["If-Match"] = if_match
        try:
            response = self._call("PUT", container, blob, headers=headers, body=data,
                                  length=length, ok=(201,))
        finally:
            if not isinstance(data, bytes):
                data.close()
        response.close()
        return {"ETag": (response.header("etag") or "").strip('"')}

    def delete_blob(self, container: str, blob: str) -> None:
        """Delete a blob. A blob that does not exist is not an error."""
        try:
            self._call("DELETE", container, blob, ok=(202,)).close()
        except AzureError as err:
            if err.status != 404:
                raise


class AzureBlobStore(object):
    """Objects in one Azure Blob Storage container, under an optional name prefix.

    account: the storage account (`TRAILGREP_AZURE_STORAGE_ACCOUNT`).
    key or sas_token: how to authenticate (`TRAILGREP_AZURE_STORAGE_KEY`,
        `TRAILGREP_AZURE_SAS_TOKEN`). The account key wins when both are set.
    endpoint: for sovereign clouds and emulators (`TRAILGREP_AZURE_ENDPOINT`).

    Secrets given as arguments are not copied to worker processes; workers read the
    environment variables.
    """

    def __init__(self, container: str, prefix: str = "", client: Any = None,
                 account: Optional[str] = None, endpoint: Optional[str] = None,
                 key: Optional[str] = None, sas_token: Optional[str] = None):
        if not container:
            raise ObjectStoreError("an Azure store needs a container name")
        self.container = container
        prefix = prefix.strip("/")
        self.prefix = prefix + "/" if prefix else ""
        self.account = account or os.environ.get(ENV_ACCOUNT) or None
        self.endpoint = endpoint or os.environ.get(ENV_ENDPOINT) or None
        self._secrets = (key, sas_token) if (key or sas_token) else None
        self._client = client
        if client is None:
            self._client = self._make_client()  # fail now if a setting is missing

    def __repr__(self) -> str:
        return "AzureBlobStore(%r, %r)" % (self.container, self.prefix)

    def __getstate__(self) -> dict:
        state = dict(self.__dict__)
        state["_client"] = None
        state["_secrets"] = None
        return state

    def _make_client(self) -> AzureBlobClient:
        key, sas = self._secrets or (os.environ.get(ENV_KEY), os.environ.get(ENV_SAS))
        return AzureBlobClient(self.account or "", key=key or None,
                               sas_token=None if key else sas, endpoint=self.endpoint)

    @property
    def client(self) -> Any:
        """The Blob service client, created again in each worker process."""
        if self._client is None:
            self._client = self._make_client()
        return self._client

    def _full(self, key: str) -> str:
        if not isinstance(key, str) or not key:
            raise InvalidKey("invalid object key %r" % (key,))
        return self.prefix + key

    def list(self, prefix: str = "") -> Iterator[ObjectInfo]:
        """Yield every blob whose name starts with `prefix`, in the service's name order."""
        return self._listed(prefix, None)

    def list_folded(self, prefix: str, delimiter: str) -> Iterator[ObjectInfo]:
        """The blobs under `prefix` whose names do not hold `delimiter` after it; the
        service leaves the others out of its answer."""
        return self._listed(prefix, delimiter)

    def _listed(self, prefix: str, delimiter: Optional[str]) -> Iterator[ObjectInfo]:
        skip = len(self.prefix)
        blobs = self.client.iter_blobs(self.container, self.prefix + prefix, delimiter) \
            if delimiter else self.client.iter_blobs(self.container, self.prefix + prefix)
        for blob in blobs:
            key = blob["Name"][skip:]
            if not key:
                continue
            yield ObjectInfo(key=key, size=blob["Size"], etag=blob["ETag"],
                             last_modified=blob["LastModified"])

    def _get(self, key: str, etag: Optional[str], **asked: Any) -> Dict[str, Any]:
        """`get_blob` for the key. With `etag`: only of the blob a listing gave that
        etag for, else ObjectChanged. The request carries the condition (`If-Match`),
        and the answer is looked at as well: it names the blob it carries, and the
        body of another one is closed unread."""
        name = self._full(key)
        if not etag:
            return self.client.get_blob(self.container, name, **asked)
        try:
            try:
                reply = self.client.get_blob(self.container, name,
                                             if_match='"%s"' % (_plain_etag(etag),), **asked)
            except TypeError:  # a client of another make, without the condition
                reply = self.client.get_blob(self.container, name, **asked)
        except AzureError as err:
            if err.status == 412:
                raise ObjectChanged(key, etag)
            raise
        found = _plain_etag(reply.get("ETag"))
        if found and found != _plain_etag(etag):
            close = getattr(reply.get("Body"), "close", None)
            if close is not None:
                close()
            raise ObjectChanged(key, etag, found)
        return reply

    def open(self, key: str, etag: Optional[str] = None) -> BinaryIO:
        """Return a binary stream over the blob. Raises FileNotFoundError if absent.

        etag: the etag a listing gave for the blob. The stream is then one over that
        blob, and ObjectChanged is raised when another one is under the name by now
        (see `trailgrep.objstore.open_listed`)."""
        try:
            return self._get(key, etag)["Body"]
        except AzureError as err:
            if err.status == 404:
                raise FileNotFoundError(key)
            raise

    def open_from(self, key: str, offset: int, etag: Optional[str] = None) -> BinaryIO:
        """A binary stream over the blob from byte `offset` to its end, in one ranged
        request. Raises FileNotFoundError if the blob is absent. With `etag`: over the
        blob a listing gave that etag for, else ObjectChanged (see `open`)."""
        if offset <= 0:
            return self.open(key, etag)
        try:
            return self._get(key, etag, range="bytes=%d-" % (offset,))["Body"]
        except AzureError as err:
            if err.status == 404:
                raise FileNotFoundError(key)
            raise

    def read_range(self, key: str, start: int, length: int,
                   etag: Optional[str] = None) -> bytes:
        """`length` bytes of the blob from byte `start`, in one ranged request; fewer at
        its end. Raises FileNotFoundError if the blob is absent. With `etag`: of the
        blob a listing gave that etag for, else ObjectChanged (see `open`)."""
        try:
            reply = self._get(key, etag, range="bytes=%d-%d" % (start, start + length - 1))
        except AzureError as err:
            if err.status == 404:
                raise FileNotFoundError(key)
            if err.status == 416:
                return b""
            raise
        body = reply["Body"]
        try:
            parts = []
            left = length
            while left > 0:
                piece = body.read(left)
                if not piece:
                    break
                parts.append(piece)
                left -= len(piece)
            return b"".join(parts)
        finally:
            body.close()

    def put(self, key: str, data: Data) -> None:
        """Store `data` (bytes or a binary stream) under `key`, replacing any old blob."""
        self.client.put_blob(self.container, self._full(key), data)

    def read_tagged(self, key: str) -> Tuple[bytes, str]:
        """The blob, and the etag of exactly what was read
        (`trailgrep.objstore.read_tagged`)."""
        try:
            reply = self._get(key, None)
        except AzureError as err:
            if err.status == 404:
                raise FileNotFoundError(key)
            raise
        body = reply["Body"]
        try:
            return body.read(), _plain_etag(reply.get("ETag"))
        finally:
            body.close()

    def put_if_match(self, key: str, data: bytes, etag: str) -> Optional[bool]:
        """Replace the blob under `key` only when it is still the one with this etag
        (`trailgrep.objstore.put_if_match`). None when the client does not take the
        condition."""
        try:
            self.client.put_blob(self.container, self._full(key), bytes(data),
                                 if_match='"%s"' % (_plain_etag(etag),))
        except TypeError:
            return None
        except AzureError as err:
            if err.status in (404, 409, 412):
                return False
            raise
        return True

    def put_if_absent(self, key: str, data: bytes) -> Optional[bool]:
        """Store `data` under `key` unless a blob is there
        (`trailgrep.objstore.put_if_absent`). None when the client does not take the
        condition."""
        try:
            self.client.put_blob(self.container, self._full(key), bytes(data),
                                 if_none_match="*")
        except TypeError:
            return None
        except AzureError as err:
            if err.status in (409, 412):
                return False
            raise
        return True

    def exists(self, key: str) -> bool:
        """True when a blob is stored under `key`."""
        try:
            self.client.get_blob_properties(self.container, self._full(key))
        except AzureError as err:
            if err.status == 404:
                return False
            raise
        return True

    def delete(self, key: str) -> None:
        """Remove the blob. Deleting a missing blob is not an error."""
        self.client.delete_blob(self.container, self._full(key))


__all__ = ["API_VERSION", "AzureBlobClient", "AzureBlobStore", "AzureError",
           "canonicalized_headers", "canonicalized_resource", "shared_key_signature",
           "string_to_sign"]
