"""AWS Signature Version 4: signed headers and presigned URLs.

Written from the public specification ("Signing AWS API requests") and checked against
the vectors AWS publishes: the Signature Version 4 test suite and the worked examples in
the Amazon S3 API reference. Standard library only.

Two things differ between services and are arguments here:

- Amazon S3 does not normalise the path (`/a/../b` stays as it is) and does not encode
  it a second time; every other service does both. Pass `s3=True` for S3.
- S3 wants the payload hash in an `x-amz-content-sha256` header; `s3=True` adds it.
"""

from __future__ import annotations

import hashlib
import hmac
from datetime import datetime, timezone
from typing import Dict, List, Mapping, Optional, Tuple
from urllib.parse import quote, unquote, urlsplit

ALGORITHM = "AWS4-HMAC-SHA256"
UNSIGNED_PAYLOAD = "UNSIGNED-PAYLOAD"
EMPTY_SHA256 = hashlib.sha256(b"").hexdigest()
_UNRESERVED = "-_.~"
# Headers that proxies and HTTP libraries change, so they are never signed.
_NEVER_SIGNED = frozenset(["authorization", "user-agent", "connection", "expect",
                           "x-amzn-trace-id", "accept-encoding", "content-length",
                           "transfer-encoding"])


class Credentials(object):
    """An access key, its secret and an optional session token.

    expiration: when temporary credentials stop working, as epoch seconds; None for
        long-lived keys.
    The secret and the token never appear in `repr()` or `str()`.
    """

    __slots__ = ("access_key", "secret_key", "token", "expiration")

    def __init__(self, access_key: str, secret_key: str, token: Optional[str] = None,
                 expiration: Optional[float] = None):
        if not access_key or not secret_key:
            raise ValueError("credentials need an access key and a secret key")
        self.access_key = access_key
        self.secret_key = secret_key
        self.token = token or None
        self.expiration = expiration

    def __repr__(self) -> str:
        shown = self.access_key[:4] + "..." if len(self.access_key) > 4 else "..."
        return "Credentials(access_key=%r, secret_key=<hidden>, token=%s)" % (
            shown, "<hidden>" if self.token else "None")

    __str__ = __repr__

    def __eq__(self, other: object) -> bool:
        return (isinstance(other, Credentials)
                and (self.access_key, self.secret_key, self.token, self.expiration)
                == (other.access_key, other.secret_key, other.token, other.expiration))

    def __hash__(self) -> int:
        return hash((self.access_key, self.expiration))

    def __reduce__(self):
        # Keys must not travel inside a pickle (worker processes resolve their own).
        raise TypeError("Credentials cannot be pickled")


def amz_date(now: datetime) -> str:
    """A time as `YYYYMMDDTHHMMSSZ` in UTC."""
    if now.tzinfo is None:
        now = now.replace(tzinfo=timezone.utc)
    return now.astimezone(timezone.utc).strftime("%Y%m%dT%H%M%SZ")


def sha256_hex(data: bytes) -> str:
    """The SHA-256 of `data` as lower-case hex."""
    return hashlib.sha256(data).hexdigest()


def uri_encode(text: str, keep_slash: bool = False) -> str:
    """Percent-encode everything except `A-Z a-z 0-9 - _ . ~` (and `/` when asked)."""
    return quote(text, safe=_UNRESERVED + ("/" if keep_slash else ""))


def _normalise_path(path: str) -> str:
    """Resolve `.` and `..` and collapse repeated slashes, as RFC 3986 section 5.2.4."""
    out: List[str] = []
    for part in path.split("/"):
        if part in ("", "."):
            continue
        if part == "..":
            if out:
                out.pop()
            continue
        out.append(part)
    result = "/" + "/".join(out)
    if path.endswith("/") and result != "/":
        result += "/"
    return result


def canonical_uri(raw_path: str, s3: bool = False) -> str:
    """The canonical form of a URL path, given as it is sent on the wire."""
    path = raw_path or "/"
    if s3:
        # S3 signs the object key encoded once, with the path exactly as written.
        return uri_encode(unquote(path), keep_slash=True)
    # Other services resolve dot segments, then encode the path as sent once more, so a
    # `%20` on the wire is signed as `%2520`.
    return uri_encode(_normalise_path(path), keep_slash=True)


def canonical_query(raw_query: str) -> str:
    """Sort the query by encoded name, then value, re-encoding each strictly."""
    pairs: List[Tuple[str, str]] = []
    for piece in raw_query.split("&"):
        if not piece:
            continue
        name, _, value = piece.partition("=")
        pairs.append((uri_encode(unquote(name.replace("+", " "))),
                      uri_encode(unquote(value.replace("+", " ")))))
    pairs.sort()
    return "&".join("%s=%s" % pair for pair in pairs)


def _trim(value: str) -> str:
    """Strip the ends and squeeze inner runs of spaces to one, as the spec requires."""
    return " ".join(str(value).split())


def canonical_headers(headers: Mapping[str, str]) -> Tuple[str, str]:
    """Return (canonical header block, signed header list) for the given headers."""
    merged: Dict[str, List[str]] = {}
    for name, value in headers.items():
        lower = name.strip().lower()
        if lower in _NEVER_SIGNED:
            continue
        merged.setdefault(lower, []).append(_trim(value))
    names = sorted(merged)
    block = "".join("%s:%s\n" % (name, ",".join(merged[name])) for name in names)
    return block, ";".join(names)


def canonical_request(method: str, url: str, headers: Mapping[str, str],
                      payload_hash: str, s3: bool = False,
                      query: Optional[str] = None) -> Tuple[str, str]:
    """Build the canonical request. Returns (canonical request, signed header list).

    query: overrides the query string in `url` (used when presigning).
    """
    parts = urlsplit(url)
    block, signed = canonical_headers(headers)
    text = "\n".join([
        method.upper(),
        canonical_uri(parts.path, s3),
        canonical_query(parts.query if query is None else query),
        block,
        signed,
        payload_hash,
    ])
    return text, signed


def credential_scope(date: str, region: str, service: str) -> str:
    """`YYYYMMDD/region/service/aws4_request`."""
    return "%s/%s/%s/aws4_request" % (date[:8], region, service)


def string_to_sign(date: str, scope: str, request_text: str) -> str:
    """The string that is signed: algorithm, time, scope and the request's hash."""
    return "\n".join([ALGORITHM, date, scope, sha256_hex(request_text.encode("utf-8"))])


def signing_key(secret_key: str, date: str, region: str, service: str) -> bytes:
    """Derive the signing key for one day, region and service."""
    key = ("AWS4" + secret_key).encode("utf-8")
    for part in (date[:8], region, service, "aws4_request"):
        key = hmac.new(key, part.encode("utf-8"), hashlib.sha256).digest()
    return key


def _signature(credentials: Credentials, date: str, region: str, service: str,
               request_text: str) -> str:
    scope = credential_scope(date, region, service)
    key = signing_key(credentials.secret_key, date, region, service)
    text = string_to_sign(date, scope, request_text)
    return hmac.new(key, text.encode("utf-8"), hashlib.sha256).hexdigest()


def host_header(url: str) -> str:
    """The Host header for a URL: the port is left out when it is the scheme's default."""
    parts = urlsplit(url)
    host = parts.hostname or ""
    if ":" in host:  # IPv6 literal
        host = "[%s]" % host
    default = {"http": 80, "https": 443}.get(parts.scheme)
    if parts.port and parts.port != default:
        host = "%s:%d" % (host, parts.port)
    return host


def sign_headers(method: str, url: str, headers: Optional[Mapping[str, str]],
                 credentials: Credentials, region: str, service: str,
                 payload_hash: Optional[str] = None, now: Optional[datetime] = None,
                 s3: bool = False) -> Dict[str, str]:
    """Return `headers` plus everything needed to authenticate the request.

    payload_hash: SHA-256 hex of the body, or `UNSIGNED_PAYLOAD` (S3 over TLS only).
        Defaults to the hash of an empty body.
    now: the signing time; the current time when omitted.
    Adds `Host`, `X-Amz-Date`, `X-Amz-Security-Token` (temporary credentials),
    `x-amz-content-sha256` (when `s3`) and `Authorization`.
    """
    out = dict(headers or {})
    present = {name.lower() for name in out}
    date = amz_date(now or datetime.now(timezone.utc))
    payload_hash = EMPTY_SHA256 if payload_hash is None else payload_hash
    if "host" not in present:
        out["Host"] = host_header(url)
    if "x-amz-date" not in present:
        out["X-Amz-Date"] = date
    else:
        date = next(v for k, v in out.items() if k.lower() == "x-amz-date")
    if credentials.token and "x-amz-security-token" not in present:
        out["X-Amz-Security-Token"] = credentials.token
    if s3 and "x-amz-content-sha256" not in present:
        out["x-amz-content-sha256"] = payload_hash
    request_text, signed = canonical_request(method, url, out, payload_hash, s3)
    signature = _signature(credentials, date, region, service, request_text)
    out["Authorization"] = "%s Credential=%s/%s, SignedHeaders=%s, Signature=%s" % (
        ALGORITHM, credentials.access_key, credential_scope(date, region, service),
        signed, signature)
    return out


def presign_url(method: str, url: str, credentials: Credentials, region: str,
                service: str, expires: int = 3600, now: Optional[datetime] = None,
                headers: Optional[Mapping[str, str]] = None, s3: bool = False,
                payload_hash: Optional[str] = None) -> str:
    """Return `url` with a signature in its query string, valid for `expires` seconds.

    headers: extra headers the caller promises to send with the request; they are
        signed, together with `Host`.
    payload_hash: defaults to `UNSIGNED-PAYLOAD` for S3 and the empty-body hash otherwise.
    """
    parts = urlsplit(url)
    date = amz_date(now or datetime.now(timezone.utc))
    signed_headers = dict(headers or {})
    if "host" not in {name.lower() for name in signed_headers}:
        signed_headers["Host"] = host_header(url)
    _, signed = canonical_headers(signed_headers)
    scope = credential_scope(date, region, service)
    extra = [("X-Amz-Algorithm", ALGORITHM),
             ("X-Amz-Credential", "%s/%s" % (credentials.access_key, scope)),
             ("X-Amz-Date", date),
             ("X-Amz-Expires", str(int(expires))),
             ("X-Amz-SignedHeaders", signed)]
    if credentials.token:
        extra.append(("X-Amz-Security-Token", credentials.token))
    added = "&".join("%s=%s" % (uri_encode(k), uri_encode(v)) for k, v in extra)
    query = parts.query + "&" + added if parts.query else added
    if payload_hash is None:
        payload_hash = UNSIGNED_PAYLOAD if s3 else EMPTY_SHA256
    request_text, _ = canonical_request(method, url, signed_headers, payload_hash, s3,
                                        query=query)
    signature = _signature(credentials, date, region, service, request_text)
    base = "%s://%s%s" % (parts.scheme, parts.netloc, parts.path or "/")
    return "%s?%s&X-Amz-Signature=%s" % (base, query, signature)


__all__ = [
    "ALGORITHM", "EMPTY_SHA256", "UNSIGNED_PAYLOAD", "Credentials", "amz_date",
    "canonical_headers", "canonical_query", "canonical_request", "canonical_uri",
    "credential_scope", "host_header", "presign_url", "sha256_hex", "sign_headers",
    "signing_key", "string_to_sign", "uri_encode",
]
