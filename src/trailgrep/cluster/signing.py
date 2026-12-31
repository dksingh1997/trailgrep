"""Signed requests between the process that plans searches and the search nodes.

Every process of a deployment is given the same key in `TRAILGREP_CLUSTER_KEY`. A
request carries the time it was made and an HMAC-SHA256 over its method, path, time
and body; the answer carries one over the request's signature, its status and its
body. So a node only does what a holder of the key asked, a request is good for
`WINDOW_SECONDS`, and an answer is the answer to the request that was sent.

Signatures do not encrypt traffic. Configure node TLS and require HTTPS on the planner
when sending events or monitoring credentials across a network.
"""

from __future__ import annotations

import hashlib
import hmac
import os
import time
from typing import Mapping, Optional

from . import KEY_VARIABLE

__all__ = ["cluster_key", "sign", "verify", "sign_reply", "verify_reply", "TIME_HEADER",
           "SIGNATURE_HEADER", "BODY_HEADER", "verify_digest", "WINDOW_SECONDS", "MIN_KEY_LENGTH"]

TIME_HEADER = "X-Trailgrep-Time"
SIGNATURE_HEADER = "X-Trailgrep-Signature"
BODY_HEADER = "X-Trailgrep-Content-SHA256"
#: A request is refused when its time is further than this from the node's clock.
WINDOW_SECONDS = 300
MIN_KEY_LENGTH = 16


def cluster_key(environ: Optional[Mapping[str, str]] = None) -> Optional[bytes]:
    """The key of `TRAILGREP_CLUSTER_KEY`, or None when it is not set. ValueError for
    one that is too short to be a secret."""
    text = ((os.environ if environ is None else environ).get(KEY_VARIABLE) or "").strip()
    if not text:
        return None
    if len(text) < MIN_KEY_LENGTH:
        raise ValueError("%s must have at least %d characters" % (KEY_VARIABLE, MIN_KEY_LENGTH))
    return text.encode("utf-8")


def _digest(key: bytes, *parts: str) -> str:
    return hmac.new(key, "\n".join(parts).encode("utf-8"), hashlib.sha256).hexdigest()


def _request_digest(key: bytes, method: str, path: str, stamp: str, digest: str,
                    budget: str, reuse: str) -> str:
    # v1 requests have no transport hints. Adding or stripping either hint changes
    # the signed envelope, without changing the underlying chunk cache identity.
    fields = (method.upper(), path, stamp, digest)
    if budget or reuse:
        return _digest(key, "v2", *fields, budget, reuse)
    return _digest(key, "v1", *fields)


def sign(key: bytes, method: str, path: str, body: bytes,
         moment: Optional[float] = None, *, budget: str = "", reuse: str = "") -> Mapping[str, str]:
    """Expose the already signed body digest on POST so readers can verify it early."""
    digest = hashlib.sha256(body).hexdigest()
    stamp = str(int(time.time() if moment is None else moment))
    headers = {TIME_HEADER: stamp,
               SIGNATURE_HEADER: _request_digest(key, method, path, stamp, digest, budget, reuse)}
    if method.upper() == "POST":
        headers[BODY_HEADER] = digest
    if budget:
        headers["X-Trailgrep-Budget-Ms"] = budget
    if reuse:
        headers["X-Trailgrep-Reuse"] = reuse
    return headers


def verify(key: bytes, method: str, path: str, body: bytes, stamp: Optional[str],
           signature: Optional[str], now: Optional[float] = None, *,
           budget: str = "", reuse: str = "") -> bool:
    """Whether a request was signed with `key` within the window."""
    return verify_digest(key, method, path, hashlib.sha256(body).hexdigest(), stamp,
                         signature, now, budget=budget, reuse=reuse)


def verify_digest(key: bytes, method: str, path: str, digest: str, stamp: Optional[str],
                  signature: Optional[str], now: Optional[float] = None, *,
                  budget: str = "", reuse: str = "") -> bool:
    """Authenticate the claimed digest. Check the actual body against it before use."""
    if len(digest) != 64 or any(c not in "0123456789abcdef" for c in digest):
        return False
    if (not stamp or not signature or not signature.isascii() or len(stamp) > 16
            or not stamp.isascii() or not stamp.isdigit()):
        return False
    if abs((time.time() if now is None else now) - int(stamp)) > WINDOW_SECONDS:
        return False
    expected = _request_digest(key, method, path, stamp, digest, budget, reuse)
    return hmac.compare_digest(expected, signature)


def sign_reply(key: bytes, request_signature: str, status: int, body: bytes) -> str:
    """The signature of the answer to the request with that signature."""
    return _digest(key, "v1-reply", request_signature, str(int(status)),
                   hashlib.sha256(body).hexdigest())


def verify_reply(key: bytes, request_signature: str, status: int, body: bytes,
                 signature: Optional[str]) -> bool:
    if not signature or not signature.isascii():
        return False
    return hmac.compare_digest(sign_reply(key, request_signature, status, body), signature)
