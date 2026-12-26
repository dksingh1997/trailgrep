"""SASL mechanisms for Kafka: PLAIN, SCRAM-SHA-256/512, OAUTHBEARER and Amazon MSK IAM.

- PLAIN is RFC 4616. SCRAM is RFC 5802 with the SHA-256 profile of RFC 7677; SHA-512 uses
  the same exchange with a longer hash.
- OAUTHBEARER is RFC 7628: the client sends a bearer token.
- Amazon MSK IAM is done the way AWS's signer libraries for non-Java clients do it: the
  client builds a presigned `kafka-cluster:Connect` URL with Signature Version 4,
  base64url-encodes it and sends it as an OAUTHBEARER token.

Passwords and tokens are never logged and never placed in error messages.
"""

from __future__ import annotations

import base64
import hashlib
import hmac
import os
import time
from datetime import datetime, timezone
from typing import Any, Callable, Dict, Optional, Tuple

MSK_TOKEN_SECONDS = 900
_SCRAM_HASHES = {"SCRAM-SHA-256": "sha256", "SCRAM-SHA-512": "sha512"}
MIN_ITERATIONS = 4096


class SaslError(Exception):
    """Authentication failed, or the server's side of the exchange was not valid."""


def plain_message(username: str, password: str) -> bytes:
    """The single PLAIN message: empty authorization id, user name, password."""
    return b"\x00" + username.encode("utf-8") + b"\x00" + password.encode("utf-8")


def oauthbearer_message(token: str) -> bytes:
    """The OAUTHBEARER initial client response for a bearer token."""
    return b"n,,\x01auth=Bearer " + token.encode("utf-8") + b"\x01\x01"


def _escape(name: str) -> str:
    return name.replace("=", "=3D").replace(",", "=2C")


def _attributes(message: str) -> Dict[str, str]:
    out = {}
    for part in message.split(","):
        if len(part) >= 2 and part[1] == "=":
            out[part[0]] = part[2:]
    return out


class ScramClient(object):
    """The client side of one SCRAM exchange.

    Call `first()`, pass the server's reply to `final()`, then pass the server's last
    message to `verify()`, which proves that the server also knows the password.
    """

    def __init__(self, mechanism: str, username: str, password: str,
                 nonce: Optional[str] = None):
        if mechanism not in _SCRAM_HASHES:
            raise SaslError("unsupported SCRAM mechanism %r" % (mechanism,))
        self.mechanism = mechanism
        self._hash = _SCRAM_HASHES[mechanism]
        self._username = username
        self._password = password.encode("utf-8")
        self._nonce = nonce or base64.b64encode(os.urandom(24)).decode("ascii")
        self._first_bare = "n=%s,r=%s" % (_escape(username), self._nonce)
        self._server_signature: Optional[bytes] = None

    def _hmac(self, key: bytes, message: bytes) -> bytes:
        return hmac.new(key, message, self._hash).digest()

    def first(self) -> bytes:
        """The client-first message (no channel binding)."""
        return ("n,," + self._first_bare).encode("utf-8")

    def final(self, server_first: bytes) -> bytes:
        """The client-final message, with the proof computed from the password."""
        text = server_first.decode("utf-8", "replace")
        fields = _attributes(text)
        nonce, salt, rounds = fields.get("r"), fields.get("s"), fields.get("i")
        if not nonce or not salt or not rounds or not rounds.isdigit():
            raise SaslError("the server's SCRAM challenge is not valid")
        if not nonce.startswith(self._nonce) or nonce == self._nonce:
            raise SaslError("the server's SCRAM nonce does not extend the client's")
        if int(rounds) < MIN_ITERATIONS:
            raise SaslError("the server asks for %s SCRAM iterations; fewer than %d is "
                            "refused" % (rounds, MIN_ITERATIONS))
        try:
            salt_bytes = base64.b64decode(salt, validate=True)
        except ValueError:
            raise SaslError("the server's SCRAM salt is not base64")
        salted = hashlib.pbkdf2_hmac(self._hash, self._password, salt_bytes, int(rounds))
        client_key = self._hmac(salted, b"Client Key")
        stored_key = hashlib.new(self._hash, client_key).digest()
        without_proof = "c=biws,r=%s" % (nonce,)
        auth_message = ",".join([self._first_bare, text, without_proof]).encode("utf-8")
        signature = self._hmac(stored_key, auth_message)
        proof = bytes(a ^ b for a, b in zip(client_key, signature))
        self._server_signature = self._hmac(self._hmac(salted, b"Server Key"), auth_message)
        return ("%s,p=%s" % (without_proof, base64.b64encode(proof).decode("ascii"))
                ).encode("utf-8")

    def verify(self, server_final: bytes) -> None:
        """Check the server's signature. Raises SaslError when it does not match."""
        fields = _attributes(server_final.decode("utf-8", "replace"))
        if "e" in fields:
            raise SaslError("the server rejected the SCRAM exchange: %s" % (fields["e"],))
        try:
            received = base64.b64decode(fields.get("v", ""), validate=True)
        except ValueError:
            received = b""
        if self._server_signature is None or not hmac.compare_digest(
                received, self._server_signature):
            raise SaslError("the server's SCRAM signature is wrong: it does not know the "
                            "password, so the connection is not trusted")


def msk_iam_token(region: str, credentials: Any, now: Optional[datetime] = None,
                  user_agent: str = "trailgrep") -> Tuple[str, float]:
    """Build an Amazon MSK IAM token. Returns (token, expiry as epoch seconds).

    The token is a presigned `kafka-cluster:Connect` request for
    `https://kafka.<region>.amazonaws.com/`, valid for 15 minutes, base64url-encoded
    without padding. credentials: `Credentials`, or anything with `get()`.
    """
    from trailgrep.aws.credentials import aws_host
    from trailgrep.aws.sigv4 import presign_url, uri_encode
    if hasattr(credentials, "get"):
        credentials = credentials.get()
    now = now or datetime.now(timezone.utc)
    url = "https://%s/?Action=kafka-cluster%%3AConnect" % (aws_host("kafka", region),)
    signed = presign_url("GET", url, credentials, region, "kafka-cluster", MSK_TOKEN_SECONDS,
                         now)
    signed += "&User-Agent=" + uri_encode(user_agent)
    token = base64.urlsafe_b64encode(signed.encode("utf-8")).decode("ascii").rstrip("=")
    return token, now.timestamp() + MSK_TOKEN_SECONDS


class KafkaSecurity(object):
    """How to connect to the brokers.

    tls: wrap the connection in TLS (needed by every managed service).
    cafile: a CA bundle for a private certificate authority; the system store otherwise.
    certfile, keyfile: a client certificate, for mutual TLS.
    verify: check the broker's certificate and host name. Leave it on.
    mechanism: None, `PLAIN`, `SCRAM-SHA-256`, `SCRAM-SHA-512`, `OAUTHBEARER` or
        `AWS_MSK_IAM`.
    username, password: for PLAIN and SCRAM.
    token_provider: for OAUTHBEARER, a callable returning the bearer token.
    region, credentials: for AWS_MSK_IAM; credentials default to the AWS chain.
    """

    MECHANISMS = (None, "PLAIN", "SCRAM-SHA-256", "SCRAM-SHA-512", "OAUTHBEARER",
                  "AWS_MSK_IAM")

    def __init__(self, tls: bool = False, cafile: Optional[str] = None,
                 certfile: Optional[str] = None, keyfile: Optional[str] = None,
                 verify: bool = True, mechanism: Optional[str] = None,
                 username: Optional[str] = None, password: Optional[str] = None,
                 token_provider: Optional[Callable[[], str]] = None,
                 region: Optional[str] = None, credentials: Any = None,
                 clock: Callable[[], float] = time.time):
        mechanism = mechanism.upper().replace("_", "-") if mechanism else None
        if mechanism == "AWS-MSK-IAM":
            mechanism = "AWS_MSK_IAM"
        if mechanism not in self.MECHANISMS:
            raise ValueError("unsupported SASL mechanism %r; choose one of %s" % (
                mechanism, ", ".join(m for m in self.MECHANISMS if m)))
        if mechanism in ("PLAIN", "SCRAM-SHA-256", "SCRAM-SHA-512") and (
                not username or password is None):
            raise ValueError("%s needs a username and a password" % (mechanism,))
        if mechanism == "OAUTHBEARER" and token_provider is None:
            raise ValueError("OAUTHBEARER needs a token_provider")
        if mechanism == "AWS_MSK_IAM" and not region:
            raise ValueError("AWS_MSK_IAM needs the cluster's region")
        if mechanism in ("PLAIN", "OAUTHBEARER", "AWS_MSK_IAM") and not tls:
            raise ValueError("%s sends a secret to the broker and is refused without TLS"
                             % (mechanism,))
        self.tls = tls
        self.cafile = cafile
        self.certfile = certfile
        self.keyfile = keyfile
        self.verify = verify
        self.mechanism = mechanism
        self.username = username
        self._password = password
        self._token_provider = token_provider
        self.region = region
        self._credentials = credentials
        self._clock = clock

    def __repr__(self) -> str:
        return "KafkaSecurity(tls=%r, mechanism=%r, username=%r)" % (
            self.tls, self.mechanism, self.username)

    def __getstate__(self) -> dict:
        raise TypeError("KafkaSecurity holds secrets and cannot be pickled")

    def wire_mechanism(self) -> Optional[str]:
        """The mechanism name sent in the SASL handshake."""
        return "OAUTHBEARER" if self.mechanism == "AWS_MSK_IAM" else self.mechanism

    def bearer_token(self) -> str:
        """The token for OAUTHBEARER: from the provider, or signed for MSK IAM."""
        if self.mechanism == "AWS_MSK_IAM":
            from trailgrep.aws.credentials import as_source
            if self._credentials is None or not hasattr(self._credentials, "get"):
                self._credentials = as_source(self._credentials)
            now = datetime.fromtimestamp(self._clock(), timezone.utc)
            return msk_iam_token(self.region or "", self._credentials, now)[0]
        return self._token_provider()  # type: ignore[misc]

    def scram(self) -> ScramClient:
        return ScramClient(self.mechanism or "", self.username or "", self._password or "")

    def plain(self) -> bytes:
        return plain_message(self.username or "", self._password or "")


__all__ = ["KafkaSecurity", "MSK_TOKEN_SECONDS", "SaslError", "ScramClient",
           "msk_iam_token", "oauthbearer_message", "plain_message"]
