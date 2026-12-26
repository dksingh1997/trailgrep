"""Access tokens for a Google service account, using only the standard library.

Google's data APIs take a short-lived OAuth access token. A service account gets one by
signing a small JSON Web Token with its private key (RS256) and posting it to the token
endpoint:

    POST https://oauth2.googleapis.com/token
    grant_type=urn:ietf:params:oauth:grant-type:jwt-bearer&assertion=<signed JWT>

`ServiceAccountTokens` does that. It is a token provider: a callable that returns a
ready access token and renews it shortly before it expires. With `subject` it asks for
a token that acts as that user (domain-wide delegation), which the Workspace Reports
API and the Alert Center need.

RS256 is RSASSA-PKCS1-v1_5 with SHA-256. The key file holds the private key as PKCS#8
PEM; the few DER structures involved are read here by hand, and the signature is one
modular exponentiation (done with the CRT parts of the key, then checked with the
public exponent before it is used).

BETA: written from Google's public documentation ("Using OAuth 2.0 for Server to Server
Applications") and tested against a fake token endpoint with a locally generated key.
It has not been run against Google.
"""

from __future__ import annotations

import base64
import hashlib
import json
import time
from typing import Any, Callable, Dict, List, Optional, Sequence, Tuple
from urllib.parse import urlencode

from .errors import AuthError, ConfigError, HttpError, RateLimited
from .transport import Request, Response

TOKEN_URL = "https://oauth2.googleapis.com/token"
GRANT_TYPE = "urn:ietf:params:oauth:grant-type:jwt-bearer"
ASSERTION_SECONDS = 3600          # Google refuses a longer-lived assertion
RENEW_MARGIN_SECONDS = 120.0
# DigestInfo of SHA-256 (RFC 8017, section 9.2, note 1).
_SHA256_PREFIX = bytes.fromhex("3031300d060960864801650304020105000420")
_RSA_OID = bytes.fromhex("2a864886f70d010101")
_KEY_HELP = ("Paste the whole JSON key file of the service account (Google Cloud console: "
             "IAM & Admin > Service accounts > Keys > Add key > JSON). It starts with "
             "{\"type\": \"service_account\"")


class KeyError_(ConfigError):
    """The service-account key cannot be used. The message never holds key material."""


# -- DER, as much as a private key needs -------------------------------------------------


def _read_tlv(data: bytes, offset: int) -> Tuple[int, bytes, int]:
    """One DER element at `offset`: `(tag, content, offset after it)`."""
    if offset + 2 > len(data):
        raise ValueError("truncated")
    tag = data[offset]
    length = data[offset + 1]
    offset += 2
    if length & 0x80:
        count = length & 0x7F
        if count == 0 or count > 4 or offset + count > len(data):
            raise ValueError("bad length")
        length = int.from_bytes(data[offset:offset + count], "big")
        offset += count
    if offset + length > len(data):
        raise ValueError("truncated")
    return tag, data[offset:offset + length], offset + length


def _items(content: bytes) -> List[Tuple[int, bytes]]:
    """The elements inside a DER sequence, as `(tag, content)`."""
    items = []
    offset = 0
    while offset < len(content):
        tag, item, offset = _read_tlv(content, offset)
        items.append((tag, item))
    return items


def _sequence(data: bytes) -> List[Tuple[int, bytes]]:
    tag, content, _end = _read_tlv(data, 0)
    if tag != 0x30:
        raise ValueError("not a sequence")
    return _items(content)


class RsaKey(object):
    """An RSA private key: the numbers a PKCS#1 signature needs."""

    __slots__ = ("n", "e", "d", "p", "q", "dp", "dq", "qinv", "size")

    def __init__(self, numbers: Sequence[int]):
        self.n, self.e, self.d, self.p, self.q, self.dp, self.dq, self.qinv = numbers
        self.size = (self.n.bit_length() + 7) // 8

    def sign_sha256(self, message: bytes) -> bytes:
        """The RSASSA-PKCS1-v1_5 signature of `message` with SHA-256."""
        digest = _SHA256_PREFIX + hashlib.sha256(message).digest()
        padding = self.size - len(digest) - 3
        if padding < 8:
            raise KeyError_("the service-account key is too short to sign with SHA-256")
        encoded = int.from_bytes(b"\x00\x01" + b"\xff" * padding + b"\x00" + digest, "big")
        # Chinese remainder theorem: two half-size exponentiations instead of one.
        first = pow(encoded % self.p, self.dp, self.p)
        second = pow(encoded % self.q, self.dq, self.q)
        signature = second + self.q * (((first - second) * self.qinv) % self.p)
        if pow(signature, self.e, self.n) != encoded:  # a damaged key, never sent out
            signature = pow(encoded, self.d, self.n)
            if pow(signature, self.e, self.n) != encoded:
                raise KeyError_("the service-account key is damaged: a signature made "
                                "with it does not verify. Create a new key.")
        return signature.to_bytes(self.size, "big")


def parse_private_key(pem: Any) -> RsaKey:
    """Read a PEM private key (`BEGIN PRIVATE KEY`, or the older `BEGIN RSA PRIVATE
    KEY`). Raises `KeyError_` in words that say what to paste instead."""
    if not isinstance(pem, str) or "PRIVATE KEY-----" not in pem:
        raise KeyError_("the `private_key` of the service-account key is not a PEM private "
                        "key. " + _KEY_HELP)
    lines = [line.strip() for line in pem.strip().splitlines() if line.strip()]
    pkcs1 = "RSA PRIVATE KEY" in lines[0]
    try:
        der = base64.b64decode("".join(line for line in lines if not line.startswith("-----")),
                               validate=True)
        if not pkcs1:
            outer = _sequence(der)
            # PrivateKeyInfo: version, algorithm, the key as an octet string.
            if _items(outer[1][1])[0][1] != _RSA_OID:
                raise KeyError_("the service-account key is not an RSA key. Create a JSON "
                                "key for the service account in the Google Cloud console.")
            der = outer[2][1]
        parts = _sequence(der)
        numbers = [int.from_bytes(content, "big") for tag, content in parts[1:9]]
        if len(numbers) != 8 or any(tag != 0x02 for tag, _content in parts[:9]):
            raise ValueError("not an RSA private key")
    except KeyError_:
        raise
    except (ValueError, IndexError):
        raise KeyError_("the `private_key` of the service-account key could not be read: "
                        "it is cut off or was changed. " + _KEY_HELP)
    return RsaKey(numbers)


def read_key_file(value: Any) -> Dict[str, Any]:
    """The service-account key file as a dict, from its JSON text or a parsed object.
    Raises `KeyError_` that says what is wrong with what was pasted."""
    key = value
    if isinstance(value, str):
        try:
            key = json.loads(value)
        except ValueError:
            raise KeyError_("service_account_json is not JSON. " + _KEY_HELP)
    if not isinstance(key, dict):
        raise KeyError_("service_account_json is not a JSON object. " + _KEY_HELP)
    if key.get("type") != "service_account":
        kind = key.get("type") or ("an OAuth client file" if "installed" in key or "web" in key
                                   else "something else")
        raise KeyError_("service_account_json is %s, not a service-account key. %s"
                        % (kind, _KEY_HELP))
    for name in ("client_email", "private_key"):
        if not isinstance(key.get(name), str) or not key[name]:
            raise KeyError_("service_account_json has no `%s`. %s" % (name, _KEY_HELP))
    return key


# -- the token provider ------------------------------------------------------------------


def _b64url(data: bytes) -> str:
    return base64.urlsafe_b64encode(data).rstrip(b"=").decode("ascii")


def explain_refusal(text: str, subject: Optional[str], scopes: Sequence[str]) -> str:
    """What a refusal of the token endpoint means, in words that say what to change."""
    lowered = text.lower()
    if "short-lived token" in lowered or "reasonable timeframe" in lowered \
            or "iat and exp" in lowered:
        return ("clock skew: Google refused the signed request because the time on the "
                "Trailgrep server is too far from Google's. Correct the server's clock (run "
                "NTP), then test again")
    if "invalid email or user id" in lowered or "account not found" in lowered:
        return ("Google does not know the administrator %s. Enter the primary email "
                "address of an existing Workspace administrator" % (subject or "(none)",))
    if "unauthorized_client" in lowered or "not authorized for any of the scopes" in lowered:
        return ("domain-wide delegation is missing: in the Workspace Admin console open "
                "Security > Access and data control > API controls > Domain-wide "
                "delegation and authorise the service account's client ID for the scope "
                "%s. A change can take a few minutes to apply" % (" ".join(scopes),))
    if "invalid jwt signature" in lowered or "invalid_client" in lowered \
            or "account has been deleted" in lowered or "disabled" in lowered:
        return ("Google rejected the key: it was deleted or disabled, or the service "
                "account was. Create a new JSON key for the service account and paste it")
    if "access_denied" in lowered:
        return ("Google refused the administrator: the account may be suspended or may "
                "not sign in. Use another Workspace administrator")
    return "Google refused the service account: %s" % (text[:300],)


class ServiceAccountTokens(object):
    """A token provider for one service account and one set of scopes.

    key: the JSON key file (text or parsed). scopes: the OAuth scopes to ask for.
    subject: the user to act as (domain-wide delegation), or None.
    send: `Request -> Response` that raises `HttpError` for an error status; a
        collector passes its own `send`, so retries and rate limits are handled once.
    clock: `time.time` replacement.
    """

    def __init__(self, key: Any, scopes: Sequence[str], subject: Optional[str] = None,
                 send: Optional[Callable[[Request], Response]] = None,
                 clock: Optional[Callable[[], float]] = None, timeout: float = 30.0):
        self.key = read_key_file(key)
        self.rsa = parse_private_key(self.key["private_key"])
        self.scopes = [str(scope) for scope in scopes]
        self.subject = str(subject).strip() if subject else None
        self.token_url = str(self.key.get("token_uri") or TOKEN_URL)
        if not self.token_url.lower().startswith("https://"):
            raise KeyError_("the `token_uri` of the service-account key must be an https "
                            "URL. " + _KEY_HELP)
        self._send = send
        self.clock = clock or time.time
        self.timeout = timeout
        self._token: Optional[str] = None
        self._expires = 0.0

    @property
    def client_email(self) -> str:
        return str(self.key["client_email"])

    def secret_values(self) -> List[str]:
        """What must never appear in an error text: the key and the current token."""
        values = [str(self.key["private_key"])]
        if self._token:
            values.append(self._token)
        return values

    def assertion(self, now: Optional[float] = None) -> str:
        """The signed JWT that is exchanged for an access token."""
        issued = int(self.clock() if now is None else now)
        header = {"alg": "RS256", "typ": "JWT"}
        if self.key.get("private_key_id"):
            header["kid"] = str(self.key["private_key_id"])
        claims: Dict[str, Any] = {"iss": self.client_email, "scope": " ".join(self.scopes),
                                  "aud": self.token_url, "iat": issued,
                                  "exp": issued + ASSERTION_SECONDS}
        if self.subject:
            claims["sub"] = self.subject
        signed = "%s.%s" % (
            _b64url(json.dumps(header, separators=(",", ":")).encode("utf-8")),
            _b64url(json.dumps(claims, separators=(",", ":")).encode("utf-8")))
        return "%s.%s" % (signed, _b64url(self.rsa.sign_sha256(signed.encode("ascii"))))

    def forget(self) -> None:
        self._expires = 0.0

    def __call__(self) -> str:
        """A valid access token, from memory while it has more than two minutes left."""
        now = self.clock()
        if self._token and now < self._expires:
            return self._token
        if self._send is None:
            raise AuthError(401, "the Google token provider has no transport")
        body = urlencode({"grant_type": GRANT_TYPE,
                          "assertion": self.assertion(now)}).encode("ascii")
        request = Request("POST", self.token_url,
                          {"Content-Type": "application/x-www-form-urlencoded",
                           "Accept": "application/json"}, body, timeout=self.timeout)
        try:
            response = self._send(request)
        except RateLimited:
            raise
        except HttpError as err:
            if 400 <= err.status < 500:
                text = str(err).split(": ", 1)[-1]
                raise AuthError(401 if err.status == 400 else err.status,
                                explain_refusal(text, self.subject, self.scopes))
            raise
        try:
            answer = response.json()
        except ValueError:
            answer = None
        token = answer.get("access_token") if isinstance(answer, dict) else None
        if not isinstance(token, str) or not token:
            raise AuthError(401, "Google's token endpoint answered without an access token")
        try:
            lifetime = float(answer.get("expires_in") or 3600.0)
        except (TypeError, ValueError):
            lifetime = 3600.0
        self._token = token
        self._expires = now + max(0.0, lifetime - min(RENEW_MARGIN_SECONDS, lifetime / 4.0))
        return token


__all__ = ["GRANT_TYPE", "KeyError_", "RsaKey", "ServiceAccountTokens", "TOKEN_URL",
           "explain_refusal", "parse_private_key", "read_key_file"]
