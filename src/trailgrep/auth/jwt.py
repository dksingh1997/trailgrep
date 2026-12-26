"""ID token (JWT) verification with the standard library only: RS256 and HS256.

What is checked, in this order:

1. Shape: three base64url segments, a JSON object header and a JSON object payload.
2. Algorithm: the header's `alg` must equal the algorithm configured for the
   connection. The key type follows from the configuration, never from the token, so a
   token cannot pick its own verification method. `none` is always refused, and so is
   any token with a `crit` header.
3. Signature. RS256 is RSASSA-PKCS1-v1_5 with SHA-256: compute `sig^e mod n`, build the
   one valid encoded message for this hash (`00 01 FF..FF 00 DigestInfo hash`) and
   compare the two byte strings in constant time. Nothing is parsed out of the
   decrypted block, which rules out the padding-parsing forgeries.
4. Claims: issuer, audience, expiry, issued-at, not-before, nonce, subject.
"""

import base64
import hashlib
import hmac
import json
import re
from typing import Any, Dict, List, Mapping, Optional, Sequence, Tuple

from .errors import TokenError

MAX_TOKEN_CHARS = 16 * 1024
MIN_RSA_BITS = 2048
MAX_RSA_BITS = 8192
MIN_HS256_SECRET_BYTES = 32
MAX_KEYS_TRIED = 8
SHA256_DIGEST_INFO = bytes.fromhex("3031300d060960864801650304020105000420")
_B64URL = re.compile(r"^[A-Za-z0-9_-]*\Z")


def b64url_encode(data: bytes) -> str:
    return base64.urlsafe_b64encode(data).rstrip(b"=").decode("ascii")


def b64url_decode(text: Any) -> bytes:
    """Strict base64url without padding. Raises TokenError on anything else."""
    if not isinstance(text, str) or not _B64URL.match(text) or len(text) % 4 == 1:
        raise TokenError("token is not valid base64url", "malformed")
    return base64.urlsafe_b64decode(text.encode("ascii") + b"=" * (-len(text) % 4))


def _json_object(segment: str, what: str) -> Dict[str, Any]:
    try:
        value = json.loads(b64url_decode(segment).decode("utf-8"))
    except (ValueError, UnicodeDecodeError):
        raise TokenError("token %s is not JSON" % what, "malformed")
    if not isinstance(value, dict):
        raise TokenError("token %s is not a JSON object" % what, "malformed")
    return value


def split_token(token: Any) -> Tuple[Dict[str, Any], Dict[str, Any], bytes, bytes]:
    """(header, claims, signing input, signature). Nothing is trusted yet."""
    if not isinstance(token, str) or not token or len(token) > MAX_TOKEN_CHARS:
        raise TokenError("token is missing or too long", "malformed")
    parts = token.split(".")
    if len(parts) != 3:
        raise TokenError("token must have three parts", "malformed")
    header = _json_object(parts[0], "header")
    claims = _json_object(parts[1], "payload")
    signature = b64url_decode(parts[2])
    return header, claims, ("%s.%s" % (parts[0], parts[1])).encode("ascii"), signature


def rsa_public_numbers(jwk: Mapping[str, Any]) -> Tuple[int, int]:
    """(n, e) from an RSA JWK, refusing keys that are too small or malformed."""
    if jwk.get("kty") != "RSA":
        raise TokenError("signing key is not an RSA key", "bad_key")
    try:
        n = int.from_bytes(b64url_decode(jwk.get("n")), "big")
        e = int.from_bytes(b64url_decode(jwk.get("e")), "big")
    except TokenError:
        raise TokenError("signing key has a malformed modulus or exponent", "bad_key")
    if not MIN_RSA_BITS <= n.bit_length() <= MAX_RSA_BITS:
        raise TokenError("signing key must be %d to %d bits; this one is %d"
                         % (MIN_RSA_BITS, MAX_RSA_BITS, n.bit_length()), "bad_key")
    if e < 3 or e % 2 == 0 or e.bit_length() > 32 or n % 2 == 0:
        raise TokenError("signing key has an unusable exponent or modulus", "bad_key")
    return n, e


def verify_rs256(signing_input: bytes, signature: bytes, n: int, e: int) -> bool:
    """RSASSA-PKCS1-v1_5 with SHA-256 (RFC 8017 section 8.2.2)."""
    size = (n.bit_length() + 7) // 8
    if len(signature) != size:
        return False
    number = int.from_bytes(signature, "big")
    if number >= n:
        return False
    recovered = pow(number, e, n).to_bytes(size, "big")
    digest = hashlib.sha256(signing_input).digest()
    tail = SHA256_DIGEST_INFO + digest
    expected = b"\x00\x01" + b"\xff" * (size - len(tail) - 3) + b"\x00" + tail
    return hmac.compare_digest(recovered, expected)


def verify_hs256(signing_input: bytes, signature: bytes, secret: bytes) -> bool:
    expected = hmac.new(secret, signing_input, hashlib.sha256).digest()
    return hmac.compare_digest(signature, expected)


def usable_rsa_keys(jwks: Sequence[Mapping[str, Any]], kid: Optional[str]) -> List[Mapping[str, Any]]:
    """Keys from a JWKS that may verify an RS256 signature, narrowed by `kid`."""
    usable = []
    for jwk in jwks:
        if not isinstance(jwk, Mapping) or jwk.get("kty") != "RSA":
            continue
        if jwk.get("use") not in (None, "sig") or jwk.get("alg") not in (None, "RS256"):
            continue
        operations = jwk.get("key_ops")
        if isinstance(operations, list) and "verify" not in operations:
            continue
        if kid is not None and jwk.get("kid") != kid:
            continue
        usable.append(jwk)
    return usable


def verify_signature(header: Mapping[str, Any], signing_input: bytes, signature: bytes,
                     alg: str, jwks: Optional[Sequence[Mapping[str, Any]]] = None,
                     secret: Optional[bytes] = None) -> None:
    """Raise TokenError unless the signature is valid under the configured algorithm."""
    token_alg = header.get("alg")
    if not isinstance(token_alg, str) or token_alg.lower() == "none" or not signature:
        raise TokenError("unsigned tokens are not accepted", "alg_none")
    if alg not in ("RS256", "HS256"):
        raise TokenError("connection is configured with an unsupported algorithm", "bad_alg")
    if token_alg != alg:
        raise TokenError("token is signed with %s but this connection expects %s"
                         % (token_alg[:16], alg), "alg_mismatch")
    if "crit" in header:
        raise TokenError("token uses critical header extensions", "crit")
    if alg == "HS256":
        if not secret or len(secret) < MIN_HS256_SECRET_BYTES:
            raise TokenError("HS256 needs a client secret of at least %d bytes"
                             % MIN_HS256_SECRET_BYTES, "bad_key")
        if not verify_hs256(signing_input, signature, secret):
            raise TokenError("token signature is not valid", "bad_signature")
        return
    kid = header.get("kid")
    if kid is not None and not isinstance(kid, str):
        raise TokenError("token has a malformed key id", "malformed")
    candidates = usable_rsa_keys(jwks or [], kid)
    if not candidates:
        raise TokenError("no signing key matches this token", "unknown_key")
    problem = None  # type: Optional[TokenError]
    for jwk in candidates[:MAX_KEYS_TRIED]:
        try:
            n, e = rsa_public_numbers(jwk)
        except TokenError as err:
            problem = err
            continue
        if verify_rs256(signing_input, signature, n, e):
            return
    if problem is not None and len(candidates) == 1:
        raise problem
    raise TokenError("token signature is not valid", "bad_signature")


def _number(claims: Mapping[str, Any], name: str, required: bool) -> Optional[float]:
    value = claims.get(name)
    if value is None:
        if required:
            raise TokenError("token has no %s claim" % name, "missing_" + name)
        return None
    if isinstance(value, bool) or not isinstance(value, (int, float)):
        raise TokenError("token %s claim is not a number" % name, "malformed")
    return float(value)


def validate_claims(claims: Mapping[str, Any], issuer: str, audience: str,
                    nonce: Optional[str], now: float, leeway: float = 60.0) -> None:
    """Raise TokenError unless the claims fit this login."""
    if not isinstance(claims.get("iss"), str) or claims["iss"] != issuer:
        raise TokenError("token was issued by someone else", "bad_issuer")
    aud = claims.get("aud")
    audiences = [aud] if isinstance(aud, str) else aud
    if not isinstance(audiences, list) or not audiences \
            or not all(isinstance(item, str) for item in audiences) or audience not in audiences:
        raise TokenError("token was issued for a different application", "bad_audience")
    azp = claims.get("azp")
    if len(audiences) > 1 and azp is None:
        raise TokenError("token has several audiences but no authorized party", "bad_audience")
    if azp is not None and azp != audience:
        raise TokenError("token was issued to a different client", "bad_audience")
    expires = _number(claims, "exp", True)
    issued = _number(claims, "iat", True)
    not_before = _number(claims, "nbf", False)
    if expires is not None and now >= expires + leeway:
        raise TokenError("token has expired", "expired")
    if issued is not None and issued > now + leeway:
        raise TokenError("token was issued in the future", "bad_iat")
    if not_before is not None and not_before > now + leeway:
        raise TokenError("token is not valid yet", "not_yet_valid")
    if nonce is not None:
        got = claims.get("nonce")
        if not isinstance(got, str) or not hmac.compare_digest(got.encode("utf-8"),
                                                              nonce.encode("utf-8")):
            raise TokenError("token does not belong to this sign-in", "bad_nonce")
    if not isinstance(claims.get("sub"), str) or not claims["sub"] \
            or len(claims["sub"]) > 255:
        raise TokenError("token has no usable subject", "bad_subject")


def verify_id_token(token: Any, issuer: str, audience: str, nonce: Optional[str],
                    now: float, alg: str = "RS256",
                    jwks: Optional[Sequence[Mapping[str, Any]]] = None,
                    secret: Optional[bytes] = None, leeway: float = 60.0,
                    access_token: Optional[str] = None) -> Dict[str, Any]:
    """Verify an ID token and return its claims. Raises TokenError otherwise.

    alg: the algorithm this connection is configured for. jwks: the provider's keys
    (RS256). secret: the client secret as bytes (HS256). access_token: when given and
    the token has an `at_hash` claim, the two must match.
    """
    header, claims, signing_input, signature = split_token(token)
    verify_signature(header, signing_input, signature, alg, jwks, secret)
    validate_claims(claims, issuer, audience, nonce, now, leeway)
    at_hash = claims.get("at_hash")
    if access_token is not None and at_hash is not None:
        half = hashlib.sha256(access_token.encode("ascii", "replace")).digest()[:16]
        if not isinstance(at_hash, str) or not hmac.compare_digest(
                b64url_encode(half).encode("ascii"), at_hash.encode("utf-8")):
            raise TokenError("access token does not match the ID token", "bad_at_hash")
    return claims
