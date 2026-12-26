"""Test-only RSA helpers: a tiny key generator, an RS256 signer and JWT builders.

Nothing here is used by the product. The product only verifies signatures; these helpers
exist so the tests can make tokens to verify. The key pairs in `auth_testkey_data.py`
were generated with `generate()` for these tests and protect nothing.
"""

import base64
import hashlib
import hmac
import json
import os
from typing import Any, Dict, Optional, Tuple

DIGEST_INFO = bytes.fromhex("3031300d060960864801650304020105000420")
_SMALL_PRIMES = [3, 5, 7, 11, 13, 17, 19, 23, 29, 31, 37, 41, 43, 47, 53, 59, 61, 67, 71,
                 73, 79, 83, 89, 97, 101, 103, 107, 109, 113]


def _probably_prime(number: int, rounds: int = 24) -> bool:
    if number < 2:
        return False
    for prime in _SMALL_PRIMES:
        if number % prime == 0:
            return number == prime
    odd, twos = number - 1, 0
    while odd % 2 == 0:
        odd //= 2
        twos += 1
    for _ in range(rounds):
        base = 2 + int.from_bytes(os.urandom(16), "big") % (number - 3)
        value = pow(base, odd, number)
        if value in (1, number - 1):
            continue
        for _ in range(twos - 1):
            value = pow(value, 2, number)
            if value == number - 1:
                break
        else:
            return False
    return True


def _prime(bits: int) -> int:
    while True:
        candidate = int.from_bytes(os.urandom(bits // 8), "big")
        candidate |= (1 << (bits - 1)) | (1 << (bits - 2)) | 1
        if _probably_prime(candidate):
            return candidate


def generate(bits: int = 2048, e: int = 65537) -> Tuple[int, int, int]:
    """A fresh RSA key as (n, e, d). Slow in pure Python for 2048 bits (seconds)."""
    while True:
        p, q = _prime(bits // 2), _prime(bits // 2)
        phi = (p - 1) * (q - 1)
        if p != q and phi % e != 0:
            n = p * q
            if n.bit_length() == bits:
                return n, e, pow(e, -1, phi)


def b64url(data: bytes) -> str:
    return base64.urlsafe_b64encode(data).rstrip(b"=").decode("ascii")


def int_b64url(number: int) -> str:
    return b64url(number.to_bytes((number.bit_length() + 7) // 8, "big"))


def jwk(n: int, e: int, kid: Optional[str] = "test-key-1", **extra: Any) -> Dict[str, Any]:
    key = {"kty": "RSA", "n": int_b64url(n), "e": int_b64url(e), "use": "sig", "alg": "RS256"}
    if kid is not None:
        key["kid"] = kid
    key.update(extra)
    return key


def encoded_message(signing_input: bytes, size: int) -> bytes:
    """EMSA-PKCS1-v1_5 for SHA-256: 00 01 FF..FF 00 DigestInfo hash."""
    tail = DIGEST_INFO + hashlib.sha256(signing_input).digest()
    return b"\x00\x01" + b"\xff" * (size - len(tail) - 3) + b"\x00" + tail


def sign_rs256(signing_input: bytes, n: int, d: int) -> bytes:
    size = (n.bit_length() + 7) // 8
    message = int.from_bytes(encoded_message(signing_input, size), "big")
    return pow(message, d, n).to_bytes(size, "big")


def segments(header: Dict[str, Any], claims: Dict[str, Any]) -> str:
    return "%s.%s" % (b64url(json.dumps(header, separators=(",", ":")).encode("utf-8")),
                      b64url(json.dumps(claims, separators=(",", ":")).encode("utf-8")))


def make_rs256(claims: Dict[str, Any], n: int, d: int, kid: Optional[str] = "test-key-1",
               header: Optional[Dict[str, Any]] = None) -> str:
    head = {"alg": "RS256", "typ": "JWT"}
    if kid is not None:
        head["kid"] = kid
    head.update(header or {})
    body = segments(head, claims)
    return "%s.%s" % (body, b64url(sign_rs256(body.encode("ascii"), n, d)))


def make_hs256(claims: Dict[str, Any], secret: bytes,
               header: Optional[Dict[str, Any]] = None) -> str:
    head = {"alg": "HS256", "typ": "JWT"}
    head.update(header or {})
    body = segments(head, claims)
    tag = hmac.new(secret, body.encode("ascii"), hashlib.sha256).digest()
    return "%s.%s" % (body, b64url(tag))
