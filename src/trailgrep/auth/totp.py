"""Time-based one-time passwords (RFC 6238 on top of RFC 4226), with `hmac` and `hashlib`.

    secret = new_secret()                          # base32 text, 160 random bits
    uri = otpauth_uri(secret, "ana@example.com")   # what the authenticator app scans
    step = matching_step(secret, "492039", now)    # the time step the code is for, or None

The parameters are the ones every authenticator app understands without being told:
HMAC-SHA1, six digits, a 30-second step. A code is accepted for the current step and one
step either side, which allows for a clock that is up to half a minute off. Whether a
step was already used is the caller's business (`trailgrep.auth.mfa` keeps the last
accepted step, so a code works once).

Nothing here stores, logs or prints a secret.
"""

import base64
import hashlib
import hmac
import secrets
import struct
import urllib.parse
from typing import Optional

DIGITS = 6
PERIOD = 30
WINDOW = 1          # steps accepted either side of the current one
SECRET_BYTES = 20   # 160 bits, the size RFC 4226 recommends
ALGORITHM = "SHA1"
ISSUER = "Trailgrep"


def new_secret() -> str:
    """A fresh shared secret as base32 text without padding."""
    return base64.b32encode(secrets.token_bytes(SECRET_BYTES)).decode("ascii").rstrip("=")


def _key(secret: str) -> bytes:
    """The bytes of a base32 secret. Spaces, lower case and missing padding are fine.
    Raises ValueError for anything that is not base32."""
    if not isinstance(secret, str):
        raise ValueError("a TOTP secret must be base32 text")
    text = "".join(secret.split()).replace("-", "").upper()
    if not text:
        raise ValueError("a TOTP secret must not be empty")
    try:
        return base64.b32decode(text + "=" * (-len(text) % 8))
    except Exception:  # noqa: BLE001 - binascii.Error and friends: one message for all
        raise ValueError("a TOTP secret must be base32 text")


def step_at(now: float, period: int = PERIOD) -> int:
    """The number of the time step that contains `now` (epoch seconds)."""
    return int(now // period)


def code_at(secret: str, step: int, digits: int = DIGITS) -> str:
    """The code of one time step (RFC 4226 section 5.3, dynamic truncation)."""
    digest = hmac.new(_key(secret), struct.pack(">Q", step), hashlib.sha1).digest()
    offset = digest[-1] & 0x0F
    number = struct.unpack(">I", digest[offset:offset + 4])[0] & 0x7FFFFFFF
    return str(number % (10 ** digits)).zfill(digits)


def clean_code(code: object, digits: int = DIGITS) -> Optional[str]:
    """The digits of a typed code (`492 039` is `492039`), or None when it is not one."""
    if not isinstance(code, str):
        return None
    text = "".join(code.split())
    if len(text) != digits or not text.isdigit() or not text.isascii():
        return None
    return text


def matching_step(secret: str, code: object, now: float, window: int = WINDOW,
                  period: int = PERIOD, digits: int = DIGITS) -> Optional[int]:
    """The time step `code` is valid for at `now`, or None.

    Every step in the window is computed and compared in constant time, whichever one
    matches, so the time taken does not say how close a guess was. When a code matches
    more than one step (possible, though rare), the latest is returned.
    """
    typed = clean_code(code, digits)
    current = step_at(now, period)
    found = None  # type: Optional[int]
    for step in range(current - window, current + window + 1):
        if step < 0:
            continue
        expected = code_at(secret, step, digits)
        if hmac.compare_digest(expected.encode("ascii"), (typed or "x" * digits)
                               .encode("ascii")) and typed is not None:
            found = step
    return found


def otpauth_uri(secret: str, account: str, issuer: str = ISSUER) -> str:
    """The `otpauth://` URI an authenticator app reads from a QR code (the "Key URI
    format"). `account` is what the app shows under the issuer: the user name."""
    label = urllib.parse.quote("%s:%s" % (issuer, account), safe="")
    query = urllib.parse.urlencode({"secret": secret, "issuer": issuer,
                                    "algorithm": ALGORITHM, "digits": DIGITS,
                                    "period": PERIOD})
    return "otpauth://totp/%s?%s" % (label, query)


__all__ = ["DIGITS", "PERIOD", "WINDOW", "ALGORITHM", "ISSUER", "new_secret", "step_at",
           "code_at", "clean_code", "matching_step", "otpauth_uri"]
