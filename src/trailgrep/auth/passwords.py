"""Password hashing with PBKDF2-HMAC-SHA256.

Stored form: `pbkdf2_sha256$v1$<iterations>$<salt>$<hash>` (salt and hash are base64).
The version and the iteration count travel with every hash, so the parameters can be
raised later: old hashes keep verifying, and `needs_rehash` says when to replace one
after a successful sign-in.
"""

import base64
import hashlib
import hmac
import os
import threading
import unicodedata
from typing import Any, Dict, Mapping, Optional, Tuple

from .config import MIN_PASSWORD_ITERATIONS

ALGORITHM = "pbkdf2_sha256"
VERSION = "v1"
DEFAULT_ITERATIONS = MIN_PASSWORD_ITERATIONS
SALT_BYTES = 16
HASH_BYTES = 32
MAX_PASSWORD_CHARS = 1024
MAX_STORED_ITERATIONS = 10000000

_dummy = {}  # type: Dict[int, str]
_dummy_lock = threading.Lock()


def _prepare(password: str) -> bytes:
    return unicodedata.normalize("NFKC", password).encode("utf-8")


def _b64(data: bytes) -> str:
    return base64.b64encode(data).decode("ascii")


def hash_password(password: str, iterations: int = DEFAULT_ITERATIONS,
                  salt: Optional[bytes] = None) -> str:
    """Hash a password with a fresh random salt.

    iterations below 600,000 are only for tests; production code leaves the default or
    takes the value from the validated `auth` setting.
    """
    if not isinstance(password, str) or not password:
        raise ValueError("password must be a non-empty string")
    if len(password) > MAX_PASSWORD_CHARS:
        raise ValueError("password is longer than %d characters" % MAX_PASSWORD_CHARS)
    if isinstance(iterations, bool) or not isinstance(iterations, int) or iterations < 1:
        raise ValueError("iterations must be a positive integer")
    salt = os.urandom(SALT_BYTES) if salt is None else salt
    digest = hashlib.pbkdf2_hmac("sha256", _prepare(password), salt, iterations, HASH_BYTES)
    return "$".join((ALGORITHM, VERSION, str(iterations), _b64(salt), _b64(digest)))


def _parse(encoded: object):
    if not isinstance(encoded, str):
        return None
    parts = encoded.split("$")
    if len(parts) != 5 or parts[0] != ALGORITHM or parts[1] != VERSION:
        return None
    try:
        iterations = int(parts[2])
        salt = base64.b64decode(parts[3].encode("ascii"), validate=True)
        digest = base64.b64decode(parts[4].encode("ascii"), validate=True)
    except (ValueError, UnicodeEncodeError):
        return None
    if not 1 <= iterations <= MAX_STORED_ITERATIONS or not salt or len(digest) != HASH_BYTES:
        return None
    return iterations, salt, digest


def verify_password(password: object, encoded: object) -> bool:
    """True when the password matches the stored hash. Compares in constant time.

    A malformed or unknown hash format never verifies.
    """
    parsed = _parse(encoded)
    if parsed is None or not isinstance(password, str) or not password \
            or len(password) > MAX_PASSWORD_CHARS:
        return False
    iterations, salt, digest = parsed
    candidate = hashlib.pbkdf2_hmac("sha256", _prepare(password), salt, iterations, HASH_BYTES)
    return hmac.compare_digest(candidate, digest)


def needs_rehash(encoded: object, iterations: int = DEFAULT_ITERATIONS) -> bool:
    """True when a hash was made with an older format or fewer rounds than wanted now."""
    parsed = _parse(encoded)
    return parsed is None or parsed[0] < iterations


def burn(password: object, iterations: int = DEFAULT_ITERATIONS) -> None:
    """Spend the time one verification takes.

    Called when the user does not exist or has no password, so that a wrong user name
    and a wrong password take equally long.
    """
    with _dummy_lock:
        stored = _dummy.get(iterations)
        if stored is None:
            stored = hash_password("not-a-real-password", iterations)
            _dummy[iterations] = stored
    verify_password(password if isinstance(password, str) and password else "x", stored)


_PADDING = "0123456789!@#$%^&*()_+-=.,;:?~ "


def _is_common(password: str) -> bool:
    """True when the password, lower-cased and with digits and punctuation taken off
    either end, is on the built-in list of common passwords."""
    from .common_passwords import COMMON
    folded = unicodedata.normalize("NFKC", password).casefold()
    if folded in COMMON:
        return True
    core = folded.strip(_PADDING)
    return bool(core) and core != folded and core in COMMON


def _name_parts(username: Optional[str]) -> Tuple[str, ...]:
    """The user name and, for an email address, the part before the @."""
    if not isinstance(username, str) or not username.strip():
        return ()
    folded = username.strip().casefold()
    parts = [folded]
    local = folded.split("@")[0]
    if local and local != folded:
        parts.append(local)
    return tuple(parts)


def password_problem(password: object, username: Optional[str] = None,
                     min_length: int = 12, reject_common: bool = True,
                     reject_username: bool = True) -> Optional[str]:
    """Why a new password is not acceptable, or None when it is. The answer says what to
    change.

    The policy is length, not composition: no rule asks for digits, capitals or symbols.
    A password is refused when it is shorter than `min_length`, when it is (or contains)
    the user name, or when it is on the built-in list of common passwords.
    """
    if not isinstance(password, str):
        return "password must be text"
    if len(password) < min_length:
        return ("password must be at least %d characters long; this one has %d. Several "
                "unrelated words make a long password that is easy to remember"
                % (min_length, len(password)))
    if len(password) > MAX_PASSWORD_CHARS:
        return "password must be at most %d characters long" % MAX_PASSWORD_CHARS
    if len(set(password)) < 4:
        return "password must use at least four different characters"
    folded = password.casefold()
    parts = _name_parts(username)
    if folded in parts:
        return "password must not be the user name; choose something unrelated to it"
    if reject_username:
        for part in parts:
            if len(part) >= 4 and part in folded:
                return ("password must not contain the user name (%s); choose something "
                        "unrelated to it" % part)
    if reject_common and _is_common(password):
        return ("this password is on the list of commonly used passwords, which are the "
                "first ones an attacker tries; choose one that is not a well-known word, "
                "name or keyboard pattern")
    return None


def password_policy(settings: Mapping[str, Any]) -> Dict[str, Any]:
    """The password rules in force, for a page that asks for a new password."""
    return {"min_length": int(settings["password_min_length"]),
            "max_length": MAX_PASSWORD_CHARS,
            "reject_common": bool(settings.get("password_reject_common", True)),
            "reject_username": bool(settings.get("password_reject_username", True)),
            "composition_rules": False}


def check_password(password: object, username: Optional[str],
                   settings: Mapping[str, Any]) -> Optional[str]:
    """`password_problem` with the rules taken from the `auth` settings."""
    return password_problem(password, username, int(settings["password_min_length"]),
                            bool(settings.get("password_reject_common", True)),
                            bool(settings.get("password_reject_username", True)))
