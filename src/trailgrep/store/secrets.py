"""Secret values: encryption at rest, references, and the redacted marker.

A secret field holds one of three things in the database:

- `env:NAME`: a reference to an environment variable, read when the secret is used.
- `file:/abs/path`: a reference to a file, read when the secret is used.
- `enc:v1:<key id>:<base64url>`: an inline secret, encrypted with a key derived from
  TRAILGREP_SECRET_KEY.

The cipher is built from the standard library only, because the project allows no other
dependency. It is an encrypt-then-MAC construction:

    master    = PBKDF2-HMAC-SHA256(TRAILGREP_SECRET_KEY, "trailgrep/secret/v1", 200,000 rounds)
    enc_key   = HMAC-SHA256(master, "enc")        mac_key = HMAC-SHA256(master, "mac")
    keystream = HMAC-SHA256(enc_key, nonce || counter) for counter = 0, 1, 2, ...
    cipher    = plaintext XOR keystream
    tag       = HMAC-SHA256(mac_key, "v1" || len(aad) || aad || nonce || cipher)

with a fresh random 16-byte nonce per value and a constant-time tag check before any
decryption. `aad` binds a value to its record and field, so a ciphertext copied to
another record or field fails authentication. This is a sound textbook design, but it is
not a reviewed AEAD such as AES-GCM. In production prefer secret references, which keep
the secret out of the database altogether.
"""

import base64
import fnmatch
import hashlib
import hmac
import json
import os
import threading
from typing import Any, Dict, Iterable, List, Mapping, Optional, Sequence, Tuple

from .errors import SecretError, SecretKeyMissingError

REDACTED = "********"
ENC_PREFIX = "enc:v1:"
ENV_PREFIX = "env:"
FILE_PREFIX = "file:"

KDF_ROUNDS = 200000
KDF_SALT = b"trailgrep/secret/v1"
NONCE_BYTES = 16
TAG_BYTES = 32
MAX_SECRET_FILE_BYTES = 64 * 1024

# Environment variables that may never be read through an `env:` reference, whatever the
# allow-list says: they are the keys to everything else.
ENV_NEVER = ("TRAILGREP_SECRET_KEY", "TRAILGREP_SECRET_KEY_OLD", "TRAILGREP_ADMIN_API_KEY")
DEFAULT_ENV_ALLOW = ("TRAILGREP_SECRET_*",)
DEFAULT_FILE_DIRS = ("/run/secrets", "/var/run/secrets")

_master_cache = {}  # type: Dict[bytes, bytes]
_master_lock = threading.Lock()


def _b64e(data: bytes) -> str:
    return base64.urlsafe_b64encode(data).rstrip(b"=").decode("ascii")


def _b64d(text: str) -> bytes:
    try:
        return base64.urlsafe_b64decode(text.encode("ascii") + b"=" * (-len(text) % 4))
    except (ValueError, UnicodeEncodeError):
        raise SecretError("stored secret is not valid base64")


def _master(key: bytes) -> bytes:
    """Stretch the configured key once per process; the result is cached."""
    with _master_lock:
        cached = _master_cache.get(key)
        if cached is None:
            cached = hashlib.pbkdf2_hmac("sha256", key, KDF_SALT, KDF_ROUNDS)
            _master_cache[key] = cached
        return cached


def _xor(data: bytes, stream: bytes) -> bytes:
    if not data:
        return b""
    size = len(data)
    return (int.from_bytes(data, "big") ^ int.from_bytes(stream[:size], "big")).to_bytes(
        size, "big")


class _Key:
    """One derived key pair and its public identifier."""

    def __init__(self, raw: bytes):
        master = _master(raw)
        self.enc = hmac.new(master, b"enc", hashlib.sha256).digest()
        self.mac = hmac.new(master, b"mac", hashlib.sha256).digest()
        self.key_id = hmac.new(master, b"key-id", hashlib.sha256).hexdigest()[:8]

    def keystream(self, nonce: bytes, size: int) -> bytes:
        blocks = []
        for counter in range((size + 31) // 32):
            blocks.append(hmac.new(self.enc, nonce + counter.to_bytes(8, "big"),
                                   hashlib.sha256).digest())
        return b"".join(blocks)

    def tag(self, aad: bytes, nonce: bytes, cipher: bytes) -> bytes:
        message = b"v1" + len(aad).to_bytes(8, "big") + aad + nonce + cipher
        return hmac.new(self.mac, message, hashlib.sha256).digest()


MIN_KEY_BYTES = 16


def _key_bytes(key: Any) -> bytes:
    raw = key.encode("utf-8") if isinstance(key, str) else bytes(key)
    if len(raw) < MIN_KEY_BYTES:
        raise SecretError("TRAILGREP_SECRET_KEY must be at least 16 characters long")
    return raw


def old_keys(text: Any) -> List[str]:
    """The earlier keys that `TRAILGREP_SECRET_KEY_OLD` may stand for.

    The current key is used exactly as it is given, so a key that holds a comma, or
    white space at an end, is a key the server ran with and stored secrets under. Moved
    to the old variable it must still be that key. The value is therefore read every
    way it can be meant, and each reading is tried: as a list (the pieces between
    commas, without their outer white space, then as they stand), and as one key (the
    whole value as it stands, then without its outer white space). A reading shorter
    than 16 characters was never a key, since the server does not run with one, and is
    left out; when nothing is left of a value that is not blank, that is an error which
    names the variable. The same reading is given once."""
    if not isinstance(text, str) or not text.strip():
        return []
    pieces = text.split(",")
    readings = [piece.strip() for piece in pieces] + pieces + [text, text.strip()]
    found = []  # type: List[str]
    for reading in readings:
        if len(reading.encode("utf-8")) >= MIN_KEY_BYTES and reading not in found:
            found.append(reading)
    if not found:
        raise SecretError("TRAILGREP_SECRET_KEY_OLD holds no key of at least 16 characters; "
                          "it takes the earlier key, or several separated by commas")
    return found


class SecretBox:
    """Encrypts and decrypts inline secrets.

    key: the value of TRAILGREP_SECRET_KEY. old_keys: earlier keys that may still decrypt
    stored values (TRAILGREP_SECRET_KEY_OLD, read by `old_keys`), so a key can be rotated
    with `Store.rotate_secrets()`. Keys are derived lazily, on first use.
    """

    def __init__(self, key: Any = None, old_keys: Sequence[Any] = ()):
        self._raw = _key_bytes(key) if key else None
        self._old_raw = [_key_bytes(item) for item in old_keys if item]
        self._primary = None  # type: Optional[_Key]
        self._by_id = None  # type: Optional[Dict[str, _Key]]

    @classmethod
    def from_env(cls, env: Optional[Mapping[str, str]] = None) -> "SecretBox":
        env = os.environ if env is None else env
        return cls(env.get("TRAILGREP_SECRET_KEY") or None,
                   old_keys(env.get("TRAILGREP_SECRET_KEY_OLD")))

    @property
    def configured(self) -> bool:
        return self._raw is not None

    def _keys(self) -> Dict[str, _Key]:
        if self._by_id is None:
            by_id = {}
            if self._raw is not None:
                self._primary = _Key(self._raw)
                by_id[self._primary.key_id] = self._primary
            for raw in self._old_raw:
                old = _Key(raw)
                by_id.setdefault(old.key_id, old)
            self._by_id = by_id
        return self._by_id

    @property
    def key_id(self) -> Optional[str]:
        self._keys()
        return self._primary.key_id if self._primary else None

    def encrypt(self, plaintext: str, aad: str = "") -> str:
        """Return `enc:v1:<key id>:<base64url(nonce || cipher || tag)>`."""
        self._keys()
        if self._primary is None:
            raise SecretKeyMissingError(
                "an inline secret needs TRAILGREP_SECRET_KEY to be set; "
                "set it, or store a reference instead (env:NAME or file:/path)")
        data = plaintext.encode("utf-8")
        nonce = os.urandom(NONCE_BYTES)
        cipher = _xor(data, self._primary.keystream(nonce, len(data)))
        tag = self._primary.tag(aad.encode("utf-8"), nonce, cipher)
        return "%s%s:%s" % (ENC_PREFIX, self._primary.key_id, _b64e(nonce + cipher + tag))

    def decrypt(self, token: str, aad: str = "") -> str:
        """Check the tag in constant time, then decrypt. Raises SecretError on any fault."""
        if not isinstance(token, str) or not token.startswith(ENC_PREFIX):
            raise SecretError("value is not an encrypted secret")
        key_id, _, payload = token[len(ENC_PREFIX):].partition(":")
        key = self._keys().get(key_id)
        if key is None:
            if not self._keys():
                raise SecretKeyMissingError(
                    "TRAILGREP_SECRET_KEY is not set, so stored secrets cannot be read")
            raise SecretError(
                "secret was encrypted with a different key (key id %s); "
                "set TRAILGREP_SECRET_KEY_OLD to the earlier key" % key_id)
        blob = _b64d(payload)
        if len(blob) < NONCE_BYTES + TAG_BYTES:
            raise SecretError("stored secret is truncated")
        nonce = blob[:NONCE_BYTES]
        cipher = blob[NONCE_BYTES:-TAG_BYTES]
        tag = blob[-TAG_BYTES:]
        if not hmac.compare_digest(tag, key.tag(aad.encode("utf-8"), nonce, cipher)):
            raise SecretError("stored secret failed its integrity check")
        try:
            return _xor(cipher, key.keystream(nonce, len(cipher))).decode("utf-8")
        except UnicodeDecodeError:
            raise SecretError("stored secret is not valid text")

    def is_current(self, token: str) -> bool:
        """True when the token was encrypted with the primary key."""
        return token.startswith("%s%s:" % (ENC_PREFIX, self.key_id))

    def old_key_ids(self) -> List[str]:
        """The ids of the earlier keys this box can still decrypt with."""
        current = self.key_id
        return [key_id for key_id in self._keys() if key_id != current]

    @staticmethod
    def key_id_of(token: Any) -> Optional[str]:
        """The id of the key an encrypted value is under; None for anything else. A key
        id is a fingerprint of the key, not the key and not a way to it."""
        if not isinstance(token, str) or not token.startswith(ENC_PREFIX):
            return None
        return token[len(ENC_PREFIX):].partition(":")[0] or None


class SecretPolicy:
    """Which environment variables and files a secret reference may name.

    Without limits, anyone allowed to edit a sink could point a header at `env:` or
    `file:` values they should never see and have them posted to a server they control.
    So references are limited to an allow-list: variable names matching `env_allow`
    globs (default `TRAILGREP_SECRET_*`) and files inside `file_dirs` (default
    `/run/secrets` and `/var/run/secrets`). The server's own keys are never readable.
    """

    def __init__(self, env_allow: Optional[Iterable[str]] = None,
                 file_dirs: Optional[Iterable[str]] = None):
        self.env_allow = tuple(env_allow) if env_allow is not None else DEFAULT_ENV_ALLOW
        dirs = tuple(file_dirs) if file_dirs is not None else DEFAULT_FILE_DIRS
        self.file_dirs = tuple(os.path.realpath(item) for item in dirs if item)

    @classmethod
    def from_env(cls, env: Optional[Mapping[str, str]] = None) -> "SecretPolicy":
        env = os.environ if env is None else env
        allow = env.get("TRAILGREP_SECRET_ENV_ALLOW")
        dirs = env.get("TRAILGREP_SECRET_FILE_DIRS")
        return cls(
            [part.strip() for part in allow.split(",") if part.strip()] if allow else None,
            [part.strip() for part in dirs.split(os.pathsep) if part.strip()] if dirs else None)

    def check(self, reference: str) -> None:
        """Raise SecretError when the reference is malformed or not allowed."""
        if reference.startswith(ENV_PREFIX):
            name = reference[len(ENV_PREFIX):]
            if not name or not all(ch.isalnum() or ch == "_" for ch in name):
                raise SecretError("secret reference %r is not a valid variable name"
                                  % reference)
            if name in ENV_NEVER:
                raise SecretError("environment variable %s can never be used as a secret "
                                  "reference" % name)
            if not any(fnmatch.fnmatchcase(name, pattern) for pattern in self.env_allow):
                raise SecretError(
                    "environment variable %s is not allowed as a secret reference; allowed "
                    "names: %s (change with TRAILGREP_SECRET_ENV_ALLOW)"
                    % (name, ", ".join(self.env_allow) or "none"))
            return
        if reference.startswith(FILE_PREFIX):
            path = reference[len(FILE_PREFIX):]
            if not os.path.isabs(path):
                raise SecretError("secret file reference must be an absolute path")
            real = os.path.realpath(path)
            for base in self.file_dirs:
                if real == base or real.startswith(base.rstrip(os.sep) + os.sep):
                    return
            raise SecretError(
                "secret file %s is outside the allowed directories: %s (change with "
                "TRAILGREP_SECRET_FILE_DIRS)" % (path, ", ".join(self.file_dirs) or "none"))
        raise SecretError("not a secret reference: use env:NAME or file:/path")

    def resolve(self, reference: str, env: Optional[Mapping[str, str]] = None) -> str:
        """Read the secret a reference points at. Called when the secret is used."""
        self.check(reference)
        if reference.startswith(ENV_PREFIX):
            name = reference[len(ENV_PREFIX):]
            value = (os.environ if env is None else env).get(name)
            if value is None or value == "":
                raise SecretError("environment variable %s is not set" % name)
            return value
        path = reference[len(FILE_PREFIX):]
        try:
            with open(path, "rb") as handle:
                data = handle.read(MAX_SECRET_FILE_BYTES + 1)
        except OSError as err:
            raise SecretError("secret file %s cannot be read: %s" % (path, err.strerror))
        if len(data) > MAX_SECRET_FILE_BYTES:
            raise SecretError("secret file %s is larger than %d bytes"
                              % (path, MAX_SECRET_FILE_BYTES))
        try:
            return data.decode("utf-8").rstrip("\r\n")
        except UnicodeDecodeError:
            raise SecretError("secret file %s is not UTF-8 text" % path)


def is_reference(value: Any) -> bool:
    return isinstance(value, str) and (value.startswith(ENV_PREFIX)
                                       or value.startswith(FILE_PREFIX))


def is_encrypted(value: Any) -> bool:
    return isinstance(value, str) and value.startswith(ENC_PREFIX)


def is_marker(value: Any) -> bool:
    """True for the redacted marker a read call returns, in either accepted form."""
    if value == REDACTED:
        return True
    return isinstance(value, dict) and value.get("has_secret") is True and "redacted" in value


def marker(stored: Any) -> Dict[str, Any]:
    """The value a read call shows in place of a stored secret."""
    shown = {"redacted": REDACTED, "has_secret": True}  # type: Dict[str, Any]
    if is_reference(stored):
        shown["source"] = "env" if stored.startswith(ENV_PREFIX) else "file"
        shown["ref"] = stored
    else:
        shown["source"] = "inline"
    return shown


def encode_plain(value: Any) -> str:
    """Tag a secret value with its type so it round-trips: text, or any other JSON."""
    if isinstance(value, str):
        return "s" + value
    return "j" + json.dumps(value, separators=(",", ":"), sort_keys=True)


def decode_plain(text: str) -> Any:
    if text[:1] == "j":
        return json.loads(text[1:])
    return text[1:]


Path = Tuple[Any, ...]


def path_text(path: Path) -> str:
    return ".".join(str(part) for part in path)


def get_path(body: Any, path: Path, default: Any = None) -> Any:
    node = body
    for part in path:
        if isinstance(node, dict) and part in node:
            node = node[part]
        elif isinstance(node, list) and isinstance(part, int) and 0 <= part < len(node):
            node = node[part]
        else:
            return default
    return node


def set_path(body: Any, path: Path, value: Any) -> None:
    node = body
    for part in path[:-1]:
        node = node[part]
    node[path[-1]] = value


def del_path(body: Any, path: Path) -> None:
    node = body
    for part in path[:-1]:
        if isinstance(node, dict) and part in node:
            node = node[part]
        elif isinstance(node, list) and isinstance(part, int) and 0 <= part < len(node):
            node = node[part]
        else:
            return
    if isinstance(node, dict):
        node.pop(path[-1], None)


def find_paths(body: Any, patterns: Sequence[str], scan_under: Sequence[str],
               key_test: Any) -> List[Path]:
    """Every location in `body` that holds a secret.

    patterns: dotted paths where `*` stands for exactly one key or list index.
    scan_under: dotted prefixes below which any key whose name passes `key_test` is a
    secret (this catches collector credentials whose names we cannot list in advance).
    A matched location is one secret, whatever it contains; the walk does not descend
    into it.
    """
    split = [tuple(pattern.split(".")) for pattern in patterns]
    scans = [tuple(prefix.split(".")) if prefix else () for prefix in scan_under]
    found = []  # type: List[Path]

    def matches(path: Path) -> bool:
        for pattern in split:
            if len(pattern) == len(path) and all(
                    want == "*" or want == str(have) for want, have in zip(pattern, path)):
                return True
        if key_test is not None and path and isinstance(path[-1], str):
            for prefix in scans:
                if len(path) > len(prefix) and all(
                        want == str(have) for want, have in zip(prefix, path)):
                    if key_test(path[-1]):
                        return True
        return False

    def walk(node: Any, path: Path) -> None:
        if path and matches(path):
            if node is not None:
                found.append(path)
            return
        if isinstance(node, dict):
            for key in node:
                walk(node[key], path + (key,))
        elif isinstance(node, list):
            for index, item in enumerate(node):
                walk(item, path + (index,))

    walk(body, ())
    return found
