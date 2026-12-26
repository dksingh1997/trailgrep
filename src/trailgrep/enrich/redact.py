"""The `redact` and `hash` steps: keep secrets and personal data out of the index.

`redact` works in two ways. With a list of fields and no pattern it replaces each
field's whole value. With a pattern (your own regular expression, or the name of a
built-in one) it replaces only the text that matches, in the fields you list or in
every text value of the event.

Three modes:

- `mask` puts a fixed text in place of the value (`[REDACTED]`), optionally keeping the
  last few characters.
- `remove` deletes the field, or the matching text.
- `hmac` puts a keyed HMAC-SHA256 of the value in its place. The same value always
  gives the same token, so you can still count, group and join on it, but the token
  cannot be turned back into the value without the key, and short values cannot be
  guessed by hashing candidates without the key either.
"""

from __future__ import annotations

import hashlib
import hmac
import os
import re
from typing import Any, Callable, Dict, List, Optional, Tuple

from . import fields as opt
from .fields import Event, TransformError, get_path, pop_path, set_path, to_text

Step = Callable[[Event, Dict[str, Any]], Any]
_MISSING = object()
DEFAULT_MASK = "[REDACTED]"
MIN_KEY_BYTES = 16


def luhn_ok(text: str) -> bool:
    """The check digit test payment card numbers pass; it rules out most other numbers."""
    digits = [int(ch) for ch in text if ch.isdigit()]
    if not 13 <= len(digits) <= 19:
        return False
    total = 0
    for index, digit in enumerate(reversed(digits)):
        if index % 2:
            digit *= 2
            if digit > 9:
                digit -= 9
        total += digit
    return total % 10 == 0


_LOCAL_PART = frozenset("abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789._%+-")
_EMAIL_DOMAIN = re.compile(r"[A-Za-z0-9-]+(?:\.[A-Za-z0-9-]+)*\.[A-Za-z]{2,}")
MAX_LOCAL_PART = 256
MAX_DOMAIN = 255


def find_emails(text: str) -> List[Tuple[int, int]]:
    """The `(start, end)` of every email address in a text.

    Written by hand instead of as one regular expression: a pattern that starts with
    `[\\w.]+@` tries every position of a long run of letters and reads to its end each
    time, which takes time that grows with the square of the run. This walks out from
    each `@` and reads every character a bounded number of times.
    """
    spans: List[Tuple[int, int]] = []
    floor = 0
    at = text.find("@")
    while at != -1:
        start = at
        lowest = max(floor, at - MAX_LOCAL_PART)
        while start > lowest and text[start - 1] in _LOCAL_PART:
            start -= 1
        domain = _EMAIL_DOMAIN.match(text, at + 1, at + 1 + MAX_DOMAIN) if start < at else None
        if domain is None:
            at = text.find("@", at + 1)
            continue
        spans.append((start, domain.end()))
        floor = domain.end()
        at = text.find("@", floor)
    return spans


#: name -> (regular expression or a function that finds spans, optional check a match
#: must also pass, texts of which one must be present for the pattern to be tried).
#: When a regular expression has a capture group, group 1 is the secret and the rest of
#: the match is kept. Each pattern is written so that the time it takes grows in step
#: with the length of the text, whatever the text holds.
BUILT_IN: Dict[str, Tuple[Any, Optional[Callable[[str], bool]], Tuple[str, ...]]] = {
    "email": (find_emails, None, ("@",)),
    "ipv4": (r"(?<![\d.])(?:(?:25[0-5]|2[0-4]\d|1?\d?\d)\.){3}(?:25[0-5]|2[0-4]\d|1?\d?\d)"
             r"(?![\d.])", None, (".",)),
    "credit_card": (r"(?<![\d-])\d(?:[ -]?\d){12,18}(?![\d-])", luhn_ok, ()),
    "us_ssn": (r"(?<![\d-])\d{3}-\d{2}-\d{4}(?![\d-])", None, ("-",)),
    "aws_access_key": (r"(?<![A-Z0-9])(?:AKIA|ASIA)[A-Z0-9]{16}(?![A-Z0-9])", None,
                       ("AKIA", "ASIA")),
    # The lookbehind makes a run of token characters start one attempt, not one for
    # every `eyJ` inside it.
    "jwt": (r"(?<![A-Za-z0-9_-])eyJ[A-Za-z0-9_-]{5,}\.eyJ[A-Za-z0-9_-]{5,}\.[A-Za-z0-9_-]{5,}",
            None, ("eyJ",)),
    "bearer_token": (r"(?i:bearer)\s+([A-Za-z0-9._~+/-]{8,}=*)", None, ()),
    "password": (r"(?i:password|passwd|pwd|secret|api[_-]?key|access[_-]?token)"
                 r"\s*[=:]\s*\"?([^\s\"&,;]+)", None, ("=", ":")),
}


def _hmac_key(spec: Dict[str, Any]) -> bytes:
    key = spec.get("key")
    env = spec.get("key_env")
    if key is not None and env is not None:
        raise TransformError("give 'key' or 'key_env', not both")
    if env is not None:
        name = opt.text(spec, "key_env")
        key = os.environ.get(name)
        if not key:
            raise TransformError("'key_env': the environment variable %s is not set" % (name,))
    if not isinstance(key, str) or not key:
        raise TransformError("mode hmac needs a secret: set 'key', or 'key_env' to the name "
                             "of an environment variable that holds it")
    raw = key.encode("utf-8")
    if len(raw) < MIN_KEY_BYTES:
        raise TransformError("the hmac key must be at least %d bytes long" % (MIN_KEY_BYTES,))
    return raw


def _tokenizer(spec: Dict[str, Any], mode: str) -> Callable[[str], str]:
    """Build `token(secret text) -> replacement text` for the chosen mode."""
    if mode == "remove":
        return lambda text: ""
    if mode == "hmac":
        key = _hmac_key(spec)
        length = opt.integer(spec, "length", 64, minimum=16, maximum=64)
        prefix = opt.text(spec, "prefix", "", allow_empty=True)
        # hmac.new copies a prepared state, which is cheaper than starting from the key.
        base = hmac.new(key, digestmod=hashlib.sha256)

        def keyed(text: str) -> str:
            mac = base.copy()
            mac.update(text.encode("utf-8", "surrogatepass"))
            return prefix + mac.hexdigest()[:length]

        return keyed
    mask = opt.text(spec, "mask", DEFAULT_MASK, allow_empty=True)
    keep_last = opt.integer(spec, "keep_last", 0, minimum=0, maximum=64)
    if not keep_last:
        return lambda text: mask

    def partial(text: str) -> str:
        # Never show more than half of a short value.
        shown = min(keep_last, len(text) // 2)
        return mask + text[len(text) - shown:] if shown else mask

    return partial


def _patterns(spec: Dict[str, Any]) -> List[Tuple[Any, Optional[Callable], Tuple[str, ...]]]:
    """`(compiled regular expression or span finder, check, needles)` for each pattern."""
    out: List[Tuple[Any, Optional[Callable], Tuple[str, ...]]] = []
    for name in opt.text_list(spec, "patterns", required=False):
        if name not in BUILT_IN:
            raise TransformError("'patterns': unknown pattern %r (the built-in ones are %s)"
                                 % (name, ", ".join(sorted(BUILT_IN))))
        matcher, check, needles = BUILT_IN[name]
        out.append((re.compile(matcher) if isinstance(matcher, str) else matcher, check, needles))
    custom = spec.get("pattern")
    if custom is not None:
        for source in ([custom] if isinstance(custom, str) else custom
                       if isinstance(custom, (list, tuple)) else [None]):
            out.append((opt.regex({"pattern": source}, "pattern"), None, ()))
    return out


def build_redact(spec: Dict[str, Any], context: Any) -> Step:
    opt.check_options(spec, ("fields", "pattern", "patterns", "mode", "mask", "keep_last",
                             "key", "key_env", "length", "prefix"))
    mode = opt.choice(spec, "mode", ("mask", "remove", "hmac"), "mask")
    for name, modes in (("mask", ("mask",)), ("keep_last", ("mask",)), ("key", ("hmac",)),
                        ("key_env", ("hmac",)), ("length", ("hmac",)), ("prefix", ("hmac",))):
        if name in spec and mode not in modes:
            raise TransformError("%r is only used with mode %s" % (name, modes[0]))
    token = _tokenizer(spec, mode)
    patterns = _patterns(spec)
    everything = spec.get("fields") in (None, "*")
    if everything and not patterns:
        raise TransformError("give 'fields' to redact whole values, or 'pattern' / 'patterns' "
                             "to redact matching text")
    paths = [] if everything else opt.path_list(spec, "fields")

    def whole(value: Any) -> Any:
        """Replace a whole value; lists and objects keep their shape."""
        kind = type(value)
        if kind is dict:
            return {key: whole(child) for key, child in value.items()}
        if kind is list:
            return [whole(child) for child in value]
        text = to_text(value)
        return value if text is None else token(text)

    def scrub_text(text: str) -> str:
        for regex, check, needles in patterns:
            if needles:
                for needle in needles:
                    if needle in text:
                        break
                else:
                    continue  # the pattern cannot match: do not scan for it
            if not hasattr(regex, "sub"):
                spans = regex(text)
                if spans:
                    pieces = []
                    position = 0
                    for start, end in spans:
                        pieces.append(text[position:start])
                        pieces.append(token(text[start:end]))
                        position = end
                    pieces.append(text[position:])
                    text = "".join(pieces)
                continue
            if regex.groups:
                def swap(match: "re.Match[str]", check: Any = check) -> str:
                    secret = match.group(1)
                    if secret is None or (check is not None and not check(secret)):
                        return match.group(0)
                    start = match.start(1) - match.start(0)
                    end = match.end(1) - match.start(0)
                    found = match.group(0)
                    return found[:start] + token(secret) + found[end:]
            else:
                def swap(match: "re.Match[str]", check: Any = check) -> str:
                    found = match.group(0)
                    if check is not None and not check(found):
                        return found
                    return token(found)
            text = regex.sub(swap, text)
        return text

    def scrub(value: Any) -> Any:
        kind = type(value)
        if kind is str:
            return scrub_text(value)
        if kind is dict:
            for key, child in value.items():
                if type(child) in (str, dict, list):
                    value[key] = scrub(child)
            return value
        if kind is list:
            return [scrub(child) for child in value]
        return value

    def step(event: Event, metadata: Dict[str, Any]) -> Event:
        if everything:
            for key, value in event.items():
                if key[:1] != "_" and type(value) in (str, dict, list):
                    event[key] = scrub(value)
            return event
        for parts in paths:
            value = get_path(event, parts, _MISSING)
            if value is _MISSING or value is None:
                continue
            if patterns:
                if type(value) in (str, dict, list):
                    set_path(event, parts, scrub(value))
            elif mode == "remove":
                pop_path(event, parts)
            else:
                set_path(event, parts, whole(value))
        return event

    return step


ALGORITHMS = ("md5", "sha1", "sha256", "sha512")


def build_hash(spec: Dict[str, Any], context: Any) -> Step:
    """`hash`: replace fields by a digest, or write one digest of several fields.

    This is an unkeyed hash. It is right for fingerprints and for shortening long
    values. To hide a value, use `redact` with mode `hmac`: an unkeyed hash of a short
    value (an IP address, a phone number) is found by hashing every candidate.
    """
    opt.check_options(spec, ("fields", "algorithm", "target", "salt"))
    paths = opt.path_list(spec, "fields")
    algorithm = opt.choice(spec, "algorithm", ALGORITHMS, "sha256")
    target = opt.optional_target(spec, "target")
    salt = opt.text(spec, "salt", "", allow_empty=True).encode("utf-8")
    new = getattr(hashlib, algorithm)
    if target is None:
        for parts in paths:
            if parts[0].startswith("_"):
                raise TransformError("%r: names starting with _ are reserved" % (".".join(parts),))

    def digest(text: str) -> str:
        return new(salt + text.encode("utf-8", "surrogatepass")).hexdigest()

    def step(event: Event, metadata: Dict[str, Any]) -> Event:
        if target is not None:
            texts = []
            present = False
            for parts in paths:
                value = get_path(event, parts)
                text = to_text(value)
                if text is None and value is not None:
                    text = repr(value) if type(value) not in (dict, list) else _stable(value)
                present = present or text is not None
                texts.append("" if text is None else text)
            if present:
                set_path(event, target, digest("\x1f".join(texts)))
            return event
        for parts in paths:
            value = get_path(event, parts)
            if type(value) is list:
                set_path(event, parts, [digest(text) if text is not None else item
                                        for item, text in ((item, to_text(item))
                                                           for item in value)])
                continue
            text = to_text(value)
            if text is not None:
                set_path(event, parts, digest(text))
        return event

    return step


def _stable(value: Any) -> str:
    import json
    try:
        return json.dumps(value, separators=(",", ":"), sort_keys=True, default=str)
    except (TypeError, ValueError):
        return str(value)


BUILDERS = {"redact": build_redact, "hash": build_hash}
