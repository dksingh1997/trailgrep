"""Guess what kind of entity a pasted value is.

    resolve("198.51.100.7")       # [Candidate("ip", "198.51.100.7", "an IPv4 address")]
    resolve("AKIAIOSFODNN7EXAMPLE")[0].kind       # "access_key"

The answer is a ranked list, best first, because some values are honestly ambiguous: a
dotted name may be a host or a domain. The caller shows the first and offers the rest.
Nothing here reads events; it looks at the shape of the text only.
"""

import ipaddress
import re
from typing import List, NamedTuple, Optional

from .fields import MAX_VALUE_LENGTH

__all__ = ["Candidate", "resolve", "clean"]


class Candidate(NamedTuple):
    kind: str
    value: str
    reason: str


_HASHES = {32: "an MD5 hash", 40: "a SHA-1 hash", 64: "a SHA-256 hash",
           128: "a SHA-512 hash"}
_HEX = re.compile(r"^[0-9A-Fa-f]+$")
#: AWS access key ids: a four-letter prefix that names the key type, then 16 characters.
_AWS_KEY = re.compile(r"^(AKIA|ASIA|AROA|AIDA|AGPA|ANPA|ANVA|AIPA|ABIA|ACCA)[A-Z0-9]{16}$")
_GITHUB_TOKEN = re.compile(r"^(ghp|gho|ghu|ghs|ghr|github_pat)_[A-Za-z0-9_]{20,}$")
_EMAIL = re.compile(r"^[^@\s]+@[^@\s]+\.[^@\s]+$")
_ARN = re.compile(r"^arn:[a-z0-9-]*:(iam|sts):[a-z0-9-]*:\d{0,12}:"
                  r"(user|role|assumed-role|federated-user|root)\b")
_LABEL = r"[A-Za-z0-9_](?:[A-Za-z0-9_-]{0,61}[A-Za-z0-9])?"
_DOTTED = re.compile(r"^(?:%s\.)+[A-Za-z][A-Za-z0-9-]{1,62}\.?$" % _LABEL)
_SINGLE = re.compile(r"^%s$" % _LABEL)
_WINDOWS_USER = re.compile(r"^[^\\/\s]+\\[^\\/\s]+$")
_WRAPPERS = ("\"\"", "''", "<>", "()", "[]", "``")


def clean(text: object) -> str:
    """The pasted text without the wrapping people copy by accident: space, quotes,
    brackets, a trailing comma or full stop, and the `[.]` of a defanged indicator."""
    if not isinstance(text, str):
        return ""
    value = text.strip()
    changed = True
    while changed and len(value) >= 2:
        changed = False
        for pair in _WRAPPERS:
            if value[0] == pair[0] and value[-1] == pair[1]:
                value = value[1:-1].strip()
                changed = True
                break
    value = value.rstrip(",;")
    value = value.replace("[.]", ".").replace("(.)", ".").replace("[:]", ":")
    if value.lower().startswith("hxxp"):
        value = "http" + value[4:]
    return value.strip()


def _ip(value: str) -> Optional[Candidate]:
    text = value
    if text.startswith("[") and "]" in text:           # [2001:db8::1]:443
        text = text[1:text.index("]")]
    elif text.count(":") == 1 and text.count(".") == 3:  # 198.51.100.7:443
        text = text.split(":", 1)[0]
    try:
        parsed = ipaddress.ip_address(text)
    except ValueError:
        return None
    return Candidate("ip", str(parsed), "an IPv%d address" % parsed.version)


def _url_host(value: str) -> Optional[str]:
    match = re.match(r"^[A-Za-z][A-Za-z0-9+.-]*://([^/?#\s]+)", value)
    if not match:
        return None
    host = match.group(1).rsplit("@", 1)[-1]
    if host.startswith("["):
        return host[1:host.index("]")] if "]" in host else None
    return host.split(":", 1)[0]


def resolve(text: object) -> List[Candidate]:
    """Candidates for a pasted value, best first. Empty when the text is empty or too long
    to be an entity."""
    value = clean(text)
    if not value or len(value) > MAX_VALUE_LENGTH:
        return []
    found = []  # type: List[Candidate]

    def add(kind: str, item: str, reason: str) -> None:
        if item and not any(c.kind == kind and c.value == item for c in found):
            found.append(Candidate(kind, item, reason))

    address = _ip(value)
    if address is not None:
        add(*address)
        return found
    host = _url_host(value)
    if host:
        inner = _ip(host)
        if inner is not None:
            add("ip", inner.value, "the address in a URL")
        else:
            add("domain", host.lower().rstrip("."), "the host name in a URL")
        return found
    if _AWS_KEY.match(value):
        add("access_key", value, "an AWS access key id")
        return found
    if _GITHUB_TOKEN.match(value):
        add("access_key", value, "a GitHub token")
        return found
    if _HEX.match(value) and len(value) in _HASHES:
        add("hash", value.lower(), _HASHES[len(value)])
        return found
    if _ARN.match(value):
        add("user", value, "an AWS identity ARN")
        return found
    if _EMAIL.match(value):
        add("user", value, "an email address")
        add("domain", value.rsplit("@", 1)[1].lower(), "the domain of an email address")
        return found
    if _WINDOWS_USER.match(value):
        add("user", value, "a Windows account with its domain")
        add("user", value.split("\\", 1)[1], "the account name without its domain")
        return found
    if _DOTTED.match(value):
        name = value.rstrip(".")
        add("domain", name.lower(), "a domain name")
        add("host", name, "a fully qualified host name")
        return found
    if _SINGLE.match(value):
        looks_like_host = any(ch.isdigit() for ch in value) and "-" in value
        first, second = ("host", "user") if looks_like_host else ("user", "host")
        add(first, value, "a single name; it has %s" % (
            "a hyphen and digits, like a host name" if looks_like_host
            else "no dots, like a user name"))
        add(second, value, "a single name")
        return found
    add("user", value, "free text; treated as a user or principal name")
    return found
