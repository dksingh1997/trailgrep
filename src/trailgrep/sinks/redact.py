"""Keeping secrets out of logs, errors and delivery records.

Two layers. First, every secret value a sink holds is replaced wherever it appears.
Second, patterns catch credentials the first layer cannot know about, such as a token a
server echoes back in an error page.
"""

import base64
import re
from typing import Any, Dict, Iterable, List, Optional
from urllib.parse import quote, urlsplit

MASK = "[redacted]"
SNIPPET_CHARS = 500
SCAN_BYTES = 64 * 1024  # how much of a response is read before it is cut to a snippet
SENSITIVE_HEADERS = ("authorization", "proxy-authorization", "x-api-key", "api-key", "cookie",
                     "set-cookie", "x-amz-security-token", "x-trailgrep-signature",
                     "x-hub-signature-256", "x-auth-token", "x-torq-token")
_SENSITIVE_WORD = re.compile(r"(token|secret|password|passwd|api[-_]?key|signature|credential"
                             r"|routing[-_]?key|integration[-_]?key|private[-_]?key)",
                             re.IGNORECASE)
_KEEP = r"\g<1>" + MASK
_PATTERNS = [
    (re.compile(r"(?i)\b((?:bearer|basic|splunk|geniekey|token)\s+)[A-Za-z0-9._~+/=\-]{8,}"), _KEEP),
    (re.compile(r"\bxox[abeoprs]-[A-Za-z0-9\-]{8,}"), MASK),             # Slack tokens
    (re.compile(r"\bgh[pousr]_[A-Za-z0-9]{20,}"), MASK),                  # GitHub tokens
    (re.compile(r"\bgithub_pat_[A-Za-z0-9_]{20,}"), MASK),
    (re.compile(r"\b(?:AKIA|ASIA)[A-Z0-9]{16}\b"), MASK),                 # AWS access key ids
    (re.compile(r"(?i)(Signature=)[0-9a-f]{64}"), _KEEP),                  # SigV4 signatures
    (re.compile(r"https://hooks\.slack\.com/(?:services|triggers|workflows)/[A-Za-z0-9/_\-]+"),
     "https://hooks.slack.com/" + MASK),
    (re.compile(r"(?i)\b((?:api[-_]?key|[a-z_]*token|[a-z_]*secret|password|passwd|signature"
                r"|routing_key|integration_key|access_key)\"?\s*[=:]\s*\"?)[^\s\"&,;}]{4,}"),
     _KEEP),
]


def is_sensitive_name(name: str) -> bool:
    lowered = name.lower()
    return lowered in SENSITIVE_HEADERS or _SENSITIVE_WORD.search(lowered) is not None


class Redactor(object):
    """Replaces known secret values, and anything that looks like a credential."""

    def __init__(self, secrets: Iterable[Any] = ()):
        found = set()
        for secret in secrets:
            if secret is None:
                continue
            text = secret if isinstance(secret, str) else str(secret)
            if len(text) < 4:  # too short to be a secret; would shred ordinary text
                continue
            found.add(text)
            found.add(quote(text, safe=""))
            found.add(base64.b64encode(text.encode("utf-8")).decode("ascii"))
        # Longest first, so a secret that contains another is removed whole.
        self._secrets = sorted(found, key=len, reverse=True)

    def add(self, *secrets: Any) -> None:
        merged = Redactor(list(self._secrets) + [s for s in secrets if s])
        self._secrets = merged._secrets

    def text(self, value: Any) -> str:
        text = value if isinstance(value, str) else str(value)
        for secret in self._secrets:
            if secret in text:
                text = text.replace(secret, MASK)
        for pattern, replacement in _PATTERNS:
            text = pattern.sub(replacement, text)
        return text

    def snippet(self, body: Any, limit: int = SNIPPET_CHARS) -> str:
        """The start of a response body, redacted and on one line."""
        if body is None:
            return ""
        if isinstance(body, (bytes, bytearray)):
            body = bytes(body[:SCAN_BYTES]).decode("utf-8", "replace")
        # Redact before cutting, so the cut can never leave part of a secret behind.
        text = " ".join(self.text(str(body)[:SCAN_BYTES]).split())
        return text if len(text) <= limit else text[:limit] + "..."

    def headers(self, headers: Optional[Dict[str, str]]) -> Dict[str, str]:
        out = {}
        for name, value in (headers or {}).items():
            out[name] = MASK if is_sensitive_name(name) else self.text(value)
        return out

    def url(self, url: str, secret: bool = False) -> str:
        """A URL that is safe to log: no credentials, no query values.

        With `secret`, the path is hidden as well, because for an incoming webhook the
        path is the credential.
        """
        try:
            parts = urlsplit(url)
            host = parts.hostname or ""
            port = ":%d" % parts.port if parts.port else ""
        except ValueError:
            return MASK
        if not parts.scheme or not host:
            return self.text(url)
        if ":" in host:
            host = "[%s]" % host
        base = "%s://%s%s" % (parts.scheme, host, port)
        if secret:
            return "%s/%s" % (base, MASK)
        path = self.text(parts.path)
        query = "?%s" % MASK if parts.query else ""
        return "%s%s%s" % (base, path, query)

    def value(self, item: Any) -> Any:
        """Redact every string inside a nested structure."""
        if isinstance(item, str):
            return self.text(item)
        if isinstance(item, dict):
            return {key: (MASK if isinstance(key, str) and is_sensitive_name(key)
                          and isinstance(sub, str) else self.value(sub))
                    for key, sub in item.items()}
        if isinstance(item, (list, tuple)):
            return [self.value(sub) for sub in item]
        return item


def collect_secrets(config: Dict[str, Any], secret_fields: Iterable[str]) -> List[str]:
    """The secret values in a sink config: the declared secret fields, plus any nested
    header or key whose name says it is a credential."""
    found = []  # type: List[str]
    names = set(secret_fields)

    def walk(value: Any, sensitive: bool) -> None:
        if isinstance(value, dict):
            for key, item in value.items():
                walk(item, sensitive or (isinstance(key, str) and is_sensitive_name(key)))
        elif isinstance(value, (list, tuple)):
            for item in value:
                walk(item, sensitive)
        elif sensitive and value not in (None, "", True, False):
            found.append(str(value))

    for key, item in (config or {}).items():
        walk(item, key in names or is_sensitive_name(str(key)))
    return found
