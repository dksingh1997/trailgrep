"""Take what looks like a credential out of a text before it is logged.

It lives below every other package so that the engine, the store and the server can
all clean what they write. `trailgrep.server.logs` gives the same `scrub` to the
server's log lines.
"""

from __future__ import annotations

import re
from typing import Any

__all__ = ["HIDDEN", "scrub"]

HIDDEN = "[hidden]"

# Our own credentials: API keys, sessions, sign-in challenges, SCIM tokens.
_OURS = re.compile(r"\b(tgk|pls|plm|pscim|trailgrep_push)_[A-Za-z0-9_\-]{6,}")
_BEARER = re.compile(r"(?i)\b(bearer|basic|sharedkey)\s+[A-Za-z0-9._~+/:=\-]+")
# name=value and name: value pairs whose name says the value is a secret.
_PAIR = re.compile(r"""(?i)\b([a-z0-9_\-]+)["']?[ \t]*[:=][ \t]*""")
_SECRET = re.compile(r"(?i)password|passwd|secret|token|api[_-]?key|authorization|cookie|"
                     r"signature|credential|account[_-]?key|access[_-]?key|^sig$")
# Quoted secrets may contain whitespace and escaped quotes. An unfinished
# quote is redacted through the end of the message.
_VALUE = re.compile(r"""(?P<quote>["'])(?:\\.|(?!(?P=quote))[^\\])*(?:(?P=quote)|\\?\Z)|"""
                    r"""[^\s"',;&]+""", re.DOTALL)
# https://user:password@host
_USERINFO = re.compile(r"(://)[^/\s:@]+:[^/\s@]+@")


def scrub(text: Any) -> str:
    """`text` with everything that looks like a credential replaced by `[hidden]`."""
    out = text if isinstance(text, str) else str(text)
    if "tgk_" in out or "pl" in out or "pscim_" in out or "trailgrep_push_" in out:
        out = _OURS.sub(lambda found: "%s_%s" % (found.group(1), HIDDEN), out)
    def redact_auth(found: Any) -> str:
        # Keep ordinary prose such as "the basic idea" or "the bearer of".
        # Bare schemes, authorization headers and token-shaped strings are
        # always redacted, even for a very short credential.
        word = found.group().split()[-1]
        prefix = found.string[max(0, found.start() - 4):found.start()].lower()
        if (prefix == "the " and found.group(1) in ("basic", "bearer")
                and word.isalpha() and word.islower() and len(word) <= 6):
            return found.group()
        return "%s %s" % (found.group(1), HIDDEN)

    out = _BEARER.sub(redact_auth, out)
    if "://" in out:
        out = _USERINFO.sub(lambda found: "%s%s@" % (found.group(1), HIDDEN), out)
    chunks = []
    position = 0
    for match in _PAIR.finditer(out):
        if match.start() < position or not _SECRET.search(match.group(1)):
            continue
        start = match.end()
        if out[start:start + 18].lower().startswith(
                ("bearer [hidden]", "basic [hidden]", "sharedkey [hidden]")):
            continue
        value = _VALUE.match(out, start)
        if value:
            quote = value.group("quote") or ""
            chunks.extend((out[position:start], quote, HIDDEN, quote))
            position = value.end()
    return "".join(chunks) + out[position:]
