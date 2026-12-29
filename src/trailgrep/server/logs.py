"""The server's log lines: plain text or one JSON object per line.

    line = logs.render("text", "sinks: delivery failed", now)            # the message
    line = logs.render("json", "sinks: delivery failed", now, scope=context.current())
    # {"ts": "2026-12-24T10:00:00.000Z", "level": "error", "msg": "sinks: delivery failed",
    #  "request_id": "job_3f9a...", "source": "system"}

`App.log(message)` is the only caller. Every part of the server logs through it with a
plain message, so one setting (`log_format`) changes every line.

A JSON line has `ts`, `level` and `msg`, and the keys that apply to it:

- `request_id` and `source`: the request or the scheduled job the line was written in.
- `method`, `path`, `actor`: the request, when there is one. `path` has no query string
  and `actor` is an id (`usr_...`, `key_...`), never a name or an address.
- `status`, `ms`, `ip`, `bytes`: on the line that reports an answered request.
- `query`: the text of a query, only when the `log_queries` setting is on.

Two rules hold in both formats. A value that looks like a credential (an API key, a
session token, a bearer token, a `password=` pair) is replaced by `[hidden]` before the
line is written. And the query string of a request is never logged.

`level` is `error`, `warning` or `info`. A caller may pass it; without one it is read
from the message: a line that reports a failure is an error.
"""

import json
import re
from datetime import datetime, timezone
from typing import Any, Dict, Mapping, Optional

__all__ = ["FORMATS", "LEVELS", "KEYS", "HIDDEN", "render", "record", "scrub", "level_of",
           "stamp"]

FORMATS = ("text", "json")
LEVELS = ("error", "warning", "info")
#: The keys of a JSON line, in the order they are written.
KEYS = ("ts", "level", "msg", "request_id", "method", "path", "status", "ms", "actor",
        "source", "ip", "bytes", "query")
HIDDEN = "[hidden]"
MAX_MESSAGE = 16000
MAX_QUERY = 4000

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
_ERROR = re.compile(r"(?i)\b(failed|failure|error|could not|cannot|can't|was lost|were lost|"
                    r"traceback|refused|not written|not released|exception)\b")
_WARNING = re.compile(r"(?i)\b(warning|skipped|retry|retrying|slow|late|stalled|degraded|"
                      r"ended early|lost the worker lease)\b")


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


def level_of(message: str) -> str:
    """The level of a message nobody gave a level."""
    if _ERROR.search(message):
        return "error"
    if _WARNING.search(message):
        return "warning"
    return "info"


def stamp(now: float, millis: bool = False) -> str:
    moment = datetime.fromtimestamp(float(now), timezone.utc)
    if not millis:
        return moment.strftime("%Y-%m-%dT%H:%M:%SZ")
    return moment.strftime("%Y-%m-%dT%H:%M:%S.") + "%03dZ" % (moment.microsecond // 1000)


def _path(value: Any) -> Optional[str]:
    if not isinstance(value, str) or not value:
        return None
    return scrub(value.split("?", 1)[0])[:200]


def _actor(principal: Any) -> Optional[str]:
    """The id of a caller. A mapping (an audit actor) gives its `id`."""
    if principal is None:
        return None
    if isinstance(principal, str):
        return scrub(principal)[:80] or None
    if isinstance(principal, Mapping):
        found = principal.get("id")
    else:
        found = getattr(principal, "id", None)
    return scrub(found)[:80] if found else None


def record(message: Any, now: float, fields: Optional[Mapping[str, Any]] = None,
           scope: Any = None, queries: bool = False) -> Dict[str, Any]:
    """One log line as a mapping with the keys of `KEYS` that apply.

    scope: the request scope the line is written in (`trailgrep.server.context.current()`).
    queries: whether query text may be written (the `log_queries` setting).
    """
    given = dict(fields or {})
    # `json_msg`: what a line says in this form when its text form names a person.
    text = scrub(given.get("json_msg") or message)[:MAX_MESSAGE]
    level = given.get("level")
    out = {"ts": stamp(now, millis=True),
           "level": level if level in LEVELS else level_of(text),
           "msg": text}  # type: Dict[str, Any]
    found = {}  # type: Dict[str, Any]
    if scope is not None:
        found["request_id"] = getattr(scope, "request_id", None)
        request = getattr(scope, "request", None)
        if request is not None:
            found["method"] = getattr(request, "method", None)
            found["path"] = getattr(request, "path", None)
            found["actor"] = getattr(request, "principal", None)
        try:
            found["source"] = scope.source
        except Exception:  # noqa: BLE001 - a line is written either way
            found["source"] = None
    for key in ("request_id", "method", "path", "status", "ms", "actor", "source", "ip",
                "bytes"):
        if given.get(key) is not None:
            found[key] = given[key]
    for key in ("request_id", "method", "source", "ip"):
        if found.get(key) is not None:
            out[key] = scrub(found[key])[:200]
    if _path(found.get("path")) is not None:
        out["path"] = _path(found.get("path"))
    for key in ("status", "ms", "bytes"):
        value = found.get(key)
        if isinstance(value, (int, float)) and not isinstance(value, bool):
            out[key] = int(round(value))
    if _actor(found.get("actor")) is not None:
        out["actor"] = _actor(found.get("actor"))
    if queries and isinstance(given.get("query"), str) and given["query"]:
        out["query"] = scrub(given["query"])[:MAX_QUERY]
    return {key: out[key] for key in KEYS if key in out}


def render(kind: str, message: Any, now: float, fields: Optional[Mapping[str, Any]] = None,
           scope: Any = None, queries: bool = False) -> str:
    """The line to write, without the line end.

    `text`: the message with credentials hidden, and the query text after it when
    `queries` allows. The caller puts the time in front. `json`: one object, the time in.
    """
    if kind == "json":
        return json.dumps(record(message, now, fields, scope, queries), ensure_ascii=False,
                          separators=(", ", ": "), default=str)
    text = scrub(message)[:MAX_MESSAGE]
    query = (fields or {}).get("query")
    if queries and isinstance(query, str) and query:
        text = "%s query=%s" % (text, scrub(query)[:MAX_QUERY])
    return text.replace("\r", "\\r").replace("\n", "\\n")
