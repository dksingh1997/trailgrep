"""Escaping of event data for each destination.

Every function here takes text that came from a log event (or anywhere else outside the
rule author's control) and returns text that the destination shows literally. Data can
never open a link, mention a person or channel, or start markup.
"""

import html as _html
import json
import re
from typing import Iterable, List, Optional, Tuple
from urllib.parse import quote, urlsplit

ZWSP = "\u200b"  # zero-width space: breaks a token without changing how it reads

_CONTROL = re.compile(r"[\x00-\x08\x0b\x0c\x0e-\x1f\x7f]")
_SLACK_BROADCAST = re.compile(r"@(?=(?:here|channel|everyone)\b)", re.IGNORECASE)
# A formatting character only starts or ends a styled run at a word edge.
_SLACK_EDGE = re.compile(r"(?<![A-Za-z0-9])([*_~`])|([*_~`])(?![A-Za-z0-9])")
_MD_SPECIAL = re.compile(r"([\\`*_{}\[\]()#+\-.!|~:])")
_TEAMS_SPECIAL = re.compile(r"([\\`*_\[\]])")
_MENTION = re.compile(r"@(?=[A-Za-z0-9_])")
_ISSUE_REF = re.compile(r"#(?=[0-9])")


def strip_control(text: str) -> str:
    """Remove control characters other than tab, line feed and carriage return."""
    return _CONTROL.sub("", text)


def one_line(text: str) -> str:
    """Collapse every run of whitespace, including line breaks, to one space.

    Used for values that become a header or a title, where a line break would let data
    start a new header.
    """
    return " ".join(strip_control(text).split())


def plain(text: str) -> str:
    return strip_control(text)


def slack(text: str) -> str:
    """Escape for Slack mrkdwn.

    `&`, `<` and `>` become entities, which is the escaping Slack documents; it disarms
    `<!channel>`, `<@U123>`, `<#C123>` and `<https://x|label>`. A zero-width space is put
    after the `@` of `@here`, `@channel` and `@everyone`, and after `*`, `_`, `~` and a
    backtick when they sit at a word edge, because Slack has no escape for those.
    """
    text = strip_control(text)
    text = text.replace("&", "&amp;").replace("<", "&lt;").replace(">", "&gt;")
    text = _SLACK_BROADCAST.sub("@" + ZWSP, text)

    def edge(match):
        return (match.group(1) or match.group(2)) + ZWSP

    return _SLACK_EDGE.sub(edge, text)


def html(text: str) -> str:
    """Escape for HTML text and for double-quoted attribute values."""
    return _html.escape(strip_control(text), quote=True)


def markdown(text: str) -> str:
    """Escape for GitHub-flavoured Markdown.

    Markdown punctuation gets a backslash, `<`, `>` and `&` become entities so raw HTML
    cannot appear, and a zero-width space after `@` and after `#` before a digit stops
    mentions and issue references.
    """
    text = strip_control(text)
    text = text.replace("&", "&amp;").replace("<", "&lt;").replace(">", "&gt;")
    text = _MD_SPECIAL.sub(r"\\\1", text)
    text = _MENTION.sub("@" + ZWSP, text)
    return _ISSUE_REF.sub("#" + ZWSP, text)


def teams(text: str) -> str:
    """Escape for the Markdown subset of adaptive card text blocks."""
    return _TEAMS_SPECIAL.sub(r"\\\1", strip_control(text))


def json_string(text: str) -> str:
    """The inside of a JSON string literal (no surrounding quotes)."""
    return json.dumps(text, ensure_ascii=False)[1:-1]


def cef_header(text: str) -> str:
    """A CEF header field: backslash and pipe are escaped, line breaks removed."""
    return one_line(text).replace("\\", "\\\\").replace("|", "\\|")


def cef_value(text: str) -> str:
    """A CEF extension value: backslash, equals sign and line breaks are escaped."""
    text = strip_control(text).replace("\\", "\\\\").replace("=", "\\=")
    return text.replace("\r\n", "\\n").replace("\n", "\\n").replace("\r", "\\n")


def url_component(text: str) -> str:
    """Percent-encode data placed inside a URL so it cannot change the host or path."""
    return quote(strip_control(text), safe="")


_URL_UNSAFE = re.compile(r"[\s<>|\"`\\^{}]")


def safe_url(url: Optional[str]) -> Optional[str]:
    """Return `url` when it is an absolute http or https URL that is safe to embed, else None.

    Characters that could end the URL early in Slack, Markdown or HTML are
    percent-encoded.
    """
    if not url or not isinstance(url, str):
        return None
    url = strip_control(url).strip()
    try:
        parts = urlsplit(url)
    except ValueError:
        return None
    if parts.scheme.lower() not in ("http", "https") or not parts.hostname:
        return None
    if "@" in parts.netloc:  # user:password@host is never needed and can mislead
        return None
    url = _URL_UNSAFE.sub(lambda m: quote(m.group(0), safe=""), url)
    return url.replace("(", "%28").replace(")", "%29")


_ORIGIN_FIXED = re.compile(r"^\s*https?://[^/?#\s]+[/?#]", re.IGNORECASE)


def origin_is_fixed(prefix: str) -> bool:
    """True once `prefix` holds a whole scheme, host and port, closed by `/`, `?` or `#`."""
    return _ORIGIN_FIXED.match(prefix) is not None


def build_url(parts: Iterable[Tuple[str, bool]]) -> Optional[str]:
    """Join the pieces of a link target given as `(text, is_event_data)` pairs.

    Text written by the rule author or by Trailgrep is used as it is. Event data is
    percent-encoded, and it is accepted only after the author's own text has fixed the
    scheme, the host and the port. Data placed any earlier could choose the host
    (`https://{{ x }}/`) or extend it (`https://example.com{{ x }}` with `.evil.example`),
    so such a target is refused. Returns None for a target that is refused or is not an
    absolute http(s) URL.
    """
    written = ""
    out = []  # type: List[str]
    for text, is_data in parts:
        if not text:
            continue
        if is_data:
            if not origin_is_fixed(written):
                return None
            out.append(url_component(text))
        else:
            written += text
            out.append(text)
    return safe_url("".join(out))


ESCAPERS = {
    "plain": plain,
    "slack": slack,
    "html": html,
    "markdown": markdown,
    "teams": teams,
}
