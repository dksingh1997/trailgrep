"""Inline Markdown: code spans, bold, italic, links, images and backslash escapes.

Everything that is not one of those constructs is escaped, so `<script>` in a page comes
out as text. Link targets with a scheme other than http, https or mailto lose their link.
"""

import html
import re
from typing import Callable, List, Optional, Tuple

ESCAPABLE = set("\\`*_{}[]()#+-.!|<>~\"'=:/&$%^?@,;")
SAFE_SCHEME_RE = re.compile(r"^(https?:|mailto:)", re.IGNORECASE)
SCHEME_RE = re.compile(r"^[A-Za-z][A-Za-z0-9+.-]*:")
TAG_RE = re.compile(r"<[^>]*>")
SPACE_RE = re.compile(r"\s+")

LinkFn = Callable[[str, str], Optional[str]]


def escape(text: str) -> str:
    return html.escape(text, quote=True)


def strip_tags(markup: str) -> str:
    """Plain text of markup produced by this module (its only `<` are real tags)."""
    return SPACE_RE.sub(" ", html.unescape(TAG_RE.sub("", markup))).strip()


def is_external(target: str) -> bool:
    return bool(SCHEME_RE.match(target)) or target.startswith("//")


def is_safe_target(target: str) -> bool:
    """True for relative targets and for http, https and mailto links."""
    cleaned = re.sub(r"[\x00-\x20]", "", target)
    if cleaned.startswith("//"):
        return True
    if SCHEME_RE.match(cleaned):
        return bool(SAFE_SCHEME_RE.match(cleaned))
    return True


def find_code_close(text: str, start: int, run: int) -> int:
    """Index of the closing run of exactly `run` backticks at or after `start`, or -1."""
    position = start
    while position < len(text):
        if text[position] != "`":
            position += 1
            continue
        end = position
        while end < len(text) and text[end] == "`":
            end += 1
        if end - position == run:
            return position
        position = end
    return -1


def _skip_code(text: str, position: int) -> int:
    """Given a backtick at `position`, the index just after its code span or run."""
    end = position
    while end < len(text) and text[end] == "`":
        end += 1
    close = find_code_close(text, end, end - position)
    return end if close < 0 else close + (end - position)


def _find_closer(text: str, start: int, delimiter: str) -> int:
    """Index of the closing `*` or `**` for an opener whose content starts at `start`."""
    position = start
    while position < len(text):
        char = text[position]
        if char == "\\" and position + 1 < len(text):
            position += 2
            continue
        if char == "`":
            position = _skip_code(text, position)
            continue
        if char != "*":
            position += 1
            continue
        run_end = position
        while run_end < len(text) and text[run_end] == "*":
            run_end += 1
        run = run_end - position
        before_ok = position > start and not text[position - 1].isspace()
        if delimiter == "**":
            if run >= 2 and before_ok:
                return run_end - 2 if run >= 3 else position
            position = run_end
            continue
        if run == 1:
            if before_ok:
                return position
            position = run_end
            continue
        if run == 2:  # a nested bold: step over it as a whole
            inner = _find_closer(text, run_end, "**")
            position = run_end if inner < 0 else inner + 2
            continue
        if before_ok:  # `***`: the last star closes the italic
            return run_end - 1
        position = run_end
    return -1


def _find_bracket_close(text: str, start: int) -> int:
    """Index of the `]` matching a `[` whose content starts at `start`, or -1."""
    depth = 1
    position = start
    while position < len(text):
        char = text[position]
        if char == "\\" and position + 1 < len(text):
            position += 2
            continue
        if char == "`":
            position = _skip_code(text, position)
            continue
        if char == "[":
            depth += 1
        elif char == "]":
            depth -= 1
            if depth == 0:
                return position
        position += 1
    return -1


def _parse_target(text: str, start: int) -> Optional[Tuple[str, int]]:
    """Parse `(target "title")` at `start`. Returns (target, index after `)`)."""
    if start >= len(text) or text[start] != "(":
        return None
    position = start + 1
    while position < len(text) and text[position] in " \n":
        position += 1
    target = []  # type: List[str]
    if position < len(text) and text[position] == "<":
        end = text.find(">", position)
        if end < 0:
            return None
        target.append(text[position + 1:end])
        position = end + 1
    else:
        depth = 0
        while position < len(text):
            char = text[position]
            if char == "\\" and position + 1 < len(text) and text[position + 1] in ESCAPABLE:
                target.append(text[position + 1])
                position += 2
                continue
            if char in " \n":
                break
            if char == "(":
                depth += 1
            elif char == ")":
                if depth == 0:
                    break
                depth -= 1
            target.append(char)
            position += 1
    while position < len(text) and text[position] in " \n":
        position += 1
    if position < len(text) and text[position] in "\"'":
        quote = text[position]
        end = text.find(quote, position + 1)
        if end < 0:
            return None
        position = end + 1
        while position < len(text) and text[position] in " \n":
            position += 1
    if position >= len(text) or text[position] != ")":
        return None
    return "".join(target), position + 1


def render(text: str, link: Optional[LinkFn] = None, in_link: bool = False) -> str:
    """Render inline Markdown to HTML. `link(target, kind)` returns the href to write, or
    None to drop the link and keep its text; `kind` is `link` or `image`."""
    out = []  # type: List[str]
    plain = []  # type: List[str]

    def flush() -> None:
        if plain:
            out.append(escape("".join(plain)))
            del plain[:]

    position = 0
    size = len(text)
    while position < size:
        char = text[position]
        if char == "\\" and position + 1 < size and text[position + 1] in ESCAPABLE:
            plain.append(text[position + 1])
            position += 2
            continue
        if char == "`":
            end = position
            while end < size and text[end] == "`":
                end += 1
            run = end - position
            close = find_code_close(text, end, run)
            if close < 0:
                plain.append(text[position:end])
                position = end
                continue
            code = text[end:close].replace("\n", " ")
            if len(code) >= 2 and code[0] == " " and code[-1] == " " and code.strip():
                code = code[1:-1]
            flush()
            out.append("<code>%s</code>" % escape(code))
            position = close + run
            continue
        if char == "*":
            delimiter = "**" if text.startswith("**", position) else "*"
            start = position + len(delimiter)
            if start < size and not text[start].isspace():
                close = _find_closer(text, start, delimiter)
                if close > start:
                    flush()
                    tag = "strong" if delimiter == "**" else "em"
                    out.append("<%s>%s</%s>" % (tag, render(text[start:close], link, in_link), tag))
                    position = close + len(delimiter)
                    continue
            plain.append(delimiter)
            position = start
            continue
        image = char == "!" and text.startswith("![", position)
        if char == "[" or image:
            label_start = position + (2 if image else 1)
            label_end = _find_bracket_close(text, label_start)
            parsed = _parse_target(text, label_end + 1) if label_end >= 0 else None
            if parsed is not None and not (in_link and not image):
                target, after = parsed
                label = text[label_start:label_end]
                flush()
                out.append(_link_markup(label, target.strip(), image, link, in_link))
                position = after
                continue
            plain.append("![" if image else "[")
            position = label_start
            continue
        plain.append(char)
        position += 1
    flush()
    return "".join(out)


def _link_markup(label: str, target: str, image: bool, link: Optional[LinkFn],
                 in_link: bool) -> str:
    if image:
        alt = strip_tags(render(label, None, True))
        href = None  # type: Optional[str]
        if target and is_safe_target(target):
            href = link(target, "image") if link is not None else target
        if not href:
            return escape(alt)
        return '<img src="%s" alt="%s" loading="lazy">' % (escape(href), escape(alt))
    inner = render(label, link, True)
    if not target or not is_safe_target(target):
        return inner
    href = link(target, "link") if link is not None else target
    if not href:
        return inner
    if is_external(target):
        return '<a href="%s" rel="noopener noreferrer">%s</a>' % (escape(href), inner)
    return '<a href="%s">%s</a>' % (escape(href), inner)
