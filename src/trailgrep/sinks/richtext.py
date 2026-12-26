"""Alert bodies: one small Markdown subset, written out in each destination's format.

A rule author writes `**bold**`, `_italic_`, `` `code` ``, `[label](https://...)` and
`- ` bullet lines once. `RichText` turns that into Slack mrkdwn, HTML, GitHub Markdown,
adaptive card text, Atlassian Document Format or plain text.

Only text the author typed is scanned for those marks. Text that came from a placeholder
is always a plain text node, whatever characters it holds, and it is percent-encoded
inside a link target unless Trailgrep or the rule supplied it.
"""

import re
from typing import Any, Callable, Dict, List, Optional, Sequence, Tuple

from . import escape

_MARK = re.compile(r"\\([\\*_\[\]()`])|(\*\*)|(`)|(\]\()|(\[)|(\))|(\n)|(_)")
_BULLET = re.compile(r"^[ \t]*[-*][ \t]+")
_WORD = re.compile(r"[A-Za-z0-9]")

Token = Tuple[Any, ...]
Inline = List[Tuple[Any, ...]]


def _tokens(segments: Sequence[Any]) -> List[Token]:
    """("t", text, kind) | ("m", mark) | ("[",) | ("](",) | (")",) | ("nl",) | ("br",)."""
    out = []  # type: List[Token]
    for seg in segments:
        kind, text = seg[0], escape.strip_control(seg[1]).replace("\r\n", "\n").replace("\r", "\n")
        if not text:
            continue
        if kind != "lit":
            for index, line in enumerate(text.split("\n")):
                if index:
                    out.append(("br",))
                if line:
                    out.append(("t", line, kind))
            continue
        position = 0
        for match in _MARK.finditer(text):
            if match.start() > position:
                out.append(("t", text[position:match.start()], "lit"))
            position = match.end()
            if match.group(1):
                out.append(("t", match.group(1), "lit"))
            elif match.group(2) or match.group(3):
                out.append(("m", match.group(2) or match.group(3)))
            elif match.group(4):
                out.append(("](",))
            elif match.group(5):
                out.append(("[",))
            elif match.group(6):
                out.append((")",))
            elif match.group(7):
                out.append(("nl",))
            else:
                before = text[match.start() - 1] if match.start() else " "
                after = text[match.end()] if match.end() < len(text) else " "
                if _WORD.match(before) and _WORD.match(after):
                    out.append(("t", "_", "lit"))  # snake_case, not emphasis
                else:
                    out.append(("m", "_"))
        if position < len(text):
            out.append(("t", text[position:], "lit"))
    return out


def _literal(token: Token) -> str:
    return token[1] if token[0] in ("t", "m") else {"br": "\n", "nl": "\n"}.get(token[0], token[0])


def _find(tokens: List[Token], start: int, wanted: Token) -> int:
    for index in range(start, len(tokens)):
        if tokens[index] == wanted:
            return index
    return -1


def _url(tokens: List[Token]) -> Optional[str]:
    """The link target these tokens spell, or None when event data would choose its host."""
    return escape.build_url((_literal(token), token[0] == "t" and token[2] == "data")
                            for token in tokens)


def _inline(tokens: List[Token]) -> Inline:
    nodes = []  # type: Inline
    index = 0
    while index < len(tokens):
        token = tokens[index]
        kind = token[0]
        if kind == "t":
            nodes.append(("text", token[1]))
        elif kind == "br":
            nodes.append(("br",))
        elif kind == "m":
            close = _find(tokens, index + 1, token)
            if close < 0:
                nodes.append(("text", token[1]))
            elif token[1] == "`":
                nodes.append(("code", "".join(_literal(t) for t in tokens[index + 1:close])))
                index = close
            else:
                nodes.append(("strong" if token[1] == "**" else "em",
                              _inline(tokens[index + 1:close])))
                index = close
        elif kind == "[":
            middle = _find(tokens, index + 1, ("](",))
            end = _find(tokens, middle + 1, (")",)) if middle >= 0 else -1
            if end < 0:
                nodes.append(("text", "["))
            else:
                label = _inline(tokens[index + 1:middle])
                url = _url(tokens[middle + 1:end])
                if url:
                    nodes.append(("link", label, url))
                else:  # not a usable link: keep what the reader would have seen as text
                    nodes.extend(label)
                    target = "".join(_literal(t) for t in tokens[middle + 1:end]).strip()
                    if target:
                        nodes.append(("text", " (%s)" % target))
                index = end
        else:
            nodes.append(("text", _literal(token)))
        index += 1
    return _merged(nodes)


def _merged(nodes: Inline) -> Inline:
    """Join neighbouring text nodes, so an escaper sees each run of text whole."""
    out = []  # type: Inline
    for node in nodes:
        if node[0] == "text" and out and out[-1][0] == "text":
            out[-1] = ("text", out[-1][1] + node[1])
        else:
            out.append(node)
    return out


def _text_of(nodes: Inline) -> str:
    out = []
    for node in nodes:
        if node[0] == "text" or node[0] == "code":
            out.append(node[1])
        elif node[0] == "br":
            out.append("\n")
        else:
            out.append(_text_of(node[1]))
    return "".join(out)


class RichText(object):
    """A parsed alert body. `blocks` holds ("para", inline) and ("bullets", [inline, ...])."""

    def __init__(self, blocks: Optional[List[Tuple[Any, ...]]] = None):
        self.blocks = blocks or []

    @classmethod
    def from_segments(cls, segments: Sequence[Any]) -> "RichText":
        lines = [[]]  # type: List[List[Token]]
        for token in _tokens(segments):
            if token[0] == "nl":
                lines.append([])
            else:
                lines[-1].append(token)
        blocks = []  # type: List[Tuple[Any, ...]]
        paragraph = []  # type: Inline
        bullets = []  # type: List[Inline]

        def close() -> None:
            if paragraph:
                blocks.append(("para", list(paragraph)))
                del paragraph[:]
            if bullets:
                blocks.append(("bullets", list(bullets)))
                del bullets[:]

        for line in lines:
            first = line[0] if line else None
            is_blank = not line or all(t[0] == "t" and not t[1].strip() for t in line)
            if is_blank:
                close()
            elif first and first[0] == "t" and first[2] == "lit" and _BULLET.match(first[1]):
                if paragraph:
                    close()
                rest = _BULLET.sub("", first[1], count=1)
                bullets.append(_inline(([("t", rest, "lit")] if rest else []) + line[1:]))
            else:
                if bullets:
                    close()
                if paragraph:
                    paragraph.append(("br",))
                paragraph.extend(_inline(line))
        close()
        return cls(blocks)

    @classmethod
    def from_data(cls, text: Any) -> "RichText":
        """Text with no markup meaning at all (a detection's stored description, say)."""
        return cls.from_segments([("data", "" if text is None else str(text), None)])

    @classmethod
    def coerce(cls, value: Any) -> "RichText":
        return value if isinstance(value, RichText) else cls.from_data(value)

    def __bool__(self) -> bool:
        return bool(self.blocks)

    __nonzero__ = __bool__

    def truncated(self, limit: int, mark: str = "...") -> "RichText":
        """A copy holding at most `limit` characters of text, ending in `mark` when cut."""
        budget = [max(0, limit)]
        cut = [False]

        def trim(nodes: Inline) -> Inline:
            out = []  # type: Inline
            for node in nodes:
                if budget[0] <= 0:
                    cut[0] = True
                    break
                if node[0] in ("text", "code"):
                    text = node[1]
                    if len(text) > budget[0]:
                        text, cut[0] = text[:budget[0]], True
                    budget[0] -= len(text)
                    out.append((node[0], text))
                elif node[0] == "br":
                    budget[0] -= 1
                    out.append(node)
                elif node[0] == "link":
                    out.append(("link", trim(node[1]), node[2]))
                else:
                    out.append((node[0], trim(node[1])))
            return out

        blocks = []  # type: List[Tuple[Any, ...]]
        for block in self.blocks:
            if budget[0] <= 0:
                cut[0] = True
                break
            if block[0] == "para":
                blocks.append(("para", trim(block[1])))
            else:
                items = []
                for item in block[1]:
                    if budget[0] <= 0:
                        cut[0] = True
                        break
                    items.append(trim(item))
                blocks.append(("bullets", items))
        if cut[0]:
            blocks.append(("para", [("text", mark)]))
        return RichText(blocks)

    def fit(self, render: Callable[["RichText"], str], limit: int) -> str:
        """Render with `render`, cutting text until the result is at most `limit` long."""
        text = render(self)
        budget = limit
        while len(text) > limit and budget > 0:
            budget = int(budget * 0.8) - 8
            text = render(self.truncated(max(0, budget)))
        return text if len(text) <= limit else ""

    # ------------------------------------------------------------------- destinations

    def _render(self, text: Callable[[str], str], wrap: Dict[str, Callable[..., str]],
                line_break: str, block_gap: str, bullet: str) -> str:
        def inline(nodes: Inline) -> str:
            out = []
            for node in nodes:
                if node[0] == "text":
                    out.append(text(node[1]))
                elif node[0] == "br":
                    out.append(line_break)
                elif node[0] == "code":
                    out.append(wrap["code"](node[1]))
                elif node[0] == "link":
                    out.append(wrap["link"](inline(node[1]), node[2], _text_of(node[1])))
                else:
                    out.append(wrap[node[0]](inline(node[1])))
            return "".join(out)

        parts = []
        for block in self.blocks:
            if block[0] == "para":
                parts.append(wrap["para"](inline(block[1])))
            else:
                parts.append(wrap["list"]([inline(item) for item in block[1]], bullet))
        return block_gap.join(part for part in parts if part)

    def to_plain(self) -> str:
        wrap = {
            "strong": lambda inner: inner,
            "em": lambda inner: inner,
            "code": lambda raw: raw,
            "link": lambda inner, url, label: url if label.strip() in ("", url)
            else "%s (%s)" % (inner, url),
            "para": lambda inner: inner,
            "list": lambda items, bullet: "\n".join(bullet + item for item in items),
        }
        return self._render(escape.plain, wrap, "\n", "\n\n", "- ")

    def to_slack(self) -> str:
        def code(raw: str) -> str:
            raw = raw.replace("`", "'")
            return "`%s`" % raw.replace("&", "&amp;").replace("<", "&lt;").replace(">", "&gt;")

        wrap = {
            "strong": lambda inner: "*%s*" % inner if inner else "",
            "em": lambda inner: "_%s_" % inner if inner else "",
            "code": code,
            "link": lambda inner, url, label: "<%s|%s>" % (url, inner.replace("|", "/"))
            if label.strip() else "<%s>" % url,
            "para": lambda inner: inner,
            "list": lambda items, bullet: "\n".join(bullet + item for item in items),
        }
        return self._render(escape.slack, wrap, "\n", "\n\n", "\u2022 ")

    def to_html(self) -> str:
        wrap = {
            "strong": lambda inner: "<strong>%s</strong>" % inner,
            "em": lambda inner: "<em>%s</em>" % inner,
            "code": lambda raw: "<code>%s</code>" % escape.html(raw),
            "link": lambda inner, url, label: '<a href="%s">%s</a>'
            % (escape.html(url), inner or escape.html(url)),
            "para": lambda inner: "<p>%s</p>" % inner if inner else "",
            "list": lambda items, bullet: "<ul>%s</ul>"
            % "".join("<li>%s</li>" % item for item in items),
        }
        return self._render(escape.html, wrap, "<br>", "\n", "")

    def to_markdown(self) -> str:
        def code(raw: str) -> str:
            longest = max([len(run) for run in re.findall(r"`+", raw)] or [0])
            fence = "`" * (longest + 1)
            pad = " " if raw.startswith("`") or raw.endswith("`") else ""
            return "%s%s%s%s%s" % (fence, pad, raw.replace("\n", " "), pad, fence)

        wrap = {
            "strong": lambda inner: "**%s**" % inner if inner else "",
            "em": lambda inner: "_%s_" % inner if inner else "",
            "code": code,
            "link": lambda inner, url, label: "[%s](%s)" % (inner or escape.markdown(url), url),
            "para": lambda inner: inner,
            "list": lambda items, bullet: "\n".join(bullet + item for item in items),
        }
        return self._render(escape.markdown, wrap, "  \n", "\n\n", "- ")

    def to_teams(self) -> str:
        wrap = {
            "strong": lambda inner: "**%s**" % inner if inner else "",
            "em": lambda inner: "_%s_" % inner if inner else "",
            "code": escape.teams,
            "link": lambda inner, url, label: "[%s](%s)" % (inner or escape.teams(url), url),
            "para": lambda inner: inner,
            "list": lambda items, bullet: "\n".join(bullet + item for item in items),
        }
        return self._render(escape.teams, wrap, "\n\n", "\n\n", "- ")

    def to_adf(self) -> Dict[str, Any]:
        """An Atlassian Document Format document. Data only ever becomes `text` nodes."""

        def inline(nodes: Inline, marks: List[Dict[str, Any]]) -> List[Dict[str, Any]]:
            out = []  # type: List[Dict[str, Any]]
            for node in nodes:
                if node[0] in ("text", "code"):
                    text = escape.plain(node[1])
                    if not text:
                        continue
                    own = list(marks)
                    if node[0] == "code":  # a code mark may only be combined with a link
                        own = [m for m in own if m["type"] == "link"] + [{"type": "code"}]
                    item = {"type": "text", "text": text}  # type: Dict[str, Any]
                    if own:
                        item["marks"] = own
                    if out and out[-1].get("type") == "text" \
                            and out[-1].get("marks") == item.get("marks"):
                        out[-1]["text"] += text  # one node per run of equal marks
                    else:
                        out.append(item)
                elif node[0] == "br":
                    out.append({"type": "hardBreak"})
                elif node[0] == "link":
                    label = node[1] or [("text", node[2])]
                    out.extend(inline(label, marks + [{"type": "link",
                                                       "attrs": {"href": node[2]}}]))
                else:
                    out.extend(inline(node[1], marks + [{"type": node[0]}]))
            return out

        content = []  # type: List[Dict[str, Any]]
        for block in self.blocks:
            if block[0] == "para":
                content.append({"type": "paragraph", "content": inline(block[1], [])})
            else:
                content.append({"type": "bulletList", "content": [
                    {"type": "listItem",
                     "content": [{"type": "paragraph", "content": inline(item, [])}]}
                    for item in block[1]]})
        if not content:
            content.append({"type": "paragraph", "content": []})
        return {"type": "doc", "version": 1, "content": content}
