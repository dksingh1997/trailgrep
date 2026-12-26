"""Markdown renderer for exactly the subset in `docs/spec/docs-style.md`.

Supported: front matter, `#` to `####` headings with stable anchor ids, paragraphs, `-`
and `1.` lists (nested), fenced code blocks with a language tag, tables with alignment,
inline code, bold, italic, links, images, block quotes (Note and Warning callouts) and
rules. There is no raw HTML: every character of the source is escaped, so markup in
content comes out as inert text.
"""

import html
import re
from typing import Any, Callable, Dict, List, Optional, Tuple

import yaml

from . import mdinline

FENCE_RE = re.compile(r"^( {0,3})(`{3,}|~{3,})\s*([^`\s]*)[^`]*$")
HEADING_RE = re.compile(r"^ {0,3}(#{1,6})[ \t]+(.*?)[ \t]*#*[ \t]*$")
EMPTY_HEADING_RE = re.compile(r"^ {0,3}#{1,6}[ \t]*$")
RULE_RE = re.compile(r"^ {0,3}(-{3,}|\*{3,}|_{3,})[ \t]*$")
QUOTE_RE = re.compile(r"^ {0,3}>")
LIST_RE = re.compile(r"^( *)([-*+]|\d{1,9}[.)])( +)(.*)$")
EMPTY_ITEM_RE = re.compile(r"^( *)([-*+]|\d{1,9}[.)])[ \t]*$")
TABLE_DELIM_CELL_RE = re.compile(r"^:?-+:?$")
CALLOUT_RE = re.compile(
    r"^\*\*(note|warning|tip|important|caution)[:.]?\*\*[:.]?[ \t]*(.*)$", re.IGNORECASE)
CALLOUT_KINDS = {"note": "note", "tip": "note", "important": "warning",
                 "warning": "warning", "caution": "warning"}
LANG_RE = re.compile(r"[^A-Za-z0-9_+#.-]")
MAX_DEPTH = 8


def escape(text: str) -> str:
    """Escape text for use in HTML content or a double-quoted attribute."""
    return html.escape(text, quote=True)


def slugify(text: str) -> str:
    """A stable anchor id for a heading: lower case, words joined by hyphens."""
    slug = re.sub(r"[^a-z0-9]+", "-", text.lower()).strip("-")
    return slug or "section"


def split_front_matter(source: str) -> Tuple[Dict[str, Any], str, int, Optional[str]]:
    """Split a page into (meta, body, line offset of the body, error message).

    A page with no front matter gives an empty meta. Front matter that is not valid YAML
    or not a mapping gives an empty meta and an error message; the body is still returned.
    """
    source = source.replace("\r\n", "\n").replace("\r", "\n")
    if source.startswith("\ufeff"):
        source = source[1:]
    lines = source.split("\n")
    if not lines or lines[0].strip() != "---":
        return {}, source, 0, None
    for index in range(1, len(lines)):
        if lines[index].strip() in ("---", "..."):
            raw = "\n".join(lines[1:index])
            body = "\n".join(lines[index + 1:])
            try:
                meta = yaml.safe_load(raw)
            except yaml.YAMLError as exc:
                return {}, body, index + 1, "front matter is not valid YAML: %s" % (
                    str(exc).split("\n")[0])
            if meta is None:
                meta = {}
            if not isinstance(meta, dict):
                return {}, body, index + 1, "front matter must be a mapping of keys to values"
            return meta, body, index + 1, None
    return {}, source, 0, "front matter starts with --- but is never closed"


class Document(object):
    """The result of rendering one Markdown body."""

    def __init__(self) -> None:
        self.html = ""
        self.headings = []  # type: List[Dict[str, Any]]  # level, text, id
        self.links = []  # type: List[Dict[str, Any]]  # target, line, kind
        self.text_parts = []  # type: List[str]
        self.title = None  # type: Optional[str]  # text of the first level-1 heading

    @property
    def text(self) -> str:
        return " ".join(part for part in self.text_parts if part)

    @property
    def ids(self) -> List[str]:
        return [heading["id"] for heading in self.headings]


class Block(object):
    """One rendered block. `inner` holds the inline HTML of a paragraph."""

    def __init__(self, kind: str, markup: str, inner: str = "") -> None:
        self.kind = kind
        self.markup = markup
        self.inner = inner


class Renderer(object):
    """Renders one body. `resolve` maps (target, line, kind) to an href or None."""

    def __init__(self, resolve: Optional[Callable[[str, int, str], Optional[str]]] = None,
                 line_offset: int = 0) -> None:
        self.resolve = resolve
        self.line_offset = line_offset
        self.doc = Document()
        self._used_ids = {}  # type: Dict[str, int]
        self._h1_seen = False

    # -- helpers ---------------------------------------------------------------------

    def _link(self, target: str, line: int, kind: str) -> Optional[str]:
        self.doc.links.append({"target": target, "line": line + self.line_offset, "kind": kind})
        if self.resolve is None:
            return target
        return self.resolve(target, line + self.line_offset, kind)

    def inline(self, text: str, line: int, collect: bool = True) -> str:
        position = [0]

        def link(target: str, kind: str) -> Optional[str]:
            # Find the line of a link inside a paragraph that spans several lines.
            found = text.find("(" + target, position[0]) if target else -1
            if found < 0:
                found = text.find("(<" + target, position[0]) if target else -1
            if found >= 0:
                position[0] = found + 1
                return self._link(target, line + text.count("\n", 0, found), kind)
            return self._link(target, line, kind)

        markup = mdinline.render(text, link)
        if collect:
            self.doc.text_parts.append(mdinline.strip_tags(markup))
        return markup

    def _unique_id(self, text: str) -> str:
        base = slugify(text)
        count = self._used_ids.get(base, 0) + 1
        self._used_ids[base] = count
        if count == 1:
            return base
        candidate = "%s-%d" % (base, count)
        while candidate in self._used_ids:
            count += 1
            candidate = "%s-%d" % (base, count)
        self._used_ids[candidate] = 1
        return candidate

    # -- block parsing ---------------------------------------------------------------

    def render(self, body: str) -> Document:
        lines = body.replace("\r\n", "\n").replace("\r", "\n").expandtabs(4).split("\n")
        blocks = self.blocks(lines, 1, 0)
        self.doc.html = "\n".join(block.markup for block in blocks)
        return self.doc

    def blocks(self, lines: List[str], first_line: int, depth: int) -> List[Block]:
        out = []  # type: List[Block]
        index = 0
        total = len(lines)
        while index < total:
            line = lines[index]
            number = first_line + index
            if not line.strip():
                index += 1
                continue
            if depth >= MAX_DEPTH:
                index = self._paragraph(lines, index, number, out, plain=True)
                continue
            fence = FENCE_RE.match(line)
            if fence:
                index = self._fence(lines, index, fence, out)
                continue
            heading = HEADING_RE.match(line)
            if heading or EMPTY_HEADING_RE.match(line):
                if heading and heading.group(2):
                    out.append(self._heading(len(heading.group(1)), heading.group(2), number))
                index += 1
                continue
            if RULE_RE.match(line):
                out.append(Block("hr", "<hr>"))
                index += 1
                continue
            if QUOTE_RE.match(line):
                index = self._quote(lines, index, number, depth, out)
                continue
            if self._table_at(lines, index):
                index = self._table(lines, index, number, out)
                continue
            if LIST_RE.match(line) or EMPTY_ITEM_RE.match(line):
                index = self._list(lines, index, number, depth, out)
                continue
            index = self._paragraph(lines, index, number, out)
        return out

    def _starts_block(self, lines: List[str], index: int) -> bool:
        """True when the line at `index` ends a paragraph that is in progress."""
        line = lines[index]
        if FENCE_RE.match(line) or HEADING_RE.match(line) or RULE_RE.match(line):
            return True
        if QUOTE_RE.match(line) or self._table_at(lines, index):
            return True
        item = LIST_RE.match(line)
        if item:
            marker = item.group(2)
            return marker in ("-", "*", "+") or marker[:-1] == "1"
        return False

    def _paragraph(self, lines: List[str], index: int, number: int, out: List[Block],
                   plain: bool = False) -> int:
        start = index
        index += 1
        while index < len(lines) and lines[index].strip():
            if not plain and self._starts_block(lines, index):
                break
            index += 1
        text = "\n".join(line.strip() for line in lines[start:index])
        inner = self.inline(text, number)
        out.append(Block("p", "<p>%s</p>" % inner, inner))
        return index

    def _heading(self, level: int, text: str, number: int) -> Block:
        inner = self.inline(text, number)
        plain = mdinline.strip_tags(inner)
        if level == 1:
            if self._h1_seen:
                level = 2  # a page has one h1; later ones become sections
            else:
                self._h1_seen = True
                self.doc.title = plain
        anchor = self._unique_id(plain)
        self.doc.headings.append({"level": level, "text": plain, "id": anchor})
        if level == 1:
            markup = '<h1 id="%s">%s</h1>' % (escape(anchor), inner)
        else:
            markup = ('<h%d id="%s">%s <a class="anchor" href="#%s" aria-label="Link to this '
                      'section: %s">#</a></h%d>' % (level, escape(anchor), inner, escape(anchor),
                                                    escape(plain), level))
        return Block("h%d" % level, markup)

    def _fence(self, lines: List[str], index: int, fence: "re.Match[str]",
               out: List[Block]) -> int:
        indent = len(fence.group(1))
        marker = fence.group(2)
        lang = LANG_RE.sub("", fence.group(3) or "").lower()
        close_re = re.compile(r"^ {0,3}%s{%d,}[ \t]*$" % (re.escape(marker[0]), len(marker)))
        body = []  # type: List[str]
        closed = False
        index += 1
        while index < len(lines):
            if close_re.match(lines[index]):
                index += 1
                closed = True
                break
            line = lines[index]
            strip = min(indent, len(line) - len(line.lstrip(" ")))
            body.append(line[strip:])
            index += 1
        while not closed and body and not body[-1].strip():
            body.pop()  # an unclosed fence runs to the end of the text, less blank lines
        code = "\n".join(body)
        self.doc.text_parts.append(code)
        label = lang or "text"
        out.append(Block("code", (
            '<div class="code" data-lang="%s"><div class="code-bar"><span class="code-lang">%s'
            '</span></div><pre tabindex="0"><code class="language-%s">%s</code></pre></div>'
            % (escape(label), escape(label), escape(label), escape(code)))))
        return index

    def _quote(self, lines: List[str], index: int, number: int, depth: int,
               out: List[Block]) -> int:
        inner_lines = []  # type: List[str]
        while index < len(lines) and QUOTE_RE.match(lines[index]):
            stripped = lines[index].lstrip(" ")[1:]
            inner_lines.append(stripped[1:] if stripped.startswith(" ") else stripped)
            index += 1
        first = 0
        while first < len(inner_lines) and not inner_lines[first].strip():
            first += 1
        callout = CALLOUT_RE.match(inner_lines[first].strip()) if first < len(inner_lines) else None
        if callout:
            label = callout.group(1).capitalize()
            kind = CALLOUT_KINDS[callout.group(1).lower()]
            inner_lines[first] = callout.group(2)
            self.doc.text_parts.append(label)
            body = "\n".join(block.markup for block in self.blocks(inner_lines, number, depth + 1))
            out.append(Block("callout", (
                '<aside class="callout callout-%s" role="note"><p class="callout-title">%s</p>'
                '%s</aside>' % (kind, escape(label), body))))
        else:
            body = "\n".join(block.markup for block in self.blocks(inner_lines, number, depth + 1))
            out.append(Block("quote", "<blockquote>%s</blockquote>" % body))
        return index

    # -- tables ----------------------------------------------------------------------

    @staticmethod
    def _cells(line: str) -> List[str]:
        """Split a table row on pipes. `\\|` is a literal pipe, and so is a pipe inside
        an inline code span."""
        text = line.strip()
        if text.startswith("|"):
            text = text[1:]
        cells = []  # type: List[str]
        current = []  # type: List[str]
        position = 0
        while position < len(text):
            char = text[position]
            if char == "\\" and position + 1 < len(text) and text[position + 1] == "|":
                current.append("|")
                position += 2
                continue
            if char == "`":
                end = position
                while end < len(text) and text[end] == "`":
                    end += 1
                close = mdinline.find_code_close(text, end, end - position)
                if close >= 0:
                    span = text[position:close + (end - position)]
                    current.append(span.replace("\\|", "|"))
                    position = close + (end - position)
                    continue
                current.append(text[position:end])
                position = end
                continue
            if char == "|":
                cells.append("".join(current).strip())
                current = []
            else:
                current.append(char)
            position += 1
        tail = "".join(current).strip()
        if tail or not cells:
            cells.append(tail)
        return cells

    def _table_at(self, lines: List[str], index: int) -> bool:
        if index + 1 >= len(lines) or "|" not in lines[index]:
            return False
        delimiter = lines[index + 1]
        if "-" not in delimiter or ("|" not in delimiter and ":" not in delimiter):
            return False
        cells = self._cells(delimiter)
        if not cells or not all(TABLE_DELIM_CELL_RE.match(cell) for cell in cells):
            return False
        return len(cells) == len(self._cells(lines[index]))

    def _table(self, lines: List[str], index: int, number: int, out: List[Block]) -> int:
        header = self._cells(lines[index])
        aligns = []  # type: List[str]
        for cell in self._cells(lines[index + 1]):
            if cell.startswith(":") and cell.endswith(":"):
                aligns.append("center")
            elif cell.endswith(":"):
                aligns.append("right")
            elif cell.startswith(":"):
                aligns.append("left")
            else:
                aligns.append("")
        width = len(header)

        def attr(column: int) -> str:
            return ' class="ta-%s"' % aligns[column] if aligns[column] else ""

        parts = ['<div class="table-wrap" role="region" aria-label="Table" tabindex="0"><table>',
                 "<thead><tr>"]
        for column, cell in enumerate(header):
            parts.append('<th scope="col"%s>%s</th>' % (attr(column), self.inline(cell, number)))
        parts.append("</tr></thead><tbody>")
        base = number - index
        index += 2
        while index < len(lines) and lines[index].strip() and "|" in lines[index]:
            if QUOTE_RE.match(lines[index]) or FENCE_RE.match(lines[index]):
                break
            cells = self._cells(lines[index])
            cells = (cells + [""] * width)[:width]
            parts.append("<tr>")
            for column, cell in enumerate(cells):
                parts.append("<td%s>%s</td>" % (
                    attr(column), self.inline(cell, base + index) if cell else ""))
            parts.append("</tr>")
            index += 1
        parts.append("</tbody></table></div>")
        out.append(Block("table", "".join(parts)))
        return index

    # -- lists -----------------------------------------------------------------------

    @staticmethod
    def _item(line: str) -> Optional[Tuple[int, str, int, str]]:
        """(indent, marker, content column, content) when the line starts a list item."""
        match = LIST_RE.match(line)
        if match:
            indent = len(match.group(1))
            content_column = indent + len(match.group(2)) + len(match.group(3))
            if len(match.group(3)) > 4:  # an item that starts with indented text
                content_column = indent + len(match.group(2)) + 1
            return indent, match.group(2), content_column, line[content_column:]
        match = EMPTY_ITEM_RE.match(line)
        if match:
            indent = len(match.group(1))
            return indent, match.group(2), indent + len(match.group(2)) + 1, ""
        return None

    def _list(self, lines: List[str], index: int, number: int, depth: int,
              out: List[Block]) -> int:
        first = self._item(lines[index])
        assert first is not None
        indent = first[0]
        ordered = first[1][0].isdigit()
        base = number - index
        items = []  # type: List[Tuple[int, List[str]]]
        loose = False
        total = len(lines)

        def sibling(position: int) -> bool:
            item = self._item(lines[position])
            return (item is not None and abs(item[0] - indent) <= 1
                    and item[1][0].isdigit() == ordered)

        while index < total and sibling(index):
            item = self._item(lines[index])
            assert item is not None
            content_column = item[2]
            item_first_line = base + index
            item_lines = [item[3]]
            index += 1
            while index < total:
                line = lines[index]
                if not line.strip():
                    ahead = index
                    while ahead < total and not lines[ahead].strip():
                        ahead += 1
                    if ahead < total and self._lead(lines[ahead]) >= indent + 2:
                        item_lines.extend([""] * (ahead - index))
                        index = ahead
                        loose = True
                        continue
                    break
                lead = self._lead(line)
                if lead >= indent + 2:
                    item_lines.append(line[min(lead, content_column):])
                    index += 1
                    continue
                if self._item(line) is not None or self._starts_block(lines, index):
                    break
                item_lines.append(line.strip())  # a wrapped line of the item's paragraph
                index += 1
            items.append((item_first_line, item_lines))
            ahead = index
            while ahead < total and not lines[ahead].strip():
                ahead += 1
            if ahead < total and ahead > index and sibling(ahead):
                loose = True
                index = ahead
        parts = []  # type: List[str]
        if ordered:
            start = int(first[1][:-1])
            parts.append("<ol>" if start == 1 else '<ol start="%d">' % start)
        else:
            parts.append("<ul>")
        for item_first_line, item_lines in items:
            blocks = self.blocks(item_lines, item_first_line, depth + 1)
            rendered = []  # type: List[str]
            for block in blocks:
                if block.kind == "p" and not loose:
                    rendered.append(block.inner)
                else:
                    rendered.append(block.markup)
            parts.append("<li>%s</li>" % "\n".join(rendered))
        parts.append("</ol>" if ordered else "</ul>")
        out.append(Block("list", "\n".join(parts)))
        return index

    @staticmethod
    def _lead(line: str) -> int:
        return len(line) - len(line.lstrip(" "))


def render(body: str, resolve: Optional[Callable[[str, int, str], Optional[str]]] = None,
           line_offset: int = 0) -> Document:
    """Render a Markdown body (front matter already removed) to a `Document`."""
    return Renderer(resolve, line_offset).render(body)


def render_page(source: str, resolve: Optional[Callable[[str, int, str], Optional[str]]] = None
                ) -> Tuple[Dict[str, Any], Document, Optional[str]]:
    """Split the front matter off a whole page and render the rest."""
    meta, body, offset, error = split_front_matter(source)
    return meta, render(body, resolve, offset), error
