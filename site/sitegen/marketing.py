"""Marketing pages: HTML fragments with front matter under `site/pages/`.

A page file looks like this:

    ---
    title: Pricing
    description: One sentence for search engines and the search index.
    path: /pricing/
    ---
    <section class="band"> ... </section>

Three things are expanded in the body:

- `href="@/pricing/"` and `href="@doc:query/index.md"` become built URLs. A `doc:` link
  to a page that has not been written points at the docs home instead.
- `{{ name }}` or `{{ name argument }}` inserts a generated component (see components.py).
- `{{ code query "Title" }}` ... `{{ endcode }}` wraps literal text in a code block. The
  text is escaped, so it is written as plain text, not as HTML.

A block with the attribute `data-reveal` fades in the first time it scrolls into view;
`data-reveal-delay="1"` to `"4"` staggers neighbours by 80 ms each. Without JavaScript,
or when the reader asks for reduced motion, such a block is simply visible. The rules are
in assets/css/20-base.css and the script in assets/js/30-ui.js.
"""

import os
import re
from typing import Any, Dict, List

from . import layout, markdown
from .layout import Context, esc

LINK_RE = re.compile(r'\b(href|src)="@([^"]*)"')
CODE_RE = re.compile(
    r'\{\{\s*code\s+([A-Za-z0-9_+-]+)(?:\s+"([^"]*)")?\s*\}\}\n(.*?)\n?[ \t]*\{\{\s*endcode\s*\}\}',
    re.DOTALL)
COMPONENT_RE = re.compile(r"\{\{\s*([a-z][a-z0-9_]*)(?:\s+([^}]*?))?\s*\}\}")


class MarketingPage(object):
    def __init__(self, name: str, meta: Dict[str, Any], body: str) -> None:
        self.name = name
        self.meta = meta
        self.body = body
        path = str(meta.get("path") or "/" + os.path.splitext(name)[0] + "/")
        self.site_path = path.lstrip("/")
        self.title = str(meta.get("title") or os.path.splitext(name)[0])
        self.description = " ".join(str(meta.get("description") or "").split())
        scripts = meta.get("scripts") or []
        self.scripts = [str(item) for item in scripts] if isinstance(scripts, list) else []
        self.full_title = bool(meta.get("full_title"))
        self.noindex = bool(meta.get("noindex"))
        self.main_class = str(meta.get("main_class") or "")


def load_pages(folder: str) -> List[MarketingPage]:
    pages = []  # type: List[MarketingPage]
    if not os.path.isdir(folder):
        return pages
    for name in sorted(os.listdir(folder)):
        if not name.endswith(".html") or name.startswith((".", "_")):
            continue
        with open(os.path.join(folder, name), encoding="utf-8") as handle:
            source = handle.read()
        meta, body, _offset, error = markdown.split_front_matter(source)
        if error:
            raise ValueError("%s: %s" % (name, error))
        pages.append(MarketingPage(name, meta, body))
    return pages


def code_block(language: str, code: str, title: str = "") -> str:
    """The same markup the Markdown renderer writes for a fenced block, with an optional
    window title."""
    label = '<span class="code-lang">%s</span>' % esc(language)
    if title:
        label = '<span class="code-title">%s</span>%s' % (esc(title), label)
    return (
        '<div class="code%s" data-lang="%s"><div class="code-bar">%s</div>'
        '<pre tabindex="0"><code class="language-%s">%s</code></pre></div>'
        % (" code-window" if title else "", esc(language), label, esc(language), esc(code)))


def expand_links(ctx: Context, markup: str, current: str) -> str:
    def replace(match: "re.Match[str]") -> str:
        target = match.group(2)
        if target.startswith("/"):
            target = target[1:]
        return '%s="%s"' % (match.group(1), esc(ctx.href(target, current)))

    return LINK_RE.sub(replace, markup)


def render(ctx: Context, page: MarketingPage, components: Any) -> str:
    current = page.site_path
    blocks = []  # type: List[str]

    def stash_code(match: "re.Match[str]") -> str:
        blocks.append(code_block(match.group(1), match.group(3), match.group(2) or ""))
        return "\x00code%d\x00" % (len(blocks) - 1)

    body = CODE_RE.sub(stash_code, page.body)

    def component(match: "re.Match[str]") -> str:
        return components.render(match.group(1), match.group(2) or "", current, page.name)

    body = COMPONENT_RE.sub(component, body)
    body = expand_links(ctx, body, current)
    body = re.sub(r"\x00code(\d+)\x00", lambda match: blocks[int(match.group(1))], body)
    return layout.page(ctx, current, page.title, page.description, body.strip(),
                       body_class="is-marketing", scripts=page.scripts,
                       full_title=page.full_title, main_class=page.main_class,
                       noindex=page.noindex)
