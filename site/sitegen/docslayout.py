"""The documentation layout: sidebar, breadcrumbs, article, table of contents, pager."""

from typing import List, Optional

from . import brand, layout
from .docs import DOCS_PREFIX, NavNode, Page
from .layout import Context, esc

# About how many characters of a page's title a search result shows.
TITLE_LENGTH = 65


def _nav_link(ctx: Context, node_title: str, page: Page, current: Optional[Page]) -> str:
    mark = ' aria-current="page"' if page is current else ""
    here = current.url_path if current is not None else DOCS_PREFIX
    return '<a href="%s"%s>%s</a>' % (esc(ctx.urls.href(page.url_path, here)), mark,
                                      esc(node_title))


def _nav_node(ctx: Context, node: NavNode, current: Optional[Page], depth: int) -> str:
    if not node.is_group:
        assert node.page is not None
        return "<li>%s</li>" % _nav_link(ctx, node.title, node.page, current)
    rows = []  # type: List[str]
    if node.page is not None:
        label = "Overview" if node.page.title == node.title else node.page.title
        rows.append("<li>%s</li>" % _nav_link(ctx, label, node.page, current))
    for child in node.children:
        rows.append(_nav_node(ctx, child, current, depth + 1))
    is_open = node.contains(current)
    return (
        '<li class="nav-group nav-depth-%d"><details%s><summary>%s</summary><ul>%s</ul>'
        '</details></li>' % (depth, " open" if is_open else "", esc(node.title), "".join(rows)))


def sidebar(ctx: Context, current: Optional[Page]) -> str:
    here = current.url_path if current is not None else DOCS_PREFIX
    home_mark = ' aria-current="page"' if here == DOCS_PREFIX else ""
    rows = ['<li><a href="%s"%s>Documentation home</a></li>' % (
        esc(ctx.urls.href(DOCS_PREFIX, here)), home_mark)]
    for node in ctx.docs.nav:
        rows.append(_nav_node(ctx, node, current, 0))
    return (
        '<aside class="docs-sidebar" id="docs-sidebar">\n'
        '<nav class="docs-nav" aria-label="Documentation">\n<ul>%s</ul>\n</nav>\n</aside>\n'
        % "\n".join(rows))


def toc(page: Page) -> str:
    assert page.doc is not None
    entries = [heading for heading in page.doc.headings if heading["level"] in (2, 3)]
    if len(entries) < 2:
        return ""
    rows = []  # type: List[str]
    for heading in entries:
        rows.append('<li class="toc-l%d"><a href="#%s">%s</a></li>' % (
            heading["level"], esc(heading["id"]), esc(heading["text"])))
    return (
        '<nav class="toc" aria-label="On this page">\n<h2 class="toc-title">On this page</h2>\n'
        '<ul>%s</ul>\n</nav>\n' % "".join(rows))


def breadcrumbs(ctx: Context, page: Optional[Page], title: str) -> str:
    here = page.url_path if page is not None else DOCS_PREFIX
    rows = []  # type: List[str]
    if here != DOCS_PREFIX:
        rows.append('<li><a href="%s">Docs</a></li>' % esc(ctx.urls.href(DOCS_PREFIX, here)))
    for crumb_title, crumb_path in (page.crumbs if page is not None else []):
        if crumb_path is not None:
            rows.append('<li><a href="%s">%s</a></li>' % (
                esc(ctx.urls.href(crumb_path, here)), esc(crumb_title)))
        else:
            rows.append("<li>%s</li>" % esc(crumb_title))
    if page is not None and page.crumb_title:
        title = page.crumb_title
    rows.append('<li aria-current="page">%s</li>' % esc(title))
    return '<nav class="breadcrumbs" aria-label="Breadcrumb"><ol>%s</ol></nav>\n' % "".join(rows)


def pager(ctx: Context, page: Page) -> str:
    parts = []  # type: List[str]
    for label, other, css in (("Previous", page.prev, "pager-prev"), ("Next", page.next, "pager-next")):
        if other is None:
            parts.append('<span class="%s"></span>' % css)
            continue
        parts.append('<a class="%s" href="%s" rel="%s"><span class="pager-label">%s</span>'
                     '<span class="pager-title">%s</span></a>' % (
                         css, esc(ctx.urls.href(other.url_path, page.url_path)),
                         "prev" if label == "Previous" else "next", label, esc(other.title)))
    return '<nav class="pager" aria-label="Previous and next page">%s</nav>\n' % "".join(parts)


def source_line(ctx: Context, page: Page) -> str:
    source = ctx.docs.source_name(page.src_rel)
    if ctx.repo_url:
        link = '<a href="%s/edit/main/%s" rel="noopener noreferrer"><code>%s</code></a>' % (
            esc(ctx.repo_url), esc(source), esc(source))
    else:
        link = "<code>%s</code>" % esc(source)
    return '<p class="page-source">Edit this page: %s</p>\n' % link


def _frame(ctx: Context, current: Optional[Page], article: str, aside: str) -> str:
    return (
        '<div class="docs-layout wrap">\n'
        '<button class="docs-nav-toggle" type="button" aria-expanded="false" '
        'aria-controls="docs-sidebar">Browse the docs</button>\n'
        '%s<div class="docs-main">\n%s</div>\n%s</div>'
        % (sidebar(ctx, current), article, '<div class="docs-aside">\n%s</div>\n' % aside))


def render_page(ctx: Context, page: Page) -> str:
    assert page.doc is not None
    heading_id = ""
    if page.heading_html and page.doc.headings:
        heading_id = ' id="%s"' % esc(page.doc.headings[0]["id"])
    heading = page.heading_html or esc(page.title)
    lead = '<p class="lead">%s</p>\n' % esc(page.description) if page.description else ""
    is_guide = page.folder == "siem" and not page.is_index
    article = (
        '%s<article class="prose">\n<header class="page-header">\n<h1%s>%s</h1>\n%s</header>\n'
        '%s\n</article>\n%s%s'
        % (breadcrumbs(ctx, page, page.title), heading_id, heading, lead, page.content_html,
           "" if page.folder == "siem" else source_line(ctx, page), pager(ctx, page)))
    title = page.title
    if page.section_title and page.section_title != page.title:
        with_section = "%s · %s" % (page.title, page.section_title)
        # Past the length a search result shows, the section's name would push the product's
        # name, or the end of the page's own, out of sight. The page's name matters more.
        if len("%s · %s" % (with_section, brand.PRODUCT)) <= TITLE_LENGTH:
            title = with_section
    return layout.page(ctx, page.url_path, title, page.description,
                       _frame(ctx, page, article, toc(page)), body_class="is-docs",
                       article_title=page.title if is_guide else "")


def render_home(ctx: Context) -> str:
    """The docs landing page used when `docs/site/index.md` does not exist."""
    cards = []  # type: List[str]
    for node in ctx.docs.section_nodes():
        first = node.page
        if first is None:
            stack = list(node.children)
            while stack and first is None:
                child = stack.pop(0)
                first = child.page
                stack = child.children + stack
        if first is None:
            continue
        count = sum(1 for page in ctx.docs.pages.values()
                    if page.src_rel.startswith(node.key + "/"))
        blurb = node.page.description if node.page is not None else ""
        cards.append(
            '<li class="card"><h2 class="card-title"><a href="%s">%s</a></h2>%s'
            '<p class="card-meta">%d %s</p></li>' % (
                esc(ctx.urls.href(first.url_path, DOCS_PREFIX)), esc(node.title),
                "<p>%s</p>" % esc(blurb) if blurb else "", count,
                "page" if count == 1 else "pages"))
    if cards:
        body = '<ul class="card-grid docs-sections">%s</ul>' % "\n".join(cards)
    else:
        body = ('<p>No documentation pages are in this build yet. Pages are written as '
                'Markdown under <code>docs/site/</code> and appear here on the next build.</p>')
    description = "Guides and reference for running, querying and extending %s." % "Trailgrep"
    article = (
        '%s<article class="prose">\n<header class="page-header">\n<h1>Documentation</h1>\n'
        '<p class="lead">%s</p>\n</header>\n%s\n</article>\n'
        % (breadcrumbs(ctx, None, "Docs"), esc(description), body))
    return layout.page(ctx, DOCS_PREFIX, "Documentation", description,
                       _frame(ctx, None, article, ""), body_class="is-docs")
