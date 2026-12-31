"""HTML shell shared by every page: head, header, footer and the search dialog."""

import html
from typing import List, Optional, Tuple

from . import brand
from .docs import DOCS_PREFIX, DocsTree
from .urls import Urls

THEME_SCRIPT = (
    "(function(){var d=document.documentElement;d.classList.add('js');"
    "try{var t=localStorage.getItem('theme');"
    "if(t==='light'||t==='dark'){d.setAttribute('data-theme',t);}}catch(e){}})();"
)


def esc(text: object) -> str:
    return html.escape(str(text), quote=True)


class Context(object):
    """What templates need: URL rules, the docs tree and build options."""

    def __init__(self, urls: Urls, docs: DocsTree, repo_url: str = "", app_url: str = "") -> None:
        self.urls = urls
        self.docs = docs
        self.repo_url = repo_url.rstrip("/")
        self.app_url = app_url

    def target(self, target: str) -> str:
        """Turn a navigation target into a site path. `doc:<file.md>` names a docs page
        and falls back to the docs home when that page does not exist."""
        if target.startswith("doc:"):
            source, _, fragment = target[4:].partition("#")
            page = self.docs.pages.get(source)
            if page is None:
                return DOCS_PREFIX
            return page.url_path + ("#" + fragment if fragment else "")
        return target

    def href(self, target: str, current: str) -> str:
        return self.urls.href(self.target(target), current)

    def has_doc(self, source: str) -> bool:
        return source in self.docs.pages


def _is_current(target: str, current: str) -> bool:
    if target == "":
        return current == ""
    return current == target or (target.endswith("/") and current.startswith(target))


def main_links(ctx: Context) -> List[Tuple[str, str]]:
    """The entries of the header as (label, site path). An entry that names a docs page
    which has not been written is left out: in the header it would be a second link to
    the docs home."""
    links = []  # type: List[Tuple[str, str]]
    for label, target in brand.MAIN_NAV:
        if target.startswith("doc:") and not ctx.has_doc(target[4:].partition("#")[0]):
            continue
        links.append((label, ctx.target(target)))
    return links


def header(ctx: Context, current: str) -> str:
    items = []  # type: List[str]
    links = main_links(ctx)
    # One entry is the current one, the most specific: a guide is under Guides and not
    # under Docs as well.
    under = [path for _label, path in links if _is_current(path, current)]
    here = max(under, key=len) if under else None
    for label, path in links:
        mark = ' aria-current="page"' if path == here else ""
        items.append('<li><a href="%s"%s>%s</a></li>' % (
            esc(ctx.urls.href(path, current)), mark, esc(label)))
    return (
        '<a class="skip-link" href="#main">Skip to content</a>\n'
        '<header class="site-header">\n<div class="wrap header-row">\n'
        '<a class="brand" href="%(home)s" aria-label="%(name)s home">%(logo)s'
        '<span class="brand-name">%(name)s</span></a>\n'
        '<button class="nav-toggle" type="button" aria-expanded="false" '
        'aria-controls="site-nav"><span class="nav-toggle-bars" aria-hidden="true"></span>'
        '<span class="visually-hidden">Menu</span></button>\n'
        '<nav id="site-nav" class="site-nav" aria-label="Main">\n<ul>%(items)s</ul>\n</nav>\n'
        '<div class="header-tools">\n'
        '<button class="search-open" type="button" aria-haspopup="dialog" '
        'aria-label="Search documentation" aria-keyshortcuts="/"><span class="search-open-label">Search</span>'
        '<kbd aria-hidden="true">/</kbd></button>\n'
        '<button class="theme-toggle" type="button" aria-label="Switch between light and '
        'dark theme"><span class="theme-icon" aria-hidden="true"></span></button>\n'
        '<a class="btn btn-primary btn-small %(cta_class)s" href="%(start)s">%(cta_label)s</a>\n'
        '</div>\n</div>\n</header>\n'
    ) % {
        "home": esc(ctx.href("", current)),
        "name": esc(brand.PRODUCT),
        "logo": brand.LOGO_MARK,
        "items": "".join(items),
        "start": esc(ctx.app_url or ctx.href("doc:getting-started/index.md", current)),
        "cta_class": "header-login" if ctx.app_url else "header-cta",
        "cta_label": "Sign in" if ctx.app_url else "Get started",
    }


def footer(ctx: Context, current: str) -> str:
    columns = []  # type: List[str]
    for title, links in brand.FOOTER_NAV:
        rows = "".join('<li><a href="%s">%s</a></li>' % (esc(ctx.href(target, current)), esc(label))
                       for label, target in links)
        columns.append('<div class="footer-col"><h2 class="footer-title">%s</h2><ul>%s</ul></div>'
                       % (esc(title), rows))
    return (
        '<footer class="site-footer">\n<div class="wrap">\n<div class="footer-grid">\n'
        '<div class="footer-brand"><a class="brand" href="%(home)s" aria-label="%(name)s home">'
        '%(logo)s<span class="brand-name">%(name)s</span></a>'
        '<p>%(tagline)s.</p></div>\n%(columns)s\n</div>\n'
        '<div class="footer-legal">\n'
        '<p>%(name)s is open source under the Apache-2.0 license. It is a pre-release build '
        'and is not yet production-hardened.</p>\n'
        '</div>\n</div>\n</footer>\n'
    ) % {
        "home": esc(ctx.href("", current)),
        "name": esc(brand.PRODUCT),
        "logo": brand.LOGO_MARK,
        "tagline": esc(brand.TAGLINE),
        "columns": "\n".join(columns),
    }


SEARCH_DIALOG = (
    '<dialog class="search-dialog" id="search-dialog" aria-label="Search">\n'
    '<form method="dialog" class="search-form">\n'
    '<label class="visually-hidden" for="search-input">Search documentation and pages</label>\n'
    '<input id="search-input" class="search-input" type="search" name="q" autocomplete="off" '
    'spellcheck="false" placeholder="Search documentation and pages">\n'
    '<button class="search-close" type="submit" aria-label="Close search">Esc</button>\n'
    '</form>\n'
    '<p class="search-status" id="search-status" role="status" aria-live="polite"></p>\n'
    '<ul class="search-results" id="search-results"></ul>\n'
    '<p class="search-hint"><kbd>&uarr;</kbd><kbd>&darr;</kbd> to move, <kbd>Enter</kbd> to '
    'open, <kbd>Esc</kbd> to close</p>\n'
    '</dialog>\n'
)


def page(ctx: Context, current: str, title: str, description: str, main: str,
         body_class: str = "", scripts: Optional[List[str]] = None, full_title: bool = False,
         main_class: str = "", noindex: bool = False, article_title: str = "") -> str:
    """A complete HTML document. `main` is the markup inside `<main>`."""
    urls = ctx.urls
    head_title = title if full_title else "%s · %s" % (title, brand.PRODUCT)
    head = [
        '<meta charset="utf-8">',
        '<meta name="viewport" content="width=device-width, initial-scale=1">',
        "<title>%s</title>" % esc(head_title),
    ]
    if description:
        head.append('<meta name="description" content="%s">' % esc(description))
    if noindex:
        head.append('<meta name="robots" content="noindex">')
    head.append('<meta name="color-scheme" content="light dark">')
    head.append('<meta property="og:title" content="%s">' % esc(head_title))
    if description:
        head.append('<meta property="og:description" content="%s">' % esc(description))
    head.append('<meta property="og:type" content="%s">' % ("article" if article_title else "website"))
    head.append('<meta name="twitter:card" content="summary">')
    if urls.origin and not urls.relative:
        # A link preview wants the page's full address, which only a known host gives.
        head.append('<link rel="canonical" href="%s">' % esc(urls.absolute(current)))
        head.append('<meta property="og:url" content="%s">' % esc(urls.absolute(current)))
        if article_title and not noindex:
            import json
            # Use the visible headline, without the section or site suffix. A literal
            # '<' could end the script element even when it is inside a JSON string.
            article = {"@context": "https://schema.org", "@type": "Article",
                       "headline": article_title, "description": description,
                       "mainEntityOfPage": urls.absolute(current), "inLanguage": "en"}
            encoded = json.dumps(article, ensure_ascii=False).replace("<", r"\u003c")
            head.append('<script type="application/ld+json">%s</script>' % encoded)
    head.append('<link rel="icon" href="%s" type="image/svg+xml">'
                % esc(urls.href("assets/favicon.svg", current)))
    head.append('<link rel="stylesheet" href="%s">' % esc(urls.href("assets/site.css", current)))
    head.append("<script>%s</script>" % THEME_SCRIPT)
    if urls.relative:  # opened from disk: the index comes as a script, not through fetch
        head.append('<script src="%s" defer></script>' % esc(urls.href("search-index.js", current)))
    for script in ["assets/site.js"] + ["assets/" + name for name in (scripts or [])]:
        head.append('<script src="%s" defer></script>' % esc(urls.href(script, current)))
    return (
        '<!doctype html>\n<html lang="en" data-root="%(root)s" data-search-index="%(index)s">\n'
        '<head>\n%(head)s\n</head>\n<body%(body_class)s>\n%(header)s'
        '<main id="main"%(main_class)s tabindex="-1">\n%(main)s\n</main>\n%(footer)s%(search)s'
        '</body>\n</html>\n'
    ) % {
        "root": esc(urls.root(current)),
        "index": esc(urls.href("search-index.json", current)),
        "head": "\n".join(head),
        "body_class": ' class="%s"' % esc(body_class) if body_class else "",
        "main_class": ' class="%s"' % esc(main_class) if main_class else "",
        "header": header(ctx, current),
        "main": main,
        "footer": footer(ctx, current),
        "search": SEARCH_DIALOG,
    }
