"""Build the whole site: docs, marketing pages, assets, search index, sitemap."""

import hashlib
import json
import os
from typing import Dict, List, Optional
from urllib.parse import urlsplit
from xml.sax.saxutils import escape as xml_escape

from . import brand, checks, components, docslayout, marketing, search
from .docs import DOCS_PREFIX, DocsTree
from .layout import Context
from .urls import Urls, out_file

HERE = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))  # the site/ folder
REPO = os.path.dirname(HERE)
MANIFEST = ".build-manifest.json"
PAGE_SCRIPTS = ("pricing.js",)  # shipped as their own files; the rest are joined into site.js


class BuildError(Exception):
    """The build failed. `problems` lists what is wrong, one line each."""

    def __init__(self, summary: str, problems: List[str]) -> None:
        Exception.__init__(self, summary)
        self.summary = summary
        self.problems = problems


class Config(object):
    def __init__(self, out: Optional[str] = None, base_url: str = "/", relative: bool = False,
                 docs_dir: Optional[str] = None, pages_dir: Optional[str] = None,
                 assets_dir: Optional[str] = None, bench_dir: Optional[str] = None,
                 site_url: str = "", repo_url: str = "", allow_broken_links: bool = False,
                 app_url: str = "") -> None:
        self.out = out or os.path.join(HERE, "dist")
        self.base_url = base_url
        self.relative = relative
        self.docs_dir = docs_dir or os.path.join(REPO, "docs", "site")
        self.pages_dir = pages_dir or os.path.join(HERE, "pages")
        self.assets_dir = assets_dir or os.path.join(HERE, "assets")
        self.bench_dir = bench_dir or os.path.join(REPO, "bench", "results")
        self.site_url = site_url
        self.repo_url = repo_url
        self.app_url = app_url
        self.allow_broken_links = allow_broken_links


class Result(object):
    def __init__(self) -> None:
        self.out = ""
        self.pages = {}  # type: Dict[str, str]  # site path -> HTML
        self.files = {}  # type: Dict[str, bytes]  # output file -> content
        self.docs_pages = 0
        self.marketing_pages = 0
        self.warnings = []  # type: List[str]
        self.broken_links = []  # type: List[str]
        self.notes = []  # type: List[str]
        self.search_entries = 0

    @property
    def html_pages(self) -> int:
        return len(self.pages)


def _read(path: str) -> str:
    with open(path, encoding="utf-8") as handle:
        return handle.read()


def _join_sources(folder: str, extension: str, skip: tuple = ()) -> str:
    """Concatenate the files of a folder in name order."""
    if not os.path.isdir(folder):
        return ""
    parts = []  # type: List[str]
    for name in sorted(os.listdir(folder)):
        if name.endswith(extension) and name not in skip and not name.startswith("."):
            parts.append("/* %s */\n%s" % (name, _read(os.path.join(folder, name)).rstrip() + "\n"))
    return "\n".join(parts)


def _assets(config: Config) -> Dict[str, bytes]:
    files = {}  # type: Dict[str, bytes]
    files["assets/site.css"] = _join_sources(os.path.join(config.assets_dir, "css"), ".css").encode("utf-8")
    js_dir = os.path.join(config.assets_dir, "js")
    files["assets/site.js"] = _join_sources(js_dir, ".js", PAGE_SCRIPTS).encode("utf-8")
    for name in PAGE_SCRIPTS:
        path = os.path.join(js_dir, name)
        if os.path.isfile(path):
            files["assets/" + name] = _read(path).encode("utf-8")
    files["assets/favicon.svg"] = brand.FAVICON_SVG.encode("utf-8")
    # Only the landscape is also used on sign-in. The two marketing covers
    # stay out of the app wheel and the authenticated workspace.
    with open(os.path.join(REPO, "web", "styles", "art", "valley.jpg"), "rb") as image:
        files["assets/valley.jpg"] = image.read()
    for filename in ("ice.jpg", "dune.jpg"):
        with open(os.path.join(HERE, "assets", "art", filename), "rb") as image:
            files["assets/" + filename] = image.read()
    return files


def _sitemap(urls: Urls, site_paths: List[str]) -> str:
    rows = ["<url><loc>%s</loc></url>" % xml_escape(urls.absolute(path)) for path in site_paths]
    return ('<?xml version="1.0" encoding="UTF-8"?>\n'
            '<urlset xmlns="http://www.sitemaps.org/schemas/sitemap/0.9">\n%s\n</urlset>\n'
            % "\n".join(rows))


def _robots(urls: Urls) -> str:
    lines = ["User-agent: *", "Allow: /"]
    if urls.origin:
        lines.append("Sitemap: %s" % urls.absolute("sitemap.xml"))
    return "\n".join(lines) + "\n"


def _workspace_url(value: str) -> str:
    """Only link to a configured workspace. Keep credentials out of generated pages."""
    if not value:
        return ""
    try:
        url = urlsplit(value)
        local = url.scheme == "http" and url.hostname in ("localhost", "127.0.0.1", "::1")
        if ((url.scheme == "https" or local) and url.hostname and url.port != 0
                and url.username is None and not url.query and not url.fragment
                and "\\" not in value and not any(c.isspace() or ord(c) < 32 for c in value)):
            return value
    except ValueError:
        pass
    raise BuildError("Invalid --app-url", [
        "Use an HTTPS workspace URL without credentials, query or fragment. "
        "HTTP is allowed on localhost, 127.0.0.1 and [::1] for local previews."
    ])


def build(config: Config, write: bool = True) -> Result:
    """Build the site. Raises `BuildError` on broken links (unless allowed) and on
    content errors. With `write=False` nothing touches the disk."""
    result = Result()
    result.out = config.out
    urls = Urls(config.base_url, config.relative, config.site_url)
    docs = DocsTree(config.docs_dir).load()
    ctx = Context(urls, docs, config.repo_url, _workspace_url(config.app_url))

    assets = _assets(config)
    for name, content in assets.items():
        if name.endswith((".css", ".js")):
            urls.versions[name] = hashlib.sha256(content).hexdigest()[:10]
    result.files.update(assets)
    for rel, path in sorted(docs.assets.items()):
        with open(path, "rb") as handle:
            result.files[DOCS_PREFIX + rel] = handle.read()

    docs.render_all(urls)
    result.warnings.extend(docs.warnings)
    errors = list(docs.errors)
    entries = []  # type: List[dict]

    pages = marketing.load_pages(config.pages_dir)
    blocks = components.Components(ctx, config)
    for page in pages:
        if page.site_path in result.pages:
            errors.append("%s: two pages build to /%s" % (page.name, page.site_path))
            continue
        markup = marketing.render(ctx, page, blocks)
        result.pages[page.site_path] = markup
        result.marketing_pages += 1
        if not page.noindex:
            entries.append(search.entry_from_html(page.site_path, page.title, "Site",
                                                  page.description, markup))
    errors.extend(blocks.errors)
    result.warnings.extend(blocks.warnings)

    for page in docs.ordered_all():
        if page.url_path in result.pages:
            errors.append("%s: a site page already builds to /%s" % (
                docs.source_name(page.src_rel), page.url_path))
            continue
        result.pages[page.url_path] = docslayout.render_page(ctx, page)
        result.docs_pages += 1
        assert page.doc is not None
        headings = [[heading["text"], heading["id"]] for heading in page.doc.headings
                    if heading["level"] in (2, 3)]
        entries.append(search.entry(page.url_path, page.title, page.section_title or "Docs",
                                    page.description, headings, page.doc.text))
    if DOCS_PREFIX not in result.pages:
        result.pages[DOCS_PREFIX] = docslayout.render_home(ctx)
        entries.append(search.entry(DOCS_PREFIX, "Documentation", "Docs", "", [], ""))

    if errors:
        raise BuildError("%d content error%s" % (len(errors), "" if len(errors) == 1 else "s"),
                         errors)

    result.search_entries = len(entries)
    index_json = search.dump(entries)
    result.files["search-index.json"] = index_json.encode("utf-8")
    if config.relative:  # a page opened from disk cannot fetch JSON, so ship a script too
        result.files["search-index.js"] = ("window.__searchIndex=" + index_json + ";\n").encode("utf-8")
    for site_path, markup in result.pages.items():
        result.files[out_file(site_path)] = markup.encode("utf-8")
    listed = sorted(path for path in result.pages if not path.endswith(".html"))
    result.files["sitemap.xml"] = _sitemap(urls, listed).encode("utf-8")
    result.files["robots.txt"] = _robots(urls).encode("utf-8")
    if not urls.origin and not urls.relative:
        result.notes.append("sitemap.xml lists paths without a host; pass --site-url "
                            "https://your.host to write full URLs")

    broken = list(docs.broken)
    broken.extend(checks.check_site(result.pages, set(result.files), urls, docs.reported))
    result.broken_links = broken
    if broken and not config.allow_broken_links:
        raise BuildError("%d broken internal link%s" % (len(broken), "" if len(broken) == 1 else "s"),
                         broken)
    if write:
        _write(config.out, result.files)
    return result


def _write(out: str, files: Dict[str, bytes]) -> None:
    """Write the output files and remove files an earlier build wrote that this one did
    not. Only files named in the earlier build's manifest are ever removed."""
    os.makedirs(out, exist_ok=True)
    manifest_path = os.path.join(out, MANIFEST)
    previous = []  # type: List[str]
    if os.path.isfile(manifest_path):
        try:
            previous = json.loads(_read(manifest_path)).get("files", [])
        except (ValueError, OSError):
            previous = []
    for name in sorted(files):
        path = os.path.join(out, *name.split("/"))
        os.makedirs(os.path.dirname(path), exist_ok=True)
        with open(path, "wb") as handle:
            handle.write(files[name])
    for name in previous:
        if not isinstance(name, str) or name in files or name.startswith(("/", "..")) or ".." in name.split("/"):
            continue
        path = os.path.join(out, *name.split("/"))
        if os.path.isfile(path):
            os.remove(path)
            folder = os.path.dirname(path)
            while folder != out and os.path.isdir(folder) and not os.listdir(folder):
                os.rmdir(folder)
                folder = os.path.dirname(folder)
    with open(manifest_path, "w", encoding="utf-8") as handle:
        json.dump({"files": sorted(files)}, handle, indent=0)
        handle.write("\n")
