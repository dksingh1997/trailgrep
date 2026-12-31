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
                 app_url: str = "", release: bool = False) -> None:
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
        self.release = release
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
    # The same bundled illustration appears on the public homepage and sign-in.
    with open(os.path.join(REPO, "web", "styles", "art", "lake.jpg"), "rb") as image:
        files["assets/lake.jpg"] = image.read()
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


def _public_url(value: str, option: str, host_only: bool) -> str:
    """An address that is written into every page: where the source is (`--repo-url`)
    or the host of the site (`--site-url`). HTTPS, without a name and password, a query
    or a fragment; the host of a site has no path, and may be this machine over HTTP
    for a local preview. Empty stays empty."""
    if not value:
        return ""
    try:
        url = urlsplit(value)
        local = (host_only and url.scheme == "http"
                 and url.hostname in ("localhost", "127.0.0.1", "::1"))
        if ((url.scheme == "https" or local) and url.hostname and url.port != 0
                and url.username is None and not url.query and not url.fragment
                and "\\" not in value and (not host_only or url.path in ("", "/"))
                and not any(c.isspace() or ord(c) < 32 for c in value)):
            return value
    except ValueError:
        pass
    raise BuildError("Invalid %s" % option, [
        "Use an HTTPS address without credentials, query or fragment%s."
        % (": the host of the published site, without a path. HTTP is allowed on localhost, "
           "127.0.0.1 and [::1] for local previews" if host_only else "")])


def _release(config: Config, urls: Urls, repo_url: str) -> None:
    """A build that is to be published says where it is published and where its source
    is. Without the host, sitemap.xml lists paths only and no page has a canonical link;
    without the repository, the Open source page cannot link to the source."""
    missing = []  # type: List[str]
    if not urls.origin.startswith("https://"):
        missing.append("--site-url https://your.host: the host name of the published site, for "
                       "sitemap.xml, robots.txt, canonical links and og:url")
    if not repo_url:
        missing.append("--repo-url https://github.com/owner/name: the public repository, for "
                       "the Open source page and the edit-this-page links")
    if config.relative:
        missing.append("--relative writes a site that is opened from disk: leave it out")
    if config.allow_broken_links:
        missing.append("--allow-broken-links writes a site with broken links: leave it out")
    if missing:
        raise BuildError("A release build needs more", missing)


def build(config: Config, write: bool = True) -> Result:
    """Build the site. Raises `BuildError` on broken links (unless allowed) and on
    content errors. With `write=False` nothing touches the disk."""
    result = Result()
    result.out = config.out
    site_url = _public_url(config.site_url, "--site-url", host_only=True)
    repo_url = _public_url(config.repo_url, "--repo-url", host_only=False)
    urls = Urls(config.base_url, config.relative, site_url)
    if config.release:
        _release(config, urls, repo_url)
    docs = DocsTree(config.docs_dir).load()
    ctx = Context(urls, docs, repo_url, _workspace_url(config.app_url))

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
