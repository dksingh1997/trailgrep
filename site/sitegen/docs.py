"""Load the Markdown tree under `docs/site/` and work out pages, navigation and links."""

import os
import posixpath
import re
from typing import Any, Dict, List, Optional, Set, Tuple

from . import markdown, mdinline
from .urls import Urls, split_target

# Folder -> section title, in navigation order (docs/spec/docs-style.md).
SECTIONS = [
    ("overview", "What and why"),
    ("getting-started", "Getting started"),
    ("ingestion", "Collect: data ingestion"),
    ("transform", "Transform and enrich"),
    ("query", "Query and analysis"),
    ("detections", "Detections and alerting"),
    ("triage", "Triage: alerts, cases, entities"),
    ("dashboards", "Dashboards"),
    ("reports", "Scheduled reports"),
    ("compliance", "Compliance evidence"),
    ("respond", "Respond: playbooks"),
    ("system-indexes", "Built-in indexes"),
    ("operations", "Operations"),
    ("admin", "Administration"),
    ("ai", "MCP and AI security operations"),
    ("api", "Developer tools"),
    ("cli", "Command line"),
    ("sdk", "Python SDK"),
    ("use-cases", "Use cases"),
]
SECTION_TITLES = dict(SECTIONS)
SECTION_ORDER = dict((name, index) for index, (name, _title) in enumerate(SECTIONS))
DEFAULT_ORDER = 1000
DOCS_PREFIX = "docs/"
ASSET_DIR = "_assets"


def pretty_name(name: str) -> str:
    """`first-source` -> `First source`."""
    words = re.sub(r"[-_]+", " ", name).strip()
    return words[:1].upper() + words[1:] if words else name


class Page(object):
    """One Markdown page."""

    def __init__(self, src_rel: str, src_path: str) -> None:
        self.src_rel = src_rel  # posix path relative to the docs root, e.g. query/syntax.md
        self.src_path = src_path
        self.is_index = posixpath.basename(src_rel) == "index.md"
        folder = posixpath.dirname(src_rel)
        stem = posixpath.basename(src_rel)[:-3]
        if self.is_index:
            self.url_path = DOCS_PREFIX + (folder + "/" if folder else "")
        else:
            self.url_path = DOCS_PREFIX + (folder + "/" if folder else "") + stem + "/"
        self.folder = folder
        self.stem = stem
        self.meta = {}  # type: Dict[str, Any]
        self.body = ""
        self.body_offset = 0
        self.title = pretty_name(stem if not self.is_index else (posixpath.basename(folder) or "docs"))
        self.description = ""
        self.order = DEFAULT_ORDER  # type: float
        self.doc = None  # type: Optional[markdown.Document]
        self.content_html = ""
        self.heading_html = ""
        self.crumbs = []  # type: List[Tuple[str, Optional[str]]]  # (title, site path)
        self.crumb_title = ""  # the last breadcrumb; a section's landing page shows the section
        self.section_title = ""
        self.prev = None  # type: Optional[Page]
        self.next = None  # type: Optional[Page]

    @property
    def section(self) -> str:
        return self.src_rel.split("/")[0] if "/" in self.src_rel else ""


class NavNode(object):
    """A navigation entry: a page, or a group with a title, an optional landing page and
    children."""

    def __init__(self, title: str, page: Optional[Page] = None, key: str = "",
                 order: float = DEFAULT_ORDER) -> None:
        self.title = title
        self.page = page
        self.key = key
        self.order = order
        self.children = []  # type: List[NavNode]
        self.is_group = False

    def contains(self, page: Optional[Page]) -> bool:
        if page is None:
            return False
        if self.page is page:
            return True
        return any(child.contains(page) for child in self.children)


class DocsTree(object):
    def __init__(self, root: str) -> None:
        self.root = root
        self.pages = {}  # type: Dict[str, Page]  # src_rel -> page
        self.assets = {}  # type: Dict[str, str]  # rel path -> absolute path
        self.nav = []  # type: List[NavNode]
        self.ordered = []  # type: List[Page]
        self.warnings = []  # type: List[str]
        self.errors = []  # type: List[str]
        self.broken = []  # type: List[str]
        self.reported = set()  # type: Set[Tuple[str, str]]  # (site path, href) already listed
        self._fragment_checks = []  # type: List[Tuple[Page, int, str, Page, str, str]]

    # -- loading ---------------------------------------------------------------------

    def load(self) -> "DocsTree":
        if not os.path.isdir(self.root):
            return self
        for folder, dirnames, filenames in os.walk(self.root):
            dirnames.sort()
            rel_folder = os.path.relpath(folder, self.root).replace(os.sep, "/")
            rel_folder = "" if rel_folder == "." else rel_folder
            in_assets = rel_folder == ASSET_DIR or rel_folder.startswith(ASSET_DIR + "/")
            dirnames[:] = [name for name in dirnames
                           if not name.startswith(".") and (in_assets or name == ASSET_DIR
                                                           or not name.startswith("_"))]
            for name in sorted(filenames):
                if name.startswith("."):
                    continue
                rel = posixpath.join(rel_folder, name) if rel_folder else name
                path = os.path.join(folder, name)
                if in_assets:
                    self.assets[rel] = path
                elif name.endswith(".md") and not name.startswith("_"):
                    self._load_page(rel, path)
        self._check_duplicates()
        self._build_nav()
        return self

    def _load_page(self, rel: str, path: str) -> None:
        page = Page(rel, path)
        try:
            with open(path, encoding="utf-8") as handle:
                source = handle.read()
        except (OSError, UnicodeDecodeError) as exc:
            self.warnings.append("%s: skipped, cannot read (%s)" % (self.source_name(rel), exc))
            return
        meta, body, offset, error = markdown.split_front_matter(source)
        if error:
            self.warnings.append("%s: %s" % (self.source_name(rel), error))
        elif not meta:
            self.warnings.append("%s: no front matter (title, description, order)"
                                 % self.source_name(rel))
        page.meta, page.body, page.body_offset = meta, body, offset
        title = meta.get("title")
        if isinstance(title, (str, int, float)) and str(title).strip():
            page.title = str(title).strip()
        else:
            match = re.search(r"^ {0,3}#[ \t]+(.+?)[ \t]*#*[ \t]*$", body, re.MULTILINE)
            if match:
                page.title = mdinline.strip_tags(mdinline.render(match.group(1)))
        description = meta.get("description")
        if isinstance(description, str):
            page.description = " ".join(description.split())
        order = meta.get("order")
        if isinstance(order, (int, float)) and not isinstance(order, bool):
            page.order = order
        elif order is not None:
            self.warnings.append("%s: order must be a number, got %r"
                                 % (self.source_name(rel), order))
        self.pages[rel] = page

    def source_name(self, rel: str) -> str:
        """The path shown in messages and in the "edit this page" line."""
        return posixpath.join("docs/site", rel)

    def _check_duplicates(self) -> None:
        seen = {}  # type: Dict[str, str]
        for rel in sorted(self.pages):
            url = self.pages[rel].url_path
            if url in seen:
                self.errors.append("%s and %s both build to /%s" % (
                    self.source_name(seen[url]), self.source_name(rel), url))
                del self.pages[rel]
            else:
                seen[url] = rel

    # -- navigation ------------------------------------------------------------------

    def _folder_node(self, folder: str, top: bool) -> NavNode:
        name = posixpath.basename(folder)
        index = self.pages.get(folder + "/index.md")
        if top and name in SECTION_TITLES:
            title = SECTION_TITLES[name]
        elif index is not None:
            title = index.title
        else:
            title = pretty_name(name)
        order = index.order if index is not None else DEFAULT_ORDER
        node = NavNode(title, index, folder, order)
        node.is_group = True
        entries = []  # type: List[NavNode]
        subfolders = set()
        for rel, page in self.pages.items():
            if not rel.startswith(folder + "/"):
                continue
            rest = rel[len(folder) + 1:]
            if "/" in rest:
                subfolders.add(folder + "/" + rest.split("/")[0])
            elif not page.is_index:
                entries.append(NavNode(page.title, page, rel, page.order))
        for subfolder in subfolders:
            entries.append(self._folder_node(subfolder, False))
        entries.sort(key=lambda entry: (entry.order, entry.title.lower(), entry.key))
        node.children = entries
        return node

    def _build_nav(self) -> None:
        top_pages = []  # type: List[NavNode]
        folders = set()
        for rel, page in self.pages.items():
            if "/" in rel:
                folders.add(rel.split("/")[0])
            elif not page.is_index:
                top_pages.append(NavNode(page.title, page, rel, page.order))
        top_pages.sort(key=lambda entry: (entry.order, entry.title.lower(), entry.key))
        sections = [self._folder_node(folder, True) for folder in folders]
        sections.sort(key=lambda node: (SECTION_ORDER.get(node.key, len(SECTIONS)), node.order,
                                        node.title.lower(), node.key))
        self.nav = top_pages + sections
        ordered = []  # type: List[Page]
        home = self.pages.get("index.md")
        if home is not None:
            home.crumbs = []
            ordered.append(home)

        def walk(node: NavNode, trail: List[Tuple[str, Optional[str]]], section: str) -> None:
            if node.page is not None:
                node.page.crumbs = list(trail)
                node.page.crumb_title = node.title
                node.page.section_title = section
                ordered.append(node.page)
            if node.is_group:
                here = trail + [(node.title, node.page.url_path if node.page else None)]
                for child in node.children:
                    walk(child, here, section)

        for node in self.nav:
            walk(node, [], node.title if node.is_group else "")
        self.ordered = ordered
        for position, page in enumerate(ordered):
            page.prev = ordered[position - 1] if position > 0 else None
            page.next = ordered[position + 1] if position + 1 < len(ordered) else None

    # -- rendering -------------------------------------------------------------------

    def _lookup(self, base_folder: str, path: str) -> Tuple[Optional[Page], Optional[str]]:
        """Find the page or asset a relative path points at: (page, asset rel path)."""
        if path.startswith("/"):
            resolved = posixpath.normpath(path.lstrip("/"))
        else:
            resolved = posixpath.normpath(posixpath.join(base_folder, path))
        if resolved.startswith(".."):
            return None, None
        if resolved == ".":
            resolved = ""
        candidates = [resolved]
        if not resolved.endswith(".md"):
            candidates += [resolved + ".md", posixpath.join(resolved, "index.md")]
        for candidate in candidates:
            if candidate in self.pages:
                return self.pages[candidate], None
        if resolved in self.assets:
            return None, resolved
        return None, None

    def render_page(self, page: Page, urls: Urls) -> None:
        """Render one page's body, rewriting links to built URLs and noting bad ones."""
        where = self.source_name(page.src_rel)

        def resolve(target: str, line: int, kind: str) -> Optional[str]:
            if mdinline.is_external(target):
                return target
            path, fragment = split_target(target)
            if path == "":
                self._fragment_checks.append((page, line, target, page, fragment, "#" + fragment))
                return "#" + fragment
            if path.startswith("/") and not path.startswith("/docs/"):
                # A link to a page outside the docs; the whole-site check verifies it.
                return urls.href(path.lstrip("/") + ("#" + fragment if fragment else ""),
                                 page.url_path)
            if path.startswith("/docs/"):
                path = path[len("/docs"):]
            found, asset = self._lookup(page.folder, path)
            if asset is not None:
                return urls.href(DOCS_PREFIX + asset, page.url_path)
            if found is None:
                what = "image" if kind == "image" else "link"
                self.broken.append('%s:%d: %s to "%s": no such %s' % (
                    where, line, what, target, "file" if kind == "image" else "page"))
                return None
            href = urls.href(found.url_path + ("#" + fragment if fragment else ""), page.url_path)
            if fragment:
                self._fragment_checks.append((page, line, target, found, fragment, href))
            return href

        document = markdown.render(page.body, resolve, page.body_offset)
        page.doc = document
        content = document.html
        page.heading_html = ""
        if content.startswith("<h1 "):
            end = content.index("</h1>")
            page.heading_html = content[content.index(">") + 1:end]
            content = content[end + len("</h1>"):].lstrip("\n")
        page.content_html = content

    def render_all(self, urls: Urls) -> None:
        for page in self.ordered_all():
            self.render_page(page, urls)
        for page, line, target, found, fragment, href in self._fragment_checks:
            assert found.doc is not None
            if fragment not in found.doc.ids:
                self.reported.add((page.url_path, href))
                self.broken.append('%s:%d: link to "%s": no heading with id "%s" in %s' % (
                    self.source_name(page.src_rel), line, target, fragment,
                    self.source_name(found.src_rel)))
        self._fragment_checks = []

    def ordered_all(self) -> List[Page]:
        """Every page: navigation order first, then anything the navigation missed."""
        seen = set(id(page) for page in self.ordered)
        rest = [self.pages[rel] for rel in sorted(self.pages) if id(self.pages[rel]) not in seen]
        return self.ordered + rest

    def section_nodes(self) -> List[NavNode]:
        return [node for node in self.nav if node.is_group]
