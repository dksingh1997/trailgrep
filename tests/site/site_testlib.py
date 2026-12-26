"""Shared helpers for the site tests: paths, builds and a small HTML reader."""

import os
import shutil
import sys
from html.parser import HTMLParser

HERE = os.path.dirname(os.path.abspath(__file__))
REPO = os.path.dirname(os.path.dirname(HERE))
SITE = os.path.join(REPO, "site")
FIXTURE_DOCS = os.path.join(HERE, "fixtures", "docs")

if SITE not in sys.path:
    sys.path.insert(0, SITE)

from sitegen import builder  # noqa: E402

VOID = {"area", "base", "br", "col", "embed", "hr", "img", "input", "link", "meta", "param",
        "source", "track", "wbr"}


def config(out, docs=FIXTURE_DOCS, **options):
    """A build configuration that reads the real pages and assets but fixture docs, and
    never reads the repository's benchmark results."""
    options.setdefault("bench_dir", os.path.join(str(out), "no-bench-results"))
    return builder.Config(out=str(out), docs_dir=str(docs), **options)


def build(out, docs=FIXTURE_DOCS, write=True, **options):
    return builder.build(config(out, docs, **options), write=write)


def copy_docs(target):
    """A private copy of the fixture docs that a test may change."""
    shutil.copytree(FIXTURE_DOCS, str(target))
    return str(target)


def write(path, text):
    os.makedirs(os.path.dirname(str(path)), exist_ok=True)
    with open(str(path), "w", encoding="utf-8") as handle:
        handle.write(text)


class Element(object):
    def __init__(self, tag, attrs, parent):
        self.tag = tag
        self.attrs = dict(attrs)
        self.parent = parent
        self.children = []
        self.text_parts = []

    @property
    def text(self):
        """All text inside the element, whitespace collapsed."""
        parts = []

        def walk(node):
            for item in node.text_parts:
                if isinstance(item, Element):
                    walk(item)
                else:
                    parts.append(item)

        walk(self)
        return " ".join("".join(parts).split())

    def find_all(self, tag=None, **attrs):
        found = []

        def walk(node):
            for child in node.children:
                if (tag is None or child.tag == tag) and all(
                        _has(child, name, value) for name, value in attrs.items()):
                    found.append(child)
                walk(child)

        walk(self)
        return found

    def find(self, tag=None, **attrs):
        found = self.find_all(tag, **attrs)
        return found[0] if found else None


def _has(element, name, value):
    name = "class" if name == "class_" else name.replace("_", "-")
    actual = element.attrs.get(name)
    if actual is None:
        return False
    if name == "class":
        return value in actual.split()
    return actual == value


class Tree(HTMLParser):
    """Parses a page into a tree and records every structural problem it sees."""

    def __init__(self):
        HTMLParser.__init__(self, convert_charrefs=True)
        self.root = Element("#root", [], None)
        self.current = self.root
        self.problems = []
        self.doctype = None

    def handle_decl(self, decl):
        self.doctype = decl

    def handle_starttag(self, tag, attrs):
        names = [name for name, _value in attrs]
        if len(names) != len(set(names)):
            self.problems.append("duplicate attribute on <%s> at line %d" % (tag, self.getpos()[0]))
        element = Element(tag, attrs, self.current)
        self.current.children.append(element)
        self.current.text_parts.append(element)
        if tag not in VOID:
            self.current = element

    def handle_startendtag(self, tag, attrs):
        element = Element(tag, attrs, self.current)
        self.current.children.append(element)
        self.current.text_parts.append(element)

    def handle_endtag(self, tag):
        if tag in VOID:
            self.problems.append("closing tag for void element </%s> at line %d" % (tag, self.getpos()[0]))
            return
        if self.current.tag != tag:
            self.problems.append("</%s> at line %d closes <%s>" % (tag, self.getpos()[0], self.current.tag))
            node = self.current
            while node is not None and node.tag != tag:
                node = node.parent
            if node is None or node.parent is None:
                return
            self.current = node.parent
            return
        self.current = self.current.parent

    def handle_data(self, data):
        self.current.text_parts.append(data)

    def close(self):
        HTMLParser.close(self)
        node = self.current
        while node is not None and node.parent is not None:
            self.problems.append("<%s> is never closed" % node.tag)
            node = node.parent


def parse(markup):
    tree = Tree()
    tree.feed(markup)
    tree.close()
    return tree
