"""Whole-site link check: every internal `href` and `src` in every built page must point
at a file the build wrote, and every `#fragment` at an id on the target page."""

from html.parser import HTMLParser
from typing import Any, Dict, List, Optional, Set, Tuple

from .urls import Urls, out_file, split_target

LINK_ATTRS = {"a": "href", "link": "href", "script": "src", "img": "src", "area": "href",
              "source": "src", "iframe": "src"}


class _Collector(HTMLParser):
    def __init__(self) -> None:
        HTMLParser.__init__(self, convert_charrefs=True)
        self.ids = set()  # type: Set[str]
        self.links = []  # type: List[Tuple[str, str, int]]  # (tag, value, line)

    def handle_starttag(self, tag: str, attrs: Any) -> None:
        values = dict(attrs)
        if values.get("id"):
            self.ids.add(values["id"])
        if tag == "a" and values.get("name"):
            self.ids.add(values["name"])
        attribute = LINK_ATTRS.get(tag)
        if attribute and values.get(attribute) is not None:
            self.links.append((tag, values[attribute], self.getpos()[0]))

    handle_startendtag = handle_starttag


def collect(markup: str) -> Tuple[Set[str], List[Tuple[str, str, int]]]:
    parser = _Collector()
    parser.feed(markup)
    parser.close()
    return parser.ids, parser.links


def check_site(pages: Dict[str, str], files: Set[str], urls: Urls,
               skip: Optional[Set[Tuple[str, str]]] = None) -> List[str]:
    """`pages` maps a site path to its HTML; `files` is every output file path. `skip`
    holds (site path, href) pairs that were already reported from the Markdown source.
    Returns one message per broken link, in page order."""
    collected = {}  # type: Dict[str, Tuple[Set[str], List[Tuple[str, str, int]]]]
    for site_path, markup in pages.items():
        collected[site_path] = collect(markup)
    by_file = dict((out_file(site_path), site_path) for site_path in pages)
    problems = []  # type: List[str]
    for site_path in sorted(pages):
        _ids, links = collected[site_path]
        seen = set()  # type: Set[Tuple[str, str]]
        for tag, value, _line in links:
            if (tag, value) in seen or (skip and (site_path, value) in skip):
                continue
            seen.add((tag, value))
            if value.strip() == "":
                problems.append('%s: <%s> has an empty link' % (out_file(site_path), tag))
                continue
            resolved = urls.resolve(value, site_path)
            if resolved is None:
                continue  # an external link
            target, fragment = split_target(resolved)
            if target.startswith("\x00"):
                problems.append('%s: <%s> link "%s" points outside the site' % (
                    out_file(site_path), tag, value))
                continue
            target_file = out_file(target)
            if target_file not in files:
                problems.append('%s: <%s> link "%s": no such page or file (%s)' % (
                    out_file(site_path), tag, value, target_file))
                continue
            if fragment and target_file in by_file:
                target_ids = collected[by_file[target_file]][0]
                if fragment not in target_ids:
                    problems.append('%s: <%s> link "%s": no element with id "%s" in %s' % (
                        out_file(site_path), tag, value, fragment, target_file))
    return problems
