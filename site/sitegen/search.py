"""Build the client-side search index.

The index is one compact JSON document:

    {"v": 1, "pages": [{"u": site path, "t": title, "s": section, "d": description,
                        "h": [[heading text, anchor id], ...], "x": "unique body words"}]}

`x` holds each distinct word of the page once, lower-cased and space-separated, which is
all that prefix matching needs. `site/assets/js/search.js` reads this file.
"""

import json
import re
from html.parser import HTMLParser
from typing import Any, Dict, List, Optional

WORD_RE = re.compile(r"[a-z0-9_]+(?:[.:\-/][a-z0-9_]+)*")
PART_RE = re.compile(r"[a-z0-9]+")
STOP_WORDS = frozenset(
    "a an and are as at be but by for from has have if in into is it its of on or that the "
    "their then there these this to was were will with you your".split())
# The most distinct words that one page adds to the index. The cap keeps one enormous page
# from making the file that every reader downloads much larger; the price is that the words
# past it cannot be found. The longest page of the site has about 1,700, and the site tests
# fail when a page reaches the cap, so that it is raised instead of losing words unseen.
MAX_WORDS = 3000
# A longer run of characters is left out of the index: an ARN, an object path, a digest or
# a line of sample data, which nobody types and which only makes the file larger. It must
# stay above the longest name that a reader may paste whole, a metric, a setting or a rule
# id: the longest of those is about 60 characters.
MAX_WORD_LENGTH = 80
SKIP_TAGS = frozenset(["script", "style", "nav", "header", "footer", "dialog", "svg", "template"])


def words(text: str, limit: Optional[int] = None) -> List[str]:
    """Distinct search words of a text, in first-seen order, at most `limit` of them
    (MAX_WORDS when it is not given). A dotted or hyphenated name such as
    `userIdentity.arn` is kept whole and also split into its parts."""
    if limit is None:
        limit = MAX_WORDS
    seen = set()
    out = []  # type: List[str]

    def add(word: str) -> None:
        if len(word) < 2 or word in STOP_WORDS or word in seen or len(word) > MAX_WORD_LENGTH:
            return
        seen.add(word)
        out.append(word)

    for match in WORD_RE.finditer(text.lower()):
        token = match.group(0)
        add(token)
        if len(out) >= limit:
            break
        parts = PART_RE.findall(token)
        if parts != [token]:
            for part in parts:
                add(part)
    return out[:limit]


class _MainText(HTMLParser):
    """Collects the text and the h2/h3 headings inside `<main>`."""

    def __init__(self) -> None:
        HTMLParser.__init__(self, convert_charrefs=True)
        self.in_main = False
        self.skip = 0
        self.text = []  # type: List[str]
        self.headings = []  # type: List[List[str]]
        self._heading = None  # type: Optional[List[str]]
        self._heading_id = ""

    def handle_starttag(self, tag: str, attrs: Any) -> None:
        if tag == "main":
            self.in_main = True
        elif self.in_main and tag in SKIP_TAGS:
            self.skip += 1
        elif self.in_main and not self.skip and tag in ("h2", "h3"):
            self._heading = []
            self._heading_id = dict(attrs).get("id") or ""

    def handle_endtag(self, tag: str) -> None:
        if tag == "main":
            self.in_main = False
        elif self.in_main and tag in SKIP_TAGS and self.skip:
            self.skip -= 1
        elif tag in ("h2", "h3") and self._heading is not None:
            text = " ".join("".join(self._heading).split())
            if text and self._heading_id:
                self.headings.append([text, self._heading_id])
            self._heading = None

    def handle_data(self, data: str) -> None:
        if self.in_main and not self.skip:
            self.text.append(data)
            if self._heading is not None:
                self._heading.append(data)


def entry_from_html(site_path: str, title: str, section: str, description: str,
                    markup: str) -> Dict[str, Any]:
    """An index entry for a page that exists only as HTML (the marketing pages)."""
    parser = _MainText()
    parser.feed(markup)
    parser.close()
    return entry(site_path, title, section, description, parser.headings, " ".join(parser.text))


def entry(site_path: str, title: str, section: str, description: str,
          headings: List[List[str]], text: str) -> Dict[str, Any]:
    heading_text = " ".join(heading[0] for heading in headings)
    known = set(words(title + " " + heading_text + " " + description, 10000))
    body = [word for word in words(text) if word not in known]
    return {"u": site_path, "t": title, "s": section, "d": description,
            "h": headings, "x": " ".join(body)}


def dump(entries: List[Dict[str, Any]]) -> str:
    return json.dumps({"v": 1, "pages": entries}, ensure_ascii=False, separators=(",", ":"),
                      sort_keys=True)
