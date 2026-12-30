"""Identity: the product name, the logo, the favicon and the site-wide navigation."""

from pathlib import Path
from typing import List, Tuple

PRODUCT = "Trailgrep"
TAGLINE = "An open-source data lake for security events"
COMPARISON_DATE = "24 December 2026"

# Inline the app favicon so the wings and body follow the chosen site theme.
FAVICON_SVG = (Path(__file__).resolve().parents[2] / "web" / "favicon.svg").read_text(encoding="utf-8")
LOGO_MARK = FAVICON_SVG.strip().replace(
    '<svg ', '<svg class="logo-mark" width="34" height="34" aria-hidden="true" focusable="false" ', 1
)

# (label, site path or doc source path). Paths under `docs/` are checked against the
# built docs. A target that starts with `doc:` names a Markdown file under docs/site: the
# header leaves the entry out when that page has not been written.
MAIN_NAV = [
    ("Product", "product/"),
    ("Use cases", "use-cases/"),
    ("Pricing", "pricing/"),
    ("Compare", "compare/"),
    ("Open source", "open-source/"),
    # The collection of SIEM and AI security guides: one click from every page.
    ("Guides", "doc:siem/index.md"),
    ("Docs", "docs/"),
]  # type: List[Tuple[str, str]]

# (column title, [(label, site path or doc source path)]). A target that starts with
# `doc:` names a Markdown file under docs/site; it falls back to the docs home when that
# page has not been written.
FOOTER_NAV = [
    ("Product", [
        ("Product tour", "product/"),
        ("Use cases", "use-cases/"),
        ("Pricing", "pricing/"),
        ("How it compares", "compare/"),
        ("Benchmarks", "benchmarks/"),
    ]),
    ("Developers", [
        ("Documentation", "docs/"),
        ("SIEM guides", "doc:siem/index.md"),
        ("Quick start", "doc:getting-started/index.md"),
        ("Query language", "doc:query/index.md"),
        ("Detection rules", "doc:detections/index.md"),
        ("API and CLI", "doc:api/index.md"),
    ]),
    ("Project", [
        ("Open source", "open-source/"),
        ("About and contact", "about/"),
    ]),
]  # type: List[Tuple[str, List[Tuple[str, str]]]]
