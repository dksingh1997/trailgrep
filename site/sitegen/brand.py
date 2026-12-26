"""Identity: the product name, the logo, the favicon and the site-wide navigation."""

from typing import List, Tuple

PRODUCT = "Trailgrep"
TAGLINE = "An open-source data lake for security events"
COMPARISON_DATE = "24 December 2026"

# The mark: three log lines on a dark tile; the middle line is the match, and it ends in
# a solid block where the cursor found it.
LOGO_MARK = (
    '<svg class="logo-mark" viewBox="0 0 32 32" width="28" height="28" aria-hidden="true" '
    'focusable="false">'
    '<rect class="logo-tile" x="1" y="1" width="30" height="30" rx="7"/>'
    '<rect class="logo-line" x="7" y="8" width="13" height="3" rx="1.5"/>'
    '<rect class="logo-hit" x="7" y="14.5" width="8" height="3" rx="1.5"/>'
    '<rect class="logo-hit" x="18" y="12.5" width="7" height="7" rx="1.75"/>'
    '<rect class="logo-line" x="7" y="21" width="16" height="3" rx="1.5"/>'
    '</svg>'
)

FAVICON_SVG = (
    '<svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 32 32">'
    '<rect x="1" y="1" width="30" height="30" rx="7" fill="#0f211d"/>'
    '<rect x="7" y="8" width="13" height="3" rx="1.5" fill="#6f8a83"/>'
    '<rect x="7" y="14.5" width="8" height="3" rx="1.5" fill="#45d6b0"/>'
    '<rect x="18" y="12.5" width="7" height="7" rx="1.75" fill="#45d6b0"/>'
    '<rect x="7" y="21" width="16" height="3" rx="1.5" fill="#6f8a83"/>'
    '</svg>\n'
)

# (label, site path). Paths under `docs/` are checked against the built docs.
MAIN_NAV = [
    ("Product", "product/"),
    ("Use cases", "use-cases/"),
    ("Pricing", "pricing/"),
    ("Compare", "compare/"),
    ("Open source", "open-source/"),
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
