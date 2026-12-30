"""Generated blocks for the marketing pages. Each is inserted with `{{ name }}`.

The content comes from YAML files under `site/pages/data/`, from docs front matter and
from benchmark result files. Every value is escaped on its way into the page.
"""

import os
import re
from typing import Any, Callable, Dict, List

import yaml

from . import bench, brand, pricingblocks
from .layout import Context, esc

# A value inside the text of a data file: `{{ price rate }}`, `{{ measured raw }}`.
INLINE_RE = re.compile(r"\{\{\s*(price|measured)(?:\s+([^}]*?))?\s*\}\}")


class Components(object):
    def __init__(self, ctx: Context, config: Any) -> None:
        self.ctx = ctx
        self.config = config
        self.errors = []  # type: List[str]
        self.warnings = []  # type: List[str]
        self._data = {}  # type: Dict[str, Any]
        self.pricing = pricingblocks.PricingBlocks(self)
        self._table = {
            "product": lambda arg, current: esc(brand.PRODUCT),
            "checked_date": lambda arg, current: esc(brand.COMPARISON_DATE),
            "logo": lambda arg, current: brand.LOGO_MARK,
            "use_case_cards": self.use_case_cards,
            "docs_sections": self.docs_sections,
            "compare_table": self.compare_table,
            "compare_sources": self.compare_sources,
            "measured": self.measured,
            "benchmarks_measured": self.benchmarks_measured,
            "benchmarks": self.benchmarks,
            "repository": self.repository,
            "contributing": self.contributing,
            "contact": self.contact,
        }  # type: Dict[str, Callable[[str, str], str]]
        self._table.update(self.pricing.components())

    def render(self, name: str, argument: str, current: str, page_name: str) -> str:
        function = self._table.get(name)
        if function is None:
            self.errors.append("%s: unknown component {{ %s }}" % (page_name, name))
            return ""
        return function(argument.strip(), current)

    def repository(self, argument: str, current: str) -> str:
        """Where the source is, for a build that was told (`--repo-url`). A build that
        was not says nothing: it does not know whether there is a public repository."""
        repo = self.ctx.repo_url
        if not repo:
            return ""
        return ('<p class="muted">The source is in the public repository at '
                '<a href="%s" rel="noopener noreferrer">%s</a>.</p>'
                % (esc(repo), esc(repo.split("://", 1)[-1])))

    def contributing(self, argument: str, current: str) -> str:
        """How to send a change, for a build that knows the repository."""
        repo = self.ctx.repo_url
        if not repo:
            return ""
        return ('<p class="muted">To send a change, open a pull request against '
                '<a href="%s" rel="noopener noreferrer">the repository</a>. '
                '<a href="%s/blob/main/CONTRIBUTING.md" rel="noopener noreferrer">'
                'CONTRIBUTING.md</a> says what a change needs before it is reviewed.</p>'
                % (esc(repo), esc(repo)))

    def contact(self, argument: str, current: str) -> str:
        """Where a question, a bug and a vulnerability go, for a build that knows the
        repository: its issues, and privately as SECURITY.md says."""
        repo = self.ctx.repo_url
        if not repo:
            return ""
        return ('<p>Questions and bug reports go to the '
                '<a href="%s/issues" rel="noopener noreferrer">issues of the public repository'
                '</a>. Report a suspected vulnerability privately and not as an issue: '
                '<a href="%s/blob/main/SECURITY.md" rel="noopener noreferrer">SECURITY.md</a> '
                'says how.</p>' % (esc(repo), esc(repo)))

    def data(self, name: str) -> Any:
        if name not in self._data:
            path = os.path.join(self.config.pages_dir, "data", name + ".yaml")
            try:
                with open(path, encoding="utf-8") as handle:
                    self._data[name] = yaml.safe_load(handle) or {}
            except (OSError, yaml.YAMLError) as exc:
                self.errors.append("data/%s.yaml: %s" % (name, str(exc).split("\n")[0]))
                self._data[name] = {}
        return self._data[name]

    def fill(self, text: Any, current: str) -> str:
        """Text from a data file as HTML: escaped, with `{{ price ... }}` and
        `{{ measured ... }}` replaced by the value they name."""
        out = []  # type: List[str]
        position = 0
        text = str(text)
        for match in INLINE_RE.finditer(text):
            out.append(esc(text[position:match.start()]))
            out.append(self.render(match.group(1), match.group(2) or "", current, "data"))
            position = match.end()
        out.append(esc(text[position:]))
        return "".join(out)

    # -- measured values -------------------------------------------------------------------

    def measured_value(self, key: str) -> str:
        """A value of the first measurements, from `measured.values` in
        data/benchmarks.yaml."""
        values = (self.data("benchmarks").get("measured") or {}).get("values") or {}
        if key not in values:
            self.errors.append("data/benchmarks.yaml: no measured value %r" % key)
            return ""
        return str(values[key])

    def measured(self, argument: str, current: str) -> str:
        return esc(self.measured_value(argument.strip()))

    # -- docs-driven blocks ------------------------------------------------------------

    def use_case_cards(self, argument: str, current: str) -> str:
        """Cards from the front matter of `docs/site/use-cases/*.md`. Until those pages
        exist, the six use cases named in the docs spec are listed without links."""
        pages = [page for page in self.ctx.docs.pages.values()
                 if page.src_rel.startswith("use-cases/") and not page.is_index]
        pages.sort(key=lambda page: (page.order, page.title.lower()))
        cards = []  # type: List[str]
        for page in pages:
            cards.append(
                '<li class="card card-link"><h3 class="card-title"><a href="%s">%s</a></h3>'
                '<p>%s</p><p class="card-more" aria-hidden="true">Read the guide</p></li>' % (
                    esc(self.ctx.urls.href(page.url_path, current)), esc(page.title),
                    esc(page.description)))
        if not cards:
            for item in self.data("use-cases").get("fallback", []):
                cards.append('<li class="card"><h3 class="card-title">%s</h3><p>%s</p>'
                             '<p class="card-meta">Guide not written yet</p></li>' % (
                                 esc(item.get("title", "")), esc(item.get("summary", ""))))
        return '<ul class="card-grid">%s</ul>' % "\n".join(cards)

    def docs_sections(self, argument: str, current: str) -> str:
        rows = []  # type: List[str]
        for node in self.ctx.docs.section_nodes():
            target = node.page
            if target is None and node.children:
                target = node.children[0].page
            if target is None:
                continue
            rows.append('<li><a href="%s">%s</a></li>' % (
                esc(self.ctx.urls.href(target.url_path, current)), esc(node.title)))
        if not rows:
            return ('<p class="muted">The documentation is being written. '
                    '<a href="%s">Open the docs home</a>.</p>'
                    % esc(self.ctx.urls.href("docs/", current)))
        return '<ul class="link-list">%s</ul>' % "".join(rows)

    # -- comparison -----------------------------------------------------------------------

    def compare_table(self, argument: str, current: str) -> str:
        data = self.data("compare")
        sources = data.get("sources") or {}
        groups = [group for group in data.get("groups") or []
                  if not argument or group.get("id") == argument]
        if not groups:
            self.errors.append("compare_table: no group %r in data/compare.yaml" % argument)
            return ""
        out = []  # type: List[str]
        for group in groups:
            rows = []  # type: List[str]
            for row in group.get("rows") or []:
                refs = []  # type: List[str]
                for key in row.get("sources") or []:
                    source = sources.get(key)
                    if not source:
                        self.errors.append("data/compare.yaml: unknown source %r" % key)
                        continue
                    refs.append('<a href="%s" rel="noopener noreferrer">%s</a>' % (
                        esc(source.get("url", "")), esc(source.get("label", key))))
                source_line = ""
                if refs:
                    source_line = '<p class="cmp-source">Source: %s</p>' % ", ".join(refs)
                status = row.get("status", "")
                badge = ""
                if status:
                    badge = ' <span class="tag tag-%s">%s</span>' % (
                        esc(status.split()[0].lower()), esc(status))
                rows.append(
                    '<tr><th scope="row">%s</th><td data-label="What Scanner documents"><p>%s</p>%s'
                    '</td><td data-label="What %s does"><p>%s%s</p></td></tr>' % (
                        esc(row.get("area", "")), self.fill(row.get("theirs", ""), current),
                        source_line, esc(brand.PRODUCT), self.fill(row.get("ours", ""), current),
                        badge))
            out.append(
                '<div class="table-wrap" role="region" aria-label="%s" tabindex="0">'
                '<table class="compare-table"><caption>%s</caption><thead><tr>'
                '<th scope="col">Area</th><th scope="col">What Scanner documents</th>'
                '<th scope="col">What %s does</th></tr></thead><tbody>%s</tbody></table></div>' % (
                    esc(group.get("title", "Comparison")), esc(group.get("title", "")),
                    esc(brand.PRODUCT), "".join(rows)))
        return "\n".join(out)

    def compare_sources(self, argument: str, current: str) -> str:
        sources = self.data("compare").get("sources") or {}
        rows = []  # type: List[str]
        for key in sorted(sources, key=lambda name: str(sources[name].get("label", name)).lower()):
            source = sources[key]
            rows.append('<li><a href="%s" rel="noopener noreferrer">%s</a> <span class="muted">'
                        '(%s)</span></li>' % (esc(source.get("url", "")),
                                              esc(source.get("label", key)),
                                              esc(source.get("url", ""))))
        return '<ul class="source-list">%s</ul>' % "".join(rows)

    # -- benchmarks -----------------------------------------------------------------------

    def benchmarks_measured(self, argument: str, current: str) -> str:
        """The first measurements, from `measured` in data/benchmarks.yaml."""
        measured = self.data("benchmarks").get("measured") or {}
        return bench.render_measured(measured, lambda text: self.fill(text, current))

    def benchmarks(self, argument: str, current: str) -> str:
        """The benchmark suite: its runs when the correctness run passed, and its targets."""
        targets = self.data("benchmarks")
        markup, warnings = bench.render(self.config.bench_dir, targets)
        self.warnings.extend(warnings)
        return markup

