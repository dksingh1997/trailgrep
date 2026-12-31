"""Checks on the stylesheet and the scripts. The JavaScript tests run the real files under
node when it is installed and are skipped otherwise; nothing here needs a browser."""

import json
import os
import re
import shutil
import subprocess

import pytest

import site_testlib as lib
from sitegen import builder

NODE = shutil.which("node")
needs_node = pytest.mark.skipif(NODE is None, reason="node is not installed")
JS_DIR = os.path.join(lib.SITE, "assets", "js")
TOKEN_CLASSES = {"", "tok-kw", "tok-str", "tok-num", "tok-com", "tok-fn", "tok-field", "tok-op", "tok-var"}


@pytest.fixture(scope="module")
def result(tmp_path_factory):
    return lib.build(tmp_path_factory.mktemp("site"), write=False)


@pytest.fixture(scope="module")
def css(result):
    return result.files["assets/site.css"].decode("utf-8")


def run_node(script, payload=None, cwd=None):
    completed = subprocess.run([NODE, "-e", script], input=json.dumps(payload or {}),
                               capture_output=True, text=True, timeout=60, cwd=cwd or lib.REPO)
    assert completed.returncode == 0, completed.stderr
    return json.loads(completed.stdout)


# -- CSS ---------------------------------------------------------------------------------

def strip_comments(text):
    return re.sub(r"/\*.*?\*/", "", text, flags=re.DOTALL)


def blocks(text, selector):
    """The declarations of every rule whose selector is exactly `selector`."""
    found = []
    for match in re.finditer(r"([^{}]+)\{([^{}]*)\}", strip_comments(text)):
        if match.group(1).strip() == selector:
            found.append(dict((name.strip(), value.strip()) for name, value in
                              (item.split(":", 1) for item in match.group(2).split(";") if ":" in item)))
    return found


def luminance(color):
    assert re.match(r"^#[0-9a-fA-F]{6}$", color), color
    channels = []
    for index in (1, 3, 5):
        value = int(color[index:index + 2], 16) / 255.0
        channels.append(value / 12.92 if value <= 0.03928 else ((value + 0.055) / 1.055) ** 2.4)
    return 0.2126 * channels[0] + 0.7152 * channels[1] + 0.0722 * channels[2]


def contrast(first, second):
    high, low = sorted((luminance(first), luminance(second)), reverse=True)
    return (high + 0.05) / (low + 0.05)


def themes(css):
    light = blocks(css, ":root")[0]
    dark_chosen = blocks(css, ':root[data-theme="dark"]')[0]
    dark_system = blocks(css, ':root:not([data-theme="light"])')[0]
    return light, dark_chosen, dark_system


def test_css_is_one_file_with_balanced_braces_and_no_external_requests(css):
    plain = strip_comments(css)
    assert plain.count("{") == plain.count("}") > 100
    assert "@import" not in plain and "url(" not in plain and "http" not in plain
    assert "@font-face" not in plain, "system font stacks only"


def test_every_custom_property_that_is_used_is_defined(css):
    plain = strip_comments(css)
    defined = set(re.findall(r"(--[a-z0-9-]+)\s*:", plain))
    used = set(re.findall(r"var\((--[a-z0-9-]+)", plain))
    assert used - defined == set()


def test_dark_theme_is_the_same_whether_chosen_or_from_the_system(css):
    _light, dark_chosen, dark_system = themes(css)
    assert dark_chosen == dark_system
    assert dark_chosen["color-scheme"] == "dark"
    assert "@media (prefers-color-scheme: dark)" in css


TEXT_PAIRS = [
    ("--trace-ink", "--bg"), ("--trace-ink", "--surface"),
    ("--trace-rust", "--accent-soft"),
    ("--logo-eye", "--logo-body"), ("--logo-wing", "--bg"), ("--logo-body", "--surface"),
    ("--ink", "--bg"), ("--ink", "--surface"), ("--ink", "--sunken"),
    ("--ink-2", "--bg"), ("--ink-2", "--surface"), ("--ink-2", "--sunken"),
    ("--muted", "--bg"), ("--muted", "--surface"), ("--muted", "--sunken"),
    ("--accent", "--bg"), ("--accent", "--surface"), ("--accent", "--sunken"),
    ("--accent", "--accent-soft"), ("--accent-hover", "--bg"), ("--accent-hover", "--surface"),
    ("--accent-ink", "--accent"), ("--accent-ink", "--accent-hover"),
    ("--signal", "--bg"), ("--signal", "--surface"), ("--signal", "--signal-soft"),
    ("--ink", "--accent-soft"), ("--ink", "--signal-soft"), ("--ink-2", "--accent-soft"),
    ("--code-ink", "--code-bg"), ("--muted", "--code-bar"), ("--code-ink", "--code-bar"),
    ("--tok-kw", "--code-bg"), ("--tok-str", "--code-bg"), ("--tok-num", "--code-bg"),
    ("--tok-com", "--code-bg"), ("--tok-fn", "--code-bg"), ("--tok-field", "--code-bg"),
    ("--tok-op", "--code-bg"), ("--tok-var", "--code-bg"),
    ("--win-ink", "--win-bg"), ("--win-muted", "--win-bg"), ("--win-muted", "--win-bar"),
    ("--win-accent", "--win-bg"), ("--win-ink", "--win-bar"),
]
EDGE_PAIRS = [("--focus", "--bg"), ("--focus", "--surface"), ("--focus", "--sunken"),
              ("--field-border", "--bg"), ("--field-border", "--surface")]


@pytest.mark.parametrize("theme", ["light", "dark"])
def test_colors_meet_wcag_aa_contrast(css, theme):
    light, dark, _system = themes(css)
    colors = dict(light)
    if theme == "dark":
        colors.update(dark)
    failures = []
    for foreground, background in TEXT_PAIRS:
        ratio = contrast(colors[foreground], colors[background])
        if ratio < 4.5:
            failures.append("%s on %s is %.2f:1" % (foreground, background, ratio))
    for foreground, background in EDGE_PAIRS:
        ratio = contrast(colors[foreground], colors[background])
        if ratio < 3.0:
            failures.append("%s against %s is %.2f:1 (needs 3:1)" % (foreground, background, ratio))
    assert failures == []


def test_code_window_token_colors_meet_contrast(css):
    window = blocks(css, ".code-window,\n.window")[0]
    background = blocks(css, ":root")[0]["--win-bg"]
    for name, value in window.items():
        if name.startswith("--tok-"):
            assert contrast(value, background) >= 4.5, name


def test_accessibility_rules_are_present(css):
    assert ":focus-visible" in css and "outline: 2px solid var(--focus)" in css
    assert "@media (prefers-reduced-motion: reduce)" in css
    reduced = css.split("@media (prefers-reduced-motion: reduce)")[1][:400]
    assert "scroll-behavior: auto" in reduced and "transition-duration" in reduced
    assert ".visually-hidden" in css and ".skip-link:focus" in css


def test_scroll_reveal_needs_the_script_and_respects_reduced_motion(result, css):
    plain = strip_comments(css)
    start = plain.index("html.reveal [data-reveal]")
    media = plain.rfind("@media", 0, start)
    assert "prefers-reduced-motion: no-preference" in plain[media:start]
    # No rule hides a block unless the script has put `reveal` on <html>.
    assert re.search(r"(?<!html\.reveal )\[data-reveal\]\s*\{[^}]*opacity:\s*0", plain) is None
    for delay in "1234":
        assert 'html.reveal [data-reveal-delay="%s"]' % delay in plain
    script = result.files["assets/site.js"].decode("utf-8")
    assert 'classList.add("reveal")' in script and "IntersectionObserver" in script
    assert script.index('classList.add("is-revealed")') < script.index('classList.add("reveal")')


def test_layout_has_phone_breakpoints(css):
    widths = [float(value) for value in re.findall(r"@media \(max-width: ([0-9.]+)rem\)", css)]
    assert widths and min(widths) <= 36, "there is a breakpoint at phone width"
    assert "minmax(0, 1fr)" in css
    assert "overflow-x: auto" in css, "wide tables and code scroll inside their own box"


def test_every_class_in_the_pages_has_a_style_or_a_script_hook(result, css):
    used = set()
    for markup in result.pages.values():
        for value in re.findall(r'class="([^"]*)"', markup):
            used.update(value.split())
    styled = set(re.findall(r"\.([A-Za-z][\w-]*)", strip_comments(css)))
    script = result.files["assets/site.js"].decode("utf-8") + result.files["assets/pricing.js"].decode("utf-8")
    hooks = {"brand-name", "is-docs", "is-marketing", "nav-group", "pager-prev", "toc-l2"}
    unknown = sorted(name for name in used - styled - hooks
                     if name not in script and not name.startswith("language-"))
    assert unknown == [], "a class with no style is usually a typo"


# -- JavaScript --------------------------------------------------------------------------

def test_scripts_make_no_external_requests_and_write_no_markup(result):
    for name in ("assets/site.js", "assets/pricing.js"):
        source = result.files[name].decode("utf-8")
        assert "http://" not in source and "https://" not in source, name
        assert "innerHTML" not in source and "document.write" not in source and "eval(" not in source, name


@needs_node
def test_built_scripts_parse_and_load_without_a_browser(result, tmp_path):
    for name in ("assets/site.js", "assets/pricing.js"):
        path = tmp_path / os.path.basename(name)
        path.write_bytes(result.files[name])
        completed = subprocess.run([NODE, "--check", str(path)], capture_output=True, text=True, timeout=60)
        assert completed.returncode == 0, completed.stderr
        completed = subprocess.run([NODE, str(path)], capture_output=True, text=True, timeout=60)
        assert completed.returncode == 0, completed.stderr


def code_samples():
    """Every code block in the fixture docs, the real docs and the marketing pages."""
    samples = []
    fence = re.compile(r"^```([a-z]+)\n(.*?)^```", re.MULTILINE | re.DOTALL)
    directive = re.compile(r'\{\{\s*code\s+([a-z]+)(?:\s+"[^"]*")?\s*\}\}\n(.*?)\n?[ \t]*\{\{\s*endcode\s*\}\}',
                           re.DOTALL)
    roots = [(lib.FIXTURE_DOCS, ".md", fence), (os.path.join(lib.REPO, "docs", "site"), ".md", fence),
             (os.path.join(lib.SITE, "pages"), ".html", directive)]
    for root, extension, pattern in roots:
        for folder, _dirs, names in os.walk(root):
            for name in sorted(names):
                if name.endswith(extension):
                    with open(os.path.join(folder, name), encoding="utf-8") as handle:
                        for match in pattern.finditer(handle.read()):
                            samples.append([match.group(1), match.group(2)])
    return samples


HIGHLIGHT_SCRIPT = """
const h = require('./site/assets/js/10-highlight.js');
const input = JSON.parse(require('fs').readFileSync(0, 'utf8'));
process.stdout.write(JSON.stringify(input.samples.map(s => h.highlight(s[0], s[1]))));
"""


@needs_node
def test_highlighter_never_changes_the_text():
    samples = code_samples() + [
        ["query", "a:\"unterminated | stats count( by `x"], ["yaml", "key: [a, {b: c\n  - |\n text"],
        ["json", "{\"a\": [1, tru"], ["bash", "echo \"open $( ls | wc"], ["python", "s = '''never closed\n# x"],
        ["query", ""], ["python", "x = 1\n"], ["bash", "a && b || c; d\n"],
    ]
    assert len(samples) > 20
    known = {"query", "yaml", "json", "bash", "python", "sh", "shell", "yml", "py", "console", "zsh"}
    output = run_node(HIGHLIGHT_SCRIPT, {"samples": samples})
    for (language, text), tokens in zip(samples, output):
        if language not in known:
            assert tokens is None, language
            continue
        assert tokens is not None, language
        assert "".join(token[1] for token in tokens) == text, (language, text[:80])
        assert set(token[0] for token in tokens) <= TOKEN_CLASSES


def highlighted(language, text):
    tokens = run_node(HIGHLIGHT_SCRIPT, {"samples": [[language, text]]})[0]
    return [(cls, value) for cls, value in tokens if cls]


@needs_node
def test_query_language_highlighting():
    tokens = highlighted("query", '_type=aws:cloudtrail eventName:(A B) not errorCode:* "quoted text"\n'
                                  "| stats count() as n, dc(sourceIPAddress) by userIdentity.arn\n"
                                  "| where n >= 5 and src in $tor | sort -n | head 20")
    assert ("tok-field", "_type") in tokens and ("tok-field", "eventName") in tokens
    assert ("tok-kw", "not") in tokens and ("tok-kw", "by") in tokens and ("tok-kw", "as") in tokens
    assert ("tok-kw", "stats") in tokens and ("tok-kw", "where") in tokens and ("tok-kw", "sort") in tokens
    assert ("tok-fn", "count") in tokens and ("tok-fn", "dc") in tokens
    assert ("tok-str", '"quoted text"') in tokens
    assert ("tok-num", "5") in tokens and ("tok-num", "20") in tokens
    assert ("tok-var", "$tor") in tokens and ("tok-kw", "in") in tokens
    # a stage name is only a keyword right after a pipe
    plain = highlighted("query", "count:5 head")
    assert ("tok-kw", "count") not in plain and ("tok-kw", "head") not in plain


@needs_node
def test_other_languages_highlighting():
    yaml = highlighted("yaml", "id: rule.one  # note\nseverity: high\nenabled: true\nquery: |\n"
                               "  _type=okta | stats count() by actor\nwindow: 5m\n")
    assert ("tok-field", "id") in yaml and ("tok-com", "# note") in yaml and ("tok-kw", "true") in yaml
    assert ("tok-kw", "stats") in yaml and ("tok-fn", "count") in yaml, "a query block is highlighted as a query"
    data = highlighted("json", '{"name": "value", "n": 12.5, "ok": true, "none": null}')
    assert ("tok-field", '"name"') in data and ("tok-str", '"value"') in data
    assert ("tok-num", "12.5") in data and ("tok-kw", "true") in data and ("tok-kw", "null") in data
    shell = highlighted("bash", "# comment\ntrailgrep ingest ./logs --source aws:cloudtrail | tee \"$HOME/out.log\"\n")
    assert ("tok-com", "# comment") in shell and ("tok-fn", "trailgrep") in shell and ("tok-fn", "tee") in shell
    assert ("tok-field", "--source") in shell and ("tok-str", '"$HOME/out.log"') in shell
    code = highlighted("python", "def load(path):\n    # read\n    return open(path, 'r').read() + str(42)\n")
    assert ("tok-kw", "def") in code and ("tok-fn", "load") in code and ("tok-com", "# read") in code
    assert ("tok-str", "'r'") in code and ("tok-num", "42") in code and ("tok-kw", "return") in code


SEARCH_SCRIPT = """
const s = require('./site/assets/js/20-search.js');
const input = JSON.parse(require('fs').readFileSync(0, 'utf8'));
const out = {};
for (const q of input.queries) {
  out[q] = s.search(input.index, q, 50).map(r => ({t: r.page.t, u: r.page.u, hits: r.titleHits,
    url: s.resultUrl(input.root, r)}));
}
process.stdout.write(JSON.stringify(out));
"""


@needs_node
def test_search_matches_prefixes_and_ranks_title_hits_first(result):
    index = json.loads(result.files["search-index.json"].decode("utf-8"))
    queries = ["syntax", "synt", "quer", "stats", "wild", "createaccesskey", "useridentity.a",
               "zzzz", "syntax zzzz", "query wild", "  ", "PRICING", "ntax"]
    found = run_node(SEARCH_SCRIPT, {"index": index, "queries": queries, "root": "/"})
    assert found["syntax"][0]["t"] == "Query syntax"
    assert found["synt"][0]["t"] == "Query syntax", "a prefix matches"
    assert found["ntax"] == [], "the middle of a word does not match"
    titles = [hit["t"] for hit in found["quer"]]
    assert len(titles) > 3
    hits = [hit["hits"] for hit in found["quer"]]
    assert hits == sorted(hits, reverse=True) and hits[0] == 1 and hits[-1] == 0, "title hits come first"
    assert all("quer" in title.lower() for title, hit in zip(titles, hits) if hit)
    assert found["stats"][0]["t"] == "stats"
    assert len(found["stats"]) > 1, "pages that only mention the word follow"
    assert found["wild"][0]["url"] == "/docs/query/syntax/#wildcards", "a heading hit links to the heading"
    assert "Query syntax" in [hit["t"] for hit in found["createaccesskey"]], "body words are searched"
    assert found["useridentity.a"] and found["zzzz"] == [] and found["syntax zzzz"] == [] and found["  "] == []
    assert found["query wild"][0]["t"] == "Query syntax", "every word must match"
    assert found["PRICING"][0]["u"] == "pricing/"
    disk = run_node(SEARCH_SCRIPT, {"index": index, "queries": ["wild", "pricing"], "root": "../"})
    assert disk["wild"][0]["url"] == "../docs/query/syntax/index.html#wildcards"
    assert disk["pricing"][0]["url"] == "../pricing/index.html"


def test_site_js_is_built_from_the_module_files(result):
    bundle = result.files["assets/site.js"].decode("utf-8")
    for name in sorted(os.listdir(JS_DIR)):
        if name.endswith(".js") and name not in builder.PAGE_SCRIPTS:
            with open(os.path.join(JS_DIR, name), encoding="utf-8") as handle:
                assert handle.read().rstrip() in bundle, name
    assert bundle.index("10-highlight.js") < bundle.index("20-search.js") < bundle.index("30-ui.js")
