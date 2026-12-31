"""Build tests: a fixture docs tree is built into a temporary directory and checked for
navigation order, anchors, the search index, link rewriting and broken-link detection."""

import json
import os

import pytest

import site_testlib as lib
from sitegen import builder, docs as docs_module, search, serve
from sitegen.urls import Urls


@pytest.fixture(scope="module")
def built(tmp_path_factory):
    out = tmp_path_factory.mktemp("site")
    result = lib.build(out)
    return out, result


def page(result, site_path):
    return lib.parse(result.pages[site_path]).root


def hrefs(element):
    return [link.attrs.get("href") for link in element.find_all("a")]


# -- what gets written -------------------------------------------------------------------

def test_every_page_and_file_is_written(built):
    out, result = built
    for name in result.files:
        assert os.path.isfile(os.path.join(str(out), *name.split("/"))), name
    for expected in ["index.html", "404.html", "pricing/index.html", "docs/index.html",
                     "docs/query/syntax/index.html", "docs/query/stages/stats/index.html",
                     "docs/_assets/diagram.svg", "assets/site.css", "assets/site.js",
                     "assets/pricing.js", "assets/favicon.svg", "search-index.json",
                     "sitemap.xml", "robots.txt"]:
        assert expected in result.files, expected
    assert result.docs_pages == 10
    assert result.marketing_pages == 9
    assert result.broken_links == []


def test_page_urls_follow_the_source_tree():
    tree = docs_module.DocsTree(lib.FIXTURE_DOCS).load()
    urls = dict((rel, page.url_path) for rel, page in tree.pages.items())
    assert urls["query/index.md"] == "docs/query/"
    assert urls["query/syntax.md"] == "docs/query/syntax/"
    assert urls["query/stages/index.md"] == "docs/query/stages/"
    assert urls["query/stages/stats.md"] == "docs/query/stages/stats/"
    assert "_assets/diagram.svg" in tree.assets and "_assets/diagram.svg" not in tree.pages


def test_public_site_without_workspace_links_to_getting_started(built):
    _, result = built
    header = page(result, "").find("header")
    assert header.find("a", class_="header-cta").text == "Get started"
    assert not header.find("a", class_="header-login")


@pytest.mark.parametrize("url", ["https://logs.example.org/trailgrep/", "http://127.0.0.1:8290/"])
def test_configured_site_links_to_workspace_from_home_and_docs(tmp_path, url):
    result = lib.build(tmp_path, write=False, app_url=url)
    for path in ("", "docs/query/"):
        action = page(result, path).find("a", class_="header-login")
        assert action.text == "Sign in"
        assert action.attrs["href"] == url


@pytest.mark.parametrize("url", [
    "javascript:bad()", "//example.org/", "https://user:pass@example.org",
    "http://example.org/", "http://localhost.example.org", "https://example.org/?token=demo",
    "https://example.org:bad/", "http://127.0.0.1:100000", "https://example.org/#token",
])
def test_site_refuses_unsafe_workspace_links(tmp_path, url):
    with pytest.raises(builder.BuildError, match="Invalid --app-url"):
        lib.build(tmp_path, write=False, app_url=url)


# -- where the site and its source are ----------------------------------------------------

@pytest.mark.parametrize("option, url", [
    (option, url) for option in ("repo_url", "site_url") for url in (
        "javascript:bad()", "//example.org/", "https://user:pass@example.org",
        "http://example.org/", "https://example.org/?token=demo", "https://example.org:bad/",
        "https://example.org/#token", "https://exa mple.org/", "ftp://example.org/",
        "https://example.org\\evil")
] + [
    # The host of a site has no path, and the source is never read over plain HTTP.
    ("site_url", "https://example.org/docs"), ("repo_url", "http://127.0.0.1:3000/org/repo"),
])
def test_site_refuses_an_unsafe_address_for_itself_and_for_its_source(tmp_path, option, url):
    with pytest.raises(builder.BuildError, match="Invalid --%s" % option.replace("_", "-")):
        lib.build(tmp_path, write=False, **{option: url})


def test_a_local_preview_may_name_this_machine_as_its_host(tmp_path):
    hosted = lib.build(tmp_path, write=False, site_url="http://127.0.0.1:8491")
    canonical = page(hosted, "pricing/").find("link", rel="canonical")
    assert canonical.attrs["href"] == "http://127.0.0.1:8491/pricing/"


def test_the_open_source_page_links_to_the_repository_a_build_was_given(built, tmp_path):
    _out, result = built
    # A build that was not told says nothing of a repository: until the review of 30 Dec
    # every build said that the public repository was not published yet.
    text = page(result, "open-source/").find("main").text
    assert "not published" not in text and "when the public repository opens" not in text
    assert "public repository" not in text
    assert page(result, "open-source/").find("main").find("a", rel="noopener noreferrer") is None
    linked = lib.build(tmp_path, write=False, repo_url="https://example.com/org/repo/")
    main = page(linked, "open-source/").find("main")
    assert "The source is in the public repository at example.com/org/repo." in main.text
    assert "To send a change, open a pull request against the repository." in main.text
    hrefs = [link.attrs["href"] for link in main.find_all("a", rel="noopener noreferrer")]
    assert hrefs == ["https://example.com/org/repo", "https://example.com/org/repo",
                     "https://example.com/org/repo/blob/main/CONTRIBUTING.md"]
    assert "not published" not in main.text


def test_the_about_page_says_where_a_question_and_a_vulnerability_go(built, tmp_path):
    _out, result = built
    text = page(result, "about/").find("main").text
    assert "no public contact address" not in text and "repository opens" not in text
    assert "Until then" not in text
    linked = lib.build(tmp_path, write=False, repo_url="https://example.com/org/repo")
    main = page(linked, "about/").find("main")
    assert "Questions and bug reports go to the issues of the public repository." in main.text
    assert "Report a suspected vulnerability privately and not as an issue" in main.text
    hrefs = [link.attrs["href"] for link in main.find_all("a", rel="noopener noreferrer")]
    assert hrefs == ["https://example.com/org/repo/issues",
                     "https://example.com/org/repo/blob/main/SECURITY.md"]


RELEASE = dict(site_url="https://trailgrep.example", repo_url="https://example.com/org/repo")


@pytest.mark.parametrize("changes, missing", [
    (dict(site_url=""), ["--site-url"]),
    (dict(repo_url=""), ["--repo-url"]),
    (dict(site_url="", repo_url=""), ["--site-url", "--repo-url"]),
    (dict(site_url="http://127.0.0.1:8491"), ["--site-url"]),
    (dict(relative=True), ["--relative"]),
    (dict(allow_broken_links=True), ["--allow-broken-links"]),
])
def test_a_release_build_refuses_to_be_built_without_its_host_and_its_repository(
        tmp_path, changes, missing):
    options = dict(RELEASE, **changes)
    with pytest.raises(builder.BuildError, match="A release build needs more") as error:
        lib.build(tmp_path, write=False, release=True, **options)
    assert [problem.split(" ", 1)[0].rstrip(":") for problem in error.value.problems] == missing
    # The same build without `--release` is a preview, and is built.
    lib.build(tmp_path, write=False, **options)


def test_a_release_build_has_full_addresses_and_links_to_its_source(tmp_path):
    result = lib.build(tmp_path, write=False, release=True, **RELEASE)
    sitemap = result.files["sitemap.xml"].decode("utf-8")
    assert "<loc>https://trailgrep.example/pricing/</loc>" in sitemap
    assert "<loc>/" not in sitemap
    assert "Sitemap: https://trailgrep.example/sitemap.xml" in result.files["robots.txt"].decode("utf-8")
    for path in result.pages:
        if path.endswith(".html"):
            continue
        canonical = page(result, path).find("link", rel="canonical")
        assert canonical.attrs["href"] == "https://trailgrep.example/" + path, path
    assert "example.com/org/repo" in page(result, "open-source/").find("main").text
    # A host that the address of the site itself names counts as well.
    again = lib.build(tmp_path, write=False, release=True, base_url="https://trailgrep.example/",
                      repo_url=RELEASE["repo_url"])
    assert "<loc>https://trailgrep.example/pricing/</loc>" in again.files["sitemap.xml"].decode("utf-8")


def test_the_command_line_passes_a_release_build_on(tmp_path, capsys):
    import build as command

    assert command.main(["--out", str(tmp_path / "out"), "--docs", lib.FIXTURE_DOCS, "--quiet",
                         "--release"]) == 1
    said = capsys.readouterr().err
    assert "A release build needs more" in said and "--site-url" in said and "--repo-url" in said
    assert not (tmp_path / "out").exists()
    assert command.main(["--out", str(tmp_path / "out"), "--docs", lib.FIXTURE_DOCS, "--quiet",
                         "--release", "--site-url", RELEASE["site_url"], "--repo-url",
                         RELEASE["repo_url"], "--bench-results", str(tmp_path / "none")]) == 0
    assert (tmp_path / "out" / "sitemap.xml").read_text().count("https://trailgrep.example/") > 5


# -- navigation --------------------------------------------------------------------------

def test_navigation_is_ordered_by_section_then_order(built):
    _out, result = built
    nav = page(result, "docs/query/syntax/").find("nav", class_="docs-nav")
    labels = [link.text for link in nav.find_all("a")]
    assert labels == [
        "Documentation home",
        "Quick start",                                   # getting-started comes before query
        "Query overview", "Query syntax", "Exploring data",   # order 1, 10, 20
        "Overview", "sort", "stats",                     # the stages group (order 30): 1, 2
        "Incident response", "Threat hunting",           # use-cases: order 1, 2
        "Notes without front matter",                    # a folder the spec does not name: last
    ]
    sections = [summary.text for summary in nav.find_all("summary")]
    assert sections == ["Getting started", "Query and analysis", "Stages", "Use cases", "Extras"]


def test_current_page_is_marked_and_its_section_is_open(built):
    _out, result = built
    nav = page(result, "docs/query/stages/stats/").find("nav", class_="docs-nav")
    current = [link for link in nav.find_all("a") if link.attrs.get("aria-current") == "page"]
    assert [link.text for link in current] == ["stats"]
    opened = [details.find("summary").text for details in nav.find_all("details")
              if "open" in details.attrs]
    assert opened == ["Query and analysis", "Stages"]


def test_previous_and_next_follow_navigation_order(built):
    _out, result = built
    pager = page(result, "docs/query/syntax/").find("nav", class_="pager")
    previous, following = pager.find("a", class_="pager-prev"), pager.find("a", class_="pager-next")
    assert previous.attrs["href"] == "/docs/query/" and "Query overview" in previous.text
    assert following.attrs["href"] == "/docs/query/exploring/" and "Exploring data" in following.text
    first = page(result, "docs/getting-started/").find("nav", class_="pager")
    assert first.find("a", class_="pager-prev") is None
    assert first.find("a", class_="pager-next").attrs["href"] == "/docs/query/"
    last = page(result, "docs/extras/notes/").find("nav", class_="pager")
    assert last.find("a", class_="pager-next") is None
    # the last page of one group leads into the next section
    across = page(result, "docs/query/stages/stats/").find("nav", class_="pager")
    assert across.find("a", class_="pager-next").attrs["href"] == "/docs/use-cases/incident-response/"


def test_breadcrumbs(built):
    _out, result = built
    crumbs = page(result, "docs/query/stages/stats/").find("nav", class_="breadcrumbs")
    assert [item.text for item in crumbs.find_all("li")] == [
        "Docs", "Query and analysis", "Stages", "stats"]
    assert hrefs(crumbs) == ["/docs/", "/docs/query/", "/docs/query/stages/"]
    section = page(result, "docs/query/").find("nav", class_="breadcrumbs")
    assert [item.text for item in section.find_all("li")] == ["Docs", "Query and analysis"]
    # a section with no landing page has a breadcrumb that is not a link
    orphan = page(result, "docs/use-cases/threat-hunting/").find("nav", class_="breadcrumbs")
    assert [item.text for item in orphan.find_all("li")] == ["Docs", "Use cases", "Threat hunting"]
    assert hrefs(orphan) == ["/docs/"]


def test_edit_this_page_shows_the_source_path(built, tmp_path):
    _out, result = built
    source = page(result, "docs/query/syntax/").find("p", class_="page-source")
    assert source.text == "Edit this page: docs/site/query/syntax.md"
    linked = lib.build(tmp_path, write=False, repo_url="https://example.com/org/repo/")
    link = page(linked, "docs/query/syntax/").find("p", class_="page-source").find("a")
    assert link.attrs["href"] == "https://example.com/org/repo/edit/main/docs/site/query/syntax.md"


def test_docs_home_is_generated_and_lists_sections(built):
    _out, result = built
    home = page(result, "docs/")
    assert home.find("h1").text == "Documentation"
    cards = home.find("ul", class_="docs-sections").find_all("a")
    assert [card.text for card in cards] == ["Getting started", "Query and analysis", "Use cases", "Extras"]


def test_a_root_index_page_replaces_the_generated_home(tmp_path):
    docs = lib.copy_docs(tmp_path / "docs")
    lib.write(os.path.join(docs, "index.md"), "---\ntitle: Welcome\n---\nStart [here](query/index.md).\n")
    result = lib.build(tmp_path / "out", docs, write=False)
    home = page(result, "docs/")
    assert home.find("h1").text == "Welcome"
    assert "/docs/query/" in hrefs(home.find("article"))


# -- anchors and table of contents ---------------------------------------------------------

def test_heading_anchors_and_table_of_contents(built):
    _out, result = built
    root = page(result, "docs/query/syntax/")
    article = root.find("article")
    assert [h.attrs["id"] for h in article.find_all("h2")] == ["field-terms", "field-terms-2"]
    assert article.find("h3").attrs["id"] == "wildcards"
    assert article.find("h1").attrs["id"] == "query-syntax"
    toc = root.find("nav", class_="toc")
    assert hrefs(toc) == ["#field-terms", "#wildcards", "#field-terms-2"]
    assert [item.attrs["class"] for item in toc.find_all("li")] == ["toc-l2", "toc-l3", "toc-l2"]
    # each heading carries a link to itself
    assert [a.attrs["href"] for a in article.find_all("a", class_="anchor")] == [
        "#field-terms", "#wildcards", "#field-terms-2"]


def test_page_with_few_headings_has_no_table_of_contents(built):
    _out, result = built
    assert page(result, "docs/query/stages/stats/").find("nav", class_="toc") is None


def test_title_and_lead_come_from_front_matter(built):
    _out, result = built
    root = page(result, "docs/query/exploring/")
    assert root.find("h1").text == "Exploring data"
    assert root.find("p", class_="lead").text == "Find out which fields an index has."
    assert root.find("title").text == "Exploring data · Query and analysis · Trailgrep"
    description = root.find("meta", name="description")
    assert description.attrs["content"] == "Find out which fields an index has."


def test_a_long_title_leaves_the_section_name_out(tmp_path):
    docs = lib.copy_docs(tmp_path / "docs")
    name = "Find which service account an agent used to read a secret"
    lib.write(os.path.join(docs, "query", "long.md"),
              "---\ntitle: %s\ndescription: A page whose own name is long.\norder: 90\n---\n"
              "Body text.\n" % name)
    result = lib.build(tmp_path / "out", docs, write=False)
    # A search result shows about 65 characters. With the section's name this title would
    # run well past that and lose the product's name, so the section's is left out.
    assert page(result, "docs/query/long/").find("title").text == name + " · Trailgrep"
    assert page(result, "docs/query/exploring/").find("title").text == (
        "Exploring data · Query and analysis · Trailgrep")
    assert len("Exploring data · Query and analysis · Trailgrep") <= 65


def test_page_without_front_matter_still_builds_with_a_warning(built):
    _out, result = built
    assert page(result, "docs/extras/notes/").find("h1").text == "Notes without front matter"
    assert any("extras/notes.md" in warning and "front matter" in warning for warning in result.warnings)


# -- link rewriting ----------------------------------------------------------------------

def test_markdown_links_are_rewritten_to_built_urls(built):
    _out, result = built
    overview = hrefs(page(result, "docs/query/").find("article"))
    assert overview == ["/docs/query/syntax/", "/docs/query/stages/stats/#grouping",
                        "/docs/getting-started/"]
    start = hrefs(page(result, "docs/getting-started/").find("article"))
    assert "/docs/query/syntax/#wildcards" in start
    same_page = hrefs(page(result, "docs/query/syntax/").find("article"))
    assert "#field-terms" in same_page and "/docs/query/" in same_page
    assert not [href for href in overview + start + same_page if ".md" in href]


def test_images_point_at_the_copied_asset(built):
    out, result = built
    image = page(result, "docs/query/syntax/").find("img")
    assert image.attrs["src"] == "/docs/_assets/diagram.svg"
    assert image.attrs["alt"] == "Diagram of a query"
    assert os.path.isfile(os.path.join(str(out), "docs", "_assets", "diagram.svg"))


def test_base_url_prefixes_every_internal_link(tmp_path):
    result = lib.build(tmp_path, write=False, base_url="/preview")
    root = page(result, "docs/query/")
    assert "/preview/docs/query/syntax/" in hrefs(root.find("article"))
    assert root.find("link", rel="stylesheet").attrs["href"].startswith("/preview/assets/site.css?v=")
    assert root.find("a", class_="brand").attrs["href"] == "/preview/"
    internal = [href for href in hrefs(root) if href.startswith("/")]
    assert internal and all(href.startswith("/preview/") for href in internal)


def test_relative_mode_links_resolve_on_disk(tmp_path):
    result = lib.build(tmp_path, relative=True)
    root = page(result, "docs/query/stages/stats/")
    assert root.find("a", class_="brand").attrs["href"] == "../../../../index.html"
    folder = os.path.join(str(tmp_path), "docs", "query", "stages", "stats")
    for href in hrefs(root):
        if "://" in href or href.startswith("#"):
            continue
        target = os.path.normpath(os.path.join(folder, href.split("#")[0].split("?")[0]))
        assert os.path.isfile(target), href
    assert "search-index.js" in result.files
    html = lib.parse(result.pages["docs/query/stages/stats/"]).root.find("html")
    assert html.attrs["data-root"] == "../../../../"


def test_url_resolve_is_the_inverse_of_href():
    for urls in (Urls("/"), Urls("/preview/"), Urls("/", relative=True)):
        for current in ("", "pricing/", "docs/query/syntax/", "404.html"):
            for target in ("", "docs/", "docs/query/#top", "assets/favicon.svg", "404.html"):
                assert urls.resolve(urls.href(target, current), current) == target
    assert Urls("/").resolve("https://example.com/x", "") is None
    assert Urls("/").resolve("mailto:a@example.com", "") is None
    assert Urls("/preview/").resolve("/elsewhere/", "").startswith("\x00")


# -- broken links ------------------------------------------------------------------------

BROKEN_PAGE = """---
title: Broken
order: 99
---
A [missing page](missing.md), a [missing heading](syntax.md#nope),
a [missing local heading](#nowhere) and a [fine link](syntax.md#wildcards).

![missing image](../_assets/none.png)

[outside the docs](../../README.md)
"""


def test_broken_links_fail_the_build_with_a_list(tmp_path):
    docs = lib.copy_docs(tmp_path / "docs")
    lib.write(os.path.join(docs, "query", "broken.md"), BROKEN_PAGE)
    with pytest.raises(builder.BuildError) as raised:
        lib.build(tmp_path / "out", docs)
    problems = raised.value.problems
    assert raised.value.summary == "5 broken internal links"
    assert problems == [
        'docs/site/query/broken.md:5: link to "missing.md": no such page',
        'docs/site/query/broken.md:8: image to "../_assets/none.png": no such file',
        'docs/site/query/broken.md:10: link to "../../README.md": no such page',
        'docs/site/query/broken.md:5: link to "syntax.md#nope": no heading with id "nope" in '
        'docs/site/query/syntax.md',
        'docs/site/query/broken.md:6: link to "#nowhere": no heading with id "nowhere" in '
        'docs/site/query/broken.md',
    ]
    assert not os.path.exists(str(tmp_path / "out")), "a failed build writes nothing"


def test_broken_links_can_be_allowed(tmp_path):
    docs = lib.copy_docs(tmp_path / "docs")
    lib.write(os.path.join(docs, "query", "broken.md"), BROKEN_PAGE)
    result = lib.build(tmp_path / "out", docs, allow_broken_links=True)
    assert len(result.broken_links) == 5
    article = page(result, "docs/query/broken/").find("article")
    assert "missing page" in article.text            # the text stays
    assert "/docs/query/syntax/#wildcards" in hrefs(article)
    assert not [href for href in hrefs(article) if "missing" in href]


def test_whole_site_check_catches_links_the_markdown_check_cannot(tmp_path):
    docs = lib.copy_docs(tmp_path / "docs")
    lib.write(os.path.join(docs, "query", "abs.md"),
              "---\ntitle: Abs\n---\n[pricing](/pricing/) and [nope](/no-such-page/) "
              "and [bad anchor](/pricing/#no-such-id)\n")
    with pytest.raises(builder.BuildError) as raised:
        lib.build(tmp_path / "out", docs, write=False)
    assert raised.value.problems == [
        'docs/query/abs/index.html: <a> link "/no-such-page/": no such page or file '
        '(no-such-page/index.html)',
        'docs/query/abs/index.html: <a> link "/pricing/#no-such-id": no element with id '
        '"no-such-id" in pricing/index.html',
    ]


def test_command_line_reports_broken_links_and_exits_nonzero(tmp_path, capsys):
    import build as build_cli

    docs = lib.copy_docs(tmp_path / "docs")
    lib.write(os.path.join(docs, "query", "broken.md"), BROKEN_PAGE)
    arguments = ["--out", str(tmp_path / "out"), "--docs", docs,
                 "--bench-results", str(tmp_path / "none")]
    assert build_cli.main(arguments) == 1
    captured = capsys.readouterr()
    assert "Build failed: 5 broken internal links" in captured.err
    assert 'docs/site/query/broken.md:5: link to "missing.md": no such page' in captured.err
    assert build_cli.main(arguments + ["--allow-broken-links"]) == 0
    captured = capsys.readouterr()
    assert "Built 21 HTML pages" in captured.out
    assert "broken link (allowed)" in captured.err


def test_two_sources_for_one_url_is_an_error(tmp_path):
    docs = lib.copy_docs(tmp_path / "docs")
    lib.write(os.path.join(docs, "query", "stages.md"), "---\ntitle: Clash\n---\nText\n")
    with pytest.raises(builder.BuildError) as raised:
        lib.build(tmp_path / "out", docs, write=False)
    assert "both build to /docs/query/stages/" in raised.value.problems[0]


# -- search index ------------------------------------------------------------------------

def test_search_index_lists_titles_headings_and_words(built):
    out, result = built
    with open(os.path.join(str(out), "search-index.json"), encoding="utf-8") as handle:
        index = json.load(handle)
    assert index["v"] == 1
    by_url = dict((entry["u"], entry) for entry in index["pages"])
    assert set(by_url) == set(path for path in result.pages if path != "404.html")
    syntax = by_url["docs/query/syntax/"]
    assert syntax["t"] == "Query syntax"
    assert syntax["s"] == "Query and analysis"
    assert syntax["d"] == "Write filters with fields, values and wildcards."
    assert syntax["h"] == [["Field terms", "field-terms"], ["Wildcards", "wildcards"],
                           ["Field terms", "field-terms-2"]]
    words = syntax["x"].split()
    assert "tokens" in words and "createaccesskey" in words and "useridentity.arn" in words
    assert "arn" in words, "dotted names are also indexed by their parts"
    assert len(words) == len(set(words)), "each word is stored once"
    assert not set(words) & {"the", "a", "of"}
    assert "query" not in words, "words already in the title are not repeated in the body"
    assert by_url["pricing/"]["s"] == "Site" and "proposal" in by_url["pricing/"]["x"].split()
    for entry in index["pages"]:
        assert "<" not in entry["x"] and ">" not in entry["x"]


def test_search_index_is_compact(built):
    out, _result = built
    with open(os.path.join(str(out), "search-index.json"), encoding="utf-8") as handle:
        raw = handle.read()
    assert "\n" not in raw
    assert raw == search.dump(json.loads(raw)["pages"]), "no spaces or indentation to strip"


def test_search_words():
    assert search.words("The userIdentity.arn of aws-cli/2.0 is _type=aws:cloudtrail") == [
        "useridentity.arn", "useridentity", "arn", "aws-cli/2.0", "aws", "cli", "_type",
        "type", "aws:cloudtrail", "cloudtrail"]


# -- sitemap, robots, 404 ------------------------------------------------------------------

def test_sitemap_and_robots(built, tmp_path):
    _out, result = built
    sitemap = result.files["sitemap.xml"].decode("utf-8")
    assert sitemap.count("<url>") == len(result.pages) - 1
    assert "<loc>/docs/query/syntax/</loc>" in sitemap and "404" not in sitemap
    assert result.files["robots.txt"].decode("utf-8") == "User-agent: *\nAllow: /\n"
    hosted = lib.build(tmp_path, write=False, base_url="/preview/", site_url="https://example.com")
    assert "<loc>https://example.com/preview/pricing/</loc>" in hosted.files["sitemap.xml"].decode("utf-8")
    assert "Sitemap: https://example.com/preview/sitemap.xml" in hosted.files["robots.txt"].decode("utf-8")
    canonical = page(hosted, "pricing/").find("link", rel="canonical")
    assert canonical.attrs["href"] == "https://example.com/preview/pricing/"


def test_every_page_carries_what_a_link_preview_reads(built, tmp_path):
    _out, result = built
    for path in result.pages:
        head = page(result, path).find("head")
        title = head.find("title").text
        assert head.find("meta", property="og:title").attrs["content"] == title, path
        assert head.find("meta", property="og:type").attrs["content"] == "website", path
        assert head.find("meta", name="twitter:card").attrs["content"] == "summary", path
        description = head.find("meta", name="description")
        shared = head.find("meta", property="og:description")
        assert (description is None) == (shared is None), path
        if description is not None:
            assert shared.attrs["content"] == description.attrs["content"], path
        # Without a host there is no full address to give, and a bare path is not one.
        assert head.find("meta", property="og:url") is None, path
        assert head.find("link", rel="canonical") is None, path
    hosted = lib.build(tmp_path, write=False, base_url="/preview/", site_url="https://example.com")
    assert sorted(hosted.pages) == sorted(result.pages)
    for path in hosted.pages:
        head = page(hosted, path).find("head")
        address = "https://example.com/preview/" + path
        assert head.find("link", rel="canonical").attrs["href"] == address, path
        assert head.find("meta", property="og:url").attrs["content"] == address, path


def test_not_found_page(built):
    _out, result = built
    root = page(result, "404.html")
    assert root.find("h1").text == "That page does not exist"
    assert root.find("meta", name="robots").attrs["content"] == "noindex"
    assert "/docs/" in hrefs(root.find("main"))


# -- output folder ------------------------------------------------------------------------

def test_rebuild_removes_only_files_the_previous_build_wrote(tmp_path):
    docs = lib.copy_docs(tmp_path / "docs")
    out = tmp_path / "out"
    lib.build(out, docs)
    keep = os.path.join(str(out), "CNAME")
    lib.write(keep, "example.com\n")
    stale = os.path.join(str(out), "docs", "query", "exploring", "index.html")
    assert os.path.isfile(stale)
    os.remove(os.path.join(docs, "query", "exploring.md"))
    lib.write(os.path.join(docs, "query", "syntax.md"),
              "---\ntitle: Query syntax\n---\n## Wildcards\n\nNo longer links to the removed page.\n")
    lib.build(out, docs)
    assert not os.path.exists(os.path.dirname(stale)), "the stale page and its folder are gone"
    assert os.path.isfile(keep), "a file the build did not write is left alone"


def test_missing_docs_folder_still_builds(tmp_path):
    result = lib.build(tmp_path / "out", tmp_path / "no-docs-here", write=False)
    assert result.docs_pages == 0
    home = page(result, "docs/")
    assert "No documentation pages are in this build yet" in home.find("article").text
    assert page(result, "").find("a", class_="header-cta").attrs["href"] == "/docs/"
    assert result.broken_links == []


# -- preview server path handling (no sockets) ---------------------------------------------

def test_serve_maps_request_paths_to_files(built):
    out, _result = built
    out = str(out)
    assert serve.locate(out, "/", "/") == (200, os.path.join(out, "index.html"))
    assert serve.locate(out, "/", "/docs/query/syntax/") == (
        200, os.path.join(out, "docs", "query", "syntax", "index.html"))
    assert serve.locate(out, "/", "/assets/site.css?v=abc") == (200, os.path.join(out, "assets", "site.css"))
    assert serve.locate(out, "/", "/docs/query") == (301, None)
    assert serve.locate(out, "/", "/nope/") == (404, os.path.join(out, "404.html"))
    assert serve.locate(out, "/", "/../../etc/hosts") == (404, os.path.join(out, "404.html"))
    assert serve.locate(out, "/", "/%2e%2e/%2e%2e/etc/hosts")[0] == 404
    assert serve.locate(out, "/preview/", "/preview/pricing/") == (
        200, os.path.join(out, "pricing", "index.html"))
    assert serve.locate(out, "/preview/", "/preview") == (301, None)
    assert serve.locate(out, "/preview/", "/pricing/")[0] == 404
