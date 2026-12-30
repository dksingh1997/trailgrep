"""Every built HTML page is checked with html.parser: a title, one h1, a lang attribute,
balanced tags, no external scripts or styles, and the basics of accessible markup."""

import re

import pytest

import site_testlib as lib

EXTERNAL = re.compile(r"^(?:[a-z][a-z0-9+.-]*:)?//", re.IGNORECASE)


@pytest.fixture(scope="module")
def result(tmp_path_factory):
    return lib.build(tmp_path_factory.mktemp("site"), write=False)


@pytest.fixture(scope="module")
def trees(result):
    return dict((path, lib.parse(markup)) for path, markup in result.pages.items())


def test_the_build_has_every_marketing_page(result):
    for path in ["", "product/", "pricing/", "compare/", "use-cases/", "open-source/",
                 "benchmarks/", "about/", "404.html", "docs/"]:
        assert path in result.pages, path


def test_tags_are_balanced_on_every_page(trees):
    for path, tree in trees.items():
        assert tree.problems == [], "%s: %s" % (path or "index", tree.problems[:5])
        assert tree.doctype == "doctype html", path


def test_every_page_has_a_title_one_h1_and_a_lang(trees):
    titles = {}
    for path, tree in trees.items():
        root = tree.root
        html = root.find("html")
        assert html is not None and html.attrs.get("lang") == "en", path
        found = root.find_all("title")
        assert len(found) == 1 and found[0].text.strip(), path
        assert found[0].parent.tag == "head", path
        headings = root.find_all("h1")
        assert len(headings) == 1, "%s has %d h1 elements" % (path, len(headings))
        assert headings[0].text.strip(), path
        titles.setdefault(found[0].text, []).append(path)
    duplicates = dict((title, paths) for title, paths in titles.items() if len(paths) > 1)
    assert not duplicates, "pages share a title: %r" % duplicates


def test_scripts_styles_and_images_are_never_external(trees):
    for path, tree in trees.items():
        root = tree.root
        for script in root.find_all("script"):
            source = script.attrs.get("src")
            if source is not None:
                assert not EXTERNAL.match(source), "%s loads script %s" % (path, source)
        for link in root.find_all("link"):
            href = link.attrs.get("href", "")
            assert not EXTERNAL.match(href) or link.attrs.get("rel") == "canonical", (
                "%s loads %s" % (path, href))
        for tag in ("img", "iframe", "source", "video", "audio", "object", "embed"):
            for element in root.find_all(tag):
                source = element.attrs.get("src") or element.attrs.get("data") or ""
                assert not EXTERNAL.match(source), "%s loads %s" % (path, source)
        for element in root.find_all():
            assert "style" not in element.attrs or "url(" not in element.attrs["style"], path


def test_one_stylesheet_and_small_scripts(result, trees):
    for path, tree in trees.items():
        sheets = [link for link in tree.root.find_all("link") if link.attrs.get("rel") == "stylesheet"]
        assert len(sheets) == 1, path
        external_scripts = [s for s in tree.root.find_all("script") if "src" in s.attrs]
        assert len(external_scripts) <= 2, path
        assert all("defer" in script.attrs for script in external_scripts), path
    assert len(result.files["assets/site.js"]) < 60000
    assert len(result.files["assets/site.css"]) < 80000
    assert len(result.files["assets/pricing.js"]) < 12000


def test_landmarks_and_skip_link(trees):
    for path, tree in trees.items():
        root = tree.root
        body = root.find("body")
        assert len(root.find_all("main")) == 1, path
        assert root.find("main").attrs.get("id") == "main", path
        assert body.find("header") is not None and body.find("footer") is not None, path
        skip = body.find("a", class_="skip-link")
        assert skip is not None and skip.attrs["href"] == "#main", path
        assert body.children[0] is skip, "%s: the skip link is the first thing in the body" % path
        navs = root.find_all("nav")
        labels = [nav.attrs.get("aria-label") for nav in navs]
        assert all(labels), "%s has a nav without a label" % path
        assert len(labels) == len(set(labels)), "%s has two navs with one label: %r" % (path, labels)


def test_ids_are_unique_and_references_resolve(trees):
    for path, tree in trees.items():
        root = tree.root
        ids = [element.attrs["id"] for element in root.find_all() if "id" in element.attrs]
        repeated = sorted(set(value for value in ids if ids.count(value) > 1))
        assert not repeated, "%s repeats ids %r" % (path, repeated)
        known = set(ids)
        for element in root.find_all():
            for attribute in ("aria-labelledby", "aria-controls", "aria-describedby", "for"):
                for value in element.attrs.get(attribute, "").split():
                    assert value in known, "%s: %s=%r points at nothing" % (path, attribute, value)


def test_interactive_elements_have_names(trees):
    for path, tree in trees.items():
        root = tree.root
        for link in root.find_all("a"):
            assert link.attrs.get("href"), "%s has a link without href" % path
            assert link.text or link.attrs.get("aria-label"), "%s has a link without text" % path
        for button in root.find_all("button"):
            assert button.attrs.get("type") in ("button", "submit"), path
            assert button.text or button.attrs.get("aria-label"), "%s has an unnamed button" % path
        for image in root.find_all("img"):
            assert "alt" in image.attrs, "%s has an image without alt" % path
        for svg in root.find_all("svg"):
            assert svg.attrs.get("aria-hidden") == "true" or svg.attrs.get("role") == "img", path
        labelled = set(label.attrs.get("for") for label in root.find_all("label"))
        for field in root.find_all("input") + root.find_all("select") + root.find_all("textarea"):
            assert field.attrs.get("id") in labelled or field.attrs.get("aria-label"), (
                "%s has an input without a label" % path)
        for element in root.find_all():
            handlers = [name for name in element.attrs if name.startswith("on")]
            assert not handlers, "%s has inline handlers %r" % (path, handlers)


def test_tables_have_header_cells_and_scroll_regions_are_focusable(trees):
    for path, tree in trees.items():
        for table in tree.root.find_all("table"):
            assert table.find("th") is not None, "%s has a table without header cells" % path
            for header in table.find("thead").find_all("th") if table.find("thead") else []:
                assert header.attrs.get("scope") == "col", path
        for region in tree.root.find_all("div", class_="table-wrap"):
            assert region.attrs.get("tabindex") == "0" and region.attrs.get("role") == "region", path
            assert region.attrs.get("aria-label"), path


def test_heading_levels_do_not_skip(trees):
    for path, tree in trees.items():
        main = tree.root.find("main")
        levels = [int(element.tag[1]) for element in main.find_all()
                  if re.match(r"^h[1-6]$", element.tag)]
        assert levels and levels[0] == 1, "%s: the first heading in main is not the h1" % path
        for before, after in zip(levels, levels[1:]):
            assert after <= before + 1, "%s jumps from h%d to h%d" % (path, before, after)


def test_script_in_markdown_content_is_inert(result, trees):
    markup = result.pages["docs/query/exploring/"]
    assert '&lt;script&gt;alert(&quot;x&quot;)&lt;/script&gt;' in markup
    article = trees["docs/query/exploring/"].root.find("article")
    assert article.find("script") is None
    assert 'alert("x")' in article.text
    for path, tree in trees.items():
        for script in tree.root.find_all("script"):
            inline = "".join(part for part in script.text_parts if isinstance(part, str))
            assert "alert" not in inline, path


def test_page_metadata(trees):
    for path, tree in trees.items():
        head = tree.root.find("head")
        assert head.find("meta", charset="utf-8") is not None, path
        viewport = head.find("meta", name="viewport")
        assert viewport is not None and "width=device-width" in viewport.attrs["content"], path
        assert head.find("link", rel="icon").attrs["href"].endswith("favicon.svg"), path
        if path not in ("docs/",) and not path.startswith("docs/extras"):
            description = head.find("meta", name="description")
            assert description is not None and len(description.attrs["content"]) > 20, path


def test_header_marks_the_current_section(trees):
    def current(path):
        nav = trees[path].root.find("nav", id="site-nav")
        return [link.text for link in nav.find_all("a") if link.attrs.get("aria-current") == "page"]

    assert current("pricing/") == ["Pricing"]
    assert current("docs/query/syntax/") == ["Docs"]
    assert current("") == []
    assert current("404.html") == []


def header_links(tree):
    nav = tree.root.find("nav", id="site-nav")
    return [(link.text, link.attrs["href"], link.attrs.get("aria-current")) for link in nav.find_all("a")]


def test_the_header_has_no_entry_for_a_guide_collection_that_is_not_written(trees):
    # The fixture docs have no `siem/` folder: an entry would be a second link to the
    # docs home, and both would be marked on every docs page.
    for path in ("", "pricing/", "docs/query/syntax/"):
        labels = [label for label, _href, _current in header_links(trees[path])]
        assert labels == ["Product", "Use cases", "Pricing", "Compare", "Open source", "Docs"], path


def test_the_header_links_to_the_guide_collection_from_every_page(tmp_path):
    docs = lib.copy_docs(tmp_path / "docs")
    lib.write(tmp_path / "docs" / "siem" / "index.md",
              "---\ntitle: SIEM and AI security guides\ndescription: Guides with worked "
              "examples and local exercises.\norder: 1\n---\nStart with [what a SIEM does]"
              "(what-is-siem.md).\n")
    lib.write(tmp_path / "docs" / "siem" / "what-is-siem.md",
              "---\ntitle: What a SIEM does\ndescription: What a SIEM collects, and what it "
              "does with it.\norder: 2\n---\nA SIEM collects logs.\n")
    built = lib.build(tmp_path / "out", docs, write=False)
    trees = dict((path, lib.parse(markup)) for path, markup in built.pages.items())
    for path, tree in trees.items():
        links = header_links(tree)
        assert [label for label, _href, _current in links] == [
            "Product", "Use cases", "Pricing", "Compare", "Open source", "Guides", "Docs"], path
        # Every page has it, and it leads to the collection itself and not to the docs home.
        (guides,) = [href for label, href, _current in links if label == "Guides"]
        (docs_home,) = [href for label, href, _current in links if label == "Docs"]
        assert guides != docs_home and guides.rstrip("/").endswith("siem"), path

    def current(path):
        return [label for label, _href, mark in header_links(trees[path]) if mark == "page"]

    # A guide is under Guides, and not under Docs as well.
    assert current("docs/siem/") == ["Guides"]
    assert current("docs/siem/what-is-siem/") == ["Guides"]
    assert current("docs/query/syntax/") == ["Docs"]
    assert current("docs/") == ["Docs"]
    assert current("pricing/") == ["Pricing"]
    assert current("") == []
    # The footer names it as well.
    footer = trees[""].root.find("footer")
    (link,) = [link for link in footer.find_all("a") if link.text == "SIEM guides"]
    assert link.attrs["href"].rstrip("/").endswith("siem")
