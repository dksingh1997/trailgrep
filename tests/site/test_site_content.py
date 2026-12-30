"""Content rules for the marketing pages: sourced comparisons, targets labelled as
targets, measurements labelled as measured, use-case cards from docs front matter, and
real queries. The price has its own file, test_site_pricing.py."""

import json
import os
import re

import pytest
import yaml

import site_testlib as lib
from sitegen import bench, brand, builder

PAGES = os.path.join(lib.SITE, "pages")
MARKETING = ["", "product/", "pricing/", "compare/", "use-cases/", "open-source/", "benchmarks/", "about/"]


@pytest.fixture(scope="module")
def result(tmp_path_factory):
    return lib.build(tmp_path_factory.mktemp("site"), write=False)


def main_of(result, path):
    return lib.parse(result.pages[path]).root.find("main")


def data(name):
    with open(os.path.join(PAGES, "data", name + ".yaml"), encoding="utf-8") as handle:
        return yaml.safe_load(handle)


# -- comparison --------------------------------------------------------------------------

ALLOWED_SOURCES = ("https://scanner.dev/pricing", "https://docs.scanner.dev/")


def test_every_comparison_row_is_sourced_to_public_docs_or_the_pricing_page():
    compare = data("compare")
    sources = compare["sources"]
    for key, source in sources.items():
        assert source["url"].startswith(ALLOWED_SOURCES), key
    used = set()
    rows = 0
    for group in compare["groups"]:
        for row in group["rows"]:
            rows += 1
            assert row["area"] and row["theirs"].strip() and row["ours"].strip()
            assert row.get("sources"), "%s has no source" % row["area"]
            for key in row["sources"]:
                assert key in sources, key
                used.add(key)
            assert row.get("status", "Target") in ("Target", "Planned", "Later", "Measured"), row["area"]
            if row.get("status") == "Measured":
                assert "{{ measured " in row["ours"] and "one laptop" in row["ours"], row["area"]
    assert rows >= 12
    assert used == set(sources), "every listed source is cited"


def test_comparison_page_shows_sources_date_and_neutral_wording(result):
    main = main_of(result, "compare/")
    assert brand.COMPARISON_DATE == "24 December 2026"
    assert main.text.count("24 December 2026") >= 2
    tables = main.find_all("table", class_="compare-table")
    assert len(tables) == len(data("compare")["groups"])
    for table in tables:
        heads = [th.text for th in table.find("thead").find_all("th")]
        assert heads == ["Area", "What Scanner documents", "What Trailgrep does"]
        for row in table.find("tbody").find_all("tr"):
            theirs = row.find_all("td")[0]
            links = [a.attrs["href"] for a in theirs.find_all("a")]
            assert links and all(link.startswith(ALLOWED_SOURCES) for link in links), row.text[:60]
            assert theirs.attrs["data-label"] == "What Scanner documents"
    loaded = re.compile(r"\b(best|worst|slow|expensive|cheap|inferior|superior|outdated|legacy|"
                        r"lacks|fails|unlike|only we|leader|leading|revolutionary|blazing)\b", re.IGNORECASE)
    assert not loaded.search(main.text), loaded.search(main.text)
    assert "no access to Scanner" in main.text, "the page says there is no head-to-head test"


def test_competitor_is_only_named_on_pages_that_cite_sources(result):
    for path in MARKETING:
        main = main_of(result, path)
        if "Scanner" not in main.text:
            continue
        links = [a.attrs["href"] for a in main.find_all("a")]
        assert any(link.startswith(ALLOWED_SOURCES) for link in links) or path == "", path
        assert "24 December 2026" in main.text or path == "", path
    home_links = [a.attrs["href"] for a in main_of(result, "").find_all("a")]
    assert "/compare/" in home_links


# -- no invented proof -------------------------------------------------------------------

def test_no_logos_testimonials_awards_or_invented_statistics(result):
    banned = re.compile(r"testimonial|trusted by|customers include|award|gartner|forrester|"
                        r"case study|\d+\s*% of (teams|customers|companies)|\d+x faster|"
                        r"\b\d[\d,]*\+? (customers|teams|companies|users)\b", re.IGNORECASE)
    for path in MARKETING + ["404.html"]:
        main = main_of(result, path)
        assert not banned.search(main.text), "%s: %s" % (path, banned.search(main.text))
        # Only the decorative, bundled covers are allowed. No customer logos, tracking
        # pixels, remote assets or promotional text in alternative labels. The use-case
        # page draws its figure in the page (an inline SVG), so it has no image.
        covers = {"": "lake.jpg", "product/": "ice.jpg"}
        images = main.find_all("img")
        assert len(images) == int(path in covers), path
        for image in images:
            asset = "assets/" + covers[path]
            assert image.attrs.get("src") == "/" + asset
            assert image.attrs.get("alt") == "" and "srcset" not in image.attrs
            assert result.files[asset].startswith(b"\xff\xd8")
            assert len(result.files[asset]) < 240000
        assert main.find("blockquote") is None, "%s has a quotation" % path


def test_homepage_index_bars_are_as_wide_as_the_measured_sizes(result):
    values = data("benchmarks")["measured"]["values"]
    rows = main_of(result, "").find("dl", class_="ratio").find_all("div", class_="ratio-row")
    assert [row.find("dt").text for row in rows] == [
        "Raw logs in your bucket", "Index, full profile", "Index, lean profile",
        "Index, compact profile"]
    sizes = ["100%", values["index_full"], values["index_lean"], values["index_compact"]]
    for row, size in zip(rows, sizes):
        assert row.find("span", class_="num").text == size
        assert row.find("rect").attrs["width"] == size.rstrip("%")
    assert main_of(result, "").find("span", class_="tag-measured") is None


def test_performance_figures_are_labelled_as_targets(result):
    home = main_of(result, "")
    cards = [card for card in home.find_all("li", class_="card")
             if re.search(r"\d+ (seconds|ms)", card.text)]
    assert len(cards) == 3
    for card in cards:
        assert card.find("span", class_="tag-target") is not None, card.text
    for path in MARKETING:
        main = main_of(result, path)
        if path not in ("benchmarks/", "compare/"):
            assert main.find("span", class_="tag-measured") is None, "%s shows a measured tag" % path
    compare = main_of(result, "compare/")
    measured = 0
    for row in compare.find_all("tr"):
        cells = row.find_all("td")
        if len(cells) == 2 and re.search(r"\b\d+ seconds\b", cells[1].text):
            assert cells[1].find("span", class_="tag-target") is not None, cells[1].text
        if len(cells) == 2 and cells[1].find("span", class_="tag-measured") is not None:
            measured += 1
            assert "Measured on one laptop" in cells[1].text, cells[1].text
    assert measured == 1, "only the index size is a measured row"


# -- benchmarks --------------------------------------------------------------------------

def test_benchmark_targets_match_the_plan():
    targets = dict((row["id"], row) for row in data("benchmarks")["targets"])
    assert sorted(targets) == ["B%d" % number for number in range(10)]
    assert targets["B2"]["target"] == "Under 25%"
    assert "15 seconds" in targets["B3"]["target"] and "10 seconds" in targets["B6"]["target"]
    assert "300 ms" in targets["B4"]["target"] and "1.5 seconds" in targets["B4"]["target"]
    assert "150 GB an hour" in targets["B1"]["target"] and "85%" in targets["B7"]["target"]


def targets_table(main):
    return [table for table in main.find_all("table", class_="bench-table")
            if table.attrs.get("id") != "measured-table"][0]


def test_benchmarks_page_without_suite_results_shows_its_targets_only(result):
    main = main_of(result, "benchmarks/")
    assert "No suite results yet" in main.text and "targets, not results" in main.text
    rows = targets_table(main).find("tbody").find_all("tr")
    assert len(rows) == 10
    for row in rows:
        assert row.find("span", class_="tag-target").text == "Target"
        assert row.find("span", class_="tag-measured") is None
    assert main.find("section", class_="bench-run") is None


def test_first_measurements_are_the_given_figures_with_the_caveat(result):
    main = main_of(result, "benchmarks/")
    table = main.find("table", id="measured-table")
    rows = dict((row.find("th").text, row.find_all("td")) for row in table.find("tbody").find_all("tr"))
    assert list(rows) == ["Index size after merges", "Ingest speed", "Group-by latency"]
    for cells in rows.values():
        assert cells[0].find("span", class_="tag-measured").text == "Measured"
    assert rows["Index size after merges"][0].text == (
        "Measured 57.6% of the raw size on the full profile, 35.6% on lean, 27.8% on compact")
    assert rows["Ingest speed"][0].text == "Measured 40 to 45 MB/s, depending on the index profile"
    assert "8 worker processes on the 14-core laptop" in rows["Ingest speed"][1].text
    assert rows["Group-by latency"][0].text == "Measured 8 to 36 ms"
    assert "all 1.94 million events" in rows["Group-by latency"][1].text
    assert "not in a result file yet" in rows["Group-by latency"][1].text
    text = main.text
    assert "the public flaws.cloud CloudTrail dataset, 1,939,207 events, 2.39 GB of raw JSON" in text
    assert "Measured on a laptop, not a head-to-head" in text
    assert "not measured on cloud hardware" in text and "no other product was run" in text
    assert "there is no head-to-head run" in text
    figures = set()
    for cells in rows.values():
        figures |= set(re.findall(r"\d[\d.,]*\s?(?:%|MB/s|ms\b)", cells[0].text))
    assert figures == {"57.6%", "35.6%", "27.8%", "45 MB/s", "36 ms"}, figures


def test_measured_figures_agree_with_the_result_file():
    path = os.path.join(lib.REPO, "bench", "results", "measured.json")
    if not os.path.isfile(path):
        pytest.skip("bench/results/measured.json is not there")
    with open(path, encoding="utf-8") as handle:
        recorded = json.load(handle)
    values = data("benchmarks")["measured"]["values"]
    for profile in ("full", "lean", "compact"):
        assert values["index_" + profile] == "%.1f%%" % (100 * recorded["index_ratio"][profile])
        share = 100.0 * recorded["index_bytes"][profile] / recorded["dataset"]["raw_bytes"]
        assert values["index_" + profile] == "%.1f%%" % share
    low, high = re.match(r"(\d+) to (\d+) MB/s$", values["ingest_speed"]).groups()
    speeds = recorded["ingest_mb_per_second"].values()
    assert int(low) <= min(speeds) < int(low) + 1 and int(high) - 1 < max(speeds) <= int(high)
    assert values["events"] == "{:,}".format(recorded["dataset"]["events"])
    assert values["events_short"] == "%.2f million" % (recorded["dataset"]["events"] / 1e6)
    assert values["raw"] == "%.2f GB" % (recorded["dataset"]["raw_bytes"] / 1e9)
    assert "%s cores" % values["cores"] in recorded["machine"] and "Apple M4 Pro" in recorded["machine"]
    assert "Quickwit 0.9.3 single node" in recorded["machine"]
    assert "%s worker processes" % values["ingest_workers"] in recorded["method"]
    assert values["date"] == "24 December 2026" and recorded["date"] == "2026-12-24"
    assert not [key for key in recorded if "group" in key.lower()], (
        "the group-by figure is now recorded: say so in data/benchmarks.yaml")


def write_run(folder, name, document):
    lib.write(os.path.join(str(folder), name), json.dumps(document))


def bench_main(tmp_path, bench_dir):
    built = lib.build(tmp_path / "out", write=False, bench_dir=str(bench_dir))
    return main_of(built, "benchmarks/"), built


def test_benchmarks_page_shows_results_when_the_correctness_run_passed(tmp_path):
    runs = tmp_path / "results"
    write_run(runs, "b0_correctness-1.json", {"benchmark": "b0_correctness", "results": {"passed": True, "queries": 30}})
    write_run(runs, "b1_ingest-1.json", {
        "benchmark": "b1_ingest", "finished": "2026-12-25T10:00:00Z",
        "machine": {"cpu": "Test CPU", "cores": 8, "memory_gb": 16.0, "os": "Darwin 24"},
        "results": {"total": {"gb_per_hour": 187.25, "events": 1900000, "note": "<b>raw</b>"}}})
    main, built = bench_main(tmp_path, runs)
    assert "Measured results" in main.text and "No suite results yet" not in main.text
    run = [section for section in main.find_all("section", class_="bench-run") if "B1" in section.find("h3").text][0]
    assert "Ingest speed and compute cost" in run.find("h3").text
    assert run.find("span", class_="tag-measured") is not None
    values = dict((row.find("th").text, row.find("td").text) for row in run.find("tbody").find_all("tr"))
    assert values["total.gb_per_hour"] == "187.25" and values["total.events"] == "1,900,000"
    assert values["total.note"] == "<b>raw</b>", "values are escaped, not rendered"
    assert "Test CPU, 8 cores, 16.0 GB memory" in run.text and "b1_ingest-1.json" in run.text
    assert "Target: 150 GB an hour" in run.text
    assert len(targets_table(main).find("tbody").find_all("tr")) == 10, "the targets stay on the page"
    assert not [warning for warning in built.warnings if "bench" in warning]


def test_benchmarks_page_withholds_numbers_without_a_passing_correctness_run(tmp_path):
    runs = tmp_path / "results"
    write_run(runs, "b1_ingest-1.json", {"benchmark": "b1_ingest", "results": {"total": {"gb_per_hour": 187.25}}})
    main, _built = bench_main(tmp_path, runs)
    assert "Results withheld" in main.text and "187.25" not in main.text
    assert main.find("section", class_="bench-run") is None
    assert targets_table(main).find("span", class_="tag-measured") is None
    write_run(runs, "b0_correctness-1.json", {"benchmark": "b0_correctness", "results": {"passed": False}})
    main, _built = bench_main(tmp_path, runs)
    assert "Results withheld" in main.text and "187.25" not in main.text
    write_run(runs, "b0_correctness-1.json", {"benchmark": "b0_correctness", "results": {"total": {"mismatches": 2}}})
    main, _built = bench_main(tmp_path, runs)
    assert "187.25" not in main.text


def test_unreadable_result_files_are_skipped_with_a_warning(tmp_path):
    runs = tmp_path / "results"
    lib.write(os.path.join(str(runs), "broken.json"), "{not json")
    lib.write(os.path.join(str(runs), "list.json"), "[1, 2]")
    main, built = bench_main(tmp_path, runs)
    assert "No suite results yet" in main.text
    assert len([warning for warning in built.warnings if "bench results" in warning]) == 2


def test_files_that_are_not_suite_runs_are_left_alone(tmp_path):
    runs = tmp_path / "results"
    write_run(runs, "measured.json", {"index_ratio": {"full": 0.5756}, "results": {"passed": True}})
    write_run(runs, "costmodel.json", {"price_table": {"rates": {"full": "0.10"}}})
    main, built = bench_main(tmp_path, runs)
    assert "No suite results yet" in main.text and "Results withheld" not in main.text
    assert main.find("section", class_="bench-run") is None
    assert not [warning for warning in built.warnings if "bench" in warning]


def test_gate_state_reads_the_shapes_a_run_may_have():
    assert bench.gate_state({"results": {"passed": True}}) is True
    assert bench.gate_state({"passed": False}) is False
    assert bench.gate_state({"results": {"total": {"mismatches": 0}}}) is True
    assert bench.gate_state({"results": {"total": {"failed": 3}}}) is False
    assert bench.gate_state({"results": {"anything": 1}}) is None
    assert bench.benchmark_id("b4_search-2026.json", {}) == "B4"
    assert bench.benchmark_id("x.json", {"benchmark": "b10_extra"}) == "B10"
    assert not bench.gate_passed([("b1.json", {"results": {"passed": True}})]), "only B0 opens the gate"


# -- use cases ---------------------------------------------------------------------------

def test_use_case_cards_come_from_docs_front_matter(result):
    cards = main_of(result, "use-cases/").find("ul", class_="card-grid").find_all("li")
    assert [card.find("h3").text for card in cards] == ["Incident response", "Threat hunting"]
    assert [card.find("a").attrs["href"] for card in cards] == [
        "/docs/use-cases/incident-response/", "/docs/use-cases/threat-hunting/"]
    assert "Build a timeline for one entity across sources." in cards[0].text


def test_use_case_cards_fall_back_when_the_docs_are_missing(tmp_path):
    built = lib.build(tmp_path / "out", tmp_path / "no-docs", write=False)
    cards = main_of(built, "use-cases/").find("ul", class_="card-grid").find_all("li")
    assert len(cards) == 6 and cards[0].find("h3").text == "Incident response"
    assert all(card.find("a") is None for card in cards)
    assert all("Guide not written yet" in card.text for card in cards)


# -- page sources ------------------------------------------------------------------------

def page_code_blocks(language):
    pattern = re.compile(r'\{\{\s*code\s+%s(?:\s+"[^"]*")?\s*\}\}\n(.*?)\n?[ \t]*\{\{\s*endcode\s*\}\}' % language,
                         re.DOTALL)
    found = []
    for name in sorted(os.listdir(PAGES)):
        if name.endswith(".html"):
            with open(os.path.join(PAGES, name), encoding="utf-8") as handle:
                found.extend((name, match.group(1)) for match in pattern.finditer(handle.read()))
    return found


def test_every_query_shown_on_the_site_parses():
    parser = pytest.importorskip("trailgrep.query.parser")
    blocks = page_code_blocks("query")
    assert len(blocks) >= 4
    for name, text in blocks:
        parser.parse(text)
    rule = yaml.safe_load([text for name, text in page_code_blocks("yaml") if "query:" in text][0])
    parser.parse(rule["query"])
    assert rule["id"] and rule["severity"] in ("info", "low", "medium", "high", "critical")


def test_homepage_invites_the_reader_to_a_reproducible_investigation(result):
    query = pytest.importorskip("trailgrep.query")
    from trailgrep.engine.fake import FakeEngine

    home = main_of(result, "")
    assert home.find("h1").text.strip() == "A data lake for security events."
    assert home.find("p", class_="intro-summary").text == (
        "Trace API calls and flag suspicious access in the audit logs you already store.")
    assert "#investigate" in [a.attrs["href"] for a in home.find_all("a")]
    assert home.find("section", class_="case-study").attrs["id"] == "investigate"
    rows = home.find("div", class_="case-panel").find_all("details")
    assert [row.attrs["id"] for row in rows] == ["identity", "list-secrets", "secret-read"]
    calls = ("GetCallerIdentity", "ListSecrets", "GetSecretValue", "GetSecretValue")
    events = []
    for i, call in enumerate(calls):
        suffix = "other" if i == 3 else "build-agent"
        event = {
            "_id": str(i), "_type": "aws:cloudtrail",
            "_time": "2026-01-01T09:41:%02dZ" % (2, 4, 5, 6)[i],
            "userIdentity.arn": "arn:aws:sts::111122223333:assumed-role/ci/" + suffix,
            "eventName": call,
        }
        if i == 2:
            event["errorCode"] = "AccessDenied"
        events.append(event)
    engine = FakeEngine()
    engine.create_index("sample")
    engine.ingest("sample", list(reversed(events)))
    text, = (text for name, text in page_code_blocks("query") if name == "index.html")
    found = query.execute(query.parse(text), engine, None, None)
    assert len(found.rows) == len(rows)
    for (when, call, error), row in zip(found.rows, rows):
        summary = row.find("summary")
        assert summary.find("time").text == when[11:19]
        assert [item.text for item in summary.find_all("span")] == [call, error or "Success"]


def test_commands_shown_on_the_site_are_in_the_cli_spec():
    with open(os.path.join(lib.REPO, "docs", "spec", "cli.md"), encoding="utf-8") as handle:
        spec = handle.read()
    commands = set()
    for _name, text in page_code_blocks("bash"):
        for line in text.replace("\\\n", " ").splitlines():
            words = line.split()
            if words[:1] == ["trailgrep"]:
                commands.add(" ".join(words[:3] if words[1] in ("rules", "backfill", "index") else words[:2]))
    assert len(commands) >= 8
    for command in sorted(commands):
        head, tail = command.split()[1], command.split()[-1]
        assert re.search(r"`trailgrep %s[ `|]" % re.escape(head), spec), command
        assert tail in spec, command


def test_examples_use_only_reserved_identifiers():
    account = re.compile(r"\b\d{12}\b")
    address = re.compile(r"\b(?:\d{1,3}\.){3}\d{1,3}\b")
    for name in sorted(os.listdir(PAGES)):
        if not name.endswith(".html"):
            continue
        with open(os.path.join(PAGES, name), encoding="utf-8") as handle:
            text = handle.read()
        assert set(account.findall(text)) <= {"111122223333"}, name
        for ip in address.findall(text):
            assert ip.startswith(("198.51.100.", "203.0.113.", "127.0.0.1")), "%s uses %s" % (name, ip)


def test_unknown_component_and_escaped_code_directive(tmp_path):
    pages = tmp_path / "pages"
    lib.write(str(pages / "index.html"),
              "---\ntitle: T\npath: /\n---\n<h1>T</h1>\n{{ code text \"A <title>\" }}\n<b>x</b> {{ y }} & z\n{{ endcode }}\n"
              '<a href="@doc:nope/missing.md">docs</a> <a href="@/">home</a>\n')
    # the header and footer link to pages this small site does not have
    options = lib.config(tmp_path / "out", pages_dir=str(pages), allow_broken_links=True)
    built = builder.build(options, write=False)
    main = main_of(built, "")
    assert main.find("code").text == "<b>x</b> {{ y }} & z" and main.find("b") is None
    assert main.find("span", class_="code-title").text == "A <title>"
    assert [a.attrs["href"] for a in main.find_all("a")] == ["/docs/", "/"]
    lib.write(str(pages / "bad.html"), "---\ntitle: Bad\n---\n<h1>Bad</h1>{{ no_such_block }}\n")
    with pytest.raises(builder.BuildError) as raised:
        builder.build(options, write=False)
    assert raised.value.problems == ["bad.html: unknown component {{ no_such_block }}"]


# -- the real docs tree ------------------------------------------------------------------

@pytest.fixture(scope="module")
def real_site(tmp_path_factory):
    """The site built from the real `docs/site`, with each page parsed once."""
    real = os.path.join(lib.REPO, "docs", "site")
    if not os.path.isdir(real):
        pytest.skip("docs/site has not been written yet")
    built = lib.build(tmp_path_factory.mktemp("real"), real, write=False,
                      allow_broken_links=True)
    return built, {path: lib.parse(markup) for path, markup in built.pages.items()}


def test_real_docs_tree_builds_into_valid_pages(real_site):
    built, trees = real_site
    assert built.docs_pages >= 1
    for path, tree in trees.items():
        assert tree.problems == [], "%s: %s" % (path, tree.problems[:3])
        assert len(tree.root.find_all("h1")) == 1, path
        assert tree.root.find("title").text.strip(), path
        article = tree.root.find("article")
        if article is not None:
            assert article.find("script") is None and article.find("iframe") is None, path


def test_the_real_site_links_to_its_guide_collection_from_the_header_of_every_page(real_site):
    """The collection of SIEM guides was two clicks from the home page, through the docs:
    the header of every page now names it."""
    _built, trees = real_site
    assert "docs/siem/" in trees
    for path, tree in trees.items():
        nav = tree.root.find("nav", id="site-nav")
        guides = [link for link in nav.find_all("a") if link.text == "Guides"]
        assert len(guides) == 1, path
    home = trees[""].root.find("nav", id="site-nav")
    (link,) = [link for link in home.find_all("a") if link.text == "Guides"]
    assert link.attrs["href"] in ("docs/siem/", "/docs/siem/")


def test_no_two_indexed_pages_share_a_title_or_a_description(real_site):
    """A search result shows a page's title and description. Two pages with the same one
    compete for one result, and the reader cannot tell which of them is which."""
    _built, trees = real_site
    titles, descriptions = {}, {}
    for path, tree in trees.items():
        head = tree.root.find("head")
        robots = head.find("meta", name="robots")
        if robots is not None and "noindex" in robots.attrs.get("content", ""):
            continue
        titles.setdefault(head.find("title").text.strip(), []).append(path)
        description = head.find("meta", name="description")
        assert description is not None and description.attrs["content"].strip(), path
        descriptions.setdefault(description.attrs["content"].strip(), []).append(path)
    assert len(titles) > 100
    assert {title: paths for title, paths in titles.items() if len(paths) > 1} == {}
    assert {text: paths for text, paths in descriptions.items() if len(paths) > 1} == {}
