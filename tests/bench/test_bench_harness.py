"""The harness, run end to end against an in-memory engine, and the report built from its results."""

from __future__ import annotations

import gzip
import json
import os
import re
import shutil

import pytest

from bench import report
from bench.harness import (
    b0_correctness,
    b1_ingest,
    b2_index_size,
    b3_freshness,
    b4_latency,
    b5_baselines,
    common,
    trailgrep_api,
)
from bench.suite import split_query

SCOPED = re.compile(r"^_index=(\S+)\s*(.*)$", re.S)


class FakeEngine(object):
    """Keeps ingested events in memory and answers the administrative calls the harness makes."""

    def __init__(self):
        self.indexes = {}
        self.deleted = []
        self.healthy = True

    def health(self):
        return self.healthy

    def index_exists(self, name):
        return name in self.indexes

    def create_index(self, name, commit_timeout_secs=10, retention_days=None, exist_ok=True):
        self.indexes.setdefault(name, [])

    def delete_index(self, name, missing_ok=True):
        self.deleted.append(name)
        self.indexes.pop(name, None)

    def ingest(self, name, events, commit="auto"):
        events = list(events)
        self.indexes[name].extend(events)
        return {"ingested": len(events), "rejected": 0}

    def describe(self, name):
        held = self.indexes.get(name, [])
        return {
            "num_published_docs": len(held),
            "size_published_splits": 400 * len(held),
            "num_published_splits": 1,
        }

    def events(self, pattern):
        prefix = pattern.rstrip("*")
        return [
            event
            for name, held in self.indexes.items()
            if name.startswith(prefix)
            for event in held
        ]


def fake_execute(query, engine, start, end, limit=100, max_scan=None):
    """Answer a scoped query from the fake engine's memory, using the real row matcher."""
    filter_text, stages = split_query(query)
    index_pattern, inner = SCOPED.match(filter_text).groups()
    if inner.startswith("(") and inner.endswith(")"):
        inner = inner[1:-1]  # `scope_query` wraps the original filter in one pair of brackets
    matches = trailgrep_api.row_matcher(inner or "*")
    low, high = trailgrep_api.time_bounds(start, end)
    hits = [
        event
        for event in engine.events(index_pattern)
        if low <= event["_time"] < high and matches(event)
    ]
    meta = {
        "exact": True,
        "pushdown": bool(stages),
        "approximate": False,
        "partial": False,
        "matched": len(hits),
        "scanned": 0,
    }
    if stages:
        return {"columns": ["count"], "rows": [[len(hits)]], "events": None, "meta": meta}
    hits.sort(key=lambda event: event["_time"], reverse=True)
    return {"columns": None, "rows": None, "events": hits[:limit], "meta": meta}


@pytest.fixture(scope="module")
def query_package():
    pytest.importorskip("trailgrep.ingest")
    try:
        from trailgrep.query import compile_predicate, parse  # noqa: F401
    except Exception as err:
        pytest.skip("trailgrep.query is not available: %s" % err)


@pytest.fixture(scope="module")
def loaded(dataset):
    """A fake engine that the real ingest package has filled through B1."""
    pytest.importorskip("trailgrep.ingest")
    engine = FakeEngine()
    patch = pytest.MonkeyPatch()
    patch.setattr(trailgrep_api, "make_engine", lambda url: engine)
    try:
        ingest = b1_ingest.run(
            dataset["root"], "http://fake", workers=1, recreate=True, searchable_timeout=5
        )
    finally:
        patch.undo()
    return {"engine": engine, "ingest": ingest}


@pytest.fixture
def fake(monkeypatch, loaded):
    """Route the harness to the filled fake engine and the in-memory executor."""
    monkeypatch.setattr(trailgrep_api, "make_engine", lambda url: loaded["engine"])
    monkeypatch.setattr(trailgrep_api, "parse_query", lambda text: text)
    monkeypatch.setattr(trailgrep_api, "execute", fake_execute)
    return loaded["engine"]


# -- small helpers ---------------------------------------------------------------------


def test_percentiles_and_summary():
    values = [10.0, 20.0, 30.0, 40.0, 50.0]
    assert common.percentile(values, 0.5) == 30.0
    assert common.percentile(values, 0.0) == 10.0 and common.percentile(values, 1.0) == 50.0
    assert common.percentile(values, 0.95) == pytest.approx(48.0)
    assert common.percentile([], 0.5) is None
    summary = common.summarize(values)
    assert (summary["count"], summary["p50"], summary["min"], summary["max"], summary["mean"]) == (
        5,
        30.0,
        10.0,
        50.0,
        30.0,
    )
    assert common.summarize([])["p99"] is None
    assert common.rate(10, 0) is None and common.rate(10, 4) == 2.5


def test_machine_details_hold_no_host_or_user_name():
    details = common.machine()
    assert set(details) == {"cpu", "cores", "memory_gb", "os", "arch", "python"}
    assert details["cores"] >= 1 and details["python"].count(".") == 2
    text = json.dumps(details).lower()
    assert os.uname().nodename.lower() not in text
    assert os.path.basename(os.path.expanduser("~")).lower() not in text


def test_write_result_and_report_loading(tmp_path):
    out = str(tmp_path / "raw")
    first = common.write_result(
        "b2_index_size",
        {"index_prefix": "bench"},
        {"total": {}, "sources": []},
        "2026-12-24T00:00:00Z",
        {"totals": {"bytes": 1}},
        out,
        "run-a",
    )
    assert os.path.basename(first).startswith("b2_index_size-") and first.endswith("-run-a.json")
    with open(first) as handle:
        document = json.load(handle)
    assert set(document) == {
        "benchmark",
        "label",
        "started",
        "finished",
        "machine",
        "dataset",
        "params",
        "results",
    }
    with open(os.path.join(out, "notes.json"), "w") as handle:
        handle.write("{not json")
    older = dict(document, finished="2020-01-01T00:00:00Z", label="old")
    with open(os.path.join(out, "b2_index_size-older.json"), "w") as handle:
        json.dump(older, handle)
    runs = report.load_runs(out)
    assert list(runs) == ["b2_index_size"] and runs["b2_index_size"]["label"] == "run-a"
    assert report.load_runs(out, label="old")["b2_index_size"]["finished"] == "2020-01-01T00:00:00Z"
    assert report.load_runs(str(tmp_path / "missing")) == {}
    assert "No benchmark results found" in report.build_report({})


def test_ingest_speed_figures():
    figures = b1_ingest.speed(raw_bytes=2e9, seconds=3600.0, cpu=500.0, events=1e6)
    assert figures["gb_per_hour"] == 2.0
    assert figures["cpu_seconds_per_gb"] == 250.0
    assert figures["mb_per_second"] == pytest.approx(0.56, abs=0.01)
    assert b1_ingest.speed(0, 0, 0, 0)["gb_per_hour"] is None


def test_index_size_ratios():
    row = b2_index_size.size_row(
        "aws:cloudtrail",
        "bench-cloudtrail",
        {"events": 1000, "bytes": 250000, "splits": 2},
        {"bytes": 1000000, "gzip_bytes": 100000, "events": 1000},
    )
    assert (row["index_to_raw"], row["index_to_gzip"], row["bytes_per_event"]) == (0.25, 2.5, 250.0)
    assert row["events_match"] is True
    assert b2_index_size.ratio(5, 0) is None and b2_index_size.ratio(None, 5) is None


def test_client_threads_are_spread_over_processes():
    assert b4_latency.split_threads(10, 4) == [3, 3, 2, 2]
    assert b4_latency.split_threads(1, 4) == [1]
    assert b4_latency.split_threads(100, 4) == [25, 25, 25, 25]
    assert sum(b4_latency.split_threads(50, 3)) == 50


def test_index_rules_cover_exactly_the_generated_files(dataset):
    pytest.importorskip("trailgrep.ingest")
    store = trailgrep_api.local_store(dataset["root"])
    rules = trailgrep_api.index_rules("bench")
    assert [rule.index for rule in rules] == ["bench-cloudtrail", "bench-okta", "bench-github"]
    assert trailgrep_api.index_names("x")["okta:system"] == "x-okta"
    covered = []
    for rule in rules:
        covered.extend(info.key for info in trailgrep_api.rule_objects(store, rule))
    assert sorted(covered) == sorted(entry["path"] for entry in dataset["manifest"]["files"])


def test_describe_index_reads_the_engine_reply():
    engine = FakeEngine()
    engine.create_index("bench-okta")
    engine.ingest("bench-okta", [{"a": 1}, {"a": 2}])
    described = trailgrep_api.describe_index(engine, "bench-okta")
    assert (described["events"], described["bytes"], described["splits"]) == (2, 800, 1)
    assert trailgrep_api.describe_index(FakeEngine(), "missing")["events"] == 0


# -- B1 and B2 against the real ingest package -----------------------------------------


def test_b1_ingests_the_whole_dataset(dataset, loaded):
    totals = dataset["manifest"]["totals"]
    total = loaded["ingest"]["total"]
    assert total["events"] == totals["events"] and total["raw_bytes"] == totals["bytes"]
    assert total["objects"] == totals["files"]
    assert (total["failed"], total["bad_records"], total["rejected"], total["errors"]) == (
        0,
        0,
        0,
        [],
    )
    assert total["gb_per_hour"] > 0 and total["cpu_seconds_per_gb"] > 0
    assert total["searchable_timed_out"] is False
    by_type = dataset["manifest"]["by_type"]
    for source in loaded["ingest"]["sources"]:
        assert source["events"] == by_type[source["source_type"]]["events"]
        assert len(loaded["engine"].indexes[source["index"]]) == source["events"]


def test_b1_refuses_to_ingest_twice(dataset, loaded, monkeypatch):
    monkeypatch.setattr(trailgrep_api, "make_engine", lambda url: loaded["engine"])
    with pytest.raises(SystemExit) as caught:
        b1_ingest.run(dataset["root"], "http://fake", workers=1)
    assert "--recreate" in str(caught.value)


def test_harness_stops_when_the_engine_is_down(dataset, monkeypatch):
    engine = FakeEngine()
    engine.healthy = False
    monkeypatch.setattr(trailgrep_api, "make_engine", lambda url: engine)
    with pytest.raises(SystemExit):
        b2_index_size.run(dataset["root"], "http://fake")


def test_b2_compares_index_and_raw_sizes(dataset, fake):
    results = b2_index_size.run(dataset["root"], "http://fake")
    totals = dataset["manifest"]["totals"]
    assert results["total"]["events_match"] is True
    assert results["total"]["index_events"] == totals["events"]
    assert results["total"]["index_to_raw"] == round(400.0 * totals["events"] / totals["bytes"], 4)
    assert [row["source_type"] for row in results["sources"]] == [
        "aws:cloudtrail",
        "github:audit",
        "okta:system",
    ]
    assert all(row["events_match"] for row in results["sources"])


# -- B0, B3 and B4 with an in-memory executor ------------------------------------------


def test_b0_counts_agree_and_disagree(dataset, fake, query_package):
    results = b0_correctness.run(dataset["root"], "http://fake", workers=1)
    summary = results["summary"]
    assert summary["queries"] == summary["compared"] == summary["matching"] == 30
    assert (
        summary["mismatching"],
        summary["bad_pages"],
        summary["errors"],
        summary["without_matches"],
    ) == ([], [], [], [])
    assert summary["events_scanned"] == dataset["manifest"]["totals"]["events"]
    pages = [row["page"] for row in results["queries"] if row["shape"] == "events"]
    assert pages and all(page["checked"] and page["ok"] for page in pages)

    # Lose one event in the engine: the queries that match it must now be reported.
    held = fake.indexes["bench-okta"]
    lost = held.pop()
    try:
        again = b0_correctness.run(
            dataset["root"],
            "http://fake",
            workers=1,
            only=["histogram-all-by-type", "lookup-github-actor"],
        )
    finally:
        held.append(lost)
    assert again["summary"]["mismatching"] == ["histogram-all-by-type"]
    row = (
        again["queries"][-1]
        if again["queries"][-1]["id"] == "histogram-all-by-type"
        else again["queries"][0]
    )
    assert row["expected"] == row["engine"] + 1


def test_b0_brute_force_with_worker_processes(dataset, query_package):
    queries = common.suite_queries(
        dataset["root"], ["lookup-ip-cloudtrail", "histogram-all-by-type"]
    )
    specs, errors = b0_correctness.usable_specs(queries)
    assert errors == {}
    single = b0_correctness.brute_force(dataset["root"], "bench", specs, workers=1)
    several = b0_correctness.brute_force(dataset["root"], "bench", specs, workers=2)
    assert single["counts"] == several["counts"]
    assert single["counts"]["histogram-all-by-type"] == dataset["manifest"]["totals"]["events"]
    scenario = [
        record
        for record in dataset["answer_key"]["scenarios"]
        if record["scenario"] == "stolen_key_exfil"
    ][0]
    assert single["counts"]["lookup-ip-cloudtrail"] == scenario["event_count"]


def test_b0_reports_a_filter_the_matcher_rejects(dataset, monkeypatch):
    pytest.importorskip("trailgrep.ingest")

    def matcher(filter_text):
        if "sourceIPAddress" in filter_text:
            raise ValueError("no such operator")
        return lambda event: True

    monkeypatch.setattr(trailgrep_api, "row_matcher", matcher)
    results = b0_correctness.run(
        dataset["root"], brute_only=True, only=["lookup-ip-cloudtrail", "lookup-okta-user"]
    )
    rows = dict((row["id"], row) for row in results["queries"])
    assert "no such operator" in rows["lookup-ip-cloudtrail"]["error"]
    assert rows["lookup-ip-cloudtrail"]["expected"] is None
    assert rows["lookup-okta-user"]["expected"] == dataset["manifest"]["totals"]["events"]
    assert results["summary"]["errors"] == ["lookup-ip-cloudtrail"]


def test_b4_measures_every_level(dataset, fake, query_package):
    only = ["lookup-ip-okta", "rare-event-id", "count-clones-by-actor"]
    results = b4_latency.run(
        dataset["root"], "http://fake", levels=[1, 3], iterations=2, warmup=1, procs=1, only=only
    )
    assert [query["id"] for query in results["queries"]] == only and results["failed_queries"] == []
    for query in results["queries"]:
        assert query["cold_ms"] > 0 and query["error"] is None
        assert query["returned"] == ("table" if query["shape"] == "table" else "events")
        assert query["levels"]["1"]["count"] == 2 and query["levels"]["3"]["count"] == 6
        assert query["levels"]["3"]["errors"] == 0
        assert query["levels"]["3"]["p50"] <= query["levels"]["3"]["p99"]
        assert query["levels"]["3"]["queries_per_second"] > 0
    classes = set((row["class"], row["level"]) for row in results["by_class"])
    assert classes == {
        ("lookup", 1),
        ("lookup", 3),
        ("rare_token", 1),
        ("rare_token", 3),
        ("count_by_field", 1),
        ("count_by_field", 3),
    }


def test_b4_records_failing_queries(dataset, fake, monkeypatch):
    def broken(query, engine, start, end, limit=100, max_scan=None):
        raise RuntimeError("engine said no")

    monkeypatch.setattr(trailgrep_api, "execute", broken)
    results = b4_latency.run(
        dataset["root"],
        "http://fake",
        levels=[1],
        iterations=1,
        warmup=0,
        procs=1,
        only=["rare-event-id"],
    )
    assert results["failed_queries"] == ["rare-event-id"]
    assert (
        "engine said no" in results["queries"][0]["error"] and results["queries"][0]["levels"] == {}
    )


def test_b3_probe_file_looks_like_a_cloudtrail_delivery():
    pytest.importorskip("trailgrep.sources")
    from datetime import datetime, timezone

    from trailgrep.sources import get_source

    when = datetime(2026, 12, 20, 10, 5, 0, tzinfo=timezone.utc)
    key, body = b3_freshness.probe_object(25, "probe0123456789abcdef0123456789abcdef", when)
    assert re.search(get_source("aws:cloudtrail").key_regex, key)
    assert key.startswith("AWSLogs/111122223333/CloudTrail/us-east-1/2026/12/20/")
    records = json.loads(gzip.decompress(body))["Records"]
    assert len(records) == 25 and len(set(record["eventID"] for record in records)) == 25
    assert sum(1 for record in records if "probe0123456789abcdef" in record["userAgent"]) == 1
    assert all(record["eventTime"] == "2026-12-20T10:05:00Z" for record in records)


def test_b3_measures_time_to_searchable(monkeypatch, query_package):
    engine = FakeEngine()
    monkeypatch.setattr(trailgrep_api, "make_engine", lambda url: engine)
    monkeypatch.setattr(trailgrep_api, "parse_query", lambda text: text)
    polls = []

    def slow_execute(query, engine_, start, end, limit=100, max_scan=None):
        polls.append(query)
        if len(polls) % 3:  # the event only shows up on every third poll
            return {"columns": None, "rows": None, "events": [], "meta": {}}
        return fake_execute(query, engine_, start, end, limit)

    monkeypatch.setattr(trailgrep_api, "execute", slow_execute)
    made = []
    real_mkdtemp = b3_freshness.tempfile.mkdtemp
    monkeypatch.setattr(
        b3_freshness.tempfile, "mkdtemp", lambda **kw: made.append(real_mkdtemp(**kw)) or made[-1]
    )
    results = b3_freshness.run("http://fake", rounds=3, events=20, timeout=5, poll=0.01, pause=0)
    summary = results["summary"]
    assert (summary["rounds"], summary["found"], summary["timed_out"]) == (3, 3, 0)
    assert all(item["events_sent"] == 20 and item["found"] for item in results["rounds"])
    assert all(item["total_seconds"] >= item["ingest_seconds"] for item in results["rounds"])
    assert len(polls) == 9
    assert (
        engine.deleted == ["freshness-cloudtrail", "freshness-cloudtrail"] and engine.indexes == {}
    )
    assert made and not os.path.exists(made[0])  # the temporary store folder is removed


# -- B5 --------------------------------------------------------------------------------


def test_b5_splits_files_without_losing_any():
    files = ["f%d" % number for number in range(10)]
    groups = b5_baselines.split_files(files, 3)
    assert len(groups) == 3 and sorted(sum(groups, [])) == sorted(files)
    assert b5_baselines.split_files(files[:2], 8) == [["f0"], ["f1"]]


def test_b5_view_statements_name_the_dataset_files(dataset):
    statements = b5_baselines.view_statements(dataset["root"])
    assert len(statements) == 3
    assert "VIEW cloudtrail" in statements[0] and "AWSLogs/**/*.json.gz" in statements[0]
    assert "read_ndjson_objects" in statements[1] and "okta/**/*.json.gz" in statements[1]
    assert os.path.abspath(dataset["root"]) in statements[2]


@pytest.mark.skipif(
    not (shutil.which("rg") and shutil.which("gzip")), reason="ripgrep is not installed"
)
def test_b5_ripgrep_baseline_counts_occurrences(dataset):
    results = b5_baselines.run(
        dataset["root"], jobs=2, only=["lookup-ip-cloudtrail", "rare-event-id"], use_duckdb=False
    )
    assert results["rg"]["skipped"] is None and results["duckdb"]["skipped"] == "switched off"
    rows = dict((row["id"], row) for row in results["queries"])
    scenario = [
        record
        for record in dataset["answer_key"]["scenarios"]
        if record["scenario"] == "stolen_key_exfil"
    ][0]
    assert rows["lookup-ip-cloudtrail"]["rg"]["matches"] == scenario["event_count"]
    assert rows["rare-event-id"]["rg"]["matches"] == 1
    assert (
        rows["rare-event-id"]["rg"]["seconds"] > 0 and rows["rare-event-id"]["rg"]["error"] is None
    )


def test_b5_skips_cleanly_without_its_tools(dataset, monkeypatch):
    monkeypatch.setattr(b5_baselines.shutil, "which", lambda name: None)
    monkeypatch.setitem(__import__("sys").modules, "duckdb", None)  # makes `import duckdb` fail
    results = b5_baselines.run(dataset["root"])
    assert "not found" in results["rg"]["skipped"]
    assert "not installed" in results["duckdb"]["skipped"]
    assert results["queries"] == []


# -- report ----------------------------------------------------------------------------


def test_report_has_a_table_for_every_benchmark(
    dataset, fake, query_package, tmp_path, monkeypatch
):
    out = str(tmp_path / "raw")
    info = common.dataset_info(dataset["root"])
    started = common.now_iso()
    only = ["lookup-ip-okta", "rare-event-id"]
    common.write_result("b1_ingest", {"workers": 1}, fake_results_b1(dataset), started, info, out)
    common.write_result(
        "b2_index_size", {}, b2_index_size.run(dataset["root"], "http://fake"), started, info, out
    )
    common.write_result(
        "b0_correctness",
        {},
        b0_correctness.run(dataset["root"], "http://fake", only=only),
        started,
        info,
        out,
    )
    latency = b4_latency.run(
        dataset["root"], "http://fake", levels=[1, 2], iterations=1, warmup=0, procs=1, only=only
    )
    common.write_result(
        "b4_latency",
        {"levels": [1, 2], "iterations": 1, "warmup": 0, "procs": 1},
        latency,
        started,
        info,
        out,
    )
    freshness = {
        "summary": {
            "rounds": 2,
            "found": 2,
            "timed_out": 0,
            "total_seconds": common.summarize([1.5, 2.5]),
            "ingest_seconds": common.summarize([0.1, 0.2]),
            "commit_wait_seconds": common.summarize([1.4, 2.3]),
        },
        "rounds": [],
    }
    common.write_result(
        "b3_freshness",
        {"events_per_file": 200, "commit_timeout": 10},
        freshness,
        started,
        None,
        out,
    )
    baselines = b5_baselines.run(dataset["root"], only=only, use_duckdb=False)
    common.write_result("b5_baselines", {"jobs": 1}, baselines, started, info, out)

    text = report.build_report(report.load_runs(out))
    for title in report.TITLES.values():
        assert "## " + title in text
    assert "## Machine" in text and "## Dataset" in text and "Not run" not in text
    assert "| aws:cloudtrail |" in text and "| lookup-ip-okta |" in text
    assert "2 of 2 compared queries return the brute-force count" in text
    assert "DuckDB baseline skipped: switched off." in text
    assert "| File written to searchable | 2.000 |" in text
    width = None  # every row of a table has as many cells as the table's header
    for line in text.splitlines():
        if not line.startswith("|"):
            width = None
            continue
        cells = line.replace("\\|", "").count("|")
        width = cells if width is None else width
        assert cells == width, line

    target = tmp_path / "report.md"
    assert report.main(["--raw", out, "--out", str(target)]) == 0
    assert target.read_text() == text


def fake_results_b1(dataset):
    """B1 results in the harness's shape, built from the manifest instead of a timed run."""
    by_type = dataset["manifest"]["by_type"]
    sources = []
    for source in sorted(by_type):
        item = by_type[source]
        entry = {
            "source_type": source,
            "index": "bench",
            "seconds": 2.0,
            "objects": item["files"],
            "events": item["events"],
            "raw_bytes": item["bytes"],
            "failed": 0,
            "bad_records": 0,
            "rejected": 0,
            "error": None,
        }
        entry.update(b1_ingest.speed(item["bytes"], 2.0, 1.5, item["events"]))
        sources.append(entry)
    total = {
        "seconds": 6.0,
        "objects": sum(s["objects"] for s in sources),
        "events": sum(s["events"] for s in sources),
        "raw_bytes": sum(s["raw_bytes"] for s in sources),
        "failed": 0,
        "bad_records": 0,
        "rejected": 0,
        "errors": [],
        "seconds_until_searchable": 3.2,
        "searchable_timed_out": False,
        "engine_cpu_seconds": 4.0,
        "engine_cpu_seconds_per_gb": 333.3,
    }
    total.update(b1_ingest.speed(total["raw_bytes"], 6.0, 4.5, total["events"]))
    return {"total": total, "sources": sources}
