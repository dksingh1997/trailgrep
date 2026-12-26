"""Turn the raw benchmark results into one Markdown report.

    python3 -m bench.report                        # print the report
    python3 -m bench.report --out bench/reports/report.md

Reads the JSON files the harness wrote under `bench/reports/raw/` and uses the newest run
of each benchmark (of each `--label`, when one is given). The report has the machine
details, the dataset, and one table per benchmark.
"""

from __future__ import annotations

import argparse
import json
import os
from typing import Any, Dict, Iterable, List, Optional, Sequence

HERE = os.path.dirname(os.path.abspath(__file__))
RAW_DIR = os.path.join(HERE, "reports", "raw")
ORDER = (
    "b0_correctness",
    "b1_ingest",
    "b2_index_size",
    "b3_freshness",
    "b4_latency",
    "b5_baselines",
)
TITLES = {
    "b0_correctness": "B0 Correctness: engine count against brute force",
    "b1_ingest": "B1 Ingest speed",
    "b2_index_size": "B2 Index size",
    "b3_freshness": "B3 Freshness: file written to searchable",
    "b4_latency": "B4 Query latency",
    "b5_baselines": "B5 Baselines without an index",
}


# -- formatting ------------------------------------------------------------------------


def fmt(value: Any, digits: int = 2) -> str:
    """A table cell: numbers with thousands separators, booleans as yes or no, None as a dash."""
    if value is None:
        return "-"
    if isinstance(value, bool):
        return "yes" if value else "no"
    if isinstance(value, int):
        return "{:,}".format(value)
    if isinstance(value, float):
        return "{:,.{digits}f}".format(value, digits=digits)
    return str(value).replace("|", "\\|").replace("\n", " ")


def human_bytes(value: Optional[float]) -> str:
    """`1.50 GB` style sizes, in powers of 1000 like the generator's `--gb`."""
    if value is None:
        return "-"
    amount = float(value)
    for unit in ("B", "kB", "MB", "GB", "TB"):
        if abs(amount) < 1000.0 or unit == "TB":
            return "%d B" % amount if unit == "B" else "%.2f %s" % (amount, unit)
        amount /= 1000.0
    return "%.2f TB" % amount


def table(headers: Sequence[str], rows: Iterable[Sequence[Any]]) -> str:
    """A Markdown table. Cells are formatted with `fmt` unless they are already text."""
    lines = ["| " + " | ".join(headers) + " |", "|" + "|".join("---" for _ in headers) + "|"]
    for row in rows:
        lines.append(
            "| " + " | ".join(cell if isinstance(cell, str) else fmt(cell) for cell in row) + " |"
        )
    return "\n".join(lines)


# -- loading ---------------------------------------------------------------------------


def load_runs(raw_dir: str, label: Optional[str] = None) -> Dict[str, Dict[str, Any]]:
    """The newest result of each benchmark found in `raw_dir`, by benchmark name."""
    newest = {}  # type: Dict[str, Dict[str, Any]]
    if not os.path.isdir(raw_dir):
        return newest
    for name in sorted(os.listdir(raw_dir)):
        if not name.endswith(".json"):
            continue
        try:
            with open(os.path.join(raw_dir, name), "r", encoding="utf-8") as handle:
                run = json.load(handle)
        except (OSError, ValueError):
            continue
        if not isinstance(run, dict) or "benchmark" not in run or "results" not in run:
            continue
        if label is not None and run.get("label") != label:
            continue
        run["file"] = name
        held = newest.get(run["benchmark"])
        if held is None or (run.get("finished") or "", name) >= (
            held.get("finished") or "",
            held["file"],
        ):
            newest[run["benchmark"]] = run
    return newest


# -- sections --------------------------------------------------------------------------


def machine_section(runs: Dict[str, Dict[str, Any]]) -> str:
    """Machine details; one column per distinct machine if the runs came from several."""
    machines = []  # type: List[Dict[str, Any]]
    used_by = []  # type: List[List[str]]
    for name in ORDER:
        if name not in runs:
            continue
        details = runs[name].get("machine") or {}
        if details in machines:
            used_by[machines.index(details)].append(name)
        else:
            machines.append(details)
            used_by.append([name])
    fields = (
        ("CPU", "cpu"),
        ("Cores", "cores"),
        ("Memory (GB)", "memory_gb"),
        ("Operating system", "os"),
        ("Architecture", "arch"),
        ("Python", "python"),
    )
    headers = ["Detail"] + [
        "Machine %d" % (n + 1) if len(machines) > 1 else "Value" for n in range(len(machines))
    ]
    rows = [[title] + [fmt(details.get(key)) for details in machines] for title, key in fields]
    rows.append(
        ["Benchmarks"]
        + [", ".join(name.split("_")[0].upper() for name in names) for names in used_by]
    )
    return "## Machine\n\n" + table(headers, rows)


def dataset_section(runs: Dict[str, Dict[str, Any]]) -> str:
    """The dataset the benchmarks ran on, from the first run that recorded one."""
    dataset = next(
        (runs[name]["dataset"] for name in ORDER if name in runs and runs[name].get("dataset")),
        None,
    )
    if not dataset:
        return ""
    by_type = dataset.get("by_type") or {}
    rows = []
    for source in sorted(by_type):
        item = by_type[source]
        rows.append(
            [
                source,
                item.get("files"),
                item.get("events"),
                human_bytes(item.get("bytes")),
                human_bytes(item.get("gzip_bytes")),
                fmt(item["gzip_bytes"] / float(item["bytes"]), 3) if item.get("bytes") else "-",
            ]
        )
    totals = dataset.get("totals") or {}
    rows.append(
        [
            "**all**",
            totals.get("files"),
            totals.get("events"),
            human_bytes(totals.get("bytes")),
            human_bytes(totals.get("gzip_bytes")),
            fmt(totals["gzip_bytes"] / float(totals["bytes"]), 3) if totals.get("bytes") else "-",
        ]
    )
    generator = dataset.get("generator") or {}
    span = dataset.get("time_range") or {}
    lines = [
        "## Dataset",
        "",
        "Synthetic logs from `bench.gen`: seed %s, %s days, %s to %s, %s attack scenario instances."
        % (
            fmt(generator.get("seed")),
            fmt(generator.get("days")),
            span.get("start", "-"),
            span.get("end", "-"),
            fmt(dataset.get("scenario_instances")),
        ),
        "",
        table(["Source type", "Files", "Events", "Raw size", "Gzip size", "Gzip ratio"], rows),
    ]
    return "\n".join(lines)


def b0_section(run: Dict[str, Any]) -> str:
    results = run["results"]
    summary = results["summary"]
    rows = []
    for row in results["queries"]:
        meta = row.get("meta") or {}
        page = row.get("page") or {}
        rows.append(
            [
                row["id"],
                row["class"],
                row.get("expected"),
                row.get("engine"),
                row.get("match"),
                meta.get("exact"),
                meta.get("pushdown"),
                page.get("ok") if page.get("checked") else None,
                fmt(row.get("error")),
            ]
        )
    lines = [
        "%d of %d compared queries return the brute-force count; %d events in %d files were scanned in %s s."
        % (
            summary["matching"],
            summary["compared"],
            summary["events_scanned"],
            summary["files_scanned"],
            fmt(summary["brute_force_seconds"]),
        )
    ]
    for title, key in (
        ("Mismatching", "mismatching"),
        ("Wrong first page", "bad_pages"),
        ("Errors", "errors"),
        ("No matching events in this dataset", "without_matches"),
    ):
        if summary.get(key):
            lines.append("%s: %s." % (title, ", ".join(summary[key])))
    lines += [
        "",
        table(
            [
                "Query",
                "Class",
                "Brute force",
                "Engine",
                "Match",
                "Exact",
                "Pushdown",
                "Page ok",
                "Error",
            ],
            rows,
        ),
    ]
    return "\n".join(lines)


def b1_section(run: Dict[str, Any]) -> str:
    results = run["results"]

    def row(title: str, item: Dict[str, Any]) -> List[Any]:
        return [
            title,
            item.get("objects"),
            item.get("events"),
            human_bytes(item.get("raw_bytes")),
            item.get("seconds"),
            item.get("gb_per_hour"),
            item.get("mb_per_second"),
            item.get("events_per_second"),
            item.get("cpu_seconds_per_gb"),
            item.get("failed"),
            item.get("rejected"),
        ]

    rows = [row(item["source_type"], item) for item in results["sources"]]
    total = results["total"]
    rows.append(row("**all**", total))
    lines = [
        "%s ingest worker processes. Sizes are uncompressed bytes read. CPU time is the ingest client's."
        % fmt(run["params"].get("workers")),
        "",
        table(
            [
                "Source type",
                "Objects",
                "Events",
                "Raw size",
                "Seconds",
                "GB/hour",
                "MB/s",
                "Events/s",
                "CPU-s/GB",
                "Failed objects",
                "Rejected events",
            ],
            rows,
        ),
        "",
    ]
    lines.append(
        "All events searchable %s s after the last batch was sent%s."
        % (
            fmt(total.get("seconds_until_searchable")),
            " (timed out)" if total.get("searchable_timed_out") else "",
        )
    )
    if total.get("engine_cpu_seconds") is not None:
        lines.append(
            "Engine CPU: %s s, %s CPU-s/GB."
            % (fmt(total["engine_cpu_seconds"]), fmt(total.get("engine_cpu_seconds_per_gb")))
        )
    if total.get("errors"):
        lines.append("Errors: %s" % "; ".join(str(error) for error in total["errors"]))
    return "\n".join(lines)


def b2_section(run: Dict[str, Any]) -> str:
    results = run["results"]

    def row(title: str, item: Dict[str, Any]) -> List[Any]:
        return [
            title,
            item.get("raw_events"),
            item.get("index_events"),
            human_bytes(item.get("raw_bytes")),
            human_bytes(item.get("gzip_bytes")),
            human_bytes(item.get("index_bytes")),
            fmt(item.get("index_to_raw"), 3),
            fmt(item.get("index_to_gzip"), 3),
            fmt(item.get("bytes_per_event"), 1),
            item.get("splits"),
        ]

    rows = [row(item["source_type"], item) for item in results["sources"]]
    rows.append(row("**all**", results["total"]))
    return table(
        [
            "Source type",
            "Raw events",
            "Index events",
            "Raw size",
            "Gzip size",
            "Index size",
            "Index / raw",
            "Index / gzip",
            "Index bytes per event",
            "Splits",
        ],
        rows,
    )


def b3_section(run: Dict[str, Any]) -> str:
    summary = run["results"]["summary"]
    rows = []
    for title, key in (
        ("File written to searchable", "total_seconds"),
        ("Ingest call", "ingest_seconds"),
        ("Wait for commit", "commit_wait_seconds"),
    ):
        stats = summary[key]
        rows.append(
            [
                title,
                fmt(stats["p50"], 3),
                fmt(stats["p95"], 3),
                fmt(stats["p99"], 3),
                fmt(stats["max"], 3),
            ]
        )
    params = run["params"]
    lines = [
        "%s rounds of one file with %s events; commit timeout %s s; %s found, %s timed out. Seconds."
        % (
            fmt(summary["rounds"]),
            fmt(params.get("events_per_file")),
            fmt(params.get("commit_timeout")),
            fmt(summary["found"]),
            fmt(summary["timed_out"]),
        ),
        "",
        table(["Measure", "p50", "p95", "p99", "max"], rows),
    ]
    return "\n".join(lines)


def b4_section(run: Dict[str, Any]) -> str:
    results = run["results"]
    params = run["params"]
    levels = [str(level) for level in params.get("levels") or []]
    class_rows = [
        [
            row["class"],
            row["level"],
            row["queries"],
            fmt(row["cold_ms_median"], 1),
            fmt(row["p50_median"], 1),
            fmt(row["p95_median"], 1),
            fmt(row["p99_worst"], 1),
            row["errors"],
        ]
        for row in results["by_class"]
    ]
    query_rows = []
    for query in results["queries"]:
        cells = [query["id"], fmt(query.get("cold_ms"), 1)]
        for level in levels:
            cell = (query.get("levels") or {}).get(level)
            cells.append(
                "%s / %s / %s" % (fmt(cell["p50"], 1), fmt(cell["p95"], 1), fmt(cell["p99"], 1))
                if cell and cell.get("count")
                else "-"
            )
        meta = query.get("meta") or {}
        cells += [meta.get("pushdown"), fmt(query.get("error"))]
        query_rows.append(cells)
    lines = [
        "Milliseconds around `trailgrep.query.execute`. %s executions per client thread, %s warm-up runs, clients "
        "spread over %s processes. Cold is the first execution of the run%s."
        % (
            fmt(params.get("iterations")),
            fmt(params.get("warmup")),
            fmt(params.get("procs")),
            ", after the prepare command" if params.get("cold_prepared") else "",
        ),
        "",
        "By query class (median over the class's queries; p99 is the worst query):",
        "",
        table(["Class", "Parallel", "Queries", "Cold", "p50", "p95", "p99", "Errors"], class_rows),
        "",
        "By query (p50 / p95 / p99 at each level of parallelism):",
        "",
        table(
            ["Query", "Cold"] + ["%s parallel" % level for level in levels] + ["Pushdown", "Error"],
            query_rows,
        ),
    ]
    return "\n".join(lines)


def b5_section(run: Dict[str, Any], latency: Optional[Dict[str, Any]]) -> str:
    results = run["results"]
    warm = {}  # type: Dict[str, Any]
    if latency:
        for query in latency["results"]["queries"]:
            cell = (query.get("levels") or {}).get("1")
            warm[query["id"]] = (
                cell["p50"] / 1000.0 if cell and cell.get("p50") is not None else None
            )
    rows = []
    for row in results["queries"]:
        rg, duck = row.get("rg") or {}, row.get("duckdb") or {}
        rows.append(
            [
                row["id"],
                fmt(rg.get("seconds"), 3),
                rg.get("matches"),
                fmt(duck.get("seconds"), 3),
                duck.get("rows"),
                fmt(warm.get(row["id"]), 3),
                fmt(rg.get("error") or duck.get("error")),
            ]
        )
    lines = []
    for title, key in (("ripgrep", "rg"), ("DuckDB", "duckdb")):
        if results[key].get("skipped"):
            lines.append("%s baseline skipped: %s." % (title, results[key]["skipped"]))
    lines += [
        "Seconds for one full pass over the gzip files (%s parallel). The Trailgrep column is the warm p50 of the "
        "same query from B4, when that was run." % fmt(run["params"].get("jobs")),
        "",
        table(
            [
                "Query",
                "ripgrep s",
                "ripgrep matches",
                "DuckDB s",
                "DuckDB rows",
                "Trailgrep s",
                "Error",
            ],
            rows,
        ),
    ]
    return "\n".join(lines)


def build_report(runs: Dict[str, Dict[str, Any]]) -> str:
    """The whole report as Markdown text."""
    parts = ["# Trailgrep benchmark report"]
    if not runs:
        parts.append("No benchmark results found. Run the modules in `bench/harness/` first.")
        return "\n\n".join(parts) + "\n"
    parts.append(
        "Runs: "
        + ", ".join(
            "%s (%s)" % (name.split("_")[0].upper(), runs[name].get("finished", "?"))
            for name in ORDER
            if name in runs
        )
        + "."
    )
    parts.append(machine_section(runs))
    dataset = dataset_section(runs)
    if dataset:
        parts.append(dataset)
    sections = {
        "b0_correctness": b0_section,
        "b1_ingest": b1_section,
        "b2_index_size": b2_section,
        "b3_freshness": b3_section,
        "b4_latency": b4_section,
    }
    for name in ORDER:
        if name not in runs:
            continue
        if name == "b5_baselines":
            body = b5_section(runs[name], runs.get("b4_latency"))
        else:
            body = sections[name](runs[name])
        parts.append("## %s\n\n%s" % (TITLES[name], body))
    missing = [name.split("_")[0].upper() for name in ORDER if name not in runs]
    if missing:
        parts.append("Not run: %s." % ", ".join(missing))
    return "\n\n".join(parts) + "\n"


def main(argv: Optional[List[str]] = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__.split("\n")[0])
    parser.add_argument("--raw", default=RAW_DIR, help="folder with the raw JSON results")
    parser.add_argument("--label", default=None, help="use only runs written with this --label")
    parser.add_argument(
        "--out", default="", help="write the report to this file instead of printing it"
    )
    args = parser.parse_args(argv)
    report = build_report(load_runs(args.raw, args.label))
    if args.out:
        folder = os.path.dirname(os.path.abspath(args.out))
        os.makedirs(folder, exist_ok=True)
        with open(args.out, "w", encoding="utf-8") as handle:
            handle.write(report)
        print("wrote %s" % args.out)
    else:
        print(report, end="")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
