"""B5, baselines: the same questions answered without an index.

    python3 -m bench.harness.b5_baselines --data /data/bench --jobs 8

Two baselines, each skipped cleanly when its tool is missing:

- ripgrep: `gzip -dc <files> | rg --count-matches -F <text>` for every query that has a
  `baseline.rg` text. (`gzip -dc` is what `zcat` runs; macOS's own `zcat` only reads `.Z`
  files.) With `--jobs N` the files are split into N groups scanned at the same time.
  The number reported is occurrences of the text, which for CloudTrail files, one long
  line each, is the closest count ripgrep can give.
- DuckDB: the `baseline.sql` of a query, run over three views (`cloudtrail`, `okta`,
  `github`), each with one JSON column `e` holding a raw event. Nothing is loaded ahead
  of time, so every statement reads the gzip files again, like the ripgrep baseline.
"""

from __future__ import annotations

import os
import shutil
import subprocess
import threading
import time
from typing import Any, Dict, List, Optional

from . import common

CHUNK = 400  # files per `gzip -dc` call, to stay below the argument length limit
VIEWS = {
    "cloudtrail": "CREATE OR REPLACE VIEW cloudtrail AS SELECT unnest(from_json(json_extract(json, '$.Records'), "
    "'[\"JSON\"]')) AS e FROM read_json_objects('%s', maximum_object_size = 2147483647)",
    "okta": "CREATE OR REPLACE VIEW okta AS SELECT json AS e FROM read_ndjson_objects('%s', "
    "maximum_object_size = 268435456)",
    "github": "CREATE OR REPLACE VIEW github AS SELECT json AS e FROM read_ndjson_objects('%s', "
    "maximum_object_size = 268435456)",
}
GLOBS = {
    "cloudtrail": "AWSLogs/**/*.json.gz",
    "okta": "okta/**/*.json.gz",
    "github": "github/**/*.json.gz",
}


# -- ripgrep ---------------------------------------------------------------------------


def split_files(files: List[str], jobs: int) -> List[List[str]]:
    """Deal `files` into at most `jobs` groups of similar size, keeping every file once."""
    jobs = max(1, min(jobs, len(files)))
    return [files[number::jobs] for number in range(jobs)]


def rg_count(files: List[str], text: str, rg: str = "rg", gzip: str = "gzip") -> int:
    """Occurrences of the fixed string `text` in the decompressed `files`."""
    if not files:
        return 0
    search = subprocess.Popen(
        [rg, "--count-matches", "--no-filename", "-F", "-e", text, "-"],
        stdin=subprocess.PIPE,
        stdout=subprocess.PIPE,
    )
    output = ""
    try:
        for position in range(0, len(files), CHUNK):
            subprocess.run(
                [gzip, "-dc"] + files[position : position + CHUNK], stdout=search.stdin, check=True
            )
    finally:
        search.stdin.close()
        output = search.stdout.read().decode("utf-8", "replace").strip()
        search.stdout.close()
        code = search.wait()
    if code not in (0, 1):  # ripgrep exits with 1 when nothing matched
        raise RuntimeError("rg exited with status %d" % code)
    return int(output.split(":")[-1]) if output else 0


def rg_baseline(files: List[str], text: str, jobs: int, rg: str, gzip: str) -> Dict[str, Any]:
    """Time one fixed-string scan of all files, split over `jobs` pipelines."""
    groups = split_files(files, jobs)
    counts = [0] * len(groups)
    errors = []  # type: List[str]

    def scan(number: int) -> None:
        try:
            counts[number] = rg_count(groups[number], text, rg, gzip)
        except Exception as err:
            errors.append("%s: %s" % (type(err).__name__, err))

    began = time.perf_counter()
    threads = [threading.Thread(target=scan, args=(number,)) for number in range(len(groups))]
    for thread in threads:
        thread.start()
    for thread in threads:
        thread.join()
    return {
        "seconds": round(time.perf_counter() - began, 3),
        "matches": sum(counts),
        "text": text,
        "error": errors[0] if errors else None,
    }


def run_rg(data: str, queries: List[Dict[str, Any]], jobs: int) -> Dict[str, Any]:
    """The ripgrep baseline for every query that names a text to look for."""
    rg, gzip = shutil.which("rg"), shutil.which("gzip")
    if not rg or not gzip:
        return {"skipped": "%s not found on PATH" % ("rg" if not rg else "gzip"), "queries": {}}
    files = common.dataset_files(data)
    raw_bytes = (common.load_manifest(data).get("totals") or {}).get("bytes") or 0
    out = {}
    for query in queries:
        text = query["baseline"].get("rg")
        if not text:
            continue
        entry = rg_baseline(files, text, jobs, rg, gzip)
        entry["mb_per_second"] = common.rounded(common.rate(raw_bytes / 1e6, entry["seconds"]), 1)
        out[query["id"]] = entry
    return {"skipped": None, "jobs": jobs, "files": len(files), "queries": out}


# -- DuckDB ----------------------------------------------------------------------------


def view_statements(data: str) -> List[str]:
    """The statements that define one view per source over the dataset's gzip files."""
    statements = []
    for name in ("cloudtrail", "okta", "github"):
        if os.path.isdir(os.path.join(data, GLOBS[name].split("/")[0])):
            pattern = os.path.join(os.path.abspath(data), GLOBS[name]).replace("'", "''")
            statements.append(VIEWS[name] % pattern)
    return statements


def run_duckdb(data: str, queries: List[Dict[str, Any]], threads: int) -> Dict[str, Any]:
    """The DuckDB baseline for every query that has SQL."""
    try:
        import duckdb
    except ImportError:
        return {"skipped": "the duckdb package is not installed", "queries": {}}
    connection = duckdb.connect(":memory:")
    try:
        connection.execute("SET threads TO %d" % max(1, threads))
        for statement in view_statements(data):
            connection.execute(statement)
        out = {}
        for query in queries:
            sql = query["baseline"].get("sql")
            if not sql:
                continue
            began = time.perf_counter()
            try:
                rows = connection.execute(sql).fetchall()
                out[query["id"]] = {
                    "seconds": round(time.perf_counter() - began, 3),
                    "rows": len(rows),
                    "first_row": list(rows[0]) if rows else None,
                    "error": None,
                }
            except Exception as err:
                out[query["id"]] = {
                    "seconds": None,
                    "rows": None,
                    "first_row": None,
                    "error": "%s: %s" % (type(err).__name__, err),
                }
    finally:
        connection.close()
    return {
        "skipped": None,
        "threads": threads,
        "version": getattr(duckdb, "__version__", None),
        "queries": out,
    }


# -- run -------------------------------------------------------------------------------


def run(
    data: str,
    jobs: int = 1,
    only: Optional[List[str]] = None,
    use_rg: bool = True,
    use_duckdb: bool = True,
) -> Dict[str, Any]:
    """Run the baselines that are available and return their timings by query id."""
    queries = common.suite_queries(data, only)
    rg = run_rg(data, queries, jobs) if use_rg else {"skipped": "switched off", "queries": {}}
    duck = (
        run_duckdb(data, queries, jobs)
        if use_duckdb
        else {"skipped": "switched off", "queries": {}}
    )
    rows = []
    for query in queries:
        if query["id"] in rg["queries"] or query["id"] in duck["queries"]:
            rows.append(
                {
                    "id": query["id"],
                    "class": query["class"],
                    "query": query["query"],
                    "rg": rg["queries"].get(query["id"]),
                    "duckdb": duck["queries"].get(query["id"]),
                }
            )
    return {
        "rg": dict((key, value) for key, value in rg.items() if key != "queries"),
        "duckdb": dict((key, value) for key, value in duck.items() if key != "queries"),
        "queries": rows,
    }


def main(argv: Optional[List[str]] = None) -> int:
    parser = common.base_parser(__doc__.split("\n")[0], engine=False)
    parser.add_argument(
        "--jobs", type=int, default=1, help="parallel scans (ripgrep) and threads (DuckDB)"
    )
    parser.add_argument("--query", action="append", help="run only this query id (repeatable)")
    parser.add_argument("--skip-rg", action="store_true", help="do not run the ripgrep baseline")
    parser.add_argument("--skip-duckdb", action="store_true", help="do not run the DuckDB baseline")
    args = parser.parse_args(argv)
    started = common.now_iso()
    results = run(args.data, args.jobs, args.query, not args.skip_rg, not args.skip_duckdb)
    path = common.write_result(
        "b5_baselines",
        {"jobs": args.jobs},
        results,
        started,
        common.dataset_info(args.data),
        args.out,
        args.label,
    )
    common.finish(
        path, {"rg": results["rg"], "duckdb": results["duckdb"], "queries": len(results["queries"])}
    )
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
