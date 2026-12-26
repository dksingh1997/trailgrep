"""Every call the harness makes into other Trailgrep packages, in one place.

The benchmarks talk to `trailgrep.engine`, `trailgrep.objstore`, `trailgrep.ingest` and
`trailgrep.query` only through the functions here, so a change in one of those interfaces
is fixed in this file. All imports are inside the functions: importing the harness does
not need the packages to exist.

What is relied on:

    trailgrep.engine    open_engine(name, url): the provider TRAILGREP_ENGINE names (when
                     unset, Quickwit at an http address and Trailgrep's own engine at a
                     folder or a bucket); .health(), .create_index(name, commit_timeout_secs=,
                     exist_ok=), .delete_index(name), .describe(name), .index_exists(name)
    trailgrep.objstore  LocalStore(folder); .list(prefix), .put(key, data)
    trailgrep.ingest    IndexRule(id, name, index, source_type, prefix=, key_regex=),
                     IngestRunner(store, engine, rules, state), .backfill(rule, workers=),
                     .run_once(), MemoryFileState(), compile_rule(rule), .matches(key),
                     process_object(store, info, rule) -> finished events, RunAborted.totals,
                     Totals(objects, events, raw_bytes, seconds, failed, bad_records, rejected)
    trailgrep.query     parse(text) -> query with .filter; compile_predicate(filter) -> callable;
                     execute(query, engine, start, end, limit=, max_scan=) -> result with
                     columns, rows, events and meta (attributes or mapping keys)
    trailgrep.core      from_epoch(seconds), to_rfc3339(datetime)
"""

from __future__ import annotations

from typing import Any, Callable, Dict, Iterator, List, Optional, Tuple

SOURCE_TYPES = ("aws:cloudtrail", "okta:system", "github:audit")

# Where the generator puts each source, and the pattern its file names follow. The key
# patterns are given explicitly because the generator's layout for Okta and GitHub
# (`<source>/<yyyy>/<mm>/<dd>/<file>`) is not the one the source registry expects by
# default for GitHub (`.../<yyyy>/<mm>/<dd>/<HH>/<MM>/<file>`).
LAYOUT = {
    "aws:cloudtrail": (
        "cloudtrail",
        "AWSLogs/",
        r"/CloudTrail/[^/]+/\d{4}/\d{2}/\d{2}/[^/]+\.json\.gz$",
    ),
    "okta:system": ("okta", "okta/", r"^okta/\d{4}/\d{2}/\d{2}/[^/]+\.json\.gz$"),
    "github:audit": ("github", "github/", r"^github/\d{4}/\d{2}/\d{2}/[^/]+\.json\.gz$"),
}


def index_names(prefix: str = "bench") -> Dict[str, str]:
    """Index name for each source type: `bench-cloudtrail`, `bench-okta`, `bench-github`."""
    return dict((source, "%s-%s" % (prefix, LAYOUT[source][0])) for source in SOURCE_TYPES)


# -- engine and storage ----------------------------------------------------------------


def make_engine(url: str) -> Any:
    """A client for the search engine at `url`. Which engine that is comes from the
    environment variable `TRAILGREP_ENGINE`. When it is not set, an http address is
    Quickwit's, the address these benchmarks use by default, and a folder or a bucket
    is Trailgrep's own engine."""
    import os

    from trailgrep.engine import is_service, open_engine

    named = (os.environ.get("TRAILGREP_ENGINE") or "").strip()
    if not named and is_service(url):
        named = "quickwit"
    return open_engine(named or None, url)


def local_store(folder: str) -> Any:
    """Object storage over a local folder."""
    from trailgrep.objstore import LocalStore

    return LocalStore(folder)


def describe_index(engine: Any, name: str) -> Dict[str, Any]:
    """Event count and size of one index, read from `engine.describe`.

    Returns `{"events", "bytes", "splits", "raw"}`; `raw` is the engine's own reply.
    The keys tried are the ones Quickwit uses in its describe response.
    """
    raw = engine.describe(name) or {}

    def first(*names: str) -> Optional[int]:
        for key in names:
            if raw.get(key) is not None:
                return int(raw[key])
        return None

    return {
        "events": first("num_published_docs", "num_docs", "events") or 0,
        "bytes": first(
            "size_published_splits", "size_published_splits_bytes", "size_bytes", "bytes"
        )
        or 0,
        "uncompressed_bytes": first("size_published_docs_uncompressed"),
        "splits": first("num_published_splits", "splits"),
        "raw": raw,
    }


# -- ingest ----------------------------------------------------------------------------


def index_rules(prefix: str = "bench", sources: Tuple[str, ...] = SOURCE_TYPES) -> List[Any]:
    """One IndexRule per source type of the generated dataset."""
    from trailgrep.ingest import IndexRule

    names = index_names(prefix)
    rules = []
    for source in sources:
        short, key_prefix, key_regex = LAYOUT[source]
        rules.append(
            IndexRule(
                id="bench-" + short,
                name="bench " + short,
                index=names[source],
                source_type=source,
                prefix=key_prefix,
                key_regex=key_regex,
            )
        )
    return rules


def ingest_runner(store: Any, engine: Any, rules: List[Any]) -> Any:
    """An IngestRunner that starts with no memory of earlier runs."""
    from trailgrep.ingest import IngestRunner, MemoryFileState

    return IngestRunner(store, engine, rules, MemoryFileState())


def totals_dict(totals: Any) -> Dict[str, Any]:
    """An ingest `Totals` as a plain mapping."""
    names = ("objects", "events", "raw_bytes", "seconds", "failed", "bad_records", "rejected")
    return dict((name, getattr(totals, name, 0) or 0) for name in names)


def backfill(runner: Any, rule: Any, workers: int) -> Dict[str, Any]:
    """Ingest everything one rule covers. Returns the totals, with `error` set if it stopped early."""
    from trailgrep.ingest import RunAborted

    try:
        out = totals_dict(runner.backfill(rule, workers=workers))
        out["error"] = None
    except RunAborted as err:
        out = totals_dict(err.totals) if err.totals is not None else totals_dict(None)
        out["error"] = str(err)
    return out


def run_once(runner: Any) -> Dict[str, Any]:
    """Ingest whatever is new for every rule of the runner."""
    out = totals_dict(runner.run_once())
    out["error"] = None
    return out


def rule_objects(store: Any, rule: Any) -> List[Any]:
    """The objects in `store` that `rule` applies to, in key order."""
    from trailgrep.ingest import compile_rule

    plan = compile_rule(rule)
    return [info for info in store.list(plan.rule.prefix) if plan.matches(info.key)]


def finished_events(store: Any, rule: Any, info: Any) -> Iterator[Dict[str, Any]]:
    """The events of one object exactly as ingest would send them to the engine."""
    from trailgrep.ingest import process_object

    return process_object(store, info, rule)


def compile_rule(rule: Any) -> Any:
    """Resolve a rule once, so that it can be reused for many objects."""
    from trailgrep.ingest import compile_rule as compile_

    return compile_(rule)


def time_bounds(start: int, end: int) -> Tuple[str, str]:
    """`_time` strings for epoch seconds, in the format ingest writes.

    `_time` has a fixed width, so `low <= event["_time"] < high` compares correctly as text.
    """
    from trailgrep.core import from_epoch, to_rfc3339

    return to_rfc3339(from_epoch(start)), to_rfc3339(from_epoch(end))


# -- query -----------------------------------------------------------------------------


def row_matcher(filter_text: str) -> Callable[[Dict[str, Any]], bool]:
    """The query package's row matcher for a filter: the definition of a correct match."""
    from trailgrep.query import compile_predicate, parse

    return compile_predicate(parse(filter_text or "*").filter)


def parse_query(text: str) -> Any:
    """Parse query text once, for repeated execution."""
    from trailgrep.query import parse

    return parse(text)


def _field(result: Any, name: str) -> Any:
    if isinstance(result, dict):
        return result.get(name)
    return getattr(result, name, None)


def execute(
    query: Any, engine: Any, start: int, end: int, limit: int = 100, max_scan: Optional[int] = None
) -> Dict[str, Any]:
    """Run a parsed query (or query text) and return `{"columns", "rows", "events", "meta"}`."""
    from trailgrep.query import execute as execute_
    from trailgrep.query import parse

    if isinstance(query, str):
        query = parse(query)
    if max_scan is None:
        result = execute_(query, engine, start, end, limit=limit)
    else:
        result = execute_(query, engine, start, end, limit=limit, max_scan=max_scan)
    meta = _field(result, "meta") or {}
    if not isinstance(meta, dict):
        meta = dict(vars(meta))
    return {
        "columns": _field(result, "columns"),
        "rows": _field(result, "rows"),
        "events": _field(result, "events"),
        "meta": meta,
    }


def result_size(result: Dict[str, Any]) -> int:
    """Number of rows, or of events, a result holds."""
    if result.get("rows") is not None:
        return len(result["rows"])
    return len(result.get("events") or [])
