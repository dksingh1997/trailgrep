"""B2, index size: what the engine stores against the raw bytes it was given.

    python3 -m bench.harness.b2_index_size --data /data/bench

Reads each benchmark index with `engine.describe` and compares its size on disk with the
dataset's uncompressed bytes and with its gzip files, per source type and overall. Run it
after B1, once ingestion has been committed.
"""

from __future__ import annotations

from typing import Any, Dict, List, Optional

from . import common, trailgrep_api


def ratio(part: Optional[float], whole: Optional[float]) -> Optional[float]:
    """`part / whole` rounded to four places, or None when it cannot be computed."""
    if part is None or not whole:
        return None
    return round(part / float(whole), 4)


def size_row(
    source_type: str, index: str, described: Dict[str, Any], raw: Dict[str, Any]
) -> Dict[str, Any]:
    """One row of the size table: an index against the raw files of its source type."""
    return {
        "source_type": source_type,
        "index": index,
        "raw_bytes": raw.get("bytes"),
        "gzip_bytes": raw.get("gzip_bytes"),
        "raw_events": raw.get("events"),
        "index_events": described["events"],
        "index_bytes": described["bytes"],
        "splits": described["splits"],
        "index_to_raw": ratio(described["bytes"], raw.get("bytes")),
        "index_to_gzip": ratio(described["bytes"], raw.get("gzip_bytes")),
        "bytes_per_event": ratio(described["bytes"], described["events"]),
        "events_match": described["events"] == raw.get("events"),
    }


def run(data: str, engine_url: str, index_prefix: str = "bench") -> Dict[str, Any]:
    """Describe every benchmark index and return the size comparison."""
    engine = trailgrep_api.make_engine(engine_url)
    common.require_engine(engine, engine_url)
    by_type = common.load_manifest(data).get("by_type") or {}
    rows = []
    describes = {}
    for source_type, index in sorted(trailgrep_api.index_names(index_prefix).items()):
        if source_type not in by_type:
            continue
        described = trailgrep_api.describe_index(engine, index)
        describes[index] = described.pop("raw")
        rows.append(size_row(source_type, index, described, by_type[source_type]))
    total_raw = {
        "bytes": sum(row["raw_bytes"] or 0 for row in rows),
        "gzip_bytes": sum(row["gzip_bytes"] or 0 for row in rows),
        "events": sum(row["raw_events"] or 0 for row in rows),
    }
    total_index = {
        "events": sum(row["index_events"] for row in rows),
        "bytes": sum(row["index_bytes"] for row in rows),
        "splits": sum(row["splits"] or 0 for row in rows),
    }
    return {
        "total": size_row("all", "%s-*" % index_prefix, total_index, total_raw),
        "sources": rows,
        "describe": describes,
    }


def main(argv: Optional[List[str]] = None) -> int:
    parser = common.base_parser(__doc__.split("\n")[0])
    args = parser.parse_args(argv)
    started = common.now_iso()
    results = run(args.data, args.engine_url, args.index_prefix)
    path = common.write_result(
        "b2_index_size",
        {"index_prefix": args.index_prefix},
        results,
        started,
        common.dataset_info(args.data),
        args.out,
        args.label,
    )
    common.finish(path, results["total"])
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
