"""Replay private captures locally and dispatch only compact aggregate evidence.

The manual GitHub job sees neither the source data nor the Docker logs. The
operator must trust the recording host and review the aggregate files before
sharing them. A checksum is an integrity check, not an identity credential.

`--out` always receives `comparison.json` when there is a verdict. A verdict
with hard failures names them there and the command exits with 2, without
`aggregates.json` or `dispatch.json`: evidence that failed is never exported.
A dispatch that cannot be read at all leaves the same file with the kind of
error. Private captures that cannot be replayed leave nothing.
"""

from __future__ import annotations

import argparse
import base64
import binascii
import json
import os
import tempfile
import zlib
from pathlib import Path

from . import evidence, fleet_drills, regression, timed_metrics

MAX_ENCODED = 64000
MAX_DECODED = 4 << 20


def _project(report, keys):
    return {k: report[k] for k in keys}


def _public_drill(report):
    """Never publish the oracle's event names, memory samples or raw errors."""
    regression._drills(report)
    window_keys = ("answers", "ok", "wrong", "stale", "errors", "partial")
    report = dict(report, truth={"count": report["truth"]["count"]})
    report.pop("notes")
    summary = report["summary"]
    for key in ("most_memory_bytes", "writers_at_the_stop", "restarts"):
        summary.pop(key)
    for key in ("answers", "while_ingesting", "search_quiet"):
        if summary[key] is not None:
            summary[key] = _project(summary[key], window_keys)
    report["drills"] = [_project(row, ("phase", "kind", "target", "options", "error", "states",
                                      "ready", *window_keys)) for row in report["drills"]]
    report.pop("report_sha256")
    report["report_sha256"] = evidence.digest(report)
    return report


def replay(root):
    """Require the original inputs. Never promote existing report.json or metrics.json files."""
    inventory = root / "inventory.json"
    manifest = json.loads((root / "manifest.json").read_bytes(), object_pairs_hook=regression._unique_keys)
    docs = {}
    for group in ("base", "candidate", "drills"):
        folders = sorted(p for p in (root / group).iterdir() if p.is_dir())
        if group == "drills":
            docs[group] = [_public_drill(fleet_drills._judge(str(p), manifest)) for p in folders]
        else:
            docs[group] = [timed_metrics.analyze(p, inventory) for p in folders]
    return docs


def _encode(docs):
    raw = json.dumps(docs, allow_nan=False, separators=(",", ":")).encode()
    encoded = base64.b64encode(zlib.compress(raw, 9)).decode("ascii")
    if len(raw) > MAX_DECODED or len(encoded) > MAX_ENCODED:
        raise ValueError("too many aggregate reports for one dispatch")
    return encoded


def _decode(payload):
    if not payload or len(payload) > MAX_ENCODED:
        raise ValueError("invalid dispatch size")
    decoder = zlib.decompressobj()
    raw = decoder.decompress(base64.b64decode(payload, validate=True), MAX_DECODED + 1)
    if len(raw) > MAX_DECODED or not decoder.eof or decoder.unused_data:
        raise ValueError("invalid or oversized report stream")
    return json.loads(raw, object_pairs_hook=regression._unique_keys)


def compare(docs, base_ref):
    if set(docs) != {"base", "candidate", "drills"}:
        raise ValueError("missing or unexpected group")
    with tempfile.TemporaryDirectory() as tmp:
        groups = {}
        for name, reports in docs.items():
            if not isinstance(reports, list):
                raise ValueError("invalid report list")
            groups[name] = []
            for i, report in enumerate(reports):
                path = Path(tmp) / f"{name}-{i}.json"
                path.write_text(json.dumps(report, allow_nan=False))
                groups[name].append(path)
        return regression.compare(**groups, base_ref=base_ref)


def main(argv=None):
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--captures", type=Path, help="recompute private captures instead of reading CI input")
    parser.add_argument("--base-ref")
    parser.add_argument("--out", required=True, type=Path)
    args = parser.parse_args(argv)
    invalid = (OSError, ValueError, KeyError, TypeError, IndexError, AttributeError,
               ArithmeticError, binascii.Error, zlib.error)
    docs = None
    try:
        docs = replay(args.captures) if args.captures else _decode(os.environ["EVIDENCE_BUNDLE"])
        verdict = compare(docs, args.base_ref)
    except invalid as exc:
        reason = "invalid benchmark evidence (%s)" % type(exc).__name__
        if args.captures:
            parser.error(reason)
        # The manual job has nothing but its dispatch: say in the file it uploads why
        # there is no comparison. Only the kind of error, never what the input held.
        verdict = {"passed": False, "hard_failures": [reason], "soft_failures": [],
                   "notes": [], "metrics": {}}
    failed = bool(verdict["hard_failures"])
    try:
        args.out.mkdir(parents=True, exist_ok=False)
        # A verdict with hard failures is written down before the command fails, so
        # that whoever reads the output folder or the uploaded artifact sees them.
        (args.out / "comparison.json").write_text(json.dumps(verdict, indent=2) + "\n")
        if not failed:
            (args.out / "aggregates.json").write_text(json.dumps(docs, indent=2) + "\n")
            if args.captures:
                dispatch = {"evidence_bundle": _encode(docs)}
                (args.out / "dispatch.json").write_text(json.dumps(dispatch) + "\n")
    except invalid as exc:
        parser.error("invalid benchmark evidence (%s)" % type(exc).__name__)
    print(json.dumps(verdict, indent=2))
    return 2 if failed else int(not verdict["passed"])


if __name__ == "__main__":
    raise SystemExit(main())
