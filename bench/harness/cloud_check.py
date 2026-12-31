"""Verify cloud drill client logs and a final fleet_drills audit without printing log data.

A run is checked against the intervals in which its faults were observed (`--failure`,
once for each), or it is said to be a control run, one with no fault (`--control`). A run
that says neither fails: the windows of a fault round may have been lost, and it must not
pass as a clean one. See three-vm-validation.md.
"""

from __future__ import annotations

import argparse
import json
import math
import re
from collections import Counter
from pathlib import Path

from . import fleet_drills as fleet

STANDARD = {"count", "denied", "fresh:denied", "group", "fresh:group", "word"}


def _number(n):
    return type(n) in (float, int) and math.isfinite(n) and n > 0


def _count(n):
    return type(n) is int and n >= 0


def _keys(pairs):
    doc = dict(pairs)
    if len(doc) != len(pairs):
        raise ValueError
    return doc


def _load(path):
    return json.loads(Path(path).read_text(encoding="utf-8"), object_pairs_hook=_keys)


def _facts(oracle):
    manifest = _load(Path(oracle) / "manifest.json")
    facts = fleet.truth(manifest)
    rows = facts["count"]
    files = manifest["files"]
    if not (manifest["fields"] == list(fleet.FIELDS) and _count(rows) and rows > 0
            and files and all(_count(f[1]) for f in files)
            and len({f[0] for f in files}) == len(files) and sum(f[1] for f in files) == rows
            and _count(facts["denied"]) and facts["denied"] <= rows
            and all(_count(n) for n in facts["names"].values())
            and sum(facts["names"].values()) <= rows):
        raise ValueError
    # fleet_drills.client's word query uses this dataset's CreateKeyPair token.
    # If it is absent from the truncated manifest we have no independent count.
    facts["word"] = facts["names"]["CreateKeyPair"]
    facts["id"] = 1
    facts.update(("name:" + k, v) for k, v in facts["names"].items())
    return facts


def _audit(audit, expected):
    totals = dict(expected=expected, events=expected, missing=0, extra=0, changed=0)
    if "rc" in audit:
        totals["rc"] = 0
    return (all(_count(audit[k]) and audit[k] == v for k, v in totals.items())
            and _count(audit["segments"]) and audit["segments"] > 0
            and _count(audit["found_by_id"]) and audit["found_by_id"] <= expected)


def _verdict(row, facts, complete, seen, last_count, pages, converged):
    """Check evidence not covered by the fleet judge, including exactness and pages."""
    if "error" in row:
        return "error"
    if row.get("partial") is True:
        return "partial"
    if row.get("exact") is False:
        return "inexact"
    if row.get("partial") is not False or row.get("exact") is not True:
        return "unverified"
    name = row["query"]
    if name not in STANDARD | {"id"} and not (name.startswith("name:") and name in facts):
        return "unverified"
    label = name.split(":", 1)[1] if name.startswith("fresh:") else name
    matched, rows = row.get("matched"), row.get("rows")
    if not (_count(matched) and _count(rows)):
        return "unverified"
    if label == "group":
        groups = row.get("groups")
        if not (isinstance(groups, list) and rows == len(groups) <= 10
                and all(isinstance(g, list) and len(g) == 2 and isinstance(g[0], str)
                        and _count(g[1]) and g[1] > 0 for g in groups)):
            return "unverified"
        sizes = [g[1] for g in groups]
        if (len({g[0] for g in groups}) != rows or sizes != sorted(sizes, reverse=True)
                or sum(sizes) > matched or (rows < 10 and sum(sizes) != matched)):
            return "wrong"
        whole = matched == facts["count"] and sorted(groups) == sorted(facts["group"])
        maximum = facts["count"]
    else:
        maximum = facts[label]
        whole = matched == maximum
        if label in ("id", "word"):
            fingerprint = row.get("fingerprint")
            if not isinstance(fingerprint, str) or not re.fullmatch("[a-f0-9]{16}", fingerprint):
                return "unverified"
            if rows != min(100, matched) or (label == "id" and not whole):
                return "wrong"
            if label == "id" or (whole and row["at"] >= complete):
                if pages.setdefault(label, fingerprint) != fingerprint:
                    return "wrong"
        elif rows != 1 or not _count(row.get("n")) or row["n"] != matched:
            return "unverified"
    if matched > maximum:
        return "wrong"
    verdict = fleet.classify(row, facts, complete, seen, last_count)
    if verdict != "ok":
        return verdict
    if row["at"] >= complete and not whole:
        return "wrong" if converged or row["at"] > complete + fleet.CONVERGE_SECONDS else "stale"
    return "ok"


def _window(samples, duration=None):
    if not samples:
        return {"answers": 0, "ok": 0, "qps": None}
    times = sorted(s[1] for s in samples)
    seconds = duration or (max(at + elapsed for at, elapsed, _ in samples)
                           - min(at for at, _, _ in samples))
    ok = sum(verdict == "ok" for _, _, verdict in samples)
    return {"answers": len(samples), "ok": ok, "observed_seconds": round(seconds, 4),
            "qps": round(ok / seconds, 4) if seconds > 0 else None,
            **{f"p{p}_ms": round(1000 * times[math.ceil(p * len(times) / 100) - 1], 3)
               for p in (50, 95, 99)}}


def _client(path, facts, complete, clients):
    samples, required = [], set(STANDARD)
    if facts["word"]:
        required.add("id")
    seen, last, pages, final = {}, {}, {}, Counter()
    name = convergence = None
    previous_end = None
    with Path(path).open(encoding="utf-8") as source:
        for line in source:
            if not line.strip():
                continue
            row = json.loads(line, object_pairs_hook=_keys)
            at, seconds, who, label = (row[k] for k in ("at", "seconds", "client", "query"))
            if not (_number(at) and _number(seconds) and _number(at + seconds)
                    and isinstance(who, str) and who and isinstance(label, str)):
                raise ValueError
            if name is None:
                if who in clients:
                    raise ValueError
                name = who
                clients.add(name)
            if who != name or (previous_end is not None
                               and not -0.01 <= at - previous_end <= fleet.SILENT_SECONDS):
                raise ValueError
            previous_end = at + seconds
            if label.startswith("name:"):
                required.add(label)
            verdict = _verdict(row, facts, complete, seen, last, pages, convergence is not None)
            samples.append((at, seconds, verdict))
            if at >= complete and verdict == "ok":
                if label == "count" and convergence is None:
                    convergence = previous_end - complete
                if convergence is not None:
                    final[label] += 1
    reasons = []
    if not samples or not any(t + s <= complete and v == "ok" for t, s, v in samples):
        reasons.append("missing successful queries before ingestion completed")
    if convergence is None or convergence > fleet.CONVERGE_SECONDS:
        reasons.append("full count not observed within convergence limit")
    if not required.issubset(final) or any(final[q] < 2 for q in required & {"word", "id"}):
        reasons.append("incomplete exact query cycle or missing repeated page fingerprints")
    return samples, reasons, convergence


_INVALID = (OSError, ValueError, KeyError, TypeError, AttributeError, IndexError,
            OverflowError, RecursionError)


def check(oracle, logs, complete, audit, failures=(), control=False):
    """Only fixed reason strings, positional labels and aggregate numbers leave this function.

    `failures`: the intervals in which a fault was observed. `control`: the run had no
    fault, so it has none; everything else is asked of it as of any run."""
    failures, control = list(failures), bool(control)
    report = {"passed": False, "control": control, "hard_failures": [], "clients": [],
              "failures": []}
    hard = report["hard_failures"]
    if not (_number(complete) and all(_number(a) and _number(b) and a < b for a, b in failures)):
        hard.append("invalid completion time or failure interval")
        return report
    if control and failures:
        hard.append("a control run was given a failure interval")
        return report
    try:
        facts = _facts(oracle)
    except _INVALID:
        hard.append("missing or invalid oracle or unavailable word count")
        return report
    report["expected_events"] = facts["count"]
    try:
        report["audit_passed"] = _audit(_load(audit), facts["count"])
    except _INVALID:
        report["audit_passed"] = False
    if not report["audit_passed"]:
        hard.append("event audit missing, invalid or inconsistent with the oracle")
    clients, samples = set(), []
    if len(logs) < 2:
        hard.append("need at least two independent client logs")
    if not failures and not control:
        hard.append("need at least one observed failure interval")
    for i, path in enumerate(logs, 1):
        try:
            own, reasons, convergence = _client(path, facts, complete, clients)
        except _INVALID:
            hard.append(f"client {i} invalid, duplicate, nonsequential or unreadable log")
            continue
        hard.extend(f"client {i} {reason}" for reason in reasons)
        samples.extend(own)
        report["clients"].append(dict(_window(own), number=i, convergence_seconds=convergence))
        for j, (start, end) in enumerate(failures, 1):
            before = any(t + s < start and v == "ok" for t, s, v in own)
            during = any(start <= t + s <= end and v == "ok" for t, s, v in own)
            after = any(t > end and v == "ok" for t, _, v in own)
            if not before or not during or not after:
                hard.append(f"client {i} failure {j} lacks before, during or after coverage")
    counts = Counter(v for _, _, v in samples)
    report["counts"] = {k: counts[k] for k in
                        ("ok", "error", "wrong", "partial", "inexact", "unverified", "stale")}
    if any(v != "ok" for v in counts):
        hard.append("one or more searches failed verification")
    report["overall"] = _window(samples)
    for j, (start, end) in enumerate(failures, 1):
        during = [(t, s, v) for t, s, v in samples if start <= t + s <= end]
        report["failures"].append(dict(_window(during, end - start), number=j,
                                       before=sum(t + s < start for t, s, _ in samples),
                                       after=sum(t > end for t, _, _ in samples)))
    report["passed"] = not hard
    return report


def main(argv=None):
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--oracle", required=True, type=Path)
    parser.add_argument("--logs", required=True, nargs="+", type=Path)
    parser.add_argument("--complete", required=True, type=float)
    parser.add_argument("--audit", required=True, type=Path)
    parser.add_argument("--failure", action="append", nargs=2, type=float, default=[],
                        metavar=("START", "END"),
                        help="the interval in which a fault was observed, as two times in "
                             "seconds; once for each fault of the run")
    parser.add_argument("--control", action="store_true",
                        help="a control run: no fault was injected, so the run has no "
                             "--failure. A run with neither fails")
    parser.add_argument("--out", type=Path)
    args = parser.parse_args(argv)
    if args.control and args.failure:
        parser.error("--control says the run had no fault: give it no --failure")
    report = check(args.oracle, args.logs, args.complete, args.audit, args.failure, args.control)
    output = json.dumps(report, indent=2, allow_nan=False)
    if args.out:
        inputs = [args.audit, args.oracle / "manifest.json", *args.logs]
        if args.out.resolve() in {p.resolve() for p in inputs}:
            parser.error("output would overwrite input evidence")
        try:
            args.out.write_text(output + "\n", encoding="utf-8")
        except OSError:
            parser.error("cannot write output report")
    print(output)
    return int(not report["passed"])


if __name__ == "__main__":
    raise SystemExit(main())
