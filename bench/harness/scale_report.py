"""Compare measured scale runs by volume and concurrency, preserving failures."""

from __future__ import annotations

import argparse
import json
import math
import re
import sys
from pathlib import Path


def cost(report, prices):
    """Estimate observed node transactions and a month of current live objects only."""
    if not prices or report["provider"] != "az":
        return None
    rates = prices["per_10000"]
    storage = prices["per_gb_month"]
    counts = report["telemetry"]["storage_requests_observed"]
    if not counts or not any(counts.values()):
        return None
    ops = {op: count for op, count in counts.items() if count}
    if not all(op in rates for op in ops):
        return None
    numbers = [storage, *rates.values(), *ops.values()]
    if not all(type(v) in (float, int) and math.isfinite(v) and v >= 0 for v in numbers):
        raise ValueError("Expected finite nonnegative rates and counts")
    transaction = sum(count * rates[op] / 10_000 for op, count in ops.items())
    size = report["after"]["inventory"]["bytes"] + report["input"]["gzip_bytes"]
    return transaction, size / 1e9 * storage


def complete(report):
    if report.get("stage") != "complete" or report.get("passed") is not True:
        return False
    rows = report["input"]["rows"]
    phases = report["phases"]
    required = [("mixed", phases[0]["clients"]), ("cold", 1)]
    required.extend(("warm", n) for n in report["clients"])
    if (not rows or not report["clients"] or report["replay_events"] != 0
            or [(p["phase"], p["clients"]) for p in phases] != required
            or report["source"]["manifest_sha256"] != report["input"]["manifest_sha256"]
            or report["source"]["verified_files"] != report["input"]["files"]
            or not report["source"]["ok"] or not report["write"]["progress"]["final_visible"]):
        return False
    if report["duration_seconds"] >= 28800 and not report["write"]["progress"]["eight_hour_progress"]:
        return False
    if report["readers"]:
        if (not report["telemetry"]["all_ready"]
                or report["telemetry"]["active_readers"] != report["readers"]
                or not report["telemetry"]["active_writers"]
                or [v["target"] for v in report["faults"]] != report["targets"]):
            return False
    for when in ("before", "after"):
        deep, audit = report[when]["deep"], report[when]["audit"]
        if (not audit["ok"] or audit["events"] != rows or deep["events"] != rows
                or deep["unresolved"] or any(audit[key] for key in
                    ("missing", "extra", "duplicates", "changed", "wrong_origin"))):
            return False
    return all(p["passed"] and p["requests"] == p["successes"] > 0
               and not (p["errors"] or p["partial"] or p["wrong"]) for p in phases)


def render(reports, prices=None):
    if not reports:
        raise ValueError("No runs to compare")
    lines = ["# Trailgrep scale comparison", "",
             "The run numbers refer to the supplied files in command-line order. "
             "Only complete verified runs contribute measured results.", "",
             "| Run | Provider | Revision | GB | Events | Scenario | Stage | Result |",
             "|---|---|---|---:|---:|---|---|---|"]
    reads = ["", "## Search", "",
             "| Run | Phase | Clients | Successes | QPS | p50 ms | p95 ms | p99 ms |",
             "|---|---|---:|---:|---:|---:|---:|---:|"]
    writes = ["", "## Writes and storage", "",
              "| Run | Events/s | MB/s | Batch p95 bound ms | Visibility delay s | "
              "Chunks B | Token index B | Footers B | Prefix B | % raw | % gzip |",
              "|---|---:|---:|---:|---:|---:|---:|---:|---:|---:|---:|"]
    details = ["", "## Run details"]
    ok = True
    seen = set()
    for n, r in sorted(enumerate(reports, 1), key=lambda pair: pair[1]["input"]["raw_bytes"]):
        src = r["input"]
        if (r["schema"] != 1 or r["provider"] not in ("az", "gs", "s3", "file")
                or not re.fullmatch(r"[a-f0-9]{7,64}|local", r["revision"])
                or not re.fullmatch(r"[a-z_]+", r["stage"])
                or r["targets"] not in ([], ["b"], ["b", "c"])
                or r["trial"] in seen):
            raise ValueError("Unknown or repeated scale report")
        seen.add(r["trial"])
        passed = complete(r)
        ok = ok and passed
        label = "PASS" if passed else "FAIL" if r["stage"] == "complete" else "INCOMPLETE"
        scenario = ("paced" if r["duration_seconds"] else "unpaced") + (
            " crash " + ",".join(r["targets"]) if r["targets"] else "")
        lines.append(f"| {n} | {r['provider']} | {r['revision'][:12]} | {src['raw_bytes']/1e9:.6g} "
                     f"| {src['rows']} | {scenario} | {r['stage']} | {label} |")
        if not passed:
            continue
        for p in r["phases"]:
            reads.append(f"| {n} | {p['phase']} | {p['clients']} | {p['successes']} | "
                         f"{p['qps']:.3f} | {p['p50_ms']:.3f} | {p['p95_ms']:.3f} | {p['p99_ms']:.3f} |")
        live, size = r["after"]["live"], r["after"]["inventory"]["bytes"]
        w, metrics = r["write"], r["telemetry"]
        bound = metrics.get("batch_p95_upper_ms")
        writes.append(f"| {n} | {w['events_s']:.2f} | {w['raw_MB_s']:.3f} | "
                      f"{bound if bound is not None else 'n/a'} | "
                      f"{w['progress']['visibility_after_feed_s']:.3f} | {live['chunks']} | "
                      f"{live['token_index']} | {live['footers']} | {size} | "
                      f"{100*size/src['raw_bytes']:.2f} | {100*size/src['gzip_bytes']:.2f} |")
        details.extend(["", f"### Run {n}", "", f"Manifest SHA-256 `{src['manifest_sha256']}`. "
                        f"Read progress gap {w['progress']['read_gap_s']:.2f} s, "
                        f"visible write gap {w['progress']['write_gap_s']:.2f} s."])
        for fault in r.get("faults", []):
            details.append(f"- {fault['target']} restarted in {fault['restart_seconds']:.3f} s "
                           f"and returned to readiness in {fault['ready_seconds']:.3f} s.")
        if metrics:
            bounds = [metrics.get(f"batch_p{p}_upper_ms") for p in (50, 95, 99)]
            shown = ", ".join("n/a" if b is None else str(b) for b in bounds)
            details.append(f"- Batch p50, p95 and p99 upper bounds in ms are {shown}. "
                           f"Peak sampled commit rate {metrics['peak_commit_events_s']:.2f} events/s.")
        for name, node in sorted(metrics.get("nodes", {}).items()):
            details.append(f"- {name} peak CPU {node.get('peak_cpu_pct', 'n/a')}%, "
                           f"working set {node.get('peak_node_memory_working_set_bytes', 'n/a')} B, "
                           f"committed events {node.get('writer_events_committed_total', 'n/a')}, "
                           f"missed scrapes {node.get('missed', 0)}.")
        if metrics:
            details.append(f"- Observed storage operations `{metrics['storage_requests_observed']}`.")
        estimate = cost(r, prices)
        if estimate:
            details.append(f"- Estimated node transactions {estimate[0]:.4f} and current "
                           f"source plus index storage {estimate[1]:.4f} per month in supplied currency.")
    lines += reads + writes + details
    lines += ["", "Cold means a fresh planner. Shared caches can be warm. "
              "Paced rates include deliberate delays. Prefix bytes are post-compaction, before sweep. "
              "Live segment components are included in prefix bytes. "
              "Estimates exclude unsampled operations, controller traffic, retained versions, "
              "VMs, disks, networking and additional fees. Missing prices or traffic mean no estimate."]
    return "\n".join(lines) + "\n", ok


def main(argv=None):
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("runs", type=Path, nargs="+")
    parser.add_argument("--out", type=Path, required=True)
    parser.add_argument("--prices", type=Path, help="optional Azure rates in one currency")
    args = parser.parse_args(argv)
    try:
        prices = json.loads(args.prices.read_text()) if args.prices else None
        text, passed = render([json.loads(p.read_text()) for p in args.runs], prices)
        with args.out.open("x") as stream:
            stream.write(text)
        return 0 if passed else 1
    except (KeyError, OSError, ValueError, IndexError, TypeError, ArithmeticError):
        parser.exit(2, "Check report schema, distinct trials, prices and fresh output path.\n")


if __name__ == "__main__":
    sys.exit(main())
