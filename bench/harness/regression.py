"""Gate repeated full 24 GB Docker metrics and mandatory fleet drill reports."""

from __future__ import annotations

import argparse
import json
import math
import re
import statistics
import subprocess
from collections import Counter
from pathlib import Path

from . import evidence, fleet_drills

EVENTS = 19_392_070
RAW_BYTES = 23_892_234_520
FILES = 200
FIXED_READS = {"known": 1, "bench": 48, "cold": 12, "swept_check": 6, "size": 1,
               "runwarmer": 6, "varied": 10, "runfresh": 10, "runrepeat": 10}
FAULTS = {"before_receipt", "published_before_progress"}
HIGHER_IS_BETTER = {"warm_qps", "ingest_events_s"}
#: How often Docker may have started a drill target again by the end of its drill.
MOST_RESTARTS = 3
#: The drills that have no such bound. A node whose memory is taken away is killed and
#: started again by Docker for as long as the drill holds, and how often depends on how
#: fast the node fills what it is left with: five to nine times in the 24 GB rounds.
#: The node still has to be running at the end, with status 0 and not killed.
UNBOUNDED_RESTARTS = ("oom", "squeeze")
#: What a run measures: the product and the native library, what they are installed
#: with, the harness that drives and judges the run, and the image and deployment
#: files. A commit that changes none of these changes nothing that was measured.
MEASURED_PATHS = ("src", "native", "pyproject.toml", "bench/harness", "deploy")
#: The checkout whose history the evidence is held against: the one this file is in.
ROOT = Path(__file__).resolve().parents[2]


class EvidenceError(ValueError):
    """An incomplete run must never vote in a performance comparison."""


def _require(condition, reason):
    if not condition:
        raise EvidenceError(reason)


def _integer(value, minimum=1):
    return type(value) is int and value >= minimum


def _positive(value):
    return type(value) in (float, int) and math.isfinite(value) and value > 0


def _counts(section, label, zeros=(), **expected):
    for key, value in {**dict.fromkeys(zeros, 0), **expected}.items():
        _require(type(section.get(key)) is int and section[key] == value,
                 f"{label}.{key} must be {value}")


def _paired_failures(run):
    kills = run["kills"]
    _require(len(kills) == 2 and {k["phase"] for k in kills} == FAULTS,
             "need both writer failure phases")
    for k in kills:
        _require(re.fullmatch(r"writer[0-9]+", k["writer"])
                 and re.fullmatch(r"reader[0-9]+", k["reader"]), "missing paired kill targets")
        _counts(k, "kills", writer_exit=137, reader_exit=137)
        _require(_integer(k["interrupted_scans"]) and _integer(k["overlapping_queries"])
                 and _integer(k["window_queries"])
                 and k["overlapping_queries"] <= k["window_queries"]
                 and _positive(k["replacement_reader_start_s"]), "no in-flight recovery proof")
        reroutes = k["reroutes"]
        _require(reroutes and all(r["partial"] is False and r["exact"] is True
                                  and _integer(r["calls"]) and _integer(r["chunks"], 0)
                                  for r in reroutes)
                 and any(r["chunks"] for r in reroutes), "missing or inexact reader reroute")


def _reads(run):
    summary = run["queries"]
    _counts(summary, "queries", ("errors", "partial", "inexact", "count_mismatches",
                                 "shape_or_group_mismatches", "unstable_pages"), page_types=13)
    parts = run["read"]
    for key, n in FIXED_READS.items():
        _counts(parts[key], key, n=n)
    _counts(run["drills"], "drills", n=12)
    for phase in (run["mixed"], run["drills"], *parts.values()):
        _counts(phase, "search phase", ("errors", "partial", "inexact"))
        _require(_integer(phase["n"]), "empty search phase")
    for phase in parts.values():
        _require(phase["queries"] and all(_integer(q["n"]) for q in phase["queries"].values())
                 and sum(q["n"] for q in phase["queries"].values()) == phase["n"],
                 "incomplete search phase query counts")
    for key in ("pressure", "runsteady"):
        phase = parts[key]
        _require(_positive(phase["seconds"]) and phase["seconds"] >= 60,
                 "timed search phase shorter than 60 seconds")
        _require(set(phase["queries"]) == {"count", "id", "recent", "word"},
                 "incomplete timed query mix")
    stable = sum(p["n"] for p in parts.values())
    mixed = run["mixed"]["n"] + run["drills"]["n"]
    _counts(summary, "queries", stable=stable, in_flight_load=mixed, all=stable + mixed)
    steady = parts["runsteady"]
    _require(_positive(steady["qps"]) and _positive(steady["p95_ms"])
             and math.isclose(steady["qps"], steady["n"] / steady["seconds"],
                              abs_tol=0.0001, rel_tol=0.00001), "invalid warm search metrics")
    return steady


def _metrics(run):
    _require(evidence.revision(run["commit"]), "invalid revision")
    cfg = run["config"]
    workers = cfg["workers_per_reader"]
    _require(isinstance(workers, list) and len(workers) >= 2 and all(map(_integer, workers))
             and all(_integer(cfg[key]) for key in ("rows", "writers", "batch",
                                                    "lease_seconds", "partitions"))
             and isinstance(cfg["compression"], str) and cfg["compression"],
             "invalid workload configuration")
    _require(cfg["writers"] == 6 and cfg["batch"] == 16000 and cfg["partitions"] == 64
             and cfg["lease_seconds"] == 30, "unexpected timed recorder layout")
    _require(run["issues"] == [], "benchmark reported issues")
    _counts(run, "run", ("decreases",))
    for key in ("status", "restatus"):
        _counts(run[key], key, ("partial", "left", "held", "failed"),
                events=EVENTS, raw_bytes=RAW_BYTES, done=FILES)
    _counts(run["restart"], "restart", ("events", "objects", "failed", "bad_records", "rejected"))
    _counts(run["id_audit"], "id_audit", ("missing", "extra", "unexpected_files"), expected=EVENTS)
    _counts(run["field_audit"], "field_audit", ("missing", "extra", "changed"),
            expected=EVENTS, scanned=EVENTS)
    required_fields = {"eventID", "eventName", "eventTime", "errorCode"}
    _require(set(run["field_audit"]["fields"]) >= required_fields,
             "incomplete field audit")
    _paired_failures(run)
    nodes = run["nodes"]["runendstats"]
    _counts(nodes, "nodes.runendstats", ("failed",))
    _require(nodes["workers"] == workers and _integer(nodes["scans"]), "reader fleet not restored")
    steady = _reads(run)
    write = run["write"]
    _counts(write, "write", ("call_errors", "rejected"), successful_logged_events=EVENTS)
    codes = write["writer_codes"]
    _require(write["completed"] is True and len(codes) == cfg["writers"] + 2
             and all(_integer(code, 0) and code in (0, 137) for code in codes)
             and codes.count(137) == 2, "incomplete writer recovery")
    full = write["full_calls"]
    _require(_positive(write["events_s"]) and _positive(write["seconds"])
             and math.isclose(write["events_s"], EVENTS / write["seconds"], rel_tol=0.0001)
             and _integer(full["n"]) and _integer(write["calls"]["n"])
             and full["n"] <= write["calls"]["n"] and _positive(full["p95_ms"]),
             "invalid ingest metrics")
    live, swept = run["storage"]["live"], run["storage"]["swept"]
    _counts(live, "storage.live", events=EVENTS)
    components = [live[k] for k in ("chunks", "token_index", "footers")]
    _require(all(map(_integer, components)) and sum(components) == live["total"],
             "incomplete live storage accounting")
    sizes = swept["bytes"]
    _require(all(_integer(sizes[k]) for k in ("segments", "auxiliary", "job"))
             and all(_integer(v, 0) for v in sizes.values())
             and _integer(live["total"]) and live["total"] <= sizes["segments"]
             and _integer(swept["total"]) and swept["total"] == sum(sizes.values()),
             "incomplete post-sweep storage accounting")
    _require(run["storage"]["additional_pct"] == round(100 * swept["total"] / RAW_BYTES, 5),
             "inconsistent storage percentage")
    return {"warm_qps": steady["qps"], "warm_p95_ms": steady["p95_ms"],
            "ingest_events_s": write["events_s"], "ingest_full_batch_p95_ms": full["p95_ms"],
            "swept_bytes": swept["total"]}


def _drills(report):
    _require(report["passed"] is True and report["hard_failures"] == [], "drill report failed")
    _counts(report["truth"], "truth", count=EVENTS)
    summary = report["summary"]
    _require(report.get("monitor") is True and report.get("only") == ""
             and summary.get("writer_error_reports") == {}, "incomplete or unmonitored run")
    # What a writer may say and stay ok, the judge counts by log: a lease that was lost,
    # which the standard plan makes happen. Neither plan of the gate makes the store
    # full, so a write that the store refused is no notice of theirs.
    if "writer_lease_notices" in summary:
        notices = summary["writer_lease_notices"]
        _require(isinstance(notices, dict) and notices and all(
            isinstance(name, str) and fleet_drills._REPORT_LOG.fullmatch(name)
            and _integer(count) for name, count in notices.items()),
            "malformed writer lease notices")
    _require("writer_store_full_notices" not in summary,
             "a refused write is no notice in a plan that leaves the store its room")
    _require(_positive(summary["ingest_seconds"]) and summary["drills_skipped"] == []
             and summary["tracebacks_in_logs"] == {}, "incomplete drills or logged tracebacks")
    audits = summary["audits"]
    _require([a["label"] for a in audits] == ["after_ingest", "after_merge", "after_sweep"],
             "missing, duplicate or unordered drill audits")
    for audit in audits:
        _counts(audit, "audit", ("missing", "extra", "changed", "rc"), events=EVENTS)
    _require(report["drills"] and all(d["error"] is None and d["kind"] and d["target"]
                                     for d in report["drills"]), "missing or failed drill")
    windows = [summary["answers"], summary["while_ingesting"], *report["drills"]]
    _require(_integer(summary.get("node_samples")) and
             evidence.revision(report.get("commit")),
             "missing node monitoring or drill revision")
    convergence = summary["seconds_until_every_client_saw_every_event"]
    _require(type(convergence) in (float, int) and 0 <= convergence <= fleet_drills.CONVERGE_SECONDS,
             "missing or late client convergence")
    if report.get("plan") == "standard":
        _require(report.get("phases") == ["ingest-drills", "merge", "search", "sweep"]
                 and summary.get("merge_kills") == [3, 9],
                 "missing standard phases or merge kills")
        for drill in report["drills"]:
            nodes = drill.get("states") or {}
            most = math.inf if drill["kind"] in UNBOUNDED_RESTARTS else MOST_RESTARTS
            _require(nodes and all(fleet_drills._running(s) and s["restarts"] <= most
                                   for s in nodes.values()), "missing running drill target")
            ready = {n for n in nodes if n.startswith(("reader", "writer"))}
            _require(ready == set(drill.get("ready", [])), "incomplete post-fault readiness")
            names = drill["target"].split(",")
            if drill["target"] == "readers":
                names = ["reader1", "reader2", "reader3"]
            elif drill["target"] == "writers":
                names = ["writer%d" % i for i in range(1, 7)]
            elif drill["kind"] == "replace":
                names = ["writer7"]
            _require(set(nodes) == set(names), "recovery proof names wrong targets")

        def key(phase, kind, target, options):
            return phase, kind, target, json.dumps(options, sort_keys=True)

        expected = [key("ingest", kind, target, opts) for _, kind, target, opts in fleet_drills.INGEST_PLAN]
        expected += [key("search", kind, target, opts) for kind, target, opts in fleet_drills.SEARCH_PLAN]
        got = [key(d.get("phase"), d["kind"], d["target"], d["options"]) for d in report["drills"]]
        _require(Counter(got) == Counter(expected) and summary["search_quiet"] is not None,
                 "incomplete standard drill matrix")
        windows.append(summary["search_quiet"])
    elif report.get("plan") == "paired-auto" and all(
            d["kind"] == "auto_crash" and d.get("phase") == "ingest" and d["options"] == {}
            for d in report["drills"]):
        _require(summary["search_quiet"] is None
                 and report.get("phases") == ["ingest-drills", "merge", "sweep"]
                 and summary.get("merge_kills") == [], "unexpected automatic drill phases")
        # The automatic pair plan exercises the whole ingest with two live
        # clients. It has no separate search-only phase.
        expected = {"writer1,reader1", "writer2,reader2"}
        proof = summary["paired_recovery"]
        _require(len(proof) == len(report["drills"]) == 2
                 and {p["target"] for p in proof} == {d["target"] for d in report["drills"]} == expected
                 and _integer(summary["node_samples"]), "incomplete automatic pair proof")
        for pair in proof:
            delay, skew = pair["seconds_to_ready"], pair["signal_skew_seconds"]
            _require(_positive(delay) and delay <= 90 and type(skew) in (float, int)
                     and 0 <= skew <= min(1, delay)
                     and set(pair["restarts"]) == set(pair["target"].split(",")),
                     "invalid paired recovery timing or targets")
            for info in pair["restarts"].values():
                _require(_integer(info["before"], 0) and _integer(info["after"])
                         and info["after"] == info["before"] + 1, "missing automatic restart")
    else:
        raise EvidenceError("unknown or inconsistent drill plan")
    for window in windows:
        _require(_integer(window["answers"]) and _integer(window["ok"])
                 and window["ok"] == window["answers"], "drill window has unverified searches")
        _counts(window, "drill window", ("errors", "partial", "wrong", "stale"))


def _unique_keys(pairs):
    document = dict(pairs)
    if len(document) != len(pairs):
        raise EvidenceError("duplicate JSON keys")
    return document


def _revisions(base_ref):
    def git(*args):
        return subprocess.check_output(["git", *args], cwd=ROOT, text=True,
                                       stderr=subprocess.DEVNULL).strip()

    try:
        head = git("rev-parse", "HEAD")
        if base_ref is None:
            remotes = git("for-each-ref", "--format=%(refname)", "refs/remotes/*/main").splitlines()
            if "refs/remotes/origin/main" in remotes:
                base_ref = "refs/remotes/origin/main"
            elif len(remotes) > 1:
                raise EvidenceError("specify --base-ref when multiple remotes track main")
            else:
                base_ref = remotes[0] if remotes else "refs/heads/main"
        ref = git("rev-parse", "--verify", "--end-of-options", base_ref + "^{commit}")
        base = git("merge-base", head, ref)
    except (OSError, subprocess.CalledProcessError) as exc:
        raise EvidenceError("cannot resolve the candidate and its merge base") from exc
    _require(evidence.revision(head) and evidence.revision(base) and head != base,
             "need distinct candidate and merge base commits")
    return {"base": base, "candidate": head, "drills": head}


def _holds_for(commit, expected):
    """Whether evidence recorded at `commit` certifies `expected`: the same commit, or
    an ancestor of it when nothing that a run measures (`MEASURED_PATHS`) differs
    between the two. A commit of documentation or tests after a 24 GB round then does
    not void the round. Anything that cannot be shown, such as a commit that this
    checkout does not have, is refused."""
    if not (evidence.revision(commit) and evidence.revision(expected)):
        return False
    if commit == expected:
        return True

    def git(*args):
        done = subprocess.run(["git", *args], cwd=ROOT, text=True, stdout=subprocess.PIPE,
                              stderr=subprocess.DEVNULL)
        return done.returncode, done.stdout.strip()

    try:
        if git("merge-base", "--is-ancestor", commit, expected)[0] != 0:
            return False
        # What a commit has at a path, by mode and by the name of its content: two
        # commits that list the same there have the same files, byte for byte. A path
        # that a commit does not have is not listed, so it has to be missing in both.
        then, now = (git("ls-tree", revision, "--", *MEASURED_PATHS)
                     for revision in (commit, expected))
        return then == now and then[0] == 0 and bool(then[1])
    except OSError:
        return False


def compare(base, candidate, drills=(), tolerance=5.0, *, base_ref=None):
    """Validate every file before comparing equal-weight per-run measurements."""
    if not math.isfinite(tolerance) or not 0 <= tolerance <= 5:
        raise ValueError("tolerance-percent must be finite and in [0, 5]")
    hard, soft, notes = [], [], []
    try:
        expected = _revisions(base_ref)
    except EvidenceError as exc:
        hard.append(str(exc))
        expected = {}
    values = {"base": [], "candidate": []}
    revisions = {"base": [], "candidate": []}
    seen = set()
    captures = set()
    workload = None
    durations = {"pressure": [], "runsteady": []}
    drill_plans = set()
    measured = set()
    for group, files in (("base", base), ("candidate", candidate), ("drills", drills)):
        if len(files) < 3 and group != "drills":
            hard.append(f"{group} requires at least three metrics files")
        for i, path in enumerate(files, 1):
            label = f"{group}[{i}]"
            try:
                raw = Path(path).read_text(encoding="utf-8")
                run = json.loads(raw, object_pairs_hook=_unique_keys)
                _require(evidence.verified(run), "missing or invalid capture checksum")
                _require(run["capture_sha256"] not in captures, "repeated source capture")
                captures.add(run["capture_sha256"])
                # A renamed or relabelled report is still the same run.
                key = json.dumps({k: v for k, v in run.items()
                                  if k not in ("commit", "report_sha256", "capture_sha256")},
                                 sort_keys=True, allow_nan=False)
                _require(key not in seen, "duplicate run")
                seen.add(key)
                if group == "drills":
                    _drills(run)
                    _require(set(revisions["candidate"]) == {run["commit"]},
                             "drill revision differs from candidate")
                    drill_plans.add(run["plan"])
                    continue
                metrics = _metrics(run)
                # Do not count a repeated measurement as an independent run
                # simply because an unused audit field or metadata was edited.
                identity = (*metrics.values(), run["nodes"]["runendstats"]["scans"],
                            run["read"]["runsteady"]["n"], run["queries"]["all"])
                _require(identity not in measured, "duplicate measured run")
                measured.add(identity)
                for phase, seconds in durations.items():
                    seconds.append(run["read"][phase]["seconds"])
                config = (run["config"], {k: set(v["queries"]) for k, v in run["read"].items()})
                if workload is None:
                    workload = config
                _require(config == workload, "workload differs from first run")
                values[group].append(metrics)
                revisions[group].append(run["commit"])
            except EvidenceError as exc:
                hard.append(f"{label} {exc}")
            except KeyError as exc:
                hard.append(f"{label} missing {exc.args[0]}")
            except (OSError, ValueError, TypeError, AttributeError, OverflowError, RecursionError):
                hard.append(f"{label} unreadable or invalid report")
    if drill_plans != {"standard", "paired-auto"}:
        hard.append("need both standard and automatic paired recovery reports")
    for group, commits in revisions.items():
        if len(set(commits)) > 1:
            hard.append(f"{group} includes multiple revisions")
        elif commits and not _holds_for(commits[0], expected.get(group)):
            hard.append(f"{group} does not match the measured Git comparison range")
        elif commits and commits[0] != expected[group]:
            notes.append(f"{group} was measured at {commits[0]}, an ancestor of "
                         f"{expected[group]} with the same measured files")
    if set(revisions["base"]) & set(revisions["candidate"]):
        hard.append("base and candidate must be distinct revisions")
    for phase, seconds in durations.items():
        # A fixed issue window may drain in-flight requests at the end.
        if seconds and max(seconds) - min(seconds) > 2:
            hard.append(f"{phase} elapsed windows differ by more than two seconds")
    comparison = {}
    if not hard:
        for name in values["base"][0]:
            a, b = (statistics.median(row[name] for row in values[g]) for g in values)
            delta = (b - a) / a * 100
            if not math.isfinite(delta):
                hard.append(f"{name} invalid numeric range")
                comparison.clear()
                soft.clear()
                break
            higher = name in HIGHER_IS_BETTER
            if (-delta if higher else delta) > tolerance + 1e-10:
                soft.append(f"{name} changed by {delta:+.3f}%")
            else:
                worst = (min if higher else max)(row[name] for row in values["candidate"])
                loss = (a - worst if higher else worst - a) / a * 100
                if loss > 2 * tolerance + 1e-10:
                    soft.append(f"{name} regressed by {loss:.3f}% in an individual run")
            comparison[name] = {"base": round(a, 6), "candidate": round(b, 6),
                                "delta_pct": round(delta, 5), "higher_is_better": higher}
    return {"passed": not (hard or soft), "hard_failures": hard, "soft_failures": soft,
            "notes": notes, "tolerance_percent": tolerance, "revisions": revisions,
            "drill_reports": len(drills), "metrics": comparison}


def main(argv=None):
    parser = argparse.ArgumentParser(description=__doc__)
    for name in ("base", "candidate", "drills"):
        parser.add_argument("--" + name, nargs="+", action="extend", type=Path,
                            required=name != "drills", default=[])
    parser.add_argument("--out", type=Path)
    parser.add_argument("--base-ref", help="Git ref used to find HEAD's merge base")
    parser.add_argument("--tolerance-percent", type=float, default=5)
    args = parser.parse_args(argv)
    inputs = args.base + args.candidate + args.drills
    if args.out and args.out.resolve() in {p.resolve() for p in inputs}:
        parser.error("output would overwrite input evidence")
    try:
        report = compare(args.base, args.candidate, args.drills, args.tolerance_percent,
                         base_ref=args.base_ref)
    except ValueError as exc:
        parser.error(str(exc))
    rendered = json.dumps(report, indent=2, allow_nan=False)
    if args.out:
        args.out.write_text(rendered + "\n", encoding="utf-8")
    print(rendered)
    return 2 if report["hard_failures"] else int(not report["passed"])


if __name__ == "__main__":
    raise SystemExit(main())
