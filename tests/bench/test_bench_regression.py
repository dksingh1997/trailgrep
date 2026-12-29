"""Small synthetic inputs exercise the comparison rules, never the benchmark itself."""

import json

import pytest

from bench.harness import regression as gate


def save(path, obj):
    path.write_text(json.dumps(obj))
    return path


def run(*, qps=100, warm=20, rate=40000, write=1000, size=100000, run_id=1):
    def phase(n):
        return dict(n=n, errors=0, partial=0, inexact=0, queries={"count": {"n": n}})

    def fault(i, phase):
        return dict(writer=f"writer{i}", reader=f"reader{i}", phase=phase, writer_exit=137,
                    reader_exit=137, interrupted_scans=2, overlapping_queries=2, window_queries=4,
                    replacement_reader_start_s=8, reroutes=[dict(partial=False, exact=True,
                                                                  calls=1, chunks=2)])

    parts = {key: phase(n) for key, n in gate.FIXED_READS.items()}
    for key in ("pressure", "runsteady"):
        parts[key] = dict(phase(60 * qps), seconds=60, qps=qps, p95_ms=warm)
        parts[key]["queries"] = {k: {"n": 15 * qps} for k in ("count", "recent", "id", "word")}
    stable = sum(p["n"] for p in parts.values())
    state = dict(events=gate.EVENTS, raw_bytes=gate.RAW_BYTES, done=gate.FILES,
                 partial=0, failed=0, held=0, left=0)
    return dict(
        commit="a" * 40, issues=[], decreases=0,
        config=dict(rows=8000, compression="auto", workers_per_reader=[8, 8, 8], writers=2,
                    batch=16000, lease_seconds=30, partitions=64),
        status=state, restatus=state.copy(),
        restart=dict(events=0, objects=0, failed=0, bad_records=0, rejected=0),
        id_audit=dict(expected=gate.EVENTS, missing=0, extra=0, unexpected_files=0),
        field_audit=dict(expected=gate.EVENTS, scanned=gate.EVENTS, missing=0, extra=0, changed=0,
                         fields=["eventID", "eventName", "eventTime", "errorCode"]),
        nodes=dict(runendstats=dict(workers=[8, 8, 8], scans=run_id, failed=0)),
        kills=[fault(i, p) for i, p in enumerate(sorted(gate.FAULTS))],
        mixed=phase(18), drills=phase(12), read=parts,
        queries=dict(all=stable + 30, stable=stable, in_flight_load=30, page_types=13, errors=0,
                     partial=0, inexact=0, count_mismatches=0, shape_or_group_mismatches=0,
                     unstable_pages=0),
        write=dict(completed=True, successful_logged_events=gate.EVENTS, rejected=0, call_errors=0,
                   writer_codes=[137, 137, 0, 0], seconds=gate.EVENTS / rate, events_s=rate,
                   calls=dict(n=1230), full_calls=dict(n=1184, p95_ms=write)),
        storage=dict(live=dict(events=gate.EVENTS, total=60000, chunks=50000, token_index=9900,
                               footers=100),
                     swept=dict(total=size, bytes=dict(segments=size - 20, auxiliary=10, job=10)),
                     additional_pct=round(100 * size / gate.RAW_BYTES, 5)))


def reports(tmp_path):
    window = dict(answers=10, ok=10, errors=0, partial=0, wrong=0, stale=0)
    audits = [dict(label=key, events=gate.EVENTS, missing=0, extra=0, changed=0, rc=0)
              for key in ("after_ingest", "after_merge", "after_sweep")]
    base = dict(passed=True, commit="c" * 40, hard_failures=[], truth=dict(count=gate.EVENTS))
    summary = dict(ingest_seconds=420, tracebacks_in_logs={}, drills_skipped=[], node_samples=100,
                   seconds_until_every_client_saw_every_event=6,
                   answers=window, while_ingesting=window, audits=audits)
    drills = [dict(window, kind=k, phase="ingest", target=t, options=opts, error=None)
              for _, k, t, opts in gate.fleet_drills.INGEST_PLAN]
    drills += [dict(window, kind=k, phase="search", target=t, options=opts, error=None)
               for k, t, opts in gate.fleet_drills.SEARCH_PLAN]
    standard = dict(base, plan="standard", summary=dict(summary, search_quiet=window), drills=drills)
    targets = ["writer1,reader1", "writer2,reader2"]
    proof = [dict(target=target, seconds_to_ready=3, signal_skew_seconds=0.2,
                  restarts={node: dict(before=0, after=1) for node in target.split(",")})
             for target in targets]
    auto = dict(base, plan="paired-auto", summary=dict(summary, search_quiet=None, paired_recovery=proof),
                drills=[dict(window, phase="ingest", kind="auto_crash", target=t, options={}, error=None)
                        for t in targets])
    return [save(tmp_path / "standard", standard), save(tmp_path / "auto", auto)]


def series(tmp_path, candidate=False, qps=(100, 100, 100)):
    return [save(tmp_path / f"{candidate}-{i}", dict(run(run_id=i + (4 if candidate else 1), qps=q),
                                                     commit=("c" if candidate else "a") * 40))
            for i, q in enumerate(qps)]


def test_median_of_independent_runs_and_exact_tolerance(tmp_path):
    base = series(tmp_path)
    paths = [save(tmp_path / str(i), dict(run(run_id=i, qps=q, warm=21, rate=38000,
                                             write=1050, size=105000), commit="c" * 40))
             for i, q in enumerate([94, 95, 99], 4)]
    result = gate.compare(base, paths, reports(tmp_path))
    assert result["passed"] and result["metrics"]["warm_qps"]["delta_pct"] == -5
    result = gate.compare(base, paths, reports(tmp_path), tolerance=4.99)
    assert not result["passed"] and not result["hard_failures"]
    assert len(result["soft_failures"]) == 5


@pytest.mark.parametrize("path,value", [
    ("config.rows", 16000), ("queries.partial", 1), ("mixed.errors", 1), ("drills.inexact", 1),
    ("queries.count_mismatches", 1), ("queries.unstable_pages", False), ("decreases", 1),
    ("status.raw_bytes", 1), ("restatus.left", 1), ("write.successful_logged_events", 0),
    ("restart.objects", 2), ("id_audit.extra", 1), ("field_audit.missing", 1),
    ("field_audit.changed", 1), ("field_audit.fields", ["eventID"]), ("issues", ["bad"]),
    ("kills.0.reader_exit", 0), ("kills.1.writer_exit", 0), ("kills.0.reroutes", []),
    ("kills.1.reroutes.0.exact", False), ("kills.0.interrupted_scans", 0),
    ("kills.0.phase", "published_before_progress"), ("kills.0.overlapping_queries", 0),
    ("nodes.runendstats.workers", [8, 8]), ("read.runsteady.seconds", 12),
    ("read.pressure.partial", 1), ("read.runsteady.qps", 500),
    ("read.runsteady.p95_ms", float("nan")), ("read.runsteady.queries.word.n", 0),
    ("write.full_calls.n", 0), ("write.writer_codes", [137, 137, 0, 1]),
    ("write.events_s", -1), ("storage.swept.total", 123), ("storage.live.total", 123),
    ("storage.additional_pct", 5), ("storage.live.events", 1), ("id_audit", None),
])
def test_fail_closed_before_scoring(tmp_path, path, value):
    data = dict(run(run_id=4), commit="c" * 40)
    cursor = data
    *keys, last = path.split(".")
    for key in keys:
        cursor = cursor[int(key) if key.isdigit() else key]
    cursor[last] = value
    candidates = series(tmp_path, True)
    save(candidates[0], data)
    result = gate.compare(series(tmp_path), candidates, reports(tmp_path))
    assert not result["passed"] and result["hard_failures"]
    assert not result["metrics"] and not result["soft_failures"]


def test_cli_evidence_errors_and_output_safety(tmp_path, capsys):
    base, other, out = [tmp_path / name for name in ("base", "candidate", "gate")]
    args = ["--base", str(base), "--candidate", str(other), "--out", str(out)]
    save(base, run())
    for bad in (None, dict(run(), commit="b" * 40), {}, [], dict(run(), queries={})):
        if bad is not None:
            save(other, bad)
        assert gate.main(args) == 2
        assert str(tmp_path) not in out.read_text()
        assert json.loads(capsys.readouterr().out)["hard_failures"]
    other.write_text('{"issues":[1],"issues":[]}')
    assert gate.main(args) == 2 and "duplicate JSON keys" in out.read_text()
    valid = ["--base", *map(str, series(tmp_path)), "--candidate",
             *map(str, series(tmp_path, True, [94] * 3)), "--drills", *map(str, reports(tmp_path)),
             "--out", str(out)]
    assert gate.main(valid) == 1 and "warm_qps" in out.read_text()
    with pytest.raises(SystemExit):
        gate.main([*args[:-1], str(base)])
    with pytest.raises(SystemExit):
        gate.main([*args, "--tolerance-percent", "nan"])


@pytest.mark.parametrize("case", ["one run", "same revision", "mixed revisions", "window",
                                  "copy", "no drills", "wrong revision", "single drill",
                                  "one plan", "auto with quiet", "duplicate audit", "no restart"])
def test_gate_rejects_missing_or_incomparable_evidence(tmp_path, case):
    base, candidate, drills = series(tmp_path), series(tmp_path, True), reports(tmp_path)
    assert gate.compare(base, candidate, drills)["passed"]
    first = json.loads(candidate[0].read_text())
    std, auto = [json.loads(path.read_text()) for path in drills]
    if case == "one run":
        base = base[:1]
    elif case == "same revision":
        for path in base:
            save(path, dict(json.loads(path.read_text()), commit="c" * 40))
    elif case == "mixed revisions":
        save(candidate[0], dict(first, commit="b" * 40))
    elif case == "window":
        first["read"]["pressure"]["seconds"] = 600
        save(candidate[0], first)
    elif case == "copy":
        first["field_audit"]["seconds"] = 22
        save(candidate[1], first)
    elif case == "no drills":
        drills = []
    elif case == "wrong revision":
        save(drills[0], dict(std, commit="a" * 40))
    elif case == "single drill":
        save(drills[0], dict(std, drills=std["drills"][:1]))
    elif case == "one plan":
        drills.pop()
    elif case == "auto with quiet":
        auto["summary"]["search_quiet"] = std["summary"]["search_quiet"]
        save(drills[1], auto)
    elif case == "duplicate audit":
        std["summary"]["audits"].append(std["summary"]["audits"][0])
        save(drills[0], std)
    else:
        auto["summary"]["paired_recovery"][0]["restarts"]["writer1"]["after"] = 0
        save(drills[1], auto)
    result = gate.compare(base, candidate, drills)
    assert not result["passed"] and result["hard_failures"] and not result["metrics"]


def test_severe_slow_run_cannot_hide_behind_a_faster_median(tmp_path):
    result = gate.compare(series(tmp_path), series(tmp_path, True, [80, 110, 110]), reports(tmp_path))
    assert not result["passed"] and result["soft_failures"] and not result["hard_failures"]


@pytest.mark.parametrize("case", ["wrong", "partial", "error", "ok", "restart", "target",
                                  "kind", "delay", "logged failure"])
def test_fault_evidence_is_rechecked_even_if_harness_said_passed(tmp_path, case):
    std, auto = [json.loads(p.read_text()) for p in reports(tmp_path)]
    for report in (std, auto):
        gate._drills(report)
    if case in ("wrong", "partial", "error", "ok"):
        std["drills"][0][case] = {"ok": 0, "error": "skipped"}.get(case, 1)
        with pytest.raises(gate.EvidenceError):
            gate._drills(std)
    else:
        proof = auto["summary"]["paired_recovery"]
        if case == "restart":
            proof[1]["restarts"]["writer2"]["after"] = 0
        elif case == "target":
            proof[0]["target"] = proof[1]["target"]
        elif case == "kind":
            auto["drills"][1]["kind"] = "kill"
        elif case == "delay":
            proof[0]["seconds_to_ready"] = 0
        else:
            auto["summary"]["tracebacks_in_logs"] = {"reader1.log": 1}
        with pytest.raises(gate.EvidenceError):
            gate._drills(auto)
