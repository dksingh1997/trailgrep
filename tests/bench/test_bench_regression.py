"""Small synthetic inputs exercise the comparison rules, never the benchmark itself."""

import json

import pytest

from bench.harness import regression as gate


@pytest.fixture(autouse=True)
def measured_refs(monkeypatch):
    monkeypatch.setattr(gate, "_revisions", lambda ref: {
        "base": "a" * 40, "candidate": "c" * 40, "drills": "c" * 40})


def save(path, obj):
    # Exercise the validation rules independently of checksums.
    if isinstance(obj, dict) and obj.get("commit"):
        data = {k: v for k, v in obj.items() if k not in ("report_sha256", "capture_sha256")}
        try:
            obj = gate.evidence.seal(data, {"fixture": path.name})
        except ValueError:
            pass  # deliberately invalid floats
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
        config=dict(rows=8000, compression="auto", workers_per_reader=[8, 8, 8], writers=6,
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
                   writer_codes=[137, 137, 0, 0, 0, 0, 0, 0], seconds=gate.EVENTS / rate, events_s=rate,
                   calls=dict(n=1230), full_calls=dict(n=1184, p95_ms=write)),
        storage=dict(live=dict(events=gate.EVENTS, total=60000, chunks=50000, token_index=9900,
                               footers=100),
                     swept=dict(total=size, bytes=dict(segments=size - 20, auxiliary=10, job=10)),
                     additional_pct=round(100 * size / gate.RAW_BYTES, 5)))


def reports(tmp_path):
    window = dict(answers=10, ok=10, errors=0, partial=0, wrong=0, stale=0)
    audits = [dict(label=key, events=gate.EVENTS, missing=0, extra=0, changed=0, rc=0)
              for key in ("after_ingest", "after_merge", "after_sweep")]
    base = dict(passed=True, commit="c" * 40, hard_failures=[], truth=dict(count=gate.EVENTS),
                monitor=True, only="")
    summary = dict(ingest_seconds=420, tracebacks_in_logs={}, writer_error_reports={},
                   drills_skipped=[], node_samples=100,
                   seconds_until_every_client_saw_every_event=6,
                   answers=window, while_ingesting=window, audits=audits)
    drills = [dict(window, kind=k, phase="ingest", target=t, options=opts, error=None)
              for _, k, t, opts in gate.fleet_drills.INGEST_PLAN]
    drills += [dict(window, kind=k, phase="search", target=t, options=opts, error=None)
               for k, t, opts in gate.fleet_drills.SEARCH_PLAN]
    for drill in drills:
        names = {"writers": ["writer%d" % i for i in range(1, 7)],
                 "readers": ["reader1", "reader2", "reader3"]}.get(
                     drill["target"], drill["target"].split(","))
        if drill["kind"] == "replace":
            names = ["writer7"]
        drill["states"] = {n: dict(running=True, exit=0, restarts=0, oom_killed=False) for n in names}
        drill["ready"] = [n for n in names if n.startswith(("reader", "writer"))]
    standard = dict(base, plan="standard", phases=["ingest-drills", "merge", "search", "sweep"],
                    summary=dict(summary, search_quiet=window, merge_kills=[3, 9]), drills=drills)
    targets = ["writer1,reader1", "writer2,reader2"]
    proof = [dict(target=target, seconds_to_ready=3, signal_skew_seconds=0.2,
                  restarts={node: dict(before=0, after=1) for node in target.split(",")})
             for target in targets]
    auto = dict(base, plan="paired-auto", phases=["ingest-drills", "merge", "sweep"],
                summary=dict(summary, search_quiet=None, paired_recovery=proof, merge_kills=[]),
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

def test_a_node_without_memory_may_be_started_often_and_has_to_run_at_the_end(tmp_path):
    base, candidate, drills = series(tmp_path), series(tmp_path, True), reports(tmp_path)
    std = json.loads(drills[0].read_text())
    ooms = [drill for drill in std["drills"] if drill["kind"] == "oom"]
    assert [(drill["phase"], drill["target"]) for drill in ooms] == [
        ("ingest", "writer5"), ("search", "reader2")]
    # What the 24 GB rounds have at the end of the two: Docker started the node again
    # until the drill gave its memory back.
    for drill, name in zip(ooms, ("writer5", "reader2")):
        drill["states"][name]["restarts"] = 8
    gate._drills(std)
    save(drills[0], std)
    assert gate.compare(base, candidate, drills)["passed"] is True
    ooms[0]["states"]["writer5"]["restarts"] = 400
    gate._drills(std)
    # It still has to be there, as itself, and not killed once more.
    for state in (dict(running=False), dict(oom_killed=True), dict(exit=137), dict(restarts=-1),
                  dict(restarts=True), dict(restarts=8.0), dict(restarts=None)):
        broken = json.loads(json.dumps(std))
        broken["drills"][std["drills"].index(ooms[1])]["states"]["reader2"].update(state)
        with pytest.raises(gate.EvidenceError, match="missing running drill target"):
            gate._drills(broken)
    broken = json.loads(json.dumps(std))
    del broken["drills"][std["drills"].index(ooms[0])]["states"]["writer5"]
    with pytest.raises(gate.EvidenceError):
        gate._drills(broken)


@pytest.mark.parametrize("number", range(len(gate.fleet_drills.INGEST_PLAN)
                                         + len(gate.fleet_drills.SEARCH_PLAN)))
def test_any_other_drill_leaves_its_target_started_three_times_at_most(tmp_path, number):
    base, candidate, drills = series(tmp_path), series(tmp_path, True), reports(tmp_path)
    std = json.loads(drills[0].read_text())
    drill = std["drills"][number]
    name = sorted(drill["states"])[-1]
    drill["states"][name]["restarts"] = gate.MOST_RESTARTS
    gate._drills(std)
    drill["states"][name]["restarts"] = gate.MOST_RESTARTS + 1
    if drill["kind"] in gate.UNBOUNDED_RESTARTS:
        gate._drills(std)
        return
    with pytest.raises(gate.EvidenceError, match="missing running drill target"):
        gate._drills(std)
    save(drills[0], std)
    outcome = gate.compare(base, candidate, drills)
    assert not outcome["passed"] and outcome["hard_failures"] and not outcome["metrics"]


def test_only_a_drill_that_takes_memory_away_has_no_bound():
    assert gate.UNBOUNDED_RESTARTS == ("oom", "squeeze") and gate.MOST_RESTARTS == 3
    kinds = {kind for _, kind, _, _ in gate.fleet_drills.INGEST_PLAN}
    kinds |= {kind for kind, _, _ in gate.fleet_drills.SEARCH_PLAN}
    assert "oom" in kinds and "pause" in kinds and "squeeze" not in kinds
    assert "squeeze" in gate.fleet_drills.SHORTAGE_KINDS


@pytest.mark.parametrize("field, value, accepted", [
    ("writer_lease_notices", {"writer4.log": 1}, True),
    ("writer_lease_notices", {"writer4.log": 2, "writer2.log": 1, "again3.out": 1}, True),
    ("writer_lease_notices", {}, False),          # the judge leaves out what it did not count
    ("writer_lease_notices", {"writer4.log": 0}, False),
    ("writer_lease_notices", {"writer4.log": True}, False),
    ("writer_lease_notices", {"writer4.log": "1"}, False),
    ("writer_lease_notices", {"reader1.log": 1}, False),
    ("writer_lease_notices", ["writer4.log"], False),
    ("writer_lease_notices", None, False),
    ("writer_store_full_notices", {"writer1.log": 1}, False),
    ("writer_store_full_notices", {}, False),
    ("writer_error_reports", {"writer4.log": 1}, False),
    ("writer_error_reports", {"again1.out": 1}, False),
    ("writer_error_reports", None, False),
    ("writer_error_reports", "absent", False),
])
def test_a_lost_lease_is_a_notice_and_any_other_writer_error_fails_the_gate(
        tmp_path, field, value, accepted):
    def changed(path):
        report = json.loads(path.read_text())
        if value == "absent":
            del report["summary"][field]
        else:
            report["summary"][field] = value
        return report

    base, candidate, drills = series(tmp_path), series(tmp_path, True), reports(tmp_path)
    for path in drills:
        if accepted:
            gate._drills(changed(path))
        else:
            with pytest.raises(gate.EvidenceError):
                gate._drills(changed(path))
    # The same through the whole comparison, with the standard report changed.
    save(drills[0], changed(drills[0]))
    outcome = gate.compare(base, candidate, drills)
    assert outcome["passed"] is accepted and bool(outcome["hard_failures"]) is not accepted


@pytest.mark.parametrize("defect", ["swapped", "zero", "relabelled", "mixed base", "fixture",
                                     "merge kills", "no readiness", "unmonitored", "skew", "dead"])
def test_gate_binds_reports_to_captures_and_the_git_range(tmp_path, defect):
    base, candidate, drills = series(tmp_path), series(tmp_path, True), reports(tmp_path)
    if defect == "swapped":
        base, candidate = candidate, base
    elif defect == "relabelled":
        for original, path in zip(base, candidate):
            copied = json.loads(original.read_text())
            copied["commit"] = "c" * 40
            copied["nodes"]["runendstats"]["scans"] += 100
            path.write_text(json.dumps(copied))
    elif defect == "fixture":
        base[0].write_text(json.dumps(run()))
    elif defect in ("zero", "mixed base"):
        for path in base[:1] if defect == "mixed base" else base:
            data = json.loads(path.read_text())
            save(path, dict(data, commit=("0" if defect == "zero" else "b") * 40))
    else:
        path = drills[int(defect == "skew")]
        report = json.loads(path.read_text())
        if defect == "merge kills":
            report["summary"]["merge_kills"] = []
        elif defect == "no readiness":
            report["drills"][0]["ready"] = []
        elif defect == "skew":
            report["summary"]["paired_recovery"][0]["signal_skew_seconds"] = 3
        elif defect == "dead":
            report["drills"][0]["states"]["writer1"]["running"] = False
        else:
            report["monitor"] = False
        save(path, report)
    outcome = gate.compare(base, candidate, drills)
    assert not outcome["passed"] and not outcome["metrics"]
    if defect == "mixed base":
        assert "base includes multiple revisions" in outcome["hard_failures"]


def test_gate_prohibits_tolerance_larger_than_the_published_budget():
    with pytest.raises(ValueError, match="tolerance"):
        gate.compare([], [], [], 99)


def test_bundle_validates_private_export_and_rechecks_on_the_candidate(tmp_path, monkeypatch):
    from bench.harness import benchmark_bundle as bundle

    def docs_from(paths):
        return [json.loads(path.read_text()) for path in paths]

    docs = dict(base=docs_from(series(tmp_path)), candidate=docs_from(series(tmp_path, True)),
                drills=docs_from(reports(tmp_path)))
    # A fresh capture replays the original measurements. Only aggregate reports go to CI.
    monkeypatch.setattr(bundle, "replay", lambda root: docs)
    source = tmp_path / "private"
    exported, result = tmp_path / "local", tmp_path / "ci"
    assert bundle.main(["--captures", str(source), "--out", str(exported)]) == 0
    payload = json.loads((exported / "dispatch.json").read_text())["evidence_bundle"]
    monkeypatch.setenv("EVIDENCE_BUNDLE", payload)
    assert bundle.main(["--out", str(result)]) == 0
    assert not (result / "dispatch.json").exists()
    assert (result / "comparison.json").read_text() == (exported / "comparison.json").read_text()
    monkeypatch.setattr(gate, "_revisions", lambda ref: {"base": "a" * 40, "candidate": "e" * 40})
    with pytest.raises(SystemExit):
        bundle.main(["--out", str(tmp_path / "wrong-revision")])
    assert not (tmp_path / "wrong-revision").exists()


def test_only_original_captures_can_generate_a_bundle(tmp_path):
    from bench.harness import benchmark_bundle as bundle
    save(tmp_path / "manifest.json", {})
    for folder in ("base", "candidate", "drills"):
        run_dir = tmp_path / folder / "sample"
        run_dir.mkdir(parents=True)
        save(run_dir / "metrics.json", run())
    with pytest.raises(SystemExit):
        bundle.main(["--captures", str(tmp_path), "--out", str(tmp_path / "out")])
    assert not (tmp_path / "out").exists()


def test_dispatch_bound_and_integrity(tmp_path):
    import base64
    import zlib
    from bench.harness import benchmark_bundle as bundle
    for raw in [zlib.compress(b" " * (bundle.MAX_DECODED + 1)), zlib.compress(b"{}") + b"trailing",
                zlib.compress(b"{}")[:-1]]:
        with pytest.raises(ValueError):
            bundle._decode(base64.b64encode(raw))
    sample = json.loads(reports(tmp_path)[0].read_text())
    sample.update(notes=["private"], truth={"count": gate.EVENTS, "names": {"private": 20}})
    sample["summary"].update(most_memory_bytes={}, writers_at_the_stop={}, restarts={})
    published = bundle._public_drill(sample)
    assert "private" not in json.dumps(published)
    assert gate.evidence.verified(published)
    gate._drills(published)
