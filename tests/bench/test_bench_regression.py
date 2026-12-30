"""Small synthetic inputs exercise the comparison rules, never the benchmark itself."""

import json
import os
import shutil
import subprocess

import pytest

from bench.harness import regression as gate

#: What the gate asks Git, before the fixture below puts fixed commits in its place.
REVISIONS = gate._revisions
needs_git = pytest.mark.skipif(shutil.which("git") is None, reason="git is not installed")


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


@pytest.mark.parametrize("group, number", [("base", 0), ("base", 2), ("candidate", 1),
                                           ("drills", 0), ("drills", 1)])
def test_a_report_that_was_changed_after_it_was_sealed_is_no_evidence(tmp_path, group, number):
    files = dict(base=series(tmp_path), candidate=series(tmp_path, True),
                 drills=reports(tmp_path))
    assert gate.compare(**files)["passed"] is True
    path = files[group][number]
    sealed = json.loads(path.read_text())
    label = "%s[%d] missing or invalid capture checksum" % (group, number + 1)

    def refused(report):
        path.write_text(json.dumps(report))             # as it is: not sealed again
        outcome = gate.compare(**files)
        assert outcome["passed"] is False and not outcome["metrics"]
        assert outcome["hard_failures"][0] == label
        # Only this report is at fault, and the plan it was the only report of.
        assert [said for said in outcome["hard_failures"] if "[" in said] == [label]

    # Something the gate does not read: the report is still not the one that was sealed.
    refused(dict(sealed, operator_note="looked at by hand"))
    refused({key: value for key, value in sealed.items() if key != "report_sha256"})
    refused(dict(sealed, report_sha256="0" * 64))
    refused(dict(sealed, capture_sha256="1" * 64))
    # Sealed again, it is evidence again: a seal says that nothing changed since.
    save(path, dict(sealed, operator_note="looked at by hand"))
    assert gate.compare(**files)["passed"] is True


def test_gate_prohibits_tolerance_larger_than_the_published_budget():
    with pytest.raises(ValueError, match="tolerance"):
        gate.compare([], [], [], 99)


def test_bundle_validates_private_export_and_rechecks_on_the_candidate(tmp_path, monkeypatch,
                                                                      capsys):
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
    # At another revision the comparison is written down with what failed, and nothing
    # else: the job that uploads the folder shows why it failed.
    monkeypatch.setattr(gate, "_revisions", lambda ref: {"base": "a" * 40, "candidate": "e" * 40})
    wrong = tmp_path / "wrong-revision"
    capsys.readouterr()
    assert bundle.main(["--out", str(wrong)]) == 2
    assert [path.name for path in wrong.iterdir()] == ["comparison.json"]
    verdict = json.loads((wrong / "comparison.json").read_text())
    assert verdict == json.loads(capsys.readouterr().out)
    assert verdict["passed"] is False and not verdict["metrics"]
    assert verdict["hard_failures"] == [
        "candidate does not match the measured Git comparison range"]


def test_a_comparison_that_failed_is_written_down_and_never_exported(tmp_path, monkeypatch,
                                                                    capsys):
    from bench.harness import benchmark_bundle as bundle

    def docs_from(paths):
        return [json.loads(path.read_text()) for path in paths]

    drills = reports(tmp_path)
    std = json.loads(drills[0].read_text())
    std["summary"]["tracebacks_in_logs"] = {"reader1.log": 1}
    docs = dict(base=docs_from(series(tmp_path)), candidate=docs_from(series(tmp_path, True)),
                drills=[json.loads(save(drills[0], std).read_text()),
                        json.loads(drills[1].read_text())])
    # The export of a private capture: nothing that could be dispatched is left.
    monkeypatch.setattr(bundle, "replay", lambda root: docs)
    exported = tmp_path / "local"
    assert bundle.main(["--captures", str(tmp_path / "private"), "--out", str(exported)]) == 2
    assert [path.name for path in exported.iterdir()] == ["comparison.json"]
    verdict = json.loads((exported / "comparison.json").read_text())
    assert verdict == json.loads(capsys.readouterr().out)
    assert verdict["passed"] is False and not verdict["metrics"]
    assert verdict["hard_failures"] == [
        "drills[1] incomplete drills or logged tracebacks",
        "need both standard and automatic paired recovery reports"]
    # The manual job with the same reports as its dispatch.
    monkeypatch.setenv("EVIDENCE_BUNDLE", bundle._encode(docs))
    result = tmp_path / "ci"
    assert bundle.main(["--out", str(result)]) == 2
    assert [path.name for path in result.iterdir()] == ["comparison.json"]
    assert (result / "comparison.json").read_text() == (exported / "comparison.json").read_text()
    # What is there is never written over, whatever the verdict.
    before = (result / "comparison.json").read_text()
    with pytest.raises(SystemExit) as stopped:
        bundle.main(["--out", str(result)])
    assert stopped.value.code == 2 and (result / "comparison.json").read_text() == before


@pytest.mark.parametrize("payload, kind", [
    ("not base64 at all !", "Error"), ("", "ValueError"), (None, "KeyError"),
    ("eJyrVkrLz1eyUkpKLFKqBQAdegQ0", "ValueError"),          # base64, and no report stream
    ("x" * 64001, "ValueError"),
])
def test_a_dispatch_that_cannot_be_read_says_so_in_the_comparison(tmp_path, monkeypatch,
                                                                 capsys, payload, kind):
    from bench.harness import benchmark_bundle as bundle

    if payload is None:
        monkeypatch.delenv("EVIDENCE_BUNDLE", raising=False)
    else:
        monkeypatch.setenv("EVIDENCE_BUNDLE", payload)
    out = tmp_path / "comparison"
    assert bundle.main(["--out", str(out)]) == 2
    assert [path.name for path in out.iterdir()] == ["comparison.json"]
    verdict = json.loads((out / "comparison.json").read_text())
    assert verdict == json.loads(capsys.readouterr().out)
    assert verdict == {"passed": False, "soft_failures": [], "notes": [], "metrics": {},
                       "hard_failures": ["invalid benchmark evidence (%s)" % kind]}
    # Private captures that cannot be replayed leave nothing, as before.
    with pytest.raises(SystemExit) as stopped:
        bundle.main(["--captures", str(tmp_path / "none"), "--out", str(tmp_path / "local")])
    assert stopped.value.code == 2 and not (tmp_path / "local").exists()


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


# --------------------------------------------------------------------------- the history


def git(repo, *words):
    """Git in a checkout of a test, with nothing of the machine's own settings."""
    env = dict(os.environ, GIT_AUTHOR_NAME="lab", GIT_AUTHOR_EMAIL="lab@example.invalid",
               GIT_COMMITTER_NAME="lab", GIT_COMMITTER_EMAIL="lab@example.invalid",
               GIT_CONFIG_GLOBAL=os.devnull, GIT_CONFIG_NOSYSTEM="1")
    for name in ("GIT_DIR", "GIT_WORK_TREE", "GIT_INDEX_FILE"):
        env.pop(name, None)
    done = subprocess.run(["git", "-c", "commit.gpgsign=false", "-c", "core.hooksPath=" + os.devnull,
                           "-c", "core.fileMode=true", *words], cwd=repo, env=env, check=True,
                          stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True)
    return done.stdout.strip()


def commit(repo, message, files=(), gone=()):
    """One more commit of this checkout: these files with this text, without those."""
    for name, text in dict(files).items():
        path = repo / name
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_text(text)
    if files:
        git(repo, "add", "--", *files)
    if gone:
        git(repo, "rm", "-r", "-q", "--", *gone)
    git(repo, "commit", "-q", "--allow-empty", "-m", message)
    return git(repo, "rev-parse", "HEAD")


TREE = {"src/trailgrep/engine.py": "1\n", "native/core/lib.rs": "1\n", "pyproject.toml": "1\n",
        "bench/harness/judge.py": "1\n", "deploy/docker/Dockerfile": "1\n",
        "docs/guide.md": "1\n", "tests/test_engine.py": "1\n", "bench/results/round.md": "1\n",
        "web/index.html": "1\n", "README.md": "1\n"}


@pytest.fixture(scope="module")
def first_history(tmp_path_factory):
    repo = tmp_path_factory.mktemp("history") / "checkout"
    repo.mkdir()
    git(repo, "init", "-q")
    git(repo, "symbolic-ref", "HEAD", "refs/heads/main")
    base = commit(repo, "what main has", TREE)
    git(repo, "checkout", "-q", "-b", "candidate")
    return repo, base, commit(repo, "what was measured", {"src/trailgrep/engine.py": "2\n"})


@pytest.fixture
def history(tmp_path, monkeypatch, first_history):
    """A checkout as the gate finds one: `main`, and a branch with one commit that was
    measured. Each test has a copy of its own, and the gate asks Git itself in it."""
    first, base, measured = first_history
    repo = tmp_path / "checkout"
    shutil.copytree(first, repo, symlinks=True)
    monkeypatch.setattr(gate, "ROOT", repo)
    monkeypatch.setattr(gate, "_revisions", REVISIONS)
    return repo, base, measured


def evidence_at(tmp_path, base, candidate):
    """Three timed runs of each side and both drill reports, recorded at these commits."""
    def at(paths, revision):
        return [save(path, dict(json.loads(path.read_text()), commit=revision))
                for path in paths]

    tmp_path.mkdir(exist_ok=True)
    return (at(series(tmp_path), base), at(series(tmp_path, True), candidate),
            at(reports(tmp_path), candidate))


OUTSIDE = "does not match the measured Git comparison range"


@needs_git
def test_evidence_of_the_commit_that_is_checked_out_is_taken_without_a_note(tmp_path, history):
    repo, base, measured = history
    assert gate._revisions("main") == dict(base=base, candidate=measured, drills=measured)
    outcome = gate.compare(*evidence_at(tmp_path, base, measured), base_ref="main")
    assert outcome["passed"] is True and outcome["notes"] == []
    assert outcome["revisions"] == {"base": [base] * 3, "candidate": [measured] * 3}


@needs_git
def test_a_commit_that_changes_nothing_that_was_measured_keeps_the_evidence(tmp_path, history):
    repo, base, measured = history
    commit(repo, "say what the round found", {
        "docs/guide.md": "2\n", "bench/results/round.md": "2\n", "CHANGELOG.md": "new\n"})
    head = commit(repo, "tests and the website", {"tests/test_engine.py": "2\n",
                                                 "web/index.html": "2\n", "README.md": "2\n"},
                  gone=["docs/guide.md"])
    assert head != measured and gate._revisions("main")["candidate"] == head
    outcome = gate.compare(*evidence_at(tmp_path, base, measured), base_ref="main")
    assert outcome["passed"] is True and outcome["hard_failures"] == []
    assert outcome["metrics"]["warm_qps"]["delta_pct"] == 0
    # It says which commit was measured, and that it is not the one that is checked out.
    assert outcome["revisions"]["candidate"] == [measured] * 3
    assert outcome["notes"] == ["candidate was measured at %s, an ancestor of %s with the "
                                "same measured files" % (measured, head)]
    # A change that was taken back leaves the same files, and the evidence with them.
    commit(repo, "try something", {"src/trailgrep/engine.py": "3\n"})
    assert OUTSIDE in str(gate.compare(*evidence_at(tmp_path / "tried", base, measured),
                                       base_ref="main")["hard_failures"])
    commit(repo, "and take it back", {"src/trailgrep/engine.py": "2\n"})
    assert gate.compare(*evidence_at(tmp_path / "back", base, measured),
                        base_ref="main")["passed"] is True


@needs_git
@pytest.mark.parametrize("files, gone", [
    ({"src/trailgrep/engine.py": "3\n"}, ()),
    ({"src/trailgrep/planner.py": "new\n"}, ()),
    ({"native/core/lib.rs": "2\n"}, ()),
    ({"pyproject.toml": "2\n"}, ()),
    ({"bench/harness/judge.py": "2\n"}, ()),
    ({"bench/harness/new_rule.py": "new\n"}, ()),
    ({"deploy/docker/Dockerfile": "2\n"}, ()),
    ({"deploy/kubernetes/node.yaml": "new\n"}, ()),
    ({}, ("native",)), ({}, ("deploy/docker/Dockerfile",)), ({}, ("pyproject.toml",)),
    ({"docs/guide.md": "2\n", "src/trailgrep/engine.py": "2\n\n"}, ()),
])
def test_a_commit_that_changes_what_was_measured_voids_the_evidence(tmp_path, history, files,
                                                                    gone):
    repo, base, measured = history
    commit(repo, "only words", {"docs/guide.md": "3\n"})
    assert gate.compare(*evidence_at(tmp_path / "before", base, measured),
                        base_ref="main")["passed"] is True
    head = commit(repo, "something that runs", files, gone)
    outcome = gate.compare(*evidence_at(tmp_path / "after", base, measured), base_ref="main")
    assert outcome["passed"] is False and not outcome["metrics"] and outcome["notes"] == []
    assert outcome["hard_failures"] == ["candidate " + OUTSIDE]
    # Measured again at that commit, it is evidence again.
    assert gate.compare(*evidence_at(tmp_path / "again", base, head),
                        base_ref="main")["passed"] is True


@needs_git
def test_a_file_that_may_be_run_is_another_file(tmp_path, history):
    repo, base, measured = history
    (repo / "src/trailgrep/engine.py").chmod(0o755)
    git(repo, "update-index", "--chmod=+x", "--", "src/trailgrep/engine.py")
    commit(repo, "the same bytes, and they may be run")
    outcome = gate.compare(*evidence_at(tmp_path, base, measured), base_ref="main")
    assert outcome["hard_failures"] == ["candidate " + OUTSIDE]


@needs_git
def test_only_a_commit_this_history_leads_from_is_taken(tmp_path, history):
    repo, base, measured = history
    words = commit(repo, "only words", {"docs/guide.md": "2\n"})
    # The same files on another branch: that branch was not measured as part of this one.
    git(repo, "checkout", "-q", "-b", "elsewhere", base)
    aside = commit(repo, "the same change, made again", {"src/trailgrep/engine.py": "2\n"})
    git(repo, "checkout", "-q", "candidate")
    assert git(repo, "rev-parse", aside + ":src") == git(repo, "rev-parse", measured + ":src")
    assert gate._holds_for(aside, words) is False and gate._holds_for(measured, words) is True
    outcome = gate.compare(*evidence_at(tmp_path / "aside", base, aside), base_ref="main")
    assert outcome["hard_failures"] == ["candidate " + OUTSIDE]
    # A commit that comes after the one that is checked out, and one nobody has.
    git(repo, "checkout", "-q", "--detach", measured)
    assert gate._holds_for(words, measured) is False
    outcome = gate.compare(*evidence_at(tmp_path / "later", base, words), base_ref="main")
    assert outcome["hard_failures"] == ["candidate " + OUTSIDE]
    for unknown in ("d" * 40, "0" * 40, "", None, "HEAD", "candidate", "--all", measured[:12],
                    measured.upper(), measured + "\n", 7):
        assert gate._holds_for(unknown, measured) is False, unknown
        assert gate._holds_for(measured, unknown) is False, unknown
    assert gate._holds_for(measured, measured) is True and gate._holds_for(base, base) is True
    # An ancestor in which a measured file was another: main, for the candidate.
    assert gate._holds_for(base, measured) is False


@needs_git
def test_the_base_may_be_an_older_main_with_the_same_measured_files(tmp_path, history):
    repo, base, measured = history
    git(repo, "checkout", "-q", "main")
    newer = commit(repo, "words on main", {"docs/guide.md": "main\n"})
    git(repo, "checkout", "-q", "candidate")
    git(repo, "merge", "-q", "--no-edit", "main")
    head = git(repo, "rev-parse", "HEAD")
    assert gate._revisions("main") == dict(base=newer, candidate=head, drills=head)
    outcome = gate.compare(*evidence_at(tmp_path / "words", base, measured), base_ref="main")
    assert outcome["passed"] is True and sorted(outcome["notes"]) == [
        "base was measured at %s, an ancestor of %s with the same measured files" % (base, newer),
        "candidate was measured at %s, an ancestor of %s with the same measured files"
        % (measured, head)]
    # Main moves on with something that runs: its old measurement is not its own any more.
    git(repo, "checkout", "-q", "main")
    commit(repo, "main changes the harness", {"bench/harness/judge.py": "main\n"})
    git(repo, "checkout", "-q", "candidate")
    git(repo, "merge", "-q", "--no-edit", "main")
    outcome = gate.compare(*evidence_at(tmp_path / "moved", base, measured), base_ref="main")
    assert outcome["passed"] is False and not outcome["metrics"]
    assert outcome["hard_failures"] == ["base " + OUTSIDE, "candidate " + OUTSIDE]


@needs_git
def test_a_branch_with_nothing_of_its_own_has_nothing_to_compare(tmp_path, history):
    repo, base, measured = history
    git(repo, "checkout", "-q", "main")
    with pytest.raises(gate.EvidenceError, match="need distinct candidate and merge base"):
        gate._revisions("main")
    outcome = gate.compare(*evidence_at(tmp_path / "main", base, measured), base_ref="main")
    assert outcome["passed"] is False and not outcome["metrics"]
    assert outcome["hard_failures"][0] == "need distinct candidate and merge base commits"
    # The same when the branch is merged, and main is at the candidate.
    git(repo, "merge", "-q", "--ff-only", "candidate")
    assert git(repo, "rev-parse", "HEAD") == measured
    with pytest.raises(gate.EvidenceError, match="need distinct candidate and merge base"):
        gate._revisions("main")
    # A name that is no commit of this checkout is no base.
    git(repo, "checkout", "-q", "candidate")
    with pytest.raises(gate.EvidenceError, match="cannot resolve"):
        gate._revisions("no-such-branch")


@needs_git
def test_the_manual_job_takes_a_dispatch_of_an_older_commit_with_the_same_files(
        tmp_path, history, monkeypatch, capsys):
    from bench.harness import benchmark_bundle as bundle

    repo, base, measured = history
    paths = evidence_at(tmp_path, base, measured)
    docs = dict(zip(("base", "candidate", "drills"),
                    ([json.loads(path.read_text()) for path in group] for group in paths)))
    monkeypatch.setenv("EVIDENCE_BUNDLE", bundle._encode(docs))
    commit(repo, "the changelog of the round", {"CHANGELOG.md": "what was measured\n"})
    assert bundle.main(["--base-ref", "main", "--out", str(tmp_path / "later")]) == 0
    verdict = json.loads((tmp_path / "later" / "comparison.json").read_text())
    assert verdict["passed"] is True and len(verdict["notes"]) == 1
    assert sorted(path.name for path in (tmp_path / "later").iterdir()) == [
        "aggregates.json", "comparison.json"]
    capsys.readouterr()
    commit(repo, "a fix after the round", {"src/trailgrep/engine.py": "fixed\n"})
    assert bundle.main(["--base-ref", "main", "--out", str(tmp_path / "fixed")]) == 2
    verdict = json.loads((tmp_path / "fixed" / "comparison.json").read_text())
    assert verdict["hard_failures"] == ["candidate " + OUTSIDE]
    assert [path.name for path in (tmp_path / "fixed").iterdir()] == ["comparison.json"]
