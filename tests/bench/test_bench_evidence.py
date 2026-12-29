"""Exercise the actual audit and the failure paths of local probes."""

import errno
import io
import json
from types import SimpleNamespace

import pytest

from bench.harness import disk_pressure, fleet_drills, node_probe, restore_drill, timed_metrics


def test_audit_reads_actual_chunk_fields_and_fails_for_changed_source(tmp_path, capsys):
    src, oracle, index = (tmp_path / name for name in ("raw", "oracle", "index"))
    (src / "copy-00").mkdir(parents=True)
    restore_drill.source(src / "copy-00", "a", 0, 31)
    fleet_drills.prepare(SimpleNamespace(raw=str(src), oracle=str(oracle), jobs=1))
    restore_drill.ingest(src, index)
    args = SimpleNamespace(oracle=str(oracle), data=str(index), index=restore_drill.INDEX)
    assert fleet_drills.audit(args) == 0
    report = json.loads(capsys.readouterr().out.splitlines()[-1])
    assert report["events"] == report["expected"] == 31
    digest = next(oracle.rglob("*.sha256"))
    digest.write_bytes(bytes(32) + digest.read_bytes()[32:])
    assert fleet_drills.audit(args) == 1
    assert json.loads(capsys.readouterr().out)["changed"] == 1


def test_probe_parses_only_known_series_and_never_exposes_the_bearer(monkeypatch):
    monkeypatch.setenv("TRAILGREP_METRICS_TOKEN", "sentinel")
    def open_metrics(call, timeout):
        assert call.get_header("Authorization") == "Bearer sentinel"
        return io.BytesIO(b'trailgrep_node_ready{role="reader"} 1\n'
                          b'trailgrep_node_open_fds 14\ntrailgrep_unknown 123\n')
    monkeypatch.setattr(node_probe.urllib.request, "build_opener",
                        lambda *a: SimpleNamespace(open=open_metrics))
    assert node_probe.probe("localhost:1") == dict(ready=True, up=True, node_open_fds=14)
    monkeypatch.delenv("TRAILGREP_METRICS_TOKEN")
    failed = node_probe.probe("localhost:1")
    assert not failed["ready"] and not failed["up"] and "sentinel" not in str(failed)


def test_disk_drill_stops_before_filling_non_isolated_paths(monkeypatch, tmp_path):
    monkeypatch.setattr(disk_pressure, "ROOT", tmp_path)
    with pytest.raises(RuntimeError, match="dedicated"):
        disk_pressure.run()
    assert not list(tmp_path.iterdir())


@pytest.mark.parametrize("code", [errno.ENOSPC, errno.EIO])
def test_enospc_is_measured_at_the_writer_and_recognizes_wrapped_errors(tmp_path, monkeypatch, code):
    pad, failures = tmp_path / "pad", []
    monkeypatch.setattr(disk_pressure, "_fill", lambda stream: None)

    def ingest():
        assert pad.exists()
        try:
            raise OSError(code, "I/O")
        except OSError as exc:
            raise RuntimeError("wrapped") from exc

    with pytest.raises(RuntimeError, match="wrapped"):
        disk_pressure._full_disk_ingest(ingest, pad, failures)()
    assert failures == ([code] if code == errno.ENOSPC else [])
    assert not pad.exists()


def test_timed_log_replay_rejects_dropped_calls_and_unverified_queries(tmp_path):
    path = tmp_path / "writer.err"
    path.write_text('WRITE TIDY 2.2\n{"t": 1, "seconds": 2}\n')
    assert timed_metrics._writes(path) == [dict(t=1, seconds=2)]
    path.write_text('WRITE {"t": 1, "seconds": 2}\ntruncated WRITE')
    with pytest.raises(ValueError):
        timed_metrics._writes(path)
    sample = dict(t=1, at=3, seconds=2, query="count", exact=True, partial=False)
    assert timed_metrics._perf([sample])["p95_ms"] == 2000
    for key in ("exact", "partial"):
        with pytest.raises(ValueError):
            timed_metrics._perf([dict(sample, **{key: None})])


def test_timed_evidence_never_overwrites_existing_output(tmp_path, monkeypatch):
    path = tmp_path / "metrics.json"
    path.write_text("original")
    monkeypatch.setattr(timed_metrics, "analyze", lambda *args: {})
    with pytest.raises(SystemExit):
        timed_metrics.main(["--run", str(tmp_path), "--oracle", str(path), "--out", str(path)])
    assert path.read_text() == "original"


@pytest.mark.parametrize("observed", [False, True])
def test_disk_drill_requires_an_observed_writer_enospc(tmp_path, monkeypatch, capsys, observed):
    """Simulate counters only. Never consume host disk to test the decision."""
    import sys
    import types

    fixture = types.ModuleType("test_ingest_support")
    fixture.cloudtrail_file = lambda events: b""
    fixture.sample_event = lambda number: {}
    monkeypatch.setitem(sys.modules, fixture.__name__, fixture)
    monkeypatch.setattr(sys, "path", sys.path.copy())
    monkeypatch.setenv(disk_pressure.MIN_FREE, "0")
    monkeypatch.setattr(disk_pressure, "ROOT", tmp_path)
    monkeypatch.setattr(disk_pressure, "isolated", lambda: True)
    monkeypatch.setattr(disk_pressure, "_fill", lambda stream: None)
    monkeypatch.setattr(disk_pressure, "shutil", SimpleNamespace(
        disk_usage=lambda path: SimpleNamespace(free=1)))
    answers = iter([dict(ok=ok, events=n) for ok, n in (
        (True, 100), (False, 0), (False, 0), (True, 100), (True, 0))])
    monkeypatch.setattr(disk_pressure, "Claimer",
                        lambda *a, **kw: SimpleNamespace(run=lambda: next(answers)))
    states = iter([dict(events=100, held=0), dict(events=200, held=0, left=0, failed=0)])
    monkeypatch.setattr(disk_pressure, "job_status", lambda settings: next(states))
    monkeypatch.setattr(disk_pressure, "open_engine", lambda *a, **kw: SimpleNamespace(
        ingest=None, close=lambda: None, verify_index=lambda *a, **kw: dict(events=200, unresolved=[])))

    def inject(ingest, pad, failures):
        if observed:
            failures.append(errno.ENOSPC)

    monkeypatch.setattr(disk_pressure, "_full_disk_ingest", inject)
    if observed:
        disk_pressure.run()
        assert json.loads(capsys.readouterr().out)["enospc"] is True
    else:
        with pytest.raises(RuntimeError, match="did not encounter ENOSPC"):
            disk_pressure.run()


def test_timed_capture_rejects_changed_oracle_logs_or_revision(tmp_path, monkeypatch):
    from bench.harness import evidence
    source = {"events": 12}
    oracle = tmp_path / "oracle"
    oracle.write_text(json.dumps(source))
    root = tmp_path / "recording"
    monkeypatch.setattr(evidence, "checkout", lambda path: "d" * 40)

    def controller(command, cwd, check, env):
        assert cwd == tmp_path and check and env["TRAILGREP_CAPTURE_DIR"] == str(root)
        (root / "logs").mkdir()
        (root / "logs/read.out").write_text("original")

    monkeypatch.setattr(timed_metrics.subprocess, "run", controller)
    timed_metrics.record(root, oracle, tmp_path, ["record"])
    events = timed_metrics._rows(root / "events.jsonl")
    assert timed_metrics._capture(root, source, events)[0] == "d" * 40
    for altered in ([], events * 2, [dict(events[0], commit="b" * 40)]):
        with pytest.raises(ValueError):
            timed_metrics._capture(root, source, altered)
    with pytest.raises(ValueError):
        timed_metrics._capture(root, dict(source, events=11), events)
    (root / "logs/read.out").write_text("changed")
    with pytest.raises(ValueError):
        timed_metrics._capture(root, source, events)


def test_git_comparison_range_uses_the_merge_base(monkeypatch):
    from bench.harness import regression
    def fake_git(cmd, **kwargs):
        return {("rev-parse", "HEAD"): "b" * 40,
                ("rev-parse", "--verify", "--end-of-options", "origin/main^{commit}"): "c" * 40,
                ("merge-base", "b" * 40, "c" * 40): "a" * 40}[tuple(cmd[1:])]
    monkeypatch.setattr(regression.subprocess, "check_output", fake_git)
    assert regression._revisions("origin/main") == dict(base="a" * 40, candidate="b" * 40, drills="b" * 40)
