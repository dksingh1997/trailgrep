"""Contract tests with in-memory counters. No fixtures, Docker daemon or Azure needed."""

import argparse
import io
import json
from pathlib import Path
from types import SimpleNamespace
from unittest.mock import Mock

import pytest

from bench.harness import scale, scale_load, scale_metrics, scale_report, scale_vm, three_vm

HOSTS = {"a": "10.0.0.1", "b": "10.0.0.2", "c": "10.0.0.3"}
NODES = ",".join("https://%s:8291" % h for h in HOSTS.values())


def args(*extra):
    parser = argparse.ArgumentParser()
    scale.options(parser)
    return parser.parse_args(extra)


@pytest.mark.parametrize("bad", ["0", "2,2", "1,", "-1", "101"])
def test_concurrency(bad):
    with pytest.raises(argparse.ArgumentTypeError):
        scale.clients(bad)


def test_require_activity():
    opts = args("--duration-seconds", "28800")
    assert opts.clients == [1, 5, 10, 25, 50, 100]
    assert opts.query_timeout == 120
    with pytest.raises(scale.TrialError):
        scale.validate(opts, 480)
    scale.validate(opts, 481)
    for v in [float("nan"), -1, float("inf")]:
        with pytest.raises(scale.TrialError):
            scale.validate(args("--seconds", str(v)), 2)
        with pytest.raises(scale.TrialError):
            scale.validate(args("--query-timeout", str(v)), 2)
    with pytest.raises(scale.TrialError):
        scale.validate(args(), 1)
    p = scale.coverage([dict(elapsed=1, successes=1, max_seen=4),
                        dict(elapsed=90, successes=100, max_seen=4),
                        dict(elapsed=150, successes=101, max_seen=10)], 0, 155, 10)
    assert p["read_gap_s"] < 120 < p["write_gap_s"] and p["final_visible"]


@pytest.mark.parametrize("bad", [NODES.replace("https:", "http:"),
                                 NODES.replace("10.0.0.1", "8.8.8.8"),
                                 NODES.replace("10.0.0.1", "10.0.0.2"),
                                 NODES + "/?token=secret"])
def test_never_forward_token(bad):
    with pytest.raises(ValueError):
        scale_metrics.targets(bad)


def test_scrape_deltas_and_histograms():
    assert len(scale_metrics.targets(NODES)) == 9
    def scrape(n):
        return scale_metrics.parse(f"""
trailgrep_node_ready 1
trailgrep_node_cpu_limit_cores 2
trailgrep_node_cpu_usage_seconds_total {n}
trailgrep_storage_requests_total{{operation="get",outcome="ok"}} {n}
trailgrep_storage_requests_total{{operation="get",outcome="error"}} {n}
trailgrep_writer_batch_duration_seconds_bucket{{le="0.1"}} {n}
trailgrep_writer_batch_duration_seconds_bucket{{le="+Inf"}} {n}
trailgrep_writer_events_committed_total {n}
trailgrep_unexpected{{secret="no"}} 100
""")
    path = Mock()
    path.open.return_value = io.StringIO("\n".join(
        json.dumps(dict(at=n, nodes={"writer": scrape(n)})) for n in (10, 20, 3)))
    result = scale_metrics.rollup(path, ["writer"])
    assert result["storage_requests_observed"] == {"get": 26}
    assert result["batch_p95_upper_ms"] == 100
    assert result["nodes"]["writer"]["peak_cpu_pct"] == 50
    assert "secret" not in json.dumps(result)


def test_isolated_vm_commands(monkeypatch):
    conf = dict(run="tg-trial123", vm="a", hosts=HOSTS,
                image="trailgrep-lab:1234567", store="az://test")
    monkeypatch.setattr(Path, "read_text", lambda self: json.dumps(conf))
    calls = []
    def docker(*cmd):
        calls.append(" ".join(str(x) for x in cmd))
    monkeypatch.setattr(three_vm, "docker", docker)
    monkeypatch.setattr(scale_vm, "docker", docker)
    for size in ("1", "100", "1000"):
        assert scale_vm.main(["prepare", "--gb", size, "--workers", "4"]) == 0
        assert "--network none" in calls[-1] and "env-file" not in calls[-1]
        assert "--gb " + size + ".0" in calls[-1] and "--workers 4" in calls[-1]
    assert scale_vm.main(["start"]) == 0
    assert all("tg-trial123/scale/index" in cmd for cmd in calls[-3:])
    assert all("--source custom:json --index scale" in cmd for cmd in calls[-2:])
    assert scale_vm.main(["drive", "--targets", "bc", "--query-timeout", "600"]) == 0
    assert "--query-timeout 600.0" in calls[-1] and "--timeout 7200" in calls[-1]
    assert "signing.env" in calls[-1] and "--targets bc" in calls[-1]
    assert "--nodes " + NODES in calls[-1]
    assert scale_vm.main(["finish"]) == 0
    assert "signing.env" not in calls[-1]
    with pytest.raises(SystemExit):
        scale_vm.main(["crash", "--expect", "other-b", "--image", conf["image"]])
    assert all("exec " not in c for c in calls)


def test_short_crash_requires_an_actual_success(monkeypatch):
    path = Path("/fake/trial")
    roles = {r: dict(before=0, after=1, pid=11, started="later") for r in three_vm.ROLES}
    samples = [dict(at=1, successes=1, latest_success=1, max_seen=2, completions=[1]),
               dict(at=6, successes=5, latest_success=6, max_seen=5, completions=[1, 3, 6])]
    monkeypatch.setattr(Path, "glob", lambda *_: [Path("fault-b.json")])
    monkeypatch.setattr(Path, "read_text", lambda *_: json.dumps(
        dict(start=2, end=4, ready=5, target="b", roles=roles,
             in_flight=dict(events=2, left=1, held=1, ready=True))))
    monkeypatch.setattr(Path, "open", lambda *_: io.StringIO("\n".join(map(json.dumps, samples))))
    assert scale.check_faults(path, ["b"], 5)[0]["restart_seconds"] == 2
    samples[1]["completions"] = [1, 6]
    with pytest.raises(scale.TrialError):
        scale.check_faults(path, ["b"], 5)
    with pytest.raises(scale.TrialError):
        scale.check_faults(path, ["b", "c"], 5)


def test_mock_mixed_load_and_stop(monkeypatch):
    seen = []
    monkeypatch.setattr(scale, "open_store", lambda *_: SimpleNamespace(list=lambda: []))
    monkeypatch.setattr(scale, "node", lambda *_: dict(done=1, objects=1, events=1, failed=0))
    monkeypatch.setattr(scale.scale_data, "stage_file", lambda root, store, part:
                        seen.append(part) or True)
    log = io.StringIO()
    class Memory(io.StringIO):
        def __exit__(self, *a):
            log.write(self.getvalue())
    monkeypatch.setattr(Path, "open", lambda _, mode="r":
                        Memory() if mode == "a" else io.StringIO(log.getvalue()))

    def reader(*a, **kw):
        assert kw["query_timeout"] == 120
        while not kw["stop"].is_set():
            kw["on_sample"](dict(successes=2, errors=0, partial=0, wrong=0,
                                 max_seen=len(seen), latest_success=1, completions=[1]))
            kw["stop"].wait(.01)
        return {"passed": True}

    monkeypatch.setattr(scale_load, "run_phase", reader)
    reads, writes = scale.mixed(args("--timeout", "3"), None, "", "", "", Path("/fake"),
                                {"files": [{"rows": 1}] * 2, "rows": 2, "raw_bytes": 10}, [])
    assert reads["passed"] and writes["progress"]["final_visible"]
    assert not writes["progress"]["eight_hour_progress"]


def test_finish_and_compare_without_real_workload(monkeypatch):
    options = args("--query-timeout", "600")
    options.data, options.out, options.writers = Path("input"), Path("/fake"), 0
    manifest = dict(rows=5, files=[{}, {}], raw_bytes=1234, gzip_bytes=999,
                    origin="synthetic", manifest_sha256="a" * 64)
    monkeypatch.setattr(scale.scale_data, "load_manifest", lambda *_: manifest)
    monkeypatch.setattr(Path, "mkdir", lambda *a, **k: None)
    saved = {}
    monkeypatch.setattr(scale, "save", lambda path, item: saved.update(report=json.dumps(item)))
    monkeypatch.setattr(Path, "read_text", lambda *_: saved["report"])

    def phase(*a, **kw):
        if kw["phase"] != "mixed":
            assert kw["query_timeout"] == 600
        return dict(phase=kw["phase"], clients=kw["clients"], requests=5, successes=5,
                    qps=1.1, partial=0, wrong=0, errors=0, passed=True, p50_ms=1, p95_ms=2, p99_ms=3)

    write = dict(seconds=4, events_s=1.25, raw_MB_s=.001, paced=False, progress=dict(
        final_visible=True, visibility_after_feed_s=1, read_gap_s=2, write_gap_s=3))
    monkeypatch.setattr(scale, "mixed", lambda *a: (phase(phase="mixed", clients=2), write))
    monkeypatch.setattr(scale_load, "run_phase", phase)
    raw, index = "file:///trial/raw", "file:///trial/index"
    result = scale.drive(options, raw, index, "", "abcd123")
    assert result["query_timeout_s"] == 600
    assert not scale_report.complete(result)
    monkeypatch.setattr(scale.scale_data, "run", lambda *a: dict(
        ok=True, verified_files=2, manifest_sha256=manifest["manifest_sha256"]))
    def job(command, *a):
        if command == "status":
            return dict(objects=2, done=2, events=5, failed=0, partial=0, held=0, left=0)
        return dict(ok=True, events=0, objects=0, failed=0, bad_records=0, rejected=0, changed=0)

    monkeypatch.setattr(scale, "node", job)
    monkeypatch.setattr(scale, "check_index", lambda *a: dict(
        deep=dict(events=5, unresolved=0), live=dict(chunks=10, token_index=5, footers=1),
        inventory=dict(bytes=32), audit=dict(ok=True, events=5, missing=0, extra=0,
                                             duplicates=0, changed=0, wrong_origin=0)))
    engine = Mock()
    engine.compact.return_value = 1
    monkeypatch.setattr(scale, "open_engine", lambda *a, **kw: engine)
    with pytest.raises(scale.TrialError):
        scale.finish(options, raw, "other")
    report = scale.finish(options, raw, index)
    text, passed = scale_report.render([report])
    assert passed and "PASS" in text and "warm | 100" in text
    with pytest.raises(ValueError):
        scale_report.render([report, report])
    report["after"]["audit"]["changed"] = 1
    assert not scale_report.render([report])[1]
    report["provider"] = "az"
    report["telemetry"] = {"storage_requests_observed": {"put": 10000}}
    assert scale_report.cost(report, {"per_gb_month": 1, "per_10000": {"put": 5}})[0] == 5
    assert scale_report.cost(report, {"per_gb_month": 1, "per_10000": {}}) is None
