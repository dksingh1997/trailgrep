"""Every operational formula must have a matching series from a real scrape."""

import json
import re
from pathlib import Path

import yaml

from trailgrep import measurements
from trailgrep.cluster import telemetry
from trailgrep.engine.chunk.engine import ChunkEngine
from trailgrep.health.checks import check_engine
from trailgrep.server import App

MONITORING = Path(__file__).resolve().parents[2] / "deploy" / "monitoring"


def test_monitoring_keeps_static_expected_targets_and_read_only_credentials():
    config = yaml.safe_load((MONITORING / "prometheus.yml").read_text())
    assert config["rule_files"] == ["trailgrep.rules.yml"]
    jobs = config["scrape_configs"]
    assert {job["job_name"] for job in jobs} == {
        "trailgrep-planner", "trailgrep-reader", "trailgrep-writer"}
    for job in jobs:
        assert job["scheme"] == "https"
        assert job["authorization"] == {"credentials_file": "/etc/prometheus/trailgrep.token"}
        targets = job["static_configs"][0]["targets"]
        assert len(targets) == len(set(targets)) == (1 if job["job_name"].endswith("planner") else 3)


def test_fleet_rules_and_dashboard_read_emitted_metric_names(tmp_path, monkeypatch):
    monkeypatch.setattr(measurements, "_events", {})
    token = "metrics-read-only-test"
    monkeypatch.setenv(telemetry.TOKEN, token)
    for name, value in [
        ("memory.current", "90"), ("memory.max", "100"), ("memory.events", "oom_kill 0"),
        ("cpu.max", "100000 100000"), ("cpu.stat", "usage_usec 60000000"),
    ]:
        (tmp_path / name).write_text(value)
    # Keep the fake cgroup reading out of later tests during the sample TTL.
    monkeypatch.setattr(telemetry, "pressure", telemetry._Pressure())
    monkeypatch.setattr(telemetry, "_group", lambda: str(tmp_path))
    from trailgrep.cluster import node_samples
    monkeypatch.setattr(node_samples, "_processes", lambda: {
        "open_fds": 10, "max_process_fds": 6, "threads": 2})
    telemetry.observe("storage_duration_seconds", 1, {"operation": "put"})
    telemetry.observe("search_queue_wait_seconds", 0.2)
    telemetry.observe("search_execution_seconds", 0.8)
    telemetry.observe("lock_wait_seconds", 0.2, {"lock": "bucket"})
    telemetry.observe("lock_held_seconds", 2.0, {"lock": "bucket"})
    telemetry.inc("writer_segments_created_total")
    telemetry.inc("writer_chunks_created_total")
    reader = {"pool": dict.fromkeys(node_samples._POOL, 1),
              "scan_cache": {"hits": 1, "misses": 2, "evictions": 3}, "worker_restarts_total": 1}
    writer = dict.fromkeys(node_samples._WRITER, 1)
    writer["writer_batch_duration_seconds"] = ([1] * (len(telemetry.BUCKETS) + 1), 0.001)
    engine = ChunkEngine(str(tmp_path / "chunks"), scan_workers=0)
    app = App({"data_dir": str(tmp_path / "data"), "engine": "chunk"}, engine=engine,
              route_modules=(), service_modules=(), env={})
    try:
        check_engine(app, 1000)
        text = app.metrics.render()
        assert "trailgrep_index_last_check_timestamp_seconds 1000\n" in text
    finally:
        app.close()
    for role, stats in (("reader", reader), ("writer", writer)):
        node = telemetry.NodeMetrics(role, lambda: stats, lambda: True)
        text += node.response("/metrics", "Bearer " + token)[2].decode()
    assert 'trailgrep_search_outcomes_total{outcome="partial"} 0' in text
    assert 'trailgrep_search_outcomes_total{outcome="integrity"} 0' in text
    assert 'trailgrep_metrics_collector_errors_total{' not in text
    emitted = set(re.findall(r"(?m)^(trailgrep_[a-z0-9_]+)(?:\{| )", text))
    rules = yaml.safe_load((MONITORING / "trailgrep.rules.yml").read_text())["groups"][0]["rules"]
    assert len({rule["alert"] for rule in rules}) == len(rules) >= 12
    dashboard = json.loads((MONITORING / "trailgrep.grafana.json").read_text())
    expressions = [rule["expr"] for rule in rules]
    expressions.extend(t["expr"] for p in dashboard["panels"] for t in p["targets"])
    for expr in expressions:
        used = set(re.findall(r"\btrailgrep_[a-z0-9_]+", expr))
        assert not used - emitted, (expr, sorted(used - emitted))
