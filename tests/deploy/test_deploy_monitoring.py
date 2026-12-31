"""Every operational formula must have a matching series from a real scrape."""

import importlib.util
import json
import re
import runpy
import shutil
import socket
import subprocess
import threading
from pathlib import Path

import pytest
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
    assert config["alerting"]["alertmanagers"][0]["scheme"] == "https"
    jobs = config["scrape_configs"]
    assert {job["job_name"] for job in jobs} == {
        "trailgrep-planner", "trailgrep-reader", "trailgrep-writer"}
    for job in jobs:
        assert job["scheme"] == "https"
        assert job["tls_config"] == {"ca_file": "/etc/prometheus/trailgrep-ca.pem"}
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
    telemetry.inc("search_rejected_total")
    telemetry.inc("storage_rejected_total")
    telemetry.inc("storage_requests_total", labels={"operation": "put", "outcome": "ok"})
    measurements.gauge("search_active", 1)
    measurements.gauge("search_queued", 1)
    telemetry.inc("writer_segments_created_total")
    telemetry.inc("writer_chunks_created_total")
    telemetry.inc("writer_merges_deferred_total")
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
    # The planner alone reads chunks that no reader took, and says zero until it does:
    # an increase needs a sample before the first such chunk.
    assert "trailgrep_search_local_fallback_chunks_total 0\n" in text
    for role, stats in (("reader", reader), ("writer", writer)):
        node = telemetry.NodeMetrics(role, lambda: stats, lambda: True)
        page = node.response("/metrics", "Bearer " + token)[2].decode()
        assert "trailgrep_search_local_fallback_chunks_total" not in page
        text += page
    assert 'trailgrep_search_outcomes_total{outcome="partial"} 0' in text
    assert 'trailgrep_search_outcomes_total{outcome="integrity"} 0' in text
    assert 'trailgrep_metrics_collector_errors_total{' not in text
    output = tmp_path / "canary.prom"
    runpy.run_path(str(MONITORING / "canary.py"))["write_metrics"](output, 0.2)
    text += output.read_text()
    emitted = set(re.findall(r"(?m)^(trailgrep_[a-z0-9_]+)(?:\{| )", text))
    rules = yaml.safe_load((MONITORING / "trailgrep.rules.yml").read_text())["groups"][0]["rules"]
    assert len({rule["alert"] for rule in rules}) == len(rules) >= 12
    dashboard = json.loads((MONITORING / "trailgrep.grafana.json").read_text())
    expressions = [rule["expr"] for rule in rules]
    expressions.extend(t["expr"] for p in dashboard["panels"] for t in p["targets"])
    for expr in expressions:
        used = set(re.findall(r"\btrailgrep_[a-z0-9_]+", expr))
        assert not used - emitted, (expr, sorted(used - emitted))


def test_all_alerts_have_positive_signals_and_a_healthy_fleet_is_exercised():
    fixture = yaml.safe_load((MONITORING / "alerts.test.yml").read_text())
    rules = {rule["alert"]: rule for name in fixture["rule_files"]
             for group in yaml.safe_load((MONITORING / name).read_text())["groups"]
             for rule in group["rules"]}
    cases = {case["name"]: case for case in fixture["tests"]}
    for alert in rules:
        case = cases[alert + " fires"]
        assertion = case["promql_expr_test"][0]
        assert 'alertname="%s"' % alert in assertion["expr"]
        assert assertion["exp_samples"] == [{"labels": "{}", "value": 1}]
    healthy = next(case for name, case in cases.items() if name.startswith("Healthy fleet"))
    assert healthy["promql_expr_test"][0]["exp_samples"] == []
    values = " ".join(row["series"] for row in healthy["input_series"])
    assert 'outcome="partial"' in values
    assert 'outcome="integrity"' in rules["TrailgrepIncompleteSearch"]["expr"]
    assert 'partial' not in rules["TrailgrepIncompleteSearch"]["expr"]
    assert 'rejected_total' in rules["TrailgrepOverloadedReader"]["expr"]
    assert 'total_inodes > 0' in rules["TrailgrepDiskSpace"]["expr"]
    assert rules["TrailgrepIndexIntegrity"]["for"] == "1m"
    assert 'integrity_survey="enabled"' in rules["TrailgrepIntegritySurveyStale"]["expr"]
    job, = yaml.safe_load((MONITORING / "canary.scrape.yml").read_text())
    assert job["scheme"] == "https" and job["tls_config"]["ca_file"]
    assert job["job_name"] == "trailgrep-canary" and job["static_configs"][0]["targets"]
    workflow = (MONITORING.parents[1] / ".github" / "workflows" / "monitoring.yml").read_text()
    assert "--read-only --tmpfs /tmp" in workflow
    assert "promtool test rules alerts.test.yml" in workflow


def test_rules_with_promtool_when_installed():
    tool = shutil.which("promtool")
    if not tool:
        pytest.skip("promtool runs in the dedicated CI job")
    for args in (["check", "config", "--syntax-only", "prometheus.yml"],
                 ["check", "rules", "trailgrep.rules.yml", "canary.rules.yml"],
                 ["test", "rules", "alerts.test.yml"]):
        subprocess.run([tool, *args], cwd=MONITORING, check=True, timeout=45)


def load_canary():
    spec = importlib.util.spec_from_file_location("canary_under_test", MONITORING / "canary.py")
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


class Api(threading.Thread):
    """A loopback API that answers every query with 200, says its body has `declared`
    bytes, sends `body` and closes the connection."""

    def __init__(self, declared, body):
        super().__init__(daemon=True)
        self.listener = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        self.listener.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
        self.listener.bind(("127.0.0.1", 0))
        self.listener.listen(16)
        self.origin = "http://127.0.0.1:%d" % self.listener.getsockname()[1]
        self.reply = (b"HTTP/1.1 200 OK\r\nContent-Type: application/json\r\n"
                      b"Content-Length: %d\r\nConnection: close\r\n\r\n" % declared) + body
        self.asked = 0

    def run(self):
        while True:
            try:
                connection, _ = self.listener.accept()
            except OSError:
                return
            with connection:
                connection.settimeout(5)
                try:
                    # The whole request is read first: closing with unread bytes
                    # resets the connection, and that is another failure.
                    request = b""
                    while b"\r\n\r\n" not in request:
                        request += connection.recv(65536) or b"\r\n\r\n"
                    head, _, sent = request.partition(b"\r\n\r\n")
                    size = int(re.search(br"(?i)content-length: *(\d+)", head).group(1))
                    while len(sent) < size:
                        sent += connection.recv(65536) or b" " * size
                    # Counted before the answer is sent: whoever has read the answer
                    # finds the question counted, on a slow machine as well.
                    self.asked += 1
                    connection.sendall(self.reply)
                except OSError:
                    pass

    def close(self):
        self.listener.close()


EXACT = {"meta": {"exact": True}, "columns": ["n"], "rows": [[1]]}


def test_a_200_answer_cut_inside_its_body_is_an_unavailable_api_not_a_wrong_answer(tmp_path):
    canary = load_canary()
    whole = json.dumps(EXACT).encode()
    cut, complete, page = Api(len(whole), whole[:20]), Api(len(whole), whole), Api(5, b"login")
    for api in (cut, complete, page):
        api.start()
    try:
        ask = canary.query_body("marker")
        assert canary.client(cut.origin, "token")(ask, 5) is None
        # What tells the two apart is the declared length alone.
        assert canary.client(complete.origin, "token")(ask, 5) == EXACT
        with pytest.raises(ValueError):
            canary.client(page.origin, "token")(ask, 5)
        assert (cut.asked, complete.asked, page.asked) == (1, 1, 1)

        token, output, source = tmp_path / "token", tmp_path / "canary.prom", tmp_path / "in"
        token.write_text("token")
        source.mkdir()
        code = canary.main(["--api", cut.origin, "--token-file", str(token), "--timeout", "1",
                            "--source", source.as_uri(), "--output", str(output)])
        written = output.read_text()
        assert code == 1 and 'trailgrep_canary_result{reason="unavailable"} 1' in written
        assert "trailgrep_canary_ok 0" in written and "time_to_search" not in written
        assert cut.asked >= 2 and not list(source.glob("probe-*.json"))
    finally:
        for api in (cut, complete, page):
            api.close()


class KeepsObjects(object):
    """A source the monitor may write to and may not delete from."""

    def __init__(self):
        self.left = []

    def put(self, key, data):
        self.left.append(key)

    def delete(self, key):
        raise PermissionError("sensitive-auth-string")


def run_canary(canary, tmp_path, monkeypatch, store, answer):
    monkeypatch.setattr(canary, "open_store", lambda *_: store)
    monkeypatch.setattr(canary, "client", lambda *_: (lambda body, remaining: answer))
    token, output = tmp_path / "token", tmp_path / "canary.prom"
    token.write_text("private")
    code = canary.main(["--api", "https://example.org", "--token-file", str(token),
                        "--source", str(tmp_path), "--output", str(output), "--timeout", "10"])
    return code, output.read_text()


def test_a_failed_cleanup_after_a_good_search_keeps_the_measured_seconds(tmp_path, monkeypatch):
    canary = load_canary()
    now = [0.0]

    def query(*_):
        now[0] += 0.25
        return EXACT

    store = KeepsObjects()
    with pytest.raises(canary.ProbeFailure, match="cleanup") as caught:
        canary.measure(store, query, 10, clock=lambda: now[0],
                       sleep=lambda seconds: now.__setitem__(0, now[0] + seconds))
    assert caught.value.seconds == 0.25 and len(store.left) == 1

    store = KeepsObjects()
    code, written = run_canary(canary, tmp_path, monkeypatch, store, EXACT)
    # The run is not a clean one, and the search it made was a good one.
    assert code == 1 and len(store.left) == 1
    assert 'trailgrep_canary_result{reason="cleanup"} 1' in written
    assert "trailgrep_canary_ok 1\n" in written
    seconds = re.search(r"(?m)^trailgrep_canary_time_to_search_seconds (\S+)$", written)
    assert seconds and 0 <= float(seconds.group(1)) < 10
    assert "sensitive-auth-string" not in written


def test_a_failed_cleanup_after_a_failed_search_reports_the_search(tmp_path, monkeypatch):
    canary = load_canary()
    twice = dict(EXACT, rows=[[2]])
    code, written = run_canary(canary, tmp_path, monkeypatch, KeepsObjects(), twice)
    assert code == 1 and 'trailgrep_canary_result{reason="duplicate"} 1' in written
    assert "trailgrep_canary_ok 0\n" in written and "time_to_search" not in written
