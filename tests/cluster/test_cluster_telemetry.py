"""Fleet instrumentation uses a bounded, identifier-free wire format."""

import pytest

from trailgrep.cluster import telemetry
from trailgrep.server.metrics import DURATION_BUCKETS


@pytest.fixture(autouse=True)
def clean(monkeypatch):
    monkeypatch.setattr(telemetry, "_events", {})
    monkeypatch.delenv(telemetry.TOKEN, raising=False)
    monkeypatch.delenv(telemetry.LISTEN, raising=False)


def test_readiness_does_not_share_secrets_or_require_scrape_access(monkeypatch):
    private = "private-value-never-exposed"
    node = telemetry.NodeMetrics("reader", lambda: {}, lambda: {"ready": False, "why": private})
    assert node.response("/healthz")[0] == 200
    assert node.response("/readyz") == (503, "text/plain; charset=utf-8", b"unavailable\n")
    assert node.response("/metrics")[0] == 401
    assert node.response("/metrics", "Bearer ")[0] == 401
    assert node.response("/metrics?token=" + private)[0] == 404
    with node.serve() as server:
        assert server is None
    monkeypatch.setenv(telemetry.TOKEN, "short")
    with pytest.raises(ValueError, match=telemetry.TOKEN):
        telemetry.NodeMetrics("reader", dict, bool)
    monkeypatch.setenv(telemetry.LISTEN, ":65536")
    with pytest.raises(ValueError, match=telemetry.LISTEN):
        with node.serve():
            pass


def test_authenticated_histograms_counters_and_no_raw_values(monkeypatch):
    assert telemetry.BUCKETS == DURATION_BUCKETS
    private = "private-value-never-exposed"
    monkeypatch.setenv(telemetry.TOKEN, private)
    node = telemetry.NodeMetrics("reader", lambda: {"secret": private}, lambda: True)
    telemetry.inc("storage_requests_total", 3, {"operation": "get", "outcome": "ok"})
    telemetry.inc("storage_requests_total", 2, {"operation": private, "outcome": "ok"})
    telemetry.inc(private)
    telemetry.inc("search_outcomes_total", 1, {"outcome": "success", "extra": private})
    telemetry.gauge("storage_inflight", 5)
    for value in [0.05, 2, 4, 50]:
        telemetry.observe("storage_wait_seconds", value, {"operation": "put"})
    assert node.response("/metrics", private)[0] == 401
    assert node.response("/metrics", "Bearer " + private + "x")[0] == 401
    status, content_type, body = node.response("/metrics", "Bearer " + private)
    text = body.decode()
    assert status == 200 and content_type.startswith("text/plain")
    assert private not in text
    assert 'trailgrep_node_ready{role="reader"} 1\n' in text
    assert 'trailgrep_storage_requests_total{operation="get",outcome="ok"} 3\n' in text
    assert "trailgrep_storage_inflight 5\n" in text
    assert 'trailgrep_storage_wait_seconds_bucket{operation="put",le="0.05"} 1\n' in text
    assert 'trailgrep_storage_wait_seconds_bucket{operation="put",le="+Inf"} 4\n' in text
    assert 'trailgrep_storage_wait_seconds_count{operation="put"} 4\n' in text
    assert 'trailgrep_storage_wait_seconds_sum{operation="put"} 56.05\n' in text


def test_pressure_excludes_reclaimable_file_cache_and_requires_sustained_cpu(monkeypatch):
    now = [100]
    memory = [950, 1000, 200]
    cpu = {"nr_throttled": 0, "nr_periods": 0, "throttled_usec": 0}
    monkeypatch.setattr(telemetry, "_memory", lambda group: memory)
    monkeypatch.setattr(telemetry, "_pairs", lambda path: cpu)
    monkeypatch.setattr(telemetry.time, "monotonic", lambda: now[0])
    pressure = telemetry._Pressure()
    assert not pressure()
    for i in range(1, 7):
        now[0] += 2
        cpu.update(nr_throttled=i * 18, nr_periods=i * 20, throttled_usec=i * 1500000)
        assert pressure() == (i == 6)
    now[0] += 2
    assert not pressure()
    memory[2] = 0
    assert not pressure()  # cached
    now[0] += 2
    assert pressure()


def _worker_stats(slots, number, n):
    telemetry.attach_worker(slots, number)
    telemetry.inc("storage_requests_total", n, {"operation": "head", "outcome": "ok"})
    telemetry.observe("storage_duration_seconds", 0.02, {"operation": "head"})
    telemetry.gauge("storage_inflight", 1)


def test_worker_counts_survive_replacements_without_retaining_stale_gauges(monkeypatch):
    import gc
    import multiprocessing

    monkeypatch.setenv(telemetry.TOKEN, "0123456789abcdef")
    node = telemetry.NodeMetrics("writer", dict, lambda: True)

    def check(expected):
        text = node.response("/metrics", "Bearer 0123456789abcdef")[2].decode()
        assert 'trailgrep_storage_requests_total{operation="head",outcome="ok"} %d\n' % expected in text
        assert 'trailgrep_storage_duration_seconds_count{operation="head"} 2\n' in text
        assert 'trailgrep_storage_inflight 1' not in text

    before = set(telemetry._groups)
    slots = telemetry.worker_slots(1)
    assert slots is not None
    for number, n in ((None, 1), (0, 2)):
        proc = multiprocessing.get_context("spawn").Process(
            target=_worker_stats, args=(slots, number, n))
        proc.start()
        proc.join(10)
        assert proc.exitcode == 0
        proc.close()
    check(3)
    del slots
    gc.collect()
    assert set(telemetry._groups) == before
    check(3)
