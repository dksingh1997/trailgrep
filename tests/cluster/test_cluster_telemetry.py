"""Fleet instrumentation uses a bounded, identifier-free wire format."""

import pytest

from trailgrep import measurements
from trailgrep.cluster import telemetry
from trailgrep.server.metrics import DURATION_BUCKETS


@pytest.fixture(autouse=True)
def clean(monkeypatch):
    monkeypatch.setattr(measurements, "_events", {})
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
    assert pressure()  # one quiet observation does not flip the state
    now[0] += 2
    assert not pressure()
    memory[2] = 0
    assert not pressure()  # cached
    now[0] += 2
    assert not pressure()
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

    # Finalize pools left by earlier tests before taking a baseline. The
    # collection below must release this group without counting old garbage.
    gc.collect()
    before = set(measurements._groups)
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
    assert set(measurements._groups) == before
    check(3)


def _scrape(monkeypatch, role, values):
    monkeypatch.setenv(telemetry.TOKEN, "0123456789abcdef")
    monitor = telemetry.NodeMetrics(role, lambda: values, lambda: True)
    return monitor.response("/metrics", "Bearer 0123456789abcdef")[2].decode()


def test_reader_cache_worker_and_pool_readings_are_bounded(monkeypatch):
    text = _scrape(monkeypatch, "reader", {
        "workers": 8, "workers_alive": 7, "worker_restarts_total": 2, "chunks": 109,
        "pool": {"capacity": 8, "queued": 3, "secret": 555, "raw_query": "do-not-emit"},
        "scan_cache": {"hits": 11, "shared": 34, "evictions": 1, "secret": 1337},
        "reply_cache": {"bytes": 42, "hits": 8}, "bucket": {"gets": 1},
    })
    assert "do-not-emit" not in text and "secret" not in text
    assert 'trailgrep_reader_cache_hits_total{cache="reply"} 8\n' in text
    assert 'trailgrep_reader_cache_evictions_total{cache="scan"} 1\n' in text
    assert "trailgrep_node_workers_alive 7\n" in text
    assert "trailgrep_node_workers_configured 8\n" in text
    assert "trailgrep_search_pool_queued 3\n" in text
    assert "trailgrep_reader_chunks_total 109\n" in text
    assert "trailgrep_node_cpu_usage_seconds_total " in text


def test_writer_converts_cumulative_worker_histogram_and_ignores_unknown_fields(monkeypatch):
    cumulative = [0, 1, 2] + [3] * (len(telemetry.BUCKETS) - 2)
    text = _scrape(monkeypatch, "writer", {
        "writer_workers_alive": 3, "writer_worker_stalls_total": 2,
        "writer_checkpoint_rechecks_total": 7, "writer_checkpoint_failures_total": 1,
        "writer_batch_duration_seconds": (cumulative, 0.065), "writer_secret": 99,
        "writer_last_commit_timestamp_seconds": 123,
    })
    assert "writer_secret" not in text
    assert "trailgrep_writer_checkpoint_rechecks_total 7\n" in text
    assert "trailgrep_writer_checkpoint_failures_total 1\n" in text
    assert "trailgrep_node_workers_alive 3\n" in text
    assert 'trailgrep_writer_batch_duration_seconds_bucket{le="0.025"} 2\n' in text
    assert "trailgrep_writer_batch_duration_seconds_count 3\n" in text
    assert "trailgrep_writer_batch_duration_seconds_sum 0.065\n" in text
    assert "trailgrep_writer_last_commit_timestamp_seconds 123\n" in text
    assert "trailgrep_writer_worker_stalls_total 2\n" in text


def test_cgroup_readings_use_the_container_limit_and_include_children(tmp_path, monkeypatch):
    from trailgrep.cluster import node_samples

    group = tmp_path / "cg"
    group.mkdir()
    for filename, text in {"memory.current": "900", "memory.max": "1000",
                           "memory.stat": "inactive_file 200\n", "memory.events": "oom_kill 1\n",
                           "cpu.stat": "usage_usec 9010000\nthrottled_usec 200000\n",
                           "cpu.max": "50000 100000"}.items():
        (group / filename).write_text(text)
    # Keep the fake cgroup reading out of later tests during the sample TTL.
    monkeypatch.setattr(telemetry, "pressure", telemetry._Pressure())
    monkeypatch.setattr(telemetry, "_group", lambda: str(group))
    text = _scrape(monkeypatch, "reader", {})
    for name, value in [("memory_current_bytes", "900"), ("memory_limit_bytes", "1000"),
                        ("memory_working_set_bytes", "700"), ("cpu_limit_cores", "0.5"),
                        ("cpu_usage_seconds_total", "9.01"), ("cpu_throttled_seconds_total", "0.2"),
                        ("memory_oom_kills_total", "1")]:
        assert "trailgrep_node_%s %s\n" % (name, value) in text

    proc = tmp_path / "proc"
    monkeypatch.setattr(node_samples.os, "getpid", lambda: 41)
    for pid, children in (("41", "42"), ("42", "")):
        task = proc / pid / "task" / pid
        task.mkdir(parents=True)
        (task / "children").write_text(children)
        (proc / pid / "status").write_text("VmRSS:\t40 kB\nThreads:\t3\n")
        (proc / pid / "fd").mkdir()
        (proc / pid / "fd" / "1").touch()
    (proc / "self").symlink_to(proc / "41")
    assert node_samples._processes(str(proc)) == {
        "processes": 2, "threads": 6, "open_fds": 2,
        "max_process_fds": 1, "memory_rss_bytes": 81920}


def test_broken_collector_exposes_counter_but_no_exception_or_query(monkeypatch):
    monkeypatch.setenv(telemetry.TOKEN, "0123456789abcdef")

    def broken():
        raise ValueError("customer-specific-data")

    node = telemetry.NodeMetrics("writer", broken, broken)
    assert node.response("/readyz")[0] == 503
    for count in (1, 2):
        text = node.response("/metrics", "Bearer 0123456789abcdef")[2].decode()
        assert "customer-specific-data" not in text
        assert 'trailgrep_node_ready{role="writer"} 0\n' in text
        assert 'trailgrep_metrics_collector_errors_total{collector="application"} %d\n' % count in text


def _lock_counts(kind):
    key = (("lock", kind),)
    return (measurements._events["lock_wait_seconds"][key][-2],
            measurements._events["lock_held_seconds"][key][-2],
            measurements._events["lock_refusals_total"][key])


def test_outer_transaction_wait_refusal_and_rollback_are_counted_once(tmp_path, monkeypatch):
    from trailgrep.store import BusyError, Store

    database = str(tmp_path / "metadata.sqlite")
    with Store(database) as first, Store(database) as second:
        monkeypatch.setattr(measurements, "_events", {})
        with pytest.raises(RuntimeError, match="rollback"):
            with first.transaction():
                with first.transaction():
                    pass
                with pytest.raises(BusyError), second.transaction(wait=False):
                    pytest.fail("contending writer entered the transaction")
                raise RuntimeError("rollback")
        with second.transaction(wait=False):
            pass
        assert _lock_counts("metadata") == (3, 2, 1)


@pytest.mark.parametrize("kind", ["bucket", "folder"])
def test_distinct_index_lock_wait_counts_across_process_caches(tmp_path, kind, monkeypatch):
    from trailgrep.engine.chunk import store
    from trailgrep.engine.chunk.engine import ChunkEngine

    if store.fcntl is None and kind == "folder":
        pytest.skip("no local advisory locks")
    engines = [ChunkEngine(str(tmp_path / "store"), as_bucket=kind == "bucket",
                           cache_dir=str(tmp_path / cache), lease_settle=0, scan_workers=0)
               for cache in ("one", "two")]
    try:
        engines[0].create_index("private-index")
        first, second = (engine._folder("private-index") for engine in engines)
        monkeypatch.setattr(measurements, "_events", {})
        with first.locked() as held:
            assert held
            with second.locked(wait=False) as other:
                assert not other
        with second.locked(wait=False) as other:
            assert other
        assert _lock_counts(kind) == (3, 2, 1)
        assert "private-index" not in str(measurements._events)
    finally:
        for engine in engines:
            engine.close()


def test_writer_recovery_includes_failed_restarts_until_first_ready_progress(monkeypatch):
    from trailgrep.cluster import writerwatch

    now = [20]
    monkeypatch.setattr(writerwatch, "shared_time", lambda: now[0])
    progress = writerwatch.Progress(30)
    progress.touch()
    assert "writer_recovery_seconds" not in measurements._events
    progress.failed()
    now[0] += 4
    progress.reset()
    progress.touch(ready=False)
    progress.failed()
    progress.reset()
    assert "writer_recovery_seconds" not in measurements._events
    now[0] += 3
    progress.touch()
    progress.touch()
    assert measurements._events["writer_recovery_seconds"][()][-2:] == [1, 7]


def test_writer_counts_disconnected_probes_and_keeps_unexpected_errors(monkeypatch):
    listener = object.__new__(telemetry._Listener)
    errors = []
    monkeypatch.setattr(telemetry.NodeServer, "handle_error", lambda *a: errors.append(1))
    for exc in (BrokenPipeError(), ConnectionResetError(), ValueError()):
        try:
            raise exc
        except Exception:
            listener.handle_error(None, None)
    assert errors == [1]
    assert ("node_scrape_disconnects_total", "counter", {(): 2}) in measurements.snapshot("writer")


def test_unlimited_cgroup_uses_host_available_memory(monkeypatch):
    monkeypatch.setattr(telemetry, "_file", lambda fn: {
        "/proc/meminfo": "MemTotal: 10000 kB\nMemAvailable: 2000 kB",
        "/cg/memory.max": "max", "/cg/memory.current": "50",
        "/cg/memory.stat": "inactive_file 17",
    }.get(fn, ""))
    assert telemetry._memory("/cg") == (8000 * 1024, 10000 * 1024, 0)


@pytest.mark.parametrize("periods,count,lost,gap", [
    (20, 19, 900000, 2), (20, 10, 2000000, 2), (0, 1, 2000000, 2),
    (20, 20, 9000000, 7),
])
def test_cpu_pressure_requires_fresh_valid_sustained_samples(monkeypatch, periods, count, lost, gap):
    now = [2]
    cpu = {}
    monkeypatch.setattr(telemetry, "_memory", lambda _: (0, 0, 0))
    monkeypatch.setattr(telemetry, "_pairs", lambda _: cpu)
    monkeypatch.setattr(telemetry.time, "monotonic", lambda: now[0])
    pressure = telemetry._Pressure()
    for n in range(10):
        now[0] += gap
        cpu.update(nr_periods=n * periods, nr_throttled=n * count, throttled_usec=n * lost)
        assert not pressure()


def test_memory_pressure_clears_only_after_a_five_point_drop(monkeypatch):
    from types import SimpleNamespace

    monkeypatch.setenv("TRAILGREP_PRESSURE_MEMORY_PERCENT", "90")
    values = iter([91, 92, 87, 87, 84, 84])
    times = iter(range(0, 12, 2))
    monkeypatch.setattr(telemetry, "time", SimpleNamespace(monotonic=lambda: next(times)))
    monkeypatch.setattr(telemetry, "_group", lambda: "/fixture")
    monkeypatch.setattr(telemetry, "_memory", lambda _: (next(values), 100, 0))
    monkeypatch.setattr(telemetry, "_pairs", lambda _: {})
    pressure = telemetry._Pressure()
    assert [pressure() for _ in range(6)] == [False, True, True, True, True, False]
