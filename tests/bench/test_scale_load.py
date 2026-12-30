"""Checks for the bounded local and distributed query driver."""

import json
import threading
from types import SimpleNamespace

import pytest

from bench.harness import scale_load as load
from trailgrep.cluster.searchnode import SearchNode, make_server
from trailgrep.engine import open_engine


def _fill(root, n=65):
    engine = open_engine("chunk", str(root), search_nodes=(), scan_workers=0)
    try:
        engine.create_index("scale")
        rows = [{"_id": str(i), "_time": "2026-01-01T00:00:00Z", "lab_id": i,
                 "lab_group": f"g{i % 16:02d}"} for i in range(n)]
        assert engine.ingest("scale", rows)["ingested"] == n
    finally:
        engine.close()


def test_static_reports_exact_oracle_and_rejects_wrong_total(tmp_path):
    _fill(tmp_path)
    cold = load.run_phase(str(tmp_path), "scale", phase="cold", expected=65)
    assert cold["requests"] == cold["successes"] == 1
    assert cold["passed"] and cold["queries"] == {"groups": 1}
    assert cold["max_seen"] == 65 and cold["p50_ms"] == cold["p99_ms"] > 0
    warm = load.run_phase(str(tmp_path), "scale", clients=3, seconds=.1, expected=65)
    assert warm["passed"] and warm["active_clients"] == 3 and warm["requests"] >= 3
    assert set(warm["queries"]) == {"count", "filtered", "groups"}
    assert warm["qps"] == warm["successes"] / warm["seconds"]
    assert warm["p50_ms"] <= warm["p95_ms"] <= warm["p99_ms"]
    wrong = load.run_phase(str(tmp_path), "scale", phase="cold", expected=66)
    assert not wrong["passed"] and wrong["wrong"] == 1
    assert wrong["latest_success"] is None and wrong["p95_ms"] is None


def test_mixed_snapshots_and_cooperative_stop(tmp_path):
    _fill(tmp_path)
    stop = threading.Event()
    samples = []

    def capture(sample):
        samples.append(sample)
        if sample["active_clients"] == 2:
            stop.set()

    result = load.run_phase(str(tmp_path), "scale", phase="mixed", clients=2, seconds=5,
                            stop=stop, sample_seconds=.02, expected=100, on_sample=capture)
    assert samples[-1] == result and result["passed"] and len(samples) >= 2
    assert result["max_seen"] == 65 and result["latest_success"] is not None
    assert all(a["successes"] <= b["successes"] for a, b in zip(samples, samples[1:]))
    assert not load.run_phase(str(tmp_path), "scale", phase="mixed", seconds=None, stop=stop,
                              expected=100)["passed"]


def _answer(rows, **flags):
    meta = dict(exact=True, partial=False, more=False, approximate=False,
                matched=sum(row.get("n", 0) for row in rows))
    meta.update(flags)
    return SimpleNamespace(meta=meta, records=lambda: rows)


@pytest.mark.parametrize("flags", [dict(partial=True), dict(exact=False), dict(approximate=True),
                                   dict(more=True), dict(unacknowledged=True), dict(exact=1)])
def test_incomplete_results_cannot_count_as_success(flags):
    assert load._check(_answer([{"n": 10}], **flags), "count", 10, False, {})[0] == "partial"


@pytest.mark.parametrize("rows", [[], [{"n": True}], [{"n": 0.0}], [{"n": -1}],
                                  [{"n": 2, "lab_group": "g00"}, {"n": 1, "lab_group": "g00"}],
                                  [{"n": 1, "lab_group": "gXX"}]])
def test_invalid_aggregations_rejected(rows):
    assert load._check(_answer(rows), "groups", 3, False, {})[0] == "wrong"


def test_mixed_rejects_decreasing_groups_even_as_total_rises():
    seen = {}
    assert load._check(_answer([{"n": 3}]), "filtered", 64, True, seen)[0] == "successes"
    assert load._check(_answer([{"n": 4}]), "count", 64, True, seen)[0] == "successes"
    assert load._check(_answer([{"lab_group": "g00", "n": 2}, {"lab_group": "g01", "n": 4}]),
                       "groups", 64, True, seen)[0] == "wrong"
    for total in [2, 65]:
        assert load._check(_answer([{"n": total}]), "count", 64, True, seen)[0] == "wrong"
    assert load._check(_answer([{"n": 4}], matched=5), "count", 64, True, seen)[0] == "wrong"


def test_large_aggregate_needs_no_row_materialization():
    total = 2**33 + 5
    groups = [{"lab_group": f"g{i:02d}", "n": 2**29 + (i < 5)} for i in range(16)]
    assert load._check(_answer(groups), "groups", total, False, {}) == ("successes", total)
    assert load._check(_answer(groups), "groups", total - 1, False, {}) == ("wrong", None)


def test_failed_callback_releases_engine(monkeypatch):
    closed = threading.Event()
    monkeypatch.setattr(load, "open_engine", lambda *a, **kw: SimpleNamespace(close=closed.set))
    monkeypatch.setattr(load, "execute", lambda *a, **kw: _answer([]))

    def fail(sample):
        assert not sample["passed"]
        raise RuntimeError("sample could not be saved")

    with pytest.raises(RuntimeError, match="sample could not be saved"):
        load.run_phase("unused", "scale", phase="mixed", seconds=None, stop=threading.Event(),
                       on_sample=fail, sample_seconds=.01, expected=65)
    assert closed.is_set()


def test_exception_does_not_echo_source_or_credentials(tmp_path, monkeypatch):
    def fail(*args, **kwargs):
        raise RuntimeError("private input")
    monkeypatch.setattr(load, "execute", fail)
    result = load.run_phase(str(tmp_path), "scale", phase="cold", expected=1)
    assert result["errors"] == 1 and not result["passed"]
    assert "private input" not in json.dumps(result)


@pytest.mark.parametrize("kwargs", [dict(phase="cold", clients=2), dict(phase="other"),
                                    dict(clients=0), dict(clients=101), dict(seconds=None),
                                    dict(seconds=float("inf")), dict(sample_seconds=0),
                                    dict(query_timeout=-1)])
def test_invalid_load_parameters(tmp_path, kwargs):
    with pytest.raises(ValueError):
        load.run_phase(str(tmp_path), "scale", expected=1, **kwargs)


def test_only_successful_remote_scan_counts_as_distributed(tmp_path, monkeypatch):
    _fill(tmp_path)
    key = "scale-load-test-only-123456789012"
    monkeypatch.setenv("TRAILGREP_CLUSTER_KEY", key)
    reader = SearchNode(open_engine("chunk", str(tmp_path), search_nodes=(), scan_workers=0),
                        key.encode(), workers=0)
    try:
        server = make_server(reader, "127.0.0.1", 0)
    except PermissionError:
        reader.close()
        pytest.skip("No permission to bind a loopback listener")
    address = "http://127.0.0.1:%s" % server.server_address[1]
    thread = threading.Thread(target=server.serve_forever, args=(.05,), daemon=True)
    thread.start()
    try:
        result = load.run_phase(str(tmp_path), "scale", phase="cold", nodes=address, expected=65)
        assert result["passed"] and result["remote_chunks"] > 0 and result["remote_requests"] > 0
    finally:
        server.shutdown()
        server.server_close()
        reader.close()
        thread.join()
    fallback = load.run_phase(str(tmp_path), "scale", phase="cold", nodes=address, expected=65)
    assert not fallback["passed"] and fallback["remote_chunks"] == 0
