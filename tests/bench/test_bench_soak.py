"""The mixed-load soak distinguishes incomplete runs, noise and persistent growth."""

import json
import sys

import pytest

from bench.harness import soak


def test_idle_windows_ignore_warmup_and_isolated_spikes_and_remember_failures():
    trend = soak.Trend(warmup=1, window=3, limits={"rss": 8, "fds": 1})
    for rss in [1000, 10, 10, 10, 100, 10, 10]:
        trend.observe({"rss": rss, "fds": 2})
    assert trend.worst == {"rss": 0, "fds": 0}
    assert trend.violations() == []
    for _ in range(2):
        trend.observe({"rss": 19, "fds": 3})
    assert trend.violations() == ["rss"]
    for _ in range(3):
        trend.observe({"rss": 10, "fds": 2})
    assert trend.violations() == ["rss"]


@pytest.mark.skipif(sys.platform not in ("linux", "darwin"), reason="soak uses Linux or Darwin")
def test_short_run_is_insufficient_but_checks_actual_local_writes(tmp_path):
    out = tmp_path / "soak"
    result = soak.main(["--out", str(out), "--duration-seconds", "0.02",
                        "--sample-seconds", "0.1", "--idle-seconds", "0.001",
                        "--batch-events", "13", "--pause-seconds", "0.01"])
    report = json.loads((out / "report.json").read_text())
    assert result == 2 and report["status"] == "insufficient_samples"
    assert report["totals"]["events"] >= 26
    assert report["totals"]["searches"] >= 2
    sample = json.loads((out / "samples.jsonl").read_text().splitlines()[0])
    assert sample["idle"]["threads"] >= 5
    assert sample["idle"]["fds"] > 0 and sample["idle"]["rss_bytes"] > 0
    assert not list(out.glob("local-*"))
    with pytest.raises(FileExistsError):
        soak.main(["--out", str(out)])


def test_never_accept_partial_results_even_if_count_is_right():
    class Incomplete:
        def search(self, indexes, body):
            return {"hits": {"total": {"relation": "eq", "value": 42}}, "partial": True}

    with pytest.raises(RuntimeError, match="incomplete"):
        soak._read(Incomplete(), False)


@pytest.mark.parametrize("name,value", [
    ("--readers", "0"), ("--batch-events", "16001"), ("--duration-seconds", "nan"),
    ("--sample-seconds", "inf"), ("--window-samples", "0"), ("--max-fd-growth", "-1"),
])
def test_invalid_traffic_or_thresholds_do_not_start(tmp_path, name, value):
    out = tmp_path / "soak"
    with pytest.raises(SystemExit):
        soak.main(["--out", str(out), name, value])
    assert not out.exists()


def test_default_soak_is_eight_hours_and_can_be_overridden(tmp_path, monkeypatch):
    durations = []
    monkeypatch.setattr(soak, "run", lambda args: durations.append(args.duration_seconds))
    soak.main(["--out", str(tmp_path)])
    soak.main(["--out", str(tmp_path), "--duration-seconds", "3600"])
    assert durations == [8 * 3600, 3600]
