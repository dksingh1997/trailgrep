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
    ("--max-rss-growth-mib", "100000"), ("--sample-seconds", "4800"),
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


@pytest.mark.parametrize("series", [
    [40] * 10 + [103] * 450, [40 + 0.13 * i for i in range(480)],
    [40] * 3 + [100] * 3 + [40] * 100 + [160] * 300, [40, 200] + [400] * 460,
])
def test_sustained_rss_growth_and_inflated_initial_windows(series):
    trend = soak.Trend(3, 3, {"rss_bytes": 64 << 20})
    for mib in series:
        trend.observe({"rss_bytes": int(mib * (1 << 20))})
    assert trend.violations() == ["rss_bytes"]


def test_partial_soak_cannot_pass_by_taking_more_samples():
    trend = soak.Trend(3, 3, {"rss_bytes": 64 << 20})
    for _ in range(480):
        trend.observe({"rss_bytes": 500})
    for requested, elapsed in [(6, 6), (6, 28800), (28800, 28799), (36000, 28800)]:
        assert soak._status(trend, elapsed, requested) == "insufficient_duration"
    assert soak._status(trend, 28800, 28800) == "passed"


def test_saved_soak_needs_completed_continuous_evidence(tmp_path):
    args = dict(duration_seconds=28800, warmup_samples=3, window_samples=3, batch_events=128,
                max_rss_growth_mib=64, max_fd_growth=4, max_thread_growth=2,
                max_disk_growth_mib=4, max_file_growth=4)
    limits = soak._limits(soak.argparse.Namespace(**args))
    trend = soak.Trend(3, 3, limits)
    rows = []
    for i in range(1, 481):
        idle = dict(rss_bytes=100000, fds=4, threads=5, disk_bytes=0, files=0)
        rows.append(dict(sample=i, elapsed_seconds=i * 60, cycle_seconds=60,
                         traffic=dict(batches=2, searches=2, events=256),
                         idle=idle, growth=trend.observe(idle)))
    report = dict(status="passed", limits=limits, config=args, elapsed_seconds=28801,
                  samples=480, totals=dict(batches=960, searches=960, events=256 * 480),
                  worst_growth=trend.worst, last_sample=rows[-1], violations=[])
    path = tmp_path / "report.json"
    path.write_text(json.dumps(report))
    log = tmp_path / "samples.jsonl"
    log.write_text("".join(json.dumps(row) + "\n" for row in rows))
    report.update(samples_sha256=soak.evidence.checksum(log), started_unix=1000, finished_unix=29801)
    path.write_text(json.dumps(report))
    assert soak.main(["--out", str(tmp_path), "--verify"]) == 0
    for changes in ({"samples_sha256": "0" * 64}, {"finished_unix": 1006},
                    {"limits": dict(limits, rss_bytes=100000 << 20),
                     "config": dict(args, max_rss_growth_mib=100000)}):
        path.write_text(json.dumps(dict(report, **changes)))
        assert not soak.verify(tmp_path)
    # Resealing a thin or stretched stream cannot make its sampling cadence valid.
    for spacing, cycle in ((4800, 4800), (60, .1)):
        count = 28800 // spacing
        changed = [dict(r, elapsed_seconds=r["sample"] * spacing, cycle_seconds=cycle)
                   for r in rows[:count]]
        log.write_text("".join(json.dumps(r) + "\n" for r in changed))
        path.write_text(json.dumps(dict(report, last_sample=changed[-1], samples=count,
            totals=dict(batches=2 * count, searches=2 * count, events=256 * count),
            samples_sha256=soak.evidence.checksum(log))))
        assert not soak.verify(tmp_path)
    log.write_text("".join(json.dumps(row) + "\n" for row in rows))
    for change in [dict(status="failed", error_type="KeyboardInterrupt"), dict(samples=479),
                   dict(elapsed_seconds=28799), dict(totals={})]:
        path.write_text(json.dumps(dict(report, **change)))
        assert not soak.verify(tmp_path)
    path.write_text(json.dumps(report))
    log.write_text("".join(json.dumps(row) + "\n" for row in rows[1:]))
    assert not soak.verify(tmp_path)
