"""No Docker calls. Exercise the same policy and command selection as the controller."""

import importlib.util
import json
from pathlib import Path

import pytest

_path = Path(__file__).resolve().parents[2] / "deploy/docker/autoscale.py"
_spec = importlib.util.spec_from_file_location("autoscale", _path)
scale = importlib.util.module_from_spec(_spec)
_spec.loader.exec_module(scale)


def test_load_hysteresis_membership_memory_and_cooldown():
    policy = scale.Policy(2, 4, 2, 120)
    hot = [(170, 15)] * 2
    assert [policy.target(("a", "b"), hot, i) for i in range(2)] == [2, 2]
    assert policy.target(("a", "b"), [(190, 85), (160, 30)], 3) == 2
    assert policy.target(("a", "b"), hot, 4) == 2
    assert [policy.target(("a", "c"), hot, i) for i in range(5, 8)] == [2, 2, 3]
    policy.reset(130)
    assert all(policy.target(("a", "b", "c"), [(0, 1)] * 3, i) == 3 for i in range(8, 130))
    quiet = [(0, 1)] * 3
    assert [policy.target(("a", "b", "c"), quiet, i) for i in range(130, 136)] == [3] * 5 + [2]
    assert policy.target(("a", "b", "c"), [(45, 5), *quiet[:2]], 136) == 3


def test_bounds_and_incomplete_metrics():
    policy = scale.Policy(2, 3, 1, 0)
    assert all(policy.target(("a", "b"), [(0, 5)] * 2, i) == 2 for i in range(8))
    assert all(policy.target(("a", "b", "c"), [(99, 5)] * 3, i) == 3 for i in range(8))
    with pytest.raises(ValueError):
        policy.target(("a",), [], 0)
    with pytest.raises(ValueError):
        scale.Fleet("lab", "trailgrep")
    for value in ("--", "NaN%", "inf%", "-3%"):
        with pytest.raises(ValueError):
            scale.percent(value)


@pytest.mark.parametrize("service", ["ingest", "search"])
def test_observe_by_default_and_recheck_before_change(monkeypatch, service):
    calls = []
    ids = ["abc"]

    def docker(*words):
        calls.append(words)
        if words[0] == "inspect":
            return "running"
        if words[0] == "stats":
            return json.dumps(dict(ID="abc", CPUPerc="100%", MemPerc="1%"))
        if "ps" in words:
            return ids[0]
        return ""

    monkeypatch.setattr(scale, "docker", docker)
    args = [service, "--once", "--max", "3", "--cpus-per-node", "1"]
    assert scale.main(args) == 0
    assert not any("up" in call for call in calls)
    assert scale.main(args + ["--apply"]) == 0
    assert calls[-1][-3:] == ("--scale", service + "=2", service)
    assert all(flag in calls[-1] for flag in ("--no-recreate", "--no-deps", "--no-build", "never"))
    ids[0] = "def"
    with pytest.raises(ValueError, match="changed"):
        scale.Fleet("lab", service).resize(("abc",), 2)
    assert scale.main(args + ["--apply"]) == 1
    assert len([call for call in calls if "up" in call]) == 1


def test_the_thresholds_are_options_with_the_numbers_the_page_names():
    policy = scale.Policy(1, 4, 1, 0)
    assert (policy.up_cpu, policy.down_cpu, policy.memory_pause, policy.up_samples,
            policy.down_samples) == (75, 20, 85, 3, 6)
    readme = (_path.parent / "README.md").read_text(encoding="utf-8")
    for words in ("every 15 seconds", "Three samples averaging at least\n75%",
                  "Six consecutive samples with every node at or below 20%",
                  "waits 120 seconds", "At 85% reported memory use",
                  "`--up-cpu`", "`--down-cpu`", "`--memory-pause`", "`--up-samples`",
                  "`--down-samples`", "`--interval`", "`--cooldown`"):
        assert words in readme, words
    # One hot sample is enough when it is asked for, and a lower mark makes it hot.
    quick = scale.Policy(1, 4, 1, 0, up_cpu=50, down_cpu=5, up_samples=1, down_samples=2)
    assert quick.target(("a",), [(60, 10)], 0) == 2
    assert scale.Policy(1, 4, 1, 0).target(("a",), [(60, 10)], 0) == 1
    assert [quick.target(("a", "b"), [(4, 10)] * 2, at) for at in (1, 2)] == [2, 1]
    assert quick.target(("a", "b"), [(6, 10), (4, 10)], 3) == 2
    # Memory at the mark stops both directions.
    careful = scale.Policy(1, 4, 1, 0, memory_pause=50, up_samples=1, down_samples=1)
    assert careful.target(("a", "b"), [(99, 50), (99, 10)], 0) == 2
    assert careful.target(("a", "b"), [(0, 50), (0, 10)], 1) == 2
    assert careful.target(("a", "b"), [(99, 49), (99, 10)], 2) == 3


@pytest.mark.parametrize("changes", [{"up_cpu": 20, "down_cpu": 20}, {"down_cpu": -1},
                                     {"up_cpu": float("nan")}, {"memory_pause": 0},
                                     {"memory_pause": 101}, {"up_samples": 0},
                                     {"down_samples": 0}])
def test_thresholds_that_make_no_sense_are_refused(changes):
    with pytest.raises(ValueError):
        scale.Policy(1, 4, 1, 0, **changes)


def test_the_command_passes_its_thresholds_on(monkeypatch, capsys):
    def docker(*words):
        if words[0] == "inspect":
            return "running"
        if words[0] == "stats":
            return json.dumps(dict(ID="abc", CPUPerc="30%", MemPerc="1%"))
        return "abc" if "ps" in words else ""

    monkeypatch.setattr(scale, "docker", docker)
    args = ["search", "--once", "--max", "3", "--cpus-per-node", "1", "--min", "1"]
    assert scale.main(args) == 0
    assert json.loads(capsys.readouterr().out)["target"] == 1
    assert scale.main(args + ["--up-cpu", "25", "--up-samples", "1"]) == 0
    assert json.loads(capsys.readouterr().out)["target"] == 2
    with pytest.raises(SystemExit):
        scale.main(args + ["--up-cpu", "10", "--down-cpu", "20"])
