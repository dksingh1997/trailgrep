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
