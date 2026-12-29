import json
from pathlib import Path

import pytest

from bench.harness import three_vm


@pytest.fixture
def lab(tmp_path, monkeypatch):
    calls = []
    conf = dict(vm="a", hosts=dict(a="10.0.0.1", b="10.0.0.2", c="10.0.0.3"),
                run="tg-round1234", image="trailgrep-lab:abcd123", store="az://labtest")

    def docker(*args, capture=False):
        calls.append(list(map(str, args)))
        if capture:
            if args[0] == "exec":
                return "23"
            if "RestartCount" in args[-2]:
                return "id true 1 new" if any(c[0] == "exec" for c in calls) else "id true 0 old"
            return "tg-round1234-" + conf["vm"]

    monkeypatch.setattr(three_vm, "docker", docker)

    def make(**changes):
        conf.update(changes)
        (tmp_path / 'lab.json').write_text(json.dumps(conf))
        return three_vm.Lab(tmp_path)

    return make, calls


@pytest.mark.parametrize('store', ['gs://test', 's3://test', 'az://test'])
def test_complete_flow(lab, store):
    make, calls = lab
    instance = make(store=store)
    for step in ('probe', 'prepare', 'stage', 'verify', 'start', 'status', 'clients',
                 'stop-writers', 'stop-clients', 'stop-reader', 'replay', 'deep',
                 'audit', 'compact', 'remove'):
        instance.run(step)
    commands = [' '.join(row) for row in calls]
    assert sum('--restart=unless-stopped' in row for row in commands) == 5
    assert sum('--watch --interval 10' in row for row in commands) == 2
    assert sum(' --lease-seconds 30' in row for row in commands) == 3
    assert sum(' --workers 8' in row for row in commands) == 1
    assert sum(row.startswith('rm -v') for row in commands) == 5
    for row in commands:
        if row.startswith('run '):
            assert 'TRAILGREP_CLUSTER_REQUIRE_TLS=1' in row
            assert store + '/tg-round1234/index' in row
            assert ' --pull=never ' in row
            assert '0.0.0.0:8292:8292' not in row
        if 'node ingest' in row:
            assert 'signing.env' not in row
        if 'fleet_drills client' in row:
            assert '--nodes https://10.0.0.1:8291,https://10.0.0.2:8291,https://10.0.0.3:8291' in row
        if "metrics.env" in row:
            assert 'node.key' in row


def test_refuses_wrong_targets_before_signalling(lab, monkeypatch):
    make, calls = lab
    with pytest.raises(ValueError):
        make().run("crash")
    assert not calls
    instance = make(vm="b")
    for step in ('stage', 'audit', 'clients', 'stop-clients'):
        with pytest.raises(ValueError):
            instance.run(step)
    assert not calls
    instance.run("crash")
    assert [row[0] for row in calls] == ["inspect"] * 6 + ["exec"] * 3 + ["inspect"] * 3
    assert all("SIGKILL" in row[-1] for row in calls[6:9])
    compile(three_vm.KILL, "<child-check>", "exec")
    monkeypatch.setattr(three_vm, 'docker', lambda *a, **kw: 'another-run')
    for step in ('remove', 'crash', 'stop-reader'):
        with pytest.raises(ValueError, match="another run"):
            instance.run(step)


@pytest.mark.parametrize('conf', [
    {'vm': 'd'}, {'run': '../wrong'}, {'store': 'az://c?secret'}, {'image': 'latest'},
    {'hosts': dict(a='8.8.8.8', b='10.1.0.2', c='10.1.0.3')},
    {'hosts': dict(a='10.1.0.2', b='10.1.0.2', c='10.1.0.3')},
])
def test_invalid_lab_config_does_not_start_anything(lab, conf):
    make, calls = lab
    with pytest.raises(ValueError):
        make(**conf)
    assert not calls


def test_client_logs_are_never_reused(lab):
    make, calls = lab
    instance = make()
    instance.out.mkdir()
    Path(instance.out, 'client1.jsonl').touch()
    with pytest.raises(ValueError, match="evidence"):
        instance.run('clients')
    assert not calls

@pytest.mark.parametrize("failure", ["missing signal", "no restart", "replaced", "loop"])
def test_crash_cannot_pass_on_an_unverified_fault(lab, monkeypatch, failure):
    make, _ = lab
    instance = make(vm="c")
    sent = []

    def docker(*args, **kwargs):
        if args[0] == "exec":
            sent.append(True)
            return "" if failure == "missing signal" else "23"
        if "RestartCount" not in args[-2]:
            return instance.prefix
        if not sent:
            return "id true 1 old"
        return {"no restart": "id true 1 old", "replaced": "other true 2 next",
                "loop": "id true 3 next"}[failure]

    monkeypatch.setattr(three_vm, "docker", docker)
    ticks = iter([0, 91])
    monkeypatch.setattr(three_vm.time, "monotonic", lambda: next(ticks))
    with pytest.raises(ValueError):
        instance.crash()
