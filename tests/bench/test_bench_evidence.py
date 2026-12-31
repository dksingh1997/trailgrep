"""Exercise the actual audit and the failure paths of local probes."""

import argparse
import errno
import io
import json
import os
import shutil
import subprocess
from types import SimpleNamespace

import pytest

from bench.harness import disk_pressure, fleet_drills, node_probe, restore_drill, timed_metrics

needs_git = pytest.mark.skipif(shutil.which("git") is None, reason="git is not installed")


def test_audit_reads_actual_chunk_fields_and_fails_for_changed_source(tmp_path, capsys):
    src, oracle, index = (tmp_path / name for name in ("raw", "oracle", "index"))
    (src / "copy-00").mkdir(parents=True)
    restore_drill.source(src / "copy-00", "a", 0, 31)
    fleet_drills.prepare(SimpleNamespace(raw=str(src), oracle=str(oracle), jobs=1))
    restore_drill.ingest(src, index)
    args = SimpleNamespace(oracle=str(oracle), data=str(index), index=restore_drill.INDEX)
    assert fleet_drills.audit(args) == 0
    report = json.loads(capsys.readouterr().out.splitlines()[-1])
    assert report["events"] == report["expected"] == 31
    digest = next(oracle.rglob("*.sha256"))
    digest.write_bytes(bytes(32) + digest.read_bytes()[32:])
    assert fleet_drills.audit(args) == 1
    assert json.loads(capsys.readouterr().out)["changed"] == 1


def test_probe_parses_only_known_series_and_never_exposes_the_bearer(monkeypatch):
    monkeypatch.setenv("TRAILGREP_METRICS_TOKEN", "sentinel")
    def open_metrics(call, timeout):
        assert call.get_header("Authorization") == "Bearer sentinel"
        return io.BytesIO(b'trailgrep_node_ready{role="reader"} 1\n'
                          b'trailgrep_node_open_fds 14\ntrailgrep_unknown 123\n')
    monkeypatch.setattr(node_probe.urllib.request, "build_opener",
                        lambda *a: SimpleNamespace(open=open_metrics))
    assert node_probe.probe("localhost:1") == dict(ready=True, up=True, node_open_fds=14)
    monkeypatch.delenv("TRAILGREP_METRICS_TOKEN")
    failed = node_probe.probe("localhost:1")
    assert not failed["ready"] and not failed["up"] and "sentinel" not in str(failed)


def test_disk_drill_stops_before_filling_non_isolated_paths(monkeypatch, tmp_path):
    monkeypatch.setattr(disk_pressure, "ROOT", tmp_path)
    with pytest.raises(RuntimeError, match="dedicated"):
        disk_pressure.run()
    assert not list(tmp_path.iterdir())


@pytest.mark.parametrize("code", [errno.ENOSPC, errno.EIO])
def test_enospc_is_measured_at_the_writer_and_recognizes_wrapped_errors(tmp_path, monkeypatch, code):
    pad, failures = tmp_path / "pad", []
    monkeypatch.setattr(disk_pressure, "_fill", lambda stream: None)

    def ingest():
        assert pad.exists()
        try:
            raise OSError(code, "I/O")
        except OSError as exc:
            raise RuntimeError("wrapped") from exc

    with pytest.raises(RuntimeError, match="wrapped"):
        disk_pressure._full_disk_ingest(ingest, pad, failures)()
    assert failures == ([code] if code == errno.ENOSPC else [])
    assert not pad.exists()


def test_timed_log_replay_rejects_dropped_calls_and_unverified_queries(tmp_path):
    path = tmp_path / "writer.err"
    path.write_text('WRITE TIDY 2.2\n{"t": 1, "seconds": 2}\n')
    assert timed_metrics._writes(path) == [dict(t=1, seconds=2)]
    path.write_text('WRITE {"t": 1, "seconds": 2}\ntruncated WRITE')
    with pytest.raises(ValueError):
        timed_metrics._writes(path)
    sample = dict(t=1, at=3, seconds=2, query="count", exact=True, partial=False)
    assert timed_metrics._perf([sample])["p95_ms"] == 2000
    for key in ("exact", "partial"):
        with pytest.raises(ValueError):
            timed_metrics._perf([dict(sample, **{key: None})])


def test_timed_evidence_never_overwrites_existing_output(tmp_path, monkeypatch):
    path = tmp_path / "metrics.json"
    path.write_text("original")
    monkeypatch.setattr(timed_metrics, "analyze", lambda *args: {})
    with pytest.raises(SystemExit):
        timed_metrics.main(["--run", str(tmp_path), "--oracle", str(path), "--out", str(path)])
    assert path.read_text() == "original"


@pytest.mark.parametrize("observed", [False, True])
def test_disk_drill_requires_an_observed_writer_enospc(tmp_path, monkeypatch, capsys, observed):
    """Simulate counters only. Never consume host disk to test the decision."""
    import sys
    import types

    fixture = types.ModuleType("test_ingest_support")
    fixture.cloudtrail_file = lambda events: b""
    fixture.sample_event = lambda number: {}
    monkeypatch.setitem(sys.modules, fixture.__name__, fixture)
    monkeypatch.setattr(sys, "path", sys.path.copy())
    monkeypatch.setenv(disk_pressure.MIN_FREE, "0")
    monkeypatch.setattr(disk_pressure, "ROOT", tmp_path)
    monkeypatch.setattr(disk_pressure, "isolated", lambda: True)
    monkeypatch.setattr(disk_pressure, "_fill", lambda stream: None)
    monkeypatch.setattr(disk_pressure, "shutil", SimpleNamespace(
        disk_usage=lambda path: SimpleNamespace(free=1)))
    answers = iter([dict(ok=ok, events=n) for ok, n in (
        (True, 100), (False, 0), (False, 0), (True, 100), (True, 0))])
    monkeypatch.setattr(disk_pressure, "Claimer",
                        lambda *a, **kw: SimpleNamespace(run=lambda: next(answers)))
    states = iter([dict(events=100, held=0), dict(events=200, held=0, left=0, failed=0)])
    monkeypatch.setattr(disk_pressure, "job_status", lambda settings: next(states))
    monkeypatch.setattr(disk_pressure, "open_engine", lambda *a, **kw: SimpleNamespace(
        ingest=None, close=lambda: None, verify_index=lambda *a, **kw: dict(events=200, unresolved=[])))

    def inject(ingest, pad, failures):
        if observed:
            failures.append(errno.ENOSPC)

    monkeypatch.setattr(disk_pressure, "_full_disk_ingest", inject)
    if observed:
        disk_pressure.run()
        assert json.loads(capsys.readouterr().out)["enospc"] is True
    else:
        with pytest.raises(RuntimeError, match="did not encounter ENOSPC"):
            disk_pressure.run()


def test_timed_capture_rejects_changed_oracle_logs_or_revision(tmp_path, monkeypatch):
    from bench.harness import evidence
    source = {"events": 12}
    oracle = tmp_path / "oracle"
    oracle.write_text(json.dumps(source))
    root = tmp_path / "recording"
    monkeypatch.setattr(evidence, "checkout", lambda path: "d" * 40)

    def controller(command, cwd, check, env):
        assert cwd == tmp_path and check and env["TRAILGREP_CAPTURE_DIR"] == str(root)
        (root / "logs").mkdir()
        (root / "logs/read.out").write_text("original")

    monkeypatch.setattr(timed_metrics.subprocess, "run", controller)
    timed_metrics.record(root, oracle, tmp_path, ["record"])
    events = timed_metrics._rows(root / "events.jsonl")
    assert timed_metrics._capture(root, source, events)[0] == "d" * 40
    for altered in ([], events * 2, [dict(events[0], commit="b" * 40)]):
        with pytest.raises(ValueError):
            timed_metrics._capture(root, source, altered)
    with pytest.raises(ValueError):
        timed_metrics._capture(root, dict(source, events=11), events)
    (root / "logs/read.out").write_text("changed")
    with pytest.raises(ValueError):
        timed_metrics._capture(root, source, events)


def test_git_comparison_range_uses_the_merge_base(monkeypatch):
    from bench.harness import regression
    def fake_git(cmd, **kwargs):
        return {("rev-parse", "HEAD"): "b" * 40,
                ("rev-parse", "--verify", "--end-of-options", "origin/main^{commit}"): "c" * 40,
                ("merge-base", "b" * 40, "c" * 40): "a" * 40}[tuple(cmd[1:])]
    monkeypatch.setattr(regression.subprocess, "check_output", fake_git)
    assert regression._revisions("origin/main") == dict(base="a" * 40, candidate="b" * 40, drills="b" * 40)


def test_a_branch_that_is_its_own_merge_base_has_no_comparison_range(monkeypatch):
    from bench.harness import regression

    def fake_git(cmd, **kwargs):
        return {("rev-parse", "HEAD"): "b" * 40,
                ("rev-parse", "--verify", "--end-of-options", "origin/main^{commit}"): "b" * 40,
                ("merge-base", "b" * 40, "b" * 40): "b" * 40}[tuple(cmd[1:])]

    monkeypatch.setattr(regression.subprocess, "check_output", fake_git)
    with pytest.raises(regression.EvidenceError, match="need distinct candidate and merge base"):
        regression._revisions("origin/main")


# --------------------------------------------------------------------------- the measured tree


def git(repo, *words):
    """Git in a checkout of a test, with nothing of the machine's own settings."""
    env = dict(os.environ, GIT_AUTHOR_NAME="lab", GIT_AUTHOR_EMAIL="lab@example.invalid",
               GIT_COMMITTER_NAME="lab", GIT_COMMITTER_EMAIL="lab@example.invalid",
               GIT_CONFIG_GLOBAL=os.devnull, GIT_CONFIG_NOSYSTEM="1")
    for name in ("GIT_DIR", "GIT_WORK_TREE", "GIT_INDEX_FILE"):
        env.pop(name, None)
    done = subprocess.run(["git", "-c", "commit.gpgsign=false", "-c", "core.hooksPath=" + os.devnull,
                           *words], cwd=repo, env=env, check=True, stdout=subprocess.PIPE,
                          stderr=subprocess.PIPE, text=True)
    return done.stdout.strip()


@pytest.fixture
def checkout(tmp_path):
    """A checkout with one commit: a file of the product, and what Git is told to leave."""
    repo = tmp_path / "checkout"
    (repo / "src" / "trailgrep").mkdir(parents=True)
    (repo / "src" / "trailgrep" / "engine.py").write_text("1\n")
    (repo / ".gitignore").write_text("bench/out/\n__pycache__/\n")
    git(repo, "init", "-q")
    git(repo, "add", "--", "src/trailgrep/engine.py", ".gitignore")
    git(repo, "commit", "-q", "-m", "what is measured")
    return repo, git(repo, "rev-parse", "HEAD")


@needs_git
def test_a_measured_tree_is_a_checkout_in_which_nothing_was_changed(checkout):
    from bench.harness import evidence

    repo, head = checkout
    engine = repo / "src" / "trailgrep" / "engine.py"
    assert evidence.checkout(repo) == head and evidence.checkout(str(repo)) == head
    assert evidence.revision(head)
    # What Git is told to leave alone is not a change: the runs of a round are there.
    (repo / "bench" / "out" / "run-1").mkdir(parents=True)
    (repo / "bench" / "out" / "run-1" / "report.json").write_text("{}")
    (repo / "src" / "trailgrep" / "__pycache__").mkdir()
    (repo / "src" / "trailgrep" / "__pycache__" / "engine.pyc").write_bytes(b"compiled")
    assert evidence.checkout(repo) == head

    def changed():
        with pytest.raises(ValueError, match="local changes"):
            evidence.checkout(repo)

    engine.write_text("2\n")                           # a file of the product, edited
    changed()
    git(repo, "add", "--", "src/trailgrep/engine.py")   # and made ready for a commit
    changed()
    git(repo, "reset", "-q", "--hard", head)
    assert evidence.checkout(repo) == head
    (repo / "src" / "trailgrep" / "fix.py").write_text("new\n")   # a file Git does not know
    changed()
    (repo / "src" / "trailgrep" / "fix.py").unlink()
    (repo / "notes").mkdir()
    (repo / "notes" / "todo.txt").write_text("new\n")             # in a folder of its own
    changed()
    shutil.rmtree(repo / "notes")
    engine.unlink()                                      # a file that is gone
    changed()
    git(repo, "checkout", "-q", "--", "src/trailgrep/engine.py")
    if git(repo, "config", "--get", "core.filemode") == "true":
        engine.chmod(0o755)                              # the same bytes, and they may be run
        changed()
        engine.chmod(0o644)
    assert evidence.checkout(repo) == head
    # The commit that is measured is the one that is checked out, also after another.
    engine.write_text("3\n")
    git(repo, "add", "--", "src/trailgrep/engine.py")
    git(repo, "commit", "-q", "-m", "the next one")
    assert evidence.checkout(repo) == git(repo, "rev-parse", "HEAD") != head


@needs_git
def test_a_measured_tree_is_the_whole_checkout_and_not_a_folder_in_it(checkout, tmp_path):
    from bench.harness import evidence

    repo, head = checkout
    for inside in (repo / "src", repo / "src" / "trailgrep"):
        with pytest.raises(ValueError, match="worktree root"):
            evidence.checkout(inside)
    # A folder that is no checkout at all, and one that is not there.
    apart = tmp_path / "apart"
    apart.mkdir()
    for nowhere in (apart, tmp_path / "missing"):
        with pytest.raises((ValueError, OSError, subprocess.CalledProcessError)):
            evidence.checkout(nowhere)
    # Reached by another name, it is the same checkout.
    link = tmp_path / "link"
    link.symlink_to(repo, target_is_directory=True)
    assert evidence.checkout(link) == head
    # A second worktree of the same history is a root of its own, with its own commit.
    git(repo, "worktree", "add", "-q", "--detach", str(tmp_path / "second"), head)
    assert evidence.checkout(tmp_path / "second") == head
    (tmp_path / "second" / "src" / "trailgrep" / "engine.py").write_text("changed\n")
    with pytest.raises(ValueError, match="local changes"):
        evidence.checkout(tmp_path / "second")
    assert evidence.checkout(repo) == head


@needs_git
def test_a_fleet_does_not_start_on_a_tree_that_was_changed(checkout, tmp_path, monkeypatch):
    repo, head = checkout
    oracle = tmp_path / "oracle"
    oracle.mkdir()
    (oracle / "manifest.json").write_text("{}")
    image_id = "sha256:" + "d" * 64
    fleet = fleet_drills.Fleet(argparse.Namespace(
        out=str(tmp_path / "run"), tag=None, tree=str(repo), raw=str(tmp_path / "raw"),
        oracle=str(oracle), seed=1, code="tree", library=None, image="trailgrep:local",
        readers=3, revision=None))
    monkeypatch.setattr(fleet, "docker", lambda *args: json.dumps({"Id": image_id}))
    assert fleet_drills._runtime(fleet) == dict(commit=head, image_id=image_id,
                                                library_sha256=None)
    fleet.args.revision, fleet.args.image = head, "trailgrep:local"
    assert fleet_drills._runtime(fleet)["commit"] == head
    (repo / "src" / "trailgrep" / "engine.py").write_text("a fix that is in no commit\n")
    fleet.args.image = "trailgrep:local"
    for tree in (str(repo), str(repo / "src"), str(tmp_path / "missing")):
        fleet.tree = tree
        with pytest.raises(fleet_drills.DrillError, match="cannot resolve a clean measured tree"):
            fleet_drills._runtime(fleet)
        assert fleet.args.image == "trailgrep:local"


def test_a_report_is_the_report_it_was_sealed_as():
    from bench.harness import evidence

    inputs = {"oracle": "0" * 64, "files": {"plan.json": "1" * 64}}
    report = evidence.seal({"passed": True, "commit": "a" * 40, "summary": {"events": 100},
                            "hard_failures": []}, inputs)
    assert report["capture_sha256"] == evidence.digest(inputs)
    assert evidence.verified(report) and evidence.verified(json.loads(json.dumps(report)))
    # The order of its fields is not what is sealed.
    assert evidence.verified(dict(sorted(report.items(), reverse=True)))
    for change in (dict(passed=False), dict(summary={"events": 99}), dict(commit="b" * 40),
                   dict(hard_failures=["was hidden"]), dict(note="added by hand"),
                   dict(capture_sha256="2" * 64), dict(report_sha256="3" * 64),
                   dict(report_sha256=None), dict(report_sha256=""), dict(report_sha256=True)):
        assert not evidence.verified(dict(report, **change)), change
    for key in report:
        assert not evidence.verified({k: v for k, v in report.items() if k != key}), key
    # A report that names no capture it was made from is not one, whatever its seal.
    for capture in (None, "", "capture", "4" * 63, "4" * 65, "G" * 64, 7):
        body = dict(report, capture_sha256=capture)
        body.pop("report_sha256")
        body["report_sha256"] = evidence.digest(body)
        assert not evidence.verified(body), capture
    # Sealed again after a change it is a report again: the seal is a checksum, and says
    # that nothing changed since, not who made it.
    again = {k: v for k, v in dict(report, passed=False).items() if k != "report_sha256"}
    again["report_sha256"] = evidence.digest(again)
    assert evidence.verified(again)
