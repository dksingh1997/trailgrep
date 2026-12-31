"""A control run of the cloud validation, checked as its runbook says, can pass.

The runbook (bench/harness/three-vm-validation.md) compares fault rounds with runs that
had no fault, and told the operator to leave the `--failure` arguments out for those. The
checker failed every run without a failure interval, so a clean run on any of the three
clouds ended with a failed verdict, and the two summaries of the runbook, which need a
passed one, could not be made.

A run without a fault is now said to be one (`--control`). Saying nothing is still a
failure: a fault round whose windows were lost must not pass as a clean one.

The commands and the final check are taken out of the runbook and run, so that the
document and the checker cannot drift apart again.
"""

import json
import os
import re
import shlex
import shutil
import subprocess
import sys

import pytest

from bench.harness import cloud_check, three_vm

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
from test_bench_cloud_check import _log, _rows, _save, case  # noqa: E402,F401

ROOT = os.path.dirname(os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
RUNBOOK = os.path.join(ROOT, "bench", "harness", "three-vm-validation.md")
#: The numbers the final check of the runbook asks of the 24 GB source.
EVENTS, RAW_BYTES, GZIP_BYTES = 19392070, 23892234520, 2509185597


def runbook():
    with open(RUNBOOK, encoding="utf-8") as source:
        return source.read()


def blocks(text):
    """The fenced `bash` blocks of a document, in order."""
    return re.findall(r"(?ms)^```bash\n(.*?)^```", text)


def checker_commands(text):
    """Every `cloud_check` command of the runbook, as its words with the line breaks
    joined, in order."""
    found = []
    for block in blocks(text):
        joined = block.replace("\\\n", " ")
        for line in joined.split("\n"):
            if "bench.harness.cloud_check" in line:
                found.append(line.strip())
    return found


def arguments(command, evidence):
    """The arguments of one documented checker command for the evidence folder
    `evidence`, with the shell's own values filled in as the runbook's step does."""
    words = shlex.split(command.replace('"$(cat "$E/complete")"', "COMPLETE"))
    assert words[:3] == ["python3", "-m", "bench.harness.cloud_check"], command
    filled = []
    for word in words[3:]:
        word = word.replace("$E", str(evidence)).replace("$phase", "before")
        word = {"COMPLETE": "100", "$B0": "70", "$B1": "80", "$C0": "105", "$C1": "110"}.get(
            word, word)
        assert "$" not in word, "a value of the shell that this test does not fill in: %s" % word
        filled.append(word)
    return filled


@pytest.fixture
def evidence(tmp_path):
    """The evidence folder of a clean run as step 8 of the runbook leaves it: the oracle,
    the logs of two clients and the audit. Nothing in it says a fault happened."""
    folder = tmp_path / "evidence"
    oracle = folder / "oracle"
    oracle.mkdir(parents=True)
    _save(oracle / "manifest.json",
          dict(fields=list(cloud_check.fleet.FIELDS), files=[["file", 10, 1, "digest"]],
               rows=10, names={"Other": 6, "CreateKeyPair": 4}, denied=3))
    for phase in ("before", "after"):
        _save(folder / ("audit-%s.json" % phase),
              dict(expected=10, events=10, missing=0, extra=0, changed=0, found_by_id=2,
                   segments=1, seconds=1))
    _log(folder / "client1.jsonl", _rows())
    _log(folder / "client2.jsonl", [dict(row, client="second") for row in _rows()])
    return folder


def two_clients(case, tmp_path):
    case["logs"].append(_log(tmp_path / "two", [dict(row, client="second") for row in _rows()]))
    return case


# --------------------------------------------------------------------------- the checker


def test_a_control_run_passes_when_it_is_said_to_be_one(case, tmp_path, capsys):
    two_clients(case, tmp_path)
    out = tmp_path / "verdict.json"
    assert cloud_check.main(["--oracle", str(case["oracle"]), "--logs", *map(str, case["logs"]),
                             "--complete", "100", "--audit", str(case["audit"]),
                             "--control", "--out", str(out)]) == 0
    result = json.loads(capsys.readouterr().out)
    assert result == json.loads(out.read_text())
    assert result["passed"] is True and result["control"] is True
    assert result["hard_failures"] == [] and result["failures"] == []
    assert result["counts"] == dict(ok=38, error=0, wrong=0, partial=0, inexact=0,
                                    unverified=0, stale=0)
    assert [client["convergence_seconds"] for client in result["clients"]] == [1.25, 1.25]


def test_a_run_that_says_neither_still_fails(case, tmp_path, capsys):
    """No window and no word that there was none: the windows may have been lost."""
    two_clients(case, tmp_path)
    assert cloud_check.main(["--oracle", str(case["oracle"]), "--logs", *map(str, case["logs"]),
                             "--complete", "100", "--audit", str(case["audit"])]) == 1
    result = json.loads(capsys.readouterr().out)
    assert result["passed"] is False and result["control"] is False
    assert result["hard_failures"] == ["need at least one observed failure interval"]
    case["failures"] = []
    assert not cloud_check.check(**case)["passed"]
    assert not cloud_check.check(control=False, **case)["passed"]
    assert cloud_check.check(control=True, **case)["passed"]


def test_a_fault_round_is_not_a_control_run(case, tmp_path):
    two_clients(case, tmp_path)
    result = cloud_check.check(**case)
    assert result["passed"] and result["control"] is False and len(result["failures"]) == 2


def test_a_control_run_with_a_failure_window_is_refused(case, tmp_path, capsys):
    two_clients(case, tmp_path)
    out = tmp_path / "verdict.json"
    with pytest.raises(SystemExit) as stopped:
        cloud_check.main(["--oracle", str(case["oracle"]), "--logs", *map(str, case["logs"]),
                          "--complete", "100", "--audit", str(case["audit"]), "--control",
                          "--failure", "70", "80", "--out", str(out)])
    assert stopped.value.code == 2 and not out.exists()
    assert "--control" in capsys.readouterr().err
    result = cloud_check.check(control=True, **case)       # the same, asked of the function
    assert result["passed"] is False
    assert result["hard_failures"] == ["a control run was given a failure interval"]


@pytest.mark.parametrize("damage, reason", [
    ("one client", "need at least two independent client logs"),
    ("wrong answer", "one or more searches failed verification"),
    ("audit", "event audit missing, invalid or inconsistent with the oracle"),
    ("no cycle", "client 1 incomplete exact query cycle or missing repeated page fingerprints"),
    ("late count", "client 1 full count not observed within convergence limit"),
])
def test_a_control_run_is_held_to_everything_but_the_windows(case, tmp_path, damage, reason):
    two_clients(case, tmp_path)
    case["failures"] = []
    assert cloud_check.check(control=True, **case)["passed"]
    rows = _rows()
    if damage == "one client":
        case["logs"].pop()
    elif damage == "wrong answer":
        next(row for row in rows if row["at"] == 90).update(n=1, matched=1)
    elif damage == "audit":
        _save(case["audit"], dict(json.loads(case["audit"].read_text()), missing=1, events=9))
    elif damage == "no cycle":
        rows = rows[:-6]
    else:
        rows = [dict(row, at=row["at"] + 90) if row["at"] > 100 else row for row in rows]
    _log(case["logs"][0], rows)
    result = cloud_check.check(control=True, **case)
    assert result["passed"] is False and reason in result["hard_failures"]


# --------------------------------------------------------------------------- the runbook


def test_the_runbook_gives_a_control_run_a_command_that_the_checker_passes(evidence, capsys):
    commands = checker_commands(runbook())
    control = [command for command in commands if "--control" in command]
    assert len(control) == 1, "the runbook shows one checker command for a run without a fault"
    assert "--failure" not in control[0]
    assert cloud_check.main(arguments(control[0], evidence)) == 0
    result = json.loads(capsys.readouterr().out)
    assert result["passed"] and result["control"] and result["failures"] == []
    assert (evidence / "verdict-before.json").exists()
    # The command of the crash round is the other one, with its two windows.
    crash, = [command for command in commands if "--control" not in command]
    assert crash.count("--failure") == 2
    assert cloud_check.main(arguments(crash, evidence)) == 0
    assert len(json.loads(capsys.readouterr().out)["failures"]) == 2


def test_the_runbook_does_not_tell_a_control_run_to_say_nothing(evidence, capsys):
    """What it said before: leave the `--failure` arguments out. That command fails."""
    crash, = [command for command in checker_commands(runbook()) if "--control" not in command]
    silent = re.sub(r'--failure "\$[BC]0" "\$[BC]1" ?', "", crash)
    assert "--failure" not in silent
    assert cloud_check.main(arguments(silent, evidence)) == 1
    assert "failure interval" in str(json.loads(capsys.readouterr().out)["hard_failures"])
    text = " ".join(runbook().split())
    assert "For a control run omit them" not in text
    assert "`--control`" in text


def final_check(text):
    """The Python of the runbook's final check: the block that writes `summary.json`."""
    found = re.findall(r"(?ms)^python3 - \"\$E\" <<'PY' \| tee \"\$E/summary\.json\"\n(.*?)^PY$",
                       text)
    assert len(found) == 1, "the runbook has one final check"
    return found[0]


def summarize(script, folder, tmp_path):
    path = tmp_path / "final_check.py"
    path.write_text(script, encoding="utf-8")
    return subprocess.run([sys.executable, "-B", str(path), str(folder)], stdout=subprocess.PIPE,
                          stderr=subprocess.PIPE, universal_newlines=True, timeout=120)


@pytest.fixture
def audited(evidence):
    """The rest of what the final check reads, as a run that lost and repeated nothing
    leaves it. The verdicts are made by the checker, in each test."""
    _save(evidence / "source-check.json",
          dict(ok=True, verified_files=200, rows=EVENTS, raw_bytes=RAW_BYTES,
               gzip_bytes=GZIP_BYTES))
    _save(evidence / "status.json",
          dict(done=200, events=EVENTS, failed=0, partial=0, left=0, held=0))
    _save(evidence / "replay.json",
          dict(ok=True, events=0, objects=0, failed=0, rejected=0, bad_records=0, changed=0))
    _save(evidence / "inventory-postcompact.json", dict(total=3 * GZIP_BYTES))
    (evidence / "start").write_text("1000\n")
    (evidence / "complete").write_text("4000\n")
    for stage in ("before", "after"):
        _save(evidence / ("deep-%s.json" % stage),
              dict(ok=True, deep=True, indexes=[dict(events=EVENTS, unresolved=0)]))
    return evidence


def verdicts(folder, *more):
    """Write the two verdicts of a run with the checker itself, as step 8 does."""
    for stage in ("before", "after"):
        # The checker is given the small audit of its oracle; the final check then reads
        # the audit of the whole source under the same name, as on a lab.
        small = folder / ("small-audit-%s.json" % stage)
        _save(small, dict(expected=10, events=10, missing=0, extra=0, changed=0, found_by_id=2,
                          segments=1, seconds=1))
        assert cloud_check.main(
            ["--oracle", str(folder / "oracle"), "--logs", str(folder / "client1.jsonl"),
             str(folder / "client2.jsonl"), "--complete", "100", "--audit", str(small),
             "--out", str(folder / ("verdict-%s.json" % stage)), *more]) == 0
        _save(folder / ("audit-%s.json" % stage),
              dict(expected=EVENTS, events=EVENTS, missing=0, extra=0, changed=0))


def test_the_final_check_of_the_runbook_passes_a_control_run_with_no_windows(
        audited, tmp_path, capsys):
    script = final_check(runbook())
    assert script.count("windows = 2") == 1, "the one number a round changes"
    control = script.replace("windows = 2", "windows = 0")
    verdicts(audited, "--control")
    done = summarize(control, audited, tmp_path)
    assert done.returncode == 0, done.stderr
    summary = json.loads(done.stdout)
    assert summary["passed"] is True and summary["events"] == EVENTS
    assert summary["search"]["ok"] == 38
    # Told that it is a crash round, the same evidence is refused: it has no window.
    refused = summarize(script, audited, tmp_path)
    assert refused.returncode != 0 and "Client checks failed" in refused.stderr


def test_the_final_check_of_the_runbook_passes_a_crash_round_with_its_two_windows(
        audited, tmp_path, capsys):
    script = final_check(runbook())
    verdicts(audited, "--failure", "70", "80", "--failure", "105", "110")
    done = summarize(script, audited, tmp_path)
    assert done.returncode == 0, done.stderr
    assert json.loads(done.stdout)["passed"] is True
    # And it is no control run: with no window expected, it is refused.
    refused = summarize(script.replace("windows = 2", "windows = 0"), audited, tmp_path)
    assert refused.returncode != 0 and "Client checks failed" in refused.stderr
    # One window where two are expected is refused as before.
    verdicts(audited, "--failure", "70", "80")
    assert summarize(script, audited, tmp_path).returncode != 0
    assert summarize(script.replace("windows = 2", "windows = 1"), audited, tmp_path).returncode == 0


# ------------------------------------------------- the proof that a control round was clean


def control_blocks():
    text = runbook()
    section = text[text.index("### Run a control round without a fault"):
                   text.index("### Run one additional fault per fresh deployment")]
    found = blocks(section)
    assert len(found) == 2, "the states before, then the states after with the verdicts"
    return found


def inspect_lines(monkeypatch, tmp_path, vm, restarts=0, status="running", started="T1"):
    """What `three_vm inspect` prints on one machine, in the driver's own format."""
    formats = []

    def docker(*args, capture=False):
        if capture:
            return "tg-round1234-" + vm
        formats.append((args[2], args[3]))

    monkeypatch.setattr(three_vm, "docker", docker)
    (tmp_path / "lab.json").write_text(json.dumps(dict(
        vm=vm, hosts=dict(a="10.0.0.1", b="10.0.0.2", c="10.0.0.3"), run="tg-round1234",
        image="trailgrep-lab:abcd123", store="az://labtest")))
    three_vm.Lab(tmp_path).run("inspect")
    assert len(formats) == 3
    lines = []
    for template, name in formats:
        line = template.replace("{{.Name}}", "/" + name).replace("{{.State.Status}}", status)
        line = line.replace("{{.RestartCount}}", str(restarts)).replace(
            "{{.State.StartedAt}}", started)
        assert "{{" not in line, "a field of the driver that the runbook's proof does not know"
        lines.append(line)
    return "\n".join(lines) + "\n"


@pytest.mark.skipif(not shutil.which("bash"), reason="the runbook's steps are bash")
def test_the_proof_of_a_clean_control_round_sees_a_restart(tmp_path, monkeypatch):
    """The two blocks of the control round, run with the driver's own output: the same
    states pass, a container that was stopped as planned passes, and one that restarted,
    or started again, does not."""
    before, after = control_blocks()
    proof = after[:after.index("for phase in")]
    assert "cmp " in proof and "cloud_check" not in proof
    evidence, states = tmp_path / "evidence", tmp_path / "states"
    evidence.mkdir()
    states.mkdir()

    def write(**changed):
        for vm in "abc":
            (states / vm).write_text(inspect_lines(monkeypatch, tmp_path, vm, **changed.get(vm, {})))

    # The second block calls what the first one defined, in the same session on A.
    define = before.split("\n")[0]
    assert define.startswith("states() {") and "states() {" not in after

    def run(block):
        script = tmp_path / "step.sh"
        script.write_text('set -eu\nE="$1"\nS="$2"\nlab() { cat "$S/a"; }\n'
                          'remote() { cat "$S/$1"; }\n'
                          + ("" if block is before else define + "\n") + block)
        return subprocess.run(["bash", str(script), str(evidence), str(states)],
                              stdout=subprocess.PIPE, stderr=subprocess.PIPE,
                              universal_newlines=True, timeout=60)

    write()
    done = run(before)
    assert done.returncode == 0, done.stderr
    kept = (evidence / "control.before").read_text().splitlines()
    assert len(kept) == 9 and all(line.endswith("restarts=0 started=T1") for line in kept)
    assert run(proof).returncode == 0                       # nothing changed
    write(b=dict(status="exited"), c=dict(status="exited"))
    assert run(proof).returncode == 0                       # stopped as step 8 stops them
    write(b=dict(restarts=1, started="T2"))
    assert run(proof).returncode != 0                       # restarted by Docker
    write(c=dict(started="T2"))
    assert run(proof).returncode != 0                       # started again by hand
    # A machine that could not be asked is no proof either.
    write()
    (states / "c").write_text("")
    assert run(before).returncode != 0
