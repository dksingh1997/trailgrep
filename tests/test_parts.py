"""`--part I/N` of tests/conftest.py, and the unit test jobs of CI that use it.

The whole suite in one job outgrew the time a job may run: on the pull request that
added these tests, 30,221 tests passed on Python 3.9 in 44 minutes 40 seconds and the
job was cancelled at its 45-minute limit. CI therefore runs the unit tests in parts.
What must hold is that the parts together are the whole suite: a file in no part would
never run again, and nobody would see it.
"""

import importlib.util
import os
import random
import re
import subprocess
import sys

import pytest
import yaml

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
TESTS = os.path.join(ROOT, "tests")


def load_conftest():
    spec = importlib.util.spec_from_file_location("trailgrep_tests_conftest",
                                                  os.path.join(TESTS, "conftest.py"))
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


CONFTEST = load_conftest()
FILES = CONFTEST.suite_files()


def workflow():
    with open(os.path.join(ROOT, ".github", "workflows", "ci.yml"), encoding="utf-8") as handle:
        return yaml.safe_load(handle)


# ------------------------------------------------------------------- the split itself


def test_the_files_found_are_the_test_files_of_the_tree():
    walked = set()
    for folder, _folders, names in os.walk(TESTS):
        for name in names:
            if re.match(r"(test_.*|.*_test)\.py$", name):
                walked.add(os.path.relpath(os.path.join(folder, name), TESTS).replace(os.sep, "/"))
    assert {path for path, _ in FILES} == walked
    assert "test_parts.py" in walked and len(walked) > 500
    assert not any(path.endswith("conftest.py") for path, _ in FILES)


@pytest.mark.parametrize("total", [1, 2, 3, 4, 5, 8, 13])
def test_every_test_file_is_in_exactly_one_part(total):
    groups = CONFTEST.split(FILES, total)
    assert len(groups) == total
    listed = [path for group in groups for path in group]
    assert len(listed) == len(set(listed)), "a file is in two parts"
    assert set(listed) == {path for path, _ in FILES}, "a file is in no part"
    assert all(groups), "a part without files"


@pytest.mark.parametrize("total", [2, 4, 8])
def test_the_parts_weigh_about_the_same(total):
    size = dict(FILES)
    weights = [sum(size[path] for path in group) for group in CONFTEST.split(FILES, total)]
    assert max(weights) <= min(weights) * 1.05, weights


@pytest.mark.parametrize("folder", ["engine", "server", "connections", "detect", "query"])
def test_each_part_gets_its_share_of_a_slow_folder(folder):
    """A byte of test code costs very different time from folder to folder, so the
    parts are even folder by folder and not only in total: no part gets most of the
    engine's tests."""
    size = dict(FILES)
    weights = [sum(size[path] for path in group if path.startswith(folder + "/"))
               for group in CONFTEST.split(FILES, 4)]
    assert min(weights) > 0 and max(weights) <= min(weights) * 1.2, weights


def test_the_split_depends_on_nothing_but_the_files():
    first = CONFTEST.split(FILES, 4)
    shuffled = list(FILES)
    for seed in range(5):
        random.Random(seed).shuffle(shuffled)
        assert CONFTEST.split(shuffled, 4) == first


def test_files_of_one_size_are_settled_by_their_path():
    same = [("b.py", 10), ("a.py", 10), ("d.py", 10), ("c.py", 10), ("e.py", 10)]
    assert CONFTEST.split(same, 2) == [["a.py", "c.py", "e.py"], ["b.py", "d.py"]]
    assert CONFTEST.split([], 3) == [[], [], []]
    assert CONFTEST.split([("only.py", 1)], 3) == [["only.py"], [], []]


@pytest.mark.parametrize("text, part", [("1/1", (1, 1)), ("2/4", (2, 4)), ("4/4", (4, 4)),
                                        (" 3 / 7 ", (3, 7))])
def test_a_part_is_read(text, part):
    assert CONFTEST.read_part(text) == part


@pytest.mark.parametrize("text", ["0/4", "5/4", "-1/4", "1/0", "0/0", "x", "2", "2/", "/4",
                                  "1/2/3", "1.5/4", "one/four", "2-4"])
def test_a_part_that_is_none_is_refused(text):
    with pytest.raises(ValueError, match="--part"):
        CONFTEST.read_part(text)


# ------------------------------------------------------------------- pytest with --part


def collect(*arguments):
    """`(exit code, ids of the tests collected, all output)` of a collection-only run."""
    done = subprocess.run(
        [sys.executable, "-B", "-m", "pytest", "-p", "no:cacheprovider", "-o", "addopts=",
         "--collect-only", "-q"] + list(arguments),
        cwd=ROOT, stdout=subprocess.PIPE, stderr=subprocess.STDOUT, universal_newlines=True,
        env=dict(os.environ, PYTHONDONTWRITEBYTECODE="1"), timeout=300)
    ids = [line.strip() for line in done.stdout.splitlines() if "::" in line]
    return done.returncode, ids, done.stdout


def test_the_parts_of_a_run_are_the_run():
    """pytest itself, on three folders: what the parts collect, together, is what a run
    without the option collects, and no test is collected twice."""
    folders = ["tests/mcp", "tests/sdk", "tests/core"]
    code, whole, output = collect(*folders)
    assert code == 0 and len(whole) > 100, output[-2000:]
    seen = []
    for part in (1, 2, 3):
        code, ids, output = collect("--part", "%d/3" % part, *folders)
        assert code == 0 and ids, output[-2000:]
        seen.extend(ids)
    assert len(seen) == len(set(seen)), "a test was collected in two parts"
    assert sorted(seen) == sorted(whole)


def test_one_part_of_one_is_everything():
    code, whole, _ = collect("tests/sdk")
    again = collect("--part", "1/1", "tests/sdk")
    assert code == 0 and again[0] == 0 and again[1] == whole


def test_a_part_does_not_undo_what_is_ignored():
    """CI runs the parts with `--ignore tests/web`. The hook that leaves out the other
    parts' files answers before pytest's own; a hasty "keep this file" from it would
    bring what is ignored back."""
    ignored = "tests/sdk/test_sdk_local.py"
    for part in ("1/1", "1/2", "2/2"):
        code, ids, output = collect("--part", part, "--ignore", ignored, "tests/sdk",
                                    "tests/core")
        assert code == 0 and ids, output[-2000:]
        assert not any(test.startswith(ignored) for test in ids), part
    code, ids, output = collect("--part", "1/1", "--ignore", ignored, "tests/sdk")
    assert code == 0 and any(test.startswith("tests/sdk/") for test in ids), output[-2000:]


def test_a_file_named_on_the_command_line_from_another_part_is_left_out():
    """pytest collects a file it is given by name without asking whether to ignore it;
    the part still decides."""
    path = ["tests/" + path for path, _ in FILES if path.startswith("sdk/")][0]
    whole = collect(path)[1]
    kept = []
    for part in (1, 2, 3, 4):
        code, ids, output = collect("--part", "%d/4" % part, path)
        if ids:
            assert code == 0 and ids == whole, output[-2000:]
            kept.append(part)
        else:
            assert code == 5 and "deselected" in output, output[-2000:]   # 5: nothing collected
    assert len(kept) == 1, "the file belongs to one part of four: %r" % (kept,)


@pytest.mark.parametrize("text", ["0/4", "5/4", "x"])
def test_pytest_refuses_a_part_that_is_none(text):
    code, ids, output = collect("--part", text, "tests/sdk")
    assert code == 4 and not ids, output[-2000:]       # 4: pytest's usage error
    assert "--part" in output


# ------------------------------------------------------------------- the jobs of CI


def unit_job():
    job = workflow()["jobs"]["unit"]
    [step] = [step for step in job["steps"] if "-m pytest" in str(step.get("run") or "")]
    return job, step["run"]


def test_ci_runs_every_part_on_both_pythons():
    job, run = unit_job()
    matrix = job["strategy"]["matrix"]
    found = re.search(r"--part \$\{\{ matrix\.part \}\}/(\d+)\b", run)
    assert found, "the unit tests run with --part ${{ matrix.part }}/N: %r" % (run,)
    total = int(found.group(1))
    assert matrix["part"] == list(range(1, total + 1)), "every part from 1 to N, once"
    assert matrix["python"] == ["3.9", "3.12"]
    assert job["strategy"]["fail-fast"] is False, "one failed part does not hide the others"
    systems = {entry["python"]: entry["os"] for entry in matrix["include"]}
    assert set(systems) == {"3.9", "3.12"}
    assert all(set(entry) == {"python", "os"} for entry in matrix["include"]), \
        "an entry with another key would add a job instead of naming a system"
    assert job["runs-on"] == "${{ matrix.os }}"
    assert "${{ matrix.part }}" in job["name"] and "${{ matrix.python }}" in job["name"]


def test_ci_runs_the_same_tests_as_before_the_split():
    _, run = unit_job()
    assert run.startswith("python -m pytest tests ")
    for piece in ('-m "not integration"', "--ignore tests/web", '-o addopts=""', "-rf"):
        assert piece in run, piece


def test_a_part_has_time_to_spare():
    """The suite took 45 minutes in one job. A part is a quarter of it or less, and its
    limit leaves room for a slow runner and for the tests still to come."""
    job, run = unit_job()
    total = int(re.search(r"/(\d+)\b", run.split("--part", 1)[1]).group(1))
    assert total >= 4
    assert 20 <= job["timeout-minutes"] <= 45
