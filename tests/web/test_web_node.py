"""Run the JavaScript tests of the web app from pytest.

`node --test tests/web/*.test.mjs` runs every test file in this directory with Node's
built-in test runner (no packages). The files are named because Node 21 and later read a
folder argument as a module to load. This wrapper makes one pytest run cover both
languages: it fails when any JavaScript test fails and shows Node's report.

Skipped, with the reason, only when no `node` binary is on PATH or it is older than the
version the tests need.
"""

import os
import re
import shutil
import subprocess

import pytest

ROOT = os.path.dirname(os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
TESTS = os.path.join(ROOT, "tests", "web")
MIN_NODE = 20
# A test that runs the app against the real server loads the demo data first, which takes
# twenty to forty seconds by itself and longer on a busy machine; there are many of them
# and Node runs the files side by side.
TIMEOUT_SECONDS = 900
TEST_TIMEOUT_MS = 180000


def _node():
    # type: () -> str
    node = shutil.which("node")
    if not node:
        pytest.skip("node is not installed; run `node --test tests/web/*.test.mjs` "
                    "on a machine that has it")
    out = subprocess.run([node, "--version"], stdout=subprocess.PIPE, stderr=subprocess.STDOUT, universal_newlines=True, timeout=30)
    match = re.match(r"v(\d+)\.", out.stdout.strip())
    if not match or int(match.group(1)) < MIN_NODE:
        pytest.skip("node %s is older than v%d, which the built-in test runner needs" % (out.stdout.strip(), MIN_NODE))
    return node


def _count(report, word):
    # type: (str, str) -> int
    match = re.search(r"^\S* ?%s (\d+)\s*$" % word, report, re.MULTILINE)
    return int(match.group(1)) if match else -1


def test_web_javascript_tests_pass():
    node = _node()
    test_files = sorted(name for name in os.listdir(TESTS) if name.endswith(".test.mjs"))
    assert test_files, "no *.test.mjs files in tests/web"
    try:
        run = subprocess.run(
            [node, "--test", "--test-timeout=%d" % TEST_TIMEOUT_MS]
            + ["tests/web/" + name for name in test_files],
            cwd=ROOT,
            stdout=subprocess.PIPE,
            stderr=subprocess.STDOUT,
            universal_newlines=True,
            timeout=TIMEOUT_SECONDS,
        )
    except subprocess.TimeoutExpired as exc:
        pytest.fail("node --test did not finish in %d seconds.\n%s" % (TIMEOUT_SECONDS, exc.stdout or ""))
    report = run.stdout
    # Keep the failure output readable: the summary and the failing tests, not every line.
    tail = report[report.find("\u2716 failing tests:"):] if "\u2716 failing tests:" in report else report[-4000:]
    assert run.returncode == 0, "node --test tests/web/*.test.mjs failed (exit %d):\n%s" % (
        run.returncode, tail)
    passed, failed = _count(report, "pass"), _count(report, "fail")
    assert failed == 0, tail
    assert passed >= len(test_files), "expected at least one passing test per file, got %d:\n%s" % (passed, report[-2000:])
    assert _count(report, "cancelled") == 0 and _count(report, "skipped") == 0, tail


def test_web_every_javascript_test_file_is_picked_up_by_the_runner():
    """Node only runs files that match its patterns; a test in a file named otherwise would
    silently never run. Helpers must not match, tests must."""
    names = sorted(os.listdir(TESTS))
    scripts = [name for name in names if name.endswith(".mjs")]
    tests = [name for name in scripts if name.endswith(".test.mjs")]
    helpers = [name for name in scripts if not name.endswith(".test.mjs")]
    assert len(tests) >= 10
    for name in tests:
        assert name.startswith("web_"), "%s: name JavaScript test files web_<topic>.test.mjs" % name
        with open(os.path.join(TESTS, name), encoding="utf-8") as handle:
            assert re.search(r"^test\(", handle.read(), re.MULTILINE), "%s has no test() call" % name
    for name in helpers:
        with open(os.path.join(TESTS, name), encoding="utf-8") as handle:
            assert not re.search(r"^test\(", handle.read(), re.MULTILINE), "%s holds tests but Node will not run it; rename it to *.test.mjs" % name
