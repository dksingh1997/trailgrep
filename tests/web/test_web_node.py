"""Run the JavaScript tests of the web app from pytest.

`node --test tests/web/*.test.mjs` runs every test file in this directory with Node's
built-in test runner (no packages). The files are named because Node 21 and later read a
folder argument as a module to load. This wrapper makes one pytest run cover both
languages: it fails when any JavaScript test fails, and it says which.

Which: Node writes its report in one of two formats, and which one it picks depends on
its version and on whether its output is a terminal. A report of 700 tests that ends with
"fail 1" and does not name the test is of no use to whoever reads the log of a machine
they cannot reach. So the wrapper asks for one format (TAP), reads the failing tests out
of the report in either format, and starts its message with their names, their files and
their errors.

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
#: The report format Node is asked for, so that it is the same on every version of Node
#: and whether or not the output is a terminal.
REPORTER = "tap"
#: How many lines of one failing test's error the message shows.
ERROR_LINES = 40
#: How many failing tests the message shows with their errors; the rest are named.
SHOWN_FAILURES = 25
#: How much of the end of a report is shown when no failing test can be read out of it.
TAIL_CHARS = 4000
#: The line the spec format puts above its list of failing tests.
SPEC_FAILING = "\u2716 failing tests:"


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


def command(node, test_files):
    # type: (str, list) -> list
    """What is run: every test file by name, one report format, a time limit for a test."""
    return ([node, "--test", "--test-reporter=%s" % REPORTER, "--test-timeout=%d" % TEST_TIMEOUT_MS]
            + ["tests/web/" + name for name in test_files])


def _unquote(value):
    # type: (str) -> str
    """A YAML scalar of Node's TAP report as text: quotes off, a doubled quote single."""
    value = value.strip()
    if len(value) >= 2 and value[0] == value[-1] and value[0] in "'\"":
        inner = value[1:-1]
        return inner.replace("''", "'") if value[0] == "'" else inner.replace('\\"', '"')
    return value


def _tap_failures(lines):
    # type: (list) -> list
    """The `not ok` tests of a TAP report, with what the block under each says."""
    found = []
    at = 0
    while at < len(lines):
        match = re.match(r"^(\s*)not ok \d+ - (.*?)(\s+# (?:TODO|SKIP)\b.*)?$", lines[at])
        at += 1
        if not match:
            continue
        if match.group(3):
            continue        # a test marked as still to be written is no failure
        indent = match.group(1)
        record = {"name": match.group(2), "where": "", "kind": "", "error": []}
        found.append(record)
        if at >= len(lines) or lines[at] != indent + "  ---":
            continue
        at += 1
        key_indent = indent + "  "
        block = None  # the list a block scalar is being read into
        heading = {}
        while at < len(lines) and lines[at] != key_indent + "...":
            line = lines[at]
            at += 1
            if block is not None and (line.startswith(key_indent + "  ") or line.strip() == ""):
                block.append(line[len(key_indent) + 2:])
                continue
            block = None
            entry = re.match(r"^%s([A-Za-z_]+):(.*)$" % re.escape(key_indent), line)
            if not entry:
                continue
            key, value = entry.group(1), entry.group(2).strip()
            if key == "location":
                record["where"] = _unquote(value)
            elif key == "failureType":
                record["kind"] = _unquote(value)
            elif key in ("code", "name"):
                heading[key] = _unquote(value)
            elif key == "error":
                if value.startswith("|"):
                    block = record["error"]
                else:
                    record["error"].append(_unquote(value))
            elif key == "stack" and value.startswith("|"):
                block = record.setdefault("stack", [])
        while record["error"] and record["error"][-1].strip() == "":
            record["error"].pop()
        if record["error"] and heading.get("name"):
            record["error"][0] = "%s%s: %s" % (
                heading["name"], " [%s]" % heading["code"] if heading.get("code") else "",
                record["error"][0])
        # Where in the test file it failed: the first line of the stack that names a file.
        for frame in record.pop("stack", []):
            if "file://" in frame or ".test." in frame:
                record["error"].append("    at " + frame.strip())
                break
    # A file or a test whose only fault is that tests inside it failed is not one more
    # failure: those tests are in the list themselves.
    inner = [record for record in found if record["kind"] != "subtestsFailed"]
    return inner or found


def _spec_failures(report):
    # type: (str) -> list
    """The tests under "failing tests:" of a spec report, or every line with a cross
    when the report was cut before that list."""
    found = []
    cut = report.rfind(SPEC_FAILING)
    if cut == -1:
        for line in report.split("\n"):
            match = re.match(r"^\s*\u2716 (.*?)(?: \([\d.]+ms\))?\s*$", line)
            if match and match.group(1) != "failing tests:":
                found.append({"name": match.group(1), "where": "", "kind": "", "error": []})
        return found
    record = None
    where = ""
    for line in report[cut + len(SPEC_FAILING):].split("\n"):
        if line.startswith("test at "):
            where, record = line[len("test at "):].strip(), None
            continue
        match = re.match(r"^\u2716 (.*?)(?: \([\d.]+ms\))?\s*$", line)
        if match:
            record = {"name": match.group(1), "where": where, "kind": "", "error": []}
            found.append(record)
            where = ""
            continue
        if re.match(r"^\S", line):
            record = None       # a test that is still to be written, or the end of the list
            continue
        if record is not None:
            record["error"].append(line[2:] if line.startswith("  ") else line)
    for record in found:
        while record["error"] and record["error"][-1].strip() == "":
            record["error"].pop()
    return found


def failing_tests(report, root=ROOT):
    # type: (str, str) -> list
    """The tests a report of `node --test` says failed, in the order of the report:
    `[{"name", "where", "error"}]`, `where` being the file, line and column (below
    `root` when the file is there) and `error` the lines Node gave for it. Reads the TAP
    format and the spec format. A test that timed out is among them; a skipped test and
    one marked as still to be written are not."""
    lines = report.split("\n")
    tap = any(re.match(r"^(TAP version \d+|\s*(not )?ok \d+ - )", line) for line in lines)
    found = _tap_failures(lines) if tap else _spec_failures(report)
    out = []
    for record in found:
        where = record["where"]
        for prefix in (root + os.sep, "file://" + root + os.sep):
            if where.startswith(prefix):
                where = where[len(prefix):]
        out.append({"name": record["name"], "where": where, "error": record["error"]})
    return out


def failure_message(report, returncode, root=ROOT):
    # type: (str, int, str) -> str
    """What the wrapper says when the JavaScript tests did not pass. The first line names
    every failing test, because a summary line is often all that is read; then each test
    with its file and error; then Node's own totals. A report that names no failing test
    (Node itself failed, or a file could not be loaded) is shown from its end."""
    failed = failing_tests(report, root)
    totals = ", ".join("%s %d" % (word, _count(report, word))
                       for word in ("tests", "pass", "fail", "cancelled", "skipped", "todo")
                       if _count(report, word) >= 0)
    head = "node --test tests/web/*.test.mjs failed (exit %d)" % returncode
    if not failed:
        return "%s and its report names no failing test (%s). The end of the report:\n%s" % (
            head, totals or "no totals", report[-TAIL_CHARS:])
    names = "; ".join("%s [%s]" % (record["name"], record["where"] or "?") for record in failed)
    out = ["%s: %d failing test%s: %s" % (head, len(failed), "" if len(failed) == 1 else "s", names), ""]
    for number, record in enumerate(failed[:SHOWN_FAILURES], 1):
        out.append("%d. %s" % (number, record["name"]))
        out.append("   %s" % (record["where"] or "(the report does not say where)"))
        shown = record["error"][:ERROR_LINES]
        out.extend("   " + line for line in shown)
        if len(record["error"]) > len(shown):
            out.append("   ... %d more lines" % (len(record["error"]) - len(shown)))
        out.append("")
    if len(failed) > SHOWN_FAILURES:
        out.append("... and %d more, named in the first line." % (len(failed) - SHOWN_FAILURES))
        out.append("")
    out.append("Node's totals: %s." % (totals or "none in the report"))
    return "\n".join(out)


def test_web_javascript_tests_pass():
    node = _node()
    test_files = sorted(name for name in os.listdir(TESTS) if name.endswith(".test.mjs"))
    assert test_files, "no *.test.mjs files in tests/web"
    try:
        run = subprocess.run(
            command(node, test_files),
            cwd=ROOT,
            stdout=subprocess.PIPE,
            stderr=subprocess.STDOUT,
            universal_newlines=True,
            timeout=TIMEOUT_SECONDS,
        )
    except subprocess.TimeoutExpired as exc:
        partial = exc.stdout or ""
        if isinstance(partial, bytes):
            partial = partial.decode("utf-8", "replace")
        pytest.fail("node --test did not finish in %d seconds. Until then: %s" % (
            TIMEOUT_SECONDS, failure_message(partial, -1)), pytrace=False)
    report = run.stdout
    # The failing tests by name, not the end of a report of several thousand lines.
    if run.returncode != 0 or _count(report, "fail") != 0 or _count(report, "cancelled") != 0:
        pytest.fail(failure_message(report, run.returncode), pytrace=False)
    passed = _count(report, "pass")
    assert passed >= len(test_files), "expected at least one passing test per file, got %d:\n%s" % (passed, report[-2000:])
    assert _count(report, "skipped") == 0, "a JavaScript test was skipped:\n%s" % report[-2000:]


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


# ----------------------------------------------------------------------------------
# What the wrapper reads out of a report. The reports below are what Node wrote for
# three failing tests (an assertion, a time limit, a thrown error), a passing test, a
# skipped one and one still to be written, in each of its two formats.

CANNED_ROOT = "/work"

CANNED_TAP = """TAP version 13
# Subtest: a list is what the server sent
not ok 1 - a list is what the server sent
  ---
  duration_ms: 1.178375
  type: 'test'
  location: '/work/tests/web/web_sample_a.test.mjs:4:1'
  failureType: 'testCodeFailure'
  error: |-
    a page the role cannot open asks the server for nothing
    + actual - expected

      [
        '/v1/me',
    +   '/v1/me',
        '/v1/health'
      ]

  code: 'ERR_ASSERTION'
  name: 'AssertionError'
  expected:
    0: '/v1/me'
    1: '/v1/health'
  actual:
    0: '/v1/me'
    1: '/v1/me'
    2: '/v1/health'
  operator: 'deepStrictEqual'
  stack: |-
    TestContext.<anonymous> (file:///work/tests/web/web_sample_a.test.mjs:5:10)
    Test.runInAsyncScope (node:async_hooks:226:14)
    Test.run (node:internal/test_runner/test:1402:25)
  ...
# Subtest: a passing test
ok 2 - a passing test
  ---
  duration_ms: 0.111291
  type: 'test'
  ...
# Subtest: a wait that never ends
not ok 3 - a wait that never ends
  ---
  duration_ms: 800.922958
  type: 'test'
  location: '/work/tests/web/web_sample_a.test.mjs:12:1'
  failureType: 'testTimeoutFailure'
  error: 'test timed out after 800ms'
  code: 'ERR_TEST_FAILURE'
  ...
# Subtest: a thrown error with a message: and a colon
not ok 4 - a thrown error with a message: and a colon
  ---
  duration_ms: 0.406583
  type: 'test'
  location: '/work/tests/web/web_sample_b.test.mjs:3:1'
  failureType: 'testCodeFailure'
  error: 'Timed out waiting for the Home panels. Location (none); the page shows: it''s Home'
  code: 'ERR_TEST_FAILURE'
  stack: |-
    TestContext.<anonymous> (file:///work/tests/web/web_sample_b.test.mjs:4:9)
    Test.runInAsyncScope (node:async_hooks:226:14)
  ...
# Subtest: skipped on purpose
ok 5 - skipped on purpose # SKIP
  ---
  duration_ms: 0.089292
  type: 'test'
  ...
# Subtest: to be written
not ok 6 - to be written # TODO
  ---
  duration_ms: 0.051666
  type: 'test'
  location: '/work/tests/web/web_sample_b.test.mjs:8:1'
  failureType: 'testCodeFailure'
  error: 'not yet'
  code: 'ERR_TEST_FAILURE'
  ...
1..6
# tests 6
# suites 0
# pass 1
# fail 2
# cancelled 1
# skipped 1
# todo 1
# duration_ms 5156.527167
"""

CANNED_SPEC = """\u2716 a list is what the server sent (1.1275ms)
\u2714 a passing test (0.099584ms)
\u2716 a wait that never ends (801.023917ms)
\u2716 a thrown error with a message: and a colon (0.548959ms)
\ufe63 skipped on purpose (0.096083ms) # SKIP
\u26a0 to be written (0.057333ms) # TODO
\u2139 tests 6
\u2139 suites 0
\u2139 pass 1
\u2139 fail 2
\u2139 cancelled 1
\u2139 skipped 1
\u2139 todo 1
\u2139 duration_ms 5231.30475

\u2716 failing tests:

test at tests/web/web_sample_a.test.mjs:4:1
\u2716 a list is what the server sent (1.1275ms)
  AssertionError [ERR_ASSERTION]: a page the role cannot open asks the server for nothing
  + actual - expected

    [
      '/v1/me',
  +   '/v1/me',
      '/v1/health'
    ]

      at TestContext.<anonymous> (file:///work/tests/web/web_sample_a.test.mjs:5:10)
      at Test.run (node:internal/test_runner/test:1402:25) {
    generatedMessage: false,
    code: 'ERR_ASSERTION'
  }

test at tests/web/web_sample_a.test.mjs:12:1
\u2716 a wait that never ends (801.023917ms)
  'test timed out after 800ms'

test at tests/web/web_sample_b.test.mjs:3:1
\u2716 a thrown error with a message: and a colon (0.548959ms)
  Error: Timed out waiting for the Home panels. Location (none); the page shows: it's Home
      at TestContext.<anonymous> (file:///work/tests/web/web_sample_b.test.mjs:4:9)

test at tests/web/web_sample_b.test.mjs:8:1
\u26a0 to be written (0.057333ms) # TODO
  Error: not yet
      at TestContext.<anonymous> (file:///work/tests/web/web_sample_b.test.mjs:8:53)
"""

# Node 20 reports each file as a test of its own, with the file's tests inside it.
CANNED_TAP_BY_FILE = """TAP version 13
# Subtest: /work/tests/web/web_sample_a.test.mjs
    # Subtest: a list is what the server sent
    not ok 1 - a list is what the server sent
      ---
      duration_ms: 1.2
      location: '/work/tests/web/web_sample_a.test.mjs:4:1'
      failureType: 'testCodeFailure'
      error: 'the lists differ'
      code: 'ERR_ASSERTION'
      ...
    # Subtest: a passing test
    ok 2 - a passing test
      ---
      duration_ms: 0.1
      ...
    1..2
not ok 1 - /work/tests/web/web_sample_a.test.mjs
  ---
  duration_ms: 40.5
  failureType: 'subtestsFailed'
  exitCode: 1
  error: '1 subtest failed'
  code: 'ERR_TEST_FAILURE'
  ...
1..1
# tests 2
# pass 1
# fail 1
# cancelled 0
# skipped 0
# todo 0
"""

CANNED_NAMES = ["a list is what the server sent", "a wait that never ends",
                "a thrown error with a message: and a colon"]
CANNED_PLACES = ["tests/web/web_sample_a.test.mjs:4:1", "tests/web/web_sample_a.test.mjs:12:1",
                 "tests/web/web_sample_b.test.mjs:3:1"]


@pytest.mark.parametrize("report", [CANNED_TAP, CANNED_SPEC], ids=["tap", "spec"])
def test_web_node_report_names_every_failing_test_in_either_format(report):
    found = failing_tests(report, CANNED_ROOT)
    assert [record["name"] for record in found] == CANNED_NAMES, \
        "the failing tests, in order; not the skipped test and not the one still to be written"
    assert [record["where"] for record in found] == CANNED_PLACES
    first, second, third = [record["error"] for record in found]
    assert "a page the role cannot open asks the server for nothing" in first[0]
    assert first[0].startswith("AssertionError [ERR_ASSERTION]: ")
    assert "+   '/v1/me'," in first, "the difference is shown as Node drew it"
    assert any("web_sample_a.test.mjs:5:10" in line for line in first), "and the line that failed"
    assert second == ["test timed out after 800ms"] or second == ["'test timed out after 800ms'"]
    assert "Timed out waiting for the Home panels. Location (none); the page shows: it's Home" in third[0]


@pytest.mark.parametrize("report", [CANNED_TAP, CANNED_SPEC], ids=["tap", "spec"])
def test_web_node_message_starts_with_the_names_and_ends_with_the_totals(report):
    message = failure_message(report, 1, CANNED_ROOT)
    first_line = message.split("\n")[0]
    assert first_line.startswith("node --test tests/web/*.test.mjs failed (exit 1): 3 failing tests: ")
    for name, place in zip(CANNED_NAMES, CANNED_PLACES):
        assert "%s [%s]" % (name, place) in first_line, "the line a summary shows names the test"
    assert "to be written" not in message and "skipped on purpose" not in message
    assert message.index("1. a list is what the server sent") < message.index("2. a wait that never ends") \
        < message.index("3. a thrown error with a message: and a colon")
    assert "test timed out after 800ms" in message
    assert message.rstrip().endswith(
        "Node's totals: tests 6, pass 1, fail 2, cancelled 1, skipped 1, todo 1.")


def test_web_node_report_by_file_names_the_test_and_not_the_file_it_is_in():
    found = failing_tests(CANNED_TAP_BY_FILE, CANNED_ROOT)
    assert [(record["name"], record["where"]) for record in found] == [
        ("a list is what the server sent", "tests/web/web_sample_a.test.mjs:4:1")]
    assert found[0]["error"] == ["the lists differ"]


def test_web_node_long_errors_are_cut_and_many_failures_are_still_all_named():
    blocks = ["TAP version 13"]
    for number in range(1, SHOWN_FAILURES + 4):
        blocks += ["not ok %d - test number %d" % (number, number), "  ---",
                   "  location: '/work/tests/web/web_many.test.mjs:%d:1'" % number, "  error: |-"]
        blocks += ["    line %d" % line for line in range(ERROR_LINES + 5)]
        blocks += ["  ..."]
    message = failure_message("\n".join(blocks), 1, CANNED_ROOT)
    first_line = message.split("\n")[0]
    assert all("test number %d [" % number in first_line for number in range(1, SHOWN_FAILURES + 4))
    assert "   ... 5 more lines" in message
    assert "%d. test number %d" % (SHOWN_FAILURES, SHOWN_FAILURES) in message
    assert "%d. test number" % (SHOWN_FAILURES + 1) not in message
    assert "... and 3 more, named in the first line." in message


def test_web_node_a_report_that_names_no_test_is_shown_from_its_end():
    report = "x" * (TAIL_CHARS * 2) + "\nSyntaxError: Unexpected token in tests/web/web_broken.test.mjs\n"
    message = failure_message(report, 7, CANNED_ROOT)
    assert message.startswith("node --test tests/web/*.test.mjs failed (exit 7) and its report names no failing test")
    assert message.endswith("SyntaxError: Unexpected token in tests/web/web_broken.test.mjs\n")
    assert len(message) < TAIL_CHARS + 300


def test_web_node_is_asked_for_one_report_format_and_a_time_limit():
    asked = command("node", ["web_a.test.mjs", "web_b.test.mjs"])
    assert asked == ["node", "--test", "--test-reporter=tap", "--test-timeout=%d" % TEST_TIMEOUT_MS,
                     "tests/web/web_a.test.mjs", "tests/web/web_b.test.mjs"]


def test_web_node_reads_the_report_node_really_writes(tmp_path):
    """The canned reports above are what Node wrote once. This asks the Node that is
    installed, so a format that changes is seen here and not in a log nobody can read."""
    node = _node()
    (tmp_path / "web_sample.test.mjs").write_text(
        'import test from "node:test";\n'
        'import assert from "node:assert/strict";\n'
        'test("it holds", () => { assert.equal(1, 1); });\n'
        'test("the lists differ", () => { assert.deepEqual(["a", "b"], ["a"], "one too many"); });\n'
        'test("it throws", () => { throw new Error("no such page"); });\n', encoding="utf-8")
    for reporter in ("tap", "spec"):
        run = subprocess.run([node, "--test", "--test-reporter=%s" % reporter, "web_sample.test.mjs"],
                             cwd=str(tmp_path), stdout=subprocess.PIPE, stderr=subprocess.STDOUT,
                             universal_newlines=True, timeout=120)
        assert run.returncode != 0
        found = failing_tests(run.stdout, str(tmp_path))
        assert [record["name"] for record in found] == ["the lists differ", "it throws"], \
            "%s: %s" % (reporter, run.stdout[-1500:])
        assert all(record["where"].endswith("web_sample.test.mjs:%d:1" % line)
                   for record, line in zip(found, (4, 5))), [record["where"] for record in found]
        assert "one too many" in "\n".join(found[0]["error"])
        assert "no such page" in "\n".join(found[1]["error"])
        assert _count(run.stdout, "fail") == 2 and _count(run.stdout, "pass") == 1
