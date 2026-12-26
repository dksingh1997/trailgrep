"""The example notebooks: valid nbformat 4, every code cell compiles, only the SDK and the
standard library are imported, and each notebook runs top to bottom against the in-memory
engine with invented CloudTrail events."""

import ast
import contextlib
import importlib.util
import io
import json
import os

import pytest
from cli_testlib import NOW, REPO, Cli, session
from cli_trail_data import INTRUDER, trail_events

import trailgrep.sdk

FOLDER = os.path.join(REPO, "notebooks")
NAMES = ["01-first-search.ipynb", "02-cloudtrail-threat-hunt.ipynb",
         "03-detection-backtest.ipynb"]
STANDARD_LIBRARY = {"json", "os", "tempfile"}


def builder():
    spec = importlib.util.spec_from_file_location("trailgrep_notebooks_build",
                                                  os.path.join(FOLDER, "build.py"))
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


def load(name):
    with open(os.path.join(FOLDER, name), encoding="utf-8") as handle:
        return json.load(handle)


def code_cells(document):
    return ["".join(cell["source"]) for cell in document["cells"] if cell["cell_type"] == "code"]


def test_the_notebooks_on_disk_are_what_the_builder_writes():
    build = builder()
    assert [name for name, _ in build.NOTEBOOKS] == NAMES
    for name, cells in build.NOTEBOOKS:
        with open(os.path.join(FOLDER, name), encoding="utf-8") as handle:
            assert handle.read() == build.render(cells), \
                "%s is stale. Run: python3 notebooks/build.py" % name
    assert build.main(["--check"]) == 0
    assert build.main(["--nope"]) == 2


@pytest.mark.parametrize("name", NAMES)
def test_a_notebook_is_valid_nbformat_4_and_every_code_cell_compiles(name):
    document = load(name)
    assert document["nbformat"] == 4 and isinstance(document["nbformat_minor"], int)
    assert document["metadata"]["kernelspec"]["name"] == "python3"
    assert document["cells"][0]["cell_type"] == "markdown"
    assert "".join(document["cells"][0]["source"]).startswith("# ")
    for cell in document["cells"]:
        assert cell["cell_type"] in ("markdown", "code")
        assert isinstance(cell["source"], list) and cell["metadata"] == {}
        assert all(line.endswith("\n") for line in cell["source"][:-1])
        if cell["cell_type"] == "code":
            assert cell["outputs"] == [] and cell["execution_count"] is None
        else:
            assert set(cell) == {"cell_type", "metadata", "source"}
    cells = code_cells(document)
    assert len(cells) >= 6
    for number, source in enumerate(cells):
        compile(source, "%s cell %d" % (name, number), "exec")


@pytest.mark.parametrize("name", NAMES)
def test_a_notebook_imports_only_the_sdk_and_the_standard_library(name):
    for source in code_cells(load(name)):
        for node in ast.walk(ast.parse(source)):
            if isinstance(node, ast.Import):
                modules = [alias.name for alias in node.names]
            elif isinstance(node, ast.ImportFrom):
                modules = [node.module or ""]
            else:
                continue
            for module in modules:
                assert module == "trailgrep.sdk" or module in STANDARD_LIBRARY, \
                    "%s imports %s" % (name, module)


def run_notebook(name, tmp_path, monkeypatch):
    """Run every code cell in one namespace, with `Client()` answered by a data directory
    that holds the invented CloudTrail events. Returns what the cells printed."""
    cli = Cli(tmp_path)
    cli.engine.create_index("cloudtrail")
    cli.engine.add("cloudtrail", trail_events(NOW))
    printed = io.StringIO()
    with session(cli) as client, monkeypatch.context() as patch:
        patch.setattr(trailgrep.sdk, "Client", lambda *args, **options: client)
        patch.setattr("tempfile.tempdir", str(tmp_path))
        namespace = {"__name__": "__main__"}
        with contextlib.redirect_stdout(printed):
            for number, source in enumerate(code_cells(load(name))):
                exec(compile(source, "%s cell %d" % (name, number), "exec"), namespace)
    return printed.getvalue(), namespace


def test_the_first_search_notebook_runs(tmp_path, monkeypatch):
    out, _ = run_notebook(NAMES[0], tmp_path, monkeypatch)
    lines = out.splitlines()
    assert lines[0] == "ok"
    assert "cloudtrail 26 " in out
    assert "5 events; 8 matched" in out
    assert "['sourceIPAddress', 'logins']" in out
    assert "%s     5" % INTRUDER in out
    assert "userIdentity.userName          string  100%      alice, bob, carol" in out
    assert "400 invalid_query" in out and "at character 41" in out
    assert lines[-1] == "26 events read"


def test_the_threat_hunt_notebook_runs_and_finds_the_intruder(tmp_path, monkeypatch):
    out, namespace = run_notebook(NAMES[1], tmp_path, monkeypatch)
    assert "suspect address: %s" % INTRUDER in out
    assert namespace["suspect"] == INTRUDER
    assert [row["failures"] for row in namespace["failures"]] == [4, 1]
    assert [row["userIdentity.userName"] for row in namespace["logins"]] == ["bob"]
    assert [row["eventName"] for row in namespace["persistence"]] == ["CreateAccessKey"]
    assert "arn:aws:iam::111122223333:user/bob    StopLogging       1" in out
    assert namespace["activity"][0]["calls"] == 11
    assert namespace["written"] == 11
    with open(namespace["path"], encoding="utf-8") as handle:
        saved = [json.loads(line) for line in handle]
    assert len(saved) == 11 and all(event["sourceIPAddress"] == INTRUDER for event in saved)
    assert out.splitlines()[-1] == "- persistence actions in the period: 1"


def test_the_backtest_notebook_runs_and_saves_a_staging_rule(tmp_path, monkeypatch):
    out, namespace = run_notebook(NAMES[2], tmp_path, monkeypatch)
    assert "valid: True" in out
    assert "passed: 2 failed: 0" in out
    assert "PASS three failures from one address raise an alert" in out
    assert "would have raised 1 alert(s), 1 more suppressed as repeats, from 5 events read" \
        in out
    assert "2026-12-24  1       1" in out
    assert "PASS one failure raises nothing" in out
    assert namespace["report"]["would_raise"] == 1
    assert namespace["stricter"]["would_raise"] == 0
    assert out.splitlines()[-1] == "hunt.console-sign-in-failures-from-one-address staging"
    cli = Cli(tmp_path)
    assert [item["id"] for item in cli.ok("rules", "list", "--json").json()["items"]] == \
        ["hunt.console-sign-in-failures-from-one-address"]
