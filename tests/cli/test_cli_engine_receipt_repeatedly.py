"""`trailgrep engine verify` over an index with a published receipt that is not listed
and is said, more than once, not to be there.

The command counted the index without the events of that segment and printed ok. Now
it counts them, or it prints FAILED with the segment as unresolved and ends with
status 1 (tests/engine/test_engine_receipt_asked_repeatedly.py has the engine).
"""

import os
import sys

import pytest

from test_cli_engine_verify import chunk_cli, events, folder_of
from trailgrep.engine.chunk import store

sys.path.insert(0, os.path.join(os.path.dirname(os.path.dirname(os.path.abspath(__file__))),
                                "engine"))
from test_engine_receipt_asked_repeatedly import hide  # noqa: E402


def published_by_receipt(tmp_path, monkeypatch):
    """Twelve events that a commit record names and four that are part of the index
    by their receipt: `(cli, engine, the name of that receipt)`."""
    monkeypatch.setattr(store, "SEAL_SECONDS", 86400.0)
    cli, engine, root = chunk_cli(tmp_path)
    engine.compact("main")
    folder = folder_of(root, "main")
    before = set(os.listdir(folder))
    engine.ingest("main", events("late", 4))
    receipt, = [name for name in set(os.listdir(folder)) - before
                if name.startswith("added.")]
    assert os.path.getsize(os.path.join(folder, receipt)) == 0, "published"
    return cli, engine, receipt


@pytest.mark.parametrize("deep", [False, True], ids=["plain", "deep"])
@pytest.mark.parametrize("kind,value", [("times", 2), ("times", 3), ("times", 4),
                                        ("times", 20), ("always", None)],
                         ids=["2-times", "3-times", "4-times", "20-times", "always"])
def test_verify_counts_the_segment_or_fails(tmp_path, monkeypatch, deep, kind, value):
    cli, engine, receipt = published_by_receipt(tmp_path, monkeypatch)
    hidden = hide(monkeypatch, engine, receipt, kind, value)
    answer = cli.run("engine", "verify", "--json", *(["--deep"] if deep else []))
    (row,) = answer.json()["indexes"]
    assert hidden.listings and hidden.wrong
    if row["ok"]:
        assert answer.code == 0 and (row["events"], row["unresolved"]) == (16, 0), row
    else:
        assert answer.code == 1 and (row["events"], row["unresolved"]) == (12, 1), row
    if kind == "times" and value < 5:
        assert row["ok"], "a few wrong answers do not fail the command"
    if kind == "always":
        assert not row["ok"]
        shown = cli.run("engine", "verify")
        assert shown.code == 1 and "FAILED" in shown.out
        assert "Unresolved publication receipts" in shown.out


def test_verify_passes_once_the_store_answers_as_it_is(tmp_path, monkeypatch):
    cli, engine, receipt = published_by_receipt(tmp_path, monkeypatch)
    with monkeypatch.context() as fault:
        hide(fault, engine, receipt, "always")
        assert cli.run("engine", "verify").code == 1
    report = cli.ok("engine", "verify", "--deep", "--json").json()
    assert report["ok"] and report["indexes"][0]["events"] == 16
