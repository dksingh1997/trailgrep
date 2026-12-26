"""Fixtures for the benchmark tests: one small generated dataset shared by the session."""

from __future__ import annotations

import gzip
import json
import os
import sys

import pytest

ROOT = os.path.dirname(os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
if ROOT not in sys.path:
    sys.path.insert(0, ROOT)

SAMPLE = {"gb": 0.012, "days": 1.0, "seed": 11}


def read_events(root, entry):
    """The raw events of one manifest entry, in file order."""
    with gzip.open(os.path.join(root, entry["path"]), "rb") as handle:
        text = handle.read().decode("utf-8")
    if entry["type"] == "aws:cloudtrail":
        return json.loads(text)["Records"]
    return [json.loads(line) for line in text.splitlines() if line]


@pytest.fixture(scope="session")
def dataset(tmp_path_factory):
    """A 12 MB, one-day dataset with every attack scenario, generated once."""
    from bench.gen import Options, generate

    root = str(tmp_path_factory.mktemp("bench-data"))
    summary = generate(Options(out=root, workers=1, **SAMPLE))
    with open(os.path.join(root, "manifest.json")) as handle:
        manifest = json.load(handle)
    with open(os.path.join(root, "answer_key.json")) as handle:
        answer_key = json.load(handle)
    return {"root": root, "summary": summary, "manifest": manifest, "answer_key": answer_key}


@pytest.fixture(scope="session")
def events(dataset):
    """Every raw event of the dataset as `(file path, event)`, grouped by source type."""
    out = {"aws:cloudtrail": [], "okta:system": [], "github:audit": []}
    for entry in dataset["manifest"]["files"]:
        for event in read_events(dataset["root"], entry):
            out[entry["type"]].append((entry["path"], event))
    return out


@pytest.fixture(scope="session")
def context(dataset):
    """The placeholder context of the dataset's answer key."""
    from bench.suite import build_context

    return build_context(dataset["answer_key"])
