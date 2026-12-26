"""The generator: same options give the same bytes, and files are laid out as vendors deliver them."""

from __future__ import annotations

import hashlib
import json
import os
import re

import pytest

from bench.gen import Options, generate
from bench.gen.__main__ import main as gen_main

CLOUDTRAIL_KEY = re.compile(
    r"^AWSLogs/(\d{12})/CloudTrail/([a-z0-9-]+)/(\d{4})/(\d{2})/(\d{2})/"
    r"(\d{12})_CloudTrail_([a-z0-9-]+)_(\d{8})T(\d{4})Z_([A-Za-z0-9]{16})\.json\.gz$"
)
OKTA_KEY = re.compile(
    r"^okta/(\d{4})/(\d{2})/(\d{2})/okta-system-log-1-(\d{4})-(\d{2})-(\d{2})-\d{2}-\d{2}-\d{2}"
    r"-[0-9a-f-]{36}\.json\.gz$"
)
GITHUB_KEY = re.compile(
    r"^github/(\d{4})/(\d{2})/(\d{2})/github-audit-log-(\d{4})-(\d{2})-(\d{2})-\d{2}-\d{2}-\d{2}"
    r"-[0-9a-f-]{36}\.json\.gz$"
)
TINY = {"gb": 0.004, "days": 0.5, "seed": 5}


def digests(root):
    """SHA-256 of every file under `root`, by relative path."""
    out = {}
    for folder, _dirs, files in os.walk(root):
        for name in files:
            path = os.path.join(folder, name)
            with open(path, "rb") as handle:
                out[os.path.relpath(path, root)] = hashlib.sha256(handle.read()).hexdigest()
    return out


def make(tmp_path, name, **changes):
    options = dict(TINY, workers=1)
    options.update(changes)
    root = str(tmp_path / name)
    generate(Options(out=root, **options))
    return digests(root)


def test_same_seed_gives_identical_bytes(tmp_path):
    first = make(tmp_path, "a")
    second = make(tmp_path, "b")
    assert len(first) > 10
    assert first == second


def test_worker_count_does_not_change_the_output(tmp_path):
    assert make(tmp_path, "one") == make(tmp_path, "three", workers=3)


def test_another_seed_gives_different_bytes(tmp_path):
    first = make(tmp_path, "a")
    other = make(tmp_path, "b", seed=6)
    logs = [path for path in first if path.endswith(".json.gz")]
    assert logs
    assert all(first[path] != other.get(path) for path in logs)


def test_written_files_carry_no_timing_or_host_details(dataset):
    for name in ("manifest.json", "answer_key.json", "world.json"):
        with open(os.path.join(dataset["root"], name)) as handle:
            text = handle.read()
        assert "wall_seconds" not in text and "cpu_seconds" not in text
        assert os.path.basename(dataset["root"]) not in text


def test_layout_matches_vendor_delivery(dataset):
    patterns = {
        "aws:cloudtrail": CLOUDTRAIL_KEY,
        "okta:system": OKTA_KEY,
        "github:audit": GITHUB_KEY,
    }
    seen = set()
    for entry in dataset["manifest"]["files"]:
        match = patterns[entry["type"]].match(entry["path"])
        assert match, entry["path"]
        seen.add(entry["type"])
        groups = match.groups()
        if entry["type"] == "aws:cloudtrail":
            account, region, year, month, day, account2, region2, date, _hhmm, _tag = groups
            assert (account, region) == (account2, region2)
            assert date == year + month + day
        else:
            assert groups[:3] == groups[3:6]  # the folder date is the date in the file name
        # The file is named after its delivery time, the end of the window it covers.
        end = entry["end"]
        assert entry["path"].split("/")[-4:-1] == [end[:4], end[5:7], end[8:10]]
    assert seen == set(patterns)


def test_manifest_lists_exactly_the_files_on_disk(dataset):
    root = dataset["root"]
    on_disk = set(path for path in digests(root) if path.endswith(".json.gz"))
    listed = set(entry["path"] for entry in dataset["manifest"]["files"])
    assert on_disk == listed
    for entry in dataset["manifest"]["files"]:
        assert os.path.getsize(os.path.join(root, entry["path"])) == entry["gzip_bytes"]
    for name in ("manifest.json", "answer_key.json", "world.json"):
        assert os.path.isfile(os.path.join(root, name))


def test_gzip_headers_have_no_timestamp_or_name(dataset):
    entry = dataset["manifest"]["files"][0]
    with open(os.path.join(dataset["root"], entry["path"]), "rb") as handle:
        header = handle.read(10)
    assert header[:3] == b"\x1f\x8b\x08"
    assert header[3] == 0  # no file name, comment or extra field
    assert header[4:8] == b"\x00" * 4  # no modification time


def test_size_target_and_event_counts(dataset, events):
    totals = dataset["manifest"]["totals"]
    target = 0.012 * 1e9
    assert 0.85 * target < totals["bytes"] < 1.15 * target
    assert totals["events"] == sum(len(items) for items in events.values())
    by_type = dataset["manifest"]["by_type"]
    assert (
        by_type["aws:cloudtrail"]["bytes"]
        > by_type["okta:system"]["bytes"]
        > by_type["github:audit"]["bytes"]
    )
    assert dataset["summary"]["compression_ratio"] < 0.2


def test_shares_decide_which_sources_are_written(tmp_path):
    root = str(tmp_path / "okta-only")
    summary = generate(
        Options(out=root, workers=1, cloudtrail_share=0, github_share=0, okta_share=1, **TINY)
    )
    assert summary["source_types"] == ["okta:system"]
    assert sorted(os.listdir(root)) == ["answer_key.json", "manifest.json", "okta", "world.json"]
    with open(os.path.join(root, "answer_key.json")) as handle:
        kept = [record["scenario"] for record in json.load(handle)["scenarios"]]
    assert kept and set(kept) <= {"okta_admin_grant", "impossible_travel"}


def test_refuses_a_folder_that_is_not_empty(tmp_path):
    root = tmp_path / "used"
    root.mkdir()
    (root / "notes.txt").write_text("keep me")
    with pytest.raises(ValueError):
        generate(Options(out=str(root), workers=1, **TINY))
    generate(Options(out=str(root), workers=1, **TINY), overwrite=True)
    assert (root / "notes.txt").read_text() == "keep me"
    assert (root / "manifest.json").exists()


def test_command_line_writes_a_dataset(tmp_path, capsys):
    root = str(tmp_path / "cli")
    code = gen_main(
        [
            "--out",
            root,
            "--gb",
            "0.003",
            "--days",
            "0.5",
            "--seed",
            "2",
            "--workers",
            "1",
            "--no-scenarios",
            "--quiet",
        ]
    )
    assert code == 0
    summary = json.loads(capsys.readouterr().out)
    assert summary["scenarios"] == 0 and summary["files"] > 0
    assert summary["mb_per_second_per_core"] > 0


def test_generator_is_fast_enough(dataset):
    # The target is 30 MB/s of uncompressed JSON per core; leave room for a busy test machine.
    assert dataset["summary"]["mb_per_second_per_core"] > 10
