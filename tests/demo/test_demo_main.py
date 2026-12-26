"""`python3 -m trailgrep.demo --out <dir>` writes the log files and prints what it wrote."""

import os

import pytest

from trailgrep import demo
from trailgrep.demo.__main__ import main


def test_writes_only_log_files(tmp_path, capsys):
    out = str(tmp_path / "logs")
    assert main(["--out", out, "--days", "1", "--events", "2500", "--now", "1797775200"]) == 0
    printed = capsys.readouterr().out
    assert "Wrote" in printed and "Period: 2026-12-19T14:00:00Z to 2026-12-20T14:00:00Z." in printed
    for source in demo.SOURCES:
        assert source in printed
    assert sorted(os.listdir(out)) == ["cloudtrail", "github", "google", "k8s", "okta",
                                       "onepassword", "osquery", "slack", "vpcflow", "zeek"]
    names = [name for _, _, files in os.walk(out) for name in files]
    assert len(names) > 100
    assert all(name.endswith(".gz") for name in names)


def test_the_same_arguments_write_the_same_files(tmp_path):
    first, second = str(tmp_path / "a"), str(tmp_path / "b")
    arguments = ["--days", "1", "--events", "2500", "--now", "1797775200", "--seed", "9"]
    main(["--out", first] + arguments)
    main(["--out", second] + arguments)
    for folder, _, files in os.walk(first):
        for name in files:
            path = os.path.join(folder, name)
            with open(path, "rb") as one, open(path.replace(first, second, 1), "rb") as two:
                assert one.read() == two.read()


def test_days_below_one_is_refused(tmp_path, capsys):
    with pytest.raises(SystemExit):
        main(["--out", str(tmp_path), "--days", "0.5"])
    assert "--days must be at least 1" in capsys.readouterr().err
