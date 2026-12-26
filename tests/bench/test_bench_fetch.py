"""The dataset fetcher: archives are unpacked safely and every dataset states its licence.

Nothing here touches the network.
"""

from __future__ import annotations

import io
import os
import stat
import tarfile
import zipfile

import pytest

from bench.datasets import fetch


def make_tar(path, members):
    """Write a tar file. `members` are `(name, kind, payload)` with kind file, dir, symlink, hardlink or fifo."""
    kinds = {
        "file": tarfile.REGTYPE,
        "dir": tarfile.DIRTYPE,
        "symlink": tarfile.SYMTYPE,
        "hardlink": tarfile.LNKTYPE,
        "fifo": tarfile.FIFOTYPE,
    }
    with tarfile.open(path, "w") as archive:
        for name, kind, payload in members:
            info = tarfile.TarInfo(name)
            info.type = kinds[kind]
            if kind == "file":
                info.size = len(payload)
                info.mode = 0o4777  # a hostile mode that must not survive unpacking
                archive.addfile(info, io.BytesIO(payload))
            else:
                if kind in ("symlink", "hardlink"):
                    info.linkname = payload
                archive.addfile(info)
    return str(path)


def files_under(folder):
    return sorted(
        os.path.relpath(os.path.join(base, name), folder)
        for base, _dirs, names in os.walk(folder)
        for name in names
    )


@pytest.mark.parametrize(
    "name, expected",
    [
        ("a/b/c.json.gz", "a/b/c.json.gz"),
        ("./a//b/./c.json", "a/b/c.json"),
        ("a\\b\\c.json", "a/b/c.json"),
        ("file..with..dots.json", "file..with..dots.json"),
    ],
)
def test_safe_relative_path_accepts_ordinary_names(name, expected):
    assert fetch.safe_relative_path(name) == expected


@pytest.mark.parametrize(
    "name",
    [
        "/etc/cron.d/job",
        "../outside.txt",
        "a/../../outside.txt",
        "a/b/..",
        "..\\outside.txt",
        "C:\\Windows\\x.dll",
        "c:/x",
        "\\\\server\\share\\x",
        "",
        ".",
        "./",
        "a\x00b",
    ],
)
def test_safe_relative_path_rejects_escapes(name):
    with pytest.raises(fetch.UnsafeArchive):
        fetch.safe_relative_path(name)


def test_target_path_stays_inside_the_folder(tmp_path):
    dest = tmp_path / "dest"
    dest.mkdir()
    assert fetch.target_path(str(dest), "a/b.json") == os.path.join(
        os.path.realpath(str(dest)), "a", "b.json"
    )
    outside = tmp_path / "outside"
    outside.mkdir()
    os.symlink(
        str(outside), str(dest / "link")
    )  # a link that was already there must not be followed out
    with pytest.raises(fetch.UnsafeArchive):
        fetch.target_path(str(dest), "link/evil.txt")


def test_good_tar_is_unpacked_with_plain_permissions(tmp_path):
    archive = make_tar(
        tmp_path / "good.tar",
        [
            ("./", "dir", None),
            ("logs", "dir", None),
            ("logs/a.json.gz", "file", b"alpha"),
            ("./logs/deep/b.json", "file", b"beta"),
        ],
    )
    dest = str(tmp_path / "out")
    written = fetch.safe_extract(archive, dest)
    assert sorted(written) == ["logs/a.json.gz", "logs/deep/b.json"]
    assert files_under(dest) == ["logs/a.json.gz", "logs/deep/b.json"]
    with open(os.path.join(dest, "logs", "a.json.gz"), "rb") as handle:
        assert handle.read() == b"alpha"
    mode = stat.S_IMODE(os.stat(os.path.join(dest, "logs", "a.json.gz")).st_mode)
    assert mode & 0o7000 == 0 and mode & 0o111 == 0  # no setuid bit and not executable


def test_compressed_tar_is_supported(tmp_path):
    plain = make_tar(tmp_path / "plain.tar", [("x/data.json", "file", b"{}")])
    packed = str(tmp_path / "packed.tar.gz")
    with open(plain, "rb") as source, open(packed, "wb") as handle:
        import gzip

        handle.write(gzip.compress(source.read()))
    assert fetch.safe_extract(packed, str(tmp_path / "out")) == ["x/data.json"]


@pytest.mark.parametrize(
    "members",
    [
        [("ok.txt", "file", b"fine"), ("/tmp/absolute.txt", "file", b"x")],
        [("ok.txt", "file", b"fine"), ("../escape.txt", "file", b"x")],
        [("ok.txt", "file", b"fine"), ("a/../../escape.txt", "file", b"x")],
        [("ok.txt", "file", b"fine"), ("link", "symlink", "/etc")],
        [("ok.txt", "file", b"fine"), ("inner", "symlink", "ok.txt")],
        [("ok.txt", "file", b"fine"), ("hard", "hardlink", "ok.txt")],
        [("ok.txt", "file", b"fine"), ("pipe", "fifo", None)],
    ],
)
def test_unsafe_tar_is_refused_as_a_whole(tmp_path, members):
    archive = make_tar(tmp_path / "bad.tar", members)
    dest = tmp_path / "out"
    with pytest.raises(fetch.UnsafeArchive):
        fetch.safe_extract(archive, str(dest))
    assert files_under(str(dest)) == []  # not even the harmless member was written
    assert not (tmp_path / "escape.txt").exists()


def test_archive_that_unpacks_too_large_is_refused(tmp_path):
    archive = make_tar(
        tmp_path / "big.tar", [("a.bin", "file", b"x" * 600), ("b.bin", "file", b"y" * 600)]
    )
    with pytest.raises(fetch.UnsafeArchive):
        fetch.safe_extract(archive, str(tmp_path / "out"), max_unpacked_bytes=1000)
    assert files_under(str(tmp_path / "out")) == []
    assert len(fetch.safe_extract(archive, str(tmp_path / "out"), max_unpacked_bytes=1200)) == 2


def test_zip_archives(tmp_path):
    good = str(tmp_path / "good.zip")
    with zipfile.ZipFile(good, "w") as archive:
        archive.writestr("folder/", "")
        archive.writestr("folder/a.json", "{}")
    assert fetch.safe_extract(good, str(tmp_path / "out")) == ["folder/a.json"]

    escaping = str(tmp_path / "escaping.zip")
    with zipfile.ZipFile(escaping, "w") as archive:
        archive.writestr("ok.txt", "fine")
        archive.writestr("../escape.txt", "x")
    linked = str(tmp_path / "linked.zip")
    with zipfile.ZipFile(linked, "w") as archive:
        info = zipfile.ZipInfo("link")
        info.external_attr = (stat.S_IFLNK | 0o777) << 16
        archive.writestr(info, "/etc/hosts")
    absolute = str(tmp_path / "absolute.zip")
    with zipfile.ZipFile(absolute, "w") as archive:
        archive.writestr("/tmp/absolute.txt", "x")
    for number, bad in enumerate((escaping, linked, absolute)):
        dest = str(tmp_path / ("bad-%d" % number))
        with pytest.raises(fetch.UnsafeArchive):
            fetch.safe_extract(bad, dest)
        assert files_under(dest) == []
    assert not (tmp_path / "escape.txt").exists()


def test_something_that_is_not_an_archive(tmp_path):
    path = tmp_path / "notes.txt"
    path.write_text("just text")
    with pytest.raises(fetch.FetchError):
        fetch.safe_extract(str(path), str(tmp_path / "out"))


def test_every_dataset_has_a_source_and_a_licence_note():
    assert set(fetch.DATASETS) == {
        "flaws-cloudtrail",
        "splunk-attack-data-cloud",
        "stratus-detonation-logs",
    }
    for name, spec in fetch.DATASETS.items():
        assert spec["kind"] in ("archive", "github")
        assert spec["about"].startswith("https://") and spec["licence"] and len(spec["terms"]) > 40
        if spec["kind"] == "archive":
            assert (
                spec["url"].startswith("https://") and spec["max_bytes"] >= spec["expected_bytes"]
            )
        note = fetch.licence_note(name, spec)
        assert (
            name in note
            and spec["licence"] in note
            and spec["terms"] in note
            and spec["about"] in note
        )
    flaws = fetch.licence_note("flaws-cloudtrail", fetch.DATASETS["flaws-cloudtrail"])
    assert "None stated" in flaws and "Do not commit" in flaws
    assert "Apache-2.0" in fetch.licence_note(
        "stratus-detonation-logs", fetch.DATASETS["stratus-detonation-logs"]
    )
    assert len(list(fetch.iter_listing())) == 3


def test_default_target_is_the_ignored_data_folder():
    assert fetch.DEFAULT_DEST.replace(os.sep, "/").endswith("bench/data/public")


def test_only_https_is_downloaded(tmp_path):
    for url in ("http://example.com/x.tar", "file:///etc/hosts", "ftp://example.com/x"):
        with pytest.raises(fetch.FetchError):
            fetch.download(url, str(tmp_path / "x"), 1000)
    assert os.listdir(str(tmp_path)) == []


def test_github_addresses_and_path_patterns():
    assert (
        fetch.github_file_url(
            "DataDog/stratus-red-team", "main", "docs/detonation-logs/a b.json", "raw"
        )
        == "https://raw.githubusercontent.com/DataDog/stratus-red-team/main/docs/detonation-logs/a%20b.json"
    )
    assert (
        fetch.github_file_url("splunk/attack_data", "master", "datasets/x.log", "lfs")
        == "https://media.githubusercontent.com/media/splunk/attack_data/master/datasets/x.log"
    )
    import re

    attack = re.compile(fetch.DATASETS["splunk-attack-data-cloud"]["paths"])
    assert attack.search(
        "datasets/attack_techniques/T1078.004/aws_login_failure/aws_cloudtrail_events.json"
    )
    assert attack.search("datasets/attack_techniques/T1110.003/okta_multiple_failed/okta.log")
    assert not attack.search(
        "datasets/attack_techniques/T1003.001/atomic_red_team/windows-sysmon.log"
    )
    stratus = re.compile(fetch.DATASETS["stratus-detonation-logs"]["paths"])
    assert stratus.search("docs/detonation-logs/aws.exfiltration.s3-backdoor-bucket-policy.json")
    assert not stratus.search("docs/detonation-logs/nested/x.json")


def test_fetch_dataset_writes_the_note_and_record_and_is_not_repeated(tmp_path, monkeypatch):
    calls = []

    def fake_fetch(spec, folder):
        calls.append(folder)
        os.makedirs(os.path.join(folder, "files"))
        return {"downloads": [{"url": spec["url"], "bytes": 10, "sha256": "0" * 64}], "files": 1}

    monkeypatch.setattr(fetch, "fetch_archive", fake_fetch)
    dest = str(tmp_path / "public")
    record = fetch.fetch_dataset("flaws-cloudtrail", dest)
    folder = os.path.join(dest, "flaws-cloudtrail")
    assert (
        record["licence"] == "None stated"
        and record["bytes"] == 10
        and "already_present" not in record
    )
    assert sorted(os.listdir(folder)) == ["LICENCE-NOTE.txt", "fetch.json", "files"]
    again = fetch.fetch_dataset("flaws-cloudtrail", dest)
    assert again["already_present"] is True and len(calls) == 1
    fetch.fetch_dataset("flaws-cloudtrail", dest, force=True)
    assert len(calls) == 2
    with pytest.raises(fetch.FetchError):
        fetch.fetch_dataset("no-such-dataset", dest)


def test_listing_does_not_use_the_network(capsys):
    assert fetch.main(["--list"]) == 0
    out = capsys.readouterr().out
    assert "flaws-cloudtrail" in out and "Apache-2.0" in out
