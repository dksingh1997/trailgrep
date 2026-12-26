"""install.sh: syntax, safety rules and an offline run with a stand-in archive.

No test here touches the network. The download step is replaced by `--archive`, which
install.sh verifies exactly like a downloaded file.
"""

import hashlib
import io
import os
import re
import stat
import subprocess
import sys
import tarfile

import pytest

import deploy_testlib as lib

LOCAL = os.path.join(lib.DEPLOY, "local")
INSTALL = os.path.join(LOCAL, "install.sh")
CHECKSUMS = os.path.join(LOCAL, "quickwit-0.9.3.sha256")
SHELL_FILES = lib.walk(lib.DEPLOY, (".sh", ".sh.tftpl"))

ASSETS = (
    "quickwit-v0.9.3-aarch64-apple-darwin.tar.gz",
    "quickwit-v0.9.3-aarch64-unknown-linux-gnu.tar.gz",
    "quickwit-v0.9.3-x86_64-apple-darwin.tar.gz",
    "quickwit-v0.9.3-x86_64-unknown-linux-gnu.tar.gz",
)


def code_lines(text):
    """Script lines that are not comments."""
    return [line for line in text.split("\n") if not line.lstrip().startswith("#")]


def run_install(args, tmp_path, **env):
    environ = {
        "PATH": os.environ.get("PATH", "/usr/bin:/bin"),
        "HOME": str(tmp_path / "home"),
        "PYTHON": sys.executable,
        "LC_ALL": "C",
    }
    environ.update(env)
    return subprocess.run(
        ["bash", INSTALL] + list(args), cwd=str(tmp_path), env=environ,
        stdout=subprocess.PIPE, stderr=subprocess.PIPE, universal_newlines=True, timeout=120,
    )


def platform_asset():
    system = {"Darwin": "apple-darwin", "Linux": "unknown-linux-gnu"}[os.uname().sysname]
    machine = {"arm64": "aarch64", "aarch64": "aarch64",
               "x86_64": "x86_64", "amd64": "x86_64"}[os.uname().machine]
    return "quickwit-v0.9.3-%s-%s.tar.gz" % (machine, system)


def make_archive(path, payload="echo 'Quickwit 0.9.3 (stand-in for tests)'"):
    """A tarball with the layout of a Quickwit release and a shell script as the binary."""
    script = ("#!/bin/sh\n%s\n" % payload).encode()
    config = b"version: 0.8\n"
    with tarfile.open(str(path), "w:gz") as archive:
        for name, data, mode in (
            ("quickwit-v0.9.3/quickwit", script, 0o755),
            ("quickwit-v0.9.3/config/quickwit.yaml", config, 0o644),
        ):
            info = tarfile.TarInfo(name)
            info.size = len(data)
            info.mode = mode
            archive.addfile(info, io.BytesIO(data))
    with open(str(path), "rb") as handle:
        return hashlib.sha256(handle.read()).hexdigest()


def write_checksums(path, digest):
    path.write_text("# test digests\n%s  %s\n" % (digest, platform_asset()))


@pytest.mark.parametrize("path", SHELL_FILES, ids=[lib.rel(p) for p in SHELL_FILES])
def test_shell_scripts_pass_bash_n(path):
    if path.endswith(".tftpl"):
        pytest.skip("Terraform template, checked in test_deploy_terraform.py")
    result = subprocess.run(["bash", "-n", path], stdout=subprocess.PIPE,
                            stderr=subprocess.PIPE, universal_newlines=True)
    assert result.returncode == 0, result.stderr


def test_install_script_is_executable_and_strict():
    text = lib.read(INSTALL)
    assert text.startswith("#!/usr/bin/env bash\n")
    assert os.stat(INSTALL).st_mode & stat.S_IXUSR, "install.sh must be executable"
    assert "set -euo pipefail" in text


def test_install_script_never_uses_sudo_or_system_paths():
    code = "\n".join(code_lines(lib.read(INSTALL)))
    assert not re.search(r"\bsudo\b", code), "install.sh must never use sudo"
    assert not re.search(r"\b(doas|su -|pkexec)\b", code)
    for forbidden in ("/usr/local", "/etc/", "/opt/", "apt-get", "brew ", "yum ", "dnf "):
        assert forbidden not in code, "install.sh must not touch %s" % forbidden
    assert "| sh" not in code and "| bash" not in code, "no piping downloads into a shell"


def test_install_script_downloads_over_https_only():
    code = "\n".join(code_lines(lib.read(INSTALL)))
    urls = re.findall(r"[a-z]+://[^\s\"']+", code)
    assert urls and all(url.startswith("https://") or url.startswith("http://127.0.0.1")
                        for url in urls), urls
    assert "--proto '=https'" in code
    assert "github.com/quickwit-oss/quickwit/releases/download" in code


def test_install_script_verifies_before_it_unpacks_or_runs():
    text = lib.read(INSTALL)
    verify = text.index('if [ "${actual}" != "${expected}" ]')
    unpack = text.index("tar -xzf")
    run = text.index('"${binary}" --version')
    assert verify < unpack < run


def test_install_script_uses_only_spec_variables():
    used = lib.used_variables(lib.read(INSTALL))
    assert used <= lib.spec_variables(), sorted(used - lib.spec_variables())


def test_pinned_digest_file_covers_every_platform():
    entries = {}
    for line in lib.read(CHECKSUMS).split("\n"):
        if line and not line.startswith("#"):
            digest, name = line.split()
            entries[name] = digest
    assert set(entries) == set(ASSETS)
    for name, digest in entries.items():
        assert re.match(r"^[0-9a-f]{64}$", digest), name
    assert len(set(entries.values())) == len(entries)


def test_dry_run_changes_nothing(tmp_path):
    result = run_install(["--dry-run", "--install-dir", str(tmp_path / "opt"),
                          "--data-dir", str(tmp_path / "data")], tmp_path)
    assert result.returncode == 0, result.stderr
    assert platform_asset() in result.stdout
    assert "https://github.com/quickwit-oss/quickwit/releases/download/v0.9.3/" in result.stdout
    assert re.search(r"sha256:\s+[0-9a-f]{64}", result.stdout)
    assert not (tmp_path / "opt").exists() and not (tmp_path / "data").exists()


def test_unknown_option_is_rejected(tmp_path):
    result = run_install(["--frobnicate"], tmp_path)
    assert result.returncode != 0
    assert "unknown option" in result.stderr


def test_old_python_is_reported(tmp_path):
    fake = tmp_path / "bin"
    fake.mkdir()
    for name in ("python3", "python"):
        script = fake / name
        script.write_text("#!/bin/sh\nexit 1\n")
        script.chmod(0o755)
    result = run_install(["--dry-run"], tmp_path, PATH="%s:/usr/bin:/bin" % fake, PYTHON="")
    if result.returncode == 0:
        pytest.skip("another python 3.9+ is reachable through /usr/bin")
    assert "Python 3.9 or later was not found" in result.stderr


def test_offline_install_verifies_runs_and_is_repeatable(tmp_path):
    archive = tmp_path / platform_asset()
    digest = make_archive(archive)
    sums = tmp_path / "sums.sha256"
    write_checksums(sums, digest)
    args = ["--archive", str(archive), "--checksums", str(sums),
            "--install-dir", str(tmp_path / "opt"), "--data-dir", str(tmp_path / "data")]

    first = run_install(args, tmp_path)
    assert first.returncode == 0, first.stdout + first.stderr
    assert "SHA-256 verified: %s" % digest in first.stdout
    assert "Engine reports: Quickwit 0.9.3 (stand-in for tests)" in first.stdout
    binary = tmp_path / "opt" / "quickwit-v0.9.3" / "quickwit"
    assert binary.exists()
    assert (tmp_path / "opt" / "quickwit-v0.9.3" / ".trailgrep-verified").read_text().strip() == digest
    assert (tmp_path / "data" / "engine").is_dir()
    assert stat.S_IMODE(os.stat(str(tmp_path / "data")).st_mode) == 0o700
    launcher = tmp_path / "opt" / "bin" / "trailgrep-engine"
    assert os.access(str(launcher), os.X_OK)
    launcher_text = launcher.read_text()
    assert "QW_DATA_DIR=" in launcher_text and str(binary) in launcher_text
    for command in ("trailgrep doctor", "trailgrep demo", "trailgrep serve"):
        assert command in first.stdout
    leftovers = [p.name for p in (tmp_path / "opt").iterdir() if p.name.startswith(".install")]
    assert leftovers == [], "temporary folders must be removed"

    # A second run finds the verified install, downloads nothing and keeps user data.
    (tmp_path / "data" / "trailgrep.db").write_text("keep me")
    before = os.stat(str(binary)).st_mtime_ns
    archive.unlink()
    second = run_install(args, tmp_path)
    assert second.returncode == 0, second.stdout + second.stderr
    assert "already installed and verified" in second.stdout
    assert os.stat(str(binary)).st_mtime_ns == before
    assert (tmp_path / "data" / "trailgrep.db").read_text() == "keep me"


def test_tampered_archive_is_refused_and_never_run(tmp_path):
    archive = tmp_path / platform_asset()
    canary = tmp_path / "canary"
    make_archive(archive, payload="touch '%s'" % canary)
    sums = tmp_path / "sums.sha256"
    write_checksums(sums, "0" * 64)
    result = run_install(["--archive", str(archive), "--checksums", str(sums),
                          "--install-dir", str(tmp_path / "opt"),
                          "--data-dir", str(tmp_path / "data")], tmp_path)
    assert result.returncode != 0
    assert "checksum mismatch" in result.stderr
    assert not canary.exists(), "the binary of a mismatched archive must not run"
    assert not (tmp_path / "opt" / "quickwit-v0.9.3").exists()
    assert not (tmp_path / "data").exists()
    assert [p.name for p in (tmp_path / "opt").iterdir()] == []


def test_pinned_digests_are_enforced_by_default(tmp_path):
    # With the real digest file, a stand-in archive must be rejected.
    archive = tmp_path / platform_asset()
    make_archive(archive)
    result = run_install(["--archive", str(archive), "--install-dir", str(tmp_path / "opt"),
                          "--data-dir", str(tmp_path / "data")], tmp_path)
    assert result.returncode != 0
    assert "checksum mismatch" in result.stderr


def test_missing_digest_entry_is_an_error(tmp_path):
    sums = tmp_path / "sums.sha256"
    sums.write_text("%s  some-other-file.tar.gz\n" % ("a" * 64))
    result = run_install(["--dry-run", "--checksums", str(sums)], tmp_path)
    assert result.returncode != 0
    assert "no SHA-256 digest" in result.stderr
