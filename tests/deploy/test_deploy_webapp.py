"""Every install path leaves the web app where the server looks for it.

The server finds the web app in the `web/` folder next to `src/` (the default of its
`web_dir` setting). A plain `pip install` copies the package into the virtual environment,
away from `web/`, so the image, the installer, the docs and the systemd notes all install
in editable mode from a tree that holds both folders. No setting outside the specs is
used for this.
"""

import os
import re
import subprocess
import sys

import pytest

import deploy_testlib as lib

DOCKER = os.path.join(lib.DEPLOY, "docker")
DOCKERFILE = lib.read(os.path.join(DOCKER, "Dockerfile"))
APP_DIR = "/opt/trailgrep/app"

#: Files that tell a person to install the project with pip.
INSTALL_TEXTS = (
    os.path.join(lib.DEPLOY, "local", "install.sh"),
    os.path.join(lib.DEPLOY, "systemd", "README.md"),
    os.path.join(lib.DOCS, "local-quick-start.md"),
    os.path.join(lib.DOCS, "upgrade-and-backup.md"),
)


def stages():
    """The Dockerfile split into its build stages, comments removed."""
    body = re.sub(r"(?m)^\s*#.*\n", "", DOCKERFILE)
    return [part for part in re.split(r"(?m)^(?=FROM )", body) if part.startswith("FROM ")]


def test_image_keeps_web_next_to_src():
    _, build, runtime = stages()
    assert re.findall(r"(?m)^WORKDIR (\S+)$", build) == [APP_DIR]
    copies = dict(re.findall(r"(?m)^COPY (\S+) (\S+)$", build))
    assert copies["src"] == "./src" and copies["web"] == "./web"
    assert os.path.isfile(os.path.join(lib.ROOT, "web", "index.html"))
    # An editable install records the absolute path of src/, so the tree has to sit at
    # the same path in the image that runs.
    assert "COPY --from=build /opt/trailgrep /opt/trailgrep\n" in runtime
    assert APP_DIR.startswith("/opt/trailgrep/")


def test_image_holds_everything_the_package_build_names():
    """The package build fails on a folder of its force-include table that is not there
    (found when the image was first built, on 26 December 2026)."""
    head = r"^\[tool\.hatch\.build\.targets\.wheel\.force-include\]\n"
    table = re.search(r"(?ms)" + head + r"(.*?)(?=^\[)",
                      lib.read(os.path.join(lib.ROOT, "pyproject.toml"))).group(1)
    named = set(source.split("/")[0] for source in re.findall(r'(?m)^"([^"]+)" = ', table))
    assert {"rules", "skills", "web"} <= named
    _, build, _ = stages()
    copied = set(re.findall(r"(?m)^COPY (\S+) \./\S+$", build))
    assert named <= copied, "not copied into the image: %s" % sorted(named - copied)
    for folder in named:
        assert os.path.isdir(os.path.join(lib.ROOT, folder))


def test_image_puts_the_native_reader_where_the_package_looks_first():
    """The first stage builds the chunk reader written in Rust; the image that runs has
    the library in the `_native` folder of the package, the first place
    `trailgrep.engine.chunk.native` looks in, under a name it looks for."""
    native, build, runtime = stages()
    assert native.startswith("FROM rust:") and " AS native\n" in native
    assert re.findall(r"(?m)^COPY (.+) (\S+)$", native) == [
        ("native/Cargo.toml native/Cargo.lock", "./"),
        ("native/trailgrep-core", "./trailgrep-core")]
    for name in ("Cargo.toml", "Cargo.lock", "trailgrep-core"):
        assert os.path.exists(os.path.join(lib.ROOT, "native", name))
    assert "cargo build --release --locked" in native
    assert "cargo" not in build and "cargo" not in runtime, "the image that runs has no toolchain"
    joined = runtime.replace("\\\n", " ")
    copied = re.search(r"(?m)^COPY --from=native (\S+)\s+(\S+)$", joined)
    assert copied, "the runtime stage does not take the library"
    assert copied.group(1).endswith("/target/release/libtrailgrep_core.so")
    assert copied.group(2) == APP_DIR + "/src/trailgrep/_native/libtrailgrep_core.so"
    wrapper = lib.read(os.path.join(lib.ROOT, "src", "trailgrep", "engine", "chunk", "native.py"))
    assert '"libtrailgrep_core.so"' in wrapper and '"_native"' in wrapper


def test_image_installs_in_editable_mode():
    installs = re.findall(r"pip install --no-cache-dir (.+?);", DOCKERFILE)
    assert installs == ['--editable ".[${EXTRAS}]"', "--editable ."]
    assert "TRAILGREP_WEB_DIR" not in DOCKERFILE, "that setting is not in the specs"


def test_context_holds_the_web_app_without_its_development_helpers():
    rules = [line for line in lib.read(os.path.join(DOCKER, "Dockerfile.dockerignore")).split("\n")
             if line and not line.startswith("#")]
    assert rules.index("!web") < rules.index("web/mock"), "a later rule wins"
    for helper in ("web/mock", "web/mockgen", "web/*.py"):
        assert helper in rules
    # Nothing the browser loads lives in the excluded folders.
    web = os.path.join(lib.ROOT, "web")
    page = lib.read(os.path.join(web, "index.html"))
    assert not re.search(r"""(?:src|href)=["'][^"']*mock""", page)
    static = lib.read(os.path.join(lib.ROOT, "src", "trailgrep", "server", "static.py"))
    assert re.search(r'PRIVATE_FOLDERS = \([^)]*"mock"', static), \
        "the server is expected to refuse the mock folder"
    assert '".py"' not in static, "the server is expected not to serve Python files"


@pytest.mark.parametrize("path", INSTALL_TEXTS, ids=[os.path.basename(os.path.dirname(p)) + "/"
                                                      + os.path.basename(p) for p in INSTALL_TEXTS])
def test_install_instructions_use_editable_mode(path):
    commands = [line.strip() for line in lib.read(path).split("\n")
                if re.search(r"\bpip install\b", line) and "`" not in line]
    assert commands, "no install command found in %s" % path
    for command in commands:
        assert re.search(r"pip install -e \S+$", command), command


def test_systemd_notes_install_from_a_tree_the_unit_can_read():
    readme = lib.read(os.path.join(lib.DEPLOY, "systemd", "README.md"))
    assert "cp -R /path/to/trailgrep %s\n" % APP_DIR in readme
    assert "/opt/trailgrep/venv/bin/pip install -e %s\n" % APP_DIR in readme
    unit = lib.read(os.path.join(lib.DEPLOY, "systemd", "trailgrep.service"))
    assert "ProtectHome=true" in unit and "ExecStart=/opt/trailgrep/venv/bin/trailgrep serve" in unit


def test_server_finds_the_web_app_next_to_src(tmp_path):
    """Run the server's own default lookup on a tree shaped like the one in the image."""
    config = os.path.join(lib.ROOT, "src", "trailgrep", "server", "config.py")
    if not os.path.isfile(config) or "def default_web_dir" not in lib.read(config):
        pytest.skip("the server no longer has default_web_dir; review the install layout")
    app = tmp_path / "app"
    (app / "web").mkdir(parents=True)
    (app / "web" / "index.html").write_text("<!doctype html>\n", encoding="utf-8")
    os.symlink(os.path.join(lib.ROOT, "src"), str(app / "src"))
    script = ("import sys; sys.path.insert(0, sys.argv[1]); "
              "from trailgrep.server.config import default_web_dir; print(default_web_dir())")
    result = subprocess.run([sys.executable, "-c", script, str(app / "src")],
                            stdout=subprocess.PIPE, stderr=subprocess.PIPE,
                            universal_newlines=True, cwd=str(tmp_path))
    assert result.returncode == 0, result.stderr
    assert result.stdout.strip() == str(app / "web")
