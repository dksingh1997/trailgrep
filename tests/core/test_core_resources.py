"""The folders shipped beside the code are found in a checkout and in an installed wheel."""

import os
import re

from trailgrep.core import resources

ROOT = os.path.dirname(os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

# Top-level entries of web/ that only the development servers use.
WEB_DEV_ONLY = {"README.md", "dev_server.py", "mock", "mock_api.py", "mock_matcher.py",
                "mock_query.py", "mockgen", "__pycache__"}


def force_include():
    """`source -> target` pairs of the wheel's force-include table in pyproject.toml."""
    text = open(os.path.join(ROOT, "pyproject.toml"), encoding="utf-8").read()
    block = re.search(r"\[tool\.hatch\.build\.targets\.wheel\.force-include\]\n(.*?)(?:\n\[|\Z)",
                      text, re.S)
    assert block, "pyproject.toml has no wheel force-include table"
    return dict(re.findall(r'^"([^"]+)"\s*=\s*"([^"]+)"', block.group(1), re.M))


def make(tmp_path, *parts):
    path = tmp_path.joinpath(*parts)
    path.mkdir(parents=True)
    return str(path)


def test_checkout_folders_are_found():
    for name in resources.SHIPPED:
        assert resources.shipped_dir(name) == os.path.join(ROOT, name)


def test_installed_package_uses_the_bundled_copy(tmp_path):
    package = make(tmp_path, "site-packages", "trailgrep")
    bundled = make(tmp_path, "site-packages", "trailgrep", "_bundled", "rules")
    assert resources.shipped_dir("rules", package_dir=package) == bundled
    assert resources.shipped_dir("web", package_dir=package) is None


def test_installed_package_ignores_a_stray_folder_beside_site_packages(tmp_path):
    package = make(tmp_path, "lib", "site-packages", "trailgrep")
    make(tmp_path, "lib", "rules")
    assert resources.shipped_dir("rules", package_dir=package) is None


def test_checkout_wins_over_a_bundled_copy(tmp_path):
    package = make(tmp_path, "repo", "src", "trailgrep")
    make(tmp_path, "repo", "src", "trailgrep", "_bundled", "rules")
    checkout = make(tmp_path, "repo", "rules")
    assert resources.shipped_dir("rules", package_dir=package) == checkout


def test_wheel_carries_every_shipped_folder():
    table = force_include()
    for source, target in table.items():
        assert os.path.exists(os.path.join(ROOT, source)), source + " is not in the checkout"
        assert target == "trailgrep/_bundled/" + source, (source, target)
    for name in resources.SHIPPED:
        assert any(source == name or source.startswith(name + "/") for source in table), name


def test_wheel_carries_the_whole_web_app():
    """A new top-level entry in web/ is either shipped or listed as development-only."""
    table = force_include()
    shipped = {source.split("/", 1)[1] for source in table if source.startswith("web/")}
    assert "index.html" in shipped
    for entry in os.listdir(os.path.join(ROOT, "web")):
        if entry.startswith("."):
            continue
        assert entry in shipped or entry in WEB_DEV_ONLY, (
            "web/%s is neither in the wheel nor listed as development-only" % entry)
