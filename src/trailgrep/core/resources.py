"""Where the folders shipped beside the code are: `rules/`, `web/` and `skills/`.

    from trailgrep.core.resources import shipped_dir
    rules = shipped_dir("rules")           # a path, or None when the folder is not there

In a source checkout they sit next to `src/`. A wheel carries a copy inside the package,
under `trailgrep/_bundled/` (see `[tool.hatch.build.targets.wheel.force-include]` in
`pyproject.toml`), so an installed server finds its rule packs and web app without a
checkout and without any setting.
"""

import os
from typing import Optional

__all__ = ["shipped_dir", "SHIPPED"]

#: The folders a wheel carries. `tests/core/test_core_resources.py` holds `pyproject.toml`
#: to this list.
SHIPPED = ("rules", "web", "skills")

_PACKAGE = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))  # .../trailgrep
_PARENT = os.path.dirname(_PACKAGE)                                      # .../src in a checkout


def shipped_dir(name: str, package_dir: Optional[str] = None) -> Optional[str]:
    """The shipped folder `name`, or None when neither place has it.

    A checkout wins over a bundled copy, so editing `rules/` or `web/` in a checkout takes
    effect at once. The checkout is only looked at when the package really sits in a folder
    named `src`; an installed package never picks up a stray `rules/` beside `site-packages`.
    `package_dir` is for tests.
    """
    package = os.path.abspath(package_dir) if package_dir else _PACKAGE
    parent = os.path.dirname(package)
    candidates = []
    if os.path.basename(parent) == "src":
        candidates.append(os.path.join(os.path.dirname(parent), name))
    candidates.append(os.path.join(package, "_bundled", name))
    for candidate in candidates:
        if os.path.isdir(candidate):
            return candidate
    return None
