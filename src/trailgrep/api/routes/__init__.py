"""Route modules. Each module in this package defines `register(router)`.

`load_all(router)` imports every module here and calls its `register`. A module that fails
to import is reported and skipped, so one broken feature does not take the API down.

Two failures are not skipped: the folder of this package cannot be listed, so that no
route module is found at all, and a module of `REQUIRED` does not load. A server that
went on would say that it is running and answer 404 to every sign-in. `load_all`
raises `RoutesMissing` for both, and the server does not start.
"""

from __future__ import annotations

import importlib
import os
import pkgutil
from typing import Any, Callable, Dict, List, Optional

__all__ = ["REQUIRED", "RoutesMissing", "load_all"]

#: The modules no use of the server does without: liveness and status (`core`), and
#: sign-in, first-run setup and the caller's own identity (`auth`).
REQUIRED = ("auth", "core")


class RoutesMissing(RuntimeError):
    """No route module was found, or one the server cannot be used without is missing."""


def _names() -> List[str]:
    """The route modules of this package by name, in the order they are loaded.

    `pkgutil` answers a folder that cannot be read with no modules and no error, as the
    import system does. Here that is an error, and it says why the folder gave nothing."""
    names = sorted(info.name for info in pkgutil.iter_modules(__path__)
                   if not info.name.startswith("_"))
    if names:
        return names
    reasons = []
    for folder in __path__:
        try:
            os.listdir(folder)
            reasons.append("%s holds no route module" % folder)
        except OSError as err:
            reasons.append("%s cannot be read (%s)" % (folder, err.strerror or err))
    raise RoutesMissing("No route module was found, so the server would have no endpoint "
                        "at all: %s." % "; ".join(reasons))


def load_all(router: Any, log: Optional[Callable[[str], None]] = None,
             strict: bool = False) -> Dict[str, str]:
    """Register every route module. Returns `{module name: "ok" or the error}`.

    With `strict=True` the first failure is raised (tests use this). Without it a
    module that fails is skipped, unless it is one of `REQUIRED` or no module is found
    at all: then `RoutesMissing` is raised.
    """
    report: Dict[str, str] = {}
    for short in _names():
        name = "%s.%s" % (__name__, short)
        try:
            module = importlib.import_module(name)
            register = getattr(module, "register", None)
            if register is None:
                raise AttributeError("%s has no register(router)" % name)
            register(router)
            report[short] = "ok"
        except Exception as err:  # noqa: BLE001
            if strict:
                raise
            report[short] = "%s: %s" % (type(err).__name__, err)
            if log is not None:
                log("route module %s was skipped: %s: %s" % (name, type(err).__name__, err))
    missing = ["%s (%s)" % (short, report.get(short, "it is not in the package"))
               for short in REQUIRED if report.get(short) != "ok"]
    if missing:
        raise RoutesMissing("A route module that every use of the server needs did not "
                            "load: %s." % "; ".join(missing))
    return report
