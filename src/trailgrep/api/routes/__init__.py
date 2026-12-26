"""Route modules. Each module in this package defines `register(router)`.

`load_all(router)` imports every module here and calls its `register`. A module that fails
to import is reported and skipped, so one broken feature does not take the API down.
"""

from __future__ import annotations

import importlib
import pkgutil
from typing import Any, Callable, Dict, Optional

__all__ = ["load_all"]


def load_all(router: Any, log: Optional[Callable[[str], None]] = None,
             strict: bool = False) -> Dict[str, str]:
    """Register every route module. Returns `{module name: "ok" or the error}`.

    With `strict=True` the first failure is raised (tests use this).
    """
    report: Dict[str, str] = {}
    for info in sorted(pkgutil.iter_modules(__path__), key=lambda item: item.name):
        if info.name.startswith("_"):
            continue
        name = "%s.%s" % (__name__, info.name)
        try:
            module = importlib.import_module(name)
            register = getattr(module, "register", None)
            if register is None:
                raise AttributeError("%s has no register(router)" % name)
            register(router)
            report[info.name] = "ok"
        except Exception as err:  # noqa: BLE001
            if strict:
                raise
            report[info.name] = "%s: %s" % (type(err).__name__, err)
            if log is not None:
                log("route module %s was skipped: %s: %s" % (name, type(err).__name__, err))
    return report
