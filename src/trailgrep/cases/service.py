"""The `cases` service. See docs/spec/server.md, section 4."""

from typing import Any

from .manager import CaseManager

NAME = "cases"
#: A tick is a few pages of the check that every alert is in the case it names and in
#: no other (`links.py`). The check ends a while after the start, and the ticks after
#: that do nothing.
TICK_SECONDS = 60


def create(app: Any) -> CaseManager:
    return CaseManager(app.store, now=app.now, services=app.services,
                       log=getattr(app, "log", None))
