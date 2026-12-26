"""The `cases` service. See docs/spec/server.md, section 4."""

from typing import Any

from .manager import CaseManager

NAME = "cases"


def create(app: Any) -> CaseManager:
    return CaseManager(app.store, now=app.now, services=app.services)
