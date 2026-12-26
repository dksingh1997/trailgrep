"""The `entities` service. See docs/spec/server.md, section 4."""

from typing import Any

from .manager import EntityService

NAME = "entities"


def create(app: Any) -> EntityService:
    return EntityService(app.store, now=app.now, services=app.services)
