"""The long-lived object behind the query endpoints (docs/spec/server.md, section 4).

    NAME = "queryapi"; create(app) -> QueryApi; the scheduler calls tick(now)

The routes reach it with `get(app)`, which creates it on first use when the server did
not load it as a service. Then nothing calls `tick`, and expired query jobs are removed
when they are next asked for instead of on a schedule.
"""

import threading
from typing import Any, Dict, List, Optional

from .fields import FieldCatalogue
from .indexes import IndexManager
from .jobs import JobManager
from .saved import History, SavedQueries, owner_of
from .suggest import RecentFields, Suggester, query_fields
from .tail import Tail

NAME = "queryapi"
TICK_SECONDS = 60

_CREATE = threading.Lock()


class QueryApi(object):
    def __init__(self, app: Any, workers: int = 2):
        # Every query made from here leaves out events whose deletion is pending.
        from ..lifecycle.guard import wrap
        app = wrap(app)
        self.app = app
        self.catalogue = FieldCatalogue()
        self.recent = RecentFields()
        self.suggester = Suggester(self.catalogue)
        self.history = History(app)
        self.saved = SavedQueries(app)
        self.jobs = JobManager(app, workers)
        self.indexes = IndexManager(app, self.catalogue)
        self.tail = Tail(app)

    def remember(self, principal: Any, text: str, start: Any, end: Any,
                 meta: Optional[Dict[str, Any]] = None, source: str = "api",
                 how: str = "query", parsed: Any = None) -> None:
        """Note a query that ran: in the caller's history and in their recent fields."""
        self.history.record(principal, text, start, end, meta, source, how)
        if parsed is not None:
            self.recent.note(owner_of(principal), query_fields(parsed))

    def recent_fields(self, principal: Any) -> List[str]:
        """The caller's recently used fields, newest first. After a restart the first
        call reads them back from the stored history."""
        owner = owner_of(principal)
        if not self.recent.known(owner):
            self.recent.note(owner, self.history.recent_fields(principal))
        return self.recent.get(owner)

    def tick(self, now: float) -> None:
        self.jobs.tick(now)
        self.tail.tick(now)

    def stop(self) -> None:
        self.jobs.stop()


def create(app: Any) -> QueryApi:
    return QueryApi(app)


def get(app: Any) -> QueryApi:
    service = app.services.get(NAME)
    if service is None:
        with _CREATE:
            service = app.services.get(NAME)
            if service is None:
                service = app.services[NAME] = create(app)
    return service
