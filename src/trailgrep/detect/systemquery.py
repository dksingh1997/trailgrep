"""The queries the detection service runs for itself.

A scheduled rule run, the history a first-seen rule reads, the sample events of an alert
and the checks the service starts on its own (after a threat-intelligence refresh) are run
as the system: over all of the data, with nobody's restriction filter or masked fields.
They go through the layer a search, a rule test and a backtest go through
(`trailgrep.server.scoped.run_scoped`), so that all of them answer from the same events:

- events whose deletion is pending are left out. An administrator who deletes events
  hides them at once and the engine removes them later (`trailgrep.lifecycle`). Until then
  a rule must not raise an alert from them;
- a query reads the ordinary indexes, and a built-in index (`_audit`, `_usage`,
  `_detections`) only when it names it.

    run = system_runner(app)
    result = run(query, app.engine, start, end, 1000, max_scan=200000, lookups=tables,
                 now=end)

`system_runner` returns None for an app without an access layer (a stand-in in a unit
test): there is no scope to run in and nothing can be pending, so the caller asks the
engine directly.

It fails closed. When a deletion is pending and what to leave out cannot be worked out,
the query is not run and the error says so; a rule run that fails is tried again at the
next tick.
"""

from __future__ import annotations

import time
from typing import Any, Callable, List, Optional, Tuple

__all__ = ["system_runner", "PendingDeletions", "CHECK_SECONDS"]

#: How long "nothing is pending" is believed while the lifecycle service is not loaded
#: and the answer comes from the store. A deletion that is asked for loads the service,
#: and from then on the service answers, at once.
CHECK_SECONDS = 5.0


class PendingDeletions(object):
    """Whether the app has a deletion the engine has not applied yet, and the filters
    of those deletions for the indexes a query reads."""

    def __init__(self, app: Any) -> None:
        self.app = app
        self._checked: Optional[Tuple[float, bool]] = None

    def any(self) -> bool:
        services = getattr(self.app, "services", None) or {}
        deletions = getattr(services.get("lifecycle"), "deletions", None)
        if deletions is not None:
            return bool(deletions.any_pending())
        # The lifecycle service is not loaded. What an earlier run of the server was
        # asked to delete is still in the store, and is still to be hidden.
        store = getattr(self.app, "store", None)
        if store is None:
            return False
        now = time.monotonic()
        held = self._checked
        if held is not None and held[0] > now:
            return held[1]
        from trailgrep.lifecycle.deletions import SETTING
        value = store.get_setting(SETTING, None)
        items = value.get("items") if isinstance(value, dict) else None
        found = any(isinstance(item, dict) and item.get("state") == "pending"
                    for item in items or [])
        self._checked = (now + CHECK_SECONDS, found)
        return found

    def exclusions(self) -> Optional[Callable[[List[str]], Any]]:
        """What `run_scoped` asks for every query, or None when nothing is pending."""
        if not self.any():
            return None
        from trailgrep import lifecycle
        app = self.app
        return lambda names: lifecycle.exclusion_groups(names, app=app)


def system_runner(app: Any) -> Optional[Callable[..., Any]]:
    """`run(query, engine, start, end, limit, max_scan=..., lookups=..., now=...,
    after=...)` for the detection service's own queries, or None for an app without an
    access layer. `after` is the cursor of an earlier result of the same query: the
    evaluator reads a window on with it past the most events one read returns.

    query: a parsed query. engine: the search engine to ask. The rest is what
    `trailgrep.query.execute` takes. Returns a `trailgrep.query.Result`."""
    context = getattr(getattr(app, "access", None), "context", None)
    if not callable(context):
        return None
    from trailgrep.server.admission import SystemAdmission
    gate = getattr(app, "system_search_admission", None)
    if gate is None:  # An embedded app can supply access without the server's admission gates.
        gate = SystemAdmission(getattr(app, "config", {}) or {})
    pending = PendingDeletions(app)
    held: List[Any] = []

    def scope() -> Any:
        if not held:
            from trailgrep.auth import Principal
            held.append(context(Principal.system()).scope)
        return held[0]

    def run(query: Any, engine: Any, start: Any, end: Any, limit: int,
            max_scan: int = 200000, lookups: Any = None, now: Any = None,
            after: Any = None) -> Any:
        from trailgrep.query import execute, parse
        from trailgrep.server.scoped import run_scoped
        with gate.slot():
            return run_scoped(query, engine, scope(), execute, start, end, limit=limit,
                              max_scan=max_scan, lookups=lookups, now=now, parse=parse,
                              exclusions=pending.exclusions(), after=after)

    return run
