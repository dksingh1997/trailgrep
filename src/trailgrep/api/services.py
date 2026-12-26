"""The service registry. See docs/spec/server.md, section 4.

A service is the long-lived object behind a feature: the detection evaluator, the case
manager, the health monitor. A feature package exposes it through a module
`trailgrep/<feature>/service.py`:

    NAME = "cases"                       # app.service("cases")
    TICK_SECONDS = 60                    # optional: call service.tick(now) this often
    def create(app): return CaseManager(app.store, ...)

The service object may define `start()`, `stop()` and `tick(now)`. The server calls `tick`
from its scheduler; tests call it directly with a chosen `now`.
"""

from __future__ import annotations

import importlib
from typing import Any, Callable, Dict, List, Optional, Tuple

__all__ = ["SERVICE_MODULES", "load_services", "ServiceEntry"]

#: Import order is creation order: later services may use earlier ones.
SERVICE_MODULES: Tuple[str, ...] = (
    "trailgrep.sysindex.service",     # _audit, _usage, _detections writers
    "trailgrep.lookups.service",      # lookup tables
    "trailgrep.queryapi.service",     # search, field catalogue, jobs, saved queries
    "trailgrep.lifecycle.service",    # retention, legal hold, deletions, ingest budget
    "trailgrep.connections.service",  # connections, collectors, ingest runners
    "trailgrep.intake.service",       # syslog listeners; the OTLP and Elasticsearch doors
    "trailgrep.detect.service",       # rules, stream matcher, evaluator, alerts
    "trailgrep.cases.service",        # cases
    "trailgrep.entities.service",     # entity summaries and timelines
    "trailgrep.health.service",       # source, rule and sink health
    "trailgrep.dashboards.service",   # dashboards and saved queries
    "trailgrep.reports.service",      # scheduled reports
    "trailgrep.compliance.service",   # compliance packs and evidence
    "trailgrep.respond.service",      # response playbooks
    "trailgrep.mcp.service",          # MCP server: the tools assistants call
    "trailgrep.agent.service",        # AI triage and investigation
)


class ServiceEntry(object):
    __slots__ = ("name", "service", "tick_seconds", "module")

    def __init__(self, name: str, service: Any, tick_seconds: Optional[float], module: str):
        self.name = name
        self.service = service
        self.tick_seconds = tick_seconds
        self.module = module


def load_services(app: Any, modules: Tuple[str, ...] = SERVICE_MODULES,
                  log: Optional[Callable[[str], None]] = None,
                  strict: bool = False) -> List[ServiceEntry]:
    """Create every service that is installed and put it in `app.services`.

    A module that is missing or fails is reported through `log` and skipped, unless
    `strict` is true. Returns the entries in creation order.
    """
    entries: List[ServiceEntry] = []
    services: Dict[str, Any] = app.services
    for module_name in modules:
        try:
            module = importlib.import_module(module_name)
            name = getattr(module, "NAME")
            service = module.create(app)
        except Exception as err:  # noqa: BLE001
            if strict:
                raise
            if log is not None:
                log("service %s was skipped: %s: %s" % (module_name, type(err).__name__, err))
            continue
        services[name] = service
        entries.append(ServiceEntry(name, service, getattr(module, "TICK_SECONDS", None),
                                    module_name))
    return entries
