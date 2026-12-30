"""The service registry. See docs/spec/server.md, section 4.

A service is the long-lived object behind a feature: the detection evaluator, the case
manager, the health monitor. A feature package exposes it through a module
`trailgrep/<feature>/service.py`:

    NAME = "cases"                       # app.service("cases")
    TICK_SECONDS = 60                    # optional: call service.tick(now) this often
    def create(app): return CaseManager(app.store, ...)

The service object may define `start()`, `stop()` and `tick(now)`. The server calls `tick`
from its scheduler; tests call it directly with a chosen `now`.

A server starts without a service that fails to start, and says so: why each one was
skipped is kept in `app.services_failed`, and `GET /v1/status` is not `ok` while it
holds one. A service that starts without something it needs (a state file it could not
open) says so itself in its attribute `impaired`, a sentence; `impaired(services)`
collects them for the status.
"""

from __future__ import annotations

import importlib
from typing import Any, Callable, Dict, List, Mapping, Optional, Tuple

__all__ = ["SERVICE_MODULES", "load_services", "ServiceEntry", "service_name", "impaired"]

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


def service_name(module_name: str) -> str:
    """The name a service module is known by before it is loaded: `detect` for
    `trailgrep.detect.service`; the module's own name for one from elsewhere."""
    parts = module_name.split(".")
    return parts[1] if len(parts) == 3 and parts[0] == "trailgrep" else module_name


def _not_installed(err: BaseException, module_name: str) -> bool:
    """Whether `err` says that the service module itself is not part of this install.
    Running without it is then how the install was made, not a fault."""
    absent = getattr(err, "name", None)
    return isinstance(err, ModuleNotFoundError) and isinstance(absent, str) and (
        module_name == absent or module_name.startswith(absent + "."))


def impaired(services: Mapping[str, Any]) -> Dict[str, str]:
    """name -> why, for every running service that says it runs without something it
    needs: its attribute `impaired` holds a sentence then, and None otherwise."""
    found: Dict[str, str] = {}
    for name, service in list(services.items()):
        why = getattr(service, "impaired", None)
        if isinstance(why, str) and why.strip():
            found[name] = " ".join(why.split())
    return found


def load_services(app: Any, modules: Tuple[str, ...] = SERVICE_MODULES,
                  log: Optional[Callable[[str], None]] = None,
                  strict: bool = False) -> List[ServiceEntry]:
    """Create every service that is installed and put it in `app.services`.

    A module that is missing or fails is reported through `log` and skipped, unless
    `strict` is true; why it was skipped is kept in `app.services_failed` (service name
    -> the error in words), so that the status of the server can say that it runs
    without it. A module that is not part of the install is skipped without being a
    failure. Returns the entries in creation order.
    """
    entries: List[ServiceEntry] = []
    services: Dict[str, Any] = app.services
    failed: Dict[str, str] = {}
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
            if not _not_installed(err, module_name):
                failed[service_name(module_name)] = "%s: %s" % (
                    type(err).__name__, " ".join(str(err).split())[:300] or "no message")
            continue
        services[name] = service
        entries.append(ServiceEntry(name, service, getattr(module, "TICK_SECONDS", None),
                                    module_name))
    try:
        app.services_failed = failed
    except Exception:  # noqa: BLE001 - an app that takes no attributes
        pass
    return entries
