"""Dashboards: grids of panels, each a query drawn as a chart.

`model` is the stored document, `variables` fills `$name` into queries safely, `runner`
runs the panels, `shape` turns results into chart-ready data, and `service` ties them
to the store and ships the built-in dashboards in `builtin/`.
"""

from .model import CHARTS, CHART_ALIASES, FORMAT, render_as
from .runner import Runner
from .service import DashboardService, load_builtins
from .shape import shape
from .variables import ALL, VariableError, references, substitute

__all__ = [
    "ALL", "CHARTS", "CHART_ALIASES", "FORMAT", "DashboardService", "Runner",
    "VariableError", "load_builtins", "references", "render_as", "shape", "substitute",
]
