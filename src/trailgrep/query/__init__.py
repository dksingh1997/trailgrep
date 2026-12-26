"""Query language: parse, match, compile to the engine, run.

    from trailgrep.query import parse, compile_predicate, compile_engine_filter, execute

Names are loaded on first use, so importing this package never fails because one module
is missing or broken; the error surfaces when that name is asked for.
"""

from importlib import import_module

from . import ast
from .errors import QueryError
from .result import Result

_LAZY = {
    "parse": "parser",
    "parse_expr": "parser",
    "format_query": "parser",
    "compile_predicate": "predicate",
    "evaluate": "expr",
    "FUNCTIONS": "expr",
    "run_stages": "stages",
    "EngineFilter": "enginefilter",
    "compile_engine_filter": "enginefilter",
    "Pushdown": "pushdown",
    "plan_pushdown": "pushdown",
    "execute": "execute",
    "resolve_time_bound": "execute",
}

__all__ = ["ast", "QueryError", "Result"] + sorted(_LAZY)


def __getattr__(name):
    module = _LAZY.get(name)
    if module is None:
        raise AttributeError("module %r has no attribute %r" % (__name__, name))
    value = getattr(import_module("." + module, __name__), name)
    globals()[name] = value
    return value
