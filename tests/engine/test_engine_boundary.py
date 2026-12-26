"""The search engine boundary holds.

Two things keep "moving to another engine" a matter of configuration:

1. Nothing under `src/trailgrep` outside `src/trailgrep/engine` imports a provider module
   or names a provider class. It asks `trailgrep.engine.open_engine` for an engine and
   uses the methods of the contract.
2. Every engine has the methods of the contract (`trailgrep.engine.contract.Engine`) with
   parameters a caller of the contract can rely on.
"""

import ast
import importlib
import inspect
import os

import pytest

from trailgrep.engine import OPTIONAL_METHODS, Engine, QuickwitEngine, contract, registry
from trailgrep.engine.fake import FakeEngine

ROOT = os.path.dirname(os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
PACKAGE = os.path.join(ROOT, "src", "trailgrep")
#: The modules only the engine package may import, and the classes only it may name.
PROVIDER_MODULES = ("trailgrep.engine.quickwit",)
PROVIDER_CLASSES = ("QuickwitEngine",)


# ---------------------------------------------------------------------- 1. no coupling


def _imported(node, module):
    """The absolute names an import statement brings in, for a file that is `module`."""
    if isinstance(node, ast.Import):
        return [alias.name for alias in node.names]
    base = node.module or ""
    if node.level:                      # relative: count the dots up from this module
        parent = module.split(".")[:-node.level]
        base = ".".join(parent + ([base] if base else []))
    return [base] + ["%s.%s" % (base, alias.name) for alias in node.names]


def _docstrings(tree):
    found = set()
    for node in ast.walk(tree):
        if isinstance(node, (ast.Module, ast.ClassDef, ast.FunctionDef, ast.AsyncFunctionDef)):
            body = node.body
            if body and isinstance(body[0], ast.Expr) and isinstance(body[0].value, ast.Constant) \
                    and isinstance(body[0].value.value, str):
                found.add(id(body[0].value))
    return found


def coupling(source, module):
    """Where `source`, the text of `module`, reaches past the boundary: a list of
    `(line, what)`. Prose (docstrings and comments) is not code and is not looked at."""
    tree = ast.parse(source)
    prose = _docstrings(tree)
    found = []
    for node in ast.walk(tree):
        line = getattr(node, "lineno", 0)
        if isinstance(node, (ast.Import, ast.ImportFrom)):
            for name in _imported(node, module):
                if any(name == banned or name.startswith(banned + ".")
                       for banned in PROVIDER_MODULES):
                    found.append((line, "imports %s" % name))
                elif name.rsplit(".", 1)[-1] in PROVIDER_CLASSES:
                    found.append((line, "imports %s" % name))
        elif isinstance(node, ast.Name) and node.id in PROVIDER_CLASSES:
            found.append((line, "names %s" % node.id))
        elif isinstance(node, ast.Attribute) and node.attr in PROVIDER_CLASSES:
            found.append((line, "names %s" % node.attr))
        elif isinstance(node, ast.Attribute) and node.attr == "quickwit" \
                and getattr(node.value, "attr", getattr(node.value, "id", "")) == "engine":
            found.append((line, "reaches into engine.%s" % node.attr))
        elif isinstance(node, ast.Constant) and isinstance(node.value, str) \
                and id(node) not in prose:
            for banned in PROVIDER_MODULES + PROVIDER_CLASSES:
                if banned in node.value:
                    found.append((line, "holds the text %r" % banned))
    return sorted(set(found))


def modules_outside_the_engine_package():
    for folder, _, files in os.walk(PACKAGE):
        relative = os.path.relpath(folder, PACKAGE)
        if relative == "engine" or relative.startswith("engine" + os.sep):
            continue
        for name in sorted(files):
            if name.endswith(".py"):
                path = os.path.join(folder, name)
                parts = os.path.relpath(path, os.path.dirname(PACKAGE))[:-3].split(os.sep)
                yield path, ".".join(parts[:-1] if parts[-1] == "__init__" else parts)


def test_nothing_outside_the_engine_package_knows_a_provider():
    offences = []
    seen = 0
    for path, module in modules_outside_the_engine_package():
        seen += 1
        with open(path, encoding="utf-8") as handle:
            source = handle.read()
        for line, what in coupling(source, module):
            offences.append("%s:%d %s" % (os.path.relpath(path, ROOT), line, what))
    assert seen > 100, "the walk did not find the package"
    assert not offences, (
        "Code outside src/trailgrep/engine must not know which engine it talks to. Get the "
        "engine from trailgrep.engine.open_engine() and add what you need to the contract "
        "(src/trailgrep/engine/contract.py) instead:\n  " + "\n  ".join(offences))


@pytest.mark.parametrize("source", [
    "from trailgrep.engine.quickwit import index_config\n",
    "from trailgrep.engine import quickwit\n",
    "from trailgrep.engine import QuickwitEngine\n",
    "import trailgrep.engine.quickwit\n",
    "import trailgrep.engine.quickwit as search\n",
    "from ..engine.quickwit import QuickwitEngine\n",
    "from ..engine import quickwit\n",
    "from .. import engine\nmade = engine.QuickwitEngine('http://127.0.0.1:7280')\n",
    "import trailgrep.engine\nconfig = trailgrep.engine.quickwit.index_config('main')\n",
    "def portable(engine):\n    return isinstance(engine, QuickwitEngine)\n",
    "import importlib\nmodule = importlib.import_module('trailgrep.engine.quickwit')\n",
    "TARGET = 'trailgrep.engine.quickwit:QuickwitEngine'\n",
])
def test_the_check_catches_every_way_of_reaching_a_provider(source):
    assert coupling(source, "trailgrep.server.example"), source


@pytest.mark.parametrize("source", [
    "from trailgrep.engine import EngineError, open_engine\nengine = open_engine()\n",
    "from ..engine import INDEX_PREFIX, engine_index_id\n",
    "from trailgrep.engine.fake import FakeEngine\n",
    "def check(engine):\n    \"\"\"Quickwit and the chunk engine both answer this.\"\"\"\n"
    "    return engine.health()  # QuickwitEngine has it too\n",
    "from trailgrep.detect import engine\nfound = engine.evaluate()\n",
])
def test_the_check_lets_the_boundary_itself_through(source):
    assert coupling(source, "trailgrep.server.example") == []


# ---------------------------------------------------------------------- 2. the contract


def contract_methods():
    """The methods of the contract, by name, in the order the contract lists them."""
    return [name for name, value in vars(Engine).items()
            if inspect.isfunction(value) and not name.startswith("_")]


def difference(method, provider):
    """Why `provider.method` cannot stand in for the contract's method, or None.

    A caller written against the contract passes the contract's parameters, by position
    or by name, and leaves out those that have a default. So the provider must take the
    same parameters in the same order with the same defaults. It may take more, as long
    as each extra one can be left out."""
    wanted = list(inspect.signature(getattr(Engine, method)).parameters.values())
    actual = list(inspect.signature(getattr(provider, method)).parameters.values())
    for index, parameter in enumerate(wanted):
        if index >= len(actual):
            return "has no parameter %s" % parameter.name
        mine = actual[index]
        if mine.name != parameter.name:
            return "parameter %d is %s, the contract says %s" % (
                index, mine.name, parameter.name)
        if mine.kind != parameter.kind:
            return "%s is passed differently" % parameter.name
        if mine.default != parameter.default:
            return "%s defaults to %r, the contract says %r" % (
                parameter.name, mine.default, parameter.default)
    for extra in actual[len(wanted):]:
        if extra.default is inspect.Parameter.empty and extra.kind not in (
                inspect.Parameter.VAR_POSITIONAL, inspect.Parameter.VAR_KEYWORD):
            return "needs %s, which the contract does not pass" % extra.name
    return None


def _built_in_providers():
    """Every provider the registry ships, as `(name, class or None when its module is
    not there)`, and the in-memory engine of the tests."""
    found = [("fake", FakeEngine)]
    for name in registry.provider_names():
        module, _, attribute = registry._PROVIDERS[name].target.partition(":")
        try:
            found.append((name, getattr(importlib.import_module(module), attribute)))
        except ImportError:
            found.append((name, None))
    return found


def test_the_contract_lists_the_methods_the_rest_of_trailgrep_calls():
    """The contract may grow. It must keep what callers already use, and say for every
    method what a provider guarantees."""
    assert set(contract_methods()) >= {
        "search", "list_indexes", "health", "index_exists", "create_index", "index_caps",
        "field_types", "delete_index", "describe", "ingest", "retention", "set_retention",
        "delete_matching", "delete_tasks", "splits", "count_delete_query", "commit_timeout"}
    for name in contract_methods():
        text = inspect.getdoc(getattr(Engine, name)) or ""
        assert len(text) > 60, "%s must say what a provider guarantees" % name
    assert Engine.__annotations__["name"] == "str"
    assert Engine.__annotations__["process_safe"] == "bool"


def test_what_is_optional_is_a_contract_method_and_says_why():
    assert set(OPTIONAL_METHODS) <= set(contract_methods())
    for name, reason in OPTIONAL_METHODS.items():
        assert len(reason) > 30, "%s is optional: say what callers do without it" % name
    assert contract.OPTIONAL_METHODS is OPTIONAL_METHODS


@pytest.mark.parametrize("name, provider", _built_in_providers(),
                         ids=[name for name, _ in _built_in_providers()])
def test_every_engine_has_the_contract_with_compatible_parameters(name, provider):
    if provider is None:
        pytest.skip("the module of the provider %s is not in this checkout" % name)
    problems = []
    for method in contract_methods():
        if not callable(getattr(provider, method, None)):
            if method not in OPTIONAL_METHODS:
                problems.append("%s is missing" % method)
            continue
        why = difference(method, provider)
        if why:
            problems.append("%s: %s" % (method, why))
    assert not problems, "%s does not follow the engine contract:\n  %s" % (
        provider.__name__, "\n  ".join(problems))


def test_the_default_provider_says_what_it_is():
    """Trailgrep's own engine, the default, and Quickwit have the statistics and the
    field kinds that a provider may leave out. Each tells a caller its name and that a
    copy of it works in another process; the in-memory engine does not, because its
    events live in the process that made it."""
    default = type(registry.open_engine(environ={}))
    assert default.name == "chunk" == registry.DEFAULT_PROVIDER
    assert callable(default.describe) and callable(default.field_types)
    assert default.process_safe is True
    assert callable(QuickwitEngine.describe) and callable(QuickwitEngine.field_types)
    assert QuickwitEngine.name == "quickwit" and QuickwitEngine.process_safe is True
    assert not getattr(FakeEngine(), "process_safe", False)


def test_the_comparison_notices_a_provider_that_drifted():
    class Drifted(object):
        def search(self, indexes, body, begin=None, end=None):
            return {}

        def list_indexes(self, everything):
            return []

        def health(self, timeout=5):
            return True

        def ingest(self, name, events, commit="force", retries=60):
            return {}

    assert difference("search", Drifted) == "parameter 3 is begin, the contract says start"
    assert difference("list_indexes", Drifted) == \
        "needs everything, which the contract does not pass"
    assert difference("health", Drifted) is None, "an extra parameter with a default is fine"
    assert difference("ingest", Drifted) == \
        "commit defaults to 'force', the contract says 'auto'"
