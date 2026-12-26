"""Plugins: a deployment's own modules, loaded at start, adding parts to the registries."""

import json
import os
import subprocess
import sys
import textwrap

import pytest

from trailgrep.core import plugins
from trailgrep.core.plugins import PluginError, load_plugins, loaded_plugins, plugin_names

SRC = os.path.normpath(os.path.join(os.path.dirname(__file__), "..", "..", "src"))


@pytest.fixture
def folder(tmp_path, monkeypatch):
    """An empty folder on the import path, and a clean record of what was loaded."""
    monkeypatch.syspath_prepend(str(tmp_path))
    monkeypatch.setattr(plugins, "_loaded", {})
    before = set(sys.modules)
    yield tmp_path
    for name in set(sys.modules) - before:
        if name.startswith("tgplug_"):
            del sys.modules[name]


def write(folder, name, body):
    (folder / (name + ".py")).write_text(textwrap.dedent(body), encoding="utf-8")


# --- which plugins a deployment names ------------------------------------------------------

def test_the_configuration_comes_first_then_the_environment_each_name_once():
    assert plugin_names() == []
    assert plugin_names({"plugins": ["acme.parsers", "acme.sinks:install"]}) == [
        "acme.parsers", "acme.sinks:install"]
    assert plugin_names({"plugins": "acme.parsers, acme.sinks"}) == ["acme.parsers", "acme.sinks"]
    assert plugin_names({"plugins": ["b", "a"]}, {"TRAILGREP_PLUGINS": "a, c ,, b"}) == [
        "b", "a", "c"]
    assert plugin_names({}, {"TRAILGREP_PLUGINS": ""}) == []
    assert plugin_names({"plugins": None}, {}) == []


@pytest.mark.parametrize("value", [{"a": 1}, 7, ["ok", 3]])
def test_a_setting_that_is_not_a_list_of_names_is_refused(value):
    with pytest.raises(PluginError):
        plugin_names({"plugins": value})


# --- loading -----------------------------------------------------------------------------

def test_a_plugin_is_imported_once_and_its_setup_runs_once(folder):
    write(folder, "tgplug_counts", """
        calls = {"imported": 0, "setup": 0}
        calls["imported"] += 1

        def setup():
            calls["setup"] += 1
    """)
    lines = []
    assert load_plugins(["tgplug_counts"], log=lines.append) == ["tgplug_counts"]
    assert load_plugins(["tgplug_counts"], log=lines.append) == []      # already there
    module = sys.modules["tgplug_counts"]
    assert module.calls == {"imported": 1, "setup": 1}
    assert loaded_plugins() == ["tgplug_counts"]
    assert lines == ["plugin loaded: tgplug_counts"]


def test_a_named_function_is_called_instead_of_setup(folder):
    write(folder, "tgplug_named", """
        seen = []

        def setup():
            seen.append("setup")

        def install():
            seen.append("install")
    """)
    assert load_plugins("tgplug_named:install") == ["tgplug_named:install"]
    assert sys.modules["tgplug_named"].seen == ["install"]


def test_plugins_load_in_the_order_they_are_named(folder):
    write(folder, "tgplug_first", "import builtins\nORDER = ['first']\n")
    write(folder, "tgplug_second", "import tgplug_first\ntgplug_first.ORDER.append('second')\n")
    assert load_plugins(["tgplug_first", "tgplug_second"]) == ["tgplug_first", "tgplug_second"]
    assert sys.modules["tgplug_first"].ORDER == ["first", "second"]


def test_a_plugin_that_is_missing_stops_the_start_and_is_named(folder):
    with pytest.raises(PluginError) as caught:
        load_plugins(["tgplug_absent"])
    assert caught.value.plugin == "tgplug_absent"
    assert "tgplug_absent could not be imported" in str(caught.value)
    assert "Python path" in str(caught.value)
    assert loaded_plugins() == []


def test_a_plugin_that_fails_is_named_with_its_error(folder):
    write(folder, "tgplug_broken", "raise ValueError('no licence file')\n")
    write(folder, "tgplug_setup_fails", "def setup():\n    raise KeyError('region')\n")
    write(folder, "tgplug_plain", "VALUE = 1\n")
    with pytest.raises(PluginError, match="ValueError: no licence file"):
        load_plugins(["tgplug_broken"])
    with pytest.raises(PluginError, match=r"its setup\(\) then failed: KeyError"):
        load_plugins(["tgplug_setup_fails"])
    with pytest.raises(PluginError, match="does not have as a function"):
        load_plugins(["tgplug_plain:install"])
    # The ones before a failing plugin stay loaded; the failing one is not recorded.
    with pytest.raises(PluginError):
        load_plugins(["tgplug_plain", "tgplug_broken"])
    assert loaded_plugins() == ["tgplug_plain"]


@pytest.mark.parametrize("name", ["../etc/passwd", "os; import sys", "a..b", "a:b:c", "a b",
                                  ":setup", "pkg/mod.py"])
def test_a_name_that_is_not_a_module_name_is_refused_before_any_import(folder, name):
    with pytest.raises(PluginError, match="not a module name"):
        load_plugins([name])


# --- one of each part, in a process of its own ----------------------------------------------

PLUGIN = '''
"""A deployment's own parts: a source type, an alert destination, an API pull, an object
store, a transform step."""
from trailgrep.collect.base import Collector
from trailgrep.collect.registry import register_collector
from trailgrep.ingest.transforms import register_step
from trailgrep.objstore import LocalStore, register_scheme
from trailgrep.sinks import Request, SinkType, register as register_sink
from trailgrep.sources import SourceType, register as register_source


class Pager(SinkType):
    name = "acme_pager"
    label = "Acme pager"

    def build_request(self, detection, config, rendered):
        return Request("POST", "https://pager.example.com/v1/page", {}, b"{}")


class AcmePull(Collector):
    source_type = "acme:app"
    title = "Acme app"

    def poll(self, cursor):
        return [], cursor


def _stamp(spec, context):
    def step(event, metadata):
        event["stamped_by"] = spec.get("value", "acme")
        return event
    return step


def setup():
    register_source(SourceType(
        id="acme:app", title="Acme app", category="saas", connection=("push",),
        normalize=lambda event: {"event": {"action": event.get("what")}}))
    register_sink(Pager())
    register_collector(AcmePull)
    register_scheme("acme", lambda url: LocalStore(url.split("://", 1)[1]))
    register_step("acme_stamp", _stamp)
'''

CHECK = '''
import json, os
from trailgrep.core.plugins import load_plugins, loaded_plugins, plugin_names
load_plugins(plugin_names(environ=os.environ))

from trailgrep.collect.registry import get_collector_class
from trailgrep.ingest.transforms import apply_steps, compile_steps, step_types
from trailgrep.objstore import open_store, store_schemes
from trailgrep.sinks import get_sink_type
from trailgrep.sources import get_source, list_sources

source = get_source("acme:app")
steps = compile_steps([{"type": "acme_stamp", "value": "v1"}])
store = open_store("acme://" + os.environ["STORE_FOLDER"])
print(json.dumps({
    "loaded": loaded_plugins(),
    "source": source.title,
    "normalised": source.normalize({"what": "login"}),
    "sources": len(list_sources()),
    "sink": get_sink_type("acme_pager").label,
    "collector": get_collector_class("acme:app").__name__,
    "schemes": store_schemes(),
    "store": type(store).__name__,
    "step_listed": "acme_stamp" in step_types(),
    "stamped": apply_steps(steps, {"a": 1}, {}).get("stamped_by"),
}))
'''


def test_one_plugin_adds_a_source_a_sink_a_collector_a_store_and_a_step(tmp_path):
    """In a process of its own, as a server would load it, so that the parts it adds do
    not stay in the registries of the tests that run after this one."""
    (tmp_path / "acme_trailgrep.py").write_text(PLUGIN, encoding="utf-8")
    store = tmp_path / "bucket"
    store.mkdir()
    env = dict(os.environ, PYTHONPATH=os.pathsep.join([SRC, str(tmp_path)]),
               TRAILGREP_PLUGINS="acme_trailgrep", STORE_FOLDER=str(store))
    done = subprocess.run([sys.executable, "-c", CHECK], env=env, capture_output=True,
                          text=True, timeout=120)
    assert done.returncode == 0, done.stderr
    out = json.loads(done.stdout.strip().splitlines()[-1])
    assert out["loaded"] == ["acme_trailgrep"]
    assert out["source"] == "Acme app"
    assert out["normalised"] == {"event": {"action": "login"}}
    assert out["sink"] == "Acme pager"
    assert out["collector"] == "AcmePull"
    assert out["schemes"] == ["file", "s3", "gs", "az", "acme"] and out["store"] == "LocalStore"
    assert out["step_listed"] is True and out["stamped"] == "v1"

    # Without the plugin the same process has none of it.
    bare = dict(env, TRAILGREP_PLUGINS="")
    again = subprocess.run([sys.executable, "-c", CHECK], env=bare, capture_output=True,
                           text=True, timeout=120)
    assert again.returncode != 0 and "acme_stamp" in again.stderr
    plain = json.loads(subprocess.run(
        [sys.executable, "-c", "import json; from trailgrep.sources import list_sources; "
                               "print(json.dumps(len(list_sources())))"],
        env=bare, capture_output=True, text=True, timeout=120).stdout)
    assert out["sources"] == plain + 1


# --- the register functions refuse what would change a shipped part -------------------------

def test_a_shipped_scheme_or_step_cannot_be_replaced():
    from trailgrep.ingest.transforms import STEP_TYPES, register_step
    from trailgrep.objstore import register_scheme
    for scheme in ("file", "s3", "gs", "az"):
        with pytest.raises(ValueError, match="built in"):
            register_scheme(scheme, lambda url: None)
    with pytest.raises(ValueError):
        register_scheme("not a scheme", lambda url: None)
    with pytest.raises(ValueError):
        register_scheme("acme", "not callable")
    with pytest.raises(ValueError, match="ships with Trailgrep"):
        register_step(STEP_TYPES[0], lambda spec, context: None)
    with pytest.raises(ValueError):
        register_step("bad name", lambda spec, context: None)


def test_a_collector_must_be_a_collector_with_a_source_type():
    from trailgrep.collect.base import Collector
    from trailgrep.collect.registry import register_collector

    class Nameless(Collector):
        pass

    with pytest.raises(ValueError, match="no source_type"):
        register_collector(Nameless)
    with pytest.raises(ValueError, match="subclass"):
        register_collector(object)
