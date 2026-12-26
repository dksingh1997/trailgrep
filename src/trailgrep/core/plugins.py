"""Load a deployment's plugins: modules that add their own parts to Trailgrep.

A plugin is an importable Python module. It is named in the `plugins` setting of the
configuration file or in the environment variable TRAILGREP_PLUGINS (names separated by
commas), and it is imported once when the server, an ingest worker process or the
command line starts, before anything is read from a registry. Importing it is what adds
its parts: its top level, or its `setup()` function when it has one, calls the public
register functions.

    trailgrep.sources.register(SourceType(...))              a source type and its parser
    trailgrep.sinks.register(a SinkType)                     an alert destination
    trailgrep.respond.actions.register(an Action)            a response action
    trailgrep.collect.registry.register_collector(cls)       an API pull collector
    trailgrep.objstore.register_scheme("scheme", factory)    an object store
    trailgrep.ingest.transforms.register_step(name, builder) a transform step
    trailgrep.engine.register_provider(name, target, url)    a search engine
    trailgrep.store.kinds.register(KindSpec(...))            a kind of stored record

A name is `package.module` or `package.module:function`. With a function, that function
is called with no arguments after the import; without one, `setup` is called when the
module has it.

A plugin that cannot be loaded stops the start with an error that names it. A deployment
that runs without its alert destination or its parser, and says nothing, is worse than
one that does not start.

A plugin is code that runs inside the server with everything the server can reach. It
is named only where the person who runs the deployment can write: the configuration
file and the environment. No API request can add one.

This module imports nothing else of Trailgrep, so that every package may use it.
"""

from __future__ import annotations

import importlib
import threading
from typing import Any, Callable, Dict, Iterable, List, Mapping, Optional

PLUGINS_VARIABLE = "TRAILGREP_PLUGINS"

_loaded: Dict[str, Any] = {}
_lock = threading.Lock()


class PluginError(RuntimeError):
    """A plugin could not be loaded. `plugin` is its name as it was written."""

    def __init__(self, plugin: str, message: str):
        super().__init__(message)
        self.plugin = plugin


def _split(value: Any) -> List[str]:
    if value is None:
        return []
    if isinstance(value, str):
        items = value.split(",")  # type: Iterable[Any]
    elif isinstance(value, (list, tuple)):
        items = value
    else:
        raise PluginError(repr(value), "plugins must be a list of module names or one "
                                       "string with commas between them, not %r" % (value,))
    names = []
    for item in items:
        if not isinstance(item, str):
            raise PluginError(repr(item), "a plugin name must be text, not %r" % (item,))
        text = item.strip()
        if text:
            names.append(text)
    return names


def plugin_names(config: Optional[Mapping[str, Any]] = None,
                 environ: Optional[Mapping[str, str]] = None) -> List[str]:
    """The plugins a deployment names: those of the configuration first, then those of
    TRAILGREP_PLUGINS, each once, in the order they were written."""
    names = _split((config or {}).get("plugins"))
    names += _split((environ or {}).get(PLUGINS_VARIABLE))
    seen: Dict[str, None] = {}
    for name in names:
        seen.setdefault(name, None)
    return list(seen)


def _load(name: str) -> Any:
    module_name, _, attribute = name.partition(":")
    module_name, attribute = module_name.strip(), attribute.strip()
    if not module_name or not all(part.isidentifier() for part in module_name.split(".")) \
            or (attribute and not attribute.isidentifier()):
        raise PluginError(name, "the plugin name %r is not a module name: write it as "
                                "package.module or package.module:function" % (name,))
    try:
        module = importlib.import_module(module_name)
    except Exception as err:  # noqa: BLE001 - whatever the import raised is the reason
        raise PluginError(name, "the plugin %s could not be imported: %s: %s. Its module "
                                "must be on the Python path of this process."
                          % (name, type(err).__name__, err))
    hook: Optional[Callable[[], Any]] = None
    if attribute:
        hook = getattr(module, attribute, None)
        if not callable(hook):
            raise PluginError(name, "the plugin %s names %s, which the module %s does not "
                                    "have as a function" % (name, attribute, module_name))
    elif callable(getattr(module, "setup", None)):
        hook = module.setup
    if hook is not None:
        try:
            hook()
        except Exception as err:  # noqa: BLE001
            raise PluginError(name, "the plugin %s was imported, and its %s() then failed: "
                                    "%s: %s" % (name, getattr(hook, "__name__", "setup"),
                                                type(err).__name__, err))
    return module


def load_plugins(names: Any, log: Optional[Callable[[str], Any]] = None) -> List[str]:
    """Load each named plugin that this process has not loaded yet, in order.

    names: a list of names, or one string with commas between them. Returns the names
    loaded by this call. Raises `PluginError` for the first one that fails."""
    done = []
    with _lock:
        for name in _split(names if isinstance(names, str) else list(names)):
            if name in _loaded:
                continue
            _loaded[name] = _load(name)
            done.append(name)
            if log is not None:
                log("plugin loaded: %s" % (name,))
    return done


def loaded_plugins() -> List[str]:
    """The plugins this process has loaded, in the order they were loaded."""
    with _lock:
        return list(_loaded)
