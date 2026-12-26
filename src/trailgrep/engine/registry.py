"""Which search engine a deployment uses: the provider registry.

    engine = open_engine()                      # TRAILGREP_ENGINE, else chunk
    engine = open_engine("quickwit", "http://127.0.0.1:7280")
    engine = open_engine("acme_search.provider:AcmeEngine", url, timeout=10)

A provider is a class (or any callable) that takes the engine's address and returns an
object with the methods of `contract.Engine`. The built-in ones are in the table below
in the order they are offered: Trailgrep's own engine (`chunk`), which is the one used
when none is named, then Quickwit. Each is given as the place its class is found, and
the module of the chunk engine is imported when it is first opened: a deployment on
Quickwit never loads it. A provider written as `package.module:Class` is loaded as it
stands: an engine of your own needs no change to Trailgrep, only to be importable.

Nothing outside this package constructs an engine class itself. Everything goes through
`open_engine`, and `tests/engine/test_engine_boundary.py` keeps it so.
"""

from __future__ import annotations

import importlib
import os
import re
from typing import Any, Callable, Dict, List, Mapping, NamedTuple, Optional, Union

__all__ = ["PROVIDER_VARIABLE", "URL_VARIABLE", "DEFAULT_PROVIDER", "BUILT_IN",
           "ProviderError", "provider_names", "provider_title", "default_url",
           "address_kind", "is_service", "unnamed_service",
           "register_provider", "unregister_provider", "resolve_provider", "open_engine"]

#: The environment variable that names the provider.
PROVIDER_VARIABLE = "TRAILGREP_ENGINE"
#: The environment variable that holds the engine's address.
URL_VARIABLE = "TRAILGREP_ENGINE_URL"
#: The provider when none is named: Trailgrep's own engine, which needs no service.
DEFAULT_PROVIDER = "chunk"

_NAME = re.compile(r"^[a-z][a-z0-9_-]{0,62}$")
Target = Union[str, Callable[..., Any]]


class ProviderError(ValueError):
    """The provider that was asked for cannot be used: no provider has that name, or
    its code could not be loaded. A fault of the settings, not of the engine."""


#: What an engine's address is: the URL of a service, or a folder the engine keeps its
#: data in itself.
ADDRESS_KINDS = ("url", "folder")


class _Provider(NamedTuple):
    target: Target              # a callable, or "module:attribute" to import on first use
    default_url: Optional[str]  # where the engine listens when no address is given
    title: str                  # the name as people write it, for messages
    address: str = "url"        # one of ADDRESS_KINDS


_PROVIDERS = {
    # Trailgrep's own engine, the default: no service to run, the events in compressed
    # chunks in a folder or a bucket. Its default folder is `chunks` in the data folder
    # of the deployment; the one here is what a bare `open_engine()` uses.
    "chunk": _Provider("trailgrep.engine.chunk.engine:ChunkEngine",
                       "trailgrep-data/chunks", "the chunk engine", "folder"),
    "quickwit": _Provider("trailgrep.engine.quickwit:QuickwitEngine",
                          "http://127.0.0.1:7280", "Quickwit"),
}  # type: Dict[str, _Provider]
#: The built-in providers, in the order they are offered everywhere.
BUILT_IN = tuple(_PROVIDERS)


def provider_names() -> List[str]:
    """The names `open_engine` knows: the built-in ones in the order they are offered
    (`chunk`, `quickwit`), then those that were registered, sorted. A
    provider given as `package.module:Class` needs no name and is not in this list."""
    return [name for name in BUILT_IN if name in _PROVIDERS] \
        + sorted(name for name in _PROVIDERS if name not in BUILT_IN)


def is_service(url: Any) -> bool:
    """True when an engine address is the URL of a service (`http://` or `https://`),
    and so not a folder or a bucket."""
    low = str(url or "").strip().lower()
    return low.startswith("http://") or low.startswith("https://")


def unnamed_service(url: Any, where: str = URL_VARIABLE) -> str:
    """What to say when the address of a service is set and no engine is named: the
    engine that is used then keeps a folder, and cannot be what was meant."""
    return ("%s is the address of a service (%s) and no engine is named. The engine that "
            "is used then is Trailgrep's own (%s), which keeps its indexes in a folder or "
            "a bucket. Name the engine of that service: %s=quickwit"
            % (where, url, DEFAULT_PROVIDER, PROVIDER_VARIABLE))


def register_provider(name: str, target: Target, default_url: Optional[str],
                      title: Optional[str] = None, address: str = "url") -> None:
    """Make a provider known under `name`, for this process.

    target: the class, any callable that takes the address and returns the engine, or
    `"package.module:attribute"`, which is imported only when the provider is opened.
    default_url: where the engine listens when no address is configured; None when
    there is no sensible default, and an address must then always be given.
    title: the name as people write it (`Quickwit`), for messages; the name itself
    when left out. Registering a name again replaces what it had.
    address: `url` for an engine that is a service at an http(s) address, `folder` for
    one that keeps its data in a folder of this machine.
    """
    if not isinstance(name, str) or not _NAME.match(name):
        raise ValueError("a provider name is lowercase letters, digits, hyphens and "
                         "underscores, starting with a letter, not %r" % (name,))
    if isinstance(target, str):
        _split(target)
    elif not callable(target):
        raise ValueError("the provider %s needs a class, a callable or a "
                         "\"package.module:attribute\" text, not %r" % (name, target))
    if address not in ADDRESS_KINDS:
        raise ValueError("the address of a provider is %s, not %r"
                         % (" or ".join(ADDRESS_KINDS), address))
    _PROVIDERS[name] = _Provider(target, default_url, title or name, address)


def unregister_provider(name: str) -> None:
    """Forget a provider made known with `register_provider`. An unknown name is fine."""
    _PROVIDERS.pop(name, None)


def resolve_provider(provider: Optional[str] = None,
                     environ: Optional[Mapping[str, str]] = None) -> str:
    """The provider that is meant: `provider` when given, else what `TRAILGREP_ENGINE`
    says in `environ` (default `os.environ`), else `chunk`. A registered name comes
    back in lowercase, a `package.module:Class` path as written. Raises ProviderError
    (a ValueError) that lists the known names when the name is not one of them."""
    environ = os.environ if environ is None else environ
    text = str(provider or environ.get(PROVIDER_VARIABLE) or "").strip() or DEFAULT_PROVIDER
    if ":" in text:
        _split(text)
        return text
    name = text.lower()
    if name not in _PROVIDERS:
        raise ProviderError(
            "unknown search engine provider %r. Known providers: %s. A provider of your "
            "own is written as package.module:Class." % (text, ", ".join(provider_names())))
    return name


def provider_title(provider: Optional[str]) -> str:
    """The provider's name as people write it, for messages: `Quickwit` for `quickwit`.
    A name the registry does not know, or a `package.module:Class` path, is returned as
    it was written; nothing at all is `the search engine`."""
    text = str(provider or "").strip()
    if not text:
        return "the search engine"
    known = _PROVIDERS.get(text.lower())
    return known.title if known is not None else text


def default_url(provider: Optional[str] = None) -> str:
    """Where the provider's engine is when no address is configured, for example
    `http://127.0.0.1:7280` for `quickwit`. None means the provider `resolve_provider`
    picks from the environment. A provider given as `package.module:Class` may say its
    own in a `default_url` attribute. Raises ProviderError when the provider is
    unknown or has no default address."""
    name = resolve_provider(provider)
    if name in _PROVIDERS:
        found = _PROVIDERS[name].default_url
    else:
        found = getattr(_load(name, name), "default_url", None)
    if not isinstance(found, str) or not found:
        raise ProviderError(
            "the search engine provider %s has no default address: set engine_url (%s, "
            "or --engine-url)" % (name, URL_VARIABLE))
    return found


def address_kind(provider: Optional[str] = None) -> str:
    """What the provider's address is: `url` for a service at an http(s) address,
    `folder` for an engine that keeps its data in a folder or a bucket itself. None
    means the provider `resolve_provider` picks from the environment. A provider given
    as `package.module:Class` may say `address_kind = "folder"` on its class. Raises
    ProviderError when the provider is unknown."""
    name = resolve_provider(provider)
    if name in _PROVIDERS:
        return _PROVIDERS[name].address
    found = getattr(_load(name, name), "address_kind", None)
    return found if found in ADDRESS_KINDS else "url"


def open_engine(provider: Optional[str] = None, url: Optional[str] = None,
                environ: Optional[Mapping[str, str]] = None, **options: Any) -> Any:
    """The engine client this deployment is configured for.

    provider: a registered name or `package.module:Class`; None reads `TRAILGREP_ENGINE`
    from `environ` and falls back to `chunk`, Trailgrep's own engine.
    url: the engine's address; None reads `TRAILGREP_ENGINE_URL` from `environ` and falls
    back to the provider's default address.
    environ: the environment to read (default `os.environ`).
    options: passed to the provider as keyword arguments, for example `timeout=10`.

    The provider is called as `factory(url, **options)` and what it returns is returned.
    No request is sent: an engine that is down is found by the first call that needs
    it. Raises ProviderError (a ValueError) for an unknown name, when the provider's
    code cannot be loaded, and when the address of a service is given with no engine
    named: the default keeps a folder, so the service would never be asked.
    """
    environ = os.environ if environ is None else environ
    named = bool(str(provider or environ.get(PROVIDER_VARIABLE) or "").strip())
    name = resolve_provider(provider, environ)
    factory = _load(_PROVIDERS[name].target if name in _PROVIDERS else name, name)
    if url is None:
        url = (environ.get(URL_VARIABLE) or "").strip() or default_url(name)
    if not named and is_service(url):
        raise ProviderError(unnamed_service(url, "The engine address") + ".")
    return factory(url, **options)


def _split(target: str) -> List[str]:
    module, _, attribute = target.partition(":")
    if not module.strip() or not attribute.strip() or ":" in attribute:
        raise ProviderError("a provider of your own is written as package.module:Class, "
                            "not %r" % (target,))
    return [module.strip(), attribute.strip()]


def _load(target: Target, name: str) -> Callable[..., Any]:
    """The callable behind a provider: `target` itself, or what `module:attribute`
    names, imported now."""
    if not isinstance(target, str):
        return target
    module_name, attribute = _split(target)
    try:
        module = importlib.import_module(module_name)
    except ImportError as err:
        raise ProviderError(
            "the search engine provider %s cannot be used: its module %s could not be "
            "imported (%s: %s). Check that it is installed where Trailgrep runs, or "
            "choose another provider with %s. Known providers: %s."
            % (name, module_name, type(err).__name__, err, PROVIDER_VARIABLE,
               ", ".join(provider_names()))) from err
    found = module
    for part in attribute.split("."):
        found = getattr(found, part, None)
        if found is None:
            raise ProviderError("the search engine provider %s cannot be used: the module "
                                "%s has no %s" % (name, module_name, attribute))
    if not callable(found):
        raise ProviderError("the search engine provider %s cannot be used: %s in the "
                            "module %s is not a class or a function"
                            % (name, attribute, module_name))
    return found
