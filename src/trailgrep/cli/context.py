"""What every command receives: the parsed options, the streams, the settings, and lazy
access to the SDK client and to the app on the data directory.

`Deps` holds everything a command reaches outside this process through (the app, the
engine, the server, the clock). Tests replace its parts; nothing else needs patching.
"""

import os
import subprocess
import time
from typing import Any, Callable, Dict, List, Mapping, Optional, Sequence, TextIO

from . import output
from .errors import CliError, UsageError

__all__ = ["Context", "Deps", "interactive", "engine_index_prefix", "engine_setting_error",
           "engine_title", "engine_keeps_a_folder", "DEFAULT_DATA_DIR", "DEFAULT_ENGINE",
           "DEFAULT_ENGINE_URL", "LIST_CAP"]

DEFAULT_DATA_DIR = "./trailgrep-data"
#: The search engine provider when none is named: Trailgrep's own engine, which keeps
#: its indexes in a folder. `DEFAULT_ENGINE_URL` is that folder when the data directory
#: is the default one; with another data directory it is `chunks` inside it. The two
#: repeat `DEFAULT_PROVIDER` and its address in `trailgrep.engine`, so that a command
#: that does not need the engine never loads that package (`engine_setting_error` says
#: why that matters). `tests/engine/test_engine_registry.py` keeps the two in step.
DEFAULT_ENGINE = "chunk"
DEFAULT_ENGINE_URL = "trailgrep-data/chunks"
#: The folder, inside the data folder, of an engine that keeps its own files. The same
#: name as `ENGINE_FOLDER` in `trailgrep.server.config`.
ENGINE_FOLDER = "chunks"
#: Sent with every request, so the audit log shows the command line as the source.
CLIENT_HEADERS = {"X-Trailgrep-Client": "cli"}
#: The most items `sinks list`, `lookup list` and `connections list` print. A list
#: that stops here with more to list says so (`Context.emit_list`).
LIST_CAP = 1000


def engine_setting_error() -> Optional[str]:
    """What is wrong with `TRAILGREP_ENGINE_INDEX_PREFIX`, in the variable's own words, or
    None when it can be used.

    The prefix this deployment puts before its index names in the engine is read from
    the environment of the process when `trailgrep.engine` is first imported, and from
    nowhere else. With a malformed value the module refuses to load, so every command
    that needs the engine stops at that import, wherever it happens to be."""
    try:
        import trailgrep.engine  # noqa: F401
    except ValueError as err:
        return str(err)
    return None


def engine_index_prefix() -> str:
    """The prefix of this deployment's index names in the engine (`trailgrep.engine`
    `INDEX_PREFIX`). A malformed `TRAILGREP_ENGINE_INDEX_PREFIX` is a usage error with
    the variable's own message."""
    problem = engine_setting_error()
    if problem is not None:
        raise UsageError(problem)
    from trailgrep import engine
    return str(engine.INDEX_PREFIX)


def _default_app(config: Any, env: Mapping[str, str], log: Callable[[str], None]) -> Any:
    from trailgrep.server import App
    return App(config, env=env, log=log)


def engine_title(provider: Any) -> str:
    """The provider's name as people write it (`Quickwit`), for messages. When the
    engine package cannot say, the name as it was given, or `the search engine`."""
    try:
        from trailgrep.engine import provider_title
        return str(provider_title(provider))
    except ValueError:      # the engine package did not load: see `engine_setting_error`
        if provider == DEFAULT_ENGINE:
            return "the chunk engine"
        return str(provider or "").strip() or "the search engine"


def engine_keeps_a_folder(provider: Any) -> bool:
    """True when the provider keeps its indexes itself, in a folder or a bucket, and
    is no service to start. The default is answered without loading the engine
    package; a name it does not know is taken for a service."""
    if provider == DEFAULT_ENGINE:
        return True
    try:
        from trailgrep.engine import address_kind
        return str(address_kind(provider)) == "folder"
    except ValueError:
        return False


def _is_service(url: Any) -> bool:
    low = str(url or "").strip().lower()
    return low.startswith("http://") or low.startswith("https://")


def _default_engine(url: str, provider: Optional[str] = None) -> Any:
    """The engine client at `url`. `provider` None means what `TRAILGREP_ENGINE` says."""
    from trailgrep.engine import open_engine
    return open_engine(provider, url)


def _default_transport(base_url: str) -> Any:
    from trailgrep.sdk import UrllibTransport
    return UrllibTransport(base_url)


def _folders_to_come(url: str) -> List[str]:
    """The folders of the path `url` that are not there yet, the deepest first. None for
    the address of a service or of a bucket."""
    if "://" in url:
        return []
    out = []
    folder = os.path.abspath(os.path.expanduser(url))
    while folder and not os.path.lexists(folder) and os.path.dirname(folder) != folder:
        out.append(folder)
        folder = os.path.dirname(folder)
    return out


def _default_engine_probe(url: str, provider: Optional[str] = None) -> Any:
    """`(reachable, detail)` for the engine at `url`. An engine that keeps a folder is
    asked whether it can make and write it; a folder that was made to find that out is
    taken away again, so that a check leaves nothing behind. The engine is waited for no
    longer than `TRAILGREP_HEALTH_ENGINE_SECONDS`: one that hangs is not reachable."""
    from trailgrep.health import probe
    made = _folders_to_come(url)
    try:
        alive = probe.alone("cli-engine", lambda: _default_engine(url, provider).health(),
                            probe.ENGINE_SECONDS, "its health check")
    except probe.Unfinished as err:
        return False, "no answer from %s: %s" % (url, err)
    except Exception as err:  # noqa: BLE001 - a probe reports, it never raises
        return False, "%s: %s" % (type(err).__name__, err)
    finally:
        for folder in made:
            try:
                os.rmdir(folder)        # only when it is empty
            except OSError:
                break
    if not _is_service(url):        # a folder or a bucket the engine keeps itself
        return bool(alive), ("%s can be read and written" if alive
                             else "%s cannot be read and written") % url
    return bool(alive), "answers at %s" % url if alive else "no answer from %s" % url


def _default_store_probe(url: str) -> Any:
    """`(reachable, detail)` for the object storage at `url`: it is opened and asked for
    its first object."""
    from trailgrep.objstore import open_store
    try:
        first = next(iter(open_store(url).list("")), None)
    except Exception as err:  # noqa: BLE001 - a probe reports, it never raises
        return False, "%s: %s" % (type(err).__name__, output.one_line(err))
    return True, "can be listed" + ("" if first is not None else " (it is empty)")


def _default_bench(name: str, argv: Sequence[str]) -> int:
    """Run one module of `bench.harness`. The folder that holds `bench/` is on the
    import path when this is called."""
    import importlib
    module = importlib.import_module("bench.harness." + name)
    return int(module.main(list(argv)) or 0)


def _default_run(command: Sequence[str], cwd: Optional[str] = None) -> str:
    """Run a program and return its standard output. Raises CliError when it fails."""
    try:
        done = subprocess.run(list(command), cwd=cwd, stdout=subprocess.PIPE,
                              stderr=subprocess.PIPE, check=False)
    except OSError as err:
        raise CliError("%s could not be run: %s" % (command[0], err.strerror or err))
    if done.returncode != 0:
        detail = output.one_line(done.stderr.decode("utf-8", "replace"))[-300:]
        raise CliError("%s failed (exit %d): %s" % (" ".join(command[:2]), done.returncode,
                                                    detail or "no message"))
    return done.stdout.decode("utf-8", "replace")


class Deps(object):
    """The outside world, replaceable part by part.

    app_factory(config, env, log): the app on the data directory.
    engine_factory(url): the search engine client, for `ingest`. The one used when
        none is given also takes the provider (`Context.open_engine`).
    transport_factory(base_url): the HTTP transport, for `--api-url`.
    engine_probe(url), store_probe(url): `(ok, detail)`, for `doctor`.
    serve_main, mcp_main: stand-ins for `trailgrep.server.main.main` and
        `trailgrep.mcp.stdio.main` (None means the real ones).
    run(command, cwd): runs a program (git) and returns its output.
    clock(), sleep(seconds): time.
    bench_root: the folder that holds `bench/` (None: look for it).
    bench_run(module, argv): runs one module of `bench.harness`.
    demo_module: the name of the module that holds `seed(app, ...)`.
    python_version: stands in for `sys.version_info`, for `doctor`.
    getpass(prompt, stream): reads a secret from the terminal without showing it
        (None means `getpass.getpass`).
    """

    def __init__(self, **parts: Any):
        self.app_factory = parts.pop("app_factory", _default_app)
        self.engine_factory = parts.pop("engine_factory", _default_engine)
        self.transport_factory = parts.pop("transport_factory", _default_transport)
        self.engine_probe = parts.pop("engine_probe", _default_engine_probe)
        self.store_probe = parts.pop("store_probe", _default_store_probe)
        self.bench_run = parts.pop("bench_run", _default_bench)
        self.serve_main = parts.pop("serve_main", None)
        self.mcp_main = parts.pop("mcp_main", None)
        self.run = parts.pop("run", _default_run)
        self.clock = parts.pop("clock", time.time)
        self.sleep = parts.pop("sleep", time.sleep)
        self.bench_root = parts.pop("bench_root", None)
        self.demo_module = parts.pop("demo_module", "trailgrep.demo")
        self.python_version = parts.pop("python_version", None)
        self.getpass = parts.pop("getpass", None)
        if parts:
            raise TypeError("unknown parts: %s" % ", ".join(sorted(parts)))


class Context(object):
    """One run of one command."""

    def __init__(self, args: Any, env: Mapping[str, str], stdout: TextIO, stderr: TextIO,
                 stdin: TextIO, deps: Deps):
        self.args = args
        self.env = env
        self.stdout = stdout
        self.stderr = stderr
        self.stdin = stdin
        self.deps = deps
        self.debug = bool(getattr(args, "debug", False))
        self.json = bool(getattr(args, "json", False))
        self.data_dir = os.path.abspath(os.path.expanduser(
            getattr(args, "data_dir", None) or env.get("TRAILGREP_DATA_DIR") or DEFAULT_DATA_DIR))
        #: The search engine provider: `--engine`, else `TRAILGREP_ENGINE`, else the default.
        self.engine = (getattr(args, "engine", None) or env.get("TRAILGREP_ENGINE")
                       or "").strip() or DEFAULT_ENGINE
        if ":" not in self.engine:
            self.engine = self.engine.lower()
        self._engine_from = "--engine" if getattr(args, "engine", None) else "TRAILGREP_ENGINE"
        self._engine_named = bool((getattr(args, "engine", None)
                                   or env.get("TRAILGREP_ENGINE") or "").strip())
        self._engine_checked = self.engine == DEFAULT_ENGINE
        self._engine_url = (getattr(args, "engine_url", None)
                            or env.get("TRAILGREP_ENGINE_URL") or "").strip().rstrip("/") or None
        self._engine_url_from = ("--engine-url" if getattr(args, "engine_url", None)
                                 else "TRAILGREP_ENGINE_URL")
        self.api_url = (getattr(args, "api_url", None) or env.get("TRAILGREP_API_URL") or "").strip() \
            or None
        self.api_key = (getattr(args, "api_key", None) or env.get("TRAILGREP_API_KEY") or "").strip() \
            or None
        self.now = float(deps.clock())
        self.logs: List[str] = []
        self._app = None  # type: Any
        self._client = None  # type: Any

    # -- where the command works -------------------------------------------------------

    @property
    def remote(self) -> bool:
        """True when the command talks to a running server (`--api-url`)."""
        return self.api_url is not None

    @property
    def engine_url(self) -> str:
        """Where the search engine is: `--engine-url`, else `TRAILGREP_ENGINE_URL`,
        else the default address of the provider, which for an engine that keeps its
        own files is `chunks` in the data directory. Raises UsageError when the
        provider is not one Trailgrep knows, and when the address of a service is
        given with no engine named: the default keeps a folder."""
        if self._engine_url is None:
            if self.engine == DEFAULT_ENGINE:
                # The default keeps its own files, with the rest of the data, as the
                # server does. Nothing of the engine package is needed to say where.
                self._engine_url = os.path.join(self.data_dir, ENGINE_FOLDER)
            else:
                self._check_engine()
                from trailgrep.engine import address_kind, default_url
                try:
                    if address_kind(self.engine) == "folder":
                        # An engine that keeps its own files keeps them in the data
                        # folder, as the server does.
                        self._engine_url = os.path.join(self.data_dir, ENGINE_FOLDER)
                    else:
                        self._engine_url = default_url(self.engine).rstrip("/")
                except ValueError as err:
                    raise UsageError("%s: %s" % (self._engine_from, err))
        elif not self._engine_named and _is_service(self._engine_url):
            raise UsageError(
                "%s is the address of a service (%s) and no engine is named. The engine "
                "that is used then is Trailgrep's own (%s), which keeps its indexes in a "
                "folder or a bucket. Name the engine of that service with --engine or "
                "TRAILGREP_ENGINE, for example quickwit."
                % (self._engine_url_from, self._engine_url, DEFAULT_ENGINE))
        return self._engine_url

    @property
    def engine_keeps_a_folder(self) -> bool:
        """True when the engine of this command line keeps its indexes itself, in a
        folder or a bucket, and is no service to start."""
        return engine_keeps_a_folder(self.engine)

    def _check_engine(self) -> None:
        """Raise UsageError when the provider is not one Trailgrep knows, naming the
        option or the variable it came from. The default is never looked up, so a
        command that does not need the engine does not load the engine package."""
        if self._engine_checked:
            return
        engine_index_prefix()               # a malformed prefix is said as it is
        from trailgrep.engine import resolve_provider
        try:
            resolve_provider(self.engine, {})
        except ValueError as err:
            raise UsageError("%s: %s" % (self._engine_from, err))
        self._engine_checked = True

    def open_engine(self) -> Any:
        """The search engine client of this command line: the provider `--engine`
        names, at `--engine-url`. A replaced `engine_factory` is given the address
        alone and decides the rest itself."""
        if self.deps.engine_factory is not _default_engine:
            return self.deps.engine_factory(self.engine_url)
        self._check_engine()
        url = self.engine_url
        engine_index_prefix()
        try:
            return _default_engine(url, self.engine)
        except ValueError as err:           # the provider's code could not be loaded
            raise UsageError("%s: %s" % (self._engine_from, err))

    def probe_engine(self) -> Any:
        """`(reachable, detail)` for the engine of this command line, for `doctor`."""
        if self.deps.engine_probe is _default_engine_probe:
            return _default_engine_probe(self.engine_url, self.engine)
        return self.deps.engine_probe(self.engine_url)

    def log(self, message: str) -> None:
        """A line from the app or a service. Shown only with `--debug`."""
        self.logs.append(message)
        if self.debug:
            self.stderr.write("debug: %s\n" % output.one_line(message))

    def config(self, overrides: Optional[Mapping[str, Any]] = None) -> Any:
        """The server settings as this command line sees them. Raises UsageError with
        every problem in one line."""
        from trailgrep.server.config import ConfigError, load_config
        self._check_engine()
        wanted = {"data_dir": self.data_dir, "engine": self.engine,
                  "engine_url": self.engine_url}  # type: Dict[str, Any]
        wanted.update(overrides or {})
        try:
            return load_config(self.env, None, wanted)
        except ConfigError as err:
            raise UsageError("The settings cannot be used: %s" % "; ".join(err.problems))

    def app(self, why: str = "This command") -> Any:
        """The app on the data directory, built on first use. A command that needs it
        cannot run against a remote server."""
        if self.remote:
            raise UsageError("%s works on a data directory, not through a server. Run it "
                             "without --api-url (and unset TRAILGREP_API_URL)." % why)
        if self._app is None:
            engine_index_prefix()  # a malformed prefix is said as it is, not as "cannot open"
            config = self.config({"scheduler": False})
            try:
                self._app = self.deps.app_factory(config, self.env, self.log)
            except CliError:
                raise
            except Exception as err:  # noqa: BLE001 - say why in one line
                if self.debug:
                    raise
                raise CliError("The data directory %s cannot be opened: %s" % (
                    self.data_dir, getattr(err, "message", None) or err))
        return self._app

    def client(self) -> Any:
        """The SDK client: over HTTP with `--api-url`, else on the data directory."""
        if self._client is None:
            from trailgrep.sdk import Client, LocalTransport
            if self.remote:
                try:
                    transport = self.deps.transport_factory(self.api_url)
                except ValueError as err:
                    raise UsageError("--api-url: %s" % err)
                self._client = Client(self.api_url, api_key=self.api_key or "",
                                      transport=transport, env={}, sleep=self.deps.sleep,
                                      headers=CLIENT_HEADERS)
            else:
                self._client = Client(transport=LocalTransport(self.app()), api_key="",
                                      env={}, sleep=self.deps.sleep, headers=CLIENT_HEADERS)
        return self._client

    def session_client(self) -> Any:
        """An SDK client with no credentials yet, for a user who signs in with
        `client.login(...)`: over HTTP with `--api-url`, else on the data directory,
        where each request is authenticated as the server would authenticate it. The
        commands that act on the caller's own account use it, because the server
        refuses those for an API key."""
        from trailgrep.sdk import Client, LocalTransport
        if self.remote:
            try:
                transport = self.deps.transport_factory(self.api_url)
            except ValueError as err:
                raise UsageError("--api-url: %s" % err)
            return Client(self.api_url, api_key="", transport=transport, env={},
                          sleep=self.deps.sleep, headers=CLIENT_HEADERS)
        return Client(transport=LocalTransport(self.app(), authenticate=True), api_key="",
                      env={}, sleep=self.deps.sleep, headers=CLIENT_HEADERS)

    def close(self) -> None:
        if self._app is not None:
            close = getattr(self._app, "close", None)
            if callable(close):
                try:
                    close()
                except Exception as err:  # noqa: BLE001 - closing must not change the outcome
                    self.log("close failed: %s: %s" % (type(err).__name__, err))
            self._app = None

    # -- printing ----------------------------------------------------------------------

    def write(self, text: str = "") -> None:
        try:
            self.stdout.write(text + "\n")
        except UnicodeEncodeError:
            # Text the terminal's encoding cannot hold (half of a surrogate pair in a
            # stored event): printed as its escape, so that the result is still shown.
            encoding = getattr(self.stdout, "encoding", None) or "utf-8"
            self.stdout.write(text.encode(encoding, "backslashreplace").decode(encoding) + "\n")

    def note(self, text: str) -> None:
        """A remark that is not part of the result: one line on standard error."""
        self.stderr.write("note: %s\n" % output.one_line(text))

    def emit(self, value: Any, text: str) -> None:
        """Print `value` as JSON with `--json`, else `text`."""
        self.write(output.to_json(value) if self.json else text)

    def emit_list(self, items: Sequence[Any], columns: Sequence[output.Column],
                  empty: str = "Nothing to show.", extra: Optional[Dict[str, Any]] = None,
                  limit: Optional[int] = output.MAX_CELL, cap: Optional[int] = None,
                  more: str = "") -> None:
        """Print a list: `{"items": [...]}` with `--json`, else a table.

        cap: the most items the command lists. The caller asked the server for one more
        than that, so `items` longer than `cap` is a list that stops with more to list.
        The first `cap` are printed, and the list says that it is not whole: `more` as
        a note on standard error, and `"more": true` in the object of `--json`.
        """
        cut = cap is not None and len(items) > cap
        if cut:
            items = list(items)[:cap]
        if self.json:
            shown = {"items": list(items)}  # type: Dict[str, Any]
            shown.update(extra or {})
            if cut:
                shown["more"] = True
            self.write(output.to_json(shown))
        else:
            self.write(output.table(items, columns, limit, empty))
        if cut:
            self.note(more)

    def emit_record(self, value: Any, pairs: Sequence[Any]) -> None:
        """Print one resource: itself with `--json`, else `name  value` lines."""
        self.emit(value, output.record(pairs))

    def read_stdin(self) -> str:
        try:
            return self.stdin.read()
        except (OSError, ValueError) as err:
            raise CliError("Standard input could not be read: %s" % err)

    def secret(self, label: str) -> str:
        """One secret (a password, a sign-in code): asked for on the terminal without
        showing what is typed, or read as the next line of standard input when that is
        not a terminal. Raises UsageError when nothing was given."""
        if interactive(self.stdin):
            import getpass
            ask = self.deps.getpass or getpass.getpass
            try:
                value = ask("%s: " % label, self.stderr)
            except (EOFError, OSError):
                value = ""
        else:
            try:
                value = self.stdin.readline()
            except (OSError, ValueError):
                value = ""
        value = (value or "").rstrip("\r\n")
        if not value:
            raise UsageError("%s was not given. Type it when asked, or send the values on "
                             "standard input, one per line in the order the command's "
                             "help lists them." % label)
        return value

    def confirm(self, question: str, expected: str) -> bool:
        """Ask on standard error and read one line. True only for the expected answer."""
        self.stderr.write(question + " ")
        self.stderr.flush()
        try:
            answer = self.stdin.readline()
        except (OSError, ValueError):
            answer = ""
        return answer.strip() == expected


def interactive(stream: Any) -> bool:
    try:
        return bool(stream.isatty())
    except (AttributeError, ValueError):
        return False

