"""`serve`, `doctor`, `demo`, `mcp`, `bench`, `status`, `config`, `completion`, `version`."""

import argparse
import importlib
import inspect
import os
import sys
from typing import Any, Dict, List, Optional, Tuple

from .. import output
from ..context import Context, engine_index_prefix, engine_setting_error, interactive
from ..errors import CliError, UsageError
from ..parser import group, leaf
from ..times import parse_size

BYTES_PER_EVENT = 1000      # a rough size of one raw demo event, to turn --size into a count
REMOTE_EVENTS = (2000, 2000000)   # what POST /v1/demo/seed accepts
DEMO_POLL_SECONDS = 2
DEMO_POLLS = 900            # stop asking a server about its demo after 30 minutes
_HIDDEN = "(set, hidden)"
BENCH_ALIASES = {"correctness": "b0_correctness", "ingest": "b1_ingest",
                 "index-size": "b2_index_size", "freshness": "b3_freshness",
                 "latency": "b4_latency", "baselines": "b5_baselines"}


def register_first(commands: Any, common: Any) -> None:
    serve = leaf(commands, common, "serve", run_serve,
                 "Run the API, the web app, the ingest workers and the detection "
                 "scheduler in one process",
                 epilog="The server reads the same TRAILGREP_* settings as "
                        "`trailgrep config show` prints. Stop it with Ctrl-C.")
    serve.add_argument("--listen", metavar="HOST:PORT",
                       help="the address to bind (default 127.0.0.1:8280)")
    serve.add_argument("--failover", action="store_true",
                       help="wait for exclusive ownership of the local data directory "
                            "before opening the server (use on both peers)")
    serve.add_argument("--no-workers", action="store_true",
                       help="serve the API and the web app only: no ingest workers, no "
                            "detection scheduler, no housekeeping")
    from .. import doctor
    leaf(commands, common, "doctor", doctor.run,
         "Check Python, the engine, the data directory and object storage access; "
         "print fixes",
         epilog="Exit status 3 when a check fails.")
    demo = leaf(commands, common, "demo", run_demo,
                "Generate sample logs, ingest them, load the starter rules, print the URL",
                epilog="The sample data describes a made-up company. It needs the search "
                       "engine to be running. With --api-url the server loads the data "
                       "and this command waits for it.")
    demo.add_argument("--size", default="200MB", metavar="SIZE",
                      help="about how much raw log data to generate, for example 50MB or "
                           "1GB (default 200MB); one event is counted as 1 kB")
    demo.add_argument("--remove", action="store_true",
                      help="take the demo data out again instead of loading it")


def register_last(commands: Any, common: Any) -> None:
    mcp = leaf(commands, common, "mcp", run_mcp, "Run the MCP server for AI agents",
               epilog="The MCP server holds no data: it forwards each message to the API "
                      "server at --api-url with the API key, so the key's role decides "
                      "what an agent can do.")
    mcp.add_argument("--stdio", action="store_true",
                     help="talk over standard input and output (the default)")
    mcp.add_argument("--http", metavar="HOST:PORT",
                     help="serve streamable HTTP on a local port instead, for example "
                          "127.0.0.1:8281")
    bench = leaf(commands, common, "bench", run_bench,
                 "Run a benchmark suite from bench/",
                 epilog="Options after the suite name go to the suite, for example: "
                        "trailgrep bench ingest --data DIR --workers 8. The benchmarks ship "
                        "with the source repository, not with the installed package.")
    bench.add_argument("suite", help="the suite: b0_correctness, b1_ingest, b2_index_size, "
                                     "b3_freshness, b4_latency, b5_baselines, or the "
                                     "short name: correctness, ingest, index-size, "
                                     "freshness, latency, baselines")
    bench.add_argument("options", nargs=argparse.REMAINDER, metavar="options",
                       help="options for the suite")
    leaf(commands, common, "status", run_status,
         "Show whether the engine, the sources, the rules and the sinks are healthy",
         epilog="Exit status 1 when the status is not ok.")
    config = group(commands, common, "config",
                   "Show the settings; export, compare and apply configuration as code")
    leaf(config, common, "show", config_show,
         "Print the settings in effect and where each one comes from. Secrets are "
         "never printed")
    from . import configcode
    configcode.register_config(config, common)      # export, diff, apply
    completion = leaf(commands, common, "completion", run_completion,
                      "Print a shell completion script",
                      epilog="Load it with: source <(trailgrep completion bash)")
    completion.add_argument("shell", choices=("bash", "zsh"),
                            help="the shell to write the script for")
    leaf(commands, common, "version", run_version, "Print the version")


# -- serve -------------------------------------------------------------------------------


class _Split(object):
    """Where the server prints. Lines that say why it cannot run are kept back, to be
    reported as the one error line; everything else goes to standard output."""

    def __init__(self, stream: Any):
        self.stream = stream
        self.problems: List[str] = []
        self._held = ""

    def write(self, text: str) -> int:
        self._held += text
        while "\n" in self._held:
            line, self._held = self._held.split("\n", 1)
            if line.startswith("Trailgrep cannot"):
                self.problems.append(line)
            else:
                self.stream.write(line + "\n")
        return len(text)

    def flush(self) -> None:
        if self._held and not self._held.startswith("Trailgrep cannot"[:len(self._held)]):
            self.stream.write(self._held)
            self._held = ""
        flush = getattr(self.stream, "flush", None)
        if callable(flush):
            flush()

    def close(self) -> None:
        if self._held:
            if self._held.startswith("Trailgrep cannot"):
                self.problems.append(self._held)
            else:
                self.stream.write(self._held)
            self._held = ""


def run_serve(ctx: Context) -> None:
    args = ctx.args
    overrides = {"listen": args.listen} if args.listen else {}
    ctx.config(overrides)                   # every bad setting, as one usage error
    engine_index_prefix()                   # and a malformed index prefix as another
    # The server reads the environment and its configuration file itself. Only what was
    # given here as a flag is handed on: an address made up here would win over the
    # `engine_url` of the file and point another engine at the default one's address.
    command = ["serve", "--data-dir", ctx.data_dir]
    if getattr(args, "engine_url", None):
        command += ["--engine-url", ctx.engine_url]
    if getattr(args, "engine", None):
        command += ["--engine", ctx.engine]
    if args.listen:
        command += ["--listen", args.listen]
    if args.failover:
        command.append("--failover")
    if args.no_workers:
        command.append("--no-scheduler")
    serve_main = ctx.deps.serve_main
    if serve_main is None:
        from trailgrep.server.main import main as serve_main
    out = _Split(ctx.stdout)
    try:
        code = serve_main(command, env=ctx.env, out=out)
    finally:
        out.close()
    if code:
        why = " ".join(out.problems) or "The server stopped with status %s." % code
        raise CliError(why, 2 if code == 2 else 1)


# -- demo --------------------------------------------------------------------------------


def _count(value: Any) -> Any:
    """A summary value as one number: a count, the length of a list, or a `total`."""
    if isinstance(value, dict):
        return value.get("total", len(value))
    if isinstance(value, (list, tuple)):
        return len(value)
    return value


def _demo_through_server(ctx: Context, size: int) -> Dict[str, Any]:
    """Load or remove the demo on the server `--api-url` names. Loading can take minutes,
    so the server does it in the background and this asks how far it is."""
    client = ctx.client()
    if ctx.args.remove:
        return dict(client.demo.remove())
    events = size // BYTES_PER_EVENT
    if not REMOTE_EVENTS[0] <= events <= REMOTE_EVENTS[1]:
        raise UsageError("--size must be from 2MB to 2GB when the demo is loaded through "
                         "a server.")
    view = client.demo.seed(events=events)
    shown = None
    for _ in range(DEMO_POLLS):
        state = view.get("state")
        if state == "ready":
            return dict(view.get("summary") or {})
        if state == "failed":
            raise CliError("The demo data could not be loaded: %s. `trailgrep doctor` checks "
                           "what Trailgrep needs." % output.one_line(
                               view.get("error") or "the server did not say why").rstrip("."))
        stage = (view.get("progress") or {}).get("stage")
        if stage and stage != shown:
            shown = stage
            (ctx.note if interactive(ctx.stderr) else ctx.log)("demo: %s" % stage)
        ctx.deps.sleep(DEMO_POLL_SECONDS)
        view = client.demo.status()
    raise CliError("The demo data is still being loaded after %d minutes. `trailgrep demo` "
                   "run again waits for it." % (DEMO_POLLS * DEMO_POLL_SECONDS // 60))


def run_demo(ctx: Context) -> None:
    args = ctx.args
    size = parse_size(args.size, "--size")
    if size < 1000 ** 2:
        raise UsageError("--size must be 1MB or more.")
    if ctx.remote:
        _demo_summary(ctx, _demo_through_server(ctx, size), ctx.api_url, None)
        return
    name = ctx.deps.demo_module
    try:
        module = importlib.import_module(name)
        action = getattr(module, "unseed" if args.remove else "seed")
    except (ImportError, AttributeError):
        action = None
    if not callable(action):
        raise CliError("The demo data is not part of this installation: the module %s has "
                       "no `seed` function. Ingest your own files with `trailgrep ingest`."
                       % name)
    app = ctx.app("`trailgrep demo`")

    def progress(step: Any) -> None:
        stage = step.get("stage") if isinstance(step, dict) else step
        if interactive(ctx.stderr):
            ctx.note("demo: %s" % output.cell(stage, None))
        else:
            ctx.log("demo: %s" % output.cell(stage, None))

    offered = {"events": max(1000, size // BYTES_PER_EVENT), "size_bytes": size,
               "progress": progress}
    try:
        accepted = inspect.signature(action).parameters
    except (TypeError, ValueError):
        accepted = {}  # type: ignore[assignment]
    wanted = {} if args.remove else {key: value for key, value in offered.items()
                                     if key in accepted}
    try:
        result = action(app, **wanted)
    except CliError:
        raise
    except Exception as err:  # noqa: BLE001 - one line, unless --debug
        if ctx.debug:
            raise
        raise CliError("The demo data could not be %s: %s. `trailgrep doctor` checks what "
                       "Trailgrep needs." % (
                           "removed" if args.remove else "loaded",
                           output.one_line(getattr(err, "message", None) or err).rstrip(".")
                           or type(err).__name__))
    url = app.config.get("public_url") or "http://%s" % app.config.get("listen")
    _demo_summary(ctx, dict(result) if isinstance(result, dict) else {}, url, ctx.data_dir)


def _demo_summary(ctx: Context, summary: Dict[str, Any], url: str,
                  data_dir: Optional[str]) -> None:
    if ctx.args.remove:
        removed = summary.get("removed") or {}
        line = summary.get("line")
        if isinstance(line, str) and line.strip():
            # The server's own sentence: what went, and what stays behind and why.
            text = output.one_line(line)
        else:
            text = "Removed the demo data: %s." % (", ".join(
                "%s %s" % (count, kind) for kind, count in sorted(removed.items()) if count)
                or "there was none")
        ctx.emit(summary, text)
        return
    summary.setdefault("url", url)
    if ctx.json:
        ctx.write(output.to_json(summary))
        return
    ctx.write("The demo data is loaded.")
    shown = [(key.replace("_", " "), _count(summary[key]))
             for key in ("events", "days", "indexes", "connections", "rule_packs", "rules",
                         "alerts", "cases", "stories", "saved_queries", "users")
             if isinstance(_count(summary.get(key)), (int, float))
             and not isinstance(_count(summary.get(key)), bool)]
    if shown:
        ctx.write(output.record(shown))
    if data_dir is None:
        ctx.write("Open %s" % url)
        return
    # The demo's users have no password. While no person can sign in, the next step is
    # the setup page, which asks for the admin API key when the install has one.
    try:
        app = ctx.app("`trailgrep demo`")
        nobody, asks_key = bool(app.first_run), app.auth.firstrun.needs_bootstrap_key()
    except Exception:  # noqa: BLE001 - the summary must print either way
        nobody, asks_key = False, False
    if not nobody:
        ctx.write("Start the server with `trailgrep serve --data-dir %s`, then open %s"
                  % (data_dir, url))
    else:
        ctx.write("Start the server with `trailgrep serve --data-dir %s`, open %s, and create "
                  "the first administrator there%s."
                  % (data_dir, url,
                     " (you will be asked for your admin API key)" if asks_key else ""))


# -- mcp ---------------------------------------------------------------------------------


def run_mcp(ctx: Context) -> int:
    args = ctx.args
    command: List[str] = []
    if args.stdio:
        command.append("--stdio")
    if args.http:
        command += ["--http", args.http]
    if ctx.api_url:
        command += ["--api-url", ctx.api_url]
    if ctx.api_key:
        command += ["--api-key", ctx.api_key]
    mcp_main = ctx.deps.mcp_main
    if mcp_main is None:
        from trailgrep.mcp.stdio import main as mcp_main
    return int(mcp_main(command, stdin=ctx.stdin, stdout=ctx.stdout, stderr=ctx.stderr,
                        environ=dict(ctx.env)) or 0)


# -- bench -------------------------------------------------------------------------------


def _bench_root(ctx: Context) -> Optional[str]:
    """The folder that holds `bench/harness/`: the one given, the working directory or
    one above it, or the source checkout this package runs from."""
    def holds(folder: str) -> bool:
        return os.path.isfile(os.path.join(folder, "bench", "harness", "__init__.py"))

    if ctx.deps.bench_root is not None:
        root = os.path.abspath(str(ctx.deps.bench_root))
        return root if holds(root) else None
    here = os.path.dirname(os.path.abspath(__file__))
    candidates = [os.getcwd(), os.path.dirname(os.getcwd()),
                  os.path.abspath(os.path.join(here, "..", "..", "..", ".."))]
    for folder in candidates:
        if holds(folder):
            return folder
    return None


def run_bench(ctx: Context) -> int:
    args = ctx.args
    root = _bench_root(ctx)
    if root is None:
        raise CliError("The benchmarks are not here: no bench/harness folder was found. "
                       "Run `trailgrep bench` from a checkout of the source repository.")
    names = sorted(name[:-3] for name in os.listdir(os.path.join(root, "bench", "harness"))
                   if name.startswith("b") and name[1:2].isdigit() and name.endswith(".py"))
    wanted = BENCH_ALIASES.get(args.suite, args.suite)
    matches = [name for name in names if name == wanted or name.split("_", 1)[0] == wanted]
    if len(matches) != 1:
        raise UsageError("No benchmark suite is named %s. The suites are: %s."
                         % (args.suite, ", ".join(names)))
    options = list(args.options)
    if options[:1] == ["--"]:
        options = options[1:]
    added = root not in sys.path
    if added:
        sys.path.insert(0, root)
    try:
        code = ctx.deps.bench_run(matches[0], options)
    except SystemExit as stop:               # the suite's own argument parser
        code = stop.code if isinstance(stop.code, int) else (0 if stop.code is None else 1)
    finally:
        if added and root in sys.path:
            sys.path.remove(root)
    if code:
        raise CliError("The benchmark %s stopped with status %s." % (matches[0], code),
                       2 if code == 2 else 1)
    return 0


# -- status ------------------------------------------------------------------------------


_ROLES = {
    "primary": "primary: it serves requests and runs the background work",
    "worker": "worker: it runs the background work and its API is closed",
    "standby": "standby: it serves requests and takes over the background work when the "
               "holder of the worker lease stops",
    "api": "api: it serves requests and never runs the background work",
    "inactive": "this command, which is not a server and runs no background work",
}


def _process_text(process: Dict[str, Any]) -> str:
    """The role of the process that answered and who holds the worker lease of its data
    directory, from `process.role` and `process.lease.holder` of `GET /v1/status`. The
    holder is the one process that collects data and runs the detections."""
    role = str(process.get("role") or "unknown")
    lease = process.get("lease") if isinstance(process.get("lease"), dict) else {}
    holder = lease.get("holder") if isinstance(lease.get("holder"), dict) else None
    if holder is None:
        held = ("No process holds the worker lease: nothing collects data or runs "
                "detections until a server starts")
    elif holder.get("this_process"):
        held = "It holds the worker lease"
    else:
        where = "host %s, pid %s" % (holder.get("host") or "unknown", holder.get("pid") or "?")
        if holder.get("live") is False:
            held = ("The worker lease was held by %s, which last renewed it %s seconds ago. "
                    "Another process may take it after %s seconds without a renewal" % (
                        where, _whole(holder.get("seconds_since_renewal")),
                        _whole(lease.get("timeout_seconds"))))
        else:
            held = "The worker lease is held by %s" % where
    return "%s. %s." % (_ROLES.get(role, role), held)


def _whole(value: Any) -> str:
    """A number of seconds without its fraction; `?` for anything else."""
    if isinstance(value, (int, float)) and not isinstance(value, bool):
        return str(int(round(value)))
    return "?"


def _index_prefix(ctx: Context, engine: Dict[str, Any]) -> Optional[str]:
    """The prefix before the index names in the engine, when it is not the default.
    On a data directory it is this process's own (`TRAILGREP_ENGINE_INDEX_PREFIX`, read by
    `trailgrep.engine`); through a server it is the server's, when the server says it."""
    if ctx.remote:
        found = engine.get("index_prefix")
        if not isinstance(found, str) or not found:
            return None
        if engine_setting_error() is None:
            from trailgrep.engine import DEFAULT_INDEX_PREFIX
            return None if found == DEFAULT_INDEX_PREFIX else found
        return found
    found = engine_index_prefix()
    from trailgrep.engine import DEFAULT_INDEX_PREFIX
    return None if found == DEFAULT_INDEX_PREFIX else found


def _trouble_rows(status: Dict[str, Any]) -> List[Tuple[str, str]]:
    """The rows of the status text for the platform watchdog and for each service that
    did not start or runs without something it needs. A server that reports none of
    these, an older one for example, gets no row."""
    rows = []  # type: List[Tuple[str, str]]
    watchdog = status.get("watchdog")
    if isinstance(watchdog, dict):
        refused = int(watchdog.get("start_failures") or 0)
        if not watchdog.get("expected"):
            text = "not meant to run in this process"
        elif watchdog.get("running"):
            text = "running"
        else:
            text = "not running; the server keeps trying to start it"
        if refused:
            text += " (%d start%s refused)" % (refused, "" if refused == 1 else "s")
        rows.append(("watchdog", text))
    services = status.get("services")
    services = services if isinstance(services, dict) else {}
    for key, what in (("failed", "did not start"), ("impaired", "impaired")):
        found = services.get(key)
        for name, why in sorted(found.items()) if isinstance(found, dict) else ():
            rows.append(("service", "%s %s: %s" % (name, what, output.cell(why, None))))
    return rows


def run_status(ctx: Context) -> None:
    status = ctx.client().status()
    state = status.get("status")
    if ctx.json:
        ctx.write(output.to_json(status))
    else:
        engine = status.get("engine") or {}
        sources = status.get("sources") or {}
        rules = status.get("rules") or {}
        sinks = status.get("sinks") or {}
        store = status.get("store") or {}
        scheduler = status.get("scheduler") or {}
        rows = [
            ("status", state), ("version", status.get("version")),
            ("where", ctx.api_url if ctx.remote else "data directory %s" % ctx.data_dir),
            ("engine", "%s at %s, %s indexes%s" % (
                engine.get("status"), engine.get("url"), output.cell(engine.get("indexes")),
                ": %s" % engine["error"] if engine.get("error") else "")),
            ("sources", "%s in all: %s healthy, %s delayed, %s quiet, %s failing, %s paused"
             % tuple(sources.get(name, 0) for name in ("total", "healthy", "delayed", "quiet",
                                                       "failing", "paused"))),
            ("rules", "%s active, %s staging, %s paused, %s with errors"
             % tuple(rules.get(name, 0) for name in ("active", "staging", "paused",
                                                     "errors"))),
            ("sinks", "%s in all, %s failing" % (sinks.get("total", 0),
                                                 sinks.get("failing", 0))),
            ("secret key", "set" if store.get("secret_key_set") else "not set"),
            ("scheduler", "running" if scheduler.get("running") else "not running"),
        ]
        rows.extend(_trouble_rows(status))
        prefix = _index_prefix(ctx, engine)
        if prefix:
            rows.insert(4, ("index prefix", "%s (TRAILGREP_ENGINE_INDEX_PREFIX): every index "
                                            "of this deployment is %s<name> in the engine"
                            % (prefix, prefix)))
        if isinstance(status.get("process"), dict):
            rows.append(("process", _process_text(status["process"])))
        ctx.write(output.record(rows))
    if state != "ok":
        reasons = status.get("reasons") or {}
        why = "; ".join("%s: %s" % (name, output.cell(text, None))
                        for name, text in sorted(reasons.items())) \
            if isinstance(reasons, dict) else output.cell(reasons, None)
        raise CliError("The status is %s. %s" % (state or "unknown",
                                                 why or "`trailgrep doctor` says what to fix."))


# -- config ------------------------------------------------------------------------------


def _safe_url(value: Any) -> Any:
    """A URL without the credentials it may carry."""
    if not isinstance(value, str) or "://" not in value:
        return value
    head, _, rest = value.partition("://")
    host, slash, tail = rest.partition("/")
    if "@" in host:
        host = "***@" + host.rsplit("@", 1)[1]
    return "%s://%s%s%s" % (head, host, slash, tail)


def config_show(ctx: Context) -> None:
    from trailgrep.server.config import SETTINGS

    config = ctx.config()
    rows: List[Dict[str, Any]] = []
    for name in SETTINGS:
        origin = config.sources.get(name, "default")
        if name in ("data_dir", "engine", "engine_url"):   # this command line resolves these
            variable = "TRAILGREP_" + name.upper()
            option = "--" + name.replace("_", "-")
            origin = option if getattr(ctx.args, name, None) else (
                variable if ctx.env.get(variable) else "default")
        rows.append({"name": name, "value": _safe_url(config.get(name)), "from": origin})
    for name, variable in (("secret_key", "TRAILGREP_SECRET_KEY"),
                           ("admin_api_key", "TRAILGREP_ADMIN_API_KEY")):
        held = bool((ctx.env.get(variable) or "").strip())
        rows.append({"name": name, "value": _HIDDEN if held else None,
                     "from": variable if held else "not set"})
    rows.append({"name": "api_url", "value": _safe_url(ctx.api_url),
                 "from": "--api-url" if getattr(ctx.args, "api_url", None)
                 else ("TRAILGREP_API_URL" if ctx.api_url else "not set")})
    rows.append({"name": "api_key", "value": _HIDDEN if ctx.api_key else None,
                 "from": "--api-key" if getattr(ctx.args, "api_key", None)
                 else ("TRAILGREP_API_KEY" if ctx.api_key else "not set")})
    if ctx.json:
        ctx.write(output.to_json({"settings": rows}))
    else:
        ctx.write(output.table(rows, [("setting", "name"), ("value", "value"),
                                      ("from", "from")], limit=None))


# -- completion and version --------------------------------------------------------------


def run_completion(ctx: Context) -> None:
    from ..completion import script
    from ..parser import build_parser
    ctx.stdout.write(script(ctx.args.shell, build_parser()))


def run_version(ctx: Context) -> None:
    import trailgrep
    version = getattr(trailgrep, "__version__", "unknown")
    ctx.emit({"version": version,
              "python": ".".join(str(part) for part in sys.version_info[:3])},
             "trailgrep %s" % version)
