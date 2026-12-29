"""`trailgrep.server.main`: the command that runs the API server.

    python3 -m trailgrep.server serve [--listen 127.0.0.1:8280] [--data-dir ./trailgrep-data]
                                   [--engine chunk] [--engine-url ./trailgrep-data/chunks]
                                   [--config trailgrep.yaml]
                                   [--tls-cert fullchain.crt --tls-key private.txt]
    python3 -m trailgrep.server check        # validate the settings and exit

Settings come from `TRAILGREP_*` variables and an optional YAML file; flags win over both.
With a TLS certificate and key the server speaks HTTPS; the pair is loaded before
anything else starts, so a wrong pair stops the start with one line that says why.
"""

import argparse
import os
import sys
from typing import Any, Callable, Dict, List, Mapping, Optional, TextIO

from .config import ConfigError, load_config
from .tls import TlsError, make_context

__all__ = ["main", "startup_lines", "secret_key_set"]


def _parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="trailgrep-server", description="Run the Trailgrep API server and web app.")
    parser.add_argument("command", nargs="?", default="serve", choices=("serve", "check"),
                        help="serve (the default) runs the server; check validates the "
                             "settings and exits")
    parser.add_argument("--config", metavar="FILE", help="a YAML settings file "
                                                         "(default: TRAILGREP_CONFIG)")
    parser.add_argument("--listen", metavar="HOST:PORT", help="address to bind "
                                                              "(default 127.0.0.1:8280)")
    parser.add_argument("--data-dir", metavar="DIR", help="folder for the metadata database")
    parser.add_argument("--engine", metavar="NAME",
                        help="which search engine to use: chunk (Trailgrep's own, the "
                             "default), quickwit, or package.module:Class")
    parser.add_argument("--engine-url", metavar="URL",
                        help="where the search engine is: for the chunk engine, the "
                             "folder it keeps its indexes in (default: chunks in the data "
                             "folder) or a bucket; for quickwit, the URL it listens at "
                             "(default: its usual address)")
    parser.add_argument("--public-url", metavar="URL",
                        help="the URL people reach this server at")
    parser.add_argument("--web-dir", metavar="DIR", help="folder that holds the web app")
    parser.add_argument("--tls-cert", metavar="FILE",
                        help="PEM certificate chain; with --tls-key the server speaks HTTPS")
    parser.add_argument("--tls-key", metavar="FILE", help="PEM private key of --tls-cert")
    parser.add_argument("--failover", action="store_true",
                        help="wait for the local active server to exit before starting")
    parser.add_argument("--no-scheduler", action="store_true",
                        help="do not run service ticks and housekeeping in this process")
    return parser


def secret_key_set(app: Any) -> bool:
    """True when the store can encrypt secrets (TRAILGREP_SECRET_KEY is set)."""
    return bool(getattr(getattr(app.store, "box", None), "configured", True))


def setup_lines(app: Any) -> List[str]:
    """What to print while no person can sign in: where the setup page is and what it
    will ask for. Nothing once someone can. No command with a password in it is
    printed: a shell history and a process list are no place for one."""
    if not app.first_run:
        return []
    url = app.config["public_url"]
    first = {}  # type: Dict[str, Any]
    rules = getattr(getattr(app, "auth", None), "firstrun", None)
    if rules is not None:
        try:
            first = dict(rules.status(remote_ip=None, listen=app.config.get("listen"),
                                      trust_proxy=bool(app.config.get("trust_proxy"))))
        except Exception:  # noqa: BLE001 - the banner must print either way
            first = {}
    lines = ["", "Setup is not finished: no person can sign in yet.",
             "  Open %s/#/setup to create the first administrator." % url]
    if first.get("needs_bootstrap_key"):
        lines.append("  The page will ask for the admin API key of this install (the value "
                     "of TRAILGREP_ADMIN_API_KEY). Without it nobody can finish setup.")
    elif first.get("local_only"):
        port = getattr(app.config, "port", None)
        local = "http://127.0.0.1:%s/#/setup" % port if port else "the address above"
        lines.append("  The page must be opened on this machine (%s). From anywhere else "
                     "the server refuses to create the first administrator." % local)
        lines.append("  To finish setup from another machine, restart with "
                     "TRAILGREP_ADMIN_API_KEY set to tgk_ followed by 32 hex characters; the "
                     "page then asks for that key.")
    elif first:
        lines.append("  TRAILGREP_SETUP_FROM_ANYWHERE is on and no admin API key is set, so "
                     "whoever reaches this address first becomes the administrator. "
                     "Finish setup now, then remove the setting.")
    return lines


def role_lines(app: Any) -> List[str]:
    """What the banner says about the role of this process. Nothing for the usual case,
    one process that does everything."""
    coordinator = getattr(app, "coordinator", None)
    if coordinator is None or not getattr(coordinator, "active", False):
        return []
    try:
        state = coordinator.status()
    except Exception:  # noqa: BLE001 - the banner must print either way
        return []
    role = state.get("role")
    holder = (state.get("lease") or {}).get("holder") or {}
    timeout = int((state.get("lease") or {}).get("timeout_seconds") or 0)
    where = "host %s, pid %s" % (holder.get("host") or "unknown", holder.get("pid") or "?")
    if role == "standby":
        return ["  Role     standby. Another process (%s) holds the worker lease of this "
                "data directory." % where,
                "           This one serves requests and runs no background work. It "
                "takes over when that one has not renewed the lease for %d seconds."
                % timeout]
    if role == "api":
        lines = ["  Role     api (TRAILGREP_ROLE=api). This process serves requests and never "
                 "runs the background work."]
        if not holder or not holder.get("live"):
            lines.append("           No process holds the worker lease now: nothing "
                         "collects data or runs detections until one starts.")
        return lines
    if role == "worker":
        return ["  Role     worker (TRAILGREP_ROLE=worker). This process runs the background "
                "work. Its HTTP API answers /healthz, /metrics, /v1/health and /v1/status "
                "only."]
    return []


def _engine_line(app: Any) -> str:
    """Which engine it is, and its address."""
    url = app.config["engine_url"]
    provider = app.config.get("engine")
    if not provider:
        return str(url)
    return "%s (%s)" % (url, provider)


def startup_lines(app: Any) -> List[str]:
    """What the server prints once it is ready: the URL, and on a first run how to
    create the first administrator."""
    url = app.config["public_url"]
    lines = ["Trailgrep is running at %s" % url,
             "  API      %s/v1   (liveness: %s/healthz)" % (url, url),
             "  Engine   %s" % _engine_line(app),
             "  Data     %s" % app.config["data_dir"]]
    pair = getattr(app.config, "tls", None)
    if pair:
        lines.append("  TLS      on, certificate %s" % pair[0])
    elif not getattr(app.config, "secure", False) and \
            getattr(app.config, "host", "127.0.0.1") not in ("127.0.0.1", "::1", "localhost"):
        lines.append("  TLS      off, and the server listens beyond this machine. Set "
                     "TRAILGREP_TLS_CERT and TRAILGREP_TLS_KEY, or put a TLS proxy in front and "
                     "set TRAILGREP_PUBLIC_URL to its https:// address.")
    if getattr(app, "plugins", None):
        lines.append("  Plugins  %s" % ", ".join(app.plugins))
    lines.extend(role_lines(app))
    lines.extend("  Notice   %s" % notice for notice in getattr(app.config, "notices", ()))
    if app.config.get("web_dir"):
        lines.insert(1, "  Web app  %s/" % url)
    else:
        lines.append("  The web app folder was not found, so only the API is served. "
                     "Set TRAILGREP_WEB_DIR to the folder that holds index.html.")
    skipped = sorted(name for name, state in app.route_report.items() if state != "ok")
    if skipped:
        lines.append("  Route modules that failed to load and were skipped: %s"
                     % ", ".join(skipped))
    if not secret_key_set(app):
        lines.extend([
            "",
            "TRAILGREP_SECRET_KEY is not set, so credentials cannot be saved yet (source "
            "connections, sinks, single sign-on).",
            "  Make one with: python3 -c \"import secrets; print(secrets.token_urlsafe(32))\"",
            "  Set it in the environment, keep it safe, and restart. Losing it loses the "
            "saved credentials.",
        ])
    lines.extend(setup_lines(app))
    return lines


def main(argv: Optional[List[str]] = None, env: Optional[Mapping[str, str]] = None,
         out: Optional[TextIO] = None, serve: Optional[Callable[..., None]] = None,
         app_factory: Optional[Callable[..., Any]] = None,
         tls_factory: Optional[Callable[..., Any]] = None) -> int:
    """Run `serve` (or `check`). Returns the process exit code.

    `env`, `out`, `serve`, `app_factory` and `tls_factory` are for tests: the
    environment to read, where to print, and stand-ins for the socket server, the app
    and the loading of the TLS certificate.
    """
    out = out or sys.stdout
    env = os.environ if env is None else env
    try:
        args = _parser().parse_args(argv)
    except SystemExit as stop:  # argparse printed its own message
        return int(stop.code or 0)
    overrides = {"listen": args.listen, "data_dir": args.data_dir, "engine": args.engine,
                 "engine_url": args.engine_url, "public_url": args.public_url,
                 "web_dir": args.web_dir, "tls_cert": args.tls_cert,
                 "tls_key": args.tls_key}
    if args.no_scheduler:
        overrides["scheduler"] = False
    try:
        config = load_config(env, args.config, overrides)
    except ConfigError as err:
        out.write("Trailgrep cannot start. %s\n" % err)
        return 2
    if config.tls:
        try:
            (tls_factory or make_context)(*config.tls)
        except TlsError as err:
            out.write("Trailgrep cannot start: %s.\n" % err)
            return 2
    if args.command == "check":
        out.write("The settings are valid.\n")
        for name in sorted(config):
            shown = config[name]  # a secret setting holds a mark, never its value
            out.write("  %s = %s (%s)\n" % (name, shown, config.sources.get(name, "")))
        for notice in config.notices:
            out.write("Notice: %s\n" % notice)
        return 0

    if args.failover:
        try:
            ownership = _active_server(config["data_dir"], out)
        except (ImportError, OSError) as err:
            out.write("Trailgrep cannot acquire the local failover lock: %s. "
                      "Use a local POSIX file system.\n" % err)
            return 1
        except KeyboardInterrupt:
            return 0
        with ownership:
            return _run(config, env, out, serve, app_factory)
    return _run(config, env, out, serve, app_factory)


def _active_server(directory: str, out: TextIO) -> Any:
    """Keep one shared endpoint across process crashes, before opening SQLite.

    POSIX record locks belong to the process. A forked scan worker cannot keep
    the parent active after a crash. Never unlink or replace the lock file.
    """
    import fcntl

    os.makedirs(directory, mode=0o700, exist_ok=True)
    path = os.path.join(directory, ".trailgrep-active.lock")
    flags = os.O_RDWR | os.O_CREAT | getattr(os, "O_NOFOLLOW", 0)
    handle = os.fdopen(os.open(path, flags, 0o600), "r+b")
    try:
        try:
            fcntl.lockf(handle, fcntl.LOCK_EX | fcntl.LOCK_NB)
        except BlockingIOError:
            out.write("Waiting for the active Trailgrep server to exit.\n")
            out.flush()
            fcntl.lockf(handle, fcntl.LOCK_EX)
        return handle
    except BaseException:
        handle.close()
        raise


def _run(config: Any, env: Mapping[str, str], out: TextIO,
         serve: Optional[Callable[..., None]], app_factory: Optional[Callable[..., Any]]) -> int:
    if app_factory is None:
        from .app import App
        app_factory = App
    try:
        app = app_factory(config, env=env)
    except Exception as err:  # noqa: BLE001 - say why in one line, not with a traceback
        out.write("Trailgrep cannot start: %s\n" % (getattr(err, "message", None) or err))
        return 1
    if serve is None:
        from .httpd import serve as serve_forever
        serve = serve_forever

    def ready(server: Any = None) -> None:
        for line in startup_lines(app):
            out.write(line + "\n")
        out.flush()

    try:
        serve(app, ready)
    except TlsError as err:
        out.write("Trailgrep cannot start: %s.\n" % err)
        return 2
    except OSError as err:
        out.write("Trailgrep cannot listen on %s: %s. Choose another address with --listen or "
                  "TRAILGREP_LISTEN.\n" % (config["listen"], err.strerror or err))
        return 1
    except KeyboardInterrupt:
        pass
    finally:
        close = getattr(app, "close", None)
        if callable(close):
            close()
    out.write("Trailgrep stopped.\n")
    return 0
