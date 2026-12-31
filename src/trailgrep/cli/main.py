"""One run of the `trailgrep` command: `trailgrep.cli.main:main`. The system starts
`trailgrep.cli.entry:program`, which calls it.

    main(["query", "eventName=ConsoleLogin", "--start", "-1h"]) -> exit status

A command prints its result on standard output. A failure is one line on standard error
(`trailgrep: <what went wrong and what to do>`) and a non-zero exit status; `--debug` adds
the traceback. Exit status: 0 success, 1 failure, 2 bad usage, 3 validation or test
failures.
"""

import os
import re
import sys
import traceback
from typing import Any, List, Mapping, Optional, TextIO

from trailgrep.core.plugins import PluginError, load_plugins, plugin_names

from . import output
from .context import Context, Deps, engine_setting_error
from .errors import EXIT_FAILURE, EXIT_OK, EXIT_USAGE, CliError, UsageError
from .parser import PROG, build_parser, parse

__all__ = ["main"]

_BARE_404 = re.compile(r"^No such [A-Za-z _-]+\.$")
#: Where the API names a route as the way out, the command that calls that route.
_IN_COMMANDS = (
    (re.compile(r"\(DELETE /v1/indexes/([^/\s)]+)/legal-hold\)"),
     r"(trailgrep index release \1 --reason TEXT)"),
    (re.compile(r"\(POST /v1/query, the search page\)"), "(trailgrep query)"),
    (re.compile(r"GET /v1/connections lists them\."), "`trailgrep connections list` lists them."),
    (re.compile(r"GET /v1/intake/listeners lists them\."),
     "`trailgrep intake listeners list` lists them."),
    (re.compile(r"GET /v1/threat-feeds lists them\."), "`trailgrep feeds list` lists them."),
    # what a feed may be fetched from: the field of the API is an option here
    (re.compile(r"add allow_http: true to the feed"), "add --allow-http to the command"),
    (re.compile(r"set allow_private on the feed"), "pass --allow-private"),
)


def _fail(stderr: TextIO, message: Any) -> None:
    stderr.write("%s: %s\n" % (PROG, output.one_line(message) or "the command failed"))


def _api_message(err: Any) -> str:
    """The API's message. A plain "No such ..." says nothing about which one, so the
    address that was asked for is added."""
    message = output.one_line(err.message)
    path = getattr(err, "path", None)
    if err.status == 404 and path and _BARE_404.match(message):
        message = "%s Nothing is stored at %s." % (message, path)
    for route, command in _IN_COMMANDS:
        message = route.sub(command, message)
    return message


def main(argv: Optional[List[str]] = None, env: Optional[Mapping[str, str]] = None,
         stdout: Optional[TextIO] = None, stderr: Optional[TextIO] = None,
         stdin: Optional[TextIO] = None, deps: Optional[Deps] = None) -> int:
    """Run one command and return its exit status.

    `env`, the streams and `deps` are for tests and for embedding: the environment to
    read, where to print, and stand-ins for the app, the engine, the server and the
    clock (see `trailgrep.cli.context.Deps`).
    """
    from trailgrep.sdk import ApiError

    env = os.environ if env is None else env
    stdout = sys.stdout if stdout is None else stdout
    stderr = sys.stderr if stderr is None else stderr
    stdin = sys.stdin if stdin is None else stdin
    deps = deps or Deps()
    arguments = list(sys.argv[1:] if argv is None else argv)

    try:
        args = parse(build_parser(stdout, stderr), arguments)
    except SystemExit as stop:  # argparse printed help or a usage error
        code = stop.code
        return code if isinstance(code, int) else (EXIT_OK if code is None else EXIT_USAGE)
    except ValueError as err:
        # A module that a command names did not load: it reads a TRAILGREP_* setting when
        # it is loaded (the TRAILGREP_PRESSURE_* ones are), the setting is malformed, and
        # the message says what it must be. No command can be looked up without it.
        if "--debug" in arguments:
            traceback.print_exc(file=stderr)
        _fail(stderr, err)
        return EXIT_USAGE

    context = Context(args, env, stdout, stderr, stdin, deps)
    try:
        try:
            # The deployment's own modules (TRAILGREP_PLUGINS), before the command runs.
            load_plugins(plugin_names(None, env), context.log)
        except PluginError as err:
            raise UsageError(str(err))
        code = args.run(context)
        return EXIT_OK if code is None else int(code)
    except CliError as err:
        if context.debug:
            traceback.print_exc(file=stderr)
        _fail(stderr, err.message)
        return err.code
    except ApiError as err:
        if context.debug:
            traceback.print_exc(file=stderr)
        _fail(stderr, _api_message(err))
        return EXIT_FAILURE
    except BrokenPipeError:
        return EXIT_FAILURE  # the reader went away (`trailgrep query ... | head`)
    except KeyboardInterrupt:
        _fail(stderr, "interrupted")
        return 130
    except Exception as err:  # noqa: BLE001 - never a traceback unless asked for
        if context.debug:
            traceback.print_exc(file=stderr)
        if isinstance(err, ValueError) and str(err) == engine_setting_error():
            # The engine module did not load: TRAILGREP_ENGINE_INDEX_PREFIX is malformed.
            # The variable's message says what it must be; nothing else is wrong.
            _fail(stderr, err)
            return EXIT_USAGE
        _fail(stderr, "%s: %s. Run again with --debug for the traceback."
              % (type(err).__name__, output.one_line(err) or "no message"))
        return EXIT_FAILURE
    finally:
        context.close()
        try:
            stdout.flush()
        except (OSError, ValueError):
            pass


if __name__ == "__main__":  # pragma: no cover
    sys.exit(main())
