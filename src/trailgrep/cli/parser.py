"""The argparse tree of the `trailgrep` command.

    args = parse(build_parser(stdout, stderr), argv)    # args.run is the command's function

Global options are accepted before the command and after it (`trailgrep --json index list`
and `trailgrep index list --json`). A usage error is one line on standard error and exit
status 2.
"""

import argparse
import re
import sys
from typing import Any, Callable, List, Optional, Sequence, TextIO, Tuple

from .context import DEFAULT_DATA_DIR, DEFAULT_ENGINE, DEFAULT_ENGINE_URL

__all__ = ["build_parser", "parse", "normalize", "walk", "leaf", "group", "is_group", "options_of",
           "PROG", "TIME_OPTIONS"]

PROG = "trailgrep"
#: The options that take a time. Their value may be an offset such as `-1h`.
TIME_OPTIONS = ("--start", "--end", "--from", "--to", "--since")
_OFFSET = re.compile(r"^-[0-9]")
DESCRIPTION = ("Trailgrep: a data lake for security events, with search and detection on logs "
               "in object storage. Commands work on the data directory in this process, or "
               "through a running server when --api-url is given.")
EPILOG = ("Exit status: 0 success, 1 failure, 2 bad usage, 3 validation or test failures "
          "(rules validate, rules test, doctor).")


class Parser(argparse.ArgumentParser):
    """An ArgumentParser that writes to the streams it was given and reports a usage
    error as one line."""

    out = None  # type: Optional[TextIO]
    err = None  # type: Optional[TextIO]

    def _stream(self, file: Any) -> Any:
        if file is sys.stdout:
            return self.out or sys.stdout
        if file is None or file is sys.stderr:
            return self.err or sys.stderr
        return file

    def print_help(self, file: Any = None) -> None:
        self._print_message(self.format_help(), sys.stdout if file is None else file)

    def print_usage(self, file: Any = None) -> None:
        self._print_message(self.format_usage(), sys.stdout if file is None else file)

    def _print_message(self, message: Any, file: Any = None) -> None:
        if message:
            self._stream(file).write(message)

    def error(self, message: str) -> Any:
        text = " ".join(str(message).split()).rstrip(".")
        self._stream(None).write("%s: %s. Run `%s --help` to see the options.\n"
                                 % (PROG, text, self.prog))
        raise SystemExit(2)


#: Other spellings of a command, as people type them.
SPELLINGS = {"indexes": "index"}
_VALUE_OPTIONS = ("--data-dir", "--engine", "--engine-url", "--api-url", "--api-key")


def _spelled(words: List[str]) -> List[str]:
    """The arguments with the command in its one spelling: `indexes` is `index`. Only
    the command itself is looked at, the first word that is not a global option."""
    at = 0
    while at < len(words):
        word = words[at]
        if word == "--":
            break
        if word in _VALUE_OPTIONS:
            at += 2
            continue
        if word.startswith("-"):
            at += 1
            continue
        if word in SPELLINGS:
            words[at] = SPELLINGS[word]
        break
    return words


def normalize(argv: Sequence[str]) -> List[str]:
    """The arguments as argparse can read them. argparse takes `-1h` in `--start -1h`
    for an option, so a time option and an offset after it are joined: `--start=-1h`.
    Everything after a bare `--` is left alone."""
    words = _spelled(list(argv))
    out = []  # type: List[str]
    index = 0
    while index < len(words):
        word = words[index]
        if word == "--":
            out.extend(words[index:])
            break
        following = words[index + 1] if index + 1 < len(words) else None
        if word in TIME_OPTIONS and following is not None and _OFFSET.match(following):
            out.append("%s=%s" % (word, following))
            index += 2
            continue
        out.append(word)
        index += 1
    return out


def parse(parser: Any, argv: Sequence[str]) -> Any:
    """Parse a command line. A usage error is printed as one line that names the help
    of the command it was typed for, and raises SystemExit(2)."""
    args, extra = parser.parse_known_args(normalize(argv))
    if extra:
        path = [name for name in (getattr(args, "command", None),
                                  getattr(args, "subcommand", None)) if name]
        parser._stream(None).write(  # noqa: SLF001 - our own class
            "%s: unrecognized arguments: %s. Run `%s --help` to see the options.\n"
            % (PROG, " ".join(extra), " ".join([PROG] + path)))
        raise SystemExit(2)
    return args


def _globals(parser: Any, suppress: bool) -> None:
    """Add the global options. On a command they keep the value given before the
    command unless they are given again."""
    def default(value: Any) -> Any:
        return argparse.SUPPRESS if suppress else value

    options = parser.add_argument_group("global options")
    options.add_argument("--data-dir", metavar="DIR", default=default(None),
                         help="the data directory (env TRAILGREP_DATA_DIR, default %s)"
                         % DEFAULT_DATA_DIR)
    options.add_argument("--engine", metavar="NAME", default=default(None),
                         help="which search engine to use: chunk (Trailgrep's own, which "
                              "needs no service), quickwit or "
                              "package.module:Class (env TRAILGREP_ENGINE, default %s)"
                         % DEFAULT_ENGINE)
    options.add_argument("--engine-url", metavar="URL", default=default(None),
                         help="where the search engine is (env TRAILGREP_ENGINE_URL): for "
                              "the chunk engine its folder (default: chunks in the data "
                              "directory, %s with the default one) or a bucket such as "
                              "s3://bucket/prefix; for quickwit the URL it listens at "
                              "(default: its usual address on this machine)"
                         % DEFAULT_ENGINE_URL)
    options.add_argument("--api-url", metavar="URL", default=default(None),
                         help="talk to a running server instead of opening the data "
                              "directory (env TRAILGREP_API_URL)")
    options.add_argument("--api-key", metavar="KEY", default=default(None),
                         help="the API key to send with --api-url (env TRAILGREP_API_KEY)")
    options.add_argument("--json", action="store_true", default=default(False),
                         help="print machine-readable JSON")
    options.add_argument("--debug", action="store_true", default=default(False),
                         help="show a traceback and the server's log lines when "
                              "something fails")


def build_parser(stdout: Optional[TextIO] = None, stderr: Optional[TextIO] = None) -> Parser:
    """The whole command tree."""
    from . import commands

    kind = type("Parser", (Parser,), {"out": stdout, "err": stderr})
    root = kind(prog=PROG, description=DESCRIPTION, epilog=EPILOG, allow_abbrev=False)
    _globals(root, suppress=False)
    common = kind(add_help=False, allow_abbrev=False)
    _globals(common, suppress=True)
    root.common = common  # type: ignore[attr-defined]
    top = root.add_subparsers(dest="command", metavar="<command>", title="commands")
    top.required = True
    commands.register_all(top, common)
    return root


def leaf(commands: Any, common: Any, name: str, run: Callable[..., Any], help: str,
         description: Optional[str] = None, epilog: Optional[str] = None) -> Any:
    """Add a command that does something. Returns its parser, to add arguments to."""
    parser = commands.add_parser(name, help=help, description=description or help,
                                 epilog=epilog, parents=[common], allow_abbrev=False)
    parser.set_defaults(run=run)
    return parser


def group(commands: Any, common: Any, name: str, help: str,
          description: Optional[str] = None) -> Any:
    """Add a command that only holds other commands. Returns the place to add them."""
    parser = commands.add_parser(name, help=help, description=description or help,
                                 allow_abbrev=False)
    inner = parser.add_subparsers(dest="subcommand", metavar="<command>", title="commands")
    inner.required = True
    return inner


def _children(parser: Any) -> List[Tuple[str, Any, str]]:
    """`(name, parser, help)` for each command directly under `parser`."""
    found = []  # type: List[Tuple[str, Any, str]]
    for action in parser._actions:  # noqa: SLF001 - argparse has no public way to walk a tree
        if isinstance(action, argparse._SubParsersAction):  # noqa: SLF001
            helps = {choice.dest: choice.help or "" for choice in action._choices_actions}
            for name, child in action.choices.items():
                found.append((name, child, helps.get(name, "")))
    return found


def walk(parser: Any, path: Tuple[str, ...] = ()) -> List[Tuple[Tuple[str, ...], Any, str]]:
    """Every command of the tree, depth first: `(path, parser, help)`. The root comes
    first, with the empty path."""
    found = []  # type: List[Tuple[Tuple[str, ...], Any, str]]
    if not path:
        found.append(((), parser, parser.description or ""))
    for name, child, text in _children(parser):
        here = path + (name,)
        found.append((here, child, text))
        found.extend(walk(child, here))
    return found


def is_group(parser: Any) -> bool:
    """True for a command that only holds other commands."""
    return bool(_children(parser))


def options_of(parser: Any) -> List[Any]:
    """The option and argument actions of one command, without help and subcommands."""
    return [action for action in parser._actions  # noqa: SLF001
            if not isinstance(action, (argparse._HelpAction,  # noqa: SLF001
                                       argparse._SubParsersAction))]  # noqa: SLF001
