"""Write the command reference page from the command tree.

    /usr/bin/python3 -m trailgrep.cli.docgen            # rewrite docs/site/cli/reference.md
    /usr/bin/python3 -m trailgrep.cli.docgen --check    # exit 1 when the file is stale
    /usr/bin/python3 -m trailgrep.cli.docgen --stdout   # print the page

The page is built only from what `trailgrep --help` knows: names, help texts, arguments and
options. Change a help text, run this, and the page follows. A test fails when the file
on disk differs from what this module renders.
"""

import argparse
import os
import sys
from typing import Any, List, Optional, Tuple

from .parser import PROG, build_parser, is_group, options_of, walk

__all__ = ["render", "reference_path", "main"]

FRONT_MATTER = """---
title: Command reference
description: Look up every trailgrep command with its arguments, options and exit status.
order: 90
---
"""

INTRO = """# Command reference

This page lists every command of `trailgrep` with its arguments and options. It is
generated from the command's own help text by `python3 -m trailgrep.cli.docgen`, so it
matches what `trailgrep <command> --help` prints. Do not edit it by hand.

For how the command finds a server or a data directory, the output formats and the exit
status, see [the command line overview](index.md).
"""


def reference_path(root: Optional[str] = None) -> str:
    """Where the page lives: `docs/site/cli/reference.md` under the repository root."""
    if root is None:
        here = os.path.dirname(os.path.abspath(__file__))
        root = os.path.abspath(os.path.join(here, "..", "..", ".."))
    return os.path.join(root, "docs", "site", "cli", "reference.md")


def _text(value: Any) -> str:
    """Help text as one table cell or one paragraph."""
    text = " ".join(str(value or "").split())
    text = text.replace("%(default)s", "").replace("%%", "%")
    return text[:1].upper() + text[1:] if text else ""


def _cell(value: str) -> str:
    return value.replace("|", "\\|")


def _is_global(action: Any, root: Any) -> bool:
    return any(flag in root._option_string_actions  # noqa: SLF001 - no public lookup
               for flag in action.option_strings)


def _positional(action: Any) -> str:
    if action.choices and not isinstance(action.choices, dict):
        name = "|".join(str(choice) for choice in action.choices)
    else:
        name = "<%s>" % (action.metavar or action.dest)
    if action.nargs == "+":
        return name + " ..."
    if action.nargs == "?":
        return "[%s]" % name
    if action.nargs in ("*", argparse.REMAINDER):
        return "[%s ...]" % name
    return name


def _option(action: Any) -> str:
    flag = action.option_strings[-1]
    if action.nargs == 0:
        return flag
    if action.choices and not isinstance(action.choices, dict):
        return "%s %s" % (flag, "|".join(str(choice) for choice in action.choices))
    return "%s %s" % (flag, action.metavar or action.dest.upper())


def _usage(path: Tuple[str, ...], command: Any, root: Any) -> str:
    parts = [PROG] + list(path)
    own = [action for action in options_of(command) if not _is_global(action, root)]
    for action in own:
        if not action.option_strings:
            parts.append(_positional(action))
    for action in own:
        if action.option_strings:
            shown = _option(action)
            parts.append(shown if action.required else "[%s]" % shown)
    return " ".join(parts)


def _rows(command: Any, root: Any) -> List[Tuple[str, str]]:
    rows = []  # type: List[Tuple[str, str]]
    own = [action for action in options_of(command) if not _is_global(action, root)]
    for action in own:
        if not action.option_strings:
            rows.append((_positional(action), _text(action.help)))
    for action in own:
        if action.option_strings:
            meaning = _text(action.help)
            if action.required:
                meaning = "%s. Required." % meaning.rstrip(".") if meaning else "Required."
            rows.append((_option(action), meaning))
    return rows


def _table(head: Tuple[str, str], rows: List[Tuple[str, str]]) -> List[str]:
    lines = ["| %s | %s |" % head, "|---|---|"]
    for name, meaning in rows:
        lines.append("| `%s` | %s |" % (_cell(name), _cell(meaning) or "-"))
    return lines


def _leaf(path: Tuple[str, ...], command: Any, root: Any, level: str) -> List[str]:
    lines = ["%s %s %s" % (level, PROG, " ".join(path)), ""]
    lines += [_text(command.description).rstrip(".") + ".", ""]
    lines += ["```text", _usage(path, command, root), "```", ""]
    rows = _rows(command, root)
    if rows:
        lines += _table(("Argument or option", "Meaning"), rows) + [""]
    if command.epilog:
        lines += [_text(command.epilog), ""]
    return lines


def render(parser: Any = None) -> str:
    """The whole page as Markdown text."""
    root = parser or build_parser()
    lines = [FRONT_MATTER, INTRO]
    lines += ["## Global options", "",
              "Every command takes these, before or after the command name.", ""]
    rows = [(_option(action), _text(action.help)) for action in options_of(root)
            if action.option_strings]
    lines += _table(("Option", "Meaning"), rows) + [""]
    if root.epilog:
        lines += [_text(root.epilog), ""]
    for path, command, help_text in walk(root):
        # `trailgrep index` is a second-level heading, `trailgrep index list` a third-level
        # one, and a command inside a nested group (`trailgrep auth mfa status`) a fourth.
        level = "#" * min(len(path) + 1, 4)
        if is_group(command):
            lines += ["%s %s %s" % (level, PROG, " ".join(path)), "",
                      _text(command.description or help_text).rstrip(".") + ".", ""]
        else:
            lines += _leaf(path, command, root, level)
    return "\n".join(lines).rstrip("\n") + "\n"


def main(argv: Optional[List[str]] = None) -> int:
    options = argparse.ArgumentParser(
        prog="python3 -m trailgrep.cli.docgen",
        description="Write docs/site/cli/reference.md from the command tree.")
    options.add_argument("--check", action="store_true",
                         help="change nothing; exit 1 when the file is stale")
    options.add_argument("--stdout", action="store_true", help="print the page")
    options.add_argument("--out", metavar="FILE", help="write here instead")
    args = options.parse_args(argv)
    page = render()
    if args.stdout:
        sys.stdout.write(page)
        return 0
    path = args.out or reference_path()
    current = None  # type: Optional[str]
    if os.path.isfile(path):
        with open(path, encoding="utf-8") as handle:
            current = handle.read()
    if args.check:
        if current == page:
            return 0
        sys.stderr.write("%s is stale. Run: python3 -m trailgrep.cli.docgen\n" % path)
        return 1
    if current != page:
        os.makedirs(os.path.dirname(path), exist_ok=True)
        with open(path, "w", encoding="utf-8") as handle:
            handle.write(page)
        sys.stdout.write("wrote %s\n" % path)
    return 0


if __name__ == "__main__":
    sys.exit(main())
