"""Command line for the translators: `python3 -m trailgrep.translate`.

    python3 -m trailgrep.translate query --from spl 'index=aws error | stats count by host'
    python3 -m trailgrep.translate sigma rules/sigma/ --out rules/converted/
    python3 -m trailgrep.translate rules old-rules/ --out rules/converted/ --status staging

`query` prints the translated query on standard output and the notes on standard error.
`sigma` converts files, folders and zip archives as one import (so a correlation rule may
refer to a rule in another file) and, with `--out`, writes one rule file per converted
rule. `rules` does the same for detection rule files written for Scanner. Exit status: 0
when everything was converted, 1 when something was left out, refused or needs a check,
2 when the input could not be read.

`main(argv, stdout, stderr)` is the whole command, so another command line can call it.
"""

from __future__ import annotations

import argparse
import json
import os
import sys
from typing import Any, List, Optional, Sequence, TextIO, Tuple

from .result import TranslateError

__all__ = ["main", "sigma_files"]

_RULE_SUFFIXES = (".yml", ".yaml")


def _parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="python3 -m trailgrep.translate",
        description="Translate queries and detection rules into Trailgrep's language.")
    commands = parser.add_subparsers(dest="command")
    query = commands.add_parser("query", help="translate one query or rule text")
    query.add_argument("text", nargs="?", default="-",
                       help="the text to translate, or - to read standard input")
    query.add_argument("--from", dest="source", default="auto",
                       choices=("auto", "spl", "sigma", "scanner"),
                       help="the language of the text (default: detect it)")
    sigma = commands.add_parser("sigma", help="convert Sigma rule files to rule files")
    sigma.add_argument("paths", nargs="+",
                       help="rule files, folders of rule files, or zip archives")
    rules = commands.add_parser(
        "rules", help="convert detection rule files written for Scanner to rule files")
    rules.add_argument("paths", nargs="+", help="rule files or folders of rule files")
    rules.add_argument("--status", choices=("staging", "active", "paused"),
                       help="give every converted rule this status (default: keep the "
                            "rule's own)")
    for command in (sigma, rules):
        command.add_argument("--out", metavar="DIR",
                             help="write one <rule id>.yml per converted rule into this "
                                  "folder")
        command.add_argument("--force", action="store_true",
                             help="with --out, replace rule files that already exist")
    for command in (query, sigma):
        command.add_argument("--source-type", metavar="TYPE",
                             help="for Sigma: the _type to use for the rules")
        command.add_argument("--index", metavar="NAME", help="for Sigma: limit rules to this index")
    for command in (query, sigma, rules):
        command.add_argument("--case-sensitive", action="store_true",
                             help="write plain = filters instead of keeping case-insensitive "
                                  "matching")
        command.add_argument("--json", action="store_true", help="print the result as JSON")
    return parser


def sigma_files(paths: Sequence[str]) -> Tuple[List[Tuple[str, str]], List[bytes]]:
    """The rule files under `paths` as `(name, text)` pairs, and the zip archives among
    them as bytes. A folder is walked; other files in it are skipped."""
    files: List[Tuple[str, str]] = []
    archives: List[bytes] = []
    for path in paths:
        if os.path.isdir(path):
            for folder, dirs, names in os.walk(path):
                dirs[:] = sorted(name for name in dirs if not name.startswith("."))
                for name in sorted(names):
                    if name.lower().endswith(_RULE_SUFFIXES) and not name.startswith("."):
                        files.append(_read(os.path.join(folder, name)))
        elif path.lower().endswith(".zip"):
            with open(path, "rb") as handle:
                archives.append(handle.read())
        elif os.path.isfile(path):
            files.append(_read(path))
        else:
            raise TranslateError("there is no file or folder named %s" % path)
    return files, archives


def _read(path: str) -> Tuple[str, str]:
    with open(path, "rb") as handle:
        return path, handle.read().decode("utf-8", "replace")


def _lines(stream: TextIO, label: str, items: Sequence[str]) -> None:
    for item in items:
        stream.write("%s: %s\n" % (label, " ".join(str(item).split())))


def _query(args: Any, stdin: TextIO, stdout: TextIO, stderr: TextIO) -> int:
    from . import translate
    text = stdin.read() if args.text == "-" else args.text
    result = translate(text, args.source, args.case_sensitive, args.source_type, args.index)
    if args.json:
        stdout.write(json.dumps(result.to_dict(), indent=2, sort_keys=True) + "\n")
        return 0 if result.complete else 1
    if result.query is not None:
        stdout.write(result.query + "\n")
    elif result.rules:
        from .sigma import dump_rule
        stdout.write("---\n".join(dump_rule(rule) for rule in result.rules))
    if result.detected:
        stderr.write("read as: %s\n" % result.source)
    bounds = ["%s=%s" % (name, value)
              for name, value in (("start", result.earliest), ("end", result.latest))
              if value is not None]
    if bounds:
        stderr.write("time range: %s\n" % " ".join(bounds))
    _lines(stderr, "note", result.notes)
    _lines(stderr, "warning", result.warnings)
    _lines(stderr, "not translated", result.unsupported)
    return 0 if result.complete else 1


def _sigma(args: Any, stdout: TextIO, stderr: TextIO) -> int:
    from .sigma import SigmaConversion, convert_sigma_archive, convert_sigma_files
    files, archives = sigma_files(args.paths)
    options = (args.source_type, args.index, args.case_sensitive)
    result = SigmaConversion()
    batches = ([convert_sigma_files(files, *options)] if files else []) + \
        [convert_sigma_archive(data, *options) for data in archives]
    if not batches:
        raise TranslateError("no .yml or .yaml file was found in %s" % ", ".join(args.paths))
    for batch in batches:
        result.rules.extend(batch.rules)
        result.refusals.extend(batch.refusals)
    return _report(args, result, stdout, stderr)


def _rules(args: Any, stdout: TextIO, stderr: TextIO) -> int:
    from .scanner_rules import convert_scanner_rule_files
    files, archives = sigma_files(args.paths)
    if archives:
        raise TranslateError("`rules` reads .yml and .yaml files and folders, not zip archives")
    if not files:
        raise TranslateError("no .yml or .yaml file was found in %s" % ", ".join(args.paths))
    result = convert_scanner_rule_files(files, args.case_sensitive, args.status)
    return _report(args, result, stdout, stderr)


def _report(args: Any, result: Any, stdout: TextIO, stderr: TextIO) -> int:
    """Write the converted rules of `sigma` or `rules` and say what happened to each."""
    written: List[str] = []
    skipped: List[str] = []
    if args.out:
        os.makedirs(args.out, exist_ok=True)
        for rule in result.rules:
            path = os.path.join(args.out, rule.rule["id"] + ".yml")
            if os.path.exists(path) and not args.force:
                skipped.append(path)
                continue
            with open(path, "w", encoding="utf-8") as handle:
                handle.write(rule.to_yaml())
            written.append(path)
    if args.json:
        data = result.to_dict()
        data.update({"written": written, "skipped": skipped})
        stdout.write(json.dumps(data, indent=2, sort_keys=True) + "\n")
    else:
        if not args.out:
            stdout.write("---\n".join(rule.to_yaml() for rule in result.rules))
        for path in written:
            stderr.write("wrote %s\n" % path)
        for path in skipped:
            stderr.write("kept %s: it already exists (use --force to replace it)\n" % path)
        for rule in result.rules:
            _lines(stderr, "check %s" % rule.title, getattr(rule, "warnings", ()))
        for refusal in result.refusals:
            named = refusal.source and refusal.source != refusal.title
            where = " (%s)" % refusal.source if named else ""
            _lines(stderr, "refused %s%s" % (refusal.title, where), refusal.reasons)
        stderr.write("converted %d, refused %d\n" % (len(result.rules), len(result.refusals)))
    checks = any(getattr(rule, "warnings", ()) for rule in result.rules)
    return 1 if result.refusals or skipped or checks else 0


def main(argv: Optional[Sequence[str]] = None, stdout: Optional[TextIO] = None,
         stderr: Optional[TextIO] = None, stdin: Optional[TextIO] = None) -> int:
    stdout = stdout or sys.stdout
    stderr = stderr or sys.stderr
    parser = _parser()
    args = parser.parse_args(list(sys.argv[1:] if argv is None else argv))
    if args.command is None:
        parser.print_help(stderr)
        return 2
    try:
        if args.command == "query":
            return _query(args, stdin or sys.stdin, stdout, stderr)
        if args.command == "rules":
            return _rules(args, stdout, stderr)
        return _sigma(args, stdout, stderr)
    except TranslateError as err:
        position = "" if err.position is None else " (at character %d)" % err.position
        stderr.write("error: %s%s\n" % (err.message, position))
        return 2
    except OSError as err:
        stderr.write("error: %s\n" % err)
        return 2
