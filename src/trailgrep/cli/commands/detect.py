"""`rules` and `packs`."""

import io
import os
import re
import tarfile
import tempfile
from typing import Any, Dict, List, Optional, Sequence, Tuple

from .. import output
from ..context import Context
from ..errors import ChecksFailed, CliError, UsageError
from ..parser import group, leaf
from ..times import TIME_HELP, epoch_of, resolve_time

SEVERITIES = ("info", "low", "medium", "high", "critical")
RULE_STATUSES = ("active", "staging", "paused")
_GIT_URL = re.compile(r"^(https?://|ssh://|git://|file://|[A-Za-z0-9._-]+@[A-Za-z0-9.-]+:)")
_ARCHIVES = (".zip", ".tar", ".tar.gz", ".tgz")
_RULE_SUFFIXES = (".yaml", ".yml")


def register(commands: Any, common: Any) -> None:
    rules = group(commands, common, "rules", "Check, test and manage detection rules")
    validate = leaf(rules, common, "validate", rules_validate,
                    "Check rule YAML files against the schema and parse their queries",
                    epilog="Exit status 3 when a file is not valid.")
    validate.add_argument("paths", nargs="+", help="rule files or folders of rule files")
    validate.add_argument("--strict", action="store_true",
                          help="also require what a shipped pack needs: a test that "
                               "expects an alert and one that expects none")
    test = leaf(rules, common, "test", rules_test, "Run the inline tests of each rule",
                epilog="Exit status 3 when a test fails or a file is not valid.")
    test.add_argument("paths", nargs="+", help="rule files or folders of rule files")
    test.add_argument("--quiet", action="store_true", help="do not list the tests that pass")
    test.add_argument("--strict", action="store_true",
                      help="also require a test that expects an alert and one that "
                           "expects none")
    listing = leaf(rules, common, "list", rules_list, "List the stored rules")
    listing.add_argument("--status", choices=RULE_STATUSES, help="only rules in this status")
    listing.add_argument("--severity", choices=SEVERITIES, help="only this severity")
    listing.add_argument("--tag", metavar="TAG", help="only rules that carry this tag")
    sync = leaf(rules, common, "sync", rules_sync,
                "Replace the synced rules with the rule files of a folder or a git "
                "repository",
                epilog="All or nothing: one invalid file or failing test refuses the "
                       "whole sync. Rules made by hand are never removed.")
    sync.add_argument("source", help="a folder, a zip or tar archive, or a git URL")
    sync.add_argument("--dry-run", action="store_true",
                      help="report what would change and change nothing")
    sync.add_argument("--no-prune", action="store_true",
                      help="keep rules an earlier sync created that are gone now")
    sync.add_argument("--ref", metavar="NAME", help="with a git URL: the branch or tag")
    enable = leaf(rules, common, "enable", rules_enable,
                  "Make a rule active. Its inline tests must pass")
    enable.add_argument("id", help="the id of the rule")
    disable = leaf(rules, common, "disable", rules_disable, "Pause a rule")
    disable.add_argument("id", help="the id of the rule")
    sigma = leaf(rules, common, "import-sigma", rules_import_sigma,
                 "Convert Sigma rules to Trailgrep rules",
                 epilog="Without --out the converted rules are printed. Exit status 1 "
                        "when a rule was refused, kept or needs a check.")
    sigma.add_argument("paths", nargs="+", help="Sigma rule files, folders or zip archives")
    sigma.add_argument("--out", metavar="DIR",
                       help="write each converted rule into this folder, in a file named after "
                            "the id of the rule")
    sigma.add_argument("--force", action="store_true",
                       help="with --out, replace rule files that already exist")
    sigma.add_argument("--source-type", metavar="TYPE",
                       help="the source type to give the converted rules")
    backtest = leaf(rules, common, "backtest", rules_backtest,
                    "Run a rule over history and report what it would have raised")
    backtest.add_argument("path", help="a rule file, or the id of a stored rule")
    backtest.add_argument("--start", required=True, metavar="TIME",
                          help="start of the range: %s" % TIME_HELP)
    backtest.add_argument("--end", required=True, metavar="TIME", help="end of the range")
    from . import hunt
    hunt.register(rules, common)              # backtest-all

    packs = group(commands, common, "packs", "Rule packs shipped with Trailgrep")
    leaf(packs, common, "list", packs_list, "List the packs and what is installed")
    install = leaf(packs, common, "install", packs_install, "Install or upgrade a pack")
    install.add_argument("id", help="the id of the pack, as `trailgrep packs list` shows it")
    install.add_argument("--status", choices=("staging", "active", "paused"),
                         default="staging",
                         help="the status new rules start in (default staging)")
    install.add_argument("--force", action="store_true",
                         help="replace rules that were edited here with the shipped ones")


def _plural(count: int, word: str) -> str:
    return "%d %s%s" % (count, word, "" if count == 1 else "s")


def _existing(paths: Sequence[str]) -> List[str]:
    """The paths, or a usage error for the first that is not there."""
    for path in paths:
        if not os.path.exists(path):
            raise UsageError("No such file or folder: %s." % path)
    return list(paths)


# -- validate and test -------------------------------------------------------------------


def _error_lines(error: Any) -> List[str]:
    lines = []
    for name, message in error.problems:
        parts = [part for part in (error.file, "`%s`" % name if name else None, message)
                 if part]
        lines.append("ERROR " + ": ".join(str(part) for part in parts))
    return lines


def _no_files(paths: Sequence[str]) -> UsageError:
    return UsageError("No rule file (.yaml or .yml) was found under %s." % ", ".join(paths))


def rules_validate(ctx: Context) -> None:
    from trailgrep.detect.check import pack_problems
    from trailgrep.detect.rules import collect_rules, rule_files

    paths = _existing(ctx.args.paths)
    files = len(rule_files(paths))
    if not files:
        raise _no_files(paths)
    rules, errors = collect_rules(paths)
    if ctx.args.strict:
        errors = errors + pack_problems(rules)
    bad = len(set(error.file for error in errors))
    if ctx.json:
        ctx.write(output.to_json({"ok": not errors, "files": files, "rules": len(rules),
                                  "errors": [error.to_dict() for error in errors]}))
    else:
        for error in errors:
            for line in _error_lines(error):
                ctx.write(line)
        ctx.write("%s checked: %d valid, %d not valid." % (_plural(files, "rule file"),
                                                         files - bad, bad))
    if errors:
        raise ChecksFailed("%s not valid. The lines above say what to change."
                           % (_plural(bad, "rule file") + (" is" if bad == 1 else " are")))


def rules_test(ctx: Context) -> None:
    from trailgrep.detect.check import check
    from trailgrep.detect.rules import rule_files

    paths = _existing(ctx.args.paths)
    if not rule_files(paths):
        raise _no_files(paths)
    rules, errors, report = check(paths, strict=ctx.args.strict)
    untested = [rule.id for rule in rules if not rule.tests]
    if ctx.json:
        shown: Dict[str, Any] = report.to_dict()
        shown.update({"ok": report.ok and not errors, "rules": len(rules),
                      "untested": untested,
                      "errors": [error.to_dict() for error in errors]})
        ctx.write(output.to_json(shown))
    else:
        for error in errors:
            for line in _error_lines(error):
                ctx.write(line)
        for result in report.results:
            if not result.passed or not ctx.args.quiet:
                ctx.write(str(result))
        ctx.write("%s, %s: %d passed, %d failed, %s." % (
            _plural(len(rules), "rule"), _plural(len(report.results), "test"), report.passed,
            report.failed, _plural(len(errors), "error")))
        if untested:
            ctx.note("%s no inline test: %s" % (
                _plural(len(untested), "rule") + (" has" if len(untested) == 1 else " have"),
                ", ".join(untested[:10]) + (" and more" if len(untested) > 10 else "")))
    if errors or not report.ok:
        parts = []
        if report.failed:
            parts.append(_plural(report.failed, "test") + " failed")
        if errors:
            parts.append(_plural(len(errors), "rule problem") + " found")
        raise ChecksFailed("%s. The lines above say which." % " and ".join(parts))


# -- list, enable, disable ---------------------------------------------------------------

RULE_COLUMNS = [
    ("id", "id"), ("name", "name"), ("severity", "severity"), ("status", "status"),
    ("type", "type"), ("alerts 7d", "hits_7d"),
    ("last fired", lambda row: output.short_time(row.get("last_fired_at"))),
    ("errors 24h", "errors_24h"),
]


def rules_list(ctx: Context) -> None:
    args = ctx.args
    items = list(ctx.client().rules.iter(status=args.status, severity=args.severity,
                                         tag=args.tag))
    ctx.emit_list(items, RULE_COLUMNS,
                  "No rule matches. Add rules with `trailgrep rules sync <folder>` or "
                  "`trailgrep packs install <pack>`.")


def rules_enable(ctx: Context) -> None:
    rule = ctx.client().rules.promote(ctx.args.id)
    ctx.emit(rule, "Enabled the rule %s: it is %s." % (rule.get("id", ctx.args.id),
                                                      rule.get("status", "active")))


def rules_disable(ctx: Context) -> None:
    client = ctx.client()
    rule = client.rules.get(ctx.args.id)
    if rule.get("status") == "paused":
        ctx.emit(rule, "The rule %s is paused already." % ctx.args.id)
        return
    if not isinstance(rule.get("yaml"), str):
        raise CliError("The server did not send the text of the rule %s." % ctx.args.id)
    paused = client.rules.update(ctx.args.id, {"yaml": rule["yaml"], "status": "paused"})
    ctx.emit(paused, "Disabled the rule %s: it is %s." % (paused.get("id", ctx.args.id),
                                                         paused.get("status", "paused")))


# -- sync --------------------------------------------------------------------------------


def _pack_folder(folder: str) -> Tuple[bytes, int]:
    """A gzip tarball of the rule files under `folder`, and how many it holds. Hidden
    folders (`.git`) and links are left out."""
    buffer = io.BytesIO()
    count = 0
    with tarfile.open(fileobj=buffer, mode="w:gz") as archive:
        for root, dirs, names in os.walk(folder):
            dirs[:] = sorted(name for name in dirs if not name.startswith("."))
            for name in sorted(names):
                full = os.path.join(root, name)
                if not name.lower().endswith(_RULE_SUFFIXES) or os.path.islink(full) \
                        or not os.path.isfile(full):
                    continue
                relative = os.path.relpath(full, folder).replace(os.sep, "/")
                archive.add(full, arcname=relative, recursive=False)
                count += 1
    return buffer.getvalue(), count


def _from_git(ctx: Context, url: str, ref: Optional[str]) -> Tuple[bytes, int, Optional[str]]:
    """Clone `url` into a scratch folder and pack its rule files. The folder is removed
    again before this returns."""
    with tempfile.TemporaryDirectory(prefix="trailgrep-rules-") as scratch:
        target = os.path.join(scratch, "repo")
        command = ["git", "clone", "--quiet", "--depth", "1"]
        if ref:
            command += ["--branch", ref]
        ctx.deps.run(command + ["--", url, target], None)
        commit = None  # type: Optional[str]
        try:
            commit = ctx.deps.run(["git", "-C", target, "rev-parse", "HEAD"], None).strip() \
                or None
        except CliError:
            commit = None
        if not os.path.isdir(target):
            raise CliError("git did not create a checkout of %s." % url)
        data, count = _pack_folder(target)
    return data, count, commit


def _sync_source(ctx: Context) -> Tuple[bytes, Optional[str], str]:
    """`(archive bytes, commit, what it is)` for the source on the command line."""
    source, ref = ctx.args.source, ctx.args.ref
    full = os.path.abspath(os.path.expanduser(source))
    if os.path.isdir(full):
        if ref:
            raise UsageError("--ref goes with a git URL, not with a folder.")
        data, count = _pack_folder(full)
        if not count:
            raise _no_files([source])
        return data, None, full
    if os.path.isfile(full):
        if not full.lower().endswith(_ARCHIVES):
            raise UsageError("%s is a file but not a .zip, .tar, .tar.gz or .tgz archive. "
                             "Give a folder, an archive, or a git URL." % source)
        try:
            with open(full, "rb") as handle:
                return handle.read(), None, full
        except OSError as err:
            raise CliError("%s cannot be read: %s" % (full, err.strerror or err))
    if source.startswith("-") or not _GIT_URL.match(source):
        raise UsageError("No such folder: %s. Give a folder, an archive, or a git URL such "
                         "as https://git.example.com/security/rules.git." % source)
    data, count, commit = _from_git(ctx, source, ref)
    if not count:
        raise CliError("The repository %s holds no rule file (.yaml or .yml)." % source)
    return data, commit, source


def rules_sync(ctx: Context) -> None:
    from trailgrep.sdk import ApiError

    args = ctx.args
    data, commit, where = _sync_source(ctx)
    try:
        report = ctx.client().rules.sync(data, dry_run=args.dry_run, prune=not args.no_prune,
                                         commit=commit)
    except ApiError as err:
        problems = err.details.get("errors") if isinstance(err.details, dict) else None
        if isinstance(problems, list) and not ctx.json:
            for problem in problems:
                if isinstance(problem, dict):
                    parts = [problem.get("file"),
                             "`%s`" % problem["field"] if problem.get("field") else None,
                             problem.get("message")]
                    ctx.write("ERROR " + ": ".join(str(part) for part in parts if part))
        raise
    if ctx.json:
        ctx.write(output.to_json(report))
        return
    counts = tuple(report.get(name, 0) for name in ("created", "updated", "deleted",
                                                    "unchanged"))
    if report.get("dry_run"):
        ctx.write("Dry run of %s: would create %d, update %d and delete %d rules; %d "
                  "unchanged. Nothing was changed." % ((where,) + counts))
    else:
        ctx.write("Synced %s: %d created, %d updated, %d deleted, %d unchanged."
                  % ((where,) + counts))
    changes = report.get("changes") or {}
    for label in ("created", "updated", "deleted"):
        for rule_id in changes.get(label) or []:
            ctx.write("  %s  %s" % (label, rule_id if not isinstance(rule_id, dict)
                                    else rule_id.get("id")))


# -- import-sigma ------------------------------------------------------------------------


def rules_import_sigma(ctx: Context) -> None:
    from trailgrep.translate.cli import main as translate_main

    args = ctx.args
    command = ["sigma"] + _existing(args.paths)
    if args.out:
        command += ["--out", args.out]
    if args.force:
        command.append("--force")
    if args.source_type:
        command += ["--source-type", args.source_type]
    if ctx.json:
        command.append("--json")
    said = io.StringIO()
    try:
        code = translate_main(command, ctx.stdout, said)
    except SystemExit as stop:          # its own argument parser refused the command
        code = stop.code if isinstance(stop.code, int) else 2
    problem = None  # type: Optional[str]
    for line in said.getvalue().splitlines():
        if line.startswith("error: "):
            problem = line[len("error: "):]
        elif line.strip():
            ctx.stderr.write(line + "\n")
    if code == 0:
        return
    if code == 2 or problem:
        raise UsageError("The Sigma rules could not be read: %s."
                         % (problem or "see the lines above").rstrip("."))
    raise CliError("Some rules were refused, kept or need a check. The lines above say "
                   "which.")


# -- backtest ----------------------------------------------------------------------------


def _backtest_target(ctx: Context) -> Tuple[str, Optional[str]]:
    """`(rule id, rule text or None for a stored rule)`."""
    from trailgrep.detect.rules import RuleError, parse_rule_text

    given = ctx.args.path
    is_file = given.lower().endswith(_RULE_SUFFIXES) or os.sep in given or "/" in given
    if not is_file and not os.path.exists(given):
        return given, None
    if not os.path.isfile(given):
        raise UsageError("No such rule file: %s. Give a rule file, or the id of a stored "
                         "rule." % given)
    try:
        with open(given, encoding="utf-8") as handle:
            text = handle.read()
    except (OSError, UnicodeDecodeError) as err:
        raise CliError("%s cannot be read: %s" % (given, err))
    try:
        rule = parse_rule_text(text, given)
    except RuleError as err:
        raise CliError("The rule is not valid: %s. `trailgrep rules validate %s` lists every "
                       "problem." % (str(err).rstrip("."), given))
    return rule.id, text


def rules_backtest(ctx: Context) -> None:
    args = ctx.args
    start = resolve_time(args.start, ctx.now, "--start")
    end = resolve_time(args.end, ctx.now, "--end")
    first = epoch_of(args.start, ctx.now, "--start")
    last = epoch_of(args.end, ctx.now, "--end")
    if first is not None and last is not None and first >= last:
        raise UsageError("--start must be before --end.")
    rule_id, text = _backtest_target(ctx)
    report = ctx.client().rules.backtest(rule_id, start=start, end=end, rule=text)
    if ctx.json:
        ctx.write(output.to_json(report))
        return
    raised = report.get("would_raise", report.get("alerts", 0))
    # A part of the range that was not read or not evaluated makes the number a lower
    # bound. The first line says so; the notes below say which part, and why.
    least = "at least " if report.get("partial") or report.get("lower_bound") else ""
    ctx.write("Rule %s from %s to %s (%s)." % (
        report.get("rule_id", rule_id), output.short_time(report.get("start") or start),
        output.short_time(report.get("end") or end), report.get("mode") or "replay"))
    ctx.write("It would have raised %s%s (%d more suppressed as repeats) from %s read."
              % (least, _plural(int(raised or 0), "alert"), int(report.get("suppressed") or 0),
                 _plural(int(report.get("events_scanned", report.get("events_read")) or 0),
                         "event")))
    days = report.get("days") or []
    if days:
        ctx.write("")
        ctx.write(output.table(days, [("day", "day"), ("alerts", "alerts"),
                                      ("suppressed", "suppressed")]))
    if report.get("truncated"):
        ctx.note("The report was cut short: the range holds more than the backtest reads. "
                 "Use a shorter range.")
    # The server lists what limited the backtest in `warnings`, and again in `notes`
    # next to its other remarks: each is printed once, in the order it was given.
    said = []  # type: List[Any]
    for warning in (report.get("warnings") or []) + (report.get("notes") or []):
        if warning not in said:
            said.append(warning)
            ctx.note(warning if isinstance(warning, str) else output.cell(warning, None))


# -- packs -------------------------------------------------------------------------------

def _pack_update(pack: Dict[str, Any]) -> Any:
    """What installing the pack again would do: `2 new, 1 changed, 1 removed`, `no` for
    an installed pack that is up to date, nothing for a pack that is not installed."""
    if not pack.get("installed_version") and pack.get("status") in (None, "available"):
        return None
    counts = pack.get("update")
    if not isinstance(counts, dict):          # a server from before the counts
        outdated = pack.get("outdated")
        counts = {"changed": len(outdated) if isinstance(outdated, (list, tuple)) else 0}
    parts = ["%s %s" % (counts[name], name) for name in ("new", "changed", "removed")
             if counts.get(name)]
    if parts:
        return ", ".join(parts)
    # Only the version of the pack differs: an install changes the labels of its rules.
    return "yes" if pack.get("update_available") else "no"


PACK_COLUMNS = [
    ("id", "id"), ("name", "name"), ("version", "version"), ("rules", "rule_count"),
    ("status", "status"), ("installed", "installed_version"), ("outdated", _pack_update),
    ("source types", "source_types"),
]


def packs_list(ctx: Context) -> None:
    items = (ctx.client().rule_packs.list() or {}).get("items") or []
    ctx.emit_list(items, PACK_COLUMNS, "No rule pack is shipped with this installation.")
    if ctx.json:
        return
    if any(isinstance(item, dict) and _pack_update(item) not in (None, "no")
           for item in items):
        ctx.note("OUTDATED counts what `trailgrep packs install <id>` would do: rules it "
                 "creates (new), rules it replaces with the shipped version (changed) and "
                 "rules the pack no longer ships, which it takes out (removed).")
    kept = sum(len(item.get("kept_modified") or ()) for item in items
               if isinstance(item, dict))
    if kept:
        ctx.note("%s that a pack no longer ships %s kept, paused, because %s edited "
                 "here. `trailgrep rules list --status paused` shows paused rules."
                 % (_plural(kept, "rule"), "was" if kept == 1 else "were",
                    "it was" if kept == 1 else "they were"))


_MOST_NAMED = 5


def _named(ids: Any) -> str:
    """Rule ids as a list in a sentence: every one up to five, then how many more."""
    names = [str(ident) for ident in ids] if isinstance(ids, (list, tuple)) else []
    if not names:
        return ""
    shown = ", ".join(names[:_MOST_NAMED])
    if len(names) > _MOST_NAMED:
        shown += " and %d more (--json names them all)" % (len(names) - _MOST_NAMED)
    return ": %s" % shown


def packs_install(ctx: Context) -> None:
    args = ctx.args
    result = ctx.client().rule_packs.install(args.id, status=args.status, force=args.force)
    if ctx.json:
        ctx.write(output.to_json(result))
    else:
        def count(name: str) -> int:
            value = result.get(name)
            return len(value) if isinstance(value, (list, tuple)) else int(value or 0)

        def gone(name: str, what: str, after_one: str, after_many: str) -> None:
            """One line about the rules listed under `name`, which the pack no longer
            ships: `what` happened to them (with `it` or `them` filled in), and what
            follows from it."""
            number = count(name)
            if number:
                one = number == 1
                ctx.write("%s the pack no longer ships %s %s%s. %s" % (
                    _plural(number, "rule"), "was" if one else "were",
                    what % ("it" if one else "them"), _named(result[name]),
                    after_one if one else after_many))

        ctx.write("Installed the pack %s: %d rules created as %s, %d updated, %d unchanged."
                  % (args.id, count("created"), args.status, count("updated"),
                     count("unchanged")))
        if count("changed"):
            ctx.write("%s edited here and kept. Pass --force to replace them with the "
                      "shipped ones." % (_plural(count("changed"), "rule")
                                         + (" was" if count("changed") == 1 else " were")))
        gone("removed", "deleted, because nobody had edited %s",
             "The alerts it opened stay.", "The alerts they opened stay.")
        gone("kept_modified", "kept and paused, because somebody edited %s here",
             "From now on installs leave it alone.", "From now on installs leave them alone.")
        stays = "The pack stays outdated until someone with that permission installs it."
        gone("needs_promote", "left untouched, because taking %s out needs the permission "
                              "rules:promote", stays, stays)
        if count("demoted"):
            one = count("demoted") == 1
            ctx.write("%s active %s went back to staging, because the upgrade rewrote %s "
                      "and keeping a rule active needs the permission rules:promote%s."
                      % (count("demoted"), "rule" if one else "rules",
                         "it" if one else "them", _named(result["demoted"])))
    problems = result.get("errors")
    if problems:
        first = problems[0] if isinstance(problems, list) else problems
        raise CliError("%s of the pack %s could not be installed: %s" % (
            _plural(len(problems) if isinstance(problems, list) else 1, "rule"), args.id,
            output.cell(first, None)))
