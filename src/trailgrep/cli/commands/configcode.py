"""`trailgrep config export | diff | apply`: configuration as code.

    trailgrep config export [--out FILE] [--kinds A,B]
    trailgrep config diff  -f FILE [--prune] [--kinds A,B]            exit 1 when they differ
    trailgrep config apply -f FILE [--dry-run] [--prune] [--secrets-file FILE] [--yes]

One YAML document holds what is configuration and not data (`trailgrep.cli.configkinds`
lists the kinds). `export` writes it from a server, `diff` says what differs between a
document and a server, `apply` changes the server to match, through the public API, and
doing it twice changes nothing the second time. Detection rules are not in the
document: they stay with `trailgrep rules sync`.
"""

import os
from typing import Any, Dict, List, Optional

from .. import configapply, output
from ..configkinds import KIND_NAMES, SECRET_ENV_PREFIX, Book, Problem, export
from ..context import Context, interactive
from ..errors import CliError, UsageError
from ..parser import leaf

_KINDS_HELP = "only these kinds, separated by commas: %s" % ", ".join(KIND_NAMES)


def register_config(config: Any, common: Any) -> None:
    out = leaf(config, common, "export", config_export,
               "Write the configuration of the server as one YAML document",
               epilog="No secret is written: a stored secret becomes {secret_ref: NAME}. "
                      "Detection rules, users and API keys are not in the document.")
    out.add_argument("--out", metavar="FILE",
                     help="the file to write (default: standard output)")
    out.add_argument("--kinds", metavar="A,B", help=_KINDS_HELP)

    diff = leaf(config, common, "diff", config_diff,
                "Say what differs between a configuration document and the server",
                epilog="Exit status 1 when something differs, 0 when nothing does: a "
                       "step for CI.")
    _file(diff)
    diff.add_argument("--prune", action="store_true",
                      help="also count what the server has and the document has not")
    diff.add_argument("--kinds", metavar="A,B", help=_KINDS_HELP)

    change = leaf(config, common, "apply", config_apply,
                  "Change the server to match a configuration document",
                  epilog="A field the document leaves out is left as it is. Applying "
                         "the same document twice changes nothing the second time. The "
                         "value of {secret_ref: NAME} is read from --secrets-file, else "
                         "from the environment variable %sNAME." % SECRET_ENV_PREFIX)
    _file(change)
    change.add_argument("--dry-run", action="store_true",
                        help="show the plan and change nothing")
    change.add_argument("--prune", action="store_true",
                        help="delete what the server has and the document has not, for "
                             "the kinds in the document; never an index or a lookup table")
    change.add_argument("--secrets-file", metavar="FILE",
                        help="a YAML file of `NAME: value` lines for the secrets")
    change.add_argument("--update-secrets", action="store_true",
                        help="also send the secrets given, to objects that are otherwise "
                             "unchanged")
    change.add_argument("--skip-checks", action="store_true",
                        help="save a new connection even when its checks fail")
    change.add_argument("--kinds", metavar="A,B", help=_KINDS_HELP)
    change.add_argument("--yes", action="store_true",
                        help="do not ask before deleting (--prune)")


def _file(parser: Any) -> None:
    parser.add_argument("-f", "--file", required=True, metavar="FILE",
                        help="the configuration document, or - for standard input")


def _kinds(ctx: Context) -> Optional[List[str]]:
    if ctx.args.kinds is None:
        return None
    names = [name.strip() for name in ctx.args.kinds.split(",") if name.strip()]
    unknown = [name for name in names if name not in KIND_NAMES]
    if unknown or not names:
        raise UsageError("--kinds: %s. The kinds are: %s." % (
            "%s is not a kind" % unknown[0] if unknown else "name at least one kind",
            ", ".join(KIND_NAMES)))
    return names


def _read(ctx: Context, path: str, option: str) -> str:
    if path == "-":
        return ctx.read_stdin()
    full = os.path.abspath(os.path.expanduser(path))
    try:
        with open(full, "r", encoding="utf-8") as handle:
            return handle.read()
    except (OSError, UnicodeDecodeError) as err:
        raise UsageError("%s: %s cannot be read: %s." % (
            option, path, getattr(err, "strerror", None) or "it is not UTF-8 text"))


def _document(ctx: Context) -> Dict[str, Any]:
    source = "standard input" if ctx.args.file == "-" else ctx.args.file
    document = configapply.load(_read(ctx, ctx.args.file, "--file"), source)
    wanted = _kinds(ctx)
    if wanted is not None:
        document = {name: value for name, value in document.items()
                    if name == "version" or name in wanted}
    return document


def _plan(ctx: Context, document: Dict[str, Any], secrets: Any = None,
          update_secrets: bool = False) -> Any:
    book = Book(ctx.client(), ctx.note)
    changes = configapply.plan(ctx.client(), document, prune=ctx.args.prune, secrets=secrets,
                               update_secrets=update_secrets, book=book)
    return book, changes


def _show(ctx: Context, changes: List[Any], closing: str, **extra: Any) -> None:
    shown, counts = configapply.lines(changes)
    if ctx.json:
        value = {"changes": [change.shown() for change in changes
                             if change.action != configapply.SAME],
                 "summary": configapply.summary(changes)}  # type: Dict[str, Any]
        value.update(extra)
        ctx.write(output.to_json(value))
        return
    for text in shown:
        ctx.write(text)
    ctx.write("%s %s" % (closing, counts) if closing else counts)


# -- export ------------------------------------------------------------------------------


def config_export(ctx: Context) -> None:
    kinds = _kinds(ctx)
    target = None  # type: Optional[str]
    if ctx.args.out and ctx.args.out != "-":
        target = os.path.abspath(os.path.expanduser(ctx.args.out))
        if not os.path.isdir(os.path.dirname(target)):
            raise UsageError("--out: the folder %s does not exist." % os.path.dirname(target))
    document = export(ctx.client(), kinds, ctx.note)
    count = sum(len(value) for name, value in document.items() if name != "version")
    if target is None:
        ctx.stdout.write(output.to_json(document) + "\n" if ctx.json
                         else configapply.dump(document))
        return
    scratch = target + ".part"
    try:
        with open(scratch, "w", encoding="utf-8") as handle:
            handle.write(configapply.dump(document))
        os.replace(scratch, target)
    except OSError as err:
        try:
            os.remove(scratch)
        except OSError:
            pass
        raise CliError("%s could not be written: %s" % (target, err.strerror or err))
    secrets = sorted(set(configapply.secret_refs(document)))
    ctx.emit({"path": target, "objects": count, "kinds": len(document) - 1,
              "secrets": secrets},
             "Wrote %d object%s of %d kind%s to %s." % (
                 count, "" if count == 1 else "s", len(document) - 1,
                 "" if len(document) == 2 else "s", target))
    if secrets:
        ctx.note("%d secret%s not in the file. `trailgrep config apply` on another server "
                 "needs: %s." % (len(secrets), " is" if len(secrets) == 1 else "s are",
                                 ", ".join(secrets)))


# -- diff --------------------------------------------------------------------------------


def config_diff(ctx: Context) -> None:
    document = _document(ctx)
    _, changes = _plan(ctx, document)
    if not configapply.differs(changes):
        _show(ctx, changes, "The server matches %s:" % ctx.args.file, differs=False)
        return
    _show(ctx, changes, "", differs=True)
    count = configapply.summary(changes)
    raise CliError("The server differs from %s: %d to create, %d to update, %d to delete. "
                   "`trailgrep config apply -f %s%s` makes it match." % (
                       ctx.args.file, count[configapply.CREATE], count[configapply.UPDATE],
                       count[configapply.DELETE], ctx.args.file,
                       " --prune" if ctx.args.prune else ""))


# -- apply -------------------------------------------------------------------------------


def _secrets(ctx: Context) -> Any:
    given = {}  # type: Dict[str, str]
    if ctx.args.secrets_file:
        given = configapply.load_secrets(
            _read(ctx, ctx.args.secrets_file, "--secrets-file"), ctx.args.secrets_file)
    return configapply.Secrets(given, ctx.env)


def _needed(changes: List[Any], secrets: Any) -> List[str]:
    """The secrets a new object needs and nobody gave."""
    missing = []  # type: List[str]
    for change in changes:
        if change.action != configapply.CREATE:
            continue
        for name in configapply.secret_refs(change.desired):
            if secrets.get(name) is None and name not in missing:
                missing.append(name)
    return missing


def config_apply(ctx: Context) -> None:
    args = ctx.args
    document = _document(ctx)
    secrets = _secrets(ctx)
    book, changes = _plan(ctx, document, secrets, args.update_secrets)
    count = configapply.summary(changes)
    if args.dry_run or not configapply.differs(changes):
        _show(ctx, changes, "Nothing was changed (--dry-run). The plan:" if args.dry_run
              else "Nothing to do, the server matches %s:" % args.file, applied=False)
        return
    missing = _needed(changes, secrets)
    if missing:
        raise UsageError("Nothing was changed: %d secret%s no value. Give %s in "
                         "--secrets-file, or set %s." % (
                             len(missing), " has" if len(missing) == 1 else "s have",
                             ", ".join(missing),
                             ", ".join(SECRET_ENV_PREFIX + name for name in missing)))
    deletes = count[configapply.DELETE]
    if deletes and not args.yes:
        if not interactive(ctx.stdin):
            raise UsageError("Nothing was changed: the plan deletes %d object%s (--prune). "
                             "Look at it with --dry-run, then pass --yes."
                             % (deletes, "" if deletes == 1 else "s"))
        if not ctx.json:
            for text in configapply.lines(changes)[0]:
                ctx.write(text)
        if not ctx.confirm("Delete %d object%s and apply the rest? Type delete to confirm:"
                           % (deletes, "" if deletes == 1 else "s"), "delete"):
            raise CliError("Nothing was changed: the answer was not delete.")
    failed = configapply.apply(ctx.client(), changes, secrets,
                               {"skip_checks": args.skip_checks}, book=book)
    done = [change for change in changes if change.action != configapply.SAME
            and change.action != configapply.KEPT and not change.error]
    if ctx.json:
        ctx.write(output.to_json({
            "changes": [change.shown() for change in changes
                        if change.action != configapply.SAME],
            "summary": count, "applied": True, "failed": len(failed)}))
    else:
        signs = {configapply.CREATE: "+ created", configapply.UPDATE: "~ updated",
                 configapply.DELETE: "- deleted", configapply.KEPT: "  kept   "}
        for change in changes:
            if change.action == configapply.SAME:
                continue
            ctx.write("! failed   %s: %s" % (change.label, output.one_line(change.error))
                      if change.error else "%s  %s%s" % (
                          signs[change.action], change.label,
                          "  (%s)" % change.why if change.why else ""))
        ctx.write("Applied %d of %d change%s; %d unchanged." % (
            len(done), len(done) + len(failed), "" if len(done) + len(failed) == 1 else "s",
            count[configapply.SAME]))
    if failed:
        raise CliError("%d change%s failed, the first one: %s. The other changes were "
                       "made; fix the document and apply it again." % (
                           len(failed), "" if len(failed) == 1 else "s", failed[0].error))


__all__ = ["register_config", "Problem"]
