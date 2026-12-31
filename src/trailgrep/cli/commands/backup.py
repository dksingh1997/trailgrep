"""`backup` and `restore`: a copy of the state in the data directory, and back."""

import os
from typing import Any, Dict, List, Optional

from .. import output
from ..context import Context, engine_index_prefix
from ..errors import CliError, UsageError
from ..parser import leaf


#: The prefix of a deployment that sets none (`trailgrep.engine.DEFAULT_INDEX_PREFIX`). It
#: is written out here because that module does not load while the variable is malformed.
DEFAULT_PREFIX = "trailgrep-"


def register(commands: Any, common: Any) -> None:
    save = leaf(commands, common, "backup", backup_run,
                "Write a backup of the data directory to a file",
                epilog="The backup holds every SQLite database of the data directory, "
                       "copied with SQLite's online backup, so the server may keep "
                       "running. It does not hold the secret key, the lookup table files "
                       "or the logs in the engine: back those up separately.")
    save.add_argument("file", help="the backup file to write, for example "
                                   "trailgrep-backup.tar.gz (a name ending in .tar is not "
                                   "compressed)")
    save.add_argument("--force", action="store_true",
                      help="replace the file when it exists")
    save.add_argument("--every", type=int, metavar="SECONDS",
                      help="refresh a verified snapshot on a separate path every N seconds "
                           "after completion, until stopped (requires --force)")
    load = leaf(commands, common, "restore", restore_run,
                "Restore the data directory from a backup file",
                epilog="Stop the server first. The backup is checked against its "
                       "checksums before anything is written, and a backup from a newer "
                       "Trailgrep is refused. So is a backup of a deployment with another "
                       "index prefix than TRAILGREP_ENGINE_INDEX_PREFIX says here, unless "
                       "--force is given. An API key that was revoked, a user that was "
                       "removed or disabled and a role that was narrowed since the backup "
                       "stay so when the data directory still holds the store they were "
                       "taken away in; the command lists them. Into a data directory "
                       "without that store nothing says what was taken away, so the API "
                       "keys, passwords, single sign-on connections and SCIM tokens of "
                       "the backup are held: none of them signs in until an "
                       "administrator has looked through them and released them with "
                       "`trailgrep admin acknowledge-restore`. The administrator key of "
                       "the environment (TRAILGREP_ADMIN_API_KEY) is not held, and "
                       "neither are the tokens of push receivers. Every session of the "
                       "backup is ended.")
    load.add_argument("file", help="a file `trailgrep backup` wrote")
    load.add_argument("--force", action="store_true",
                      help="restore into a data directory that is not empty (what is "
                           "replaced is kept in a replaced-<time> folder inside it), and "
                           "restore a backup that was made under another index prefix")
    load.add_argument("--check", action="store_true",
                      help="only check the backup file; write nothing")
    load.add_argument("--credentials-as-of-backup", action="store_true",
                      help="leave API keys, users and roles exactly as the backup has "
                           "them: what was revoked, removed or narrowed since comes back "
                           "and is listed (to get a deleted user back), and nothing is "
                           "held where there is no store to compare with")


def _local(ctx: Context, what: str) -> None:
    if ctx.remote:
        raise UsageError("%s works on a data directory, not through a server. Run it on "
                         "the machine that holds the data directory, without --api-url "
                         "(and unset TRAILGREP_API_URL)." % what)


def _lines(manifest: Dict[str, Any]) -> List[str]:
    lines = []
    for entry in manifest.get("databases") or []:
        lines.append("  %-28s %10s  sha256 %s" % (
            entry.get("path"), output.human_bytes(entry.get("bytes")),
            str(entry.get("sha256") or "")[:16]))
    return lines


def _prefix_line(manifest: Dict[str, Any]) -> List[str]:
    """One line that names the index prefix of the backup, when it is not the default."""
    from trailgrep.server import backup as engine
    prefix = manifest.get(engine.PREFIX_KEY)
    if not isinstance(prefix, str) or not prefix or prefix == DEFAULT_PREFIX:
        return []
    return ["Index prefix %s: the events of this deployment are in the engine under "
            "%s<name>. Restore with TRAILGREP_ENGINE_INDEX_PREFIX=%s." % (prefix, prefix, prefix)]


def _differs_line(differs: Any, checking: bool = False) -> List[str]:
    """The warning about another index prefix. A check adds what a restore will do: the
    file is whole, and still `trailgrep restore` refuses it in this environment."""
    if not isinstance(differs, dict):
        return []
    line = ("Warning: the backup was made under the index prefix %s and this environment "
            "says %s (TRAILGREP_ENGINE_INDEX_PREFIX). A server started here will not find "
            "the events that are in the engine under %s."
            % (differs.get("backup"), differs.get("here"), differs.get("backup")))
    if checking:
        line += (" `trailgrep restore` refuses this backup here, unless "
                 "TRAILGREP_ENGINE_INDEX_PREFIX=%s is set or --force is given."
                 % differs.get("backup"))
    return [line]


def backup_run(ctx: Context) -> int:
    from trailgrep.server import backup as engine
    _local(ctx, "`trailgrep backup`")
    target = os.path.abspath(os.path.expanduser(ctx.args.file))
    interval = ctx.args.every
    if interval is not None:
        if interval < 1 or not ctx.args.force:
            raise UsageError("--every needs a positive number of seconds and --force")
        source = os.path.realpath(ctx.data_dir)
        if os.path.commonpath([source, os.path.realpath(os.path.dirname(target))]) == source:
            raise UsageError("Keep the recovery snapshot outside the live data directory.")
    prefix = engine_index_prefix()
    while True:
        try:
            manifest = engine.backup(ctx.data_dir, target, now=ctx.deps.clock(),
                                     force=bool(ctx.args.force), index_prefix=prefix,
                                     verify_copy=interval is not None)
        except (engine.BackupError, OSError) as err:
            if interval is None:
                raise CliError(str(err))
            ctx.stderr.write("Backup failed, retrying in %d seconds. %s\n" % (interval, err))
            ctx.stderr.flush()
        else:
            _show_backup(ctx, target, manifest)
            ctx.stdout.flush()
        if interval is None:
            return 0
        ctx.deps.sleep(interval)


def _show_backup(ctx: Context, target: str, manifest: Dict[str, Any]) -> None:
    left = manifest.get("not_included") or {}
    lines = ["Backup written to %s (%s)." % (target, output.human_bytes(
        os.path.getsize(target)))]
    lines.extend(_lines(manifest))
    lines.append("Store schema version %s, Trailgrep %s." % (
        manifest.get("store_schema_version"), manifest.get("trailgrep_version")))
    lines.extend(_prefix_line(manifest))
    if left.get("files"):
        lines.append("Not in the backup: %d other file%s in the data directory (%s), such "
                     "as lookup table files. Copy them separately."
                     % (left["files"], "" if left["files"] == 1 else "s",
                        output.human_bytes(left.get("bytes"))))
    lines.append("Not in the backup: the secret key. Without TRAILGREP_SECRET_KEY the saved "
                 "credentials in this backup cannot be read.")
    shown = dict(manifest)
    shown["file"] = target
    ctx.emit(shown, "\n".join(lines))


def _afterwards(found: Optional[Dict[str, Any]] = None) -> List[str]:
    """What the restored server does about legal holds, retention periods and
    deletions: said by a check before the restore and by the restore itself. `found`
    is what a restore answered; a check has none."""
    if found is not None and not found.get("note"):
        return []
    waiting = (found or {}).get("waiting_deletions")
    if found is None:
        deletions = ("A deletion the backup holds as pending is not sent again by itself: "
                     "it waits for an administrator, hidden as before.")
    elif waiting:
        deletions = ("%d deletion%s the backup holds as pending %s not sent again by "
                     "%s: %s for an administrator, hidden as before."
                     % (waiting, "" if waiting == 1 else "s",
                        "is" if waiting == 1 else "are",
                        "itself" if waiting == 1 else "themselves",
                        "it waits" if waiting == 1 else "they wait"))
    else:
        deletions = "The backup holds no pending deletion."
    return [
        "The events stay in the search engine as they are. %s removes no event on the "
        "word of this backup:" % ("After a restore the server" if found is None
                                  else "The server"),
        "  - Legal holds: a hold that was placed after the backup is put back from the "
        "mark the built-in engine keeps with the index. Quickwit keeps no such mark: "
        "place those holds again before the server starts removing old events.",
        "  - Retention: where the engine keeps events longer than the backup asks for, "
        "the engine's period stays in force. Set the shorter one with `confirm` if it "
        "is wanted.",
        "  - Deletions: %s" % deletions,
        "GET /v1/health lists what is not settled (`restore_unsettled`, "
        "`retention_restored`, `deletion_waiting`).",
    ]


def _operator(ctx: Context) -> Optional[str]:
    """Who runs the command, for the note a restore leaves in the store: the account
    the environment of the command names, the one behind `sudo` first. None when it
    names none."""
    for name in ("SUDO_USER", "LOGNAME", "USER", "USERNAME"):
        value = str(ctx.env.get(name) or "").strip()
        if value:
            return value
    return None


def restore_run(ctx: Context) -> int:
    from trailgrep.server import backup as engine
    _local(ctx, "`trailgrep restore`")
    target = os.path.abspath(os.path.expanduser(ctx.args.file))
    try:
        if ctx.args.check:
            manifest = engine.read_manifest(target)
            # Everything `restore` holds the file to, so that a file this calls complete
            # is one a restore takes: also the store schema this build can open.
            problems = engine.check(target)
            differs = engine.prefix_difference(manifest, engine_index_prefix())
            shown = dict(manifest)
            shown.update({"file": target, "problems": problems,
                          "index_prefix_differs": differs})
            if problems:
                if ctx.json:
                    ctx.emit(shown, "")
                raise CliError("The backup %s cannot be used: %s" % (
                    target, "; ".join(problems)))
            lines = ["The backup %s is complete: written %s by Trailgrep %s, store schema "
                     "version %s." % (target, manifest.get("created_at"),
                                      manifest.get("trailgrep_version"),
                                      manifest.get("store_schema_version"))]
            lines.extend(_lines(manifest))
            lines.extend(_prefix_line(manifest))
            lines.extend(_differs_line(differs, checking=True))
            lines.extend(_afterwards())
            ctx.emit(shown, "\n".join(lines))
            return 0
        found = engine.restore(target, ctx.data_dir, force=bool(ctx.args.force),
                               now=ctx.now, index_prefix=engine_index_prefix(),
                               by=_operator(ctx),
                               credentials_as_of_backup=bool(
                                   ctx.args.credentials_as_of_backup))
    except engine.BackupError as err:
        raise CliError(str(err))
    from trailgrep.server import restoreaccess
    lines = ["Restored %d database%s into %s from a backup written %s." % (
        len(found["restored"]), "" if len(found["restored"]) == 1 else "s",
        ctx.data_dir, found.get("created_at"))]
    lines.extend(_lines(found))
    if found.get("replaced_into"):
        lines.append("What was there before is in %s. Delete it when the restore is "
                     "confirmed." % found["replaced_into"])
        absent = found.get("not_in_backup") or []
        if absent:
            # Said, because the server now starts without a state it had.
            lines.append("%s %s not in the backup and %s moved there too: left in place, "
                         "the restored server would open a database of the state that was "
                         "replaced." % (", ".join(absent), "is" if len(absent) == 1 else "are",
                                        "was" if len(absent) == 1 else "were"))
    lines.extend(_differs_line(found.get("index_prefix_differs")))
    lines.extend(restoreaccess.lines(found.get("access")))
    lines.extend(_afterwards(found))
    lines.append("Start the server with the same TRAILGREP_SECRET_KEY as the server the "
                 "backup came from.")
    ctx.emit(found, "\n".join(lines))
    return 0
