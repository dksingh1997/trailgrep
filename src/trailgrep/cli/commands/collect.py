"""`sources`, `ingest`, `backfill`, `collect` and `connections`; `intake` is in intake.py."""

import hashlib
import os
import re
import signal
import time
from typing import Any, Dict, List, Optional, Set, Tuple

from .. import output
from ..context import LIST_CAP, Context, engine_index_prefix, interactive
from ..errors import CliError, UsageError
from ..parser import group, leaf
from ..times import TIME_HELP, epoch_of, resolve_time
from . import intake

PROFILES = ("full", "lean", "compact", "slim")
_URL = re.compile(r"^[A-Za-z][A-Za-z0-9+.-]*://")


def register(commands: Any, common: Any) -> None:
    sources = group(commands, common, "sources", "Built-in source types and their setup notes")
    listing = leaf(sources, common, "list", sources_list, "List the source types")
    listing.add_argument("--category", metavar="NAME",
                         help="only this category: cloud, identity, code, endpoint, "
                              "network, saas or custom")
    show = leaf(sources, common, "show", sources_show,
                "Show one source type: how it arrives, its format and its setup notes",
                epilog="With --api-url the entry comes from the server's catalogue and "
                       "lists the ways to connect the source there.")
    show.add_argument("type", help="a source type id, for example aws:cloudtrail")

    ingest = leaf(commands, common, "ingest", run_ingest,
                  "Read log files, parse, normalize and index them",
                  epilog="Files that were ingested before are skipped, so the command can "
                         "be run again after new files arrive or after a failure.")
    ingest.add_argument("path", help="a file, a folder, or a URL: s3://bucket/prefix, "
                                     "gs://bucket/prefix, az://container/prefix, "
                                     "file:///folder")
    ingest.add_argument("--source", required=True, metavar="TYPE",
                        help="the source type of the files, for example aws:cloudtrail")
    ingest.add_argument("--index", required=True, metavar="NAME",
                        help="the index to write to; it is created when missing")
    ingest.add_argument("--profile", choices=PROFILES, default="lean",
                        help="the profile of an index this command creates (default lean)")
    ingest.add_argument("--watch", action="store_true",
                        help="keep running and ingest new files as they arrive")
    ingest.add_argument("--interval", type=float, default=10.0, metavar="SECONDS",
                        help="with --watch, how often to look for new files (default 10)")
    ingest.add_argument("--workers", type=int, default=1, metavar="N",
                        help="processes that parse and send files (default 1)")
    ingest.add_argument("--all-files", action="store_true",
                        help="ingest every file under the path, also files whose names do "
                             "not look like this source type")
    ingest.add_argument("--retry-failed", action="store_true",
                        help="read again the files that were given up after they failed "
                             "several times")

    backfill = group(commands, common, "backfill", "Index older objects for an index rule")
    start = leaf(backfill, common, "start", backfill_start,
                 "Start a backfill of the objects an index rule matches")
    start.add_argument("--rule", required=True, metavar="ID", help="the index rule")
    start.add_argument("--from", dest="since", metavar="TIME",
                       help="only objects last modified at or after this time: %s" % TIME_HELP)
    start.add_argument("--to", dest="until", metavar="TIME",
                       help="only objects last modified before this time")
    status = leaf(backfill, common, "status", backfill_status,
                  "Show the backfills, or one backfill with its progress")
    status.add_argument("id", nargs="?", help="a backfill id (default: list all)")
    cancel = leaf(backfill, common, "cancel", backfill_cancel, "Cancel a backfill")
    cancel.add_argument("id", help="the id of the backfill")

    collect = group(commands, common, "collect", "Run collectors")
    run = leaf(collect, common, "run", collect_run,
               "Run the due work of every connection once: pull collectors, new files "
               "and pending backfills. The server does this on a schedule",
               epilog="This command works on the data directory. Do not run it while a "
                      "server uses the same data directory: the server already does this.")
    run.add_argument("--rule", metavar="ID",
                     help="only the connection that uses this collect rule or index rule")

    connections = group(commands, common, "connections", "Manage source connections")
    clist = leaf(connections, common, "list", connections_list, "List the connections")
    clist.add_argument("--source-type", metavar="TYPE", help="only this source type")
    clist.add_argument("--status", metavar="STATUS",
                       help="only this health: healthy, delayed, quiet, failing, paused "
                            "or waiting")
    cshow = leaf(connections, common, "show", connections_show,
                 "Show one connection with its health")
    cshow.add_argument("id", help="the id of the connection")
    ctest = leaf(connections, common, "test", connections_test,
                 "Run the access checks of a saved connection")
    ctest.add_argument("id", help="the id of the connection")
    pause = leaf(connections, common, "pause", connections_pause, "Pause a connection")
    pause.add_argument("id", help="the id of the connection")
    resume = leaf(connections, common, "resume", connections_resume, "Resume a connection")
    resume.add_argument("id", help="the id of the connection")
    rejects = leaf(connections, common, "rejects", connections_rejects,
                   "Show the records a connection could not use",
                   epilog="A record that cannot be read is counted and the rest is ingested. "
                          "The last such records are kept for seven days, at most 500 for "
                          "a connection and at most 4 KB of each, so that you can see what "
                          "is wrong with them.")
    rejects.add_argument("id", help="the id of the connection")
    rejects.add_argument("--reason", metavar="CODE",
                         help="only this reason, for example invalid_json")
    rejects.add_argument("--limit", type=int, default=50, metavar="N",
                         help="the most entries to show, newest first (default 50, at "
                              "most 500)")
    rejects.add_argument("--clear", action="store_true",
                         help="drop the kept records instead of showing them")
    rejects.add_argument("--yes", action="store_true",
                         help="with --clear, do not ask for confirmation")
    intake.register_intake(commands, common)   # the front doors and the syslog listeners


# -- sources -----------------------------------------------------------------------------


def _source_view(source: Any) -> Dict[str, Any]:
    return {"id": source.id, "title": source.title, "category": source.category,
            "connection": list(source.connection), "format": source.default_format,
            "compression": source.default_compression, "key_regex": source.key_regex,
            "timestamp_paths": list(source.timestamp_paths), "setup": source.setup}


def sources_list(ctx: Context) -> None:
    from trailgrep.sources import CATEGORIES, list_sources
    wanted = ctx.args.category
    if wanted and wanted not in CATEGORIES:
        raise UsageError("--category must be one of: %s." % ", ".join(CATEGORIES))
    items = [_source_view(source) for source in list_sources()
             if not wanted or source.category == wanted]
    for item in items:
        item.pop("setup")
    ctx.emit_list(items, [("id", "id"), ("title", "title"), ("category", "category"),
                          ("arrives by", "connection"), ("format", "format")])


def _served_source(ctx: Context) -> None:
    """One entry of the server's catalogue (`GET /v1/sources/{id}`): what the source is
    and the ways to connect it, as that server offers them."""
    found = ctx.client().sources.get(ctx.args.type)
    if ctx.json:
        ctx.write(output.to_json(found))
        return
    ctx.write(output.record([
        ("id", found.get("id")), ("title", found.get("title") or found.get("name")),
        ("vendor", found.get("vendor")), ("category", found.get("category")),
        ("arrives by", found.get("connection")), ("about", found.get("about")),
    ]))
    methods = [item for item in found.get("methods") or [] if isinstance(item, dict)]
    if methods:
        ctx.write("")
        ctx.write("Ways to connect")
        ctx.write("")
        ctx.write(output.table(methods, [
            ("method", "method"), ("name", "label"),
            ("setup", lambda row: "%s min" % row["setup_minutes"]
             if row.get("setup_minutes") is not None else None),
            ("available", lambda row: "yes" if row.get("available", True)
             else row.get("unavailable_reason") or "no"),
            ("fields", lambda row: [field.get("name") for field in row.get("fields") or []
                                    if isinstance(field, dict) and field.get("required")]),
        ]))
        ctx.write("")
        ctx.write("The fields column lists what a connection must give. `trailgrep sources "
                  "show %s --json` has every field with its hint." % found.get("id"))


def sources_show(ctx: Context) -> None:
    if ctx.remote:
        _served_source(ctx)
        return
    from trailgrep.sources import get_source, list_sources
    source = get_source(ctx.args.type)
    if source is None:
        close = [item.id for item in list_sources()
                 if ctx.args.type.lower() in item.id or item.id.split(":")[0] == ctx.args.type]
        hint = " Did you mean %s?" % ", ".join(close[:5]) if close else ""
        raise CliError("No such source type: %s.%s Run `trailgrep sources list` to see them all."
                       % (ctx.args.type, hint))
    view = _source_view(source)
    if ctx.json:
        ctx.write(output.to_json(view))
        return
    ctx.write(output.record([
        ("id", view["id"]), ("title", view["title"]), ("category", view["category"]),
        ("arrives by", view["connection"]), ("format", view["format"]),
        ("compression", view["compression"]), ("file names", view["key_regex"]),
        ("time fields", view["timestamp_paths"]),
    ]))
    if view["setup"].strip():
        ctx.write("")
        ctx.write("Setup")
        ctx.write("")
        ctx.write(view["setup"].strip())


# -- ingest ------------------------------------------------------------------------------


def _open_source(path: str) -> Tuple[Any, str, Optional[str], str]:
    """`(store, key prefix, exact key regex, where)` for a path or a URL."""
    from trailgrep.objstore import LocalStore, ObjectStoreError, open_store
    if _URL.match(path):
        try:
            return open_store(path), "", None, path.split("?", 1)[0]
        except ObjectStoreError as err:
            raise UsageError(str(err))
    full = os.path.abspath(os.path.expanduser(path))
    if os.path.isdir(full):
        return LocalStore(full), "", None, full
    if os.path.isfile(full):
        name = os.path.basename(full)
        return LocalStore(os.path.dirname(full)), name, r"\A%s\Z" % re.escape(name), full
    raise UsageError("No such file or folder: %s. Give a file, a folder, or a URL such as "
                     "s3://bucket/prefix." % path)


def _totals_view(totals: Any) -> Dict[str, Any]:
    return {"objects": totals.objects, "events": totals.events, "raw_bytes": totals.raw_bytes,
            "seconds": round(totals.seconds, 3), "failed": totals.failed,
            "bad_records": totals.bad_records, "rejected": totals.rejected}


def _add(total: Dict[str, Any], more: Dict[str, Any]) -> None:
    for name, value in more.items():
        total[name] = round(total.get(name, 0) + value, 3)


def run_ingest(ctx: Context) -> None:
    engine_index_prefix()  # a malformed prefix, in the variable's own words
    from trailgrep.engine import EngineError
    from trailgrep.ingest import IndexRule, IngestRunner, RunAborted, SqliteFileState
    from trailgrep.objstore import ObjectStoreError
    from trailgrep.sources import get_source

    args = ctx.args
    if ctx.remote:
        # It reads files here and writes to the engine itself; a server cannot do that
        # for it, and going on would quietly fill a local index instead.
        raise UsageError("`trailgrep ingest` works on a data directory, not through a server. "
                         "Run it without --api-url (and unset TRAILGREP_API_URL).")
    if args.workers < 1:
        raise UsageError("--workers must be 1 or more.")
    if args.interval <= 0:
        raise UsageError("--interval must be more than zero.")
    if get_source(args.source) is None:
        raise UsageError("--source: no such source type %s. Run `trailgrep sources list` to "
                         "see them all." % args.source)
    store, prefix, exact, where = _open_source(args.path)
    engine = ctx.open_engine()

    identity = hashlib.sha1(("%s\n%s\n%s" % (where, args.index, args.source)).encode("utf-8"))
    rule = IndexRule(id="cli-" + identity.hexdigest()[:16], name="trailgrep ingest %s" % where,
                     index=args.index, source_type=args.source, prefix=prefix,
                     key_regex=exact or (".*" if args.all_files else None), trusted=False)
    try:
        os.makedirs(ctx.data_dir, exist_ok=True)
        state = SqliteFileState(os.path.join(ctx.data_dir, "ingest.db"))
    except OSError as err:
        raise CliError("The data directory %s cannot be written: %s. Choose another with "
                       "--data-dir." % (ctx.data_dir, err.strerror or err))
    # A file that could not be opened is tried again by every run, however often it
    # failed: only what a file holds can use its attempts up.
    runner = IngestRunner(store, engine, [rule], state, retry_store_failures=True)
    # Two runs for the same files that overlap: a file is claimed before it is read,
    # and the run that comes second leaves it to the first.
    runner.claim_files = True
    runner.retry_given_up = bool(args.retry_failed)
    held = {}  # type: Dict[str, Any]       # file -> (who holds it, since when)
    given = {}  # type: Dict[str, Any]      # file -> why it was given up
    failed = set()  # type: Set[str]        # the files this round could not read
    runner.on_held = held.__setitem__
    runner.on_given_up = given.__setitem__
    runner.on_object = lambda result: failed.add(result.key) \
        if result.status == "failed" else None
    plan = runner.plans[0]
    try:
        created, replaced = _prepare_index(ctx, engine, runner, rule, args.profile)
    except BaseException:
        state.close()
        raise
    summary = {"index": args.index, "index_created": created, "source": args.source,
               "path": where}  # type: Dict[str, Any]
    if replaced:
        summary["index_replaced"] = True

    def once() -> Dict[str, Any]:
        held.clear()
        given.clear()
        failed.clear()
        if args.workers > 1:
            return _totals_view(runner.backfill(rule, workers=args.workers))
        return _totals_view(runner.run_once())

    told_held, told_given = set(), set()  # type: Set[str], Set[str]

    def say() -> None:
        """With --watch, after each round: the files that were not read, said when
        that starts to be so and not only in the answer at the end."""
        new = sorted(set(held) - told_held)
        if new:
            ctx.note("%d file%s left to another `trailgrep ingest` that is reading %s now "
                     "(%s): %s."
                     % (len(new), " was" if len(new) == 1 else "s were",
                        "it" if len(new) == 1 else "them",
                        ", ".join(sorted(set(_claimer(held[key][0]) for key in new))),
                        _names(new)))
        new = sorted(set(given) - told_given)
        if new:
            ctx.note("%d file%s given up after %d failed attempts and %s not in the "
                     "index: %s. A file is read again when it changes, or with "
                     "--retry-failed."
                     % (len(new), " was" if len(new) == 1 else "s were",
                        runner.max_attempts, "is" if len(new) == 1 else "are",
                        _names(new)))
        for told, now in ((told_held, held), (told_given, given)):
            told.clear()        # a file that is left again later is said again
            told.update(now)

    def same_index() -> None:
        """With --watch, before each later round: the index is still there, and what
        was ingested in the rounds before is in it."""
        try:
            uid = _index_uid(engine, args.index)
        except EngineError as err:
            if err.status != 404:
                raise
            raise CliError("The index %s was deleted while this command was running, so "
                           "nothing more is ingested. Run the command again: it creates "
                           "the index and ingests every file into it." % args.index)
        if runner.bind(rule.id, uid, origins=_index_origins(engine, state, args.index, uid)):
            summary["index_replaced"] = True
            ctx.note("The index %s was deleted and created again while this command "
                     "was running. Every file is ingested into it again." % args.index)

    # A process that is told to end gives back the files it holds first.
    with _EndsAsTold():
        try:
            try:
                _add(summary, once())
                while args.watch:
                    say()
                    ctx.deps.sleep(args.interval)
                    same_index()
                    _add(summary, once())
            except KeyboardInterrupt:
                if not args.watch:
                    raise
            except RunAborted as err:
                done = _totals_view(err.totals) if err.totals is not None else {}
                raise CliError("%s. %d events of %d files were indexed before that. Run "
                               "the command again to continue where it stopped."
                               % (str(err).rstrip("."), done.get("events", 0),
                                  done.get("objects", 0)))
            except ObjectStoreError as err:
                raise CliError("The files at %s cannot be read: %s" % (where, err))
            except (OSError, EngineError) as err:
                raise CliError("Ingest stopped: %s"
                               % (getattr(err, "strerror", None) or err))
        finally:
            state.close()

    if held:
        from trailgrep.ingest.state import CLAIM_SECONDS
        summary["held"], summary["held_files"] = len(held), sorted(held)[:FILES_SHOWN]
        summary["held_by"] = sorted(set(_claimer(holder[0]) for holder in held.values()))
        summary["held_seconds"] = int(CLAIM_SECONDS)
    if given:
        summary["given_up"] = len(given)
        summary["given_up_files"] = sorted(given)[:FILES_SHOWN]
    if not summary.get("objects"):
        listed = matched = 0
        try:
            for info in store.list(prefix):
                listed += 1
                matched += 1 if plan.matches(info.key) else 0
                if listed >= 10000:
                    break
        except Exception:  # noqa: BLE001 - the hint is optional
            listed = matched = 0
        summary["files_seen"], summary["files_matching"] = listed, matched
    if ctx.json:
        ctx.write(output.to_json(summary))
    else:
        ctx.write(_ingest_text(summary))
    problems = []  # type: List[str]
    if given:
        # Never ingested, and not tried by the next run: said every time, by name.
        problems.append(
            "%d file%s given up after %d failed attempts and %s not in the index: %s. A "
            "file is read again when it changes, or with --retry-failed; --debug shows "
            "why it failed."
            % (len(given), " was" if len(given) == 1 else "s were", runner.max_attempts,
               "is" if len(given) == 1 else "are", _names(sorted(given))))
    again = len(failed - set(given)) if failed or given else summary.get("failed", 0)
    if again:
        problems.append("%d file%s could not be read to the end. Run the command again to "
                        "retry; --debug shows why." % (again, "" if again == 1 else "s"))
    if problems:
        raise CliError(" ".join(problems))


#: How many file names a sentence or a `--json` answer lists.
FILES_SHOWN = 20


def _names(names: List[str], count: Optional[int] = None) -> str:
    """The first names of a list, and how many more there are. `count`: how many
    there are in all, when `names` is only the start of them."""
    shown = ", ".join(names[:FILES_SHOWN])
    more = (len(names) if count is None else count) - min(len(names), FILES_SHOWN)
    return shown + (" and %d more" % more if more > 0 else "")


class _Told(BaseException):
    """The process was told to end (`_EndsAsTold`). Not an Exception: nothing on the
    way catches it, and every `finally` and `with` it passes does its work."""

    def __init__(self, number: int):
        BaseException.__init__(self, number)
        self.number = number


class _EndsAsTold(object):
    """For the length of a run: a signal that would end the process at once (SIGTERM
    from a timer's time limit or a container that stops, SIGHUP from a terminal that
    closes) ends the run first, the way an interrupt does. So the run gives back the
    files it has claimed, and the next run reads them at once and does not wait for
    the claims to grow old. Then the process ends by that signal, as it would have.

    Only a signal that is left at its default is taken: one that is ignored (under
    `nohup`) or handled by a program this runs in stays as it is. Signals are set in
    the main thread only; in any other this does nothing.
    """

    def __init__(self) -> None:
        self._taken = []  # type: List[int]

    def __enter__(self) -> "_EndsAsTold":
        def told(number: int, frame: Any) -> None:
            # Once is enough: the same signal again does not break off the way out.
            signal.signal(number, signal.SIG_IGN)
            raise _Told(number)

        for name in ("SIGTERM", "SIGHUP"):
            number = getattr(signal, name, None)
            try:
                if number is not None and signal.getsignal(number) is signal.SIG_DFL:
                    signal.signal(number, told)
                    self._taken.append(number)
            except ValueError:  # not the main thread
                break
        return self

    def __exit__(self, kind: Any, error: Any, trace: Any) -> None:
        for number in self._taken:
            signal.signal(number, signal.SIG_DFL)
        if isinstance(error, _Told):
            os.kill(os.getpid(), error.number)
            # The signal ends the process here. Should it not (it is held back in
            # this thread), the command ends with the status a shell gives for it.
            time.sleep(1.0)
            raise SystemExit(128 + error.number)


def _claimer(owner: str) -> str:
    """`process 4711 on host` for the owner text of a claim."""
    from trailgrep.ingest.runner import claimer_text
    return claimer_text(owner)


def _index_uid(engine: Any, name: str) -> Optional[str]:
    """What the engine says the index is: another text for every creation of the
    name. None when the engine cannot tell."""
    asked = getattr(engine, "index_uid", None)
    found = asked(name) if callable(asked) else None
    return None if found is None else str(found)


def _index_origins(engine: Any, state: Any, name: str, uid: Optional[str]) -> List[Dict[str, Any]]:
    """Which indexes the index is a copy of, nearest first: what `trailgrep engine
    move` told the engine when the copy had verified (`Engine.index_origins`), or, for
    an engine with no place for it, what that command wrote into the data directory.
    An engine can only hand on what it was told, so where the last index it names is
    one of an engine that could not be told, the data directory says what lies behind
    that one."""
    from trailgrep.engine.contract import MAX_ORIGINS
    from trailgrep.ingest.runner import noted_origins
    asked = getattr(engine, "index_origins", None)
    found = list(asked(name)) if callable(asked) else noted_origins(state, uid)
    named = set(entry.get("uid") for entry in found if isinstance(entry, dict))
    while found and len(found) < MAX_ORIGINS and isinstance(found[-1], dict):
        behind = [entry for entry in noted_origins(state, found[-1].get("uid"))
                  if isinstance(entry, dict) and entry.get("uid") not in named]
        if not behind:
            break
        found.extend(behind)
        named.update(entry.get("uid") for entry in behind)
    return found


def _prepare_index(ctx: Context, engine: Any, runner: Any, rule: Any,
                   profile: str) -> Tuple[bool, bool]:
    """Create the index when it is missing, and tie what the data directory remembers
    about the files to the index as it is now (`IngestRunner.bind`).

    Returns `(the index was created, what was remembered was for another index)`.
    The second is true after the index was deleted, or deleted and created again:
    the files that were ingested into the one that is gone are ingested again.
    """
    from trailgrep.engine import EngineError
    name = rule.index
    try:
        created = not engine.index_exists(name)
        replaced = False
        if created:
            # Written down before the index is there: should the command stop in
            # between, the next run does not take the new, empty index for the one
            # the files went into.
            replaced = runner.bind(rule.id, None, created=True)
            engine.create_index(name, profile=profile)
        uid = _index_uid(engine, name)
        replaced = runner.bind(rule.id, uid, origins=_index_origins(
            engine, runner.state, name, uid)) or replaced
    except EngineError as err:
        if err.status is None:
            raise CliError("The search engine at %s cannot be reached: %s. Start it, or "
                           "pass --engine-url." % (ctx.engine_url, err))
        raise CliError("The index %s could not be prepared: %s" % (name, err))
    return created, replaced


def _ingest_text(summary: Dict[str, Any]) -> str:
    lines = []  # type: List[str]
    if summary.get("index_created"):
        lines.append("Created the index %s." % summary["index"])
    if summary.get("index_replaced"):
        lines.append("The index %s is not the one these files were ingested into before: "
                     "it is a new index, or one in another search engine. What was "
                     "remembered about the files is about the index they went into, so "
                     "every file is ingested again." % summary["index"])
    files = summary.get("objects", 0)
    if files:
        lines.append("Ingested %d file%s, %d events (%s) into %s in %.1f s." % (
            files, "" if files == 1 else "s", summary.get("events", 0),
            output.human_bytes(summary.get("raw_bytes", 0)), summary["index"],
            summary.get("seconds", 0)))
    elif summary.get("files_seen") and not summary.get("files_matching"):
        lines.append("Nothing was ingested: none of the %d files under %s has a name this "
                     "source type expects. Pass --all-files to ingest them anyway."
                     % (summary["files_seen"], summary["path"]))
    elif summary.get("files_seen") and not (summary.get("held") or summary.get("given_up")
                                            or summary.get("failed")):
        lines.append("Nothing new: the %d matching files under %s were ingested before."
                     % (summary["files_matching"], summary["path"]))
    elif summary.get("files_seen"):
        # Some of them were not: none is said to have been ingested.
        lines.append("Nothing was ingested from the %d matching files under %s."
                     % (summary["files_matching"], summary["path"]))
    else:
        lines.append("Nothing was ingested: no file was found under %s." % summary["path"])
    if summary.get("held"):
        count = summary["held"]
        lines.append("%d file%s left to another `trailgrep ingest` that is reading %s now "
                     "(%s): %s. If that run has died, a later run reads %s once the "
                     "claim is %d seconds old (TRAILGREP_INGEST_CLAIM_SECONDS)."
                     % (count, " was" if count == 1 else "s were",
                        "it" if count == 1 else "them", ", ".join(summary["held_by"]),
                        _names(summary["held_files"], count),
                        "it" if count == 1 else "them", summary.get("held_seconds", 0)))
    if summary.get("given_up"):
        count = summary["given_up"]
        lines.append("%d file%s given up and %s not in the index: %s."
                     % (count, " was" if count == 1 else "s were",
                        "is" if count == 1 else "are",
                        _names(summary["given_up_files"], count)))
    for name, label in (("bad_records", "records could not be parsed and were skipped"),
                        ("rejected", "events were refused by the search engine")):
        if summary.get(name):
            lines.append("%d %s." % (summary[name], label))
    return "\n".join(lines)


# -- backfill ----------------------------------------------------------------------------

#: The most backfills `backfill status` prints. A list that stops here with more to
#: list says so.
BACKFILL_CAP = 500
BACKFILL_COLUMNS = [
    ("id", "id"), ("index rule", "index_rule_id"), ("index", "index"), ("status", "status"),
    ("done", lambda row: "%s%%" % (row.get("progress") or {}).get("percent", 0)),
    ("objects", lambda row: "%s/%s" % ((row.get("progress") or {}).get("objects_done", 0),
                                       output.cell((row.get("progress") or {}).get(
                                           "objects_total")))),
    ("events", "progress.events"), ("error", "progress.error"),
]


def _backfill_pairs(found: Dict[str, Any]) -> List[Any]:
    progress = found.get("progress") or {}
    estimate = found.get("estimate") or {}
    return [
        ("id", found.get("id")), ("status", found.get("status")),
        ("index rule", found.get("index_rule_id")), ("index", found.get("index")),
        ("from", found.get("since")), ("to", found.get("until")),
        ("estimate", "%s objects, %s GB, about %s" % (
            estimate.get("objects"), estimate.get("estimated_gb"),
            estimate.get("estimated_duration"))),
        ("done", "%s%%" % progress.get("percent", 0)),
        ("objects", "%s done, %s failed, %s in all" % (
            progress.get("objects_done", 0), progress.get("objects_failed", 0),
            output.cell(progress.get("objects_total")))),
        ("events", progress.get("events")),
        ("read", output.human_bytes(progress.get("bytes"))),
        ("started", output.short_time(progress.get("started_at"))),
        ("finished", output.short_time(progress.get("finished_at"))),
        ("error", progress.get("error")), ("fix", progress.get("fix")),
    ]


def backfill_start(ctx: Context) -> None:
    args = ctx.args
    since = resolve_time(args.since, ctx.now, "--from")
    until = resolve_time(args.until, ctx.now, "--to")
    first = epoch_of(args.since, ctx.now, "--from")
    last = epoch_of(args.until, ctx.now, "--to")
    if first is not None and last is not None and first >= last:
        raise UsageError("--from must be before --to.")
    started = ctx.client().backfills.start(args.rule, since=since, until=until)
    ctx.emit_record(started, _backfill_pairs(started))
    if not ctx.remote and not ctx.json:
        ctx.note("The backfill waits for a server on this data directory to run it. With "
                 "no server running, run `trailgrep collect run`.")


def backfill_status(ctx: Context) -> None:
    client = ctx.client()
    if ctx.args.id:
        found = client.backfills.get(ctx.args.id)
        ctx.emit_record(found, _backfill_pairs(found))
        return
    ctx.emit_list(list(client.backfills.iter(limit=BACKFILL_CAP + 1)), BACKFILL_COLUMNS,
                  "No backfill yet. Start one with: trailgrep backfill start --rule <index "
                  "rule id> --from -30d --to now", cap=BACKFILL_CAP,
                  more="These are the first %d backfills; there are more. GET /v1/backfills "
                       "lists them all, page by page." % BACKFILL_CAP)


def backfill_cancel(ctx: Context) -> None:
    found = ctx.client().backfills.cancel(ctx.args.id)
    ctx.emit(found, "Cancelled the backfill %s." % ctx.args.id)


# -- collect -----------------------------------------------------------------------------


def _waiting_backfills(app: Any) -> List[str]:
    return [record.id for record in app.store.list_all("backfills")
            if record.body.get("status") in ("pending", "running")]


def collect_run(ctx: Context) -> None:
    app = ctx.app("`trailgrep collect run`")
    service = app.service("connections")
    now = app.now()
    wanted = ctx.args.rule
    waiting = _waiting_backfills(app)
    if wanted:
        records = [record for record in app.store.list_all("connections")
                   if wanted in (record.id, record.body.get("collect_rule_id"),
                                 record.body.get("index_rule_id"))]
        if not records:
            raise CliError("No connection uses the rule %s. `trailgrep connections list` shows "
                           "the connections." % wanted)
        ran = skipped = 0
        for record in records:
            if record.body.get("status") == "paused":
                skipped += 1
            elif service.worker.run(record, now):
                ran += 1
            else:
                skipped += 1
        counts = {"ran": ran, "skipped": skipped, "detections": 0}
    else:
        counts = dict(service.tick(now))
    left = set(_waiting_backfills(app))
    counts["backfills"] = len([ident for ident in waiting if ident not in left])
    ctx.emit(counts, "Ran %d connection%s and %d backfill%s; skipped %d connection%s (paused, "
                     "not due, or busy)." % (
                         counts.get("ran", 0), "" if counts.get("ran") == 1 else "s",
                         counts["backfills"], "" if counts["backfills"] == 1 else "s",
                         counts.get("skipped", 0), "" if counts.get("skipped") == 1 else "s"))


# -- connections -------------------------------------------------------------------------

CONNECTION_COLUMNS = [
    ("id", "id"), ("name", "name"), ("source type", "source_type"), ("method", "method"),
    ("state", "state"), ("status", "status"), ("reason", "reason"),
]


def connections_list(ctx: Context) -> None:
    items = list(ctx.client().connections.iter(limit=LIST_CAP + 1,
                                               source_type=ctx.args.source_type,
                                               status=ctx.args.status))
    ctx.emit_list(items, CONNECTION_COLUMNS,
                  "No connection yet. Add one in the web app under Sources, or with POST "
                  "/v1/connections.", cap=LIST_CAP,
                  more="These are the first %d connections; there are more. Narrow with "
                       "--source-type or --status." % LIST_CAP)


def _connection_pairs(found: Dict[str, Any], health: Optional[Dict[str, Any]]) -> List[Any]:
    health = health or {}
    return [
        ("id", found.get("id")), ("name", found.get("name")),
        ("source type", found.get("source_type")), ("method", found.get("method")),
        ("index", found.get("index")), ("state", found.get("state")),
        ("status", health.get("status", found.get("status"))),
        ("reason", health.get("reason", found.get("reason"))),
        ("last event", output.short_time(health.get("last_event_at")
                                         or found.get("last_event_at"))),
        ("lag", health.get("lag_seconds")), ("fix", health.get("fix")),
        ("created", output.short_time(found.get("created_at"))),
    ]


def connections_show(ctx: Context) -> None:
    client = ctx.client()
    found = client.connections.get(ctx.args.id)
    health = client.connections.health(ctx.args.id)
    if ctx.json:
        ctx.write(output.to_json(dict(found, health=health)))
    else:
        ctx.write(output.record(_connection_pairs(found, health)))


def connections_test(ctx: Context) -> None:
    result = ctx.client().connections.test({"connection_id": ctx.args.id})
    checks = result.get("checks") or []
    if ctx.json:
        ctx.write(output.to_json(result))
    else:
        ctx.write(output.table(checks, [
            ("check", lambda row: row.get("name") or row.get("label") or row.get("id")),
            ("result", lambda row: row.get("status") or ("pass" if row.get("ok") else "fail")),
            ("detail", "detail"), ("fix", "fix")], limit=None,
            empty="The connection has no checks to run."))
    if result.get("ok") is False:
        failed = [check for check in checks if check.get("ok") is False]
        first = failed[0] if failed else {}
        raise CliError("The connection %s failed its checks. %s %s" % (
            ctx.args.id, first.get("detail") or "", first.get("fix") or ""))


REJECT_COLUMNS = [
    ("at", lambda row: output.short_time(row.get("at"))), ("reason", "reason"),
    ("count", "count"),
    ("where", lambda row: row.get("object") or row.get("receiver")),
    ("line", lambda row: row.get("line") if row.get("line") is not None
     else row.get("record")),
    ("text", lambda row: row["text"] if row.get("text") is not None
     else "(%s)" % (row.get("text_status") or "none")),
]


def connections_rejects(ctx: Context) -> None:
    args = ctx.args
    if args.limit < 1 or args.limit > 500:
        raise UsageError("--limit must be from 1 to 500.")
    if args.clear and args.reason:
        raise UsageError("--clear drops every kept record of the connection. Leave out "
                         "--reason.")
    client = ctx.client()
    if not args.clear:
        found = client.connections.rejects(args.id, reason=args.reason, limit=args.limit)
        items = [item for item in found.get("items") or [] if isinstance(item, dict)]
        if ctx.json:
            ctx.write(output.to_json(found))
            return
        if not items:
            ctx.write("The connection %s has no rejected record%s in the last seven days."
                      % (args.id, " with the reason %s" % args.reason if args.reason else ""))
            return
        ctx.write(output.table(items, REJECT_COLUMNS, limit=None))
        total = found.get("total")
        if isinstance(total, int) and total > len(items):
            ctx.note("Showing the newest %d of %d entries. Raise --limit, or narrow with "
                     "--reason." % (len(items), total))
        return
    name = str(client.connections.get(args.id).get("name") or "")
    if not args.yes:
        if not interactive(ctx.stdin):
            raise UsageError("--clear drops the kept rejected records of %s (%s). They "
                             "cannot be brought back. Pass --yes to go ahead."
                             % (name or args.id, args.id))
        if not ctx.confirm("Drop the kept rejected records of %s? Type the name of the "
                           "connection to confirm:" % (name or args.id), name):
            raise CliError("Nothing was cleared: the name did not match.")
    done = client.connections.clear_rejects(args.id, name)
    cleared = done.get("cleared")
    ctx.emit(done, "Cleared %s rejected record%s of %s."
             % (cleared, "" if cleared == 1 else "s", name or args.id))


def connections_pause(ctx: Context) -> None:
    found = ctx.client().connections.pause(ctx.args.id)
    ctx.emit(found, "Paused the connection %s." % ctx.args.id)


def connections_resume(ctx: Context) -> None:
    found = ctx.client().connections.resume(ctx.args.id)
    ctx.emit(found, "Resumed the connection %s." % ctx.args.id)
