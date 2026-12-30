"""`engine show`, `engine move`, `engine compact` and `engine repair`: which search
engine this deployment uses, moving its indexes to another one, merging the segments of
an engine that keeps its own, and going on with an index of it that lost segments.

The commands talk to the engine itself and not to the server, so they work when the
server is stopped, which is how a move should be run. The engine in use is the one the
command line names (`Context.open_engine`: `--engine` and `--engine-url`, or
TRAILGREP_ENGINE and TRAILGREP_ENGINE_URL); the engine to move to is opened with
`trailgrep.engine.open_engine`. Nothing here knows one engine from another.
"""

import os
from typing import Any, Callable, Dict, List, Optional

from .. import output
from ..context import ENGINE_FOLDER, Context, engine_index_prefix
from ..errors import CliError, UsageError
from ..parser import group, leaf

PROVIDER_VARIABLE = "TRAILGREP_ENGINE"
URL_VARIABLE = "TRAILGREP_ENGINE_URL"

PLAN_COLUMNS = [("index", "index"), ("events", "documents"), ("profile", "profile"),
                ("retention", lambda row: _retention(row.get("retention_days"))),
                ("on target", lambda row: "no" if not row.get("on_target")
                 else "%d events" % (row.get("target_documents") or 0)),
                ("action", lambda row: _ACTIONS.get(row.get("action"), row.get("action")))]
RESULT_COLUMNS = [("index", "index"), ("status", "status"),
                  ("source", lambda row: _number(row.get("source_documents"))),
                  ("target", lambda row: _number(row.get("target_documents"))),
                  ("days compared", "days_compared"),
                  ("result", lambda row: "verified" if row.get("ok") else "NOT VERIFIED")]
#: What `engine show` says of the reader and of the writer of the built-in engine's
#: chunks.
CHUNK_READERS = {"native": "native (the library written in Rust)",
                 "python": "Python",
                 "reference": "Python (the reference format)"}
SHOW_COLUMNS = [("index", "index"), ("events", lambda row: _number(row.get("documents"))),
                ("profile", "profile")]
COMPACT_COLUMNS = [("index", "index"), ("events", lambda row: _number(row.get("events"))),
                   ("merges", lambda row: _number(row.get("merges"))),
                   ("segments before", lambda row: _number(row.get("segments_before"))),
                   ("segments", lambda row: _number(row.get("segments"))),
                   ("bytes before", lambda row: _number(row.get("bytes_before"))),
                   ("bytes", lambda row: _number(row.get("bytes"))),
                   ("result", lambda row: row.get("error") or "done")]
REPAIR_COLUMNS = [("index", "index"),
                  ("lost segments", lambda row: _number(len(row.get("lost_segments") or []))),
                  ("without receipt",
                   lambda row: _number(len(row.get("unacknowledged") or []))),
                  ("result", lambda row: row.get("error") or (
                      "goes on without them" if row.get("lost_segments")
                      else "wrote its commit record again" if row.get("record_rewritten")
                      else "nothing was lost"))]
#: What the plan says of an index. One that is on the target with the same counts is
#: not copied again; the move then compares what the two engines hold of it.
_ACTIONS = {"copy": "copy", "skip": "compare, already there",
            "resume": "copy the missing days", "differs": "differs, needs --force"}


def register(commands: Any, common: Any) -> None:
    engine = group(commands, common, "engine", "Show the search engine, or move to another")
    verify = leaf(engine, common, "verify", engine_verify,
                  "Verify committed segments and receipts without changing the index")
    verify.add_argument("--index", action="append", metavar="NAME",
                        help="indexes to verify, defaults to all listed indexes")
    verify.add_argument("--deep", action="store_true",
                        help="also read and validate every live token index and chunk")
    leaf(engine, common, "show", engine_show,
         "Show which search engine this deployment uses and what is in it",
         epilog="Prints the provider, the address, whether the engine answers, and every "
                "index of this deployment with its number of events. Exit status 1 when "
                "the engine does not answer.")
    move = leaf(engine, common, "move", engine_move,
                "Copy every index of this deployment to another search engine and verify it",
                epilog="Stop the server first, so that no new event arrives while the "
                       "indexes are copied. The engine in use is only read: nothing in it "
                       "is deleted or changed, and it stays the engine of the deployment "
                       "until you change the settings `engine` and `engine_url` "
                       "(TRAILGREP_ENGINE and TRAILGREP_ENGINE_URL) and start the server "
                       "again. Running the command again copies only what is missing. "
                       "Exit status 1 when an index did not verify.")
    move.add_argument("--to", required=True, metavar="PROVIDER",
                      help="the engine to move to: chunk or quickwit, or "
                           "package.module:Class for a provider of your own")
    move.add_argument("--to-url", metavar="URL",
                      help="where the new engine is (default: the provider's usual "
                           "address on this machine; for chunk, the folder chunks in the "
                           "data directory)")
    move.add_argument("--index", action="append", metavar="NAME", default=None,
                      help="move this index only; repeat it or separate names with "
                           "commas (default: every index of this deployment)")
    move.add_argument("--dry-run", action="store_true",
                      help="show what would be copied and write nothing")
    move.add_argument("--force", action="store_true",
                      help="delete an index on the new engine when it is already there "
                           "with other contents, and copy it whole")
    compact = leaf(engine, common, "compact", engine_compact,
                   "Merge the segments of the built-in engine now and write old ones again",
                   epilog="The built-in engine (chunk) merges segments by itself while "
                          "events are ingested. This command does all of it at once: "
                          "segments are merged up to TRAILGREP_CHUNK_SEGMENT_CHUNKS "
                          "chunks each, a segment whose word index is one piece is "
                          "written again with the index cut into slices, and the object "
                          "that holds the footers of the segments is written. Run it "
                          "after an upgrade or after changing those sizes; searches and "
                          "ingest go on while it runs. An index is written again in "
                          "full at most, so it takes about as long as ingesting it did. "
                          "Exit status 1 when an index could not be merged.")
    compact.add_argument("--index", action="append", metavar="NAME", default=None,
                         help="merge this index only; repeat it or separate names with "
                              "commas (default: every index of this deployment)")
    repair = leaf(engine, common, "repair", engine_repair,
                  "Go on with an index of the built-in engine that has lost segments",
                  epilog="The built-in engine (chunk) keeps a record of the segments "
                         "that are part of an index. When a segment the record names "
                         "is no longer stored, searches of the index fail and say so, "
                         "because an answer would lack the events of that segment. Put "
                         "the segment back when you can. When you cannot, this command "
                         "writes a record of the segments that are stored: searches "
                         "work again, and the events of the lost segments are gone "
                         "from the index. It prints the segments it gave up. Nothing "
                         "is changed in an index that lost nothing. When the record "
                         "itself is gone or cannot be read, the command stops and "
                         "changes nothing: what is stored does not say which merges "
                         "and deletions were completed. Put the record back from a "
                         "copy, or pass --without-record. The command also counts "
                         "the segments of new events that are stored without a receipt: "
                         "they are not part of the index, and what is stored does not "
                         "say whether their writer was stopped before it was done or "
                         "their receipt was lost. --unacknowledged says what to do with "
                         "them. Exit status 1 when an index could not be repaired.")
    repair.add_argument("--index", action="append", metavar="NAME", required=True,
                        help="the index to repair; repeat it or separate names with "
                             "commas")
    repair.add_argument("--without-record", action="store_true", default=False,
                        help="when the record of an index is gone or cannot be read, "
                             "write one from the segments that are stored. This can "
                             "bring back events that were deleted, and have events "
                             "of an unfinished merge there twice. A segment of new "
                             "events that has no receipt is kept in the index and "
                             "counted: the lost record may have named it")
    repair.add_argument("--unacknowledged", choices=("adopt", "drop"), default=None,
                        help="what to do with segments of new events that have no "
                             "receipt: adopt applies deletions and retention before "
                             "taking the remaining events into the index, which stores "
                             "events twice when their writer was stopped and its "
                             "caller sent them again; drop removes them. Without it "
                             "they are counted and kept")


# --------------------------------------------------------------------------- the engines


def _retention(days: Any) -> str:
    return "%s days" % days if days else "for ever"


def _number(value: Any) -> str:
    return "-" if value is None else str(value)


def _search_node(node: Dict[str, Any]) -> str:
    """One line of `engine show` for one search node that the planner is told of."""
    if node.get("node") is None:
        return "%s: no host has this name" % node["address"]
    where = "%s (%s)" % (node["address"], node["node"])
    if node.get("asked") is False:
        return "%s: was not asked, the look at the other nodes took all its time" % where
    if not node["answers"]:
        return "%s: does not answer" % where
    workers = "%d worker%s" % (node["workers"], "" if node["workers"] == 1 else "s")
    return "%s: %s%s" % (where, workers, "" if node["ready"] else ", at capacity")


def _local(ctx: Context, what: str) -> None:
    if ctx.remote:
        raise UsageError("%s talks to the search engine itself, not to a server. Run it "
                         "on a machine that can reach the engine, without --api-url (and "
                         "unset TRAILGREP_API_URL)." % what)


def _package() -> Any:
    """The `trailgrep.engine` package. A malformed index prefix is a usage error."""
    engine_index_prefix()
    import trailgrep.engine
    return trailgrep.engine


def _keeps_a_folder(package: Any, provider: str) -> bool:
    """True for an engine whose address is a folder of this machine, not a URL."""
    try:
        return package.address_kind(provider) == "folder"
    except ValueError:          # said where the provider is opened
        return False


def _usual_url(package: Any, provider: str, data_dir: str) -> str:
    """Where the provider's engine listens when `--to-url` is not given. An engine that
    keeps its own files keeps them in the data folder, where the server looks."""
    try:
        if _keeps_a_folder(package, provider):
            return os.path.join(data_dir, ENGINE_FOLDER)
        return str(package.default_url(provider)).rstrip("/")
    except ValueError as err:   # an unknown provider, or one without a usual address
        raise UsageError("--to: %s. Give the address with --to-url." % output.one_line(err))


def _open_target(ctx: Context, package: Any, provider: str, url: str) -> Any:
    try:
        return package.open_engine(provider, url, environ=ctx.env)
    except ValueError as err:   # an unknown provider, or one whose code does not load
        raise UsageError("--to: %s" % output.one_line(err))


def _answers(engine: Any) -> bool:
    """Whether the engine answers its health check, waited for no longer than
    `TRAILGREP_HEALTH_ENGINE_SECONDS`: one that hangs does not answer."""
    from trailgrep.health import probe
    try:
        return bool(probe.alone("cli-engine", engine.health, probe.ENGINE_SECONDS,
                                "its health check"))
    except Exception:  # noqa: BLE001 - an engine that fails or hangs in its check is down
        return False


def _names(ctx: Context) -> Optional[List[str]]:
    """The `--index` values as a list of names, or None for every index."""
    given = getattr(ctx.args, "index", None)
    if not given:
        return None
    names = []  # type: List[str]
    for value in given:
        for name in str(value).split(","):
            if name.strip() and name.strip() not in names:
                names.append(name.strip())
    if not names:
        raise UsageError("--index: name an index, for example --index main.")
    return names


# --------------------------------------------------------------------------- engine show


def engine_show(ctx: Context) -> int:
    _local(ctx, "`trailgrep engine show`")
    package = _package()
    from trailgrep.engine import move
    from trailgrep.health import probe
    provider, url = ctx.engine, ctx.engine_url
    engine = ctx.open_engine()
    shown = {"provider": provider, "url": url, "answers": _answers(engine),
             "index_prefix": engine_index_prefix(), "indexes": []}  # type: Dict[str, Any]
    pairs = [("provider", provider), ("address", url),
             ("answers", "yes" if shown["answers"] else "no"),
             ("index prefix", shown["index_prefix"])]
    reader = getattr(engine, "reader", None)
    if isinstance(reader, str):         # the built-in engine alone has one
        shown["chunk_reader"] = reader
        pairs.append(("chunk reader", CHUNK_READERS.get(reader, reader)))
    writer = getattr(engine, "writer", None)
    if isinstance(writer, str):
        shown["chunk_writer"] = writer
        pairs.append(("chunk writer", CHUNK_READERS.get(writer, writer)))
    survey = getattr(engine, "survey_search_nodes", None)
    if callable(survey):                # the built-in engine, when search nodes are named
        # The engine gives the nodes a time of their own, after which one that has not
        # answered is listed as such. The bound here is for the look as a whole, with
        # what comes before a node is asked: a name that is slow to look up.
        nodes, why = None, None
        try:
            nodes = probe.alone("cli-search-nodes", survey, probe.CHECK_SECONDS)
        except (package.EngineError, probe.NotAsked) as err:
            why = output.one_line(err)
        except probe.Unfinished as err:
            why = "no answer within %s" % probe.words(err.seconds)
        if why is not None:             # said with --json too: no node is not the same
            shown["search_nodes_error"] = why
            pairs.append(("search nodes", "could not be asked: %s" % why))
        if nodes is not None:
            shown["search_nodes"] = nodes
            pairs.append(("search nodes", "%d of %d answer"
                          % (sum(1 for node in nodes if node["answers"]), len(nodes))))
            pairs.extend(("search node", _search_node(node)) for node in nodes)
    if not shown["answers"]:
        ctx.emit(shown, output.record(pairs))
        raise CliError("The search engine (%s at %s) does not answer. Start it, or check "
                       "the settings engine and engine_url (%s and %s)."
                       % (provider, url, PROVIDER_VARIABLE, URL_VARIABLE))
    try:
        # An engine that says it is there and then hangs in its listing is not waited
        # for longer than one that hangs in its health check. Counting the events of an
        # index is a search, and takes the time a search takes.
        for name in probe.alone("cli-engine-listing", engine.list_indexes,
                                probe.ENGINE_SECONDS, "the listing"):
            shown["indexes"].append({"index": name,
                                     "documents": move.count_documents(engine, name),
                                     "profile": engine.index_caps(name).profile})
    except (package.EngineError, probe.Unfinished, probe.NotAsked) as err:
        raise CliError("The search engine (%s at %s) could not list its indexes: %s"
                       % (provider, url, output.one_line(err)))
    pairs.append(("indexes", len(shown["indexes"])))
    pairs.append(("events", sum(item["documents"] for item in shown["indexes"])))
    text = output.record(pairs)
    if shown["indexes"]:
        text += "\n\n" + output.table(shown["indexes"], SHOW_COLUMNS)
    ctx.emit(shown, text)
    return 0


# --------------------------------------------------------------------------- engine move


def _progress(ctx: Context) -> Callable[[str, int, int], None]:
    """Says how far each index is, on standard error: a line for every tenth copied."""
    told = {}  # type: Dict[str, int]

    def tell(name: str, copied: int, total: int) -> None:
        tenth = 10 if total <= 0 else min(10, copied * 10 // total)
        if told.get(name) != tenth:
            told[name] = tenth
            ctx.note("%s: %d of %d events copied" % (name, copied, total))

    return tell


def _switch_lines(provider: str, url: str) -> List[str]:
    return ["  engine: %s" % provider,
            "  engine_url: %s" % url,
            "or, in the environment of the server:",
            "  %s=%s" % (PROVIDER_VARIABLE, provider),
            "  %s=%s" % (URL_VARIABLE, url)]


def engine_move(ctx: Context) -> int:
    _local(ctx, "`trailgrep engine move`")
    package = _package()
    from trailgrep.engine import move
    args = ctx.args
    here, here_url = ctx.engine, ctx.engine_url
    to = str(args.to or "").strip()
    if not to:
        raise UsageError("--to: name the engine to move to, for example --to quickwit.")
    if ":" not in to:
        to = to.lower()
        if to not in package.provider_names():
            raise UsageError("--to: there is no engine provider named %s. Known providers: "
                             "%s. A provider of your own is written as package.module:Class."
                             % (to, ", ".join(package.provider_names())))
    to_url = (args.to_url or "").strip().rstrip("/") or _usual_url(package, to, ctx.data_dir)
    if _keeps_a_folder(package, to) and "://" not in to_url:
        to_url = os.path.abspath(os.path.expanduser(to_url))
    if (to, to_url) == (here, here_url):
        raise UsageError("%s at %s is the engine this deployment already uses. Name "
                         "another engine with --to, or another address with --to-url."
                         % (here, here_url))
    names = _names(ctx)
    source = ctx.open_engine()
    target = _open_target(ctx, package, to, to_url)
    for engine, what, provider, url in ((source, "engine in use", here, here_url),
                                        (target, "new engine", to, to_url)):
        if not _answers(engine):
            raise CliError("The %s (%s at %s) does not answer. Nothing was copied."
                           % (what, provider, url))
    try:
        plan = move.plan_move(source, target, names)
    except move.MoveError as err:
        raise UsageError("--index: %s." % output.one_line(err))
    except package.EngineError as err:
        raise CliError("The move could not be planned: %s" % output.one_line(err))
    shown = {"source": {"provider": here, "url": here_url},
             "target": {"provider": to, "url": to_url},
             "dry_run": bool(args.dry_run), "ok": True, "plan": plan, "indexes": [],
             "settings": {"engine": to, "engine_url": to_url}}  # type: Dict[str, Any]
    lines = ["Moving from %s at %s to %s at %s." % (here, here_url, to, to_url), "",
             output.table(plan, PLAN_COLUMNS, empty="The engine in use has no index of "
                                                    "this deployment.")]
    if args.dry_run:
        lines.extend(["", "Dry run: nothing was written. Run the command again without "
                          "--dry-run to copy."])
        ctx.emit(shown, "\n".join(lines))
        return 0
    if not ctx.json:
        ctx.write("\n".join(lines))
        ctx.stdout.flush()
    try:
        result = move.move_all(source, target, names, progress=_progress(ctx),
                               force=bool(args.force), sleep=ctx.deps.sleep)
    except move.MoveError as err:   # the new engine is the engine in use, at another address
        said = output.one_line(err)
        raise CliError("%s%s. Check --to-url." % (said[:1].upper(), said[1:]))
    reports = result["indexes"]
    _keep_origins(ctx, reports)
    shown["indexes"] = reports
    shown["ok"] = bool(result["ok"])
    lines = ["", output.table(reports, RESULT_COLUMNS, empty="Nothing to move.")]
    for report in reports:
        for text in report.get("differences") or []:
            lines.append("%s: %s" % (report["index"], output.one_line(text)))
        for text in report.get("notes") or []:
            lines.append("%s (note): %s" % (report["index"], output.one_line(text)))
    failed = [report["index"] for report in reports if not report.get("ok")]
    lines.append("")
    if failed:
        lines.append("%d of %d indexes did not verify: %s. Keep the settings as they are. "
                     "When every index has verified, the two settings to change are:"
                     % (len(failed), len(reports), ", ".join(failed)))
    else:
        lines.append("Every index verified. To use the new engine, change these two "
                     "settings and restart the server:")
    lines.extend(_switch_lines(to, to_url))
    lines.append("The engine in use (%s at %s) was not changed. To go back, set the two "
                 "settings to it again and restart the server." % (here, here_url))
    ctx.emit(shown, "\n".join(lines))
    if failed:
        raise CliError("%d of %d indexes did not verify: %s. The server still uses %s at "
                       "%s." % (len(failed), len(reports), ", ".join(failed), here, here_url))
    return 0


def _keep_origins(ctx: Context, reports: List[Dict[str, Any]]) -> None:
    """An index that verified is told which index it is a copy of, so that `trailgrep
    ingest` does not send it the files of that one again (`engine.move`). For an
    engine with no place for it (`origins_kept` is false in the report) it is written
    into the data directory, beside what that command remembers about its files,
    which is where it looks. A data directory that cannot be written makes it a note
    of the report."""
    todo = [report for report in reports
            if report.get("ok") and report.get("origins") and not report.get("origins_kept")
            and report.get("target_uid") is not None]
    if not todo:
        return
    import sqlite3
    from trailgrep.ingest.runner import note_origins
    from trailgrep.ingest.state import SqliteFileState
    try:
        os.makedirs(ctx.data_dir, exist_ok=True)
        state = SqliteFileState(os.path.join(ctx.data_dir, "ingest.db"))
        try:
            for report in todo:
                note_origins(state, report["target_uid"], report["origins"])
        finally:
            state.close()
    except (OSError, sqlite3.Error) as err:
        for report in todo:
            report.setdefault("notes", []).append(
                "the new engine has no place to keep which index this one is a copy of, "
                "and the data directory %s could not be written (%s): the first "
                "`trailgrep ingest` for the new engine reads every file again"
                % (ctx.data_dir, getattr(err, "strerror", None) or err))


# --------------------------------------------------------------------------- engine compact


def _shape(engine: Any, name: str) -> Dict[str, Any]:
    """The segments and bytes of an index, for an engine that says (`storage`)."""
    storage = getattr(engine, "storage", None)
    if not callable(storage):
        return {}
    found = storage(name)
    return {"segments": found.get("segments"), "bytes": found.get("total"),
            "events": found.get("events")}


def engine_verify(ctx: Context) -> int:
    _local(ctx, "`trailgrep engine verify`")
    engine = ctx.open_engine()
    verify = getattr(engine, "verify_index", None)
    if not callable(verify):
        raise UsageError("This engine does not provide segment verification.")
    rows = []
    names = _names(ctx)
    # With every index asked for: what is stored of an index that is not listed,
    # because its settings are gone. It is looked for before the indexes are read
    # and again after, so that an index that is being deleted meanwhile is not one.
    unlisted = getattr(engine, "unlisted_indexes", None) if names is None else None
    before = set(unlisted()) if callable(unlisted) else set()
    for name in names if names is not None else list(engine.list_indexes()):
        try:
            result = verify(name, deep=ctx.args.deep)
            rows.append(dict(result, index=name, ok=not result["unresolved"]))
            if result.get("undecided"):
                # Short, for the table. `engine repair` says in full what was found,
                # and changes nothing while it is like that.
                rows[-1]["diagnostic"] = ("Can be read in two ways. Run engine repair to "
                                          "see why.")
            elif result.get("deleted_events"):
                rows[-1]["diagnostic"] = ("Holds events that were deleted. Make the "
                                          "deletion again.")
        except (_package().EngineError, OSError, ValueError) as err:
            # Keep the operator's next step without leaking storage URLs,
            # credentials or the names of source objects in a provider error.
            if isinstance(err, PermissionError):
                reason = "Read access denied. Check the storage credentials."
            elif isinstance(err, FileNotFoundError):
                reason = "Missing index data. Check the snapshot and storage location."
            elif isinstance(err, OSError):
                reason = "Storage read failed. Check storage availability and retry."
            else:
                reason = "Index verification failed. Check the snapshot before repair."
            rows.append({"index": name, "ok": False, "error": type(err).__name__,
                         "diagnostic": reason})
    for name in sorted(before.intersection(unlisted())) if before else ():
        # Short, as the other diagnostics are: the table cuts a long one.
        rows.append({"index": name, "ok": False, "error": "SettingsMissing",
                     "diagnostic": "Segments are stored without settings. Restore "
                                   "index.json."})
    # A successful listing of an empty deployment is a valid empty inventory.
    ok = all(row["ok"] for row in rows)
    columns = [("index", "index"), ("events", "events"), ("segments", "segments"),
               ("chunks", "chunks"), ("unresolved", "unresolved"),
               ("status", lambda r: "ok" if r["ok"] else "FAILED"),
               ("diagnostic", lambda r: r.get("diagnostic") or
                ("Unresolved publication receipts" if r.get("unresolved") else ""))]
    ctx.emit({"ok": ok, "deep": ctx.args.deep, "indexes": rows},
             output.table(rows, columns) if rows else "No indexes to verify.")
    return 0 if ok else 1


def engine_compact(ctx: Context) -> int:
    _local(ctx, "`trailgrep engine compact`")
    package = _package()
    engine = ctx.open_engine()
    merge = getattr(engine, "compact", None)
    if not callable(merge):
        raise UsageError("`trailgrep engine compact` is for the built-in engine (chunk), "
                         "which keeps its own segments. The engine in use is %s, which "
                         "merges by itself." % ctx.engine)
    try:
        there = list(engine.list_indexes())
    except package.EngineError as err:
        raise CliError("The search engine (%s at %s) could not list its indexes: %s"
                       % (ctx.engine, ctx.engine_url, output.one_line(err)))
    names = _names(ctx)
    if names is None:
        names = there
    missing = [name for name in names if name not in there]
    if missing:
        raise UsageError("--index: no such index: %s." % ", ".join(missing))
    rows = []  # type: List[Dict[str, Any]]
    for name in names:
        row = {"index": name}  # type: Dict[str, Any]
        rows.append(row)
        try:
            before = _shape(engine, name)
            row["merges"] = int(merge(name))
            after = _shape(engine, name)
        except package.EngineError as err:
            row["error"] = output.one_line(err)
            continue
        row.update({"events_before": before.get("events"), "events": after.get("events"),
                    "segments_before": before.get("segments"),
                    "segments": after.get("segments"),
                    "bytes_before": before.get("bytes"), "bytes": after.get("bytes")})
    text = output.table(rows, COMPACT_COLUMNS) if rows else "No index to merge."
    ctx.emit({"provider": ctx.engine, "url": ctx.engine_url, "indexes": rows}, text)
    failed = [row["index"] for row in rows if row.get("error")]
    if failed:
        raise CliError("Could not merge: %s. What was merged before stays; run the "
                       "command again." % ", ".join(failed))
    return 0


# --------------------------------------------------------------------------- engine repair


def engine_repair(ctx: Context) -> int:
    _local(ctx, "`trailgrep engine repair`")
    package = _package()
    engine = ctx.open_engine()
    repair = getattr(engine, "repair", None)
    if not callable(repair):
        raise UsageError("`trailgrep engine repair` is for the built-in engine (chunk), "
                         "which keeps its own segments. The engine in use is %s."
                         % ctx.engine)
    names = _names(ctx) or []
    try:
        there = list(engine.list_indexes())
    except package.EngineError as err:
        raise CliError("The search engine (%s at %s) could not list its indexes: %s"
                       % (ctx.engine, ctx.engine_url, output.one_line(err)))
    missing = [name for name in names if name not in there]
    if missing:
        raise UsageError("--index: no such index: %s." % ", ".join(missing))
    rows = []  # type: List[Dict[str, Any]]
    for name in names:
        row = {"index": name}  # type: Dict[str, Any]
        rows.append(row)
        try:
            options = {}  # type: Dict[str, Any]
            if getattr(ctx.args, "without_record", False):
                options["without_record"] = True
            if getattr(ctx.args, "unacknowledged", None):
                options["unacknowledged"] = ctx.args.unacknowledged
            done = repair(name, **options)
            row["lost_segments"] = [str(lost) for lost in done["lost_segments"]]
            row["record_rewritten"] = bool(done.get("record_rewritten"))
            row["unacknowledged"] = list(done.get("unacknowledged") or [])
            row["unacknowledged_action"] = done.get("unacknowledged_action")
            if done.get("excluded_events"):
                row["excluded_events"] = int(done["excluded_events"])
            if done.get("assumed"):
                row["assumed"] = list(done["assumed"])
            if done.get("deleted_events"):
                row["deleted_events"] = list(done["deleted_events"])
        except package.EngineError as err:
            row["error"] = output.one_line(err)
    lines = [output.table(rows, REPAIR_COLUMNS)]
    for row in rows:
        for lost in row.get("lost_segments") or []:
            lines.append("%s: gave up the segment %s" % (row["index"], lost))
        bare = row.get("unacknowledged") or []
        if bare:
            what = "%s segment%s of new events (%s events)" % (
                _number(len(bare)), "" if len(bare) == 1 else "s",
                _number(sum(int(item.get("events") or 0) for item in bare)))
            action = row.get("unacknowledged_action")
            if action == "adopt" and row.get("excluded_events"):
                lines.append("%s: checked %s. Excluded %s deleted or expired events." %
                             (row["index"], what, _number(row["excluded_events"])))
            elif action == "adopt":
                lines.append("%s: took in %s that had no receipt" % (row["index"], what))
            elif action == "drop":
                lines.append("%s: removed %s that had no receipt" % (row["index"], what))
            else:
                lines.append("%s: %s stored without a receipt, and not part of the index. "
                             "Take them in with --unacknowledged adopt, or remove them "
                             "with --unacknowledged drop" % (row["index"], what))
        taken = row.get("assumed") or []
        if taken:
            lines.append("%s: kept in the index %s segment%s of new events (%s events) "
                         "that have no receipt. The lost record may have named them. If "
                         "it did not, their writer was not told that they are stored, "
                         "and events that were sent again are there twice"
                         % (row["index"], _number(len(taken)), "" if len(taken) == 1 else "s",
                            _number(sum(int(item.get("events") or 0) for item in taken))))
        again = row.get("deleted_events") or []
        if again:
            held = len(set(item["segment"] for item in again))
            lines.append("%s: %s segment%s of the index hold%s %s events that match a "
                         "deletion made after the segment was written (%s). A deletion "
                         "takes such events out of every segment it finds, so a copy "
                         "stored them again or their writer published them late. Make "
                         "the deletion again to remove them"
                         % (row["index"], _number(held), "" if held == 1 else "s",
                            "s" if held == 1 else "",
                            _number(sum(int(item.get("events") or 0) for item in again)),
                            "; ".join(sorted(set(str(item.get("query")) for item in again)))))
        if row.get("error"):
            # In full: the table cuts it short, and it says how to go on.
            lines.append("%s: %s" % (row["index"], row["error"]))
    ctx.emit({"provider": ctx.engine, "url": ctx.engine_url, "indexes": rows},
             "\n".join(lines))
    failed = [row["index"] for row in rows if row.get("error")]
    if failed:
        raise CliError("Could not repair: %s. Nothing was changed in it." % ", ".join(failed))
    return 0
