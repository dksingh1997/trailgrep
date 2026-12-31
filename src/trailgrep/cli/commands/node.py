"""`node search`, `node ingest` and `node status`: the parts of a deployment that run
on more than one machine.

A search node reads chunks of the chunk engine for the searches a server plans
(`trailgrep.cluster.searchnode`). An ingest node is one of any number of processes
that ingest the objects of one source into one index
(`trailgrep.cluster.ingestnode`). Neither needs the data directory of the server:
what they share with it is the place the index is kept in, and the cluster key.
"""

import hashlib
import os
import re
from typing import Any, Dict, List, Tuple
from urllib.parse import quote

from .. import output
from ..context import Context, _default_engine, engine_index_prefix
from ..errors import CliError, UsageError
from ..parser import group, leaf

_URL = re.compile(r"^[A-Za-z][A-Za-z0-9+.-]*://")
DEFAULT_LISTEN = "127.0.0.1:8291"
#: What sets the worker processes of a node when `--workers` is not given.
SEARCH_WORKERS_VARIABLE = "TRAILGREP_CHUNK_SCAN_WORKERS"
INGEST_WORKERS_VARIABLE = "TRAILGREP_INGEST_WORKERS"
INGEST_ALL_FILES_VARIABLE = "TRAILGREP_INGEST_ALL_FILES"
MAX_WORKERS = 64
# Named here and not read from the engine package: the commands are registered before the
# settings of the engine are looked at, and a wrong one must not stop `trailgrep --help`.
PROFILES = ("full", "lean", "compact", "slim")


def register(commands: Any, common: Any) -> None:
    from trailgrep.cluster.ingestnode import DEFAULT_BATCH_BYTES, DEFAULT_BATCH_EVENTS
    from trailgrep.objstore.lease import LEASE_SECONDS

    node = group(commands, common, "node",
                 "Run a search node or an ingest node of a deployment on several machines")
    search = leaf(node, common, "search", node_search,
                  "Read chunks of the chunk engine for the searches a server plans",
                  epilog="The node reads the place --engine-url (TRAILGREP_ENGINE_URL) "
                         "names: the bucket or the folder the server has. Requests have "
                         "to be signed with TRAILGREP_CLUSTER_KEY, the same value on the "
                         "server and on every node. Enable node TLS for encryption and "
                         "restrict access to planners. Name the nodes to the server "
                         "in TRAILGREP_CHUNK_SEARCH_NODES. Ctrl-C or SIGTERM stops it.")
    search.add_argument("--listen", default=DEFAULT_LISTEN, metavar="HOST:PORT",
                        help="where to listen (default %s; 0.0.0.0:8291 to be reached "
                             "from other machines)" % DEFAULT_LISTEN)
    search.add_argument("--workers", type=int, default=None, metavar="N",
                        help="worker processes that read chunks (default: %s, else one "
                             "for each processor of the machine)" % SEARCH_WORKERS_VARIABLE)

    ingest = leaf(node, common, "ingest", node_ingest,
                  "Ingest the objects of a source together with every other node "
                  "started with the same command",
                  epilog="Every node of a job is started with the same path, source "
                         "type, index and --partitions; they find each other through "
                         "small objects kept next to the index (or in --state), and "
                         "need no address of one another. A node can be added or "
                         "stopped at any time. An object is ingested once; when a node "
                         "is killed, the events of its last request can be ingested "
                         "twice. Exit status 1 when the node gave up or a file could "
                         "not be read.")
    _job_arguments(ingest)
    ingest.add_argument("--profile", choices=PROFILES, default="lean",
                        help="the profile of an index this command creates (default lean)")
    ingest.add_argument("--workers", type=int, default=None, metavar="N",
                        help="processes of this node that ingest (default: %s, else one "
                             "for each processor of the machine)" % INGEST_WORKERS_VARIABLE)
    ingest.add_argument("--batch-events", type=int, default=DEFAULT_BATCH_EVENTS, metavar="N",
                        help="events in one request to the engine (default %d)"
                             % DEFAULT_BATCH_EVENTS)
    ingest.add_argument("--batch-bytes", type=int, default=DEFAULT_BATCH_BYTES, metavar="N",
                        help="input bytes per worker batch before flushing, subject to the "
                             "node's input allowance (default %d)" % DEFAULT_BATCH_BYTES)
    ingest.add_argument("--lease-seconds", type=float, default=LEASE_SECONDS,
                        metavar="SECONDS",
                        help="how long after a node died its work is taken over "
                             "(default %d)" % LEASE_SECONDS)
    ingest.add_argument("--watch", action="store_true",
                        help="keep running and ingest new files as they arrive")
    ingest.add_argument("--interval", type=float, default=30.0, metavar="SECONDS",
                        help="with --watch, how often to look for new files (default 30)")
    ingest.add_argument("--forget", action="store_true",
                        help="ingest nothing: forget what the job has written down as "
                             "done, so that the nodes started next read every file "
                             "again. For an index that was deleted. Stop every node of "
                             "the job first")

    status = leaf(node, common, "status", node_status,
                  "Show how far the ingest job of a source has got and who works on it",
                  epilog="Give the path, the source type and the index the nodes were "
                         "started with. Nothing is written.")
    _job_arguments(status)


def _job_arguments(parser: Any) -> None:
    from trailgrep.cluster.ingestnode import DEFAULT_PARTITIONS

    parser.add_argument("path", help="a folder every node sees, or a URL: s3://bucket/prefix, "
                                     "gs://bucket/prefix, az://container/prefix, "
                                     "file:///folder")
    parser.add_argument("--source", required=True, metavar="TYPE",
                        help="the source type of the files, for example aws:cloudtrail")
    parser.add_argument("--index", required=True, metavar="NAME",
                        help="the index to write to; it is created when missing")
    parser.add_argument("--job", metavar="NAME",
                        help="the name of the job (default: made from the index, the "
                             "path and the source type)")
    parser.add_argument("--partitions", type=int, default=DEFAULT_PARTITIONS, metavar="N",
                        help="parts the files are spread over; one node works on a part "
                             "at a time (default %d)" % DEFAULT_PARTITIONS)
    parser.add_argument("--state", metavar="URL",
                        help="where the job is kept: a bucket or a folder every node "
                             "sees (default: next to the index of the chunk engine)")
    parser.add_argument("--all-files", action="store_true", default=None,
                        help="ingest every file under the path, also files whose names do "
                             "not look like this source type (default: what %s says, "
                             "else no)" % INGEST_ALL_FILES_VARIABLE)


# --------------------------------------------------------------------------- shared


def _local(ctx: Context, what: str) -> None:
    if ctx.remote:
        raise UsageError("%s works on the search engine itself, not through a server. Run "
                         "it without --api-url (and unset TRAILGREP_API_URL)." % what)


def _listen(text: str) -> Tuple[str, int]:
    host, _, port = str(text).strip().rpartition(":")
    if not host or not port.isdigit() or int(port) > 65535:
        raise UsageError("--listen: give a host and a port, for example 0.0.0.0:8291.")
    return host.strip("[]"), int(port)


def default_workers() -> int:
    """The worker processes of a node that was not told a number: one for each
    processor of the machine. More gained nothing when it was measured."""
    return max(1, min(os.cpu_count() or 1, MAX_WORKERS))


_YES = ("1", "true", "yes", "on")
_NO = ("", "0", "false", "no", "off")


def _all_files(ctx: Context, given: Any) -> bool:
    """Whether files are taken whatever their names: `--all-files`, else what
    TRAILGREP_INGEST_ALL_FILES says."""
    if given:
        return True
    text = (ctx.env.get(INGEST_ALL_FILES_VARIABLE) or "").strip().lower()
    if text in _YES:
        return True
    if text not in _NO:
        raise UsageError("%s must be 1 or 0, and is %r." % (INGEST_ALL_FILES_VARIABLE, text))
    return False


def _workers(ctx: Context, given: Any, variable: str, least: int) -> int:
    """The worker processes of a node: `--workers`, else what `variable` says, else
    `default_workers()`."""
    if given is not None:
        if not least <= given <= MAX_WORKERS:
            raise UsageError("--workers must be between %d and %d." % (least, MAX_WORKERS))
        return int(given)
    text = (ctx.env.get(variable) or "").strip()
    if not text:
        return default_workers()
    if not text.isdigit():
        raise UsageError("%s must be a number between %d and %d, and is %r."
                         % (variable, least, MAX_WORKERS, text))
    return max(least, min(int(text), MAX_WORKERS))


def _address(engine: Any) -> str:
    bucket = getattr(engine, "bucket", None)
    return str(bucket.address_root if bucket is not None else getattr(engine, "root", "?"))


# --------------------------------------------------------------------------- node search


def node_search(ctx: Context) -> None:
    _local(ctx, "`trailgrep node search`")
    engine_index_prefix()
    from trailgrep.cluster import searchnode, signing
    from trailgrep.engine import EngineError, open_engine

    host, port = _listen(ctx.args.listen)
    workers = _workers(ctx, ctx.args.workers, SEARCH_WORKERS_VARIABLE, 0)
    try:
        key = signing.cluster_key(ctx.env)
    except ValueError as err:
        raise UsageError(str(err))
    if key is None:
        raise UsageError("A search node answers only requests signed with the cluster "
                         "key. Set %s to the value the server has (16 characters or "
                         "more)." % signing.KEY_VARIABLE)
    if ctx.deps.engine_factory is not _default_engine:
        engine = ctx.deps.engine_factory(ctx.engine_url)
    else:
        if ctx.engine != "chunk":
            raise UsageError("A search node reads the indexes of the chunk engine, and "
                             "this command line names %s. Pass --engine chunk (or set "
                             "TRAILGREP_ENGINE=chunk) and the engine address the server "
                             "has." % ctx.engine)
        try:
            # A node reads itself: it does not ask other nodes.
            engine = open_engine(ctx.engine, ctx.engine_url, search_nodes=())
        except (ValueError, EngineError) as err:
            raise UsageError("--engine-url: %s" % output.one_line(err))
    try:
        node = searchnode.SearchNode(engine, key, workers=workers)
    except ValueError as err:
        close = getattr(engine, "close", None)
        if close is not None:
            close()
        raise UsageError(str(err))

    def ready(server: Any) -> None:
        where = "%s://%s:%d" % (server.scheme, host, server.server_address[1])
        said = {"listening": where, "workers": max(1, node.workers), "reads": _address(engine)}
        ctx.emit(said, "Search node on %s: %d worker process%s, reading %s. Ctrl-C stops it."
                 % (where, said["workers"], "" if said["workers"] == 1 else "es",
                    said["reads"]))
        try:
            ctx.stdout.flush()
        except Exception:  # noqa: BLE001 - a closed terminal does not stop the node
            pass

    try:
        searchnode.serve(node, host, port, ready)
    except ValueError as err:
        raise UsageError(output.one_line(err))
    except OSError as err:
        raise CliError("The search node cannot listen on %s:%d: %s."
                       % (host, port, err.strerror or err))


# --------------------------------------------------------------------------- node ingest


def _job_name(index: str, identity: str) -> str:
    """A job name from the index and what tells the job apart."""
    base = re.sub(r"[^a-z0-9._-]+", "-", index.lower()).strip("-._") or "index"
    return "%s-%s" % (base[:40], identity[:8])


def _settings(ctx: Context) -> Any:
    """The `NodeSettings` of the job this command line names."""
    from trailgrep.cluster.ingestnode import JOB_NAME, NodeSettings, public_address
    from trailgrep.sources import get_source

    args = ctx.args
    if get_source(args.source) is None:
        raise UsageError("--source: no such source type %s. Run `trailgrep sources list` to "
                         "see them all." % args.source)
    path = str(args.path)
    if _URL.match(path):
        source, where = path, public_address(path)
    else:
        full = os.path.abspath(os.path.expanduser(path))
        if not os.path.isdir(full):
            raise UsageError("No such folder: %s. Give a folder every node sees, or a URL "
                             "such as s3://bucket/prefix." % path)
        source, where = "file://" + quote(full), full
    identity = hashlib.sha1(("%s\n%s\n%s" % (where, args.index, args.source))
                            .encode("utf-8")).hexdigest()
    job = args.job or _job_name(args.index, identity)
    if not JOB_NAME.match(job):
        raise UsageError("--job: a name is made of a-z, 0-9, dots, dashes and underscores, "
                         "starts with a letter or a digit and has at most 63 characters.")
    if not 1 <= args.partitions <= 4096:
        raise UsageError("--partitions must be between 1 and 4096.")
    if args.state and not _URL.match(args.state):
        folder = os.path.abspath(os.path.expanduser(args.state))
        state = "file://" + quote(folder)
    else:
        state = args.state
    rule = {"id": "node-" + identity[:16], "name": "trailgrep node ingest %s" % where,
            "index": args.index, "source_type": args.source, "prefix": "",
            "key_regex": ".*" if _all_files(ctx, args.all_files) else None,
            "trusted": False}
    settings = NodeSettings(source=source, rule=rule, job=job, engine=ctx.engine,
                            engine_url=ctx.engine_url, state=state,
                            partitions=int(args.partitions))
    for name in ("profile", "workers", "batch_events", "batch_bytes", "lease_seconds", "interval"):
        if hasattr(args, name):
            setattr(settings, name, getattr(args, name))
    settings.once = not getattr(args, "watch", False)
    try:
        settings.check()
    except ValueError as err:
        raise UsageError(output.one_line(err))
    return settings


def _stores(ctx: Context) -> Dict[str, Any]:
    """Stand-ins of a test for the engine (`Deps.engine_factory`)."""
    if ctx.deps.engine_factory is not _default_engine:
        return {"engine": ctx.deps.engine_factory(ctx.engine_url)}
    ctx._check_engine()
    return {}


def node_ingest(ctx: Context) -> None:
    _local(ctx, "`trailgrep node ingest`")
    engine_index_prefix()
    from trailgrep.cluster import ingestnode
    from trailgrep.server.httpd import stop_on_terminate

    args = ctx.args
    args.workers = _workers(ctx, args.workers, INGEST_WORKERS_VARIABLE, 1)
    if args.interval <= 0:
        raise UsageError("--interval must be more than zero.")
    if args.batch_events < 1:
        raise UsageError("--batch-events must be 1 or more.")
    if args.batch_bytes < 1:
        raise UsageError("--batch-bytes must be 1 or more.")
    if args.lease_seconds < 3:
        raise UsageError("--lease-seconds must be 3 or more.")
    settings = _settings(ctx)
    stand_ins = _stores(ctx)
    if getattr(args, "forget", False):
        _forget(ctx, settings, stand_ins)
        return
    with stop_on_terminate():
        try:
            report = ingestnode.run_node(settings, notice=ctx.note, **stand_ins)
        except ValueError as err:
            raise UsageError(output.one_line(err)) from err
        except OSError as err:
            raise CliError("Cannot start ingest node: %s" % output.one_line(err)) from err
        except KeyboardInterrupt:
            raise CliError("Stopped before the node could say what it did. Run the command "
                           "again to go on.")
    summary = dict(report, job=settings.job, index=settings.rule["index"],
                   path=ingestnode.public_address(settings.source))
    ctx.emit(summary, _ingest_text(summary))
    if not report.get("ok"):
        errors = report.get("errors") or ["a worker process ended without a report"]
        stale = [text for text in errors if text.startswith("StaleJob: ")]
        if stale:
            # Starting the node again finds the same: the message says what to do.
            raise CliError("The node stopped: %s."
                           % output.one_line(stale[0][len("StaleJob: "):]))
        raise CliError("The node stopped with a failure: %s. What was ingested is written "
                       "down; start the node again to go on." % output.one_line(errors[0]))
    if report.get("failed"):
        raise CliError("%d file%s could not be read to the end; --debug shows why."
                       % (report["failed"], "" if report["failed"] == 1 else "s"))


def _forget(ctx: Context, settings: Any, stand_ins: Dict[str, Any]) -> None:
    """`node ingest --forget`: remove what the job wrote down and ingest nothing."""
    from trailgrep.cluster import ingestnode
    from trailgrep.engine import EngineError
    from trailgrep.objstore import ObjectStoreError

    try:
        found = ingestnode.forget_job(settings, **stand_ins)
    except (ValueError, EngineError, ObjectStoreError, OSError) as err:
        raise CliError("The job %s was not forgotten: %s." % (
            settings.job, output.one_line(ingestnode.diagnostic(settings, err))))
    summary = dict(found, index=settings.rule["index"],
                   path=ingestnode.public_address(settings.source))
    ctx.emit(summary, "Forgot what the job %s had written down (%d part%s). Nothing was "
                      "ingested and the index %s was not touched. Start the nodes again "
                      "to ingest every file under %s."
             % (settings.job, found["states"], "" if found["states"] == 1 else "s",
                summary["index"], summary["path"]))


def _ingest_text(summary: Dict[str, Any]) -> str:
    files = summary.get("objects", 0)
    lines = []  # type: List[str]
    if files:
        lines.append("Ingested %d file%s, %d events (%s) into %s in %.1f s with %d process%s."
                     % (files, "" if files == 1 else "s", summary.get("events", 0),
                        output.human_bytes(summary.get("raw_bytes", 0)), summary["index"],
                        summary.get("seconds", 0), summary.get("workers", 1),
                        "" if summary.get("workers", 1) == 1 else "es"))
    elif summary.get("files_seen") and not summary.get("files_matching"):
        lines.append("Nothing was ingested: none of the %d file%s under %s has a name "
                     "this source type expects. Pass --all-files to ingest them anyway."
                     % (summary["files_seen"], "" if summary["files_seen"] == 1 else "s",
                        summary["path"]))
    else:
        lines.append("Nothing was ingested by this node: no file of the job %s was left "
                     "for it." % summary["job"])
    left = summary.get("files_seen", 0) - summary.get("files_matching", 0)
    if left > 0 and summary.get("files_matching"):
        lines.append("%d file%s under %s %s left alone: the name%s not what this source "
                     "type expects. --all-files ingests them too."
                     % (left, "" if left == 1 else "s", summary["path"],
                        "was" if left == 1 else "were", " is" if left == 1 else "s are"))
    for name, label in (("bad_records", "records could not be parsed and were skipped"),
                        ("rejected", "events were refused by the search engine")):
        if summary.get(name):
            lines.append("%d %s." % (summary[name], label))
    again = summary.get("restarted", 0)
    if again:
        lines.append("A worker process of this node ended on its own %s and was started "
                     "again; what it held was ingested by another."
                     % ("once" if again == 1 else "%d times" % (again,),))
    lines.append("Job %s. `trailgrep node status` shows where it stands." % summary["job"])
    return "\n".join(lines)


# --------------------------------------------------------------------------- node status


def node_status(ctx: Context) -> None:
    _local(ctx, "`trailgrep node status`")
    engine_index_prefix()
    from trailgrep.cluster import ingestnode
    from trailgrep.engine import EngineError
    from trailgrep.objstore import ObjectStoreError

    settings = _settings(ctx)
    try:
        status = ingestnode.job_status(settings, **_stores(ctx))
    except (ValueError, EngineError, ObjectStoreError, OSError) as err:
        raise CliError("The job %s cannot be read: %s" % (
            settings.job, output.one_line(ingestnode.diagnostic(settings, err))))
    holders = ", ".join("%s (%d part%s)" % (item["owner"], item["parts"],
                                              "" if item["parts"] == 1 else "s")
                        for item in status["holders"]) or "nobody"
    ctx.emit_record(status, [
        ("job", status["job"]), ("files", status["objects"]), ("done", status["done"]),
        ("in work", status["partial"]), ("failed", status["failed"]),
        # Of the failed ones, those that are read again: they are among `left` too.
        ("to retry", status["retrying"]),
        ("left", status["left"]), ("events", status["events"]),
        ("read", output.human_bytes(status["raw_bytes"])),
        ("parts", status["partitions"]), ("parts held", status["held"]),
        ("held by", holders)])
