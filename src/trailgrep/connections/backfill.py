"""Backfills: read what was already in the bucket before the connection existed.

A backfill belongs to an index rule. It reads every object under the rule's prefix that
matches the rule and has not been read yet, through the same pipeline and the same
record of finished files as live ingest, so starting one twice, or while live ingest
runs, never indexes an object twice.

    estimate   how many objects, how many GB and about how long, before anything is read
    start      save a backfill as `pending`; the service's next tick runs it
    run        the worker: `scanning` (count the work), `running`, then `done`,
               `cancelled` or `failed`
    cancel     stop after the object being read

The estimate measures instead of guessing where it can: it reads up to three recent
objects through the real pipeline and uses their ratio of event bytes to stored bytes
and their parse speed. What it assumes is listed in `assumptions`.
"""

from __future__ import annotations

import os
import re
import threading
import time
from collections import OrderedDict
from concurrent.futures import BrokenExecutor
from decimal import ROUND_HALF_UP, Decimal
from typing import Any, Dict, List, Mapping, Optional, Tuple

from trailgrep.core import TimeError, parse_rfc3339
from trailgrep.ingest import DONE, FAILED, PARTIAL, IngestRunner, RunAborted, process_object
from trailgrep.ingest.formats import open_decompressed
from trailgrep.ingest.pipeline import ObjectStats
from trailgrep.ingest.runner import MAX_ATTEMPTS

from . import landed, parallel, pieces
from . import rejects as rejected
from .checks import scrub
from .drafts import ACCOUNT_SECRETS
from .errors import bad, conflict, not_found
from .health import human_duration
from .ingestrules import build_rule, compile_checked
from . import metering
from .metering import Batch, rfc3339, source_bytes
from .runtime import BUSY, ClaimedState, event_hook, explain

ESTIMATE_OBJECTS = 200000              # objects counted before the estimate says "at least"
SAMPLE_OBJECTS = 3
SAMPLE_HEAD_BYTES = 8 * 1024 * 1024    # stored bytes read from the head of a sampled object
SAMPLE_FIRST_BYTES = 128 * 1024        # the first, shortest head
SAMPLE_SECONDS = 0.5                   # and the time spent parsing each one, about
TIMED_SAMPLE_BYTES = 256 * 1024        # event bytes below which a sample says nothing on speed
DEFAULT_RATIO = 8.0                    # event bytes per stored byte of a compressed object
GZIP_SIZE_LIMIT = 4 * 1024 ** 3        # the size field of a gzip trailer is 32 bits
TRAILER_FLOOR = 0.5                    # a trailer under this share of the sampled expansion
#                                        is a last member or a wrapped size: not the file's
#: Key endings that say an object is compressed. Anything else is planned at one byte of
#: events per stored byte until a sample says otherwise.
COMPRESSED_ENDINGS = (".gz", ".gzip", ".zst", ".zstd", ".bz2", ".snappy", ".parquet", ".xz",
                      ".lz4", ".zip", ".br")
DEFAULT_BYTES_PER_SECOND = 10 * 1000 * 1000
ACTIVE = ("pending", "scanning", "running")
COMMIT_TIMEOUT_SECONDS = 10.0          # what new indexes are created with
COMMIT_MARGIN_SECONDS = 1.0
HELD_MAX_BYTES = 1024 * 1024           # the object sent last, with commit=wait_for, is small
RELAY_SECONDS = 3600.0                 # the stream matcher's late window (detect.stream)
PROCESS_EFFICIENCY = 0.75              # what each extra worker process adds, measured low
_LAST = re.compile(r"^(\d+)([mhd])$")
ALERTS = "not evaluated"
CHECK_PAST_DATA = ("To check this past data against the rules, run a backtest over the "
                   "backfilled range: POST /v1/rules/backtest checks every rule at once, "
                   "and POST /v1/rules/{id}/backtest checks one rule. Both take the body "
                   "below.")
ALERTS_REASON = ("Detection rules are matched against events as they arrive, and an event "
                 "more than an hour older than the newest one seen is not matched, so "
                 "backfilled history raises no alerts.")


def resolve(svc: Any, rule: Any) -> Tuple[Any, Any, Dict[str, Any]]:
    """`(compiled rule, object store, storage account with secrets)` of an index rule."""
    plan = compile_checked(build_rule(rule.id, rule.body))
    account_id = rule.body.get("storage_account_id")
    if account_id:
        account = svc.store.reveal("storage_accounts", account_id).body
        return plan, svc.clients.object_store(account), account
    return plan, svc.clients.system_store(), {}


def with_last(svc: Any, options: Optional[Mapping[str, Any]]) -> Dict[str, Any]:
    """`{"last": "24h"}` as `since`: that long before now. `since` wins when both are
    given. Now is the wall clock, like the modification times it is compared with."""
    out = dict(options or {})
    last = out.get("last")
    if last is not None and out.get("since") is None:
        found = _LAST.match(last) if isinstance(last, str) else None
        if not found or int(found.group(1)) < 1:
            raise bad("`last` must be a number and a unit: m, h or d, for example 24h. "
                      "Objects last modified within that time before now are read.",
                      field="last")
        seconds = int(found.group(1)) * {"m": 60, "h": 3600, "d": 86400}[found.group(2)]
        out["since"] = rfc3339(time.time() - seconds)
    return out


def _window(options: Mapping[str, Any]) -> Tuple[Optional[float], Optional[float]]:
    edges: List[Optional[float]] = []
    for name in ("since", "until"):
        value = options.get(name)
        if value is None:
            edges.append(None)
            continue
        try:
            edges.append(parse_rfc3339(value).timestamp())
        except (TimeError, TypeError, ValueError):
            raise bad("`%s` must be a time such as 2026-12-01T00:00:00Z. Only objects last "
                      "modified %s it are read." % (name, "after" if name == "since"
                                                    else "before"), field=name)
    return edges[0], edges[1]


def _wanted(plan: Any, info: Any, since: Optional[float], until: Optional[float]) -> bool:
    if not plan.matches(info.key):
        return False
    when = info.last_modified.timestamp()
    return (since is None or when >= since) and (until is None or when < until)


def _read_and_empty(seen: Any) -> bool:
    """A file that was read and gave no event. A backfill reads it again: nothing of it
    is in the index, so nothing is doubled, and it is what a file looks like that was
    read with the wrong format or pattern before the connection was corrected."""
    return seen is not None and seen.status == DONE and not int(getattr(seen, "events", 0) or 0)


def _needs_work(svc: Any, plan: Any, info: Any, max_attempts: int) -> bool:
    seen = svc.file_state.get(plan.rule.id, info.key, info.etag)
    if _read_and_empty(seen) or pieces.unfinished(seen):
        return True
    return seen is None or not (seen.status == DONE or (
        seen.status == FAILED and seen.attempts >= max_attempts))


def estimate(svc: Any, rule: Any, options: Optional[Mapping[str, Any]] = None
             ) -> Dict[str, Any]:
    """What a backfill of this index rule would read. Reads at most three objects."""
    plan, store, account = resolve(svc, rule)
    return _estimate(svc, plan, store, account, rule.id, rule.body.get("index"),
                     rule.body.get("source_type") or "", options)


def _profile(svc: Any, index: Optional[str], wanted: Optional[str] = None) -> str:
    """The profile the events will be billed at: the index's own when it exists, else
    the one asked for, else the profile new indexes get."""
    from trailgrep.queryapi.indexes import NEW_INDEX_PROFILE
    engine = svc.app.engine
    try:
        if index and index in engine.list_indexes():
            return str(engine.index_caps(index).profile or wanted or NEW_INDEX_PROFILE)
    except Exception:  # noqa: BLE001 - an estimate must not fail on a status question
        pass
    return wanted or NEW_INDEX_PROFILE


def list_price(size: int, profile: str) -> Dict[str, Any]:
    """What ingesting `size` bytes adds to the bill at the list price of the hosted
    service: the GB at the rate per GB. The base fee of the month is not part of it,
    because a backfill does not change it. A self-hosted deployment pays only its own
    cloud bill."""
    from trailgrep.sysindex.usage import BYTES_PER_GB, LIST_PRICE_TABLE
    rates = LIST_PRICE_TABLE["rates"]
    rate = Decimal(str(rates.get(profile) or rates["lean"]))
    amount = (Decimal(int(size)) * rate / Decimal(int(BYTES_PER_GB))).quantize(
        Decimal("0.01"), rounding=ROUND_HALF_UP)
    return {"currency": LIST_PRICE_TABLE["currency"], "amount": str(amount),
            "rate_per_gb": str(rate), "profile": profile, "basis": "list price",
            "note": "The list price of the hosted service per GB ingested, with the index "
                    "in your own bucket. It is the same for every index profile. The "
                    "base fee of the month is not part of this amount. A self-hosted "
                    "deployment pays only its own cloud bill."}


def estimate_draft(svc: Any, draft: Any, options: Optional[Mapping[str, Any]] = None
                   ) -> Dict[str, Any]:
    """The same estimate for a connection that is not saved yet, so the page can show
    GB and time before the person decides to backfill."""
    if draft.method != "s3":
        raise bad("Only an S3 connection can backfill: it reads the files already in the "
                  "bucket. A %s connection starts from now." % (draft.method,),
                  field="method")
    plan = compile_checked(build_rule("draft", draft.rule_body("draft")))
    account = draft.account or {}
    try:
        store = svc.clients.object_store(account)
    except Exception as err:  # noqa: BLE001 - said in words
        why = explain(err, "s3", draft.source_type, account, plan.rule.prefix)
        raise bad("The estimate could not open the bucket. %s %s"
                  % (why["message"], why["fix"] or ""))
    return _estimate(svc, plan, store, account, None, draft.index, draft.source_type, options,
                     draft.profile)


class _Head(object):
    """The first `limit` bytes of a stored object, counted as they are read. After the
    limit it reads as the end of the object."""

    def __init__(self, raw: Any, limit: int, counter: List[int]):
        self._raw = raw
        self._left = limit
        self._counter = counter

    def read(self, size: int = -1) -> bytes:
        if self._left <= 0:
            return b""
        wanted = self._left if size is None or size < 0 else min(size, self._left)
        data = self._raw.read(wanted)
        self._left -= len(data)
        self._counter[0] += len(data)
        return data

    def close(self) -> None:
        closer = getattr(self._raw, "close", None)
        if closer is not None:
            closer()

    def __enter__(self) -> "_Head":
        return self

    def __exit__(self, *error: Any) -> None:
        self.close()


class _HeadStore(object):
    """An object store whose objects end after `limit` stored bytes."""

    def __init__(self, store: Any, limit: int):
        self._store = store
        self._limit = limit
        self.consumed = [0]

    def __getattr__(self, name: str) -> Any:
        return getattr(self._store, name)

    def open(self, key: str) -> Any:
        return _Head(self._store.open(key), self._limit, self.consumed)


def looks_compressed(key: str) -> bool:
    return key.lower().endswith(COMPRESSED_ENDINGS)


def _read_head(store: Any, info: Any, plan: Any, limit: int,
               give_up: float) -> Optional[Dict[str, Any]]:
    """Parse the first `limit` stored bytes of an object to their end. None when no
    event came out."""
    head = _HeadStore(store, limit)
    started = time.perf_counter()
    size = count = 0
    cut = False
    stats = ObjectStats()
    events = process_object(head, info, plan, stats=stats)
    try:
        for event in events:
            size += source_bytes(event)
            count += 1
            if not count & 255 and time.perf_counter() - started >= give_up:
                cut = True   # far slower than planned: stop, and count what was read
                break
    except Exception:  # noqa: BLE001 - a head that ends mid-record; what came out counts
        pass
    finally:
        events.close()
    took = time.perf_counter() - started
    if not count:
        return {"events": 0, "seconds": took}
    whole = not cut and limit >= info.size
    return {"events": count, "bytes": size, "seconds": took, "whole": whole,
            "raw": int(stats.raw_bytes or 0),
            "stored": info.size if whole else max(1, head.consumed[0])}


def _expansion(store: Any, info: Any, plan: Any, limit: int,
               seconds: float) -> Optional[float]:
    """Decompressed bytes per stored byte over a longer head than can be parsed in the
    time: decompressing alone is fast, and the start of a compressed file expands less
    than the rest of it. None when the object is not compressed or cannot be read."""
    counter = [0]
    started = time.perf_counter()
    out = 0
    raw = None
    try:
        raw = _Head(store.open(info.key), limit, counter)
        stream = open_decompressed(raw, plan.compression)
        while time.perf_counter() - started < seconds:
            data = stream.read(1 << 20)
            if not data:
                break
            out += len(data)
    except Exception:  # noqa: BLE001 - the head ends mid-stream; what came out counts
        pass
    finally:
        if raw is not None:
            raw.close()
    if not counter[0] or out <= counter[0]:
        return None
    return out / float(counter[0])


def sample_object(store: Any, info: Any, plan: Any, head_bytes: int = SAMPLE_HEAD_BYTES,
                  seconds: float = SAMPLE_SECONDS) -> Optional[Dict[str, Any]]:
    """Read the head of one object through the real pipeline, within about `seconds`
    and `head_bytes` stored bytes, and say what it held.

    The head starts small and is read again four times as long while the time allows,
    each time to its end, so the events are counted against exactly the stored bytes
    they came from (a reader's look-ahead would otherwise be counted too).

    Returns `{"events", "bytes", "stored", "seconds", "whole"}`: the events and event
    bytes that came out, the stored bytes they came from, the time the last pass took
    and whether it was the whole object. None when nothing came out: the head of a
    file that is one large document cannot be read on its own.
    """
    limit = min(SAMPLE_FIRST_BYTES, head_bytes)
    spent = 0.0
    best: Optional[Dict[str, Any]] = None
    while True:
        found = _read_head(store, info, plan, limit, seconds * 2)
        spent += found["seconds"]
        if found["events"]:
            best = found
        if limit >= info.size or limit >= head_bytes \
                or spent + 4 * found["seconds"] > seconds:
            break
        limit = min(limit * 4, head_bytes)
    if best is not None and not best["whole"] and best["raw"] > best["stored"]:
        wider = _expansion(store, info, plan, min(info.size, head_bytes), seconds / 2)
        if wider:
            best["stored"] = max(1, int(best["raw"] / wider))
        # A gzip file records how large it is once unpacked. That is the whole file,
        # where the head is only its start, which often packs differently from the rest.
        best["size_from"] = "head"
        recorded = gzip_size(store, info)
        if recorded is not None:
            sampled = best["raw"] / float(best["stored"])
            whole = recorded / float(info.size)
            if whole >= sampled * TRAILER_FLOOR:
                best["stored"] = max(1, int(best["raw"] / whole))
                best["size_from"] = "trailer"
                best["apart"] = max(whole, sampled) / max(min(whole, sampled), 1e-9)
            else:
                best["size_from"] = "head, trailer set aside"
    return best


def gzip_size(store: Any, info: Any) -> Optional[int]:
    """The unpacked size a gzip object records in its last four bytes (ISIZE), or None.

    The field is 32 bits, so it is the size only for less than 4 GB of data, and for a
    file of several gzip members it is the size of the last one. Both make it too
    small, never too large, which is why the caller holds it against the sample. Not
    asked of an object of 4 GB or more, nor of a store that cannot open an object in
    the middle (the four bytes would cost a read of the whole object).
    """
    if not 18 <= info.size < GZIP_SIZE_LIMIT or not pieces.openable(store):
        return None
    try:
        raw = store.open(info.key)
        try:
            magic = raw.read(2)
        finally:
            _close(raw)
        if magic != b"\x1f\x8b":
            return None
        raw = pieces.open_at(store, info.key, info.size - 4)
        try:
            tail = raw.read(4)
        finally:
            _close(raw)
    except Exception:  # noqa: BLE001 - no trailer to read: the sample stands
        return None
    return int.from_bytes(tail, "little") if len(tail) == 4 else None


def _close(raw: Any) -> None:
    closer = getattr(raw, "close", None)
    if closer is not None:
        closer()


def _estimate(svc: Any, plan: Any, store: Any, account: Mapping[str, Any],
              rule_id: Optional[str], index: Optional[str], source_type: str,
              options: Optional[Mapping[str, Any]],
              profile: Optional[str] = None) -> Dict[str, Any]:
    since, until = _window(with_last(svc, options))
    objects = stored = packed = units = 0
    oldest = newest = None
    samples: List[Any] = []
    truncated = False
    splitter = pieces.Splitter(svc, plan, store, parallel.worker_count(svc), MAX_ATTEMPTS)
    try:
        for info in store.list(plan.rule.prefix):
            if not _wanted(plan, info, since, until) \
                    or not _needs_work(svc, plan, info, MAX_ATTEMPTS):
                continue
            if objects >= ESTIMATE_OBJECTS:
                truncated = True
                break
            objects += 1
            units += splitter.count(info)
            stored += info.size
            if looks_compressed(info.key):
                packed += info.size
            when = info.last_modified.timestamp()
            oldest = when if oldest is None else min(oldest, when)
            newest = when if newest is None else max(newest, when)
            if info.size > 0:
                samples.append(info)
                samples = sorted(samples, key=lambda item: item.last_modified)[-SAMPLE_OBJECTS:]
    except Exception as err:  # noqa: BLE001 - said in words
        why = explain(err, "s3", source_type, account, plan.rule.prefix)
        raise bad("The estimate could not list the objects. %s %s"
                  % (why["message"], why["fix"] or ""))
    # Sample the head of up to three recent objects. Bounded in bytes and in time, so
    # the estimate of one very large object comes back as fast as that of a small one.
    sampled_stored = sampled_bytes = sampled_events = sampled = heads = 0
    trailers = set_aside = 0
    apart = 1.0
    seconds = 0.0
    for info in samples:
        found = sample_object(store, info, plan, SAMPLE_HEAD_BYTES, SAMPLE_SECONDS)
        if found is None:
            continue
        sampled += 1
        heads += 0 if found["whole"] else 1
        if found.get("size_from") == "trailer":
            trailers += 1
            apart = max(apart, found["apart"])
        elif found.get("size_from") == "head, trailer set aside":
            set_aside += 1
        seconds += found["seconds"]
        sampled_stored += found["stored"]
        sampled_bytes += found["bytes"]
        sampled_events += found["events"]
    assumptions: List[str] = []
    if sampled_stored and sampled_bytes:
        ratio = sampled_bytes / float(sampled_stored)
        # Indexing costs about as much again as parsing, so plan with half the parse speed.
        speed = max(1.0, sampled_bytes / max(seconds, 1e-6) / 2.0)
        assumptions.append("Size: %d sample object%s held %.1f bytes of events per stored "
                           "byte; the rest is assumed to be alike."
                           % (sampled, "" if sampled == 1 else "s", ratio))
        if heads:
            assumptions.append(
                "Sampling: only the head of %d large object%s was read (up to %d MB "
                "stored and about %.1f seconds each); its events per stored byte are "
                "assumed to hold for the rest of it."
                % (heads, "" if heads == 1 else "s", SAMPLE_HEAD_BYTES // 2 ** 20,
                   SAMPLE_SECONDS))
        if trailers:
            assumptions.append(
                "Compressed size: for %d gzip object%s the unpacked size is the one "
                "recorded in the last four bytes of the file (exact for less than 4 GB "
                "of data), not the expansion of its head; the two were %s."
                % (trailers, "" if trailers == 1 else "s",
                   "within 10% of each other" if apart <= 1.1
                   else "a factor of %.1f apart, and the recorded size is the one used%s"
                   % (apart, "" if apart < 2.0 else
                      ". A file that differs this much from its head holds other lines "
                      "further in, so the event count and the size of the events are "
                      "rough, and can be off by up to that factor")))
        if set_aside:
            assumptions.append(
                "Compressed size: the size recorded at the end of %d gzip object%s is "
                "less than half of what its head expands to, which means several gzip "
                "streams in one file or more than 4 GB of data, so the expansion of "
                "the head is used." % (set_aside, "" if set_aside == 1 else "s"))
        elif heads and not trailers and packed:
            assumptions.append(
                "Compressed size: from the expansion of the head that was read. (A size "
                "recorded in the file is used for gzip objects under 4 GB in a store "
                "that can read the end of an object.)")
        if sampled_bytes < TIMED_SAMPLE_BYTES:
            # A few events are parsed in the time it takes to open the file: no speed.
            speed = float(DEFAULT_BYTES_PER_SECOND)
            assumptions.append("Time: the samples are too small to time, so %d MB of "
                               "events per second is assumed for one worker."
                               % (DEFAULT_BYTES_PER_SECOND // 10 ** 6,))
        else:
            assumptions.append("Time: half the speed at which the samples were parsed "
                               "here (%.1f MB of events per second for one worker)."
                               % (speed / 1e6,))
    else:
        # Nothing could be sampled. Only an object whose name says it is compressed is
        # assumed to expand; a plain .log, .json or .jsonl is as large as it is stored.
        ratio = (packed * DEFAULT_RATIO + (stored - packed)) / float(stored) if stored else 1.0
        speed = float(DEFAULT_BYTES_PER_SECOND)
        assumptions.append(
            "No object could be sampled, so the size assumes %d bytes of events per "
            "stored byte for objects whose name says they are compressed (%s of the "
            "stored bytes here) and 1 for the others, and the time assumes %d MB of "
            "events per second."
            % (DEFAULT_RATIO, "%d%%" % (100 * packed // stored) if stored else "none",
               DEFAULT_BYTES_PER_SECOND // 10 ** 6))
    if truncated:
        assumptions.append("Counting stopped at %d objects; there are more, so these are "
                           "lower bounds." % (ESTIMATE_OBJECTS,))
    size = int(stored * ratio)
    # Workers. Processes parse side by side; threads share one interpreter, so they
    # are planned as one worker.
    workers = max(1, min(parallel.worker_count(svc), units or 1))
    mode = parallel.mode_for(svc, account or {}, workers)
    side_by_side = 1.0 + (workers - 1) * PROCESS_EFFICIENCY if mode == "processes" else 1.0
    wait = 0.0 if not objects or _commits_at_once(svc.app.engine) else commit_timeout(svc)
    duration = size / (speed * side_by_side) + wait if objects else 0.0
    assumptions.append(
        "Workers: %d (%s)%s. Set `backfill_workers` to change it."
        % (workers, {"processes": "separate processes, which parse side by side",
                     "threads": "threads, which overlap downloads and requests but "
                                "parse one at a time",
                     "inline": "one after the other"}[mode],
           "" if mode != "processes" else
           ", each extra one counted as %d%% of the first" % int(PROCESS_EFFICIENCY * 100)))
    if units > objects:
        assumptions.append("Large files: plain files that are read line by line are cut "
                           "into byte ranges, so %d object%s make%s %d tasks for the "
                           "workers." % (objects, "" if objects == 1 else "s",
                                         "s" if objects == 1 else "", units))
    if wait:
        assumptions.append("The last %d seconds are the engine's commit: a backfill is "
                           "reported done only when its events can be searched." % int(wait))
    bill = _profile(svc, index, profile)
    cost = list_price(size, bill)
    # Objects that retention deleted are not listed any more. Say so, or the estimate
    # of a prefix that was emptied reads like a prefix that never held anything.
    gone = landed.removed_under(svc, plan.rule.prefix, account)
    out = {
        "index_rule_id": rule_id, "index": index,
        "objects": objects, "stored_bytes": stored, "truncated": truncated,
        "estimated_bytes": size, "estimated_gb": round(size / 1e9, 3),
        "estimated_events": int(sampled_events * stored / float(sampled_stored))
        if sampled_stored else None,
        "estimated_seconds": int(round(duration)),
        "estimated_duration": human_duration(duration),
        "oldest": rfc3339(oldest), "newest": rfc3339(newest),
        "sampled_objects": sampled,
        "workers": workers, "mode": mode,
        "cost": cost,
        "alerts": ALERTS, "alerts_reason": ALERTS_REASON,
        "summary": "%d object%s, about %.2f GB of events%s, about %s, about %s %s at list "
                   "price. No alerts are raised for this history."
                   % (objects, "" if objects == 1 else "s", size / 1e9,
                      " (%d events)" % int(sampled_events * stored / float(sampled_stored))
                      if sampled_stored else "",
                      human_duration(duration), cost["amount"], cost["currency"]),
        "assumptions": assumptions,
    }
    if gone:
        out["removed_by_retention"] = gone
        out["summary"] += " " + landed.removed_sentence(gone)
    return out


def view(svc: Any, record: Any) -> Dict[str, Any]:
    """A backfill as the API shows it: what was asked, the estimate and the progress."""
    progress = svc.state.backfill(record.id)
    out = {"id": record.id, "created_at": record.created_at, "updated_at": record.updated_at}
    out.update(record.body)
    total = progress.get("objects_total")
    done = int(progress.get("objects_done") or 0) + int(progress.get("objects_failed") or 0)
    out["progress"] = {
        "objects_total": total, "objects_done": int(progress.get("objects_done") or 0),
        "objects_failed": int(progress.get("objects_failed") or 0),
        "bytes_total": progress.get("bytes_total"),
        "events": int(progress.get("events") or 0), "bytes": int(progress.get("bytes") or 0),
        "bad_records": int(progress.get("bad_records") or 0),
        "percent": (100 if record.body.get("status") == "done" else
                    int(100 * done / total) if total else 0),
        "started_at": rfc3339(progress.get("started_at")),
        "finished_at": rfc3339(progress.get("finished_at")),
        "error": progress.get("error"), "fix": progress.get("fix"),
        "warning": _warning(record.body.get("status"), progress),
        "phase": progress.get("phase"), "workers": progress.get("workers"),
        "mode": progress.get("mode"), "seconds": progress.get("seconds"),
        "events_from": progress.get("events_from"),
        "events_to": progress.get("events_to"),
    }
    if progress.get("removed_by_retention"):
        out["progress"]["removed_by_retention"] = progress["removed_by_retention"]
    out["searchable"] = record.body.get("status") == "done"
    out["alerts"] = ALERTS
    out["alerts_reason"] = ALERTS_REASON
    out["follow_up"] = _follow_up(record, progress)
    return out


def _edge(when: Any, add: int) -> Optional[str]:
    """An event time as a whole second, `add` seconds later; None when there is none."""
    try:
        return rfc3339(int(parse_rfc3339(when).timestamp()) + add) if when else None
    except (TimeError, TypeError, ValueError):
        return None


def _follow_up(record: Any, progress: Mapping[str, Any]) -> Dict[str, Any]:
    """What to do about the alerts a backfill does not raise: backtest the rules over
    the range that was read. The range is the event times seen so far; before the
    backfill has read anything it is what was asked for, or the age of the objects."""
    body = record.body
    found = body.get("estimate") or {}
    start = _edge(progress.get("events_from"), 0) or body.get("since") or found.get("oldest")
    # One second past the newest event, so a range that excludes its end holds it.
    end = _edge(progress.get("events_to"), 1) or body.get("until") or found.get("newest")
    return {
        "action": "backtest",
        "text": CHECK_PAST_DATA,
        "method": "POST", "path": "/v1/rules/{id}/backtest",
        "body": {"start": start, "end": end},
        # Every rule at once, over the same range.
        "all_rules": {"method": "POST", "path": "/v1/rules/backtest",
                      "body": {"start": start, "end": end}},
    }


def guidance(svc: Any, record: Any) -> Dict[str, Any]:
    """The lines a connection shows about its newest backfill: that the rules were not
    evaluated on what it loaded, and how to check that past data."""
    return {"id": record.id, "status": record.body.get("status"),
            "alerts": ALERTS, "alerts_reason": ALERTS_REASON,
            "follow_up": _follow_up(record, svc.state.backfill(record.id))}


def _warning(status: Any, progress: Mapping[str, Any]) -> Optional[str]:
    """What a reader must know about a backfill that did not fail: records that were
    skipped, files that were read and held nothing, or objects that retention deleted
    before the backfill could read them."""
    gone = progress.get("removed_by_retention")
    if isinstance(gone, dict) and gone.get("objects"):
        rest = _warning(status, dict(progress, removed_by_retention=None))
        return landed.removed_sentence(gone) + (" " + rest if rest else "")
    bad = int(progress.get("bad_records") or 0)
    events = int(progress.get("events") or 0)
    files = int(progress.get("objects_done") or 0)
    if status == "done" and files and not events:
        if bad:
            return ("%d file(s) were read and no event came out of them: %d record(s) could "
                    "not be read in the format of this source. Open the connection's "
                    "preview to see a file as it is read, and check the format." % (files, bad))
        return ("%d file(s) were read and they held no events. Check the prefix and the "
                "file pattern of the connection." % files)
    if bad:
        return ("%d record(s) could not be read in the format of this source and were "
                "skipped. The other %d event(s) are searchable." % (bad, events))
    return None


def start(svc: Any, rule_id: Any, actor: Any = None,
          options: Optional[Mapping[str, Any]] = None,
          connection_id: Optional[str] = None) -> Dict[str, Any]:
    """Save a backfill of an index rule as `pending`, with its estimate. The service
    runs it on its next tick."""
    options = with_last(svc, options)
    rule = svc.store.find("index_rules", rule_id) if isinstance(rule_id, str) else None
    if rule is None:
        raise not_found("index rule", rule_id, "GET /v1/index-rules lists them.")
    for other in svc.store.list_all("backfills", {"index_rule_id": rule.id}):
        if other.body.get("status") in ACTIVE:
            raise conflict("A backfill of this index rule is already %s (%s). Wait for it, "
                           "or cancel it with DELETE /v1/backfills/%s."
                           % (other.body.get("status"), other.id, other.id),
                           backfill_id=other.id)
    _window(options)
    found = estimate(svc, rule, options)
    if connection_id is None:
        owners = svc.store.list("connections", {"index_rule_id": rule.id}, limit=1).items
        connection_id = owners[0].id if owners else None
    body: Dict[str, Any] = {"index_rule_id": rule.id, "status": "pending",
                            "index": rule.body.get("index"), "estimate": found}
    if connection_id:
        body["connection_id"] = connection_id
    for name in ("since", "until"):
        if options.get(name) is not None:
            body[name] = options[name]
    record = svc.store.create("backfills", body, actor=actor)
    return view(svc, record)


def cancel(svc: Any, backfill_id: str, actor: Any = None) -> Dict[str, Any]:
    """Stop a backfill. One that has not started is cancelled at once; a running one
    stops after the object it is reading. What it indexed stays."""
    record = svc.store.find("backfills", backfill_id)
    if record is None:
        raise not_found("backfill", backfill_id, "GET /v1/backfills lists them.")
    status = record.body.get("status")
    if status not in ACTIVE:
        raise conflict("This backfill is already %s; there is nothing to cancel. Start a "
                       "new one with POST /v1/backfills." % (status,))
    svc.cancel_event(backfill_id).set()
    svc.state.update_backfill(backfill_id, cancel_requested=True)
    if status == "pending":
        record = svc.store.patch("backfills", backfill_id, {"status": "cancelled"}, actor=actor)
        svc.state.update_backfill(backfill_id, finished_at=svc.now())
    return view(svc, record)


class _Committing(object):
    """An engine whose requests return only when the engine has committed them, so the
    events are searchable when the call comes back."""

    def __init__(self, engine: Any):
        self._engine = engine

    def __getattr__(self, name: str) -> Any:
        return getattr(self._engine, name)

    def ingest(self, name: str, events: Any, *args: Any, **kwargs: Any) -> Any:
        kwargs.setdefault("commit", "wait_for")
        return self._engine.ingest(name, events, *args, **kwargs)


def commit_timeout(svc: Any) -> float:
    """Seconds the engine may hold accepted events before they are searchable: the
    setting `commit_timeout_secs` (`TRAILGREP_COMMIT_TIMEOUT_SECS`), else the 10 seconds
    new indexes are created with."""
    config = getattr(svc.app, "config", None) or {}
    wanted = config.get("commit_timeout_secs") or os.environ.get("TRAILGREP_COMMIT_TIMEOUT_SECS")
    try:
        return max(0.0, float(wanted)) if wanted not in (None, "") else COMMIT_TIMEOUT_SECONDS
    except (TypeError, ValueError):
        return COMMIT_TIMEOUT_SECONDS


def _commits_at_once(engine: Any) -> bool:
    declared = getattr(engine, "commits_immediately", None)
    if declared is not None:
        return bool(declared)
    from trailgrep.engine.fake import FakeEngine
    return isinstance(engine, FakeEngine)


def _wait_for_commit(svc: Any, last_accept: Optional[float]) -> float:
    """Wait until everything the engine accepted is searchable: the commit timeout,
    counted from the last accepted request, plus a second. Returns the seconds waited."""
    if last_accept is None or _commits_at_once(svc.app.engine):
        return 0.0
    remaining = commit_timeout(svc) + COMMIT_MARGIN_SECONDS - (time.monotonic() - last_accept)
    if remaining > 0:
        svc.clients.sleep(remaining)
        return remaining
    return 0.0


def run(svc: Any, backfill_id: str) -> Optional[str]:
    """The worker. Returns the final status, or None when there was nothing to do.

    Objects are handed to `parallel.Crew` in chunks, a bounded number at a time. Only
    this function writes the record of finished files, as each chunk reports back. The
    backfill is `done` only after the engine has committed: the last object is sent
    with `commit=wait_for`, and the commit timeout has passed since the last request.
    """
    record = svc.store.find("backfills", backfill_id)
    if record is None or record.body.get("status") != "pending":
        return None
    stop = svc.cancel_event(backfill_id)
    progress: Dict[str, Any] = {"started_at": svc.now(), "objects_done": 0,
                                "objects_failed": 0, "events": 0, "bytes": 0,
                                "bad_records": 0, "phase": "scanning", "workers": None,
                                "mode": None, "events_from": None, "events_to": None,
                                "error": None, "fix": None, "finished_at": None}
    svc.state.update_backfill(backfill_id, **progress)
    lock = threading.Lock()
    began = time.monotonic()

    def finish(status: str, **more: Any) -> str:
        with lock:
            progress.update(more, finished_at=svc.now(), phase=None,
                            seconds=round(time.monotonic() - began, 3))
            svc.state.update_backfill(backfill_id, **progress)
        svc.store.patch("backfills", backfill_id, {"status": status})
        return status

    owner = "backfill:" + backfill_id
    files = None
    keeper: Any = None   # where the records this backfill refuses are collected
    rule = svc.store.find("index_rules", record.body.get("index_rule_id") or "")
    settings: Dict[str, Any] = {}
    prefix = ""
    try:
        if rule is None:
            return finish("failed", error="The index rule of this backfill was deleted.",
                          fix="Start a backfill of an index rule that exists.")
        since, until = _window(record.body)
        plan, store, settings = resolve(svc, rule)
        prefix = plan.rule.prefix
        rule_id = plan.rule.id
        gone = landed.removed_under(svc, prefix, settings)
        if gone:
            with lock:
                progress["removed_by_retention"] = gone
        source_type = rule.body.get("source_type") or ""
        connection_id = record.body.get("connection_id")
        # Rejected records are kept for the connection the backfill belongs to. A
        # backfill of an index rule that no connection uses keeps none.
        connection = svc.store.find("connections", connection_id) if connection_id else None
        if connection is not None:
            keeper = rejected.Keeper(
                svc, connection.id, connection.body, plan.text_mask,
                [settings.get(name) for name in ACCOUNT_SECRETS + ("external_id",)])
        svc.store.patch("backfills", backfill_id, {"status": "scanning"})

        class Counting(ClaimedState):
            def get(self, rule_id: str, key: str, etag: str) -> Any:
                found = ClaimedState.get(self, rule_id, key, etag)
                if not _read_and_empty(found):
                    return found
                # Read it again. `ClaimedState.get` let go of a finished file: hold it.
                if not self.claims.claim((rule_id, key, etag), self.owner):
                    return found
                return None

            def put(self, item: Any) -> None:
                ClaimedState.put(self, item)
                with lock:
                    if item.status == DONE:
                        progress["objects_done"] += 1
                        progress["bad_records"] += int(getattr(item, "bad_records", 0) or 0)
                    elif item.status == FAILED:
                        progress["objects_failed"] += 1

        files = Counting(svc.file_state, svc.claims, owner)
        detect = svc.app.services.get("detect")
        hook = event_hook(detect, plan)
        max_attempts = MAX_ATTEMPTS
        # A large object that is read line by line is cut into pieces, one task each.
        splitter = pieces.Splitter(svc, plan, store, parallel.worker_count(svc),
                                   max_attempts)
        total = stored = units = 0
        for info in store.list(prefix):
            if stop.is_set():
                return finish("cancelled")
            if _wanted(plan, info, since, until) \
                    and _needs_work(svc, plan, info, max_attempts):
                total += 1
                stored += info.size
                units += splitter.count(info, svc.file_state.get(rule_id, info.key,
                                                                 info.etag))
        workers = min(parallel.worker_count(svc), max(1, units))
        last_accept: List[Optional[float]] = [None]
        failure: List[Any] = []

        # The named parts whose names this run could not write down everywhere
        # (`metering.write_down`): the name, and the records it is not in.
        loose: Dict[str, Tuple[str, ...]] = {}
        # The names this run wrote down last, so that none is written a second time.
        written: "OrderedDict[str, bool]" = OrderedDict()

        def count(batch: Any) -> None:
            index, events, size, rejected, newest, key, void = batch[:7]
            with lock:
                missing = loose.pop(key, ()) if key else ()
            # A named part is one part for every chunk that reports it, and for the
            # live reader as well: it is counted where its name is still written down.
            if svc.worker.on_batch(connection_id, source_type,
                                   Batch(index, events, size, rejected, newest, [],
                                         key=key, void=bool(void), loose=missing), None):
                with lock:
                    progress["events"] += events
                    progress["bytes"] += size

        def write_names(records: List[Any]) -> None:
            """Write down what the parts are billed that these positions name, before
            the positions are saved and the engine publishes: the meter of a worker
            names the parts and has nowhere to write (`metering.MeteredEngine`). A
            name that cannot be written down is counted when the worker reports it,
            as a part without a name is."""
            for record in records:
                token = record.pending
                found = metering.named(token.get("request") if isinstance(token, dict)
                                       else None)
                if found is None:
                    continue
                key, entry = found
                with lock:
                    if key in written:
                        continue
                    written[key] = True
                    while len(written) > metering.COUNTED_KEPT:
                        written.popitem(last=False)
                try:
                    missing = metering.write_down(
                        svc.store, svc.state, connection_id, key,
                        dict(entry, connection_id=connection_id, source_type=source_type),
                        svc.now())
                except Exception as err:  # noqa: BLE001 - the meter is no part of the request
                    missing = (metering.USAGE, metering.STATE)
                    svc.app.log("connections: backfill %s: what a request is billed could "
                                "not be written down before it was stored: %s: %s"
                                % (backfill_id, type(err).__name__, err))
                if missing:
                    with lock:
                        loose[key] = missing

        def take_in(result: Dict[str, Any]) -> None:
            """Count what a chunk stored and write down what it read: of a chunk
            that reports, and of one that is still reading (`parallel.Crew.so_far`),
            so a thread calls it while another does.

            A named part is counted before its files are written down as read. Until
            they are, they hold the receipt, and a backfill that finds it there asks
            the engine and reports the part by the same name: whoever of the two
            comes second finds the name gone and counts nothing. Written down as read
            first, the files of a process that was gone before it counted said
            nothing of their events any more. A part without a name is counted after
            its files are written down, as it was: nothing would say of it that it is
            counted, and its events would be sent again."""
            batches = result["batches"]
            if batches:
                last_accept[0] = time.monotonic()
            for batch in batches:
                if batch[5]:
                    count(batch)
            if result.get("piece"):
                # The piece's own row is written; the object's row follows its last piece.
                whole = splitter.settle(result["piece"], result["records"])
                if whole is not None:
                    files.put(whole)
            else:
                for item in result["records"]:
                    files.put(item)
            for batch in batches:
                if not batch[5]:
                    count(batch)

        def so_far(part: Dict[str, Any]) -> None:
            """What a chunk finished since its last positions were saved."""
            take_in(part)
            with lock:
                svc.state.update_backfill(backfill_id, **progress)

        def absorb(result: Dict[str, Any]) -> None:
            """Take in what one chunk reports: file records, metering, young events."""
            raised = result.get("raised")
            if raised and not failure:
                failure.append(parallel.rebuild_error(raised))
            take_in(result)
            if keeper is not None and result.get("refused"):
                keeper.take(result["refused"])
            for event in result.get("relayed") or ():
                try:
                    hook(event)
                except Exception as err:  # noqa: BLE001 - the events are indexed already
                    svc.app.log("connections: backfill %s: a detection hook failed: %s: %s"
                                % (backfill_id, type(err).__name__, err))
                    break
            span = result.get("span") or (None, None)
            with lock:
                if span[0] and (progress["events_from"] is None
                                or span[0] < progress["events_from"]):
                    progress["events_from"] = span[0]
                if span[1] and (progress["events_to"] is None
                                or span[1] > progress["events_to"]):
                    progress["events_to"] = span[1]
                svc.state.update_backfill(backfill_id, **progress)
            if result["stopped"] and not failure:
                failure.append(RuntimeError(result["stopped"]))

        def written_down(records: List[Any]) -> None:
            """The positions a worker would resume from, saved before its engine
            publishes: with them the next backfill asks the engine what became of
            the request, and does not send its events again. Every worker's go
            through here, whether it is a process, a thread or this function itself
            (`parallel.Crew.checkpoint`), so a thread calls it while another does."""
            write_names(records)
            # `checkpoint`, not `put`: the worker is still reading these objects, and
            # a `put` would let go of them for a live run to read at the same time.
            files.checkpoint(records)

        held: List[Any] = []   # one small object, sent last and waited for

        def tasks() -> Any:
            for info in store.list(prefix):
                if stop.is_set() or failure:
                    return
                if not _wanted(plan, info, since, until):
                    continue
                seen = files.get(rule_id, info.key, info.etag)
                if seen is not None and not pieces.unfinished(seen) and not (
                        seen.status == PARTIAL
                        or (seen.status == FAILED and seen.attempts < max_attempts)):
                    if seen.status not in (DONE, BUSY):   # failed for good: let go of it
                        svc.claims.release((rule_id, info.key, info.etag), owner)
                    continue
                if splitter.wants(info, seen):
                    todo, whole = splitter.begin(info, seen)
                    if whole is not None:       # every piece was read by an earlier run
                        files.put(whole)
                    for task in todo:
                        yield task
                    continue
                task = (info, seen)
                if info.size <= HELD_MAX_BYTES and (
                        not held or info.size < held[0][0].size):
                    task, held[:] = (held[0] if held else None), [task]
                if task is not None:
                    yield task

        with parallel.Crew(svc, rule, plan, store, settings, hook, workers,
                           relay_since=svc.now() - RELAY_SECONDS,
                           max_rejects=rejected.PER_OBJECT if keeper is not None else 0,
                           checkpoint=written_down, so_far=so_far) as crew:
            with lock:
                progress.update(objects_total=total, bytes_total=stored, phase="reading",
                                workers=crew.workers, mode=crew.mode)
                svc.state.update_backfill(backfill_id, **progress)
            svc.store.patch("backfills", backfill_id, {"status": "running"})
            per_chunk = parallel.CHUNK_OBJECTS if crew.mode == "inline" else max(
                1, min(parallel.CHUNK_OBJECTS, units // (crew.workers * 4)))
            # Side by side, the large files go out first (see `largest_first`); one
            # worker reads them in the order they are listed.
            ordered = tasks() if crew.workers <= 1 else parallel.largest_first(tasks())
            try:
                for chunk in parallel.chunks(ordered, per_chunk):
                    crew.submit(chunk)
                    while crew.outstanding >= crew.window:
                        absorb(crew.take())
                    if failure or stop.is_set():
                        break
            finally:
                # Every chunk that was handed out is taken in, also when one failed:
                # what the engine accepted must reach the record of finished files.
                while crew.outstanding:
                    try:
                        absorb(crew.take())
                    except Exception as err:  # noqa: BLE001 - a worker died or raised
                        if not failure:
                            failure.append(err)
            if failure:
                raise failure[0]
            if stop.is_set():
                return finish("cancelled")
            with lock:
                # An object with a piece that failed and may be tried again.
                progress["objects_failed"] += len(splitter.left_open())
                progress["phase"] = "committing"
                svc.state.update_backfill(backfill_id, **progress)
            if held:
                absorb(crew.here(held, engine=_Committing(svc.app.engine)))
                if failure:
                    raise failure[0]
        _wait_for_commit(svc, last_accept[0])
        return finish("cancelled" if stop.is_set() else "done")
    except BrokenExecutor as err:
        return finish("failed",
                      error="A backfill worker process stopped unexpectedly (%s)."
                            % (scrub(err, []) or type(err).__name__,),
                      fix="Start the backfill again; files that are done are skipped. If "
                          "it happens again, set backfill_workers to 1 and check the "
                          "memory of the Trailgrep server.")
    except Exception as err:  # noqa: BLE001 - shown on the backfill, never raised to a tick
        if isinstance(err, RuntimeError) and type(err) is RuntimeError:
            aborted = RunAborted("the backfill stopped")
            aborted.__cause__ = err
            err = aborted
        why = explain(err, "s3", "", settings, prefix)
        return finish("failed", error=why["message"],
                      fix="%s Then start the backfill again; files that are done are "
                          "skipped." % (why["fix"] or "Check the connection.",))
    finally:
        if keeper is not None:
            keeper.flush()
        if files is not None:
            files.release_all()
        svc.forget_cancel(backfill_id)


__all__ = ["ACTIVE", "ALERTS", "ALERTS_REASON", "CHECK_PAST_DATA", "cancel",
           "commit_timeout", "estimate", "estimate_draft", "guidance", "list_price",
           "resolve", "run", "start", "view"]
