"""The Quickwit provider: the only module that talks to Quickwit.

Measured against Quickwit 0.9.3. See docs/spec/event-model.md, sections 5 and 6, for the
index layout, and `contract.py` for what every provider guarantees.

An answer of the engine that a decision rests on is read strictly. A receipt, a count or
a list that is missing, or is not what Quickwit sends, is an `EngineError` that shows
what came instead. It is never read as zero or as an empty list: "nothing was refused",
"nothing is left" and "nothing is there" are answers an ingest is counted by and a
deletion is certified on.
"""

from __future__ import annotations

import http.client
import json
import re
import time
import urllib.error
import urllib.parse
import urllib.request
from typing import Any, Dict, Iterable, List, Optional, Tuple

from .contract import (CAPS_CACHE_SECONDS, INDEX_PREFIX, EngineError, IndexCaps, batches,
                       caps_for, caps_from, engine_index_id, field_kinds, with_time_range)

__all__ = ["QuickwitEngine", "index_config", "caps_of_config", "retention_days_of"]


def caps_of_config(config: Dict[str, Any]) -> IndexCaps:
    """Read the profile back from a Quickwit index config."""
    mapping = (config or {}).get("doc_mapping") or {}
    dynamic = mapping.get("dynamic_mapping") or {}
    field_tokens = bool(dynamic.get("indexed", True))
    all_positions = True
    long_paths = False
    roots = []
    for field in mapping.get("field_mappings") or []:
        if field.get("name") == "_all":
            all_positions = field.get("record", "basic") == "position"
        elif field.get("name") == "_long":
            long_paths = True
        elif field.get("type") == "json" and field.get("fast"):
            roots.append(field.get("name"))
    # Without a column for every field, the roots mapped as objects with columns are
    # the fields that have one.
    columns = None if dynamic.get("fast", True) else roots
    return caps_from(field_tokens, all_positions, long_paths, columns)


def _whole(value: Any) -> bool:
    """True for a whole number that is zero or more. True and False are not numbers
    here, though Python lets them pass for 1 and 0."""
    return isinstance(value, int) and not isinstance(value, bool) and value >= 0


def _unreadable(what: str, found: Any) -> EngineError:
    """The error for an answer of the engine that does not hold what was asked for:
    what is wrong with it, then the answer itself, cut to what fits a line of a log."""
    text = repr(found)
    if len(text) > 300:
        text = text[:300] + "..."
    return EngineError("%s; the engine answered %s" % (what, text), body=found)


def _exact_total(found: Any) -> int:
    """How many events a search answer says match, when it says so exactly: it holds
    the total as a whole number, the total is not a lower bound, and no part of the
    index was left out of it. Anything else raises EngineError. An answer without a
    total is not a total of zero."""
    hits = found.get("hits") if isinstance(found, dict) else None
    total = hits.get("total") if isinstance(hits, dict) else None
    relation = "eq"
    if isinstance(total, dict):
        total, relation = total.get("value"), total.get("relation", "eq")
    if not _whole(total) or relation != "eq":
        raise _unreadable("the engine did not say exactly how many events match", found)
    # How an answer of this form says that a part of the index is not in it.
    shards = found.get("_shards")
    if found.get("timed_out") is True or (isinstance(shards, dict) and shards.get("failed")):
        raise _unreadable("the engine counted the matching events in a part of the index "
                          "only", found)
    return total


def _settled(error: BaseException, totals: Dict[str, int]) -> None:
    """Write on an error that is about to leave `ingest` how much of the call is settled
    (`EngineError.accepted` and `rejected`): the events of the requests the engine gave
    a full receipt for. The caller sends the rest again and not these."""
    try:
        setattr(error, "accepted", totals["ingested"] + totals["rejected"])
        setattr(error, "rejected", totals["rejected"])
    except (AttributeError, TypeError):  # an exception of a type that takes no attributes
        pass


def index_config(name: str, commit_timeout_secs: int = 10,
                 retention_days: Optional[int] = None,
                 profile: Optional[str] = None) -> Dict[str, Any]:
    """The Quickwit index config for a Trailgrep index.

    `profile` trades index size for what the engine can answer on its own:
    `full` indexes the tokens of every field; `lean` keeps fields as value columns only
    and relies on `_all` for text; `compact` also drops token positions from `_all`;
    `slim` also keeps value columns for the normalized fields alone (`caps.columns`).
    The stored copy of the events keeps Quickwit's own compression on every profile:
    measured on 2.4 GB of CloudTrail, zstd level 19 with blocks of 4 MB made the index
    0.8 points of the raw size smaller (28.3% to 27.5% on `compact`), which is not worth
    the slower read of a hit.
    """
    caps = caps_for(profile)
    if caps.field_tokens:
        dynamic: Dict[str, Any] = {"indexed": True, "stored": True, "tokenizer": "default",
                                   "record": "position", "expand_dots": True, "fast": True}
    else:
        dynamic = {"indexed": False, "stored": True, "expand_dots": True,
                   "fast": caps.columns is None}
    fields: List[Dict[str, Any]] = [
        {"name": "_time", "type": "datetime", "input_formats": ["rfc3339"],
         "fast": True, "fast_precision": "milliseconds"},
        {"name": "_ingest_time", "type": "datetime", "input_formats": ["rfc3339"],
         "fast": True, "fast_precision": "seconds"},
        {"name": "_type", "type": "text", "tokenizer": "raw", "fast": True},
        {"name": "_id", "type": "text", "tokenizer": "raw", "fast": False},
        {"name": "_file", "type": "text", "tokenizer": "raw", "fast": False},
        {"name": "_all", "type": "array<text>", "tokenizer": "default",
         "record": "position" if caps.all_positions else "basic",
         "stored": False, "fast": False},
        # Paths of the fields whose value is too long for a value column.
        {"name": "_long", "type": "array<text>", "tokenizer": "raw",
         "record": "basic", "fast": False},
    ]
    # A root that keeps its columns where the other fields have none. Quickwit takes an
    # object for it and nothing else: an event with another kind of value there is
    # refused (and counted as rejected).
    for root in caps.columns or ():
        fields.append({"name": root, "type": "json", "indexed": False, "stored": True,
                       "fast": True, "expand_dots": True})
    config: Dict[str, Any] = {
        "version": "0.8",
        "index_id": engine_index_id(name),
        "doc_mapping": {
            "mode": "dynamic",
            "dynamic_mapping": dynamic,
            "field_mappings": fields,
            "timestamp_field": "_time",
        },
        "search_settings": {"default_search_fields": ["_all"]},
        "indexing_settings": {"commit_timeout_secs": int(commit_timeout_secs)},
    }
    if retention_days:
        config["retention"] = {"period": "%d days" % int(retention_days), "schedule": "daily"}
    return config


class QuickwitEngine(object):
    """HTTP client for one Quickwit node or cluster. The methods are those of the
    contract (`contract.Engine`); what is said here is what is particular to Quickwit."""

    #: The provider name (`contract.Engine.name`).
    name = "quickwit"
    #: The object holds an address, a timeout and a short-lived cache, so a copy in
    #: another process works like this one (`contract.Engine.process_safe`).
    process_safe = True

    def __init__(self, url: str = "http://127.0.0.1:7280", timeout: float = 60.0):
        self.base = url.rstrip("/") + "/api/v1"
        self.timeout = timeout
        self._caps: Dict[str, Tuple[float, IndexCaps]] = {}

    # -- transport ---------------------------------------------------------------

    def _request(self, method: str, path: str, body: Any = None,
                 content_type: str = "application/json") -> Any:
        data = None
        if body is not None:
            data = body if isinstance(body, bytes) else json.dumps(body).encode("utf-8")
        request = urllib.request.Request(self.base + path, data=data, method=method)
        if data is not None:
            request.add_header("content-type", content_type)
        try:
            with urllib.request.urlopen(request, timeout=self.timeout) as response:
                raw = response.read()
        except urllib.error.HTTPError as err:
            raw = err.read()
            try:
                parsed = json.loads(raw)
            except ValueError:
                parsed = raw.decode("utf-8", "replace")[:500]
            message = parsed.get("message") if isinstance(parsed, dict) else parsed
            raise EngineError("engine returned %d for %s %s: %s"
                              % (err.code, method, path, message),
                              status=err.code, body=parsed)
        except urllib.error.URLError as err:
            raise EngineError("cannot reach the engine at %s: %s" % (self.base, err.reason))
        except (OSError, http.client.HTTPException) as err:
            # The request went out and the answer did not arrive whole: a timeout while
            # waiting for it, a connection that was closed. Whether the engine acted on
            # the request is not known.
            raise EngineError("the engine at %s did not answer %s %s: %s: %s"
                              % (self.base, method, path, type(err).__name__, err))
        if not raw:
            return None
        try:
            return json.loads(raw)
        except ValueError:
            shown = raw.decode("utf-8", "replace")[:300]
            raise EngineError("the answer of the engine at %s to %s %s is not JSON: %s"
                              % (self.base, method, path, shown), body=shown)

    def _index_config(self, name: str) -> Dict[str, Any]:
        """The config the engine holds for the index. An answer without one is an
        error: read as an index with nothing set, it would say that the index has
        every capability and keeps its events for ever."""
        found = self._request("GET", "/indexes/" + engine_index_id(name))
        config = found.get("index_config") if isinstance(found, dict) else None
        if not isinstance(config, dict):
            raise _unreadable("the engine returned no config for the index %s" % name, found)
        return config

    # -- search ------------------------------------------------------------------

    def search(self, indexes: List[str], body: Dict[str, Any],
               start: Optional[int] = None, end: Optional[int] = None) -> Dict[str, Any]:
        if not indexes:
            raise EngineError("no index to search")
        ids = ",".join(engine_index_id(name) for name in indexes)
        return self._request("POST", "/_elastic/%s/_search" % ids,
                             with_time_range(body, start, end))

    def list_indexes(self) -> List[str]:
        # Callers take an index that is not in this list for one that was deleted (the
        # lifecycle service does), so a list that cannot be read is not an empty one.
        found = self._request("GET", "/indexes")
        if not isinstance(found, list):
            raise _unreadable("the engine did not list its indexes", found)
        names = []
        for item in found:
            config = item.get("index_config") if isinstance(item, dict) else None
            index_id = config.get("index_id") if isinstance(config, dict) else None
            if not isinstance(index_id, str) or not index_id:
                raise _unreadable("the engine listed an index without its id", item)
            if index_id.startswith(INDEX_PREFIX):
                names.append(index_id[len(INDEX_PREFIX):])
        return sorted(names)

    # -- administration ----------------------------------------------------------

    def health(self) -> bool:
        try:
            request = urllib.request.Request(self.base.rsplit("/api/v1", 1)[0] + "/health/livez")
            with urllib.request.urlopen(request, timeout=5) as response:
                return response.status == 200
        except (urllib.error.URLError, OSError):
            return False

    def index_exists(self, name: str) -> bool:
        try:
            self._request("GET", "/indexes/" + engine_index_id(name))
            return True
        except EngineError as err:
            if err.status == 404:
                return False
            raise

    def create_index(self, name: str, commit_timeout_secs: int = 10,
                     retention_days: Optional[int] = None, exist_ok: bool = True,
                     profile: Optional[str] = None) -> None:
        """With `exist_ok`, a create that another client's create got ahead of succeeds
        like one that found the index there, unless the index that is there now is of
        another profile than this call asked for: that is an EngineError (status 409)."""
        if exist_ok and self.index_exists(name):
            return
        config = index_config(name, commit_timeout_secs, retention_days, profile)
        try:
            self._request("POST", "/indexes", config)
        except EngineError as err:
            # Another client can make the index between the look above and this request,
            # and the engine refuses the second create: with 400 and "already exists" as
            # the tests of the ingest node record it for Quickwit, or with 409, the usual
            # status for it. The wording is not relied on: what counts is that the index
            # is there now.
            if not exist_ok or err.status not in (400, 409) or not self.index_exists(name):
                raise
            self._caps.pop(name, None)
            self._check_winner(name, profile)
            return
        self._caps.pop(name, None)

    def _check_winner(self, name: str, profile: Optional[str]) -> None:
        """After a create that lost to another client's: raise when the index that client
        made is not of the profile this call asked for, or is not a Trailgrep index at
        all (its mapping is not dynamic). Retention and commit timeout are not compared:
        an existing index keeps its own, as it does when it is found before the create."""
        try:
            config = self._index_config(name)
        except EngineError:
            return      # the index is there, which is what was asked; it could not be read
        mode = (config.get("doc_mapping") or {}).get("mode") or "dynamic"
        made, wanted = caps_of_config(config).profile, caps_for(profile).profile
        if mode == "dynamic" and made == wanted:
            return
        theirs = "the profile %s" % made if mode == "dynamic" else "a %s mapping" % mode
        raise EngineError(
            "another client created the index %s in the same moment with %s, and this call "
            "asked for the profile %s. The index was left as it is: delete it, or ask for "
            "the profile it has" % (name, theirs, wanted), status=409)

    def index_uid(self, name: str) -> Optional[str]:
        """A text that is different for every time an index was created under this name:
        the `index_uid` Quickwit gives an index when it creates it (the index id, a
        colon and a ULID). None when the engine's answer holds none. Raises EngineError
        with status 404 for a missing index. Read from the engine each time."""
        found = self._request("GET", "/indexes/" + engine_index_id(name))
        uid = found.get("index_uid") if isinstance(found, dict) else None
        return uid if isinstance(uid, str) and uid else None

    def index_caps(self, name: str) -> IndexCaps:
        """The profile the index was created with, read from the engine and cached briefly."""
        cached = self._caps.get(name)
        now = time.time()
        if cached and now - cached[0] < CAPS_CACHE_SECONDS:
            return cached[1]
        caps = caps_of_config(self._index_config(name))
        self._caps[name] = (now, caps)
        return caps

    def field_types(self, indexes: List[str], fields: Optional[Iterable[str]] = None,
                    start: Optional[int] = None, end: Optional[int] = None) -> Dict[str, Any]:
        """The kinds of value each field holds: `{field: frozenset of FIELD_KINDS}`.

        fields: the fields to ask about (`*` wildcards allowed); None for every field.
        start, end: epoch seconds, as in `search`; only data of that range is looked at.
        A field that is absent from the result has no value in that range. The answer
        comes from the metadata of the index, so it is cheap; it may name a kind that
        only events outside the range have, never miss one that is inside."""
        if not indexes:
            return {}
        ids = ",".join(engine_index_id(name) for name in indexes)
        params = []
        wanted = sorted(set(fields)) if fields is not None else []
        if wanted:
            params.append("fields=" + urllib.parse.quote(",".join(wanted), safe=",*"))
        if start is not None:
            params.append("start_timestamp=%d" % int(start))
        if end is not None:
            params.append("end_timestamp=%d" % int(end))
        path = "/_elastic/%s/_field_caps" % ids
        return field_kinds(self._request("GET", path + ("?" + "&".join(params) if params else "")))

    def delete_index(self, name: str, missing_ok: bool = True) -> None:
        self._caps.pop(name, None)
        try:
            self._request("DELETE", "/indexes/" + engine_index_id(name))
        except EngineError as err:
            if not (missing_ok and err.status == 404):
                raise

    def describe(self, name: str) -> Dict[str, Any]:
        """Event count, size on disk and time span of an index. An answer without the
        count or the size as whole numbers is an EngineError, not an empty index."""
        found = self._request("GET", "/indexes/%s/describe" % engine_index_id(name))
        if not isinstance(found, dict) or not _whole(found.get("num_published_docs")) \
                or not _whole(found.get("size_published_splits")):
            raise _unreadable("the engine did not say how many events the index %s holds "
                              "and how large it is" % name, found)
        return found

    def ingest(self, name: str, events: Iterable[Dict[str, Any]], commit: str = "auto",
               retries: int = 60) -> Dict[str, int]:
        """Send events. `commit` is `auto`, `wait_for` or `force`.

        Returns `{"ingested": n, "rejected": n}`. Retries when the engine applies
        back-pressure (HTTP 429 or 503).

        The events go in requests of at most `MAX_BATCH_BYTES`, and the receipt of each
        must account for every event of its request. An error that stops the call says
        how much of it is settled (see `EngineError`): its `accepted` is the number of
        events, counted from the first one given, that the requests before the failed
        one held, and its `rejected` how many of those the engine refused. The events
        of the request that failed are not among them: when its answer was lost or
        cannot be read, whether the engine stored them is not known.
        """
        if commit not in ("auto", "wait_for", "force"):
            raise EngineError("commit must be auto, wait_for or force")
        path = "/%s/ingest?commit=%s" % (engine_index_id(name), commit)
        totals = {"ingested": 0, "rejected": 0}
        try:
            for payload in batches(events):
                stored, refused = self._ingest_payload(path, payload, retries)
                totals["ingested"] += stored
                totals["rejected"] += refused
        except Exception as err:  # noqa: BLE001 - whatever stopped it, say how far it got
            _settled(err, totals)
            raise
        return totals

    def _ingest_payload(self, path: str, payload: bytes, retries: int) -> Tuple[int, int]:
        """Send one request of `ingest` and read its receipt: `(stored, refused)`.

        The receipt must hold `num_ingested_docs` and `num_rejected_docs`, both whole
        numbers, and they must add up to the events sent. A receipt that says less
        (`{}`, or one that holds `num_docs_for_processing` alone) is an EngineError and
        not "none stored, none refused". The request is not sent again for it: the
        engine may have stored its events."""
        for attempt in range(retries + 1):
            try:
                found = self._request("POST", path, payload, "application/x-ndjson")
                break
            except EngineError as err:
                if err.status in (429, 503) and attempt < retries:
                    time.sleep(min(0.25 * (attempt + 1), 2.0))
                    continue
                raise
        # `batches` writes every event as one line, with a newline between two.
        sent = payload.count(b"\n") + 1
        stored = found.get("num_ingested_docs") if isinstance(found, dict) else None
        refused = found.get("num_rejected_docs") if isinstance(found, dict) else None
        if not (_whole(stored) and _whole(refused) and stored + refused == sent):
            raise _unreadable(
                "the receipt of an ingest request of %d events does not account for them "
                "(it must hold num_ingested_docs and num_rejected_docs, whole numbers that "
                "add up to %d), so it is not known which of them are stored"
                % (sent, sent), found)
        return stored, refused

    # -- data lifecycle: retention and delete tasks --------------------------------
    # Measured on Quickwit 0.9.3: `PUT /indexes/{id}` with the whole index config changes
    # the retention of an existing index, and without the `retention` key removes it. A
    # delete task takes a query in the engine's own query language and is applied to a
    # split only once the split is mature (48 hours by default); a split's
    # `delete_opstamp` says which tasks it has had.

    def retention(self, name: str) -> Optional[int]:
        """Days the engine keeps the events of the index, or None when it keeps them for
        ever. Read from the engine each time."""
        return retention_days_of(self._index_config(name))

    def set_retention(self, name: str, days: Optional[int]) -> Optional[int]:
        """Change how long the engine keeps the events of an existing index; None keeps
        them for ever. Returns what the engine holds afterwards, read back from it."""
        index_id = engine_index_id(name)
        config = dict(self._index_config(name))
        if not config:
            raise EngineError("the engine returned no config for the index %s" % name)
        if days is None:
            config.pop("retention", None)
        else:
            if isinstance(days, bool) or not isinstance(days, int) or days < 1:
                raise EngineError("retention must be a whole number of days, 1 or more")
            config["retention"] = {"period": "%d days" % days, "schedule": "daily"}
        self._request("PUT", "/indexes/" + index_id, config)
        return self.retention(name)

    def delete_matching(self, name: str, query: str, start: Optional[int] = None,
                        end: Optional[int] = None) -> Dict[str, Any]:
        """Queue a delete task: every event that matches `query` (the engine's query
        language) and is in a split that exists now. The engine applies it later, split
        by split. Returns `{"opstamp", "create_timestamp"}`.

        `start` and `end` (epoch seconds) are the task's `start_timestamp` and
        `end_timestamp`. Quickwit 0.9.3 uses them to pick the splits it rewrites and not
        to pick events (its issue 7201): a matching event outside the range that shares
        a split with one inside is removed too. Put the range into `query` as well
        (`trailgrep.lifecycle.querytext.bounded`)."""
        body: Dict[str, Any] = {"query": query}
        if start is not None:
            body["start_timestamp"] = int(start)
        if end is not None:
            body["end_timestamp"] = int(end)
        found = self._request("POST", "/%s/delete-tasks" % engine_index_id(name), body)
        if not isinstance(found, dict) or not _whole(found.get("opstamp")):
            raise _unreadable("the engine did not return the opstamp of the delete task",
                              found)
        return {"opstamp": found["opstamp"],
                "create_timestamp": found.get("create_timestamp")}

    def delete_tasks(self, name: str) -> List[Dict[str, Any]]:
        """The delete tasks of the index, oldest first:
        `[{"opstamp", "create_timestamp", "query"}]` (`query` as the engine holds it)."""
        found = self._request("GET", "/%s/delete-tasks" % engine_index_id(name))
        if not isinstance(found, list):
            raise _unreadable("the engine did not list the delete tasks of the index %s"
                              % name, found)
        tasks = []
        for item in found:
            if not isinstance(item, dict) or not _whole(item.get("opstamp")):
                raise _unreadable("the engine listed a delete task of the index %s without "
                                  "its opstamp" % name, item)
            tasks.append({"opstamp": item["opstamp"],
                          "create_timestamp": item.get("create_timestamp"),
                          "query": item.get("delete_query")})
        return sorted(tasks, key=lambda task: task["opstamp"])

    def splits(self, name: str) -> List[Dict[str, Any]]:
        """The splits of the index that hold or will hold events:
        `[{"split_id", "state", "delete_opstamp", "create_timestamp", "num_docs"}]`.
        A split has had every delete task up to its `delete_opstamp`.

        A deletion counts as applied once no split of this list is behind its task, so
        an answer without the list, or with a split that cannot be read, is an
        EngineError and not an index without splits."""
        found = self._request("GET", "/indexes/%s/splits" % engine_index_id(name))
        items = found.get("splits") if isinstance(found, dict) else found
        if not isinstance(items, list):
            raise _unreadable("the engine did not list the splits of the index %s" % name,
                              found)
        splits = []
        for item in items:
            if not isinstance(item, dict):
                raise _unreadable("the engine listed a split of the index %s that cannot "
                                  "be read" % name, item)
            meta = item.get("split_metadata") if isinstance(item.get("split_metadata"), dict) \
                else item
            state = item.get("split_state") or meta.get("split_state") or "Published"
            if state == "MarkedForDeletion":
                continue
            # A split that names no delete task has had none. That reading keeps a
            # deletion waiting for the split; it can never close one.
            opstamp = meta.get("delete_opstamp")
            if opstamp is None:
                opstamp = 0
            elif not _whole(opstamp):
                raise _unreadable("the engine listed a split of the index %s whose "
                                  "delete_opstamp is not a whole number" % name, item)
            splits.append({"split_id": meta.get("split_id"), "state": state,
                           "delete_opstamp": opstamp,
                           "create_timestamp": meta.get("create_timestamp"),
                           "num_docs": meta.get("num_docs")})
        return splits

    def count_delete_query(self, name: str, query: str, start: Optional[int] = None,
                           end: Optional[int] = None, within: Any = None) -> int:
        """How many events a delete task with this query and time range would remove
        now. `within` is a query DSL filter the events must also match. The text is read
        by the parser the delete task uses (`query_string`, default operator AND).

        A deletion is closed when this is 0, so the number is the engine's exact total
        or an EngineError: an answer without a total, with a total that is a lower
        bound, or from a search that left a part of the index out, is not a count."""
        asked: Dict[str, Any] = {"query_string": {"query": query, "default_operator": "AND"}}
        if within is not None:
            asked = {"bool": {"filter": [within, asked]}}
        found = self.search([name], {"size": 0, "track_total_hits": True, "query": asked},
                            start, end)
        return _exact_total(found)

    def commit_timeout(self, name: str) -> float:
        """Seconds the engine may hold an accepted event before it is searchable: the
        `commit_timeout_secs` of the index, 60 (the engine's default) when the index
        does not set one. Read from the engine each time."""
        settings = self._index_config(name).get("indexing_settings") or {}
        value = settings.get("commit_timeout_secs")
        if isinstance(value, bool) or not isinstance(value, (int, float)) or value <= 0:
            return 60.0
        return float(value)


_PERIOD = re.compile(r"^\s*(\d+)\s*([a-zA-Z]+)\s*$")
_PERIOD_DAYS = {"s": 1.0 / 86400, "sec": 1.0 / 86400, "secs": 1.0 / 86400,
                "second": 1.0 / 86400, "seconds": 1.0 / 86400,
                "m": 1.0 / 1440, "min": 1.0 / 1440, "mins": 1.0 / 1440,
                "minute": 1.0 / 1440, "minutes": 1.0 / 1440,
                "h": 1.0 / 24, "hr": 1.0 / 24, "hrs": 1.0 / 24, "hour": 1.0 / 24,
                "hours": 1.0 / 24, "d": 1, "day": 1, "days": 1, "w": 7, "week": 7,
                "weeks": 7, "month": 30, "months": 30, "y": 365, "year": 365, "years": 365}


def retention_days_of(config: Dict[str, Any]) -> Optional[int]:
    """The retention period of a Quickwit index config in whole days (rounded up), or
    None when the config has none. Raises EngineError for a period it cannot read."""
    retention = (config or {}).get("retention")
    if not retention:
        return None
    period = retention.get("period") if isinstance(retention, dict) else None
    found = _PERIOD.match(period) if isinstance(period, str) else None
    unit = _PERIOD_DAYS.get(found.group(2).lower()) if found else None
    if unit is None:
        raise EngineError("cannot read the retention period %r of the index" % (period,))
    days = int(found.group(1)) * unit
    return max(1, int(days) if days == int(days) else int(days) + 1)
