"""An Elasticsearch bulk-compatible door, for tools that only speak to Elasticsearch.

    base: /v1/collect/elastic/{receiver_id}

    GET  /                    what a client asks first: name, version, tagline
    HEAD /                    the same without a body (a liveness check)
    GET  /_cluster/health     green
    POST /_bulk               index and create actions
    POST /{index}/_bulk       the same, with a default index name
    GET  /_license, /_xpack   what Beats and Logstash ask before they send
    templates, ILM, data streams, pipelines, aliases   answered and ignored

It is a door, not a search engine. Nothing can be read back, updated or deleted through
it, and the index name a client sends does not choose where events go: the receiver's
connection does. The name is kept on the event as `elastic.index` (and a client's
`_id` as `elastic.id`), because `_index` is a reserved field name here.

What the clients need, read from their sources (see docs/site/ingestion/forwarders/
elastic.md for which tool needs what):

- `X-Elastic-Product: Elasticsearch` on every answer, a `version.number`,
  `version.build_flavor` "default" and the tagline;
- `GET /_license` with an active license;
- the bulk answer as compact JSON with the keys in the order `took`, `errors`,
  `items`; some clients look for the text `"errors":false,"items":[` before they
  parse anything;
- HTTP 200 for a bulk request even when single documents failed; each failed document
  has its own `status` and `error`.

A bulk action that is not `index` or `create` gets status 400 and an error that says
so; clients drop such a document instead of sending it for ever. A request that is not
bulk syntax at all is refused as a whole with 400.
"""

from __future__ import annotations

import binascii
import json
import os
import time
import uuid
from typing import Any, Dict, List, Mapping, Optional, Tuple

from trailgrep.connections.senders import MAX_BODY_BYTES, MAX_EVENT_BYTES, MAX_EVENTS
from trailgrep.core import jsondepth, jsonnumber

from . import door
from .errors import DoorRejected

#: The Elasticsearch version this door says it is. Clients choose their bulk dialect
#: from it: 8 and later means no document types.
VERSION = "8.19.0"
PRODUCT_HEADER = ("X-Elastic-Product", "Elasticsearch")
TAGLINE = "You Know, for Search"
CLUSTER_NAME = "trailgrep"
DEFAULT_INDEX = "trailgrep"
ACTIONS = ("index", "create", "update", "delete")
MAX_ERRORS = 1000  # items that carry an error text; later ones only carry the status

_NAMESPACE = uuid.UUID("6f1d7c1e-52b5-4b0a-9b7e-0d2c5a1f3e44")
_SHARDS = {"total": 1, "successful": 1, "failed": 0}
_ERROR_TYPES = {400: "illegal_argument_exception", 401: "security_exception",
                404: "resource_not_found_exception", 413: "content_too_long_exception",
                415: "illegal_argument_exception", 429: "es_rejected_execution_exception",
                503: "status_exception"}

# Calls a client makes while it sets itself up. Reads say "nothing here"; writes are
# acknowledged and forgotten.
_SETUP = ("_index_template", "_template", "_component_template", "_ilm", "_data_stream",
          "_alias", "_aliases", "_ingest", "_cat", "_nodes", "_cluster/settings",
          "_lifecycle")

Reply = Tuple[int, bytes, List[Tuple[str, str]]]


class BulkError(ValueError):
    """The bulk request as a whole cannot be used."""

    def __init__(self, reason: str, status: int = 400,
                 kind: str = "illegal_argument_exception"):
        ValueError.__init__(self, reason)
        self.reason = reason
        self.status = status
        self.kind = kind


class Bulk(object):
    """A parsed bulk request: the events to store and the answer for every action."""

    def __init__(self) -> None:
        self.events: List[Dict[str, Any]] = []
        self.items: List[Dict[str, Any]] = []
        self.errors = 0

    def created(self) -> List[Tuple[int, Dict[str, Any]]]:
        """`(number of the action from 1, its answer)` for each action whose document
        is in `events`, in the order of `events`."""
        return [(number, answer) for number, item in enumerate(self.items, 1)
                for answer in item.values() if answer.get("status") == 201]

    def refuse(self, positions: List[int], reason: str) -> None:
        """The documents at these positions of `events` were not stored after all:
        their actions answer 400 with the reason, and the others stay created."""
        created = self.created()
        for position in positions:
            if position >= len(created):
                continue
            answer = created[position][1]
            for name in ("_version", "result", "_shards", "_seq_no", "_primary_term"):
                answer.pop(name, None)
            self.errors += 1
            answer["status"] = 400
            answer["error"] = {"type": "mapper_parsing_exception", "reason": reason}

    def response(self, took: int = 0) -> bytes:
        """The bulk answer: compact, keys in the order clients look for."""
        return json.dumps({"took": int(took), "errors": bool(self.errors),
                           "items": self.items}, separators=(",", ":")).encode("utf-8")


def _name(value: Any) -> Optional[str]:
    if isinstance(value, bool) or value is None:
        return None
    if isinstance(value, (str, int)) and str(value) and len(str(value)) <= 512:
        return str(value)
    return None


def parse_bulk(data: bytes, default_index: Optional[str] = None,
               max_events: int = MAX_EVENTS,
               max_event_bytes: int = MAX_EVENT_BYTES) -> Bulk:
    """Read a bulk body: an action line, then for `index` and `create` the document.

    Raises `BulkError` when the body is not bulk syntax, or holds more than
    `max_events` actions. A document that cannot be used fails on its own.
    """
    bulk = Bulk()
    lines = data.split(b"\n")
    batch = binascii.hexlify(os.urandom(6)).decode("ascii")
    position = 0
    total = len(lines)
    while position < total:
        line = lines[position].strip()
        position += 1
        if not line:
            continue
        number = position
        try:
            action = jsondepth.loads(line)
        except (ValueError, RecursionError):
            raise BulkError("Malformed action/metadata line [%d]: it is not valid JSON. A "
                            "bulk body is one action line such as {\"index\":{}} followed "
                            "by one document line, each ending in a newline." % (number,))
        if not isinstance(action, dict) or len(action) != 1:
            raise BulkError("Malformed action/metadata line [%d]: expected one of "
                            "{\"index\":{...}} or {\"create\":{...}}. If this line is a "
                            "document, the action line before it is missing." % (number,))
        (verb, meta), = action.items()
        if verb not in ACTIONS:
            raise BulkError("Malformed action/metadata line [%d]: expected index or "
                            "create but found [%s]." % (number, str(verb)[:40]))
        if meta is None:
            meta = {}
        if not isinstance(meta, dict):
            raise BulkError("Malformed action/metadata line [%d]: the value of [%s] must "
                            "be an object, such as {\"%s\":{}}." % (number, verb, verb))
        if len(bulk.items) >= max_events:
            raise BulkError("The bulk request holds more than %d actions. Send smaller "
                            "batches." % (max_events,), 413, "content_too_long_exception")
        index = _name(meta.get("_index")) or _name(default_index)
        ident = _name(meta.get("_id"))
        document: Optional[bytes] = None
        if verb != "delete":
            while position < total and not lines[position].strip():
                position += 1
            if position >= total:
                raise BulkError("The action on line [%d] has no document line after it. "
                                "The body was cut off, or its last newline is missing."
                                % (number,))
            document = lines[position].strip()
            position += 1
        answer: Dict[str, Any] = {"_index": index or DEFAULT_INDEX,
                                  "_id": ident or "%s-%d" % (batch, len(bulk.items))}
        problem = _document(bulk, verb, index, ident, document, max_event_bytes)
        if problem is None:
            answer.update({"_version": 1, "result": "created", "_shards": _SHARDS,
                           "_seq_no": len(bulk.items), "_primary_term": 1, "status": 201})
        else:
            bulk.errors += 1
            answer["status"] = 400
            if bulk.errors <= MAX_ERRORS:
                answer["error"] = {"type": problem[0], "reason": problem[1]}
            else:
                answer["error"] = {"type": problem[0], "reason": "see the first errors"}
        bulk.items.append({verb: answer})
    return bulk


def _document(bulk: Bulk, verb: str, index: Optional[str], ident: Optional[str],
              document: Optional[bytes], max_event_bytes: int) -> Optional[Tuple[str, str]]:
    """Add the document of one action to the events. Returns `(error type, reason)`
    when the action cannot be accepted."""
    if verb in ("update", "delete"):
        return ("illegal_argument_exception",
                "The %s action is not supported: this endpoint takes new events and "
                "cannot change stored ones. Use the index or create action." % (verb,))
    assert document is not None
    if len(document) > max_event_bytes:
        return ("illegal_argument_exception",
                "The document is larger than %d KB, the most one event may be."
                % (max_event_bytes // 1024,))
    try:
        event = jsondepth.loads(document, None, jsonnumber.loads)
    except (ValueError, RecursionError):
        return ("mapper_parsing_exception",
                "The document is not valid JSON, so it was not stored.")
    if not isinstance(event, dict):
        return ("mapper_parsing_exception",
                "The document must be a JSON object, such as {\"message\": \"...\"}.")
    if not event:
        return ("mapper_parsing_exception", "The document is empty, so there is nothing "
                                            "to store.")
    kept = {name: value for name, value in (("index", index), ("id", ident))
            if value is not None}
    if kept:
        held = event.get("elastic")
        if held is None:
            event["elastic"] = kept
        elif isinstance(held, dict):
            for name, value in kept.items():
                held.setdefault(name, value)
    bulk.events.append(event)
    return None


# -- answers ----------------------------------------------------------------------------


def error_body(status: int, reason: str, kind: Optional[str] = None) -> bytes:
    """An error in Elasticsearch's shape; `reason` is the sentence that says what to
    fix."""
    kind = kind or _ERROR_TYPES.get(status, "status_exception")
    cause = {"type": kind, "reason": reason}
    return json.dumps({"error": {"root_cause": [cause], "type": kind, "reason": reason},
                       "status": status}, separators=(",", ":")).encode("utf-8")


def _json(value: Any, status: int = 200) -> Reply:
    return status, json.dumps(value, separators=(",", ":")).encode("utf-8"), [PRODUCT_HEADER]


def _refuse(status: int, reason: str, kind: Optional[str] = None,
            retry_after: Optional[int] = None) -> Reply:
    headers = [PRODUCT_HEADER]
    if status in (429, 503):
        headers.append(("Retry-After", str(int(retry_after or door.RETRY_SECONDS))))
    return status, error_body(status, reason, kind), headers


def cluster_uuid(receiver_id: str) -> str:
    """A stable id per receiver, in the 22-character form Elasticsearch uses."""
    import base64
    raw = uuid.uuid5(_NAMESPACE, receiver_id).bytes
    return base64.urlsafe_b64encode(raw).decode("ascii").rstrip("=")


def info(receiver_id: str) -> Dict[str, Any]:
    """The answer to `GET /`: what every client reads before it sends anything."""
    return {
        "name": CLUSTER_NAME,
        "cluster_name": CLUSTER_NAME,
        "cluster_uuid": cluster_uuid(receiver_id),
        "version": {
            "number": VERSION,
            "build_flavor": "default",
            "build_type": "tar",
            "build_hash": "0" * 40,
            "build_date": "2025-01-01T00:00:00.000000000Z",
            "build_snapshot": False,
            "lucene_version": "9.12.2",
            "minimum_wire_compatibility_version": "7.17.0",
            "minimum_index_compatibility_version": "7.0.0",
        },
        "tagline": TAGLINE,
    }


def health() -> Dict[str, Any]:
    return {"cluster_name": CLUSTER_NAME, "status": "green", "timed_out": False,
            "number_of_nodes": 1, "number_of_data_nodes": 1, "active_primary_shards": 0,
            "active_shards": 0, "relocating_shards": 0, "initializing_shards": 0,
            "unassigned_shards": 0, "delayed_unassigned_shards": 0,
            "number_of_pending_tasks": 0, "number_of_in_flight_fetch": 0,
            "task_max_waiting_in_queue_millis": 0,
            "active_shards_percent_as_number": 100.0}


def license_info(receiver_id: str) -> Dict[str, Any]:
    return {"license": {"status": "active", "uid": str(uuid.uuid5(_NAMESPACE, receiver_id)),
                        "type": "basic", "issue_date": "2025-01-01T00:00:00.000Z",
                        "issue_date_in_millis": 1735689600000, "max_nodes": 1000,
                        "max_resource_units": None, "issued_to": CLUSTER_NAME,
                        "issuer": CLUSTER_NAME, "start_date_in_millis": -1}}


def xpack_info(receiver_id: str) -> Dict[str, Any]:
    """`GET /_xpack`: lifecycle management is not there, so a client that asks whether
    it may use it is told no."""
    held = license_info(receiver_id)["license"]
    off = {"available": False, "enabled": False}
    return {"build": {"hash": "0" * 40, "date": "2025-01-01T00:00:00.000000000Z"},
            "license": {"uid": held["uid"], "type": "basic", "mode": "basic",
                        "status": "active"},
            "features": {"ilm": dict(off), "data_streams": dict(off), "slm": dict(off),
                         "security": {"available": True, "enabled": True}},
            "tagline": "You know, for X"}


def _is_setup(path: str) -> bool:
    return any(path == prefix or path.startswith(prefix + "/") for prefix in _SETUP)


def receive(app: Any, method: str, headers: Mapping[str, str], body: bytes,
            receiver_id: str, path: str = "", query: Optional[Mapping[str, str]] = None,
            index: Optional[str] = None) -> Reply:
    """Answer one request to the door: `(status, JSON body, headers)`.

    `path` is what follows the receiver id, without slashes at either end: "" for the
    root, "_bulk", "_cluster/health" and so on. `index` is the index name of
    `/{index}/_bulk`.
    """
    method = method.upper()
    path = path.strip("/")
    try:
        service, connection, collect = door.authorize(app, headers, receiver_id, query)
        if path == "_bulk" and method in ("POST", "PUT"):
            started = time.monotonic()
            data = door.body(headers, body, MAX_BODY_BYTES)
            bulk = parse_bulk(data, index)
            if not bulk.items:
                raise BulkError("The bulk request is empty. Send one action line such as "
                                "{\"index\":{}} and one document line per event.")
            if bulk.events:
                unwritable: List[int] = []
                door.keep(service, connection, collect, bulk.events, len(data), "elastic",
                          unwritable, [number for number, _ in bulk.created()])
                bulk.refuse(unwritable, "The document holds %s, so it was not stored. "
                                        "The other documents were." % (door.NOT_WRITABLE,))
            took = int((time.monotonic() - started) * 1000)
            return 200, bulk.response(took), [PRODUCT_HEADER]
    except BulkError as err:
        return _refuse(err.status, err.reason, err.kind)
    except DoorRejected as err:
        return _refuse(err.status, err.message, None, err.retry_after)
    if method in ("GET", "HEAD"):
        if path == "":
            return _json(info(receiver_id))
        if path == "_cluster/health":
            return _json(health())
        if path == "_license":
            return _json(license_info(receiver_id))
        if path == "_xpack":
            return _json(xpack_info(receiver_id))
        if _is_setup(path):
            return _json({})
        return _refuse(404, "This endpoint only takes events: POST /_bulk with index or "
                            "create actions. There is nothing to read at /%s; search the "
                            "events in Trailgrep instead." % (path,))
    if _is_setup(path):
        # Templates, lifecycle policies, pipelines and aliases mean nothing here. Saying
        # yes lets a client that insists on its setup get on with sending.
        return _json({"acknowledged": True})
    return _refuse(400, "%s /%s is not supported. This endpoint only takes events: POST "
                        "/_bulk (or /<index>/_bulk) with index or create actions."
                   % (method, path))


__all__ = ["Bulk", "BulkError", "PRODUCT_HEADER", "VERSION", "cluster_uuid", "error_body",
           "health", "info", "license_info", "parse_bulk", "receive", "xpack_info"]
