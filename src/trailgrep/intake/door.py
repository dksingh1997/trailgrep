"""What the three doors share: who is sending, reading the body, storing the events.

Every door ends in the same place as the HTTP push and the Splunk HEC receivers: the
receiver of a push connection (`trailgrep.connections.push.Receivers`). The token is
checked there, the receiver's source type decides how a line is parsed there, and the
events are written to object storage there before the sender gets its answer. This
module only translates: other ways to carry the token in, the doors' own errors out.

The token is never logged and never put in an error message.
"""

from __future__ import annotations

import base64
from typing import Any, Dict, List, Mapping, Optional, Tuple

from trailgrep.connections.push import NOT_WRITABLE
from trailgrep.connections.receivers import GZIP_MAGIC, PushRejected, decode_body
from trailgrep.connections.senders import MAX_BODY_BYTES

from .errors import DoorRejected

RETRY_SECONDS = 5


def connections(app: Any) -> Any:
    """The connections service, or a 503 that says the sender should try again."""
    service = getattr(app, "services", {}).get("connections")
    if service is None:
        raise DoorRejected(503, "service_unavailable",
                           "The part of Trailgrep that stores pushed events is not running "
                           "in this process yet. Send the request again in a moment.",
                           RETRY_SECONDS)
    return service


def token_headers(headers: Mapping[str, str]) -> Mapping[str, str]:
    """The headers with an `Authorization: ApiKey ...` rewritten as a bearer token.

    Elasticsearch clients send `ApiKey base64(id:api_key)`; the api_key part is the
    receiver token and the id may be anything. A value that is not base64 of `id:key`
    is taken as the token itself, so `ApiKey <token>` works too. Bearer, Splunk, Basic
    (the password) and `X-Trailgrep-Token` are read by the receivers as they are.
    """
    header = (headers.get("authorization") or "").strip()
    scheme, _, rest = header.partition(" ")
    rest = rest.strip()
    if scheme.lower() != "apikey" or not rest:
        return headers
    token = rest
    try:
        decoded = base64.b64decode(rest.encode("ascii"), validate=True).decode("utf-8")
    except (ValueError, UnicodeError):
        decoded = ""
    if ":" in decoded and decoded.partition(":")[2]:
        token = decoded.partition(":")[2]
    changed: Dict[str, str] = dict(headers)
    changed["authorization"] = "Bearer %s" % (token,)
    return changed


def authorize(app: Any, headers: Mapping[str, str], receiver_id: Optional[str] = None,
              query: Optional[Mapping[str, str]] = None) -> Tuple[Any, Any, Any]:
    """`(connections service, connection, collect rule)` for a push request.

    Raises `DoorRejected`: 401 when no token was sent or the token is not the one of
    this receiver, 503 when the connection is paused or the service is not running.
    """
    service = connections(app)
    try:
        connection, collect = service.receivers.authorize(token_headers(headers),
                                                          receiver_id, query)
    except PushRejected as err:
        raise rejected(err)
    return service, connection, collect


def rejected(err: PushRejected) -> DoorRejected:
    """The receivers' refusal in a door's terms. A wrong token is 401 here: OTLP and
    Elasticsearch clients treat 401 as "fix the credentials", which is the right
    advice, and both stop retrying on it."""
    status = 401 if err.status == 403 else err.status
    code = "unauthenticated" if status == 401 else err.code
    retry = RETRY_SECONDS if status in (429, 503) else None
    return DoorRejected(status, code, err.message, retry)


def body(headers: Mapping[str, str], raw: bytes, limit: int = MAX_BODY_BYTES) -> bytes:
    """The request body, gunzipped when it still is gzip.

    The HTTP server inflates a `Content-Encoding: gzip` body before the handler sees
    it and leaves the header in place, while a request dispatched in process arrives
    as it was sent. So the header alone does not say whether the bytes are still
    compressed; the gzip magic number does. Raises `DoorRejected` (400, 413, 415).
    """
    encoding = (headers.get("content-encoding") or "").strip().lower()
    still_gzip = raw[:2] == GZIP_MAGIC
    if encoding in ("gzip", "x-gzip") and not still_gzip:
        encoding = ""  # already inflated on the way in
    try:
        return decode_body(raw, "gzip" if still_gzip else encoding, limit)
    except PushRejected as err:
        raise rejected(err)


def keep(service: Any, connection: Any, collect: Any, records: List[Dict[str, Any]],
         size: int, receiver: str = "push", unwritable: Optional[List[int]] = None,
         numbers: Optional[List[int]] = None) -> int:
    """Store the records as the receivers do for an HTTP push. Returns how many were
    kept. Raises `DoorRejected` 503 when storage refuses; nothing is half-written.

    A record that can never be written (text UTF-8 cannot hold) is left out and listed
    in the connection's rejected records under `receiver`, and the others are stored;
    `unwritable` gets its position in `records`, from 0. `numbers`: the number each
    record has for its sender, from 1, for that list."""
    try:
        return service.receivers._keep(connection, collect, records, size, receiver,
                                       numbers, unwritable)
    except PushRejected as err:
        raise rejected(err)


def receiver(app: Any, receiver_id: str) -> Tuple[Any, Any, Any]:
    """`(connections service, connection, collect rule)` of a receiver, by its id and
    without a token: for the syslog listeners, which are bound to a receiver when they
    are created. Raises `DoorRejected`: 404 when the receiver or its connection is
    gone, 503 when the connection is paused."""
    service = connections(app)
    collect = service.store.find("collect_rules", receiver_id) \
        if isinstance(receiver_id, str) else None
    if collect is None or collect.body.get("mode") != "push":
        raise DoorRejected(404, "receiver_not_found",
                           "There is no push receiver with the id %s. Create a push "
                           "connection (POST /v1/connections with \"method\": \"push\") "
                           "and use the id of its receiver." % (receiver_id,))
    owners = service.store.list("connections", {"collect_rule_id": collect.id},
                                limit=1).items
    if not owners:
        raise DoorRejected(404, "receiver_not_found",
                           "The receiver %s belongs to no connection any more. Create a "
                           "push connection and use the id of its receiver."
                           % (receiver_id,))
    connection = owners[0]
    if connection.body.get("status") == "paused":
        raise DoorRejected(503, "paused",
                           "The connection %s is paused, so nothing is stored. Resume it "
                           "with POST /v1/connections/%s/resume."
                           % (connection.id, connection.id), RETRY_SECONDS)
    return service, connection, collect


__all__ = ["NOT_WRITABLE", "authorize", "body", "connections", "keep", "receiver", "rejected",
           "token_headers"]
