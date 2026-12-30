"""Rejected records: what a connection could not use, kept so that somebody can look.

A record ingest cannot use is counted (`bad_records`) and the rest of the file is
indexed. The count says that something is wrong, not what. This module keeps the last
such records of each connection, in the table `connection_rejects` of `state.py`:

    captured  a record the format reader refused (a line that is not JSON, a JSON value
              that is not an object, a CSV row with too many cells, a line the source's
              parser raised on), with the start of its text;
              an object that could not be read to its end, once it is given up on;
              events the search engine refused, as one entry per minute and index with
              a count, because the engine says how many and not which;
              an item a push receiver refused, with the start of its text, and a push
              request that was refused as a whole after its token was accepted;
              a pushed event or a listener's line that can never be written to storage
              (text UTF-8 cannot hold), which is left out while the others are stored
    not       an event that got a fallback time; a record a transform step raised on
              (the step is skipped and the event is indexed); a record that `filter`,
              `drop`, `sample` or `dedupe` removed on purpose; a push request with a
              missing or wrong token (it belongs to no connection)

Bounds. `MAX_ENTRIES` entries per connection, `TEXT_BYTES` bytes of each record,
`KEEP_SECONDS` of age. Of one object, or one push request, the first `PER_OBJECT`
refused records are kept with their text; the others become one entry per reason with
a count.

Masking. A refused record has no fields, so only the masks that work on raw text can
be applied to it: `trailgrep.ingest.transforms.TextMask`. A connection with a step that
hides whole fields keeps no text at all, and so does one with `keep_rejects: false`.
Text is masked where it is read (in a worker process too), before it comes here, and
once more on the way out when the connection's masks have changed since.

Nothing here writes record text to the log.
"""

from __future__ import annotations

import hashlib
import json
from typing import Any, Dict, Iterable, List, Mapping, Optional, Tuple

from trailgrep.ingest import FAILED
from trailgrep.ingest.formats import (CSV_ERROR, CSV_EXTRA_CELLS, INVALID_JSON, LINE_NOT_PARSED,
                                   NOT_AN_OBJECT)
from trailgrep.ingest.transforms import MASKED, NO_TEXT, REJECT_TEXT_BYTES, WITHHELD, TextMask

from .checks import scrub
from .errors import bad
from .ingestrules import effective_steps
from .metering import rfc3339
from .state import KEEP_REJECT_SECONDS, REJECTS_KEPT

MAX_ENTRIES = REJECTS_KEPT           # entries kept per connection
PER_OBJECT = 100                     # records of one object or push request kept with text
TEXT_BYTES = REJECT_TEXT_BYTES       # bytes kept of one record
KEEP_SECONDS = KEEP_REJECT_SECONDS   # seven days
DAY = 86400.0
TOP_REASONS = 3
MERGE_SECONDS = 60                   # entries without a record of their own: one per minute
DETAIL_CHARS = 300

# Reason codes besides the ones the format readers give (`trailgrep.ingest.formats`).
EMPTY_OBJECT = "empty_object"
RECORD_TOO_LARGE = "record_too_large"
RECORD_NOT_WRITABLE = "record_not_writable"
OBJECT_UNREADABLE = "object_unreadable"
ENGINE_REJECTED = "engine_rejected"
REQUEST_REFUSED = "request_refused"

REASONS: Dict[str, str] = {
    INVALID_JSON: "The record is not valid JSON.",
    NOT_AN_OBJECT: "The record is valid JSON but not an object, so it has no fields.",
    CSV_EXTRA_CELLS: "The row has more cells than the header has columns.",
    CSV_ERROR: "The CSV reader could not read the row.",
    LINE_NOT_PARSED: "The line parser of the source type could not read the line.",
    EMPTY_OBJECT: "The record is an empty JSON object.",
    RECORD_TOO_LARGE: "The record is larger than one pushed event may be.",
    RECORD_NOT_WRITABLE: "The record holds text that cannot be written as UTF-8 (half of "
                         "a surrogate pair, such as a cut emoji) or a value that cannot "
                         "be written as JSON.",
    OBJECT_UNREADABLE: "The object could not be read to its end.",
    ENGINE_REJECTED: "The search engine refused events.",
    REQUEST_REFUSED: "A push request was refused as a whole.",
}

# `text_status` of an entry, besides `stored`, `masked`, `withheld` and `none`.
OFF = "off"          # the connection has `keep_rejects: false`
HIDDEN = "hidden"    # the caller may not read all of the connection's index

_NO_REPLAY = "Single records cannot be replayed. "
REPLAY_OBJECT = (_NO_REPLAY + "Correct the format or the transforms, then read the whole "
                 "object again: create an index rule for the same prefix that writes to a "
                 "new index (POST /v1/index-rules) and start a backfill of it (POST "
                 "/v1/backfills). A backfill of this connection skips an object it has "
                 "read; it reads it again only when the object gave no event at all.")
REPLAY_PUSH = (_NO_REPLAY + "Trailgrep keeps nothing of a refused push record but the text "
               "shown here. Correct the sender and send the record again.")
REPLAY_BUFFER = (_NO_REPLAY + "The record was collected once and is not fetched from the "
                 "source again.")
REPLAY_ENGINE = (_NO_REPLAY + "The engine does not say which events it refused. Once the "
                 "cause is corrected, read the objects of that time again into a new "
                 "index: create an index rule for the same prefix that writes to a new "
                 "index (POST /v1/index-rules) and start a backfill of it (POST "
                 "/v1/backfills).")

#: (index rule id, its version) -> the TextMask of its transforms.
_MASKS: Dict[Tuple[str, int], TextMask] = {}
_WITHHOLD = TextMask([{"type": "hash"}])   # for a connection whose masks cannot be known


def empty_summary() -> Dict[str, Any]:
    """The `rejects` part of the view of a connection that has no kept entry."""
    return {"count_24h": 0, "last_at": None, "top_reasons": []}


def keeps_text(body: Mapping[str, Any]) -> bool:
    """False for a connection that was saved with `keep_rejects: false`."""
    return body.get("keep_rejects") is not False


def read_option(body: Mapping[str, Any]) -> Optional[bool]:
    """`keep_rejects` of a request body: True, False, or None when it was not sent."""
    wanted = body.get("keep_rejects")
    if wanted is None or isinstance(wanted, bool):
        return wanted
    raise bad("`keep_rejects` must be true or false. With false, Trailgrep still lists the "
              "records this connection could not use, but never keeps their text.",
              field="keep_rejects")


def mask_of(svc: Any, body: Mapping[str, Any]) -> TextMask:
    """The `TextMask` of a connection's index rule as it is saved now."""
    rule = svc.store.find("index_rules", body.get("index_rule_id") or "")
    if rule is None:
        return _WITHHOLD
    slot = (rule.id, rule.version)
    found = _MASKS.get(slot)
    if found is None:
        try:
            found = TextMask(effective_steps(rule.body.get("transforms")) or ())
        except Exception:  # noqa: BLE001 - steps that cannot be read hide nothing: keep nothing
            found = _WITHHOLD
        if len(_MASKS) >= 512:
            _MASKS.clear()
        _MASKS[slot] = found
    return found


def _digest(text: str) -> str:
    return hashlib.sha256(text.encode("utf-8", "replace")).hexdigest()[:32]


def _with_text(body: Dict[str, Any], keep_text: bool, text: Optional[str], status: str,
               truncated: bool, signature: str) -> Dict[str, Any]:
    """Put the text of a record on an entry, or the reason there is none."""
    if not keep_text:
        body["text_status"] = OFF
    elif text is None:
        body["text_status"] = status if status in (WITHHELD, NO_TEXT) else NO_TEXT
    else:
        body.update(text=text, text_status=status, truncated=bool(truncated), mask=signature)
    return body


def refused_of(result: Any, max_attempts: int, key: Optional[str] = None) -> Any:
    """What the outcome of one object (`trailgrep.ingest.ObjectResult`) says was refused,
    as plain values that can cross a process boundary: `(key, etag, rejects, more,
    failure)`, or None when there is nothing to keep.

    failure: why the object could not be read, once it will not be tried again.
    key: the name to keep it under, for a piece of an object.
    """
    failure = None
    if result.status == FAILED and result.attempts >= max_attempts:
        failure = (result.error or "the object could not be read", result.attempts)
    if not (result.rejects or result.more_rejects or failure):
        return None
    return (key or result.key, result.etag, list(result.rejects), dict(result.more_rejects),
            failure)


class Keeper(object):
    """Collects what one run refused for one connection and writes it in few
    transactions. Never raises: keeping a rejected record must not fail a run.

    body: the connection. mask: the `TextMask` of its rule, as the run compiled it.
    secrets: values that must not appear in the words of an entry.
    """

    def __init__(self, svc: Any, connection_id: str, body: Mapping[str, Any],
                 mask: Optional[TextMask] = None, secrets: Iterable[Any] = ()):
        self.svc = svc
        self.connection_id = connection_id
        self.keep_text = keeps_text(body)
        self.source_type = str(body.get("source_type") or "")
        self.mask = mask or _WITHHOLD
        self.secrets = [value for value in secrets if isinstance(value, str)]
        self.rows: List[Any] = []

    def _by(self, code: str, fmt: Optional[str]) -> str:
        if code == LINE_NOT_PARSED:
            return "parser:%s" % (self.source_type,)
        return "format:%s" % (fmt,) if fmt else "format"

    def result(self, result: Any, max_attempts: int) -> None:
        """Take what one ObjectResult refused, and let go of its text."""
        found = refused_of(result, max_attempts)
        result.rejects, result.more_rejects = [], {}
        if found is not None:
            self.take([found])

    def take(self, refused: Iterable[Any]) -> None:
        """Take `refused_of` values. An object that is read a second time gives the
        same entries, which the table then ignores."""
        try:
            now = self.svc.now()
            signature = self.mask.signature
            for key, etag, rejects, more, failure in refused or ():
                base = "o|%s|%s|" % (key, etag)
                first = rejects[0][1] if rejects else None   # the format of the object
                for number, (code, fmt, line, offset, text, status, truncated) \
                        in enumerate(rejects):
                    body: Dict[str, Any] = {"object": key, "by": self._by(code, fmt)}
                    if line is not None:
                        body["line"] = line
                    if offset is not None:
                        body["offset"] = offset
                    _with_text(body, self.keep_text, text, status, truncated, signature)
                    self.rows.append((now, code, 1, body, _digest(base + str(number)), False))
                for code, count in sorted(more.items()):
                    self.rows.append((now, code, count,
                                      {"object": key, "by": self._by(code, first),
                                       "kind": "more", "text_status": NO_TEXT},
                                      _digest(base + "more|" + code), False))
                if failure:
                    self.rows.append((now, OBJECT_UNREADABLE, 1, {
                        "object": key, "by": "reader", "kind": "object",
                        "attempts": int(failure[1] or 0), "text_status": NO_TEXT,
                        "detail": self._words(failure[0])},
                        _digest(base + "unreadable"), False))
            if len(self.rows) >= MAX_ENTRIES:
                self.flush()
        except Exception as err:  # noqa: BLE001 - see the class text
            self._lost(err)

    def _words(self, error: Any) -> Optional[str]:
        """The reader's error for an entry. It can quote a few bytes of the object, so
        it is treated like record text: masked, or left out where text is not kept."""
        if not self.keep_text:
            return None
        kept, _status, _cut = self.mask.keep(scrub(error, self.secrets), limit=DETAIL_CHARS)
        return kept

    def flush(self) -> None:
        rows, self.rows = self.rows, []
        if not rows:
            return
        try:
            self.svc.state.add_rejects(self.connection_id, rows)
        except Exception as err:  # noqa: BLE001 - see the class text
            self._lost(err)

    def _lost(self, err: BaseException) -> None:
        self.rows = []
        # The class of the error only: its text could quote a record.
        self.svc.app.log("connections: rejected records of %s were not kept (%s)"
                         % (self.connection_id, type(err).__name__))


def _write(svc: Any, connection_id: str, rows: List[Any]) -> None:
    if not rows:
        return
    try:
        svc.state.add_rejects(connection_id, rows)
    except Exception as err:  # noqa: BLE001 - never fail a request or a run over this
        svc.app.log("connections: rejected records of %s were not kept (%s)"
                    % (connection_id, type(err).__name__))


def engine_refused(svc: Any, connection_id: str, index: str, count: int,
                   now: Optional[float] = None) -> None:
    """The engine accepted a request and refused `count` events of it. It does not say
    which, so this is one entry per minute and index, with the count and no text."""
    if not connection_id or count <= 0:
        return
    now = svc.now() if now is None else float(now)
    _write(svc, connection_id, [(
        now, ENGINE_REJECTED, int(count),
        {"by": "engine", "kind": "engine", "index": index, "text_status": NO_TEXT},
        _digest("e|%s|%d" % (index, now // MERGE_SECONDS)), True)])


def push_refused(svc: Any, connection: Any, receiver: str, refused: Iterable[Any]) -> None:
    """Items of one push request the receiver refused: `(item number from 1, code,
    text or None)` each, as `receivers.parse_json_events` reports them."""
    refused = list(refused or ())
    if not refused:
        return
    try:
        keep_text = keeps_text(connection.body)
        mask = mask_of(svc, connection.body)
        now = svc.now()
        rows: List[Any] = []
        more: Dict[str, int] = {}
        for number, code, text in refused:
            if len(rows) >= PER_OBJECT:
                more[code] = more.get(code, 0) + 1
                continue
            body: Dict[str, Any] = {"receiver": receiver, "record": int(number),
                                    "by": "receiver:%s" % (receiver,)}
            kept, status, truncated = mask.keep(text) if keep_text else (None, OFF, False)
            _with_text(body, keep_text, kept, status, truncated, mask.signature)
            rows.append((now, code, 1, body, None, False))
        for code, count in sorted(more.items()):
            rows.append((now, code, count, {"receiver": receiver, "kind": "more",
                                            "by": "receiver:%s" % (receiver,),
                                            "text_status": NO_TEXT}, None, False))
    except Exception as err:  # noqa: BLE001 - the request is answered all the same
        svc.app.log("connections: rejected records of %s were not kept (%s)"
                    % (connection.id, type(err).__name__))
        return
    _write(svc, connection.id, rows)


def collected_refused(svc: Any, connection: Any, by: str, refused: Iterable[Any],
                      more: Optional[Mapping[str, int]] = None) -> None:
    """Events that a pull or a stream connection collected and could not keep: `(code,
    text or None)` each. by: what refused them (`buffer`, for an event that cannot be
    written to a buffer object). more: how many others there were of each code, that
    are counted and not kept.

    An event that is collected a second time (a poll that is asked for again, a
    stretch of a stream that is read again) gives the same entry, which the table
    then ignores. Never raises."""
    refused = list(refused or ())
    counts = dict(more or {})
    if not refused and not counts:
        return
    try:
        keep_text = keeps_text(connection.body)
        mask = mask_of(svc, connection.body)
        now = svc.now()
        rows: List[Any] = []
        for code, text in refused:
            if len(rows) >= PER_OBJECT:
                counts[code] = counts.get(code, 0) + 1
                continue
            body: Dict[str, Any] = {"by": by}
            kept, status, truncated = mask.keep(text) if keep_text else (None, OFF, False)
            _with_text(body, keep_text, kept, status, truncated, mask.signature)
            rows.append((now, code, 1, body,
                         _digest("c|%s|%s|%s" % (by, code, text)) if text is not None
                         else None, False))
        for code, count in sorted(counts.items()):
            if count > 0:
                rows.append((now, code, count, {"by": by, "text_status": NO_TEXT},
                             None, False))
    except Exception as err:  # noqa: BLE001 - the run goes on all the same
        svc.app.log("connections: rejected records of %s were not kept (%s)"
                    % (connection.id, type(err).__name__))
        return
    _write(svc, connection.id, rows)


def request_refused(svc: Any, connection: Any, receiver: str, message: str,
                    record: Optional[int] = None) -> None:
    """A push request that was refused as a whole after its token was accepted. One
    entry per minute for each reason, with a count; never any text of the request.
    The words are the receiver's own answer to the sender. Never raises."""
    try:
        now = svc.now()
        words = scrub(message, [])[:DETAIL_CHARS]
        body: Dict[str, Any] = {"receiver": receiver, "by": "receiver:%s" % (receiver,),
                                "kind": "request", "detail": words, "text_status": NO_TEXT}
        if record is not None:
            body["record"] = int(record)
        rows = [(now, REQUEST_REFUSED, 1, body,
                 _digest("r|%s|%s|%d" % (receiver, words, now // MERGE_SECONDS)), True)]
    except Exception as err:  # noqa: BLE001 - the sender still gets the receiver's answer
        svc.app.log("connections: rejected records of %s were not kept (%s)"
                    % (connection.id, type(err).__name__))
        return
    _write(svc, connection.id, rows)


# -- reading ---------------------------------------------------------------------------


def summaries(svc: Any, connection_ids: Iterable[str],
              now: Optional[float] = None) -> Dict[str, Dict[str, Any]]:
    """The `rejects` part of a connection view, for many connections with one query:
    `{connection id: {"count_24h", "last_at", "top_reasons"}}`. A connection without
    entries is not in the result; `empty_summary()` is what it shows.

    count_24h: records the kept entries of the last 24 hours stand for. last_at: when
    the newest kept entry was made. top_reasons: the reasons with the most records in
    the last 24 hours, at most `TOP_REASONS`.
    """
    now = svc.now() if now is None else float(now)
    found = svc.state.reject_summaries(connection_ids, now - KEEP_SECONDS, now - DAY)
    out: Dict[str, Dict[str, Any]] = {}
    for ident, rows in found.items():
        recent = sorted((row for row in rows if row[1] > 0),
                        key=lambda row: (-row[1], row[0]))
        out[ident] = {
            "count_24h": sum(row[1] for row in recent),
            "last_at": rfc3339(max(row[2] for row in rows)),
            "top_reasons": [{"reason": reason, "message": REASONS.get(reason, reason),
                             "count": count}
                            for reason, count, _newest in recent[:TOP_REASONS]]}
    return out


def summary(svc: Any, connection_id: str, now: Optional[float] = None) -> Dict[str, Any]:
    """`summaries` for one connection."""
    return summaries(svc, [connection_id], now).get(connection_id) or empty_summary()


def _message(reason: str, count: int, body: Mapping[str, Any]) -> str:
    words = REASONS.get(reason, reason)
    kind = body.get("kind")
    detail = body.get("detail")
    if kind == "more":
        return ("%s %d more record(s) of this %s were refused for this reason. Only the "
                "first %d are kept with their text."
                % (words, count, "request" if body.get("receiver") else "object",
                   PER_OBJECT))
    if kind == "object":
        return ("%s%s Trailgrep tried %d time(s) and gave up. Events before the damage are "
                "indexed; the records after it are missing."
                % (words, " %s." % (detail.rstrip("."),) if detail else "",
                   int(body.get("attempts") or 1)))
    if kind == "engine":
        return ("The search engine refused %d event(s) sent to the index %s in one minute. "
                "It reports how many, not which ones, so there is no text to show."
                % (count, body.get("index")))
    if kind == "request":
        return ("%s %s%s" % (words, detail or "",
                             " This happened %d times in one minute." % (count,)
                             if count > 1 else "")).strip()
    return words


def _replay(method: Any, body: Mapping[str, Any]) -> Dict[str, Any]:
    if body.get("kind") == "engine":
        text = REPLAY_ENGINE if method == "s3" else REPLAY_BUFFER
    elif body.get("receiver"):
        text = REPLAY_PUSH
    elif method == "s3":
        text = REPLAY_OBJECT
    elif method == "push":
        text = REPLAY_PUSH
    else:
        text = REPLAY_BUFFER
    return {"per_record": False, "text": text}


def entry(row: Mapping[str, Any], connection: Mapping[str, Any], mask: TextMask,
          show_text: bool = True) -> Dict[str, Any]:
    """One kept entry as the API shows it.

    row: from `RuntimeState.rejects`. connection: the connection's body. mask: its
    `TextMask` now; text that was kept under other masks goes through it once more.
    show_text: False for a caller who may not read everything in the connection's index.
    """
    body = row["body"]
    text = body.get("text")
    status = body.get("text_status") or NO_TEXT
    truncated = bool(body.get("truncated"))
    if text is not None:
        if not keeps_text(connection):
            text, status = None, OFF
        elif not show_text:
            text, status = None, HIDDEN
        elif (body.get("mask") or "") != mask.signature:
            text, again, cut = mask.keep(text, cut=truncated)
            if text is None:
                status = WITHHELD
            else:
                status = MASKED if again == MASKED else status
                truncated = truncated or cut
    if text is None:
        truncated = False
    if not show_text and body.get("kind") == "object":
        # The reader's own words can quote a few bytes of the object.
        body = {name: value for name, value in body.items() if name != "detail"}
    return {
        "id": str(row["seq"]), "at": rfc3339(row["at"]), "reason": row["reason"],
        "message": _message(row["reason"], int(row["count"]), body),
        "count": int(row["count"]), "object": body.get("object"),
        "receiver": body.get("receiver"), "line": body.get("line"),
        "offset": body.get("offset"), "record": body.get("record"),
        "refused_by": body.get("by"), "text": text, "text_status": status,
        "truncated": truncated, "replay": _replay(connection.get("method"), body)}


def page(svc: Any, record: Any, limit: int = 50, cursor: Optional[str] = None,
         reason: Optional[str] = None, show_text: bool = True) -> Dict[str, Any]:
    """`GET /v1/connections/{id}/rejects`: the kept entries, the newest first, as
    `{"items", "next", "total"}`. reason: only entries with this reason code."""
    if reason is not None and reason not in REASONS:
        raise bad("`reason` must be one of %s." % (", ".join(sorted(REASONS)),),
                  field="reason", allowed=sorted(REASONS))
    before = None
    if cursor not in (None, ""):
        try:
            before = int(str(cursor))
        except ValueError:
            raise bad("`cursor` must be the `next` value of the page before.",
                      field="cursor")
    limit = max(1, min(MAX_ENTRIES, int(limit)))
    since = svc.now() - KEEP_SECONDS
    rows = svc.state.rejects(record.id, since, limit + 1, before, reason)
    more = len(rows) > limit
    rows = rows[:limit]
    mask = mask_of(svc, record.body)
    return {"items": [entry(row, record.body, mask, show_text) for row in rows],
            "next": str(rows[-1]["seq"]) if more else None,
            "total": svc.state.count_rejects(record.id, since, reason)}


def clear(svc: Any, record: Any, body: Any) -> Dict[str, Any]:
    """`DELETE /v1/connections/{id}/rejects`: drop every kept entry. Like deleting the
    connection, it needs the connection's name in the body as a confirmation; without
    it, or with another name, the 400 carries `expected`: the exact body to send."""
    name = body.get("name") if isinstance(body, dict) else None
    expected = {"name": record.body.get("name")}
    send = json.dumps(expected)
    if not isinstance(name, str) or not name:
        raise bad("Nothing was cleared. Clearing the rejected records of a connection "
                  "needs its name as a confirmation: send DELETE /v1/connections/%s/rejects "
                  "with the JSON body %s." % (record.id, send),
                  field="name", reason="confirmation_required", expected=expected)
    if name != record.body.get("name"):
        raise bad("Nothing was cleared: the name %s is not this connection's name. Send "
                  "DELETE /v1/connections/%s/rejects with the JSON body %s (the name is "
                  "case-sensitive)." % (json.dumps(name), record.id, send),
                  field="name", reason="confirmation_mismatch", expected=expected)
    return {"cleared": svc.state.clear_rejects(record.id), "id": record.id, "name": name}


def settle(svc: Any, record: Any) -> int:
    """After a connection was changed: make what is already kept obey it. With
    `keep_rejects: false` every kept text is removed; otherwise text that was kept
    under other masks is masked again, or removed when the masks now hide whole
    fields. Returns how many entries were rewritten."""
    keep_text = keeps_text(record.body)
    mask = mask_of(svc, record.body)

    def change(body: Dict[str, Any]) -> bool:
        if not keep_text:
            had_text = body.get("text") is not None
            words = body.get("kind") == "object" and body.get("detail") is not None
            if had_text:
                body["text_status"] = OFF
                for name in ("text", "truncated", "mask"):
                    body.pop(name, None)
            if words:   # the reader's error can quote a few bytes of the object
                body.pop("detail", None)
            return bool(had_text or words)
        if body.get("text") is None or (body.get("mask") or "") == mask.signature:
            return False
        text, again, cut = mask.keep(body["text"], cut=bool(body.get("truncated")))
        if text is None:
            for name in ("text", "truncated", "mask"):
                body.pop(name, None)
            body["text_status"] = WITHHELD
        else:
            body.update(text=text, mask=mask.signature,
                        truncated=bool(body.get("truncated")) or cut)
            if again == MASKED:
                body["text_status"] = MASKED
        return True
    try:
        return svc.state.rewrite_rejects(record.id, change)
    except Exception as err:  # noqa: BLE001 - `entry` applies the same on the way out
        svc.app.log("connections: rejected records of %s were not rewritten (%s)"
                    % (record.id, type(err).__name__))
        return 0


__all__ = ["DAY", "EMPTY_OBJECT", "ENGINE_REJECTED", "HIDDEN", "KEEP_SECONDS", "Keeper",
           "MAX_ENTRIES", "OBJECT_UNREADABLE", "OFF", "PER_OBJECT", "REASONS",
           "RECORD_NOT_WRITABLE", "RECORD_TOO_LARGE", "REQUEST_REFUSED", "TEXT_BYTES", "clear",
           "collected_refused", "empty_summary",
           "engine_refused", "entry", "keeps_text", "mask_of", "page", "push_refused",
           "read_option", "refused_of", "request_refused", "settle", "summaries", "summary"]
