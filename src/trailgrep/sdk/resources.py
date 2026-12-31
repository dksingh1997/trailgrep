"""The groups of API operations on a `Client`: `client.rules`, `client.indexes` ...

One method per operation. A method returns the parsed JSON of the response. Lists come
back as one page, `{"items": [...], "next": cursor}`; every group with a list also has
`iter(...)`, which yields the items of all pages.

Parameters named `body`, `rule`, `draft` and so on are the JSON objects the API takes;
docs/spec/api.md and the route modules in `trailgrep/api/routes/` describe them.
"""

import base64
import urllib.parse
from typing import Any, Dict, Iterable, Iterator, List, Mapping, Optional, Sequence, Union

__all__ = ["quote", "Group"]


def quote(value: Any) -> str:
    """A value as one path segment."""
    return urllib.parse.quote(str(value), safe="")


def _clean(values: Mapping[str, Any]) -> Dict[str, Any]:
    """A mapping without its None values."""
    return {name: value for name, value in values.items() if value is not None}


def _page(limit: Optional[int], cursor: Optional[str], filters: Mapping[str, Any]
          ) -> Dict[str, Any]:
    return _clean(dict(filters, limit=limit, cursor=cursor))


def _indexes(index: Any) -> Any:
    """`index` as a request body takes it: text as it is, a sequence as a list."""
    if index is None or isinstance(index, str):
        return index or None
    return [str(name) for name in index] or None


def _names(values: Any) -> Any:
    """A selection (`rule_ids`, `severity` ...) as a list: one name, comma text or a
    sequence. None stays None."""
    if values is None:
        return None
    if isinstance(values, str):
        return [part.strip() for part in values.split(",") if part.strip()]
    return [str(value) for value in values]


class Group(object):
    """A set of operations that share a client."""

    def __init__(self, client: Any):
        self._client = client

    def _get(self, path: str, **query: Any) -> Any:
        return self._client.get(path, _clean(query) or None)

    def _iter(self, path: str, limit: Optional[int], filters: Mapping[str, Any],
              allow_partial: bool = False) -> Iterator[Any]:
        """The items of every page of a list. A list that is not whole raises, as
        `Client.paginate` describes, unless `allow_partial` is true."""
        return self._client.paginate(path, _clean(filters), limit,
                                     allow_partial=allow_partial)


# ------------------------------------------------------------------------------- query


class Query(Group):
    """Run queries. `client.query(text)` runs one and returns its rows.

    What the methods that take a query share:

    start, end: RFC 3339 text (`2026-12-24T10:00:00Z`), epoch seconds, `now`, or a time
        relative to now: a sign, a whole number and a unit, `-15m`, `-24h`, `-7d`, `-2w`,
        `-1y` (the units are `s`, `m`, `h`, `d`, `w` for 7 days and `y` for 365 days).
        `start="all"` is from the first event: no lower bound.
    index: the indexes to search: a name, a pattern (`aws-*`), several separated by
        commas, or a list of them. It means what `_index=(a b)` at the front of the
        query means; a query that names its indexes itself cannot also be sent with it.
    """

    def __call__(self, text: str, start: Any = None, end: Any = None, limit: int = 100,
                 max_scan: Optional[int] = None, index: Any = None,
                 allow_partial: bool = False) -> Any:
        """Run a query and wait. Returns `Rows`: a list of dicts with `columns` and
        `meta`. `rows.more` is true when the result is cut at `limit` or by the server's
        own cap, and `rows.indexes` lists the indexes that were searched.

        `limit` is the most events to return. It does not shorten what a `stats`, a
        `sort` or any other stage is computed over: those run over every event that
        matches, and a table is returned whole (up to the server's own cap).

        A result that was made from part of the events that match is not returned as
        if it were the answer. When the search stopped early (a scan limit, a read the
        engine cut short), a count is short, a group can be missing and a sorted list
        need not hold the rows that belong at its top: `ApiError` with the code
        `incomplete_result` is raised, and its message carries what the server said.
        `allow_partial=True` returns such a result as it is, with `rows.partial` true
        and the reason in `rows.notes`."""
        from .client import Rows, incomplete
        found = Rows.from_result(self.run(text, start, end, limit, max_scan, index))
        if found.partial and not allow_partial:
            raise incomplete("The result of the query", len(found), found.notes)
        return found

    def run(self, text: str, start: Any = None, end: Any = None, limit: int = 100,
            max_scan: Optional[int] = None, index: Any = None) -> Dict[str, Any]:
        """Run a query and return the result object as the API sends it: `columns`,
        `rows`, `events` and `meta` (with `more`, `partial`, `indexes` and `notes`).
        Nothing is checked here: when `meta.partial` is true the rows were made from
        part of the events that match, and it is for the caller to see that.
        `client.query(...)` runs the same request and raises for such a result."""
        return self._client.post("/v1/query", _clean({
            "query": text, "start": start, "end": end, "limit": limit, "max_scan": max_scan,
            "index": _indexes(index)}))

    def validate(self, text: str, index: Any = None, start: Any = None, end: Any = None
                 ) -> Dict[str, Any]:
        """Parse only. Returns the formatted query, its stages, the indexes it would
        search and the plan. Raises `ApiError` (`invalid_query`, with `position`) for a
        query that does not parse."""
        return self._client.post("/v1/query/validate", _clean({
            "query": text, "index": _indexes(index), "start": start, "end": end}))

    def suggest(self, text: str, cursor: Optional[int] = None, start: Any = None,
                end: Any = None, limit: Optional[int] = None, index: Any = None
                ) -> Dict[str, Any]:
        """Completions for the query text at a cursor offset."""
        return self._client.post("/v1/query/suggest", _clean({
            "query": text, "cursor": cursor, "start": start, "end": end, "limit": limit,
            "index": _indexes(index)}))

    def histogram(self, text: str, start: Any = None, end: Any = None,
                  buckets: Optional[int] = None, span_seconds: Optional[int] = None,
                  max_scan: Optional[int] = None, index: Any = None,
                  allow_partial: bool = False) -> Dict[str, Any]:
        """Event counts over time for the query's filter. Without `start` the range is
        the last 24 hours; with `start="all"` the chart begins at the first matching
        event.

        Counts that are short are not returned as if they were the counts. When the
        search stopped before it had read every matching event (`more` in the answer),
        `ApiError` with the code `incomplete_result` is raised, and its message carries
        what the server said. `allow_partial=True` returns the answer as it is: the
        counts are then a floor, `more` is true and `exact` is false."""
        from .client import incomplete
        found = self._client.post("/v1/query/histogram", _clean({
            "query": text, "start": start, "end": end, "buckets": buckets,
            "span_seconds": span_seconds, "max_scan": max_scan, "index": _indexes(index)}))
        if isinstance(found, dict) and found.get("more") and not allow_partial:
            meta = found.get("meta") if isinstance(found.get("meta"), dict) else {}
            said = meta.get("notes") or []
            raise incomplete("The histogram", len(found.get("buckets") or []),
                             [said] if isinstance(said, str) else [str(note) for note in said])
        return found

    def export(self, text: str, start: Any = None, end: Any = None, format: str = "csv",
               fields: Optional[Sequence[str]] = None, limit: Optional[int] = None,
               max_scan: Optional[int] = None, index: Any = None,
               raw_cells: Optional[bool] = None, allow_partial: bool = False) -> bytes:
        """The result as a file: `csv` or `jsonl`. Returns the file's bytes as an
        `Export`, which also says what the server said about the file: `.more` (True
        when the file is cut, None when the server could not tell), `.note` (what to do
        about it) and `.row_cap` (the most rows any export holds). `raw_cells=True`
        writes CSV cells as they are, without the guard against spreadsheet formulas.

        A file whose rows were made from part of the events that match is not returned
        as if it were the result: a table in it is built from the events the search
        read before it stopped, so its numbers are short. `ApiError` with the code
        `incomplete_result` is raised, and its message carries the server's note.
        `allow_partial=True` returns the bytes as they are, with `.partial` true. A
        file that holds the first rows of the whole answer (`.more` alone) is returned
        as before."""
        from .client import Export, incomplete
        _, answered, data = self._client.exchange("POST", "/v1/query/export", None, _clean({
            "query": text, "start": start, "end": end, "format": format,
            "fields": list(fields) if fields else None, "limit": limit,
            "max_scan": max_scan, "index": _indexes(index), "raw_cells": raw_cells}))
        found = Export.from_response(data, answered)
        if found.partial and not allow_partial:
            raise incomplete("The exported file", None, [found.note] if found.note else [],
                             {"bytes": len(found)})
        return found

    def context(self, event_id: str, index: Optional[str] = None, before: Optional[str] = None,
                after: Optional[str] = None, fields: Optional[Sequence[str]] = None,
                limit: Optional[int] = None) -> Dict[str, Any]:
        """The events around one event."""
        return self._get("/v1/query/context", event_id=event_id, index=index, before=before,
                         after=after, fields=",".join(fields) if fields else None, limit=limit)

    def translate(self, text: str, source: str = "auto", source_type: Optional[str] = None,
                  index: Optional[str] = None) -> Dict[str, Any]:
        """Convert SPL, Sigma or another product's query syntax to the Trailgrep query
        language, with notes on what changed."""
        return self._client.post("/v1/query/translate", _clean({
            "query": text, "source": source, "source_type": source_type, "index": index}))

    def history(self, limit: Optional[int] = None, cursor: Optional[str] = None
                ) -> Dict[str, Any]:
        """The caller's own recent queries, newest first."""
        return self._get("/v1/query/history", limit=limit, cursor=cursor)

    def tail(self, text: str, after: Optional[str] = None, limit: Optional[int] = None,
             start: Any = None, index: Any = None) -> Dict[str, Any]:
        """One call of the live tail: the events that match a filter, in the order they
        were ingested. Without `after` the answer holds the newest `limit` events (50; at
        most 500), oldest first, in `items`, and a cursor in `next`. Send that cursor as
        `after` every `poll_after_ms` for the events ingested since, each once; `more` is
        true when further ones wait, and `reset` when the tail fell too far behind and
        began again at the newest. The query is a filter: no stages. `start` leaves out
        events whose own time is older. `follow` does the asking for you."""
        return self._client.post("/v1/query/tail", _clean({
            "query": text, "after": after, "limit": limit, "start": start,
            "index": _indexes(index)}))

    def follow(self, text: str, index: Any = None, start: Any = None, last: int = 0,
               limit: Optional[int] = None, polls: Optional[int] = None,
               allow_partial: bool = False) -> Iterator[Dict[str, Any]]:
        """The events that match a filter as they arrive: a generator over `tail` that
        waits as long as each answer asks (`poll_after_ms`) and does not end by itself.
        Leave the loop to stop it.

        last: how many of the newest events that are already there to yield first. They
            are a look back and not part of the stream: when more arrived in the last
            seconds than one call reads, they are a sample of the newest, which the
            notes of `tail` say.
        limit: the most events one call returns.
        polls: end after this many calls, for a script that watches for a while.

        A tail with a hole in it does not pass for the stream. When an answer says that
        events were left out (`skipped`, `meta.partial`) or that the tail fell too far
        behind and began again at the newest events (`reset`), `ApiError` with the code
        `incomplete_result` is raised before the events of that answer are yielded: the
        hole lies before them. A search finds what was left out. `allow_partial=True`
        goes on through such answers, as a tail on a screen does.
        """
        from .client import not_whole, said, stopped_early
        answer = self.tail(text, limit=max(1, int(last)), start=start, index=index)
        calls = 1
        given = 0
        for event in (answer.get("items") or []) if last > 0 else []:
            given += 1
            yield event
        while polls is None or calls < polls:
            self._client._sleep(float(answer.get("poll_after_ms") or 2000) / 1000.0)
            answer = self.tail(text, after=answer.get("next"), limit=limit, start=start,
                               index=index)
            calls += 1
            skipped = answer.get("skipped")
            if not isinstance(skipped, int) or isinstance(skipped, bool):
                skipped = 0
            reset = bool(answer.get("reset"))
            partial = stopped_early(answer.get("meta"))
            if not allow_partial and (reset or skipped > 0 or partial):
                if reset:
                    why = ("fell too far behind and began again at the newest events, so "
                           "the events in between were not shown.")
                elif skipped:
                    why = "left out %d event%s that matched." % (skipped,
                                                                "" if skipped == 1 else "s")
                else:
                    why = "left out events that matched."
                raise not_whole("The live tail", why, given, said(answer),
                                {"skipped": skipped, "reset": reset, "partial": partial})
            for event in answer.get("items") or []:
                given += 1
                yield event

    def create_job(self, text: str, start: Any = None, end: Any = None,
                   limit: Optional[int] = None, max_scan: Optional[int] = None,
                   index: Any = None) -> Dict[str, Any]:
        """Start a query in the background. Returns the job, with its `job_id`."""
        return self._client.post("/v1/query/jobs", _clean({
            "query": text, "start": start, "end": end, "limit": limit, "max_scan": max_scan,
            "index": _indexes(index)}))

    def list_jobs(self, limit: Optional[int] = None, cursor: Optional[str] = None
                  ) -> Dict[str, Any]:
        return self._get("/v1/query/jobs", limit=limit, cursor=cursor)

    def get_job(self, job_id: str, offset: Optional[int] = None, limit: Optional[int] = None
                ) -> Dict[str, Any]:
        """A job's status and progress, with one page of its rows under `result`."""
        return self._get("/v1/query/jobs/%s" % quote(job_id), offset=offset, limit=limit)

    def cancel_job(self, job_id: str) -> Dict[str, Any]:
        """Stop a running job, or remove one that has ended."""
        return self._client.delete("/v1/query/jobs/%s" % quote(job_id))


class Indexes(Group):
    def list(self) -> Dict[str, Any]:
        return self._get("/v1/indexes")

    def iter(self, limit: Optional[int] = None) -> Iterator[Dict[str, Any]]:
        return self._iter("/v1/indexes", limit, {})

    def create(self, name: str, profile: Optional[str] = None,
               retention_days: Optional[int] = None, description: Optional[str] = None
               ) -> Dict[str, Any]:
        """Create an index. `profile` is `full`, `lean` (the default), `compact` or
        `slim`."""
        return self._client.post("/v1/indexes", _clean({
            "name": name, "profile": profile, "retention_days": retention_days,
            "description": description}))

    def get(self, name: str) -> Dict[str, Any]:
        """Size, event count, time span and retention of one index."""
        return self._get("/v1/indexes/%s" % quote(name))

    def update(self, name: str, **changes: Any) -> Dict[str, Any]:
        """Change `retention_days` (None keeps events for ever) or `description`. A
        retention period shorter than the one in force removes events and cannot be
        undone, so the server asks for `confirm=<the index name>` with it."""
        return self._client.patch("/v1/indexes/%s" % quote(name), changes)

    def delete(self, name: str) -> Dict[str, Any]:
        """Remove the index and every event in it. This cannot be undone."""
        return self._client.delete("/v1/indexes/%s" % quote(name))

    def fields(self, name: str, start: Any = None, end: Any = None,
               sample: Optional[int] = None, top: Optional[int] = None,
               refresh: Optional[bool] = None, meta: Optional[bool] = None) -> Dict[str, Any]:
        """Field names with type, fill rate, distinct count and top values, from a
        sample of the newest events in the range."""
        return self._get("/v1/indexes/%s/fields" % quote(name), start=start, end=end,
                         sample=sample, top=top, refresh=refresh, meta=meta)

    def place_legal_hold(self, name: str, reason: str, reference: Optional[str] = None,
                         until: Any = None) -> Dict[str, Any]:
        """Put the index under legal hold: every event is kept, and the index and its
        events cannot be deleted until the hold is released.

        reason: a sentence for the audit log (required).
        reference: a case or matter number.
        until: a review date. The hold does not end by itself."""
        return self._client.post("/v1/indexes/%s/legal-hold" % quote(name), _clean({
            "reason": reason, "reference": reference, "until": until}))

    def release_legal_hold(self, name: str, reason: str) -> Dict[str, Any]:
        """Release the legal hold. The retention period applies again, so events older
        than it are removed. `reason` goes to the audit log."""
        return self._client.delete("/v1/indexes/%s/legal-hold" % quote(name),
                                   body={"reason": reason})

    def deletions(self, name: str) -> Dict[str, Any]:
        """The deletions of the index, newest first: `pending` while the search engine
        has not removed the events yet (queries already hide them), then `applied`."""
        return self._get("/v1/indexes/%s/deletions" % quote(name))

    def delete_events(self, name: str, query: str, start: Any = None, end: Any = None,
                      reason: Optional[str] = None, dry_run: bool = True,
                      confirm: Optional[int] = None) -> Dict[str, Any]:
        """Delete the events of the index that match a filter. This cannot be undone.

        query: a filter with no stages, for example `user.name = "dana"`.
        start, end: the `_time` range, `[start, end)`.
        dry_run: True (the default here) only counts: the answer has `count`, five
            sample events and the copies kept in alerts and cases.
        reason, confirm: a real deletion (`dry_run=False`) needs a reason for the audit
            log and `confirm` equal to the count the preview gave.

        The events are hidden from every query at once and removed by the search engine
        later; `deletions(name)` shows when."""
        return self._client.post("/v1/indexes/%s/deletions" % quote(name), _clean({
            "query": query, "start": start, "end": end, "reason": reason,
            "dry_run": bool(dry_run), "confirm": confirm}))


# ------------------------------------------------------------------------------- collect


class Sources(Group):
    def list(self, category: Optional[str] = None, q: Optional[str] = None) -> Dict[str, Any]:
        """The catalogue of source types and what connecting each one takes."""
        return self._get("/v1/sources", category=category, q=q)

    def get(self, source_id: str) -> Dict[str, Any]:
        """One entry of the catalogue: the source type's name, category, the ways to
        connect it and the fields each way asks for. 404 for an id the catalogue does
        not have."""
        return self._get("/v1/sources/%s" % quote(source_id))

    def recipes(self, source_id: str, receiver_id: Optional[str] = None) -> Dict[str, Any]:
        """The ways to bring one source type in, the recommended one first: the vendor's
        own delivery, open-source collectors and the built-in collector, each with a
        configuration for this server. `receiver_id` fills in the receiver of a push
        connection; the token is always a placeholder."""
        return self._get("/v1/sources/%s/recipes" % quote(source_id),
                         receiver_id=receiver_id)


class Connections(Group):
    def list(self, limit: Optional[int] = None, cursor: Optional[str] = None,
             **filters: Any) -> Dict[str, Any]:
        """Filters: `source_type`, `method`, `state`, `status`."""
        return self._client.get("/v1/connections", _page(limit, cursor, filters))

    def iter(self, limit: Optional[int] = None, **filters: Any) -> Iterator[Dict[str, Any]]:
        return self._iter("/v1/connections", limit, filters)

    def create(self, body: Mapping[str, Any]) -> Dict[str, Any]:
        return self._client.post("/v1/connections", dict(body))

    def get(self, connection_id: str) -> Dict[str, Any]:
        return self._get("/v1/connections/%s" % quote(connection_id))

    def update(self, connection_id: str, body: Mapping[str, Any]) -> Dict[str, Any]:
        return self._client.put("/v1/connections/%s" % quote(connection_id), dict(body))

    def delete(self, connection_id: str, body: Optional[Mapping[str, Any]] = None
               ) -> Dict[str, Any]:
        """Delete a connection. The body carries what the API asks for as confirmation
        (the connection's name)."""
        return self._client.delete("/v1/connections/%s" % quote(connection_id),
                                   body=dict(body) if body else None)

    def health(self, connection_id: str) -> Dict[str, Any]:
        """Status, lag, volume and errors of one connection."""
        return self._get("/v1/connections/%s/health" % quote(connection_id))

    def rejects(self, connection_id: str, reason: Optional[str] = None,
                limit: Optional[int] = None, cursor: Optional[str] = None
                ) -> Dict[str, Any]:
        """The last records the connection could not use, the newest first: one page as
        `{"items", "next", "total"}`. At most 500 are kept, with at most 4 KB of each,
        for seven days.

        reason: only entries with this reason code, for example `invalid_json`.

        `text` of an entry is None with `text_status: "hidden"` when the caller may not
        read all of the connection's index.
        """
        return self._get("/v1/connections/%s/rejects" % quote(connection_id),
                         reason=reason, limit=limit, cursor=cursor)

    def iter_rejects(self, connection_id: str, reason: Optional[str] = None,
                     limit: Optional[int] = None) -> Iterator[Dict[str, Any]]:
        """The same entries one by one, following the pages."""
        return self._iter("/v1/connections/%s/rejects" % quote(connection_id), limit,
                          {"reason": reason})

    def clear_rejects(self, connection_id: str, name: str) -> Dict[str, Any]:
        """Drop every kept rejected record of the connection. `name` is the name of the
        connection, as a confirmation: the server refuses another one."""
        return self._client.delete("/v1/connections/%s/rejects" % quote(connection_id),
                                   body={"name": name})

    def pause(self, connection_id: str) -> Dict[str, Any]:
        return self._client.post("/v1/connections/%s/pause" % quote(connection_id))

    def resume(self, connection_id: str) -> Dict[str, Any]:
        return self._client.post("/v1/connections/%s/resume" % quote(connection_id))

    def rotate(self, connection_id: str, body: Optional[Mapping[str, Any]] = None
               ) -> Dict[str, Any]:
        """Replace the connection's credential or receiver token."""
        return self._client.post("/v1/connections/%s/rotate" % quote(connection_id),
                                 dict(body) if body else None)

    def test(self, draft: Mapping[str, Any]) -> Dict[str, Any]:
        """Run the checks of a draft; saves nothing. `{"connection_id": id}` tests a
        saved connection with its stored settings."""
        return self._client.post("/v1/connections/test", dict(draft))

    def discover(self, draft: Mapping[str, Any]) -> Dict[str, Any]:
        """The top prefixes of a bucket and what they hold."""
        return self._client.post("/v1/connections/discover", dict(draft))

    def preview(self, draft: Mapping[str, Any]) -> Dict[str, Any]:
        """How sample files or events will parse."""
        return self._client.post("/v1/connections/preview", dict(draft))

    def estimate(self, draft: Mapping[str, Any]) -> Dict[str, Any]:
        """GB and time of a backfill, before starting one."""
        return self._client.post("/v1/connections/estimate", dict(draft))


class _Crud(Group):
    """List, create, read, replace and delete under one path."""

    _path = ""

    def list(self, limit: Optional[int] = None, cursor: Optional[str] = None,
             **filters: Any) -> Dict[str, Any]:
        return self._client.get(self._path, _page(limit, cursor, filters))

    def iter(self, limit: Optional[int] = None, **filters: Any) -> Iterator[Dict[str, Any]]:
        return self._iter(self._path, limit, filters)

    def create(self, body: Mapping[str, Any]) -> Dict[str, Any]:
        return self._client.post(self._path, dict(body))

    def get(self, ident: str) -> Dict[str, Any]:
        return self._get("%s/%s" % (self._path, quote(ident)))

    def update(self, ident: str, body: Mapping[str, Any]) -> Dict[str, Any]:
        return self._client.put("%s/%s" % (self._path, quote(ident)), dict(body))

    def delete(self, ident: str) -> Any:
        return self._client.delete("%s/%s" % (self._path, quote(ident)))


class StorageAccounts(_Crud):
    """Buckets or folders Trailgrep may read."""

    _path = "/v1/storage-accounts"

    def link(self, body: Mapping[str, Any]) -> Dict[str, Any]:
        """The external ID, launch link, Terraform and CLI text for linking an AWS
        account."""
        return self._client.post("/v1/storage-accounts/link", dict(body))

    def test(self, account_id: str, body: Optional[Mapping[str, Any]] = None) -> Dict[str, Any]:
        """Run the access checks of a saved account."""
        return self._client.post("/v1/storage-accounts/%s/test" % quote(account_id),
                                 dict(body) if body else None)

    def test_draft(self, draft: Mapping[str, Any]) -> Dict[str, Any]:
        """Run the access checks of an account that is not saved yet: the body is what
        `create` takes. Nothing is stored; the answer lists each check and what to fix."""
        return self._client.post("/v1/storage-accounts/test", dict(draft))


class IndexRules(_Crud):
    """ "Index the files under this prefix as this source type into this index." """

    _path = "/v1/index-rules"

    def preview(self, body: Mapping[str, Any]) -> Dict[str, Any]:
        """Which files match and how the first events look after each step."""
        return self._client.post("/v1/index-rules/preview", dict(body))


class CollectRules(_Crud):
    """Pull collectors and push receivers."""

    _path = "/v1/collect-rules"


class Backfills(Group):
    def list(self, limit: Optional[int] = None, cursor: Optional[str] = None,
             **filters: Any) -> Dict[str, Any]:
        """Filters: `index_rule_id`, `status`, `connection_id`."""
        return self._client.get("/v1/backfills", _page(limit, cursor, filters))

    def iter(self, limit: Optional[int] = None, **filters: Any) -> Iterator[Dict[str, Any]]:
        return self._iter("/v1/backfills", limit, filters)

    def start(self, index_rule_id: Optional[str] = None, since: Optional[str] = None,
              until: Optional[str] = None, connection_id: Optional[str] = None
              ) -> Dict[str, Any]:
        """Index the objects that predate an index rule. `since` and `until` are RFC
        3339 times; only objects last modified between them are read."""
        return self._client.post("/v1/backfills", _clean({
            "index_rule_id": index_rule_id, "connection_id": connection_id,
            "since": since, "until": until}))

    def estimate(self, body: Mapping[str, Any]) -> Dict[str, Any]:
        """What a backfill would read, without starting it."""
        return self._client.post("/v1/backfills/estimate", dict(body))

    def get(self, backfill_id: str) -> Dict[str, Any]:
        return self._get("/v1/backfills/%s" % quote(backfill_id))

    def cancel(self, backfill_id: str) -> Dict[str, Any]:
        return self._client.delete("/v1/backfills/%s" % quote(backfill_id))


# ------------------------------------------------------------------------------- detections


def _rule_body(rule: Union[str, bytes, Mapping[str, Any]]) -> Any:
    """A rule as the API takes it: a mapping as it is, YAML text as `{"yaml": text}`."""
    if isinstance(rule, (bytes, bytearray)):
        rule = bytes(rule).decode("utf-8")
    if isinstance(rule, str):
        return {"yaml": rule}
    return dict(rule)


class Rules(Group):
    """Detection rules. A rule is a mapping, or the YAML text of a rule file."""

    def list(self, limit: Optional[int] = None, cursor: Optional[str] = None,
             **filters: Any) -> Dict[str, Any]:
        """Filters: `status`, `severity`, `tag`, `type`, `q`."""
        return self._client.get("/v1/rules", _page(limit, cursor, filters))

    def iter(self, limit: Optional[int] = None, **filters: Any) -> Iterator[Dict[str, Any]]:
        return self._iter("/v1/rules", limit, filters)

    def create(self, rule: Union[str, Mapping[str, Any]]) -> Dict[str, Any]:
        return self._client.post("/v1/rules", _rule_body(rule))

    def get(self, rule_id: str) -> Dict[str, Any]:
        """The rule, its YAML and its health."""
        return self._get("/v1/rules/%s" % quote(rule_id))

    def update(self, rule_id: str, rule: Union[str, Mapping[str, Any]]) -> Dict[str, Any]:
        return self._client.put("/v1/rules/%s" % quote(rule_id), _rule_body(rule))

    def delete(self, rule_id: str) -> Dict[str, Any]:
        return self._client.delete("/v1/rules/%s" % quote(rule_id))

    def validate(self, rule: Union[str, Mapping[str, Any]]) -> Dict[str, Any]:
        """Check a rule without saving it. Always answers; `valid` says the outcome."""
        return self._client.post("/v1/rules/validate", _rule_body(rule))

    def test(self, rule: Union[str, Mapping[str, Any], None] = None,
             rule_id: Optional[str] = None) -> Dict[str, Any]:
        """Run the inline tests of a rule given as text or a mapping, or of the stored
        rule `rule_id`."""
        if rule is None:
            return self._client.post("/v1/rules/test", {"id": rule_id})
        return self._client.post("/v1/rules/test", _rule_body(rule))

    def sync(self, archive: bytes, dry_run: bool = False, prune: bool = True,
             skip_tests: bool = False, commit: Optional[str] = None) -> Dict[str, Any]:
        """Replace the synced rules with the content of a zip or tarball of a rules
        repository. All or nothing."""
        return self._client.post(
            "/v1/rules/sync", {"archive": base64.b64encode(bytes(archive)).decode("ascii")},
            _clean({"dry_run": dry_run, "prune": prune, "skip_tests": skip_tests or None,
                    "commit": commit}))

    def coverage(self) -> Dict[str, Any]:
        """The ATT&CK matrix: techniques covered, by tactic, and the gaps."""
        return self._get("/v1/rules/coverage")

    def noise(self, start: Any = None, end: Any = None, limit: Optional[int] = None
              ) -> Dict[str, Any]:
        """Alerts per rule and the false-positive rate."""
        return self._get("/v1/rules/noise", start=start, end=end, limit=limit)

    def promote(self, rule_id: str) -> Dict[str, Any]:
        """Make a staging or paused rule active. Its inline tests must pass."""
        return self._client.post("/v1/rules/%s/promote" % quote(rule_id))

    def health(self, noisy: Optional[bool] = None, limit: Optional[int] = None,
               cursor: Optional[str] = None) -> Dict[str, Any]:
        """One row per rule that is evaluated: when it last ran and failed, how noisy
        it is, whether it is muted and what its last catch-up did. Rules with problems
        come first. `noisy=True` keeps the noisy rules only. `counts` in the answer
        totals the errors, noisy, muted, never fired, catching up and waiting rules."""
        return self._get("/v1/rules/health", noisy=noisy, limit=limit, cursor=cursor)

    def versions(self, rule_id: str) -> Dict[str, Any]:
        """Every kept version of a rule, newest first: `items` (the number, who saved
        it, when and what changed) and `kept`, how many versions the server keeps."""
        return self._get("/v1/rules/%s/versions" % quote(rule_id))

    def version(self, rule_id: str, n: int) -> Dict[str, Any]:
        """One version of a rule, with its document and its YAML."""
        return self._get("/v1/rules/%s/versions/%s" % (quote(rule_id), quote(n)))

    def revert(self, rule_id: str, version: int) -> Dict[str, Any]:
        """Make an earlier version the rule again. It is saved as a new version and the
        rule keeps its status; a caller without `rules:promote` who changes what an
        active rule detects sends it back to staging, as with any other edit."""
        return self._client.post("/v1/rules/%s/revert" % quote(rule_id),
                                 {"version": version})

    def overrides(self, rule_id: str) -> Dict[str, Any]:
        """The severity and dedup this workspace set in place of the rule's own. They
        outlive a pack upgrade and a rules sync."""
        return self._get("/v1/rules/%s/overrides" % quote(rule_id))

    def set_overrides(self, rule_id: str, severity: Optional[str] = None,
                      dedup: Optional[Mapping[str, Any]] = None) -> Dict[str, Any]:
        """Replace the rule's overrides: `severity` and `dedup`, either or both. With
        neither, the overrides are removed and the rule's own values apply again. For an
        active rule this needs `rules:promote`."""
        return self._client.put("/v1/rules/%s/overrides" % quote(rule_id), _clean({
            "severity": severity, "dedup": dict(dedup) if dedup is not None else None}))

    def maintenance_windows(self, rule_id: str, ended: Optional[bool] = None
                            ) -> Dict[str, Any]:
        """The windows that mute a rule: its own and those of the pack it came from.
        `ended=True` adds the ones that are over."""
        return self._get("/v1/rules/%s/maintenance-windows" % quote(rule_id), ended=ended)

    def add_maintenance_window(self, rule_id: str, reason: str, end: Any = None,
                               duration: Any = None, start: Any = None) -> Dict[str, Any]:
        """Mute a rule between two times. It is still evaluated; it opens no alerts.
        Give `end` (a time) or `duration` (`2h`, `3d`); `start` is now when left out.
        `reason` is required and is shown with the rule. Muting an active rule needs
        `rules:promote`."""
        return self._client.post("/v1/rules/%s/maintenance-windows" % quote(rule_id), _clean({
            "start": start, "end": end, "duration": duration, "reason": reason}))

    def delete_maintenance_window(self, rule_id: str, window_id: str) -> Dict[str, Any]:
        """Remove a window that has not begun, or end one that is running now. The
        answer's `ended` says which."""
        return self._client.delete("/v1/rules/%s/maintenance-windows/%s"
                                   % (quote(rule_id), quote(window_id)))

    def backtest_all(self, start: Any, end: Any = "now", rule_ids: Any = None,
                     pack_ids: Any = None, source_types: Any = None, severity: Any = None,
                     status: Optional[str] = None, index: Optional[str] = None,
                     max_rules: Optional[int] = None, step: Any = None,
                     open_alerts: bool = False, notify: bool = False,
                     wait_seconds: Optional[float] = None,
                     background: Optional[bool] = None) -> Dict[str, Any]:
        """Check past data against many rules at once: the backtest of every selected
        rule over one range.

        start, end: the range, as times or relative forms (`-30d`, `now`).
        rule_ids, pack_ids, source_types, severity: which rules; each is a list, one
            name, or names separated by commas. With none of them, every rule of
            `status` is checked.
        status: `active` (the default), `staging` or `paused`.
        index: read this index instead of the ones each rule names.
        max_rules: check at most this many rules; `summary.rules_over_limit` says how
            many were left out.
        step: evaluate this often (`15m`, or seconds) instead of each rule's `every`.
        open_alerts: open real alerts for what active rules would have raised. Needs
            `alerts:write` and a data scope that is not limited. `notify` also sends
            them to the sinks.
        wait_seconds: how long the server waits before it answers with the job instead
            of the result (0 to 60; the server's default is 20).
        background: True answers with the job at once.

        Returns the job: `id`, `state` (`running`, `done`, `failed` or `cancelled`),
        the progress counters and, when it has ended, `summary` and `rules`, one row
        per rule with `would_raise`. While `state` is `running`, ask again with
        `backtest_job(id)`, or call `wait_backtest(job)`.
        """
        body = _clean({
            "start": start, "end": end, "rule_ids": _names(rule_ids),
            "pack_ids": _names(pack_ids), "source_types": _names(source_types),
            "severity": _names(severity), "status": status, "index": index,
            "max_rules": max_rules, "step": step, "open_alerts": open_alerts or None,
            "notify": notify or None, "wait_seconds": wait_seconds, "async": background})
        return self._client.post("/v1/rules/backtest", body)

    def backtest_jobs(self, limit: Optional[int] = None) -> Dict[str, Any]:
        """The bulk backtests the server still keeps, newest first, each with its
        progress, its request and, once over, its `summary`. The line of every rule is
        in `backtest_job(id)`."""
        return self._get("/v1/rules/backtest", limit=limit)

    def backtest_job(self, job_id: str) -> Dict[str, Any]:
        """The progress of a bulk backtest, and its result once `state` is `done`."""
        return self._get("/v1/rules/backtest/%s" % quote(job_id))

    def cancel_backtest(self, job_id: str) -> Dict[str, Any]:
        """Stop a bulk backtest that is running. The rules already checked stay in the
        result."""
        return self._client.delete("/v1/rules/backtest/%s" % quote(job_id))

    def wait_backtest(self, job: Union[str, Mapping[str, Any]], poll: float = 2.0,
                      timeout: float = 1800.0) -> Dict[str, Any]:
        """Ask for a bulk backtest until it has ended, and return it. `job` is the job
        `backtest_all` returned, or its id. Raises `ApiError` (`job_timeout`) when it is
        still running after `timeout` seconds; the job itself is left running."""
        found = self.backtest_job(job) if isinstance(job, str) else dict(job)
        waited = 0.0
        while found.get("state") in ("queued", "running"):
            if waited >= timeout:
                from .errors import ApiError
                raise ApiError(0, "job_timeout", "The backtest %s was still running after "
                               "%d seconds. Ask for it again with backtest_job()."
                               % (found.get("id"), int(timeout)))
            self._client._sleep(poll)
            waited += poll
            found = self.backtest_job(str(found.get("id")))
        return found

    def backtest(self, rule_id: str, start: Any = None, end: Any = None,
                 days: Optional[float] = None,
                 rule: Union[str, Mapping[str, Any], None] = None,
                 step: Any = None) -> Dict[str, Any]:
        """Run a rule over a past range and report what it would have raised. `rule`
        backtests an unsaved edit in place of the stored rule. `step` (a duration such
        as `15m`, or seconds) evaluates that often instead of every `every` of the
        rule; the answer's `step` is the one that was used."""
        body = _clean({"start": start, "end": end, "days": days, "step": step})
        if rule is not None:
            if isinstance(rule, (bytes, bytearray)):
                rule = bytes(rule).decode("utf-8")
            body["rule"] = rule if isinstance(rule, str) else dict(rule)
        return self._client.post("/v1/rules/%s/backtest" % quote(rule_id), body)

    def exceptions(self, rule_id: str) -> Dict[str, Any]:
        return self._get("/v1/rules/%s/exceptions" % quote(rule_id))

    def add_exception(self, rule_id: str, filter: str, reason: str,
                      expires_at: Optional[str] = None) -> Dict[str, Any]:
        return self._client.post("/v1/rules/%s/exceptions" % quote(rule_id), _clean({
            "filter": filter, "reason": reason, "expires_at": expires_at}))

    def delete_exception(self, rule_id: str, exception_id: str) -> Dict[str, Any]:
        return self._client.delete("/v1/rules/%s/exceptions/%s" % (quote(rule_id),
                                                                   quote(exception_id)))

    def import_sigma(self, text: Optional[str] = None,
                     files: Optional[Sequence[Mapping[str, str]]] = None,
                     save: bool = False, source_type: Optional[str] = None,
                     index: Optional[str] = None) -> Dict[str, Any]:
        """Convert Sigma rules: one rule as `text`, or `files` as a list of
        `{"name", "text"}`. `save` stores the converted rules as staging rules."""
        body = _clean({"yaml": text, "files": [dict(item) for item in files] if files else None,
                       "save": save or None, "source_type": source_type, "index": index})
        return self._client.post("/v1/rules/import-sigma", body)


class RulePacks(Group):
    def list(self) -> Dict[str, Any]:
        """Every pack shipped with the product, with its installation state:
        `status` (`available`, `installed` or `update_available`), `update_available`
        and `update` (`{"new", "changed", "removed"}`: what installing it again would
        create, replace and take out, counted from the content of the rules)."""
        return self._get("/v1/rule-packs")

    def get(self, pack_id: str) -> Dict[str, Any]:
        return self._get("/v1/rule-packs/%s" % quote(pack_id))

    def install(self, pack_id: str, status: str = "staging", force: bool = False
                ) -> Dict[str, Any]:
        """Install or upgrade a pack. `status` is what its rules start as: `staging`,
        `active` or `paused`. The answer lists rule ids by what happened to them:
        `created`, `updated`, `unchanged` and `changed` (edited here and kept). Rules
        the pack no longer ships are under `removed` (nobody had edited them: deleted),
        `kept_modified` (edited here: kept and paused) and `needs_promote` (left
        untouched, because the caller lacks `rules:promote`). `demoted` are active
        rules an upgrade rewrote and put back to staging for the same reason."""
        return self._client.post("/v1/rule-packs/%s/install" % quote(pack_id),
                                 {"status": status, "force": bool(force)})

    def set_status(self, pack_id: str, status: str) -> Dict[str, Any]:
        """Give every installed rule of a pack one status: `staging`, `active` or
        `paused`."""
        return self._client.post("/v1/rule-packs/%s/status" % quote(pack_id),
                                 {"status": status})

    def maintenance_windows(self, pack_id: str, ended: Optional[bool] = None
                            ) -> Dict[str, Any]:
        """The windows that mute every rule installed from a pack. `ended=True` adds
        the ones that are over."""
        return self._get("/v1/rule-packs/%s/maintenance-windows" % quote(pack_id),
                         ended=ended)

    def add_maintenance_window(self, pack_id: str, reason: str, end: Any = None,
                               duration: Any = None, start: Any = None) -> Dict[str, Any]:
        """Mute every rule installed from a pack between two times: `end` (a time) or
        `duration` (`2h`, `3d`), from `start` (now when left out), with a `reason`."""
        return self._client.post(
            "/v1/rule-packs/%s/maintenance-windows" % quote(pack_id),
            _clean({"start": start, "end": end, "duration": duration, "reason": reason}))

    def delete_maintenance_window(self, pack_id: str, window_id: str) -> Dict[str, Any]:
        """Remove a pack's window that has not begun, or end one that is running."""
        return self._client.delete("/v1/rule-packs/%s/maintenance-windows/%s"
                                   % (quote(pack_id), quote(window_id)))


class Alerts(Group):
    def list(self, limit: Optional[int] = None, cursor: Optional[str] = None,
             **filters: Any) -> Dict[str, Any]:
        """Filters: `status`, `severity`, `rule_id` (each a value or a list), `assignee`,
        `tag`, `start`, `end`."""
        return self._client.get("/v1/alerts", _page(limit, cursor, filters))

    def iter(self, limit: Optional[int] = None, **filters: Any) -> Iterator[Dict[str, Any]]:
        return self._iter("/v1/alerts", limit, filters)

    def get(self, alert_id: str) -> Dict[str, Any]:
        """One alert with its sample events, deliveries and earlier alerts."""
        return self._get("/v1/alerts/%s" % quote(alert_id))

    def update(self, alert_id: str, **changes: Any) -> Dict[str, Any]:
        """Change `status`, `assignee`, `note`, `verdict` or `case_id`."""
        return self._client.patch("/v1/alerts/%s" % quote(alert_id), changes)

    def bulk_update(self, ids: Sequence[str], **changes: Any) -> Dict[str, Any]:
        """The same change on several alerts. The ones that could not be changed are
        listed under `failed`."""
        return self._client.patch("/v1/alerts", dict(changes, ids=list(ids)))

    def acknowledge(self, alert_id: str, note: Optional[str] = None) -> Dict[str, Any]:
        return self.update(alert_id, **_clean({"action": "acknowledge", "note": note}))

    def close(self, alert_id: str, note: Optional[str] = None,
              verdict: Optional[str] = None) -> Dict[str, Any]:
        return self.update(alert_id, **_clean({"action": "close", "note": note,
                                               "verdict": verdict}))

    def reopen(self, alert_id: str, note: Optional[str] = None) -> Dict[str, Any]:
        return self.update(alert_id, **_clean({"action": "reopen", "note": note}))

    def metrics(self, start: Any = None, end: Any = None, group_by: Optional[str] = None
                ) -> Dict[str, Any]:
        """How alerts were answered: counts, time to acknowledge and to resolve, response
        targets met and breached, and open alerts by age, in total and per `group_by`
        (`severity`, the default, `rule`, `assignee` or `source_type`). `start` and `end`
        choose the alerts by when they were opened (default: the last 30 days)."""
        return self._get("/v1/alerts/metrics", start=start, end=end, group_by=group_by)

    def sla(self) -> Dict[str, Any]:
        """The response targets in force for each severity (`targets`), and the
        defaults."""
        return self._get("/v1/alerts/sla")

    def set_sla(self, value: Optional[Mapping[str, Any]],
                version: Optional[int] = None) -> Dict[str, Any]:
        """Set the response targets, for example `{"critical": {"acknowledge": "10m",
        "resolve": "4h"}}`. A severity that is not named keeps its default; None for a
        severity or a target means no target. `version` is the version `sla` gave: the
        targets are stored only while they are still at that version, and a change
        someone else made since is answered with 409 `version_conflict`."""
        body = {"value": value}  # type: Dict[str, Any]
        if version is not None:
            body["version"] = version
        return self._client.put("/v1/alerts/sla", body)


class Sinks(_Crud):
    """Alert destinations."""

    _path = "/v1/sinks"

    def test(self, sink_id: str) -> Dict[str, Any]:
        """Send a marked test alert through the sink."""
        return self._client.post("/v1/sinks/%s/test" % quote(sink_id))

    def types(self) -> Dict[str, Any]:
        """Every destination type with the fields its form asks for."""
        return self._get("/v1/sink-types")

    def preview(self, type: str, config: Optional[Mapping[str, Any]] = None,
                rule: Optional[Mapping[str, Any]] = None,
                sample: Optional[Mapping[str, Any]] = None, name: Optional[str] = None,
                action: Optional[str] = None) -> Dict[str, Any]:
        """What a destination of this type would send, without sending it. `config` is
        the destination's settings (its example when left out), `rule` holds alert
        templates to try, `sample` is a detection to render (a built-in one when left
        out) and `action` is `trigger` or `resolve`. A config or template that does not
        work comes back as `ok: false` with the reason."""
        return self._client.post("/v1/sinks/preview", _clean({
            "type": type, "config": dict(config) if config is not None else None,
            "rule": dict(rule) if rule is not None else None,
            "sample": dict(sample) if sample is not None else None,
            "name": name, "action": action}))


# ------------------------------------------------------------------------------- cases


class Cases(Group):
    def list(self, limit: Optional[int] = None, cursor: Optional[str] = None,
             **filters: Any) -> Dict[str, Any]:
        """Filters: `status`, `severity`, `owner`, `tag`, `q`, `alert_id`."""
        return self._client.get("/v1/cases", _page(limit, cursor, filters))

    def iter(self, limit: Optional[int] = None, **filters: Any) -> Iterator[Dict[str, Any]]:
        return self._iter("/v1/cases", limit, filters)

    def create(self, body: Mapping[str, Any]) -> Dict[str, Any]:
        return self._client.post("/v1/cases", dict(body))

    def metrics(self, start: Any = None, end: Any = None) -> Dict[str, Any]:
        """Case figures over a period (the last 30 days unless `start` and `end` say
        otherwise; `start="all"` is from the first case): opened, resolved, open now by
        severity, the median and 90th percentile time to resolve, per owner and per
        resolution. Only the cases the caller may see are counted."""
        return self._get("/v1/cases/metrics", start=start, end=end)

    def get(self, case_id: str) -> Dict[str, Any]:
        """The case page: everything and the timeline."""
        return self._get("/v1/cases/%s" % quote(case_id))

    def update(self, case_id: str, **changes: Any) -> Dict[str, Any]:
        """Change `title`, `severity`, `owner`, `status`, `resolution` or `tags`. Send
        `version` to refuse the change when someone else changed the case first."""
        return self._client.patch("/v1/cases/%s" % quote(case_id), changes)

    def delete(self, case_id: str) -> Dict[str, Any]:
        return self._client.delete("/v1/cases/%s" % quote(case_id))

    def link_alerts(self, case_id: str, alert_ids: Sequence[str]) -> Dict[str, Any]:
        return self._client.post("/v1/cases/%s/alerts" % quote(case_id),
                                 {"alerts": list(alert_ids)})

    def unlink_alert(self, case_id: str, alert_id: str) -> Dict[str, Any]:
        return self._client.delete("/v1/cases/%s/alerts/%s" % (quote(case_id), quote(alert_id)))

    def suggestions(self, case_id: str, window: Optional[str] = None,
                    limit: Optional[int] = None) -> Any:
        """Alerts that share an entity with the case."""
        return self._get("/v1/cases/%s/suggestions" % quote(case_id), window=window,
                         limit=limit)

    def add_note(self, case_id: str, text: str) -> Dict[str, Any]:
        return self._client.post("/v1/cases/%s/notes" % quote(case_id), {"text": text})

    def edit_note(self, case_id: str, note_id: str, text: str) -> Dict[str, Any]:
        return self._client.patch("/v1/cases/%s/notes/%s" % (quote(case_id), quote(note_id)),
                                  {"text": text})

    def delete_note(self, case_id: str, note_id: str) -> Dict[str, Any]:
        return self._client.delete("/v1/cases/%s/notes/%s" % (quote(case_id), quote(note_id)))

    def add_task(self, case_id: str, text: str, assignee: Optional[str] = None
                 ) -> Dict[str, Any]:
        return self._client.post("/v1/cases/%s/tasks" % quote(case_id),
                                 _clean({"text": text, "assignee": assignee}))

    def update_task(self, case_id: str, task_id: str, **changes: Any) -> Dict[str, Any]:
        """Change `done`, `text` or `assignee`."""
        return self._client.patch("/v1/cases/%s/tasks/%s" % (quote(case_id), quote(task_id)),
                                  changes)

    def delete_task(self, case_id: str, task_id: str) -> Dict[str, Any]:
        return self._client.delete("/v1/cases/%s/tasks/%s" % (quote(case_id), quote(task_id)))

    def add_pin(self, case_id: str, pin: Mapping[str, Any]) -> Dict[str, Any]:
        """Pin an event, a query or a saved query: `{"kind": "event", "event_id": ...}`,
        `{"kind": "query", "query": ...}`."""
        return self._client.post("/v1/cases/%s/pins" % quote(case_id), dict(pin))

    def delete_pin(self, case_id: str, pin_id: str) -> Dict[str, Any]:
        return self._client.delete("/v1/cases/%s/pins/%s" % (quote(case_id), quote(pin_id)))

    def timeline(self, case_id: str) -> Dict[str, Any]:
        return self._get("/v1/cases/%s/timeline" % quote(case_id))

    def export(self, case_id: str, format: str = "markdown") -> Dict[str, Any]:
        """The case as a document: `{"format", "filename", "content"}`."""
        return self._get("/v1/cases/%s/export" % quote(case_id), format=format)

    def merge(self, case_id: str, source: str) -> Dict[str, Any]:
        """Merge the case `source` into `case_id`."""
        return self._client.post("/v1/cases/%s/merge" % quote(case_id), {"source": source})


class Entities(Group):
    """Entities: the users, addresses, hosts and other things events are about. The
    kinds are the server's; `kinds()` lists them."""

    def kinds(self) -> List[str]:
        """The kinds of entity this server knows, for example `user`, `ip`, `host` and
        `resource`. A newer server may know more, so ask instead of keeping a list."""
        return [str(name) for name in self.resolve("").get("kinds") or []]

    def search(self, kind: Optional[str] = None, q: Optional[str] = None,
               watched: Optional[bool] = None, start: Any = None, end: Any = None,
               limit: Optional[int] = None, sort: Optional[str] = None,
               cursor: Optional[str] = None, min_risk: Optional[int] = None
               ) -> Dict[str, Any]:
        """One page of the entity list, or the watchlist with `watched=True`.

        kind: only this kind (see `kinds()`).
        q: only values that hold this text.
        start, end: the time range (the last seven days when left out).
        sort: `events` (the default, most active first), `alerts` (the entities the
            most alerts of the last seven days name) or `risk` (highest score first).
        min_risk: only entities with at least this risk score, 0 to 100.
        limit: entities on the page (50 when left out, 500 at most).
        cursor: `next` of the page before. Keep every other argument the same.

        Returns `items`, `total` and `next`: the cursor of the following page, or None
        on the last one (`iter` follows it for you). The figures are counted by the
        search engine over the whole range. An item whose `events_exact` is false has
        an upper bound in `events`. `partial` is true when something was cut short,
        and `capped` and `notes` say what.

        Each item has `risk`: `{"score": 0-100, "level", "reasons": [...]}`, made of the
        alerts the caller may see that name the entity; the points of the reasons add
        up to the score. It is None for a caller who may not read alerts, and
        `sort="risk"` and `min_risk` are then refused (403)."""
        return self._get("/v1/entities", kind=kind, q=q, watched=watched, start=start,
                         end=end, limit=limit, sort=sort, cursor=cursor, min_risk=min_risk)

    def iter(self, kind: Optional[str] = None, q: Optional[str] = None, start: Any = None,
             end: Any = None, sort: Optional[str] = None, limit: Optional[int] = None,
             min_risk: Optional[int] = None, allow_partial: bool = False
             ) -> Iterator[Dict[str, Any]]:
        """Every entity of the list, in order, asking for the next page as needed.
        `limit` stops after that many entities. The arguments are those of `search`.

        A list the server marks `partial` is not every entity: a field held more values
        than the list reads, a field could not be listed, or the figures were made from
        a sample or from the newest alerts only. `ApiError` with the code
        `incomplete_result` is raised then, before an entity of that page is yielded,
        and its message carries the server's notes. `allow_partial=True` yields the
        entities as they are; `search` returns one page with `partial`, `capped` and
        `notes` for code that wants to read them."""
        return self._iter("/v1/entities", limit, {"kind": kind, "q": q, "start": start,
                                                  "end": end, "sort": sort,
                                                  "min_risk": min_risk}, allow_partial)

    def resolve(self, q: str) -> Dict[str, Any]:
        """What kind of entity a piece of text is."""
        return self._get("/v1/entities/resolve", q=q)

    def get(self, kind: str, value: str, start: Any = None, end: Any = None) -> Dict[str, Any]:
        return self._get("/v1/entities/%s/%s" % (quote(kind), quote(value)), start=start,
                         end=end)

    def timeline(self, kind: str, value: str, start: Any = None, end: Any = None,
                 limit: Optional[int] = None, cursor: Optional[str] = None) -> Dict[str, Any]:
        """The entity's events, newest first, one page. `partial` is true, with a
        `note`, when the read stopped at the scan limit: events may then be missing
        from this page and the ones after it."""
        return self._get("/v1/entities/%s/%s/timeline" % (quote(kind), quote(value)),
                         start=start, end=end, limit=limit, cursor=cursor)

    def iter_timeline(self, kind: str, value: str, start: Any = None, end: Any = None,
                      limit: Optional[int] = None, allow_partial: bool = False
                      ) -> Iterator[Dict[str, Any]]:
        """Every event of the entity's timeline, newest first, asking for the next page
        as needed. `limit` stops after that many events.

        A read that stopped at the scan limit is not the timeline: `ApiError` with the
        code `incomplete_result` is raised, before an event of that page is yielded,
        and its message carries the server's note. Narrow the time range, or pass
        `allow_partial=True` to take the events that were read."""
        return self._iter("/v1/entities/%s/%s/timeline" % (quote(kind), quote(value)), limit,
                          {"start": start, "end": end}, allow_partial)

    def update(self, kind: str, value: str, **changes: Any) -> Dict[str, Any]:
        """Set `tags` and the `watched` flag."""
        return self._client.patch("/v1/entities/%s/%s" % (quote(kind), quote(value)), changes)

    def add_note(self, kind: str, value: str, text: str) -> Dict[str, Any]:
        return self._client.post("/v1/entities/%s/%s/notes" % (quote(kind), quote(value)),
                                 {"text": text})

    def delete_note(self, kind: str, value: str, note_id: str) -> Dict[str, Any]:
        return self._client.delete("/v1/entities/%s/%s/notes/%s" % (
            quote(kind), quote(value), quote(note_id)))


# ------------------------------------------------------------------------------- library

_UPLOAD_TYPES = {"csv": "text/csv", "jsonl": "application/x-ndjson",
                 "json": "application/json", "mmdb": "application/octet-stream"}


def _table_upload(data: Any, rows: Any, format: Optional[str]) -> Any:
    """`(body, headers)` for a lookup table upload: file bytes, or rows as JSON."""
    if rows is not None:
        return {"rows": [dict(row) for row in rows]}, None
    if isinstance(data, str):
        data = data.encode("utf-8")
    if not isinstance(data, (bytes, bytearray)):
        raise TypeError("send the table as bytes or text in `data`, or as dicts in `rows`")
    kind = _UPLOAD_TYPES.get(format or "", "application/octet-stream")
    return bytes(data), {"content-type": kind}


class Lookups(Group):
    """Lookup tables."""

    def list(self, limit: Optional[int] = None, cursor: Optional[str] = None,
             q: Optional[str] = None, builtin: Optional[bool] = None) -> Dict[str, Any]:
        return self._get("/v1/lookup-tables", limit=limit, cursor=cursor, q=q, builtin=builtin)

    def iter(self, limit: Optional[int] = None, **filters: Any) -> Iterator[Dict[str, Any]]:
        return self._iter("/v1/lookup-tables", limit, filters)

    def get(self, name: str, references: Optional[bool] = None) -> Dict[str, Any]:
        """A table's metadata. `references=True` adds the rules that use it."""
        return self._get("/v1/lookup-tables/%s" % quote(name), references=references)

    def _upload(self, method: str, path: str, query: Dict[str, Any], data: Any, rows: Any,
                format: Optional[str], options: Mapping[str, Any]) -> Dict[str, Any]:
        body, headers = _table_upload(data, rows, format)
        if isinstance(body, dict):
            body.update(_clean(options))
        else:
            query = dict(query, format=format, **options)
        return self._client.request(method, path, _clean(query) or None, body, headers)

    def create(self, name: str, data: Any = None, rows: Any = None,
               format: Optional[str] = None, key_column: Optional[str] = None,
               key_type: Optional[str] = None, description: Optional[str] = None
               ) -> Dict[str, Any]:
        """Create a table; refused when the name is taken. Send the content as `data`
        (the bytes or text of a CSV, JSON lines, JSON array or MMDB file) or as `rows`
        (a list of dicts). `key_type` is `exact`, `ci` or `cidr`."""
        return self._upload("POST", "/v1/lookup-tables", {"name": name}, data, rows, format,
                            {"key_column": key_column, "key_type": key_type,
                             "description": description})

    def put(self, name: str, data: Any = None, rows: Any = None,
            format: Optional[str] = None, key_column: Optional[str] = None,
            key_type: Optional[str] = None, description: Optional[str] = None
            ) -> Dict[str, Any]:
        """Create a table or replace its content. The version before is kept for
        `rollback`."""
        return self._upload("PUT", "/v1/lookup-tables/%s" % quote(name), {}, data, rows,
                            format, {"key_column": key_column, "key_type": key_type,
                                     "description": description})

    def update(self, name: str, **changes: Any) -> Dict[str, Any]:
        """Change `key_column`, `key_type`, `description` or `refresh` without
        uploading."""
        return self._client.patch("/v1/lookup-tables/%s" % quote(name), changes)

    def delete(self, name: str, force: bool = False) -> Dict[str, Any]:
        """Delete a table. Refused while a rule uses it, unless `force`."""
        return self._client.delete("/v1/lookup-tables/%s" % quote(name),
                                   {"force": True} if force else None)

    def rows(self, name: str, offset: Optional[int] = None, limit: Optional[int] = None,
             q: Optional[str] = None) -> Dict[str, Any]:
        """One page of rows. `q` keeps rows where any value contains the text."""
        return self._get("/v1/lookup-tables/%s/rows" % quote(name), offset=offset,
                         limit=limit, q=q)

    def iter_rows(self, name: str, limit: Optional[int] = None, q: Optional[str] = None
                  ) -> Iterator[Dict[str, Any]]:
        return self._iter("/v1/lookup-tables/%s/rows" % quote(name), limit, {"q": q})

    def append(self, name: str, data: Any = None, rows: Any = None,
               format: Optional[str] = None) -> Dict[str, Any]:
        """Add rows to a table."""
        return self._upload("POST", "/v1/lookup-tables/%s/rows" % quote(name), {}, data, rows,
                            format, {})

    def rollback(self, name: str) -> Dict[str, Any]:
        """Bring back the version before the current one."""
        return self._client.post("/v1/lookup-tables/%s/rollback" % quote(name))

    def refresh(self, name: str) -> Dict[str, Any]:
        """Fetch the table's refresh URL now."""
        return self._client.post("/v1/lookup-tables/%s/refresh" % quote(name))


class ThreatFeeds(Group):
    """Threat-intelligence feeds: lists of indicators somebody else publishes. The
    server fetches each one on a schedule and writes it to a lookup table, which is named
    after the feed unless the feed sets `table`. Reading needs `lookups:read`, everything
    else `lookups:write`.

    No answer carries a password, a token, a header value or the query string of the
    URL: `headers` come back as `***`, and `has_password`, `has_bearer_token` and
    `url_has_credentials` say what is saved."""

    def list(self) -> Dict[str, Any]:
        """`{"items", "presets", "types", "total"}`: every feed with its schedule,
        `status` (`fresh`, `failed`, `never_fetched` or `invalid`), last refresh, the
        indicators in its table by kind and its last error; the built-in feeds with
        their licence and whether each is `enabled`; and the feed types. The list is
        not paged."""
        return self._get("/v1/threat-feeds")

    def presets(self) -> List[Dict[str, Any]]:
        """The built-in feeds: `id`, `title`, `licence`, `terms_url`, `interval_seconds`,
        `needs_key` and `enabled`. Read the publisher's terms before relying on one."""
        return [dict(preset) for preset in self.list().get("presets") or []]

    def get(self, feed_id: str) -> Dict[str, Any]:
        return self._get("/v1/threat-feeds/%s" % quote(feed_id))

    def create(self, body: Mapping[str, Any]) -> Dict[str, Any]:
        """Add a feed of your own: `name`, `type` (`plain`, `csv`, `misp`, `stix` or
        `taxii`) and `url`, with `title`, `interval_seconds`, `expire_after_seconds`,
        `max_age_seconds`, `headers`, `username`, `password`, `bearer_token`, `options`
        and `table` as wanted. The server fetches the feed once as it makes it, so the
        lookup table is there when this returns. A feed that cannot be fetched is made
        all the same: read `status` and `last_error` of the answer, and try a
        definition with `test` first. 409 `name_taken` for a name in use."""
        return self._client.post("/v1/threat-feeds", dict(body))

    def add_preset(self, preset: str, interval_seconds: Optional[int] = None,
                   expire_after_seconds: Optional[int] = None,
                   max_age_seconds: Optional[int] = None) -> Dict[str, Any]:
        """Turn on a built-in feed, such as `cisa_kev`. A built-in feed takes its
        schedule and nothing else; the feed and its lookup table get the preset's
        name. As with `create`, the feed is fetched once as it is made. A value left
        as None is not sent; to keep indicators for ever, send
        `create({"preset": preset, "expire_after_seconds": None})`."""
        return self._client.post("/v1/threat-feeds", _clean({
            "preset": preset, "interval_seconds": interval_seconds,
            "expire_after_seconds": expire_after_seconds,
            "max_age_seconds": max_age_seconds}))

    def update(self, feed_id: str, body: Mapping[str, Any]) -> Dict[str, Any]:
        """Change a feed: send the fields to change. A field left out stays as it is,
        and so does a header sent back as `***` or a `url` sent back as it was shown.
        `{"expire_after_seconds": None}` keeps indicators for ever. A feed that comes
        from the server's configuration answers 409 `managed_by_configuration`."""
        return self._client.put("/v1/threat-feeds/%s" % quote(feed_id), dict(body))

    def delete(self, feed_id: str) -> Dict[str, Any]:
        """Stop fetching a feed. Returns `{"deleted", "id", "table", "table_kept"}`:
        the lookup table stays, because rules and enrichment may read it. Delete it
        with `client.lookups.delete` when it is no longer wanted."""
        return self._client.delete("/v1/threat-feeds/%s" % quote(feed_id))

    def refresh(self, feed_id: str) -> Dict[str, Any]:
        """Fetch a feed now, due or not. Returns `{"ok", "result", "error", "feed"}`.
        A feed that cannot be fetched or parsed is not an `ApiError`: the answer has
        `ok` false and the reason in `error`, and the table is as it was."""
        return self._client.post("/v1/threat-feeds/%s/refresh" % quote(feed_id))

    def test(self, body: Optional[Mapping[str, Any]] = None, preset: Optional[str] = None,
             feed_id: Optional[str] = None) -> Dict[str, Any]:
        """Fetch and parse a feed once without saving anything. Pass a definition as
        `body` (what `create` takes; the name may be left out), a built-in feed as
        `preset`, or a saved feed as `feed_id`; `feed_id` with a `body` tries those
        changes on the saved feed. Returns `{"ok", "error", "indicators", "shown",
        "counts"}` with the first indicators; `ok` is false with the reason in `error`
        when the feed cannot be fetched or parsed."""
        draft = dict(body or {})
        if preset is not None:
            draft["preset"] = preset
        if feed_id is not None:
            draft["id"] = feed_id
        return self._client.post("/v1/threat-feeds/test", draft)


class SavedQueries(_Crud):
    _path = "/v1/saved-queries"

    def take_ownership(self, saved_query_id: str) -> Dict[str, Any]:
        """Make the caller the owner of a saved query they can see. The audit log
        records who took it and who owned it before."""
        return self._client.post("/v1/saved-queries/%s/take-ownership"
                                 % quote(saved_query_id))


class Reports(Group):
    """Scheduled reports and the output of their runs."""

    def list(self, limit: Optional[int] = None, cursor: Optional[str] = None,
             q: Optional[str] = None, enabled: Optional[bool] = None) -> Dict[str, Any]:
        return self._get("/v1/reports", limit=limit, cursor=cursor, q=q, enabled=enabled)

    def iter(self, limit: Optional[int] = None, **filters: Any) -> Iterator[Dict[str, Any]]:
        return self._iter("/v1/reports", limit, filters)

    def create(self, body: Mapping[str, Any]) -> Dict[str, Any]:
        return self._client.post("/v1/reports", dict(body))

    def preview(self, report: Mapping[str, Any]) -> Dict[str, Any]:
        """Run a report that is not saved and return its output."""
        return self._client.post("/v1/reports/preview", {"report": dict(report)})

    def get(self, report_id: str) -> Dict[str, Any]:
        return self._get("/v1/reports/%s" % quote(report_id))

    def replace(self, report_id: str, body: Mapping[str, Any]) -> Dict[str, Any]:
        return self._client.put("/v1/reports/%s" % quote(report_id), dict(body))

    def update(self, report_id: str, **changes: Any) -> Dict[str, Any]:
        """Change only the keys given. Send `version` to refuse a concurrent edit."""
        return self._client.patch("/v1/reports/%s" % quote(report_id), changes)

    def delete(self, report_id: str) -> Dict[str, Any]:
        """Delete a report and its kept runs."""
        return self._client.delete("/v1/reports/%s" % quote(report_id))

    def run(self, report_id: str, deliver: bool = True,
            range: Optional[Mapping[str, Any]] = None) -> Dict[str, Any]:
        """Run the report now as the caller and wait for it. `deliver=False` keeps the
        output for download and sends it nowhere. `range` is a period for this run
        only, in the forms a report's own `range` takes, for example
        `{"start": "-7d", "end": "now"}`; without it the report's own period is run."""
        body = _clean({"range": dict(range) if range is not None else None,
                       "deliver": None if deliver else False})
        return self._client.post("/v1/reports/%s/run" % quote(report_id), body or None)

    def take_ownership(self, report_id: str) -> Dict[str, Any]:
        """Run the schedule with the caller's access from now on."""
        return self._client.post("/v1/reports/%s/take-ownership" % quote(report_id))

    def runs(self, report_id: str, limit: Optional[int] = None,
             cursor: Optional[str] = None) -> Dict[str, Any]:
        """The kept runs, newest first."""
        return self._get("/v1/reports/%s/runs" % quote(report_id), limit=limit, cursor=cursor)

    def get_run(self, report_id: str, run_id: str) -> Dict[str, Any]:
        return self._get("/v1/reports/%s/runs/%s" % (quote(report_id), quote(run_id)))

    def download(self, report_id: str, run_id: str, file: Optional[str] = None) -> bytes:
        """The output of a run as bytes. `file` names one file of a run that has
        several."""
        return self._client.get("/v1/reports/%s/runs/%s/download"
                                % (quote(report_id), quote(run_id)),
                                {"file": file} if file else None, raw=True)


class Playbooks(Group):
    """Response playbooks and their runs."""

    def list(self, limit: Optional[int] = None, cursor: Optional[str] = None,
             **filters: Any) -> Dict[str, Any]:
        """Filters: `q`, `trigger`, `enabled`."""
        return self._client.get("/v1/playbooks", _page(limit, cursor, filters))

    def iter(self, limit: Optional[int] = None, **filters: Any) -> Iterator[Dict[str, Any]]:
        return self._iter("/v1/playbooks", limit, filters)

    def create(self, body: Mapping[str, Any]) -> Dict[str, Any]:
        return self._client.post("/v1/playbooks", dict(body))

    def actions(self) -> Dict[str, Any]:
        """The actions a step can name, with their risk."""
        return self._get("/v1/playbooks/actions")

    def templates(self) -> Dict[str, Any]:
        """The playbooks that ship as starting points. Each item has a `playbook` to
        pass to `create` once the settings named in `fill_in` are your own. Nothing
        runs until you create a playbook from one."""
        return self._get("/v1/playbooks/templates")

    def settings(self) -> Dict[str, Any]:
        """The off switch (whether playbooks may run at all) and how many hours a run
        may wait for approval."""
        return self._get("/v1/playbooks/settings")

    def set_enabled(self, enabled: bool, reason: Optional[str] = None) -> Dict[str, Any]:
        """Turn every playbook off or on again. Say why in `reason`."""
        return self._client.put("/v1/playbooks/settings",
                                _clean({"enabled": enabled, "reason": reason}))

    def update_settings(self, enabled: Optional[bool] = None, reason: Optional[str] = None,
                        approval_expiry_hours: Optional[int] = None,
                        version: Optional[int] = None) -> Dict[str, Any]:
        """Change the playbook settings: the off switch (`enabled`, with an optional
        `reason`) and `approval_expiry_hours`, how long a run may wait for approval (1
        to 720). A setting that is left out keeps its value. `version` is the version
        `settings` gave: the change is made only while the settings are still at that
        version, and otherwise answered with 409 `version_conflict`."""
        return self._client.put("/v1/playbooks/settings", _clean({
            "enabled": enabled, "reason": reason,
            "approval_expiry_hours": approval_expiry_hours, "version": version}))

    def get(self, playbook_id: str) -> Dict[str, Any]:
        """One playbook. Its secrets are shown as markers."""
        return self._get("/v1/playbooks/%s" % quote(playbook_id))

    def replace(self, playbook_id: str, body: Mapping[str, Any]) -> Dict[str, Any]:
        return self._client.put("/v1/playbooks/%s" % quote(playbook_id), dict(body))

    def update(self, playbook_id: str, **changes: Any) -> Dict[str, Any]:
        """Change only the keys given. Send `version` to refuse a concurrent edit."""
        return self._client.patch("/v1/playbooks/%s" % quote(playbook_id), changes)

    def delete(self, playbook_id: str) -> Dict[str, Any]:
        """Delete a playbook. Its runs that have not finished are cancelled."""
        return self._client.delete("/v1/playbooks/%s" % quote(playbook_id))

    def run(self, playbook_id: str, alert_id: Optional[str] = None,
            input: Optional[Mapping[str, Any]] = None) -> Dict[str, Any]:
        """Start a run and wait for the steps that can run now. The `status` of the run
        is `succeeded`, `failed`, `cancelled`, or `pending_approval` when a step waits
        for someone to approve it."""
        return self._client.post("/v1/playbooks/%s/run" % quote(playbook_id), _clean({
            "alert_id": alert_id, "input": dict(input) if input is not None else None}))

    def dry_run(self, playbook_id: str, alert_id: Optional[str] = None,
                input: Optional[Mapping[str, Any]] = None) -> Dict[str, Any]:
        """What a run would do. Nothing is sent."""
        return self._client.post("/v1/playbooks/%s/dry-run" % quote(playbook_id), _clean({
            "alert_id": alert_id, "input": dict(input) if input is not None else None}))

    def runs(self, playbook_id: Optional[str] = None, limit: Optional[int] = None,
             cursor: Optional[str] = None, **filters: Any) -> Dict[str, Any]:
        """Runs, newest first: of one playbook, or of all when `playbook_id` is left
        out. Filters: `status`, `alert_id`."""
        if playbook_id is None:
            return self._client.get("/v1/playbook-runs", _page(limit, cursor, filters))
        return self._client.get("/v1/playbooks/%s/runs" % quote(playbook_id),
                                _page(limit, cursor, filters))

    def iter_runs(self, playbook_id: Optional[str] = None, limit: Optional[int] = None,
                  **filters: Any) -> Iterator[Dict[str, Any]]:
        path = "/v1/playbook-runs" if playbook_id is None \
            else "/v1/playbooks/%s/runs" % quote(playbook_id)
        return self._iter(path, limit, filters)

    def get_run(self, run_id: str) -> Dict[str, Any]:
        """One run with every step and what it sent."""
        return self._get("/v1/playbook-runs/%s" % quote(run_id))

    def approve_run(self, run_id: str, comment: Optional[str] = None) -> Dict[str, Any]:
        """Approve the step a run waits on. Refused for the person who asked for the
        run."""
        return self._client.post("/v1/playbook-runs/%s/approve" % quote(run_id),
                                 _clean({"comment": comment}))

    def reject_run(self, run_id: str, reason: Optional[str] = None) -> Dict[str, Any]:
        return self._client.post("/v1/playbook-runs/%s/reject" % quote(run_id),
                                 _clean({"reason": reason}))

    def cancel_run(self, run_id: str, reason: Optional[str] = None) -> Dict[str, Any]:
        return self._client.post("/v1/playbook-runs/%s/cancel" % quote(run_id),
                                 _clean({"reason": reason}))


class Compliance(Group):
    """Compliance evidence packs. Evidence supports an audit; it never says that a
    control is met."""

    def packs(self) -> Dict[str, Any]:
        """The packs shipped with the product."""
        return self._get("/v1/compliance/packs")

    def pack(self, pack_id: str) -> Dict[str, Any]:
        """One pack: its controls and their evidence items."""
        return self._get("/v1/compliance/packs/%s" % quote(pack_id))

    def evidence(self, pack_id: str, start: Any = None, end: Any = None,
                 controls: Optional[Sequence[str]] = None) -> Dict[str, Any]:
        """Build the evidence for a period (the last 30 days when left out), as the
        caller. `controls` limits it to these control ids."""
        return self._client.post("/v1/compliance/packs/%s/evidence" % quote(pack_id), _clean({
            "start": start, "end": end,
            "controls": list(controls) if controls is not None else None}))

    def evidence_file(self, pack_id: str, start: Any = None, end: Any = None,
                      controls: Optional[Sequence[str]] = None) -> bytes:
        """The same evidence as one self-contained HTML file, as bytes."""
        return self._client.get("/v1/compliance/packs/%s/evidence" % quote(pack_id), _clean({
            "start": start, "end": end, "format": "html",
            "controls": ",".join(controls) if controls else None}), raw=True)

    def install(self, pack_id: str, **options: Any) -> Dict[str, Any]:
        """Create a scheduled report from the pack. Returns the report."""
        return self._client.post("/v1/compliance/packs/%s/install" % quote(pack_id),
                                 options or None)


class Demo(Group):
    """The demo data: a fictional company's logs with connections, rules and alerts."""

    def status(self) -> Dict[str, Any]:
        """`{"present", "state", "summary", "progress", "error"}`; `state` is `absent`,
        `seeding`, `ready` or `failed`."""
        return self._get("/v1/demo")

    def seed(self, days: Optional[int] = None, events: Optional[int] = None,
             seed: Optional[int] = None, wait: bool = False) -> Dict[str, Any]:
        """Load the demo. The server starts the work and answers at once; poll
        `status()` until `state` is `ready`, or pass `wait=True` to get the answer when
        the demo is loaded. Loading a demo that is already there changes nothing."""
        return self._client.post("/v1/demo/seed", _clean({
            "days": days, "events": events, "seed": seed, "wait": True if wait else None}))

    def remove(self) -> Dict[str, Any]:
        """Remove what loading the demo made. Returns the server's whole answer:
        `{"removed": {kind: count}, "left": [{"what", "count", "why"}], "line"}`.
        `left` is what stays behind and why (the demo's documents in the built-in
        indexes, and an index that existed before the demo), and `line` is one sentence
        that says both. Without a demo the answer is `{"removed": {}}`."""
        return self._client.delete("/v1/demo")


class Dashboards(Group):
    def list(self, limit: Optional[int] = None, cursor: Optional[str] = None,
             **filters: Any) -> Dict[str, Any]:
        """Filters: `q`, `tag`, `owner`, `sort`."""
        return self._client.get("/v1/dashboards", _page(limit, cursor, filters))

    def iter(self, limit: Optional[int] = None, **filters: Any) -> Iterator[Dict[str, Any]]:
        return self._iter("/v1/dashboards", limit, filters)

    def create(self, body: Mapping[str, Any]) -> Dict[str, Any]:
        return self._client.post("/v1/dashboards", dict(body))

    def get(self, dashboard_id: str) -> Dict[str, Any]:
        return self._get("/v1/dashboards/%s" % quote(dashboard_id))

    def replace(self, dashboard_id: str, body: Mapping[str, Any]) -> Dict[str, Any]:
        return self._client.put("/v1/dashboards/%s" % quote(dashboard_id), dict(body))

    def update(self, dashboard_id: str, **changes: Any) -> Dict[str, Any]:
        """Change only the keys sent."""
        return self._client.patch("/v1/dashboards/%s" % quote(dashboard_id), changes)

    def delete(self, dashboard_id: str) -> Dict[str, Any]:
        return self._client.delete("/v1/dashboards/%s" % quote(dashboard_id))

    def run(self, dashboard_id: str, variables: Optional[Mapping[str, Any]] = None,
            range: Optional[Mapping[str, Any]] = None, panels: Optional[Sequence[str]] = None,
            refresh: bool = False) -> Dict[str, Any]:
        """Run every panel (or only `panels`) and return chart-ready data. `range` is
        `{"start": "-7d", "end": "now"}`."""
        return self._client.post("/v1/dashboards/%s/run" % quote(dashboard_id), _clean({
            "variables": dict(variables) if variables else None,
            "range": dict(range) if range else None,
            "panels": list(panels) if panels else None, "refresh": refresh or None}))

    def take_ownership(self, dashboard_id: str) -> Dict[str, Any]:
        """Make the caller the owner of a dashboard they can see. The owner and the
        roles in `editors` change a dashboard; anyone else with `dashboards:write` takes
        ownership first. The audit log records who took it and who owned it before."""
        return self._client.post("/v1/dashboards/%s/take-ownership" % quote(dashboard_id))

    def clone(self, dashboard_id: str, name: Optional[str] = None) -> Dict[str, Any]:
        return self._client.post("/v1/dashboards/%s/clone" % quote(dashboard_id),
                                 _clean({"name": name}) or None)

    def export(self, dashboard_id: str) -> Dict[str, Any]:
        """The dashboard as a document to keep in a file."""
        return self._get("/v1/dashboards/%s/export" % quote(dashboard_id))

    def import_document(self, document: Mapping[str, Any]) -> Dict[str, Any]:
        """Create a dashboard from an exported document."""
        return self._client.post("/v1/dashboards/import", dict(document))

    def preview(self, dashboard: Mapping[str, Any],
                variables: Optional[Mapping[str, Any]] = None,
                range: Optional[Mapping[str, Any]] = None) -> Dict[str, Any]:
        """Run a dashboard that is not saved."""
        return self._client.post("/v1/dashboards/preview", _clean({
            "dashboard": dict(dashboard), "variables": dict(variables) if variables else None,
            "range": dict(range) if range else None}))

    def builtins(self) -> Dict[str, Any]:
        """The dashboards shipped with the product."""
        return self._get("/v1/dashboards/builtin")

    def builtin(self, name: str) -> Dict[str, Any]:
        return self._get("/v1/dashboards/builtin/%s" % quote(name))

    def install_builtin(self, name: str, replace: bool = False) -> Dict[str, Any]:
        """Copy a built-in dashboard into the store."""
        return self._client.post("/v1/dashboards/builtin/%s/install" % quote(name),
                                 {"replace": bool(replace)})


# ------------------------------------------------------------------------------- admin


class Keys(Group):
    """API keys."""

    def list(self, limit: Optional[int] = None, cursor: Optional[str] = None,
             user_id: Optional[str] = None) -> Dict[str, Any]:
        return self._get("/v1/api-keys", limit=limit, cursor=cursor, user_id=user_id)

    def iter(self, limit: Optional[int] = None, **filters: Any) -> Iterator[Dict[str, Any]]:
        return self._iter("/v1/api-keys", limit, filters)

    def create(self, name: str, roles: Optional[Sequence[str]] = None,
               user_id: Optional[str] = None, expires_in_days: Optional[float] = None,
               expires_at: Optional[str] = None,
               allowed_cidrs: Optional[Sequence[str]] = None) -> Dict[str, Any]:
        """Create a key. The answer holds the key itself under `key`; it is shown only
        this once. `roles` is a subset of the owner's roles (all of them when left
        out); `user_id` makes the key for another user; `allowed_cidrs` are the networks
        the key may be used from (any, when left out)."""
        return self._client.post("/v1/api-keys", _clean({
            "name": name, "roles": list(roles) if roles is not None else None,
            "user_id": user_id, "expires_in_days": expires_in_days, "expires_at": expires_at,
            "allowed_cidrs": list(allowed_cidrs) if allowed_cidrs is not None else None}))

    def revoke(self, key_id: str) -> Dict[str, Any]:
        return self._client.delete("/v1/api-keys/%s" % quote(key_id))


class ServiceAccounts(Group):
    """Service accounts: identities for programs, which act through API keys and
    cannot sign in."""

    def list(self) -> Dict[str, Any]:
        """Every service account, with its roles, its data scope if it has one, who
        created it and when one of its keys was last used."""
        return self._get("/v1/service-accounts")

    def create(self, name: str, roles: Sequence[str], description: Optional[str] = None,
               scope: Optional[Mapping[str, Any]] = None, enabled: Optional[bool] = None
               ) -> Dict[str, Any]:
        """Create one. `scope` narrows what the roles may read: `indexes`,
        `restriction_filter`, `masked_fields`. The roles and the scope must be within
        what the caller holds."""
        return self._client.post("/v1/service-accounts", _clean({
            "name": name, "roles": list(roles), "description": description,
            "scope": dict(scope) if scope is not None else None, "enabled": enabled}))

    def get(self, account_id: str) -> Dict[str, Any]:
        return self._get("/v1/service-accounts/%s" % quote(account_id))

    def update(self, account_id: str, roles: Sequence[str],
               description: Optional[str] = None,
               scope: Optional[Mapping[str, Any]] = None, enabled: Optional[bool] = None,
               version: Optional[int] = None) -> Dict[str, Any]:
        """Replace what can change. `roles` is required; `description` and `scope` are
        cleared when left out; `enabled` is kept when left out. `version` guards
        against a lost update."""
        return self._client.put("/v1/service-accounts/%s" % quote(account_id), _clean({
            "roles": list(roles), "description": description,
            "scope": dict(scope) if scope is not None else None, "enabled": enabled,
            "version": version}))

    def delete(self, account_id: str) -> Dict[str, Any]:
        """Delete a service account and every API key it has."""
        return self._client.delete("/v1/service-accounts/%s" % quote(account_id))

    def keys(self, account_id: str) -> Dict[str, Any]:
        """The API keys of one service account. The keys themselves are never listed."""
        return self._get("/v1/service-accounts/%s/keys" % quote(account_id))

    def create_key(self, account_id: str, name: str, roles: Optional[Sequence[str]] = None,
                   expires_in_days: Optional[float] = None, expires_at: Optional[str] = None,
                   allowed_cidrs: Optional[Sequence[str]] = None) -> Dict[str, Any]:
        """Create an API key for a service account. The key itself is under `key` in
        the answer, this once. `roles` is a subset of the account's."""
        return self._client.post("/v1/service-accounts/%s/keys" % quote(account_id), _clean({
            "name": name, "roles": list(roles) if roles is not None else None,
            "expires_in_days": expires_in_days, "expires_at": expires_at,
            "allowed_cidrs": list(allowed_cidrs) if allowed_cidrs is not None else None}))

    def revoke_key(self, account_id: str, key_id: str) -> Dict[str, Any]:
        """Revoke one key of a service account. It stops working at once."""
        return self._client.delete("/v1/service-accounts/%s/keys/%s" % (
            quote(account_id), quote(key_id)))


class Secrets(Group):
    """The stored secrets and the key they are encrypted with. No secret and no key is
    ever in an answer: a key id is a fingerprint of a key."""

    def status(self, limit: Optional[int] = None) -> Dict[str, Any]:
        """Which key each stored secret is under: `key_id` (the current key),
        `old_key_ids`, the counts `current`, `old`, `unreadable` and `references`,
        `needs_rotation`, and under `items` the values that wait for a rotation."""
        return self._get("/v1/admin/secrets", limit=limit)

    def rotate(self) -> Dict[str, Any]:
        """Re-encrypt every stored secret with the current key. Run it after the server
        was started with the new key in TRAILGREP_SECRET_KEY and the one before in
        TRAILGREP_SECRET_KEY_OLD. Answers `rotated` (0 when all were current, so it is safe
        to repeat) and `old_keys_still_needed`. Raises `ApiError` (`secret_key_missing`,
        `old_key_missing`, `secret_unreadable`) and changes nothing when it cannot."""
        return self._client.post("/v1/admin/secrets/rotate", {})


class Intake(Group):
    """More ways in for logs: the catalogue of endpoints, and the syslog listeners.

    A listener belongs to the receiver of a push connection: what arrives on its port
    is ingested as that connection. The OTLP and Elasticsearch-compatible endpoints
    take no SDK call: an OpenTelemetry collector or a log shipper sends to them.
    """

    def endpoints(self, receiver_id: Optional[str] = None,
                  listener_id: Optional[str] = None) -> Dict[str, Any]:
        """The ways to send logs in, each with its URL and the settings to paste into
        a forwarder. `receiver_id` fills a receiver into the URLs and `listener_id` a
        syslog listener's port and protocol. The token is always a placeholder."""
        return self._get("/v1/intake/endpoints", receiver_id=receiver_id,
                         listener_id=listener_id)

    def listeners(self) -> Dict[str, Any]:
        """The syslog listeners with their status and counters."""
        return self._get("/v1/intake/listeners")

    def create_listener(self, body: Mapping[str, Any]) -> Dict[str, Any]:
        """Create a syslog listener: `name`, `protocol`, `host`, `port`, `receiver_id`
        and `enabled`. The server opens the port. Raises `ApiError` 409 when the port
        is taken."""
        return self._client.post("/v1/intake/listeners", dict(body))

    def get_listener(self, listener_id: str) -> Dict[str, Any]:
        return self._get("/v1/intake/listeners/%s" % quote(listener_id))

    def update_listener(self, listener_id: str, body: Mapping[str, Any]) -> Dict[str, Any]:
        """Replace a listener's settings. `{"enabled": false}` among them closes its
        socket."""
        return self._client.put("/v1/intake/listeners/%s" % quote(listener_id), dict(body))

    def delete_listener(self, listener_id: str) -> Dict[str, Any]:
        """Delete a listener and close its socket."""
        return self._client.delete("/v1/intake/listeners/%s" % quote(listener_id))


class Users(Group):
    def list(self, limit: Optional[int] = None, cursor: Optional[str] = None
             ) -> Dict[str, Any]:
        return self._get("/v1/users", limit=limit, cursor=cursor)

    def iter(self, limit: Optional[int] = None) -> Iterator[Dict[str, Any]]:
        return self._iter("/v1/users", limit, {})

    def create(self, username: str, password: Optional[str] = None,
               roles: Optional[Sequence[str]] = None, email: Optional[str] = None,
               name: Optional[str] = None, type: Optional[str] = None) -> Dict[str, Any]:
        """Create a user. Without a password the user signs in through single sign-on
        or acts through API keys. `type` is `human` or `service`."""
        return self._client.post("/v1/users", _clean({
            "username": username, "password": password, "roles": list(roles or []),
            "email": email, "name": name, "type": type}))

    def get(self, user_id: str) -> Dict[str, Any]:
        return self._get("/v1/users/%s" % quote(user_id))

    def update(self, user_id: str, **changes: Any) -> Dict[str, Any]:
        """Change `roles`, `active`, `password`, `email`, `name` or `unlock`."""
        return self._client.patch("/v1/users/%s" % quote(user_id), changes)

    def set_roles(self, user_id: str, roles: Sequence[str]) -> Dict[str, Any]:
        return self.update(user_id, roles=list(roles))

    def delete(self, user_id: str) -> Dict[str, Any]:
        return self._client.delete("/v1/users/%s" % quote(user_id))

    def sessions(self, user_id: str) -> Dict[str, Any]:
        """A user's live sessions (when each began, was last used and from where) and,
        under `mfa`, the state of their two-step sign-in. Never a token."""
        return self._get("/v1/users/%s/sessions" % quote(user_id))

    def revoke_sessions(self, user_id: str) -> Dict[str, Any]:
        """End every session of a user: they are signed out everywhere. Their API keys
        keep working. The answer's `revoked` is how many sessions ended."""
        return self._client.delete("/v1/users/%s/sessions" % quote(user_id))

    def reset_mfa(self, user_id: str, reason: Optional[str] = None) -> Dict[str, Any]:
        """Remove a user's authenticator and recovery codes, for someone who lost
        both. Their sessions end, and they set up a new authenticator at the next
        sign-in when the workspace requires one. `reason` goes to the audit log."""
        return self._client.post("/v1/users/%s/mfa/reset" % quote(user_id),
                                 _clean({"reason": reason}) or None)


class Roles(Group):
    def list(self) -> Dict[str, Any]:
        return self._get("/v1/roles")

    def create(self, body: Mapping[str, Any]) -> Dict[str, Any]:
        """A role: `name`, `permissions`, `indexes`, `restriction_filter`,
        `masked_fields`."""
        return self._client.post("/v1/roles", dict(body))

    def get(self, name: str) -> Dict[str, Any]:
        return self._get("/v1/roles/%s" % quote(name))

    def update(self, name: str, body: Mapping[str, Any]) -> Dict[str, Any]:
        return self._client.put("/v1/roles/%s" % quote(name), dict(body))

    def delete(self, name: str) -> Dict[str, Any]:
        return self._client.delete("/v1/roles/%s" % quote(name))

    def permissions(self) -> Dict[str, Any]:
        """The permission catalogue and the built-in roles."""
        return self._get("/v1/permissions")


class Settings(Group):
    def list(self, limit: Optional[int] = None, cursor: Optional[str] = None
             ) -> Dict[str, Any]:
        return self._get("/v1/settings", limit=limit, cursor=cursor)

    def get(self, name: str) -> Dict[str, Any]:
        return self._get("/v1/settings/%s" % quote(name))

    def put(self, name: str, value: Any, version: Optional[int] = None) -> Dict[str, Any]:
        """Store the value of a setting. `version` is the version `get` gave: the
        value is stored only while the setting is still at it, and a change someone
        else made since is answered with 409 `version_conflict`."""
        body = {"value": value}  # type: Dict[str, Any]
        if version is not None:
            body["version"] = version
        return self._client.put("/v1/settings/%s" % quote(name), body)

    def delete(self, name: str) -> Dict[str, Any]:
        return self._client.delete("/v1/settings/%s" % quote(name))


class SsoConnections(_Crud):
    """Single sign-on connections."""

    _path = "/v1/sso-connections"


class ScimTokens(Group):
    def list(self, limit: Optional[int] = None, cursor: Optional[str] = None
             ) -> Dict[str, Any]:
        return self._get("/v1/scim-tokens", limit=limit, cursor=cursor)

    def create(self, name: str, expires_in_days: Optional[float] = None) -> Dict[str, Any]:
        """Create a SCIM token. The answer holds the token under `token`, once."""
        return self._client.post("/v1/scim-tokens", _clean({
            "name": name, "expires_in_days": expires_in_days}))

    def revoke(self, token_id: str) -> Dict[str, Any]:
        return self._client.delete("/v1/scim-tokens/%s" % quote(token_id))


class Sessions(Group):
    def list(self, limit: Optional[int] = None, cursor: Optional[str] = None,
             user_id: Optional[str] = None) -> Dict[str, Any]:
        return self._get("/v1/sessions", limit=limit, cursor=cursor, user_id=user_id)

    def revoke(self, session_id: str) -> Dict[str, Any]:
        return self._client.delete("/v1/sessions/%s" % quote(session_id))


class Audit(Group):
    """The audit log: who did what."""

    def list(self, start: Any = None, end: Any = None, actor: Optional[str] = None,
             action: Optional[str] = None, outcome: Optional[str] = None,
             limit: Optional[int] = None, cursor: Optional[str] = None) -> Dict[str, Any]:
        """One page of audit events, newest first. `action` may be a pattern such as
        `rule.*`; `outcome` is `success`, `failure` or `denied`. When `truncated` is
        true, older events match, or may: `next` is the `cursor` of the page after this
        one, to send with the same filters.

        A page is not the trail. It can hold no event and still have a `next`, when the
        server looked at as many waiting events as one read takes and found none that
        match: `items` being empty says that the trail has no such event only when
        `truncated` is false. `iter` reads on for you."""
        return self._get("/v1/audit", start=start, end=end, actor=actor, action=action,
                         outcome=outcome, limit=limit, cursor=cursor)

    def iter(self, start: Any = None, end: Any = None, actor: Optional[str] = None,
             action: Optional[str] = None, outcome: Optional[str] = None,
             limit: Optional[int] = None, page_size: int = 500,
             allow_partial: bool = False) -> Iterator[Dict[str, Any]]:
        """Every matching event, newest first, each one once. A page is asked for with
        the cursor the server gave with the page before it, so the log is read through
        however many events share a second or a time. The cursor is followed for as
        long as the server gives one, also from a page that holds no event: the server
        looks at a limited number of waiting events in one read, and goes on from there
        with the next.

        Raises `ApiError` with the code `incomplete_result` when the server says that
        older events match (`truncated`) and gives no cursor to read them with, or
        gives one it gave before: the events yielded so far are not the whole log, and
        ending quietly would say they were. `allow_partial=True` ends the read there
        without an error. `limit` stops after that many events and raises nothing."""
        from .client import _items, not_whole, said
        given = 0
        cursor = None  # type: Optional[str]
        used = set()  # type: set
        while True:
            page = self.list(start, end, actor, action, outcome, page_size, cursor)
            for item in page.get("items") or []:
                if limit is not None and given >= limit:
                    return
                given += 1
                yield item
            if limit is not None and given >= limit:
                return
            cursor = page.get("next")
            if cursor and cursor not in used:
                used.add(cursor)
                continue
            if not cursor and not page.get("truncated"):
                return                               # the end of the trail
            if allow_partial:
                return
            if cursor:
                raise not_whole(
                    "The audit log", "cannot be read to its end: after %s the server gave "
                    "the cursor of an earlier page again." % _items(given, "event"),
                    given, said(page), {"cursor": cursor})
            raise not_whole(
                "The audit log", "holds older events that match, and the server gave no "
                "way to read on to them after %s." % _items(given, "event"),
                given, said(page), {"truncated": True})


class Usage(Group):
    def get(self, start: Any = None, end: Any = None, by: Optional[str] = None
            ) -> Dict[str, Any]:
        """Bytes collected, indexed and scanned, and queries run."""
        return self._get("/v1/usage", start=start, end=end, by=by)

    def summary(self, start: Any = None, end: Any = None, by: Optional[str] = None
                ) -> Dict[str, Any]:
        """Usage between two days, grouped by `day`, `index`, `source_type` or
        `connection`."""
        return self._get("/v1/usage/summary", start=start, end=end, by=by)

    def estimate(self, start: Any = None, end: Any = None) -> Dict[str, Any]:
        """The cost estimate for a range under the workspace's price table: one line
        per index, `usage_amount`, `base_amount` (the base fee for each calendar month in
        the range) and `total`."""
        return self._get("/v1/usage/estimate", start=start, end=end)

    def quote(self, gb_per_day: Any, profile: Optional[str] = None,
              retention_days: Optional[int] = None, hosted_index: Optional[bool] = None
              ) -> Dict[str, Any]:
        """What a steady ingest would cost under the workspace's price table.

        gb_per_day: the GB of logs a day, for example 250.
        profile: `full`, `lean` (the default), `compact` or `slim`.
        retention_days: how long events are kept (30 when left out).
        hosted_index: True when the hosted service keeps the index instead of your
            bucket.

        One index, a year of 365 days in 12 equal months, priced by the function that
        prices real usage. `month` and `year` each hold `usage_amount`, `base_amount`
        (the base fee of the price table) and `amount`, their sum. The same inputs
        always give the same figures."""
        return self._get("/v1/usage/quote", gb_per_day=gb_per_day, profile=profile,
                         retention_days=retention_days, hosted_index=hosted_index)

    def budget(self) -> Dict[str, Any]:
        """The ingest budget, the GB ingested this month so far, the projection for the
        whole month and the state: `ok`, `warning` or `exceeded`."""
        return self._get("/v1/usage/budget")

    def set_budget(self, monthly_gb: Optional[float] = None,
                   warn_at: Optional[Iterable[float]] = None,
                   on_exceed: Optional[str] = None, budget_sink_id: Optional[str] = None,
                   connection_caps: Optional[Iterable[Mapping[str, Any]]] = None,
                   version: Optional[int] = None) -> Dict[str, Any]:
        """Set the ingest budget. The whole budget is replaced, so give every part you
        want to keep.

        monthly_gb: the ceiling in GB for a calendar month (UTC). None means no budget.
        warn_at: fractions of it announced once a month each (0.8 and 1.0 when left out).
        on_exceed: `notify` (the default), or `pause` to pause every connection when the
            budget is reached.
        budget_sink_id: the alert destination that is told.
        connection_caps: `[{"connection_id": ..., "daily_gb": ...}]`; each pauses one
            connection for the rest of the UTC day.
        version: the `version` that `budget` gave. The budget is replaced only while it
            is still at that version; a save someone else made since you read it is
            answered with 409 `version_conflict` and nothing is stored. Give it whenever
            you send back parts of a budget you read."""
        body = {"monthly_gb": monthly_gb}  # type: Dict[str, Any]
        if warn_at is not None:
            body["warn_at"] = list(warn_at)
        if on_exceed is not None:
            body["on_exceed"] = on_exceed
        if budget_sink_id is not None:
            body["budget_sink_id"] = budget_sink_id
        if connection_caps is not None:
            body["connection_caps"] = [dict(item) for item in connection_caps]
        if version is not None:
            body["version"] = version
        return self._client.put("/v1/usage/budget", body)


class Health(Group):
    """System health. A part is one of `sources`, `rules`, `sinks`, `engine`,
    `storage` and `ingest`."""

    def get(self, refresh: Optional[bool] = None) -> Dict[str, Any]:
        """Overall status, the reason in words and each part in brief."""
        return self._get("/v1/health", refresh=refresh)

    def part(self, name: str, refresh: Optional[bool] = None,
             status: Optional[str] = None) -> Dict[str, Any]:
        return self._get("/v1/health/%s" % quote(name), refresh=refresh, status=status)

    def sources(self, refresh: Optional[bool] = None) -> Dict[str, Any]:
        return self.part("sources", refresh)

    def rules(self, refresh: Optional[bool] = None) -> Dict[str, Any]:
        return self.part("rules", refresh)

    def sinks(self, refresh: Optional[bool] = None) -> Dict[str, Any]:
        return self.part("sinks", refresh)

    def engine(self, refresh: Optional[bool] = None) -> Dict[str, Any]:
        return self.part("engine", refresh)

    def storage(self, refresh: Optional[bool] = None) -> Dict[str, Any]:
        return self.part("storage", refresh)

    def ingest(self, refresh: Optional[bool] = None) -> Dict[str, Any]:
        return self.part("ingest", refresh)

    def history(self, part: Optional[str] = None) -> Dict[str, Any]:
        """When each part changed state, newest first."""
        return self._get("/v1/health/history", part=part)


class Agent(Group):
    """The AI analyst."""

    def status(self) -> Dict[str, Any]:
        """Configured or not, and why. Never calls a model."""
        return self._get("/v1/agent/status")

    def ask(self, question: str, start: Any = None, end: Any = None) -> Dict[str, Any]:
        return self._client.post("/v1/agent/ask", _clean({
            "question": question, "start": start, "end": end}))

    def triage(self, alert_id: str) -> Dict[str, Any]:
        """Triage one alert; writes a note on it."""
        return self._client.post("/v1/agent/triage/%s" % quote(alert_id))

    def runs(self, kind: Optional[str] = None, alert_id: Optional[str] = None,
             limit: Optional[int] = None, cursor: Optional[str] = None) -> Dict[str, Any]:
        return self._get("/v1/agent/runs", kind=kind, alert_id=alert_id, limit=limit,
                         cursor=cursor)

    def run(self, run_id: str) -> Dict[str, Any]:
        """One run with its tool calls and evidence."""
        return self._get("/v1/agent/runs/%s" % quote(run_id))


class AuthApi(Group):
    """Sign-in state, first-run setup, and the caller's own password, sessions and
    two-step sign-in.

    A script uses an API key. The methods that act on the caller's own account
    (`change_password`, `revoke_other_sessions`, `mfa_enroll`, `mfa_enroll_confirm`,
    `mfa_disable`, `mfa_recovery_codes`) need a session instead: sign in first with
    `client.login(username, password)`. An administrator acts on someone else's account
    with `client.users.reset_mfa`, `client.users.revoke_sessions` and
    `client.users.update(user_id, password=...)`, which work with a key.
    """

    def status(self) -> Dict[str, Any]:
        """Is first-run setup needed, and how can one sign in. Needs no key."""
        return self._get("/v1/auth/status")

    def setup(self, username: str, password: str, name: Optional[str] = None,
              workspace: Optional[str] = None) -> Dict[str, Any]:
        """Create the first administrator. Works only while no user exists."""
        return self._client.post("/v1/auth/setup", _clean({
            "username": username, "password": password, "name": name, "workspace": workspace}))

    def mfa_status(self) -> Dict[str, Any]:
        """Whether two-step sign-in is on for the caller, whether the workspace
        requires it, how many recovery codes are left and whether this session passed
        it. Never the secret or a code. Answers for a key too."""
        return self._get("/v1/auth/mfa")

    def mfa_enroll(self, password: str) -> Dict[str, Any]:
        """Start setting up an authenticator. The password is asked for again, so a
        session left open cannot attach someone else's authenticator. Answers with the
        secret and the `otpauth://` URI, this once."""
        return self._client.post("/v1/auth/mfa/enroll", {"password": password})

    def mfa_enroll_confirm(self, code: str) -> Dict[str, Any]:
        """Turn two-step sign-in on with the first code from the authenticator. This
        session stays; the caller's other sessions end. Answers with the ten recovery
        codes, shown this once."""
        return self._client.post("/v1/auth/mfa/enroll/confirm", {"code": str(code)})

    def mfa_disable(self, code: str) -> Dict[str, Any]:
        """Turn the caller's own two-step sign-in off: `code` is from the authenticator,
        or a recovery code. Refused while the workspace requires two-step sign-in."""
        return self._client.post("/v1/auth/mfa/disable", {"code": str(code)})

    def mfa_recovery_codes(self, code: str) -> Dict[str, Any]:
        """Replace the caller's recovery codes: `code` is from the authenticator. The old
        codes stop working; the ten new ones are under `recovery_codes`, this once."""
        return self._client.post("/v1/auth/mfa/recovery-codes", {"code": str(code)})

    def mfa_verify(self, code: str) -> Dict[str, Any]:
        """The second step of a sign-in that `client.login` began: the code from the
        authenticator, or a recovery code. On success the client holds the session.
        `client.login(username, password, code)` does both steps in one call."""
        return self._client.second_step("/v1/auth/mfa/verify", {"code": str(code)})

    def mfa_setup(self) -> Dict[str, Any]:
        """Start setting up an authenticator during a sign-in that `client.login` began
        and the server answered with `mfa_enrollment_required`. Answers with the secret
        and the `otpauth://` URI; asking again makes a new secret."""
        return self._client.second_step("/v1/auth/mfa/setup")

    def mfa_setup_confirm(self, code: str) -> Dict[str, Any]:
        """Finish setting up the authenticator with its first code and sign in. The
        answer also holds `recovery_codes`, shown this once; the client holds the
        session."""
        return self._client.second_step("/v1/auth/mfa/setup/confirm", {"code": str(code)})

    def change_password(self, current_password: str, new_password: str) -> Dict[str, Any]:
        """Change the caller's own password. The new one must meet the password policy;
        the error says what to fix. Every other session of the caller ends."""
        return self._client.post("/v1/auth/password", {
            "current_password": current_password, "new_password": new_password})

    def revoke_other_sessions(self) -> Dict[str, Any]:
        """End every session of the caller except the one making this request. The
        answer's `revoked` is how many ended."""
        return self._client.post("/v1/auth/sessions/revoke-others")
