"""Saved queries (`/v1/saved-queries`) and each caller's recent queries
(`GET /v1/query/history`).

Saved queries are records of the store kind `saved_queries`:

    {"name", "query", "start", "end", "sharing", "description", "tags", "owner", "owner_name"}

and the API shows one as:

    {"id", "name", "description", "query", "start", "end", "owner", "owner_id", "shared",
     "sharing", "tags", "version", "created_at", "updated_at"}

`start` and `end` are kept as written (`-24h`, `now`, or RFC 3339), so a saved relative
range stays relative. `sharing` is `private` (only its owner sees it) or `workspace`
(everyone who may read saved queries sees it); `shared` is the same as true or false,
and a request may send either. `owner` is the owner's user name and `owner_id` their
id. Only the owner changes or deletes a saved query; a caller who may change workspace
settings may also change or delete a shared one, so a shared query does not become
permanent when its owner leaves. To anyone else a private query does not exist.

History is one record per run in the store kind `query_jobs` with `"record": "history"`
(that kind is not audited, and history is written on every search). Running the same
query over the same range again updates the newest entry instead of adding one. Each
caller keeps the newest `history_per_user` entries. The owner of saved queries and of
history is the user, however they signed in.

A run is remembered in one store transaction, from the look at the newest entry to the
write: two runs of one query at the same moment (two tabs, a dashboard and a script,
two server processes on one data directory) are counted one after the other, and both
are counted.

`matched` of an entry is the number of events that matched, and only that. A run that
stopped before it had counted them all (its `limit`, or the scan limit) knows how many
it had found by then, not how many there are: the entry then has `matched` null,
`more` true and that number as `at_least`. So has a run that stopped at a `head` which
had its rows: its result was whole, and nobody counted. `more` of an entry is about
the count, not about the rows of the answer: it is true exactly when `at_least` is a
number.

Entries written before a count that stopped at a `head` was told apart hold the rows of
that `head` as `matched`, and nothing in them says so. They are known by what they lack
(`COUNTING`), and one whose query has such a `head`, with a number that is not below
the rows of that `head`, is shown with its number as `at_least`
(`_before_head_was_told`).
"""

from typing import Any, Dict, List, Optional

from . import settings
from .errors import bad_request, forbidden, not_found
from .timerange import resolve_range, rfc3339

__all__ = ["SavedQueries", "History", "counted", "owner_of", "SHARING", "SORTABLE"]

SAVED = "saved_queries"
JOBS = "query_jobs"
SHARING = ("private", "workspace")
SORTABLE = ("name", "created_at", "updated_at")
MAX_QUERY_CHARS = 20000
MAX_NAME_CHARS = 127
#: How a history entry keeps its count, as the entry says of itself (`counting`). 2: a
#: count that stopped at a `head` is `at_least`, not `matched`. An entry without it was
#: written before that.
COUNTING = 2


def owner_of(principal: Any) -> str:
    """The user behind a principal: the same for their sessions and their API keys."""
    return getattr(principal, "user_id", None) or principal.id


def _text(body: Dict[str, Any], name: str, required: bool = False, limit: int = 2000) -> Any:
    value = body.get(name)
    if value is None and not required:
        return None
    if not isinstance(value, str) or (required and not value.strip()):
        raise bad_request("`%s` must be %stext." % (name, "non-empty " if required else ""), name)
    if len(value) > limit:
        raise bad_request("`%s` may be at most %d characters." % (name, limit), name)
    return value


class SavedQueries(object):
    def __init__(self, app: Any):
        self.app = app

    def _clean(self, body: Dict[str, Any]) -> Dict[str, Any]:
        """The stored fields from a request body, checked."""
        from ..query import parse
        if not isinstance(body, dict):
            raise bad_request("The request body must be a JSON object.")
        query = body.get("query", body.get("text"))
        if not isinstance(query, str) or not query.strip():
            raise bad_request("`query` is required: the query text to save.", "query")
        if len(query) > MAX_QUERY_CHARS:
            raise bad_request("`query` may be at most %d characters." % MAX_QUERY_CHARS, "query")
        parse(query)  # QueryError carries the position for the editor
        start, end = body.get("start"), body.get("end")
        for name, value in (("start", start), ("end", end)):
            if value is not None and not isinstance(value, str):
                raise bad_request("`%s` must be text such as -24h, now or an RFC 3339 time."
                                  % name, name)
        resolve_range(start, end, self.app.now())
        sharing = body.get("sharing")
        if sharing is None:
            shared = body.get("shared", False)
            if not isinstance(shared, bool):
                raise bad_request("`shared` must be true or false.", "shared")
            sharing = "workspace" if shared else "private"
        if sharing not in SHARING:
            raise bad_request("`sharing` must be private or workspace.", "sharing")
        tags = body.get("tags") or []
        if not isinstance(tags, list) or not all(isinstance(tag, str) and tag for tag in tags):
            raise bad_request("`tags` must be a list of text.", "tags")
        return {"name": _text(body, "name", required=True, limit=MAX_NAME_CHARS).strip(),
                "query": query, "start": start, "end": end, "sharing": sharing,
                "description": _text(body, "description"), "tags": tags}

    @staticmethod
    def _view(record: Any) -> Dict[str, Any]:
        body = record.body
        return {"id": record.id, "name": body.get("name"),
                "description": body.get("description") or "", "query": body.get("query"),
                "start": body.get("start"), "end": body.get("end"),
                "owner": body.get("owner_name") or body.get("owner"),
                "owner_id": body.get("owner"),
                "shared": body.get("sharing") == "workspace",
                "sharing": body.get("sharing") or "private",
                "tags": list(body.get("tags") or []), "version": record.version,
                "created_at": record.created_at, "updated_at": record.updated_at}

    def _visible(self, principal: Any, record: Any) -> bool:
        return record.body.get("sharing") == "workspace" \
            or record.body.get("owner") == owner_of(principal)

    def _editable(self, request: Any, record_id: str) -> Any:
        """The record when the caller may change it. Raises 404 or 403."""
        principal = request.principal
        record = self.app.store.find(SAVED, record_id)
        if record is None or not self._visible(principal, record):
            raise not_found("saved query")
        if record.body.get("owner") == owner_of(principal):
            return record
        if request.access.allowed("settings:write"):
            return record  # shared, and the caller administers the workspace
        raise forbidden("Only %s, who saved this query, can change or delete it. Save your "
                        "own copy instead." % (record.body.get("owner_name") or "its owner"))

    def create(self, request: Any, body: Dict[str, Any]) -> Dict[str, Any]:
        principal = request.principal
        clean = self._clean(body)
        clean["owner"] = owner_of(principal)
        clean["owner_name"] = getattr(principal, "username", None)
        return self._view(self.app.store.create(SAVED, clean, actor=principal))

    def get(self, request: Any, record_id: str) -> Dict[str, Any]:
        record = self.app.store.find(SAVED, record_id)
        if record is None or not self._visible(request.principal, record):
            raise not_found("saved query")
        return self._view(record)

    def list(self, request: Any, limit: int = 50, offset: int = 0, mine: bool = False,
             q: Optional[str] = None, sort: Optional[str] = None) -> Dict[str, Any]:
        """The caller's own queries and the shared ones: `{"items", "total", "next"}`.
        `mine` leaves out other people's; `q` keeps those whose name, description, query
        or tags contain the text; `sort` is `name`, `created_at` or `updated_at`, with a
        leading `-` for descending (the default is oldest first). `total` counts every
        match and `next` is the `offset` of the next page, or None on the last."""
        principal = request.principal
        me = owner_of(principal)
        wanted = q.strip().lower() if isinstance(q, str) else ""
        found = []  # type: List[Dict[str, Any]]
        for record in self.app.store.list_all(SAVED):
            if record.body.get("owner") != me and (mine or not self._visible(principal, record)):
                continue
            view = self._view(record)
            if wanted and wanted not in " ".join(
                    [view["name"] or "", view["description"], view["query"] or ""]
                    + view["tags"]).lower():
                continue
            found.append(view)
        if sort:
            key = sort[1:] if sort.startswith("-") else sort
            if key not in SORTABLE:
                raise bad_request("`sort` must be one of %s, with a leading - for descending."
                                  % ", ".join(SORTABLE), "sort")
            found.sort(key=lambda view: (str(view[key] or "").lower(), view["id"]),
                       reverse=sort.startswith("-"))
        page = found[offset:offset + limit]
        more = offset + limit < len(found)
        return {"items": page, "total": len(found), "next": str(offset + limit) if more else None}

    def update(self, request: Any, record_id: str, body: Dict[str, Any]) -> Dict[str, Any]:
        """Replace a saved query with what is sent; its owner stays.

        One transaction, which holds the store's write lock from the look at the stored
        query to the write. Whether the caller may change it and who owns it are read
        from the query as it is stored at that moment. Read before the write, they
        could be a moment old: a query its owner had just made private was written
        back as shared by a caller who could no longer see it, in this process or in
        another one on the same data directory, and nothing said so."""
        with self.app.store.transaction():
            record = self._editable(request, record_id)
            clean = self._clean(body)
            mine = record.body.get("owner") == owner_of(request.principal)
            if not mine and clean["sharing"] != "workspace":
                raise forbidden("Only its owner can make a shared query private.")
            clean["owner"] = record.body.get("owner")
            clean["owner_name"] = record.body.get("owner_name")
            version = body.get("version")
            if isinstance(version, bool) or not isinstance(version, int):
                version = None
            return self._view(self.app.store.update(SAVED, record_id, clean, version=version,
                                                    actor=request.principal))

    def delete(self, request: Any, record_id: str) -> Dict[str, Any]:
        # One transaction: the caller may delete the query as it is stored now.
        with self.app.store.transaction():
            self._editable(request, record_id)
            self.app.store.delete(SAVED, record_id, actor=request.principal)
        return {"deleted": True, "id": record_id}


def counted(meta: Optional[Dict[str, Any]]) -> Dict[str, Any]:
    """What a run's `meta` says about how many events matched, as history keeps it:
    `{"matched", "more", "at_least"}`.

    `meta.matched` is the number of events that match when the index answered the
    filter (`exact`), and when the run read to the end. A run that stopped earlier, at
    its `limit` or at the scan limit, has in `matched` the events it had found by then:
    that is kept as `at_least`, with `more` true and `matched` None, so that nobody
    reads it as the total. A run that stopped at a `head` which had its rows says so
    itself: its `meta.matched` is None and the number is `meta.at_least`
    (`trailgrep.query.execute`). It is kept the same way. The answer of that run was
    whole and its `meta.more` false; `more` here says that more events matched, or may
    have, than the number kept."""
    meta = meta or {}
    found = meta.get("matched")
    least = meta.get("at_least")
    if found is None and not isinstance(least, bool) and isinstance(least, (int, float)):
        return {"matched": None, "more": True, "at_least": least}
    if isinstance(found, bool) or not isinstance(found, (int, float)):
        return {"matched": None, "more": None, "at_least": None}
    cut = meta.get("exact") is not True and bool(meta.get("more") or meta.get("partial"))
    return {"matched": None if cut else found, "more": cut,
            "at_least": found if cut else None}


def _head_rows(text: Any) -> Optional[int]:
    """The rows of the `head` a read of this query stopped at, as the executor read when
    the entries without `counting` were written: a `head` first, or one behind stages
    that give a row for each row (`eval`, `fields`, `rename`, `rex`, `lookup`, a left
    `join`). None when the query has no such `head`, and for a text that does not
    parse."""
    from ..query import QueryError, ast, parse
    try:
        stages = parse(text).stages or ()
    except (QueryError, RecursionError, TypeError, ValueError):
        return None
    for stage in stages:
        if isinstance(stage, ast.Head):
            return max(int(stage.n), 0)
        if isinstance(stage, ast.Join):
            if stage.kind != "left":
                return None
        elif not isinstance(stage, (ast.Eval, ast.Fields, ast.Rename, ast.Rex, ast.Lookup)):
            return None
    return None


def _before_head_was_told(body: Dict[str, Any]) -> Dict[str, Any]:
    """The count of an entry written before a count that stopped at a `head` was told
    apart from a total, as it can be shown now: `{"matched", "more", "at_least"}`.

    Such an entry of `msg=*ell* | head 5` holds `matched: 5` for a filter that matches
    3,000 events, and so does the entry of a run that found five and no more. The run
    is gone and the entry does not say which it was. What is true of both is that at
    least five matched, so the number is shown as `at_least`, with `matched` None and
    `more` true, as for a run that is known to have stopped. That gives up the totals
    such entries did hold (the index had counted the filter); running the query again
    writes the entry anew.

    A number below the rows of the `head` is a total: the `head` never had its rows, so
    the read went to the end. Such entries, entries of other queries, and entries that
    have no number, are shown as they are."""
    found = body.get("matched")
    as_kept = {"matched": found, "more": body.get("more"), "at_least": body.get("at_least")}
    if body.get("counting") == COUNTING or isinstance(found, bool) \
            or not isinstance(found, (int, float)):
        return as_kept
    rows = _head_rows(body.get("query"))
    if rows is None or found < rows:
        return as_kept
    return {"matched": None, "more": True, "at_least": found}


class History(object):
    def __init__(self, app: Any):
        self.app = app

    def record(self, principal: Any, text: str, start: Any, end: Any,
               meta: Optional[Dict[str, Any]] = None, source: str = "api",
               how: str = "query") -> None:
        """Remember a query that ran. `start` and `end` are kept as the caller wrote them.
        A failure to write history is logged and never fails the query."""
        if not isinstance(text, str) or not text.strip() or len(text) > MAX_QUERY_CHARS:
            return
        owner = owner_of(principal)
        meta = meta or {}
        now = self.app.now()
        entry = {"record": "history", "owner": owner, "query": text,
                 "start": start if isinstance(start, (str, int, float)) else None,
                 "end": end if isinstance(end, (str, int, float)) else None,
                 "ran_at": now, "runs": 1,
                 "total_ms": meta.get("total_ms"), "source": source, "how": how,
                 "counting": COUNTING}
        entry.update(counted(meta))
        store = self.app.store
        mine = {"record": "history", "owner": owner}
        try:
            # One transaction, which holds the store's write lock from the look at the
            # newest entry to the write. Outside one, two runs of the same query at the
            # same moment both read the same count and one of them was lost; two first
            # runs both added an entry; and the entries over the limit were counted and
            # removed with new ones arriving in between.
            with store.transaction():
                newest = store.list(JOBS, mine, 1, order="desc").items
                same = newest and all(newest[0].body.get(name) == entry[name]
                                      for name in ("query", "start", "end"))
                if same:
                    entry["runs"] = int(newest[0].body.get("runs") or 1) + 1
                    store.update(JOBS, newest[0].id, entry)
                    return
                store.create(JOBS, entry, actor=principal)
                keep = settings.load(self.app)["history_per_user"]
                extra = store.count(JOBS, mine) - keep
                if extra > 0:
                    for old in store.list(JOBS, mine, extra).items:
                        store.delete(JOBS, old.id)
        except Exception as err:  # noqa: BLE001 - history is a convenience, the query ran
            self.app.log("query history was not written: %s: %s" % (type(err).__name__, err))

    def list(self, principal: Any, limit: int = 50, cursor: Optional[str] = None) -> Dict[str, Any]:
        """The caller's queries, most recent first: `{"items", "total", "next"}`."""
        mine = {"record": "history", "owner": owner_of(principal)}
        page = self.app.store.list(JOBS, mine, limit, cursor, order="desc")
        items = []
        for record in page.items:
            body = record.body
            count = _before_head_was_told(body)
            items.append({"id": record.id, "query": body.get("query"), "start": body.get("start"),
                          "end": body.get("end"), "ran_at": rfc3339(body.get("ran_at")),
                          "runs": body.get("runs"), "matched": count["matched"],
                          # None on an entry written before these were kept: whether
                          # its `matched` is the total is then not known.
                          "more": count["more"], "at_least": count["at_least"],
                          "total_ms": body.get("total_ms"), "source": body.get("source"),
                          "how": body.get("how")})
        return {"items": items, "total": self.app.store.count(JOBS, mine),
                "next": page.next_cursor}

    def recent_fields(self, principal: Any, entries: int = 30) -> List[str]:
        """The fields the caller's latest queries name, newest first."""
        from ..query import QueryError, parse
        from .suggest import query_fields
        found = []  # type: List[str]
        page = self.app.store.list(JOBS, {"record": "history", "owner": owner_of(principal)},
                                   entries, order="desc")
        for record in page.items:
            try:
                names = query_fields(parse(record.body.get("query") or ""))
            except (QueryError, RecursionError):
                continue
            found.extend(name for name in names if name not in found)
        return found
