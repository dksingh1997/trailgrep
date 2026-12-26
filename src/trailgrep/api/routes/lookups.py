"""Lookup tables. See docs/spec/api.md ("Library and admin").

    GET    /v1/lookup-tables                      list
    POST   /v1/lookup-tables                      create (409 when the name is taken)
    GET    /v1/lookup-tables/{name}               metadata
    PUT    /v1/lookup-tables/{name}               create or replace the content
    PATCH  /v1/lookup-tables/{name}               change key column, key type, description, refresh
    DELETE /v1/lookup-tables/{name}               delete; ?force=true when it is still used
    GET    /v1/lookup-tables/{name}/rows          rows; ?offset=&limit=&q=
    POST   /v1/lookup-tables/{name}/rows          append rows
    POST   /v1/lookup-tables/{name}/rollback      bring back the version before
    POST   /v1/lookup-tables/{name}/refresh       fetch the refresh URL now

A table body is CSV (`text/csv`), JSON lines (`application/x-ndjson`) or a JSON array of
objects (`application/json`). Options go in the query string: `key_column`, `key_type`
(`exact`, `ci`, `cidr`), `description`, `format`. A JSON object is also accepted, with the
content in `rows` (a list of objects) or `csv` (text) beside the options and `refresh`.

Audit: the store records `lookup_table.create`, `lookup_table.update` and
`lookup_table.delete` with the change itself, in the same transaction. Replace, append,
rollback and refresh also record what was asked for (`lookup_table.replace` and so on),
with the table as the target. The route's `audit` name is only the fallback for an app
that records nothing else.
"""

from typing import Any, Dict, Optional, Tuple

from trailgrep.api import ApiError, Request, Response
from trailgrep.lookups import formats
from trailgrep.lookups.errors import LookupsError

_ENVELOPE_KEYS = ("rows", "csv", "refresh")
_OPTIONS = ("key_column", "key_type", "description")


def register(router: Any) -> None:
    read, write = "lookups:read", "lookups:write"
    # A table may be as large as `formats.MAX_BYTES` (200 MB), far above the server's
    # general body limit, so the three routes that take content say so.
    upload = formats.MAX_BYTES
    router.get("/v1/lookup-tables", list_tables, permission=read)
    router.post("/v1/lookup-tables", create_table, permission=write,
                audit="lookup_table.create", max_body=upload)
    router.get("/v1/lookup-tables/{name}", get_table, permission=read)
    router.put("/v1/lookup-tables/{name}", put_table, permission=write,
               audit="lookup_table.replace", max_body=upload)
    router.patch("/v1/lookup-tables/{name}", patch_table, permission=write,
                 audit="lookup_table.update")
    router.delete("/v1/lookup-tables/{name}", delete_table, permission=write,
                  audit="lookup_table.delete")
    router.get("/v1/lookup-tables/{name}/rows", get_rows, permission=read)
    router.post("/v1/lookup-tables/{name}/rows", append_rows, permission=write,
                audit="lookup_table.append", max_body=upload)
    router.post("/v1/lookup-tables/{name}/rollback", rollback_table, permission=write,
                audit="lookup_table.rollback")
    router.post("/v1/lookup-tables/{name}/refresh", refresh_table, permission=write,
                audit="lookup_table.refresh")


def _service(app: Any) -> Any:
    return app.service("lookups")


def _stored(request: Request) -> None:
    """The store has written this change's audit event; the app must not add another."""
    request.audited = True  # type: ignore[attr-defined]


def _record(app: Any, request: Request, action: str, saved: Dict[str, Any],
            **detail: Any) -> None:
    """Record the operation that was asked for, with the table as its target."""
    app.audit(request, action, {"kind": "lookup_tables", "id": saved.get("id"),
                                "name": saved.get("name")},
              {key: value for key, value in detail.items() if value is not None})
    _stored(request)


def _envelope(request: Request, named: bool = False) -> Optional[Dict[str, Any]]:
    """The body as a JSON object with `rows`, `csv` or `refresh`, or None when the body
    is the table itself. `named`: an object with `name` counts as one too (a create
    request that does not name the table in the query string)."""
    if request.content_type != "application/json":
        return None
    if request.body.lstrip(b"\xef\xbb\xbf \t\r\n")[:1] != b"{":
        return None
    try:
        value = request.json()
    except ApiError:
        return None  # several JSON objects, one per line: the table itself
    keys = _ENVELOPE_KEYS + ("name",) if named else _ENVELOPE_KEYS
    if isinstance(value, dict) and any(key in value for key in keys):
        return value
    return None


def _content(request: Request, envelope: Optional[Dict[str, Any]]
             ) -> Tuple[Optional[bytes], Optional[str], Dict[str, Any], Any]:
    """`(table bytes, format, options, refresh)` from a request. `refresh` is the sentinel
    `...` when the request does not mention it."""
    options = {key: request.str_query(key) for key in _OPTIONS}  # type: Dict[str, Any]
    chosen = request.str_query("format")
    if envelope is None:
        return request.body, chosen, options, ...
    for key in _OPTIONS:
        if envelope.get(key) is not None:
            options[key] = envelope[key]
    refresh = envelope["refresh"] if "refresh" in envelope else ...
    if "rows" in envelope and "csv" in envelope:
        raise ApiError.bad_request("Send the table as `rows` or as `csv`, not both.")
    if "rows" in envelope:
        if not isinstance(envelope["rows"], list):
            raise ApiError.bad_request("`rows` must be a list of objects, one per row.",
                                       field="rows")
        return formats.rows_to_lines(envelope["rows"]), "jsonl", options, refresh
    if "csv" in envelope:
        if not isinstance(envelope["csv"], str):
            raise ApiError.bad_request("`csv` must be the CSV text of the table.", field="csv")
        return envelope["csv"].encode("utf-8"), "csv", options, refresh
    return None, None, options, refresh


def _store(app: Any, request: Request, name: Any, create_only: bool,
           envelope: Optional[Dict[str, Any]]) -> Dict[str, Any]:
    service = _service(app)
    data, chosen, options, refresh = _content(request, envelope)
    if data is None:
        if refresh is ... or not refresh:
            raise ApiError.bad_request(
                "Send the table content: a CSV, JSON lines or JSON array body, or a JSON "
                "object with `rows`, `csv` or a `refresh` url to fetch it from.")
        return service.put_from_url(name, refresh, actor=request.principal,
                                    create_only=create_only, **options)
    if refresh is not ...:
        options["refresh"] = refresh
    return service.put(name, data, format=chosen,
                       content_type=None if chosen else request.content_type,
                       actor=request.principal, create_only=create_only, **options)


def list_tables(app: Any, request: Request) -> Any:
    """Every table's metadata, by name. `?q=` filters on name and description;
    `?builtin=false` leaves out the tables shipped with Trailgrep."""
    limit = request.int_query("limit", 50, minimum=1, maximum=500)
    after = request.str_query("cursor")
    needle = (request.str_query("q") or "").casefold()
    shipped = request.bool_query("builtin", True)
    items = []
    for item in _service(app).list():
        if item.get("builtin") and not shipped:
            continue
        if needle and needle not in item["name"].casefold() \
                and needle not in (item.get("description") or "").casefold():
            continue
        if after and item["name"] <= after:
            continue
        items.append(item)
    more = len(items) > limit
    items = items[:limit]
    return {"items": items, "next": items[-1]["name"] if more and items else None}


def create_table(app: Any, request: Request) -> Any:
    """Create a table. The name comes from `?name=` or from `name` in a JSON object body.
    Refused with 409 when a table of that name was already uploaded."""
    name = request.str_query("name")  # type: Any
    envelope = _envelope(request, named=not name)
    if envelope is not None and envelope.get("name") is not None:
        name = envelope["name"]
    if not name:
        raise ApiError.bad_request("Name the table: add ?name=, or `name` in a JSON object "
                                   "body.", field="name")
    saved = _store(app, request, name, True, envelope)
    _stored(request)
    return Response.created(saved, "/v1/lookup-tables/%s" % saved["name"])


def put_table(app: Any, request: Request) -> Any:
    """Create a table or replace its content, atomically. The version before is kept for
    `POST .../rollback`."""
    name = request.params["name"]
    service = _service(app)
    try:
        existed = not service.info(name).get("builtin")
    except LookupsError:
        existed = False
    saved = _store(app, request, name, False, _envelope(request))
    if existed:
        _record(app, request, "lookup_table.replace", saved, version=saved.get("version"),
                rows=saved.get("rows"), size_bytes=saved.get("size_bytes"))
        return saved
    _stored(request)
    return Response.created(saved, "/v1/lookup-tables/%s" % saved["name"])


def get_table(app: Any, request: Request) -> Any:
    """A table's metadata. `?references=true` adds the rules and enrichment steps that use
    the table."""
    service = _service(app)
    found = service.info(request.params["name"])
    if request.bool_query("references", False):
        found["references"] = service.references(found["name"])
    return found


def patch_table(app: Any, request: Request) -> Any:
    """Change `key_column`, `key_type`, `description` or `refresh` without uploading."""
    saved = _service(app).update(request.params["name"], request.json_object(),
                                 actor=request.principal)
    _stored(request)
    return saved


def delete_table(app: Any, request: Request) -> Any:
    """Delete a table. Refused with 409 while a rule or an enrichment step refers to it,
    unless `?force=true`."""
    gone = _service(app).delete(request.params["name"],
                                force=request.bool_query("force", False),
                                actor=request.principal)
    _stored(request)
    return gone


def get_rows(app: Any, request: Request) -> Any:
    """A page of rows. `?q=` keeps rows where any value contains the text."""
    offset = request.int_query("offset", None, minimum=0)
    if offset is None:
        offset = request.int_query("cursor", 0, minimum=0)
    limit = request.int_query("limit", 100, minimum=1, maximum=1000)
    return _service(app).rows(request.params["name"], offset or 0, limit or 100,
                              request.str_query("q"))


def append_rows(app: Any, request: Request) -> Any:
    """Add rows to a table. The body is CSV with a header row, JSON lines, a JSON array,
    or a JSON object with `rows` or `csv`."""
    data, chosen, _, _ = _content(request, _envelope(request))
    if data is None:
        raise ApiError.bad_request("Send the rows to add: a CSV, JSON lines or JSON array "
                                   "body, or a JSON object with `rows` or `csv`.")
    saved = _service(app).append(request.params["name"], data, format=chosen,
                                 content_type=None if chosen else request.content_type,
                                 actor=request.principal)
    _record(app, request, "lookup_table.append", saved, appended=saved.get("appended"),
            version=saved.get("version"), rows=saved.get("rows"))
    return saved


def rollback_table(app: Any, request: Request) -> Any:
    """Bring back the version before the current one."""
    saved = _service(app).rollback(request.params["name"], actor=request.principal)
    _record(app, request, "lookup_table.rollback", saved, version=saved.get("version"),
            rolled_back_from=saved.get("rolled_back_from"), rows=saved.get("rows"))
    return saved


def refresh_table(app: Any, request: Request) -> Any:
    """Fetch the table's refresh URL now."""
    saved = _service(app).refresh_now(request.params["name"], actor=request.principal)
    _record(app, request, "lookup_table.refresh", saved, version=saved.get("version"),
            status=(saved.get("refresh") or {}).get("last_status"), rows=saved.get("rows"))
    return saved
