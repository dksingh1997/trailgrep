"""`Client`: the Python client of the Trailgrep API.

    from trailgrep.sdk import Client

    client = Client("http://127.0.0.1:8280", api_key="tgk_...")
    rows = client.query("eventName=ConsoleLogin | stats count() by sourceIPAddress",
                        start="-24h")
    for row in rows:
        print(row["sourceIPAddress"], row["count"])
    for alert in client.alerts.iter(status="open", severity="high"):
        print(alert["id"], alert["title"])

Every operation of the API is a method on one of the groups below (`client.rules`,
`client.indexes` and so on). A call returns the parsed JSON of the response and raises
`ApiError` when the server refuses it.
"""

import json
import os
import time
from typing import Any, Callable, Dict, Iterator, List, Mapping, Optional, Tuple

from . import resources
from .errors import ApiError
from .transport import Transport, UrllibTransport

__all__ = ["Client", "Rows", "JobRows", "Export", "DEFAULT_API_URL", "INCOMPLETE",
           "CUT_FLAGS", "incomplete", "not_whole", "said", "stopped_early"]

DEFAULT_API_URL = "http://127.0.0.1:8280"
USER_AGENT = "trailgrep-sdk/0.1"
PAGE_SIZE = 100
JOB_PAGE = 1000
JOB_POLL_SECONDS = 0.5
JOB_TIMEOUT_SECONDS = 600.0
#: The code of the `ApiError` raised for a result that is not the whole answer.
INCOMPLETE = "incomplete_result"
#: Keys of a list answer that say items are missing from it, when their value is true,
#: a count above zero or a list that is not empty. With a `next` the list is read on;
#: on a page without one it ends cut.
CUT_FLAGS = ("truncated", "more", "incomplete", "cut")
SESSION_COOKIE = "trailgrep_session"
HALF_SESSION_COOKIE = "trailgrep_mfa"
SECOND_STEP_CODES = ("mfa_required", "mfa_enrollment_required")


class JobRows(object):
    """What `Client.query_iter` returns: the rows of a background query, one at a time.

    Iterate it once. After its last row, `more` says whether rows that match are
    missing from the ones it gave (None until then), `partial` whether the rows were
    made from part of the events that match (None until then; see `Rows.partial`),
    `notes` what the server said about the result, `meta` the result's metadata and
    `job_id` the job. `close()` stops early and cancels the job, as leaving the loop
    does.
    """

    def __init__(self) -> None:
        self.job_id = None  # type: Optional[str]
        self.more = None  # type: Optional[bool]
        self.partial = None  # type: Optional[bool]
        self.meta = {}  # type: Dict[str, Any]
        self._rows = iter(())  # type: Iterator[Dict[str, Any]]

    @property
    def notes(self) -> List[str]:
        """What the server had to say about the result, in plain sentences."""
        found = self.meta.get("notes") or []
        return [found] if isinstance(found, str) else [str(note) for note in found]

    def __iter__(self) -> "JobRows":
        return self

    def __next__(self) -> Dict[str, Any]:
        return next(self._rows)

    def close(self) -> None:
        close = getattr(self._rows, "close", None)
        if callable(close):
            close()


class Rows(list):
    """The rows of a query: a list of dicts.

    For a query that returns events, each row is one event. For a query that ends in a
    table (`stats`, `top`, `table` ...), each row maps a column name to its value and
    `columns` lists the names in order. `meta` is the result's metadata: `matched`,
    `scanned`, `partial`, `more`, `indexes`, `notes` and the timings. `meta["matched"]`
    is None when a `head` in the query had its rows before every event was checked:
    nobody counted, and `meta["at_least"]` is how many had matched by then.
    """

    def __init__(self, items: Any = (), columns: Optional[List[str]] = None,
                 meta: Optional[Dict[str, Any]] = None):
        list.__init__(self, items)
        self.columns = columns
        self.meta = dict(meta or {})

    @property
    def is_table(self) -> bool:
        return self.columns is not None

    @property
    def more(self) -> bool:
        """True when the result is cut: there are more rows than these. `notes` says
        what to do (raise `limit`, narrow the range, or use `query_iter`)."""
        return bool(self.meta.get("more"))

    @property
    def partial(self) -> bool:
        """True when the rows were made from part of the events that match: the search
        stopped early (a scan limit, a read the engine cut short, segments that were
        left out). A count is then short, a group can be missing and a sorted list need
        not hold the rows that belong at its top. `client.query` raises `ApiError`
        (`incomplete_result`) for such a result unless it is called with
        `allow_partial=True`; `notes` says what stopped the search."""
        return stopped_early(self.meta)

    @property
    def indexes(self) -> List[str]:
        """The indexes the query searched, as the server reports them."""
        return list(self.meta.get("indexes") or [])

    @property
    def notes(self) -> List[str]:
        """What the server had to say about the result, in plain sentences."""
        found = self.meta.get("notes") or []
        return [found] if isinstance(found, str) else [str(note) for note in found]

    @classmethod
    def from_result(cls, result: Mapping[str, Any]) -> "Rows":
        """From the result object `POST /v1/query` returns."""
        columns = result.get("columns")
        if result.get("rows") is not None and columns is not None:
            items = [dict(zip(columns, row)) for row in result["rows"]]
            return cls(items, list(columns), result.get("meta"))
        return cls(result.get("events") or [], None, result.get("meta"))


def stopped_early(meta: Any) -> bool:
    """Whether the server says a result was made from part of the events that match
    (`meta.partial`): a read stopped early, so the rows are not the answer to the query.
    `meta.more` alone does not say that. It is also true of a whole list or table of
    which the first rows were returned, as `limit` or `max_rows` asked."""
    return isinstance(meta, Mapping) and bool(meta.get("partial"))


def incomplete(what: str, rows: Optional[int], notes: List[str],
               details: Optional[Dict[str, Any]] = None) -> ApiError:
    """The error for a result that was made from part of the events that match. `what`
    names the result (`The result of the query`), `rows` is how many rows it has (None
    when that is not known, as for a file) and `notes` what the server said about it."""
    said = " ".join(notes)
    found = dict(details or {}, notes=list(notes), partial=True)
    if rows is not None:
        found["rows"] = rows
    return ApiError(
        0, INCOMPLETE,
        "%s was made from part of the events that match, not from all of them, so it "
        "is not the answer to the query.%s Narrow the time range or the filter, or pass "
        "`allow_partial=True` to take it as it is."
        % (what, " " + said if said else ""), found)


def said(answer: Any) -> List[str]:
    """What an answer says about itself, as sentences: its `notes`, its `note` and the
    notes of its `meta`."""
    found = []  # type: List[str]
    if not isinstance(answer, Mapping):
        return found
    meta = answer.get("meta") if isinstance(answer.get("meta"), Mapping) else {}
    for notes in (answer.get("notes"), answer.get("note"), meta.get("notes")):
        if isinstance(notes, str):
            notes = [notes]
        for note in notes if isinstance(notes, (list, tuple)) else []:
            if isinstance(note, str) and note and note not in found:
                found.append(note)
    return found


def not_whole(what: str, why: str, rows: int, notes: List[str],
              details: Optional[Dict[str, Any]] = None) -> ApiError:
    """The error for a list or a stream that is not all there is. `what` names it
    (`The list at /v1/entities`), `why` says in a sentence what is missing, `rows` is
    how many items were handed over before the error and `notes` what the server said."""
    remarks = " ".join(notes)
    return ApiError(
        0, INCOMPLETE,
        "%s %s%s Pass `allow_partial=True` to take what there is."
        % (what, why, " " + remarks if remarks else ""),
        dict(details or {}, rows=rows, notes=list(notes)))


def _items(count: int, name: str = "item") -> str:
    return "%d %s%s" % (count, name, "" if count == 1 else "s")


class Export(bytes):
    """The bytes of an exported file, with what the server said about it before the
    first byte.

    more: True when the file is cut (there are more rows than it holds), False when it
        is whole, None when the server could not tell (the header `X-Trailgrep-More`).
    note: what to do about a file that is cut or may be, or None (`X-Trailgrep-Note`).
    row_cap: the most rows any export holds, or None (`X-Trailgrep-Row-Cap`).
    partial: True when the rows of the file were made from part of the events that
        match (`X-Trailgrep-Partial`): a search stopped early, and a table in the file
        is built from the events it read. `client.query.export` raises for such a file
        unless it is called with `allow_partial=True`.
    """

    more = None      # type: Optional[bool]
    note = None      # type: Optional[str]
    row_cap = None   # type: Optional[int]
    partial = False  # type: bool

    @classmethod
    def from_response(cls, data: bytes, headers: Mapping[str, str]) -> "Export":
        found = cls(data or b"")
        said = str(headers.get("x-trailgrep-more") or "").strip().lower()
        found.more = {"true": True, "false": False}.get(said)
        found.note = headers.get("x-trailgrep-note") or None
        cap = str(headers.get("x-trailgrep-row-cap") or "").strip()
        found.row_cap = int(cap) if cap.isdigit() else None
        found.partial = str(headers.get("x-trailgrep-partial") or "").strip().lower() == "true"
        return found


def _cookies(headers: Mapping[str, str]) -> Dict[str, str]:
    """The cookies a response sets, name to value. A transport joins several
    `Set-Cookie` headers with a line break."""
    found = {}  # type: Dict[str, str]
    for line in str(headers.get("set-cookie") or "").split("\n"):
        name, sep, value = line.split(";", 1)[0].strip().partition("=")
        if sep and name:
            found[name.strip()] = value.strip()
    return found


class Client(object):
    """A client of one Trailgrep server (or of one data directory, with `LocalTransport`).

    base_url: the server, for example `https://trailgrep.example.com`. Without it the
        environment variable `TRAILGREP_API_URL` is used, then `http://127.0.0.1:8280`.
    api_key: an API key (`tgk_...`). Without it `TRAILGREP_API_KEY` is used.
    transport: a callable `(method, path, query, body, headers) -> (status, headers,
        body bytes)` that replaces HTTP. See `trailgrep.sdk.transport`.
    timeout: seconds to wait for a response over HTTP.
    headers: headers to send with every request, for example
        `{"X-Trailgrep-Client": "cli"}`, which the audit log shows as the source.

    A user signs in with `login(username, password)` instead of a key; the session is
    then used for every later call until `logout()`.
    """

    def __init__(self, base_url: Optional[str] = None, api_key: Optional[str] = None,
                 transport: Optional[Transport] = None, timeout: float = 60.0,
                 env: Optional[Mapping[str, str]] = None,
                 sleep: Callable[[float], None] = time.sleep,
                 headers: Optional[Mapping[str, str]] = None):
        env = os.environ if env is None else env
        self.api_key = api_key if api_key is not None else (env.get("TRAILGREP_API_KEY") or None)
        #: The session `login()` started (`pls_...`). When set it is sent instead of the key.
        self.session_token = None  # type: Optional[str]
        self.headers = {str(name).lower(): str(value) for name, value in (headers or {}).items()}
        self._half_session = None  # type: Optional[Dict[str, str]]
        if transport is None:
            self.base_url = (base_url or env.get("TRAILGREP_API_URL") or DEFAULT_API_URL).rstrip("/")
            transport = UrllibTransport(self.base_url, timeout)
        else:
            self.base_url = (base_url or "").rstrip("/") or None
        self.transport = transport
        self._sleep = sleep

        self.query = resources.Query(self)
        self.indexes = resources.Indexes(self)
        self.sources = resources.Sources(self)
        self.connections = resources.Connections(self)
        self.storage_accounts = resources.StorageAccounts(self)
        self.index_rules = resources.IndexRules(self)
        self.collect_rules = resources.CollectRules(self)
        self.backfills = resources.Backfills(self)
        self.rules = resources.Rules(self)
        self.rule_packs = resources.RulePacks(self)
        self.alerts = resources.Alerts(self)
        self.sinks = resources.Sinks(self)
        self.cases = resources.Cases(self)
        self.entities = resources.Entities(self)
        self.lookups = resources.Lookups(self)
        self.threat_feeds = resources.ThreatFeeds(self)
        self.saved_queries = resources.SavedQueries(self)
        self.dashboards = resources.Dashboards(self)
        self.reports = resources.Reports(self)
        self.playbooks = resources.Playbooks(self)
        self.compliance = resources.Compliance(self)
        self.demo = resources.Demo(self)
        self.keys = resources.Keys(self)
        self.service_accounts = resources.ServiceAccounts(self)
        self.secrets = resources.Secrets(self)
        self.intake = resources.Intake(self)
        self.users = resources.Users(self)
        self.roles = resources.Roles(self)
        self.settings = resources.Settings(self)
        self.sso_connections = resources.SsoConnections(self)
        self.scim_tokens = resources.ScimTokens(self)
        self.sessions = resources.Sessions(self)
        self.audit = resources.Audit(self)
        self.usage = resources.Usage(self)
        self.health = resources.Health(self)
        self.agent = resources.Agent(self)
        self.auth = resources.AuthApi(self)

    # -- one request ---------------------------------------------------------------

    def request(self, method: str, path: str, query: Optional[Mapping[str, Any]] = None,
                body: Any = None, headers: Optional[Mapping[str, str]] = None,
                raw: bool = False) -> Any:
        """Send one request and return the parsed response.

        body: a JSON value, or `bytes` for an upload (name its type in `headers`).
        raw: return the response body as bytes instead of parsing it.

        Returns the parsed JSON, None for an empty response, or bytes when the response
        is not JSON. Raises `ApiError` for a status of 400 or more.
        """
        status, answered, data = self.exchange(method, path, query, body, headers)
        if raw:
            return data
        return self._parsed(method, path, answered, data)

    def exchange(self, method: str, path: str, query: Optional[Mapping[str, Any]] = None,
                 body: Any = None, headers: Optional[Mapping[str, str]] = None
                 ) -> Tuple[int, Dict[str, str], bytes]:
        """Send one request and return `(status, headers, body bytes)`: the response
        headers have lower-case names. Raises `ApiError` for a status of 400 or more.
        `request` is this plus parsing; use this one to read a response header."""
        try:
            status, answered, data = self._send(method, path, query, body, headers)
            if status >= 400:
                raise ApiError.from_response(status, data)
        except ApiError as err:
            err.method, err.path = method.upper(), path
            raise
        return status, answered, data

    def _send(self, method: str, path: str, query: Optional[Mapping[str, Any]], body: Any,
              headers: Optional[Mapping[str, str]], credentials: bool = True
              ) -> Tuple[int, Dict[str, str], bytes]:
        sent = {"accept": "application/json", "user-agent": USER_AGENT}
        sent.update(self.headers)
        token = self.session_token or self.api_key
        if token and credentials:
            sent["authorization"] = "Bearer %s" % token
        for name, value in (headers or {}).items():
            sent[str(name).lower()] = str(value)
        return self.transport(method.upper(), path, query, body, sent)

    def _parsed(self, method: str, path: str, answered: Mapping[str, str], data: bytes) -> Any:
        if not data:
            return None
        kind = (answered.get("content-type") or "").split(";", 1)[0].strip().lower()
        if kind and kind != "application/json" and not kind.endswith("+json"):
            return data
        try:
            return json.loads(data.decode("utf-8"))
        except (ValueError, UnicodeDecodeError):
            if kind:
                raise ApiError(0, "bad_response", "The server answered %s %s with a body "
                               "that is not JSON." % (method.upper(), path))
            return data

    def get(self, path: str, query: Optional[Mapping[str, Any]] = None, **options: Any) -> Any:
        return self.request("GET", path, query, **options)

    def post(self, path: str, body: Any = None, query: Optional[Mapping[str, Any]] = None,
             **options: Any) -> Any:
        return self.request("POST", path, query, body, **options)

    def put(self, path: str, body: Any = None, query: Optional[Mapping[str, Any]] = None,
            **options: Any) -> Any:
        return self.request("PUT", path, query, body, **options)

    def patch(self, path: str, body: Any = None, query: Optional[Mapping[str, Any]] = None,
              **options: Any) -> Any:
        return self.request("PATCH", path, query, body, **options)

    def delete(self, path: str, query: Optional[Mapping[str, Any]] = None, body: Any = None,
               **options: Any) -> Any:
        return self.request("DELETE", path, query, body, **options)

    # -- signing in ------------------------------------------------------------------

    def login(self, username: str, password: str, code: Optional[str] = None
              ) -> Dict[str, Any]:
        """Sign in as a user and use that session for every later call.

        code: the six digits from the authenticator app, or a recovery code, for an
            account with two-step sign-in.

        Returns what `me()` returns. Raises `ApiError`: 401 `unauthenticated` for a wrong
        name or password, 403 `mfa_required` when the account needs `code` and none was
        given (call `auth.mfa_verify(code)` to finish), 403 `mfa_enrollment_required`
        when the workspace requires two-step sign-in and the account has none yet (call
        `auth.mfa_setup()` and then `auth.mfa_setup_confirm(code)`).

        The routes that act on the caller's own account (`auth.change_password`, the
        `auth.mfa_*` methods, `auth.revoke_other_sessions`) need a session: the server
        refuses them for an API key.
        """
        self.session_token = None
        self._half_session = None
        status, answered, data = self._send(
            "POST", "/v1/auth/login", None, {"username": username, "password": password},
            None, credentials=False)
        if status < 400:
            return self._signed_in("/v1/auth/login", answered, data)
        err = ApiError.from_response(status, data)
        err.method, err.path = "POST", "/v1/auth/login"
        half = _cookies(answered).get(HALF_SESSION_COOKIE)
        if err.code not in SECOND_STEP_CODES or not half:
            raise err
        step = self._json(data).get("mfa") or {}
        self._half_session = {"cookie": half, "csrf": str(step.get("csrf_token") or "")}
        if err.code != "mfa_required" or code is None:
            raise err
        return self.second_step("/v1/auth/mfa/verify", {"code": str(code)})

    def second_step(self, path: str, body: Any = None) -> Dict[str, Any]:
        """One request of a sign-in that is waiting for its second step, with the
        half-session `login()` was given. When the answer starts a session, the client
        keeps it. `auth.mfa_verify`, `auth.mfa_setup` and `auth.mfa_setup_confirm` call
        this."""
        half = self._half_session
        if not half:
            raise ApiError(0, "no_sign_in", "No sign-in is waiting for its second step. "
                           "Call login(username, password) first.")
        status, answered, data = self._send(
            "POST", path, None, body, {"cookie": "%s=%s" % (HALF_SESSION_COOKIE, half["cookie"]),
                                       "x-csrf-token": half["csrf"]}, credentials=False)
        if status >= 400:
            err = ApiError.from_response(status, data)
            err.method, err.path = "POST", path
            if HALF_SESSION_COOKIE in _cookies(answered):
                self._half_session = None   # the server ended it: start again with login()
            raise err
        if _cookies(answered).get(SESSION_COOKIE):
            return self._signed_in(path, answered, data)
        return self._json(data)

    def _signed_in(self, path: str, answered: Mapping[str, str], data: bytes) -> Dict[str, Any]:
        token = _cookies(answered).get(SESSION_COOKIE)
        if not token:
            raise ApiError(0, "bad_response", "The server answered POST %s without a "
                           "session." % path)
        self.session_token = token
        self._half_session = None
        found = self._json(data)
        found.pop("csrf_token", None)   # for a browser; a session sent as a bearer needs none
        return found

    @staticmethod
    def _json(data: bytes) -> Dict[str, Any]:
        try:
            found = json.loads((data or b"{}").decode("utf-8"))
        except (ValueError, UnicodeDecodeError):
            return {}
        return found if isinstance(found, dict) else {}

    def logout(self) -> None:
        """End the session `login()` started. Later calls use the API key again, when
        the client has one. Does nothing when there is no session."""
        token, self.session_token, self._half_session = self.session_token, None, None
        if token:
            self._send("POST", "/v1/auth/logout", None, None,
                       {"authorization": "Bearer %s" % token}, credentials=False)

    # -- paging ----------------------------------------------------------------------

    def paginate(self, path: str, query: Optional[Mapping[str, Any]] = None,
                 limit: Optional[int] = None, page_size: Optional[int] = None,
                 cursor_param: str = "cursor", allow_partial: bool = False) -> Iterator[Any]:
        """Yield every item of a list endpoint, asking for the next page as needed. A
        page is followed for as long as the server gives a cursor, also from a page
        that holds no item.

        limit: stop after this many items (None: all of them).
        page_size: how many to ask for per request; the server caps it.

        A list that is not whole does not pass for one. `ApiError` with the code
        `incomplete_result` is raised:

        - when a page says that it was made from part of the data (`partial`: a read
          that stopped at a limit, a field whose values were not all listed), before an
          item of that page is yielded;
        - when the last page says that items are missing (`truncated`, `more`,
          `incomplete` or `cut`) and gives no cursor to read on with;
        - when the server gives the cursor of an earlier page again, so the list cannot
          be read to its end.

        `allow_partial=True` yields what there is and ends without an error. Reaching
        `limit` is the cut you asked for and raises nothing.
        """
        wanted = dict(query or {})
        if page_size is not None:
            wanted["limit"] = page_size
        elif "limit" not in wanted or wanted["limit"] is None:
            wanted["limit"] = PAGE_SIZE if limit is None else max(1, min(PAGE_SIZE, limit))
        given = 0
        seen = set()  # cursors already used: a server that repeats one must not loop us
        what = "The list at %s" % path
        while True:
            page = self.get(path, dict(wanted))
            listed = isinstance(page, dict)
            items = (page.get("items") if listed else page) or []
            if listed and not allow_partial and (stopped_early(page)
                                                 or stopped_early(page.get("meta"))):
                # Before the items of the page: each of them is made from part of the data.
                raise not_whole(
                    what, "was made from part of the data and not from all of it, so it "
                    "is not the whole list.", given, said(page),
                    {"path": path, "partial": True})
            for item in items:
                if limit is not None and given >= limit:
                    return
                given += 1
                yield item
            if limit is not None and given >= limit:
                return
            following = page.get("next") if listed else None
            if following is None or following == "":
                cut = [name for name in CUT_FLAGS if page.get(name)] if listed else []
                if cut and not allow_partial:
                    details = {"path": path}  # type: Dict[str, Any]
                    details.update((name, page[name]) for name in cut)  # as the server said
                    raise not_whole(
                        what, "ends after %s, and the server says that more belong to it "
                        "(`%s`) without a cursor to read on with." % (_items(given), cut[0]),
                        given, said(page), details)
                return
            if following in seen:
                if allow_partial:
                    return
                raise not_whole(
                    what, "cannot be read to its end: after %s the server gave the cursor "
                    "of an earlier page again." % _items(given), given, said(page),
                    {"path": path, "cursor": following})
            seen.add(following)
            wanted[cursor_param] = following

    # -- queries ---------------------------------------------------------------------

    def query_iter(self, text: str, start: Any = None, end: Any = None,
                   max_rows: Optional[int] = None, max_scan: Optional[int] = None,
                   page_size: int = JOB_PAGE, poll: float = JOB_POLL_SECONDS,
                   timeout: float = JOB_TIMEOUT_SECONDS, index: Any = None,
                   allow_partial: bool = False) -> JobRows:
        """Run a query in the background and yield its rows one at a time, a page per
        request, so a large result never sits in memory at once.

        The rows are dicts, as `query()` returns them. `start`, `end` and `index` are
        what `query()` takes. `max_rows` is the most rows you want: the server keeps no
        more for the job (its own cap applies when left out).

        A result that is cut does not pass for a whole one. When the job holds fewer
        rows than match (the server's cap on the rows of a job, a part of the time
        range with more events than one query returns, a scan limit), `ApiError` with
        the code `incomplete_result` is raised after the last row the job has, and its
        message carries what the server said. The one cut that raises nothing is the
        one you asked for: `max_rows` rows were yielded, and they are the first rows of
        the whole answer. `max_rows` counts rows of the result, after any `stats`,
        `sort` or other stage has run over every event that matches.

        Rows that were made from part of the events that match are never that cut. When
        the search stopped early (a scan limit, a read the engine cut short), a count is
        short and a sorted list need not hold the rows that belong at its top, however
        few rows you asked for. `incomplete_result` is raised then as well, with
        `partial` true in its details, and it is raised before any such row is yielded:
        code that takes the first row alone gets the error and not a wrong number.
        `allow_partial=True` takes such rows as they are and raises nothing for a result
        that is cut in any way.

        What is returned says what happened once it has ended: `.more`, `.partial`,
        `.notes` and `.meta` (see `JobRows`).

        Raises `ApiError` as well when the job fails, is cancelled, or does not finish
        within `timeout` seconds; a job that is abandoned part-way is cancelled.
        """
        found = JobRows()
        found._rows = self._job_rows(found, text, start, end, max_rows, max_scan, page_size,
                                     poll, timeout, index, allow_partial)
        return found

    def _job_rows(self, found: JobRows, text: str, start: Any, end: Any,
                  max_rows: Optional[int], max_scan: Optional[int], page_size: int,
                  poll: float, timeout: float, index: Any, allow_partial: bool = False
                  ) -> Iterator[Dict[str, Any]]:
        job = self.query.create_job(text, start, end, limit=max_rows, max_scan=max_scan,
                                    index=index)
        job_id = found.job_id = job["job_id"]
        finished = False
        try:
            waited = 0.0
            offset = 0
            stopped = False  # a page said the rows are made from part of the events
            while True:
                page = self.query.get_job(job_id, offset=offset, limit=page_size)
                status = page.get("status")
                if status in ("failed", "cancelled"):
                    error = page.get("error") if isinstance(page.get("error"), dict) else {}
                    finished = True
                    raise ApiError(0, str(error.get("code") or "job_" + status),
                                   str(error.get("message") or "The query job %s." % (
                                       "failed" if status == "failed" else "was cancelled")),
                                   {key: value for key, value in error.items()
                                    if key not in ("code", "message")})
                rows = Rows.from_result(page.get("result") or {})
                total = page.get("total_rows")
                if rows.partial:
                    stopped = True
                    if not allow_partial:
                        # Not the cut `max_rows` asks for: the rows themselves are made
                        # from part of the events, one row or many. None of them is
                        # handed over, so taking the first row alone cannot miss this.
                        finished = status == "done"
                        found.meta = dict(rows.meta)
                        found.partial = found.more = True
                        raise incomplete(
                            "The result of the query job %s" % job_id,
                            total if isinstance(total, int) and not isinstance(total, bool)
                            else offset + len(rows), found.notes,
                            {"job_id": job_id, "yielded": offset})
                for row in rows:
                    yield row
                offset += len(rows)
                if status == "done":
                    if not rows or (isinstance(total, int) and offset >= total):
                        finished = True
                        found.meta = dict(rows.meta)
                        found.partial = stopped
                        found.more = bool(page.get("more")) or rows.more or stopped
                        if allow_partial:
                            return
                        if found.more and not (max_rows is not None and offset >= max_rows):
                            said = " ".join(found.notes)
                            raise ApiError(
                                0, INCOMPLETE,
                                "The query job %s holds %d row%s and not every row that "
                                "matches.%s Narrow the time range or the filter, or pass "
                                "`max_rows` to take the first rows only."
                                % (job_id, offset, "" if offset == 1 else "s",
                                   " " + said if said else ""),
                                {"job_id": job_id, "rows": offset, "notes": found.notes})
                        return
                    continue
                if rows:
                    continue  # a running job with rows to hand over: take them first
                if waited >= timeout:
                    raise ApiError(0, "job_timeout", "The query job %s did not finish within "
                                   "%d seconds. It was cancelled." % (job_id, int(timeout)))
                self._sleep(poll)
                waited += poll
        finally:
            if not finished:
                try:
                    self.query.cancel_job(job_id)
                except ApiError:
                    pass

    # -- the server itself -------------------------------------------------------------

    def healthz(self) -> Dict[str, Any]:
        """Liveness: `{"status": "ok", "time": ...}`. Needs no key."""
        return self.get("/healthz")

    def readyz(self) -> Dict[str, Any]:
        """Readiness: `{"status": "ready"}` when the database and the engine answer.

        When one of them does not, the server answers 503 and this raises `ApiError`.
        Needs no key."""
        return self.get("/readyz")

    def status(self) -> Dict[str, Any]:
        """The engine, sources, rules, sinks and the server's own parts."""
        return self.get("/v1/status")

    def acknowledge_restore(self) -> Dict[str, Any]:
        """Say that the API keys, users and roles a restore gave back were looked at.

        After a restore the status carries the reason `restore.access` until this is
        called. Needs `settings:write`.

        Where the restore held the credentials of the backup (a data directory without
        the store of the workspace), this releases them. A client whose own key is
        held gets `ApiError` with the code `credentials_held` from every call, also
        from this one: release with the administrator key of the server's environment,
        or on the server with `trailgrep admin acknowledge-restore`."""
        return self.post("/v1/admin/restore/acknowledge", {})

    def home(self) -> Dict[str, Any]:
        """Everything the Home page shows, for this caller."""
        return self.get("/v1/home")

    def me(self) -> Dict[str, Any]:
        """The caller: user, roles, permissions and data scope."""
        return self.get("/v1/me")

    def metrics(self) -> str:
        """The server's measurements in the Prometheus text format: requests by route
        and status, latency, ingest, queries, alerts, sink deliveries and scheduler
        lag. Needs `settings:read`, or the metrics token as the client's `api_key`."""
        data = self.get("/metrics", headers={"accept": "text/plain"}, raw=True)
        return (data or b"").decode("utf-8", "replace")

    def openapi(self) -> Dict[str, Any]:
        """This API as an OpenAPI 3 document: every path and method the server has,
        with the permission each needs as `x-permission`."""
        return self.get("/v1/openapi.json")

    def push(self, receiver_id: str, events: Any, token: str) -> Dict[str, Any]:
        """Send events to a push receiver: one dict or a list of dicts. `token` is the
        receiver's own token, shown when its connection was created."""
        return self.post("/v1/collect/http/%s" % resources.quote(receiver_id), events,
                         headers={"authorization": "Bearer %s" % token})
