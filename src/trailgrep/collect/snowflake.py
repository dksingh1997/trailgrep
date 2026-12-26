"""Snowflake collectors: login history (`snowflake:login`), query history
(`snowflake:query`) and access history (`snowflake:access`), read from the
`SNOWFLAKE.ACCOUNT_USAGE` views through the SQL API.

Documentation:
https://docs.snowflake.com/en/developer-guide/sql-api/reference
https://docs.snowflake.com/en/developer-guide/sql-api/authenticating
https://docs.snowflake.com/en/developer-guide/sql-api/handling-responses
https://docs.snowflake.com/en/user-guide/programmatic-access-tokens
https://docs.snowflake.com/en/sql-reference/account-usage

BETA: written from Snowflake's public documentation and tested only against a fake
transport. None of these collectors has been run against a live Snowflake account.

Authentication: a bearer token, either a programmatic access token or an OAuth access
token (with a `token_provider` for OAuth tokens that expire). Key-pair (JWT)
authentication is NOT supported: signing a JWT needs RSA, which the Python standard
library does not have.

API: `POST https://<account>.snowflakecomputing.com/api/v2/statements` with one fixed
`SELECT` over a view, bound to a time range. The answer holds column metadata and the
first partition of rows; further partitions come from
`GET /api/v2/statements/<handle>?partition=<n>` (gzip-compressed, no metadata). A
statement that is still running answers 202 and is checked again under its handle.
Rows are arrays of strings; the collector turns each into an object keyed by column
name and decodes ARRAY, OBJECT and VARIANT columns from their JSON text.

Each poll runs one statement per source on a warehouse, which Snowflake bills. The
views lag behind real time (login history up to 2 hours, query history up to 45
minutes, access history up to 3 hours), so the collectors only ask for rows older than
that, and re-read a further overlap to catch stragglers.
"""

from __future__ import annotations

import gzip
import json
import re
from datetime import datetime
from typing import Any, Dict, List, Optional, Tuple
from urllib.parse import quote

from .base import LOOKBACK, ConfigField, WindowCollector, clean_host, json_body, to_datetime
from .errors import AuthError, CollectorError, ConfigError, HttpError
from .oauth import BearerAuth
from .transport import Request, Response

_HANDLE = re.compile(r"^[0-9A-Za-z-]{8,64}$")
_IDENTIFIER = re.compile(r"^[A-Za-z_][A-Za-z0-9_$]{0,254}$")
_TOKEN_TYPES = ("PROGRAMMATIC_ACCESS_TOKEN", "OAUTH")
_SEMI_STRUCTURED = ("array", "object", "variant")
_USER_AGENT = "trailgrep-collector/1.0"
# Timestamps come back as text in UTC, in a format taken from Snowflake's own examples.
_SESSION = {"timezone": "UTC", "timestamp_ltz_output_format": "YYYY-MM-DD HH24:MI:SS.FF3 TZHTZM"}
# A handle whose results Snowflake no longer has answers with one of these.
_GONE = (404, 422)
_TRUNCATED = "391908"   # response code: "the result set is too large"


def _nanos(when: datetime) -> str:
    seconds = int(when.timestamp())
    return "%d%09d" % (seconds, when.microsecond * 1000)


class _SnowflakeViewCollector(BearerAuth, WindowCollector):
    """One `SELECT` over an Account Usage view per poll, read partition by partition."""

    config_fields = (
        ConfigField("account", "Account identifier",
                    help="For example `myorg-myaccount`, or the full host name."),
        ConfigField("token", "Access token", secret=True, required=False,
                    help="A programmatic access token of a service user, or an OAuth "
                         "access token. Key-pair (JWT) authentication is not supported."),
        ConfigField("token_type", "Token type", required=False,
                    help="Optional: `PROGRAMMATIC_ACCESS_TOKEN` or `OAUTH`. Left empty, "
                         "Snowflake works it out from the token."),
        ConfigField("warehouse", "Warehouse", required=False,
                    help="Runs the queries. Defaults to the user's default warehouse."),
        ConfigField("role", "Role", required=False,
                    help="Defaults to the user's default role, or the token's role."),
        LOOKBACK,
    )
    ascending = True
    overlap_seconds = 900.0
    max_seen = 20000
    request_timeout = 60.0        # a statement may take 45 seconds before Snowflake answers
    statement_timeout = 180       # seconds after which Snowflake cancels the statement
    statement_wait = 120.0        # how long one poll waits for a running statement
    view = ""
    time_column = ""
    id_column = ""

    def configure(self) -> None:
        account = str(self.config["account"]).strip()
        if account.lower().startswith("https://"):
            account = account[len("https://"):]
        account = account.rstrip("/")
        if "snowflakecomputing." not in account.lower():
            # In a host name the underscores of an account name are written as hyphens.
            account = account.replace("_", "-") + ".snowflakecomputing.com"
        self.base_url = "https://" + clean_host(account, "account")
        self.token_type = str(self.config["token_type"] or "").strip().upper()
        if self.token_type and self.token_type not in _TOKEN_TYPES:
            raise ConfigError("token_type must be one of: %s" % ", ".join(_TOKEN_TYPES))
        for name in ("warehouse", "role"):
            value = self.config[name]
            if value and not _IDENTIFIER.match(str(value)):
                raise ConfigError("%s must be a plain Snowflake identifier" % name)
        if not self.config["token"] and self.token_provider is None:
            raise ConfigError("%s: a token (or a token_provider) is required"
                              % self.source_type)
        self._handle: Optional[str] = None      # statement whose metadata is in memory
        self._columns: List[Tuple[str, str]] = []
        self._partitions = 0
        self._partition = 0                     # partition asked for by the last request

    # -- authentication -----------------------------------------------------------------

    def fetch_token(self) -> Tuple[str, Optional[float]]:
        if self.token_provider is None:
            return str(self.config["token"]), None
        try:
            token = self.token_provider()
        except CollectorError:
            raise
        except Exception as err:  # noqa: BLE001 - the provider is caller-supplied code
            raise AuthError(401, "token provider failed: %s" % type(err).__name__)
        return token, 0.0

    def _headers(self) -> Dict[str, str]:
        headers = self.bearer({"Content-Type": "application/json", "User-Agent": _USER_AGENT})
        if self.token_type:
            headers["X-Snowflake-Authorization-Token-Type"] = self.token_type
        return headers

    # -- requests -----------------------------------------------------------------------

    def statement(self) -> str:
        """The fixed query. Nothing from the configuration or a response goes into it."""
        return ("SELECT * FROM SNOWFLAKE.ACCOUNT_USAGE.%s WHERE %s >= ? AND %s < ? "
                "ORDER BY %s, %s" % (self.view, self.time_column, self.time_column,
                                     self.time_column, self.id_column))

    def _status_url(self, handle: Any, partition: Optional[int] = None) -> str:
        if not isinstance(handle, str) or not _HANDLE.match(handle):
            raise CollectorError("%s: unusable statement handle" % self.source_type)
        url = "%s/api/v2/statements/%s" % (self.base_url, quote(handle, safe=""))
        return url if partition is None else "%s?partition=%d" % (url, partition)

    def send(self, request: Request) -> Response:
        """As usual, except that a statement Snowflake no longer has is not an HTTP error
        to the caller: the saved position is stale and the window is queried again."""
        try:
            return BearerAuth.send(self, request)
        except HttpError as err:
            if request.method == "GET" and err.status in _GONE:
                raise CollectorError("%s: the statement is no longer available: %s"
                                     % (self.source_type, err))
            raise

    def _detail(self, response: Response) -> str:
        """Snowflake's own error code and message, which say why a statement failed."""
        try:
            body = response.json()
        except ValueError:
            body = None
        if isinstance(body, dict) and isinstance(body.get("message"), str):
            text = "%s %s" % (body.get("code") or "", body["message"])
            return self.redact(" ".join(text.split())[:400])
        return WindowCollector._detail(self, response)

    def _get(self, handle: Any, partition: Optional[int] = None) -> Response:
        return self.send(Request("GET", self._status_url(handle, partition), self._headers(),
                                 timeout=self.request_timeout))

    def build_request(self, stream: str, since: datetime, until: datetime, page: Any) -> Request:
        if page is not None:
            if not isinstance(page, dict) or isinstance(page.get("partition"), bool) or (
                    not isinstance(page.get("partition"), int)) or page["partition"] < 1:
                raise CollectorError("%s: unusable saved page position" % self.source_type)
            if page.get("handle") != self._handle:
                # After a restart the column names are gone; the first partition has them.
                self._remember(_decoded(self._get(page.get("handle"))))
                if page.get("handle") != self._handle:
                    raise CollectorError("%s: no column metadata for the saved statement"
                                         % self.source_type)
            self._partition = page["partition"]
            return Request("GET", self._status_url(self._handle, self._partition),
                           self._headers(), timeout=self.request_timeout)
        self._partition = 0
        body: Dict[str, Any] = {
            "statement": self.statement(),
            "timeout": self.statement_timeout,
            "bindings": {"1": {"type": "TIMESTAMP_LTZ", "value": _nanos(since)},
                         "2": {"type": "TIMESTAMP_LTZ", "value": _nanos(until)}},
            "parameters": dict(_SESSION),
        }
        for name in ("warehouse", "role"):
            if self.config[name]:
                body[name] = str(self.config[name])
        return Request("POST", self.base_url + "/api/v2/statements", self._headers(),
                       json.dumps(body).encode("utf-8"), timeout=self.request_timeout)

    # -- responses ----------------------------------------------------------------------

    def _finished(self, response: Response) -> Any:
        """The JSON of a finished statement, waiting while Snowflake answers 202."""
        waited, pause = 0.0, self.backoff_seconds
        while response.status == 202:
            handle = _as_dict(json_body(response)).get("statementHandle")
            if waited >= self.statement_wait:
                raise CollectorError("%s: the statement was still running after %d seconds"
                                     % (self.source_type, int(waited)))
            self.sleep(pause)
            waited += pause
            pause = min(pause * 2, 30.0)
            response = self._get(handle)
        return _decoded(response)

    def _remember(self, body: Any) -> None:
        """Keep the handle, column names and partition count of a statement's metadata."""
        body = _as_dict(body)
        meta = _as_dict(body.get("resultSetMetaData"))
        handle, row_type = body.get("statementHandle"), meta.get("rowType")
        if not isinstance(handle, str) or not isinstance(row_type, list):
            return
        info = meta.get("partitionInfo")
        self._handle = handle
        self._partitions = len(info) if isinstance(info, list) else 1
        self._columns = [(str(column.get("name")), str(column.get("type") or "").lower())
                         for column in row_type if isinstance(column, dict)]

    def parse_page(self, stream: str, response: Response) -> Tuple[List[Any], Any]:
        body = self._finished(response)
        if isinstance(body, list):          # a later partition, as a bare array
            body = {"data": body}
        body = _as_dict(body)
        if self._partition == 0:
            self._handle = None
            self._remember(body)            # later partitions carry no metadata
        rows = body.get("data")
        if not isinstance(rows, list):
            return [], None
        if self._handle is None:
            if rows:
                raise CollectorError("%s: rows arrived without column metadata"
                                     % self.source_type)
            return [], None
        if body.get("code") == _TRUNCATED:
            # The rows are ordered by time, so the cursor continues after the last one.
            self.errors.append(CollectorError(
                "%s: Snowflake cut the result set short; the next poll continues from there"
                % self.source_type))
            return [_record(self._columns, row) for row in rows if isinstance(row, list)], None
        following = self._partition + 1
        more = {"handle": self._handle, "partition": following} if (
            following < self._partitions) else None
        return [_record(self._columns, row) for row in rows if isinstance(row, list)], more

    def event_id(self, event: Dict[str, Any]) -> Optional[str]:
        ident = event.get(self.id_column)
        if isinstance(ident, bool) or not isinstance(ident, (int, str)) or ident == "":
            return None
        return str(ident)

    def event_time(self, event: Dict[str, Any]) -> Optional[datetime]:
        return to_datetime(event.get(self.time_column))


def _as_dict(value: Any) -> Dict[str, Any]:
    return value if isinstance(value, dict) else {}


def _decoded(response: Response) -> Any:
    """The JSON body, unpacking gzip that the transport left alone."""
    if response.body[:2] == b"\x1f\x8b":
        try:
            response = Response(response.status, response.headers, gzip.decompress(response.body))
        except (OSError, EOFError, ValueError):
            raise CollectorError("HTTP %d response is not valid gzip" % response.status)
    return json_body(response)


def _record(columns: List[Tuple[str, str]], row: List[Any]) -> Dict[str, Any]:
    """One row as an object keyed by column name."""
    record: Dict[str, Any] = {}
    for (name, kind), value in zip(columns, row):
        if kind in _SEMI_STRUCTURED and isinstance(value, str):
            try:
                value = json.loads(value)
            except ValueError:
                pass
        record[name] = value
    return record


class SnowflakeLoginCollector(_SnowflakeViewCollector):
    """Polls `ACCOUNT_USAGE.LOGIN_HISTORY`."""

    source_type = "snowflake:login"
    title = "Snowflake login history"
    view = "LOGIN_HISTORY"
    time_column = "EVENT_TIMESTAMP"
    id_column = "EVENT_ID"
    lag_seconds = 2 * 3600.0


class SnowflakeQueryCollector(_SnowflakeViewCollector):
    """Polls `ACCOUNT_USAGE.QUERY_HISTORY` by the time each statement ended."""

    source_type = "snowflake:query"
    title = "Snowflake query history"
    view = "QUERY_HISTORY"
    time_column = "END_TIME"
    id_column = "QUERY_ID"
    lag_seconds = 45 * 60.0


class SnowflakeAccessCollector(_SnowflakeViewCollector):
    """Polls `ACCOUNT_USAGE.ACCESS_HISTORY` (Enterprise Edition or higher)."""

    source_type = "snowflake:access"
    title = "Snowflake access history"
    view = "ACCESS_HISTORY"
    time_column = "QUERY_START_TIME"
    id_column = "QUERY_ID"
    lag_seconds = 3 * 3600.0
    overlap_seconds = 3600.0
