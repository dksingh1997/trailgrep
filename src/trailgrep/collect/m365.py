"""Microsoft 365 unified audit log collector (`m365:audit`), through the Office 365
Management Activity API.

Documentation:
https://learn.microsoft.com/en-us/office/office-365-management-api/office-365-management-activity-api-reference
https://learn.microsoft.com/en-us/entra/identity-platform/v2-oauth2-client-creds-grant-flow

BETA: written from Microsoft's public API reference and tested only against a fake
transport. It has not been run against a live Microsoft 365 tenant.

API, with root `https://manage.office.com/api/v1.0/<tenant>/activity/feed`:
1. `GET <root>/subscriptions/list` shows which content types are subscribed.
   `POST <root>/subscriptions/start?contentType=<type>` starts one. No webhook is
   registered; the collector polls.
2. `GET <root>/subscriptions/content?contentType=<type>&startTime=<t>&endTime=<t>` lists
   content blobs by the time they became available (start inclusive, end exclusive).
   The two times may be at most 24 hours apart and the start at most 7 days back.
   More pages are named by the `NextPageUri` response header.
3. `GET <contentUri>` returns one blob: a JSON array of audit records.

The cursor works on blobs, not on records: a blob is listed, fetched and remembered by
its `contentId`, and is delivered whole or not at all. Records inside a blob are passed
through untouched. Microsoft may put the same record in two blobs; such repeats are not
removed. A blob that Microsoft reports as expired or missing (`AF20051`, `AF20050`) is
recorded as an error and passed over. Throttling answers 429.
"""

from __future__ import annotations

from datetime import datetime
from typing import Any, Dict, List, Optional, Tuple
from urllib.parse import urlencode

from trailgrep.core.timeutil import UTC

from .base import (LOOKBACK, ConfigField, Cursor, Event, WindowCollector, clean_base_url,
                   json_body, to_datetime)
from .errors import CollectorError, ConfigError, HttpError
from .microsoft import CLIENT_ID, LOGIN_URL, TENANT, MicrosoftAppAuth, guid
from .transport import Request, Response

CONTENT_TYPES = ("Audit.AzureActiveDirectory", "Audit.Exchange", "Audit.SharePoint",
                 "Audit.General", "DLP.All")
DEFAULT_CONTENT_TYPES = ",".join(CONTENT_TYPES[:4])
_TIME = "%Y-%m-%dT%H:%M:%S"
# Error codes in the body of a refused request.
_NO_SUBSCRIPTION = ("AF20022", "AF20023")   # no subscription, or it was disabled
_CONTENT_GONE = ("AF20050", "AF20051")      # the blob does not exist, or has expired


class M365AuditCollector(MicrosoftAppAuth, WindowCollector):
    """Lists new content blobs per content type and fetches each one."""

    source_type = "m365:audit"
    title = "Microsoft 365 unified audit log"
    config_fields = (
        TENANT, CLIENT_ID,
        ConfigField("client_secret", "Client secret", secret=True,
                    help="Of an app registration with only the Office 365 Management APIs "
                         "application permission `ActivityFeed.Read`, admin consented."),
        ConfigField("content_types", "Content types", required=False,
                    default=DEFAULT_CONTENT_TYPES,
                    help="Comma-separated. `DLP.All` also needs `ActivityFeed.ReadDlp`."),
        ConfigField("start_subscriptions", "Start missing subscriptions", required=False,
                    default=True,
                    help="When off, a content type without a subscription is an error."),
        ConfigField("publisher_id", "Publisher identifier", required=False,
                    help="A tenant GUID sent as `PublisherIdentifier` for a dedicated "
                         "request quota. Defaults to the tenant ID."),
        ConfigField("base_url", "Management API URL", required=False,
                    default="https://manage.office.com",
                    help="Change only for a government cloud, for example "
                         "`https://manage.office365.us`."),
        LOGIN_URL, LOOKBACK,
    )
    # Blobs are listed in the order they become available.
    ascending = True
    overlap_seconds = 600.0
    max_window_seconds = 24 * 3600.0
    max_age_seconds = 7 * 86400.0 - 600.0

    def configure(self) -> None:
        self.configure_auth()
        self.resource_url = clean_base_url(self.config["base_url"], "base_url")
        self.root = "%s/api/v1.0/%s/activity/feed" % (self.resource_url, self.tenant_id)
        self.publisher = guid(self.config["publisher_id"] or self.tenant_id, "publisher_id")
        value = self.config["content_types"]
        parts = value.split(",") if isinstance(value, str) else list(value or [])
        self.content_types = [str(part).strip() for part in parts if str(part).strip()]
        unknown = [name for name in self.content_types if name not in CONTENT_TYPES]
        if unknown or not self.content_types:
            raise ConfigError("content_types must be chosen from: %s" % ", ".join(CONTENT_TYPES))
        flag = self.config["start_subscriptions"]
        self.start_subscriptions = str(flag).strip().lower() not in ("false", "0", "no", "off")
        self._subscribed = False

    def streams(self) -> List[str]:
        return list(self.content_types)

    # -- subscriptions ------------------------------------------------------------------

    def _url(self, operation: str, **query: str) -> str:
        query["PublisherIdentifier"] = self.publisher
        return "%s/subscriptions/%s?%s" % (self.root, operation, urlencode(query))

    def ensure_subscriptions(self) -> None:
        """Start a subscription for each configured content type that has none.

        Checked once per collector. Raises when a type is not subscribed and starting
        subscriptions is switched off.
        """
        if self._subscribed:
            return
        listed = json_body(self.send(Request("GET", self._url("list"), self.bearer(),
                                             timeout=self.request_timeout)))
        enabled = {item.get("contentType") for item in listed if isinstance(item, dict)
                   and item.get("status") == "enabled"} if isinstance(listed, list) else set()
        for content_type in self.content_types:
            if content_type in enabled:
                continue
            if not self.start_subscriptions:
                raise CollectorError(
                    "m365:audit: there is no enabled subscription for %s" % content_type)
            self.send(Request("POST", self._url("start", contentType=content_type),
                              self.bearer({"Content-Type": "application/json"}), b"",
                              timeout=self.request_timeout))
        self._subscribed = True

    # -- polling ------------------------------------------------------------------------

    def poll(self, cursor: Optional[Cursor] = None) -> Tuple[List[Event], Cursor]:
        """Make sure the subscriptions exist, then read new blobs of every content type."""
        self.errors = []
        self.ensure_subscriptions()
        try:
            return WindowCollector.poll(self, cursor)
        finally:
            if any(code in str(err) for err in self.errors for code in _NO_SUBSCRIPTION):
                self._subscribed = False  # stopped behind our back: check again next poll

    def build_request(self, stream: str, since: datetime, until: datetime, page: Any) -> Request:
        if page is not None:
            return Request("GET", self.same_site(page, self.resource_url), self.bearer(),
                           timeout=self.request_timeout)
        url = self._url("content", contentType=stream,
                        startTime=since.astimezone(UTC).strftime(_TIME),
                        endTime=until.astimezone(UTC).strftime(_TIME))
        return Request("GET", url, self.bearer(), timeout=self.request_timeout)

    def parse_page(self, stream: str, response: Response) -> Tuple[List[Any], Any]:
        body = json_body(response)
        more = (response.header("nextpageuri") or "").strip()
        return (body if isinstance(body, list) else []), (
            self.same_site(more, self.resource_url) if more else None)

    def event_id(self, event: Dict[str, Any]) -> Optional[str]:
        ident = event.get("contentId")
        return ident if isinstance(ident, str) and ident else None

    def event_time(self, event: Dict[str, Any]) -> Optional[datetime]:
        return to_datetime(event.get("contentCreated"))

    def expand(self, stream: str, item: Event) -> List[Event]:
        """Fetch one content blob and return its audit records."""
        uri = item.get("contentUri")
        if not isinstance(uri, str) or not uri:
            raise CollectorError("m365:audit: a content listing entry has no contentUri")
        try:
            records = json_body(self.send(Request(
                "GET", self.same_site(uri, self.resource_url), self.bearer(),
                timeout=self.request_timeout)))
        except HttpError as err:
            if any(code in str(err) for code in _CONTENT_GONE):
                # Microsoft no longer has this blob. Waiting cannot bring it back, so
                # record the loss and move on instead of stopping at it for good.
                self.errors.append(err)
                return []
            raise
        if not isinstance(records, list):
            raise CollectorError("m365:audit: a content blob is not a JSON array")
        return [record for record in records if isinstance(record, dict)]
