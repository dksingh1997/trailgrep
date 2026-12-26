"""Sophos Central SIEM Integration API collectors: events (`sophos:events`) and alerts
(`sophos:alerts`).

Documentation:
https://developer.sophos.com/getting-started-tenant
https://developer.sophos.com/siem
https://developer.sophos.com/reference/siem-v1/events/get-events
https://developer.sophos.com/reference/siem-v1/alerts/get-alerts
https://developer.sophos.com/concepts/rate-limits

BETA: written from Sophos' public API documentation and tested only against a fake
transport. Neither collector has been run against a live Sophos Central tenant.

API, in three steps:
1. `POST https://id.sophos.com/api/v2/oauth2/token` with `grant_type=client_credentials`,
   the client ID and secret and `scope=token` gives a bearer token (one hour).
2. `GET https://api.central.sophos.com/whoami/v1` gives the tenant ID and the data
   region host (`apiHosts.dataRegion`) that holds the tenant's data.
3. `GET <data region>/siem/v1/events` or `/siem/v1/alerts` with `X-Tenant-ID`, `limit`
   (200 to 1000) and either `from_date` (epoch seconds, within the last 24 hours) or
   `cursor`. The answer is `{"items": [...], "has_more": bool, "next_cursor": ...}`.

Sophos serves only the last 24 hours. A collector that was stopped for longer than
that has a gap that cannot be filled from this API. Only credentials of a single tenant
are supported; partner and organisation credentials are refused with a clear error.
"""

from __future__ import annotations

from datetime import datetime
from typing import Any, Dict, List, Optional, Tuple
from urllib.parse import urlencode, urlsplit

from .base import LOOKBACK, ConfigField, WindowCollector, json_body, to_datetime
from .errors import CollectorError, ConfigError
from .oauth import BearerAuth
from .transport import Request, Response

TOKEN_URL = "https://id.sophos.com/api/v2/oauth2/token"
WHOAMI_URL = "https://api.central.sophos.com/whoami/v1"
_SITE = ".central.sophos.com"


class _SophosSiemCollector(BearerAuth, WindowCollector):
    """Shared authentication, tenant discovery and paging for the two feeds."""

    config_fields: Tuple[ConfigField, ...] = (
        ConfigField("client_id", "Client ID"),
        ConfigField("client_secret", "Client secret", secret=True,
                    help="From API credentials with the Service Principal ReadOnly role."),
        LOOKBACK,
    )
    # The feed is paged forward with the vendor's cursor, but its order inside a page
    # is not documented, so the lower bound moves only when a query has been read fully.
    ascending = False
    overlap_seconds = 300.0
    # `from_date` must lie within the last 24 hours; stay five minutes inside that.
    max_age_seconds = 24 * 3600.0 - 300.0
    max_seen = 20000
    page_size = 1000
    path = ""

    def configure(self) -> None:
        self._tenant: Optional[Tuple[str, str]] = None

    def fetch_token(self) -> Tuple[str, Optional[float]]:
        return self.client_credentials(TOKEN_URL, self.config["client_id"],
                                       self.config["client_secret"], {"scope": "token"})

    def tenant(self) -> Tuple[str, str]:
        """`(tenant ID, data region URL)`, asked once and kept in memory."""
        if self._tenant is not None:
            return self._tenant
        answer = json_body(self.send(Request("GET", WHOAMI_URL, self.bearer(),
                                             timeout=self.request_timeout)))
        answer = answer if isinstance(answer, dict) else {}
        hosts = answer.get("apiHosts")
        region = hosts.get("dataRegion") if isinstance(hosts, dict) else None
        ident = answer.get("id")
        if answer.get("idType") != "tenant":
            raise CollectorError(
                "%s: these credentials belong to a partner or an organisation; create API "
                "credentials inside the tenant instead" % self.source_type)
        if not isinstance(ident, str) or not ident or not isinstance(region, str):
            raise CollectorError("%s: the whoami answer names no tenant or data region"
                                 % self.source_type)
        parts = urlsplit(region)
        host = (parts.hostname or "").lower()
        if parts.scheme != "https" or not host.endswith(_SITE):
            raise CollectorError("%s: refusing a data region outside central.sophos.com"
                                 % self.source_type)
        self._tenant = (ident, "https://" + host)
        return self._tenant

    def extra_query(self) -> Dict[str, str]:
        """Feed-specific query parameters for the first page of a query."""
        return {}

    def build_request(self, stream: str, since: datetime, until: datetime, page: Any) -> Request:
        tenant_id, region = self.tenant()
        query = {"limit": str(self.page_size)}
        if page is not None:
            query["cursor"] = str(page)
        else:
            query["from_date"] = str(int(since.timestamp()))
        query.update(self.extra_query())
        return Request("GET", "%s%s?%s" % (region, self.path, urlencode(query)),
                       self.bearer({"X-Tenant-ID": tenant_id}), timeout=self.request_timeout)

    def parse_page(self, stream: str, response: Response) -> Tuple[List[Any], Any]:
        body = json_body(response)
        if not isinstance(body, dict):
            return [], None
        items = body.get("items")
        cursor = body.get("next_cursor")
        more = body.get("has_more") is True and isinstance(cursor, str) and cursor
        return (items if isinstance(items, list) else []), (cursor if more else None)

    def event_id(self, event: Dict[str, Any]) -> Optional[str]:
        ident = event.get("id")
        return ident if isinstance(ident, str) and ident else None

    def event_time(self, event: Dict[str, Any]) -> Optional[datetime]:
        # `created_at` is when Sophos stored the record, which is what the feed is
        # ordered and filtered by; `when` is the time on the device.
        return to_datetime(event.get("created_at")) or to_datetime(event.get("when"))


class SophosEventsCollector(_SophosSiemCollector):
    """Polls Sophos Central events."""

    source_type = "sophos:events"
    title = "Sophos Central events"
    path = "/siem/v1/events"
    config_fields = _SophosSiemCollector.config_fields[:2] + (
        ConfigField("exclude_types", "Event types to leave out", required=False,
                    help="Comma-separated event types, for example "
                         "`Event::Endpoint::UpdateSuccess`."),
        LOOKBACK,
    )

    def configure(self) -> None:
        _SophosSiemCollector.configure(self)
        value = self.config.get("exclude_types")
        parts = value.split(",") if isinstance(value, str) else list(value or [])
        self.exclude_types = [str(part).strip() for part in parts if str(part).strip()]
        if any(" " in name for name in self.exclude_types):
            raise ConfigError("exclude_types must be a comma-separated list of event types")

    def extra_query(self) -> Dict[str, str]:
        return {"exclude_types": ",".join(self.exclude_types)} if self.exclude_types else {}


class SophosAlertsCollector(_SophosSiemCollector):
    """Polls Sophos Central alerts."""

    source_type = "sophos:alerts"
    title = "Sophos Central alerts"
    path = "/siem/v1/alerts"
