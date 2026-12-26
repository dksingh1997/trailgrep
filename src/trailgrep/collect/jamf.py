"""Jamf collectors: audit events (`jamf:audit`) and computer inventory reports
(`jamf:inventory`).

Documentation:
https://developer.jamf.com/platform-api/reference/platform-api-fundamentals
https://developer.jamf.com/platform-api/reference/filterauditevents
https://developer.jamf.com/jamf-pro/reference/get_v4-computers-inventory
https://developer.jamf.com/jamf-pro/reference/postoauthtoken

BETA: written from Jamf's public developer documentation and tested only against a fake
transport. Neither collector has been run against a live Jamf account or Jamf Pro server.

Audit events come from the Jamf Platform API Gateway:
`POST https://<region>.api.jamfcloud.com/auth/token` (OAuth client credentials in the
form body, tokens last 15 minutes), then
`GET https://<region>.api.jamfcloud.com/audit/v1/audit` with `audit-source`, `since`,
`until`, `page-size` (at most 200) and `cursor`, and the header `X-Environment-Id`. The
answer is `{"items": [...], "nextCursor": ...}`, newest first. The gateway answers 429
with `x-ratelimit-reset` (epoch seconds).

Computer inventory comes from the Jamf Pro API of one Jamf Pro server:
`POST https://<server>/api/v1/oauth/token`, then
`GET https://<server>/api/v4/computers-inventory` with `section`, `page`, `page-size`,
`sort=general.reportDate:asc` and an RSQL `filter` on `general.reportDate`. The answer
is `{"totalCount": N, "results": [...]}`. Jamf Pro has no feed of inventory events, so
the collector reads every computer whose inventory report is newer than the cursor and
delivers that record as one event.
"""

from __future__ import annotations

import re
from datetime import datetime
from typing import Any, Dict, List, Optional, Tuple
from urllib.parse import urlencode

from trailgrep.core.timeutil import to_rfc3339

from .base import LOOKBACK, ConfigField, WindowCollector, clean_host, json_body, to_datetime
from .errors import CollectorError, ConfigError
from .oauth import BearerAuth
from .transport import Request, Response

REGIONS = ("us", "eu", "apac")
DEFAULT_AUDIT_SOURCES = "api-gateway,blueprints,ai-policy"
DEFAULT_SECTIONS = "GENERAL,HARDWARE,OPERATING_SYSTEM,SECURITY,USER_AND_LOCATION"
_UUID = re.compile(r"^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$")
_NAME = re.compile(r"^[A-Za-z0-9_.*-]+$")


def _names(value: Any, field_name: str) -> List[str]:
    """A comma-separated setting as a list of simple names."""
    parts = value.split(",") if isinstance(value, str) else list(value or [])
    names = [str(part).strip() for part in parts if str(part).strip()]
    if not names or not all(_NAME.match(name) for name in names):
        raise ConfigError("%s must be a comma-separated list of names" % field_name)
    return names


class JamfAuditCollector(BearerAuth, WindowCollector):
    """Polls Jamf Platform audit events, newest first, one time window per query."""

    source_type = "jamf:audit"
    title = "Jamf audit events"
    config_fields = (
        ConfigField("region", "Region", required=False, default="us",
                    help="`us`, `eu` or `apac`: the region of your platform environment."),
        ConfigField("environment_id", "Platform environment ID",
                    help="The UUID shown in the integration details in Jamf Account."),
        ConfigField("client_id", "Client ID"),
        ConfigField("client_secret", "Client secret", secret=True,
                    help="From a Jamf Account integration with only the `audit:read` "
                         "permission."),
        ConfigField("audit_sources", "Audit sources", required=False,
                    default=DEFAULT_AUDIT_SOURCES,
                    help="Comma-separated, at most 50. The audit sources endpoint lists "
                         "what your environment emits."),
        LOOKBACK,
    )
    ascending = False
    rate_limit_reset_headers = ("x-ratelimit-reset",)
    page_size = 200

    def configure(self) -> None:
        region = str(self.config["region"]).lower()
        if region not in REGIONS:
            raise ConfigError("region must be one of: %s" % ", ".join(REGIONS))
        self.environment_id = str(self.config["environment_id"]).lower()
        if not _UUID.match(self.environment_id):
            raise ConfigError("environment_id must be a UUID")
        self.sources = _names(self.config["audit_sources"], "audit_sources")
        if len(self.sources) > 50:
            raise ConfigError("audit_sources accepts at most 50 names")
        self.base_url = "https://%s.api.jamfcloud.com" % region

    def fetch_token(self) -> Tuple[str, Optional[float]]:
        return self.client_credentials(self.base_url + "/auth/token", self.config["client_id"],
                                       self.config["client_secret"])

    def retry_after(self, response: Response) -> Optional[float]:
        # A 429 from the service behind the gateway leaves `x-ratelimit-remaining` above
        # zero; its reset header says nothing, so fall back to a growing pause.
        remaining = response.header("x-ratelimit-remaining")
        if remaining is not None and remaining.strip() != "0":
            return None
        return WindowCollector.retry_after(self, response)

    def build_request(self, stream: str, since: datetime, until: datetime, page: Any) -> Request:
        query = {"audit-source": ",".join(self.sources), "since": to_rfc3339(since),
                 "until": to_rfc3339(until), "page-size": str(self.page_size)}
        if page is not None:
            query["cursor"] = str(page)
        headers = self.bearer({"X-Environment-Id": self.environment_id})
        return Request("GET", "%s/audit/v1/audit?%s" % (self.base_url, urlencode(query)),
                       headers, timeout=self.request_timeout)

    def parse_page(self, stream: str, response: Response) -> Tuple[List[Any], Any]:
        body = json_body(response)
        if not isinstance(body, dict):
            return [], None
        items = body.get("items")
        cursor = body.get("nextCursor")
        return (items if isinstance(items, list) else []), (cursor if cursor else None)

    def event_id(self, event: Dict[str, Any]) -> Optional[str]:
        ident = event.get("auditId")
        return ident if isinstance(ident, str) and ident else None

    def event_time(self, event: Dict[str, Any]) -> Optional[datetime]:
        return to_datetime(event.get("time"))


class JamfInventoryCollector(BearerAuth, WindowCollector):
    """Polls Jamf Pro for computers whose inventory report is newer than the cursor.

    The endpoint pages by number, and a computer that reports while the pages are being
    read would shift the rest. So the collector does not walk page numbers: it sorts by
    report date and asks again from the last date it saw. Page numbers are used only
    when a whole page shares one report date.
    """

    source_type = "jamf:inventory"
    title = "Jamf Pro computer inventory"
    config_fields = (
        ConfigField("server", "Jamf Pro server", help="For example `example.jamfcloud.com`."),
        ConfigField("client_id", "API client ID"),
        ConfigField("client_secret", "API client secret", secret=True,
                    help="From an API client whose role holds only the Read Computers "
                         "privilege."),
        ConfigField("sections", "Inventory sections", required=False, default=DEFAULT_SECTIONS,
                    help="Comma-separated section names of the computer record to read."),
        LOOKBACK,
    )
    page_size = 100

    def configure(self) -> None:
        self.base_url = "https://" + clean_host(self.config["server"], "server")
        self.sections = [name.upper() for name in _names(self.config["sections"], "sections")]
        if "GENERAL" not in self.sections:
            self.sections.insert(0, "GENERAL")  # holds the report date the cursor needs
        self._asked: Tuple[str, int] = ("", 0)

    def fetch_token(self) -> Tuple[str, Optional[float]]:
        return self.client_credentials(self.base_url + "/api/v1/oauth/token",
                                       self.config["client_id"], self.config["client_secret"])

    def build_request(self, stream: str, since: datetime, until: datetime, page: Any) -> Request:
        start, number = to_rfc3339(since), 0
        if isinstance(page, dict):
            when = to_datetime(page.get("from"))
            if when is None or isinstance(page.get("page"), bool) or not isinstance(
                    page.get("page"), int) or page["page"] < 0:
                raise CollectorError("jamf:inventory: the saved page position is not usable")
            start, number = to_rfc3339(when), page["page"]
        elif page is not None:
            raise CollectorError("jamf:inventory: the saved page position is not usable")
        self._asked = (start, number)
        query = [("section", name) for name in self.sections]
        query += [("page", str(number)), ("page-size", str(self.page_size)),
                  ("sort", "general.reportDate:asc"),
                  ("filter", 'general.reportDate>="%s"' % start)]
        return Request("GET", "%s/api/v4/computers-inventory?%s" % (self.base_url,
                                                                     urlencode(query)),
                       self.bearer(), timeout=self.request_timeout)

    def parse_page(self, stream: str, response: Response) -> Tuple[List[Any], Any]:
        body = json_body(response)
        results = body.get("results") if isinstance(body, dict) else None
        items = results if isinstance(results, list) else []
        if len(items) < self.page_size:
            return items, None
        start, number = self._asked
        last = self.event_time(items[-1]) if isinstance(items[-1], dict) else None
        if last is not None and to_rfc3339(last) > start:
            return items, {"from": to_rfc3339(last), "page": 0}
        return items, {"from": start, "page": number + 1}

    def event_id(self, event: Dict[str, Any]) -> Optional[str]:
        ident = event.get("id")
        general = event.get("general")
        reported = general.get("reportDate") if isinstance(general, dict) else None
        if isinstance(ident, bool) or not isinstance(ident, (str, int)) or not reported:
            return None
        return "%s/%s" % (ident, reported)

    def event_time(self, event: Dict[str, Any]) -> Optional[datetime]:
        general = event.get("general")
        return to_datetime(general.get("reportDate")) if isinstance(general, dict) else None
