"""Microsoft Entra ID collectors: sign-in logs (`entra:signin`) and directory audit logs
(`entra:audit`), through Microsoft Graph.

Documentation:
https://learn.microsoft.com/en-us/graph/api/signin-list
https://learn.microsoft.com/en-us/graph/api/directoryaudit-list
https://learn.microsoft.com/en-us/graph/throttling
https://learn.microsoft.com/en-us/entra/identity-platform/v2-oauth2-client-creds-grant-flow

BETA: written from Microsoft's public Graph reference and tested only against a fake
transport. Neither collector has been run against a live Microsoft Entra tenant.

API: `GET https://graph.microsoft.com/v1.0/auditLogs/signIns` with
`$filter=createdDateTime ge <t> and createdDateTime le <t>` and `$top=1000`, and
`GET .../auditLogs/directoryAudits` with the same filter on `activityDateTime`. Answers
are `{"value": [...], "@odata.nextLink": ...}`, newest first; the next link is followed
as given. Throttling answers 429 with `Retry-After`.

`signIns` returns interactive sign-ins and successful federated sign-ins. Non-interactive,
service-principal and managed-identity sign-ins are not part of the v1.0 endpoint.
Microsoft publishes no fixed delay for these logs, so each poll re-reads the last 30
minutes and drops what it already delivered.
"""

from __future__ import annotations

from datetime import datetime
from typing import Any, Dict, List, Optional, Tuple
from urllib.parse import quote, urlencode

from trailgrep.core.timeutil import to_rfc3339

from .base import LOOKBACK, ConfigField, WindowCollector, clean_base_url, json_body, to_datetime
from .microsoft import CLIENT_ID, LOGIN_URL, TENANT, MicrosoftAppAuth
from .transport import Request, Response


class _GraphLogCollector(MicrosoftAppAuth, WindowCollector):
    """Shared paging over one Graph `auditLogs` collection."""

    config_fields = (
        TENANT, CLIENT_ID,
        ConfigField("client_secret", "Client secret", secret=True,
                    help="Of an app registration with only the application permission "
                         "`AuditLog.Read.All`, admin consented."),
        ConfigField("graph_url", "Microsoft Graph URL", required=False,
                    default="https://graph.microsoft.com",
                    help="Change only for a national cloud, for example "
                         "`https://graph.microsoft.us`."),
        LOGIN_URL, LOOKBACK,
    )
    ascending = False
    overlap_seconds = 1800.0
    page_size = 1000
    collection = ""
    time_field = ""

    def configure(self) -> None:
        self.configure_auth()
        self.resource_url = clean_base_url(self.config["graph_url"], "graph_url")

    def build_request(self, stream: str, since: datetime, until: datetime, page: Any) -> Request:
        if page is not None:
            return Request("GET", self.same_site(page, self.resource_url), self.bearer(),
                           timeout=self.request_timeout)
        query = urlencode({
            "$filter": "%s ge %s and %s le %s" % (
                self.time_field, to_rfc3339(since, "s"), self.time_field, to_rfc3339(until, "s")),
            "$top": str(self.page_size),
        }, quote_via=quote)
        return Request("GET", "%s/v1.0/auditLogs/%s?%s" % (self.resource_url, self.collection,
                                                           query),
                       self.bearer(), timeout=self.request_timeout)

    def parse_page(self, stream: str, response: Response) -> Tuple[List[Any], Any]:
        body = json_body(response)
        if not isinstance(body, dict):
            return [], None
        value = body.get("value")
        more = body.get("@odata.nextLink")
        return (value if isinstance(value, list) else []), (
            self.same_site(more, self.resource_url) if more else None)

    def event_id(self, event: Dict[str, Any]) -> Optional[str]:
        ident = event.get("id")
        return ident if isinstance(ident, str) and ident else None

    def event_time(self, event: Dict[str, Any]) -> Optional[datetime]:
        return to_datetime(event.get(self.time_field))


class EntraSignInCollector(_GraphLogCollector):
    """Polls Microsoft Entra sign-in logs."""

    source_type = "entra:signin"
    title = "Microsoft Entra ID sign-in logs"
    collection = "signIns"
    time_field = "createdDateTime"


class EntraAuditCollector(_GraphLogCollector):
    """Polls Microsoft Entra directory audit logs."""

    source_type = "entra:audit"
    title = "Microsoft Entra ID audit logs"
    collection = "directoryAudits"
    time_field = "activityDateTime"
