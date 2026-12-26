"""Google Workspace Alert Center collector (`google:alerts`).

Documentation:
https://developers.google.com/workspace/admin/alertcenter/reference/rest/v1beta1/alerts/list
https://developers.google.com/workspace/admin/alertcenter/guides/query-filters

BETA: written from Google's public Alert Center reference and tested only against a fake
transport. It has not been run against a live Workspace domain.

API: `GET https://alertcenter.googleapis.com/v1beta1/alerts` with
`filter=createTime >= "<time>"`, `orderBy=createTime asc`, `pageSize` and `pageToken`.
The answer is `{"alerts": [...], "nextPageToken": ...}`.

Like the Reports collector in `google_workspace.py`, this one takes either
`service_account_json` and `admin_email` in its config (it then signs the service
account's request itself and acts as that administrator through domain-wide
delegation), or a token provider: a callable that returns a ready OAuth access token.
The scope is `https://www.googleapis.com/auth/apps.alerts`. It is the only one the
Alert Center has; Google documents no read-only variant.

An alert is delivered once, when it is created. Later changes to it (status, assignee,
deletion) are not delivered again.
"""

from __future__ import annotations

from datetime import datetime
from typing import Any, Dict, List, Optional, Tuple
from urllib.parse import urlencode

from trailgrep.core.timeutil import to_rfc3339

from .base import LOOKBACK, ConfigField, WindowCollector, json_body, to_datetime
from .google_workspace import ADMIN_FIELD, SERVICE_ACCOUNT_FIELD, service_account_provider
from .oauth import ProvidedToken
from .transport import Request, Response

BASE_URL = "https://alertcenter.googleapis.com/v1beta1/alerts"
SCOPE = "https://www.googleapis.com/auth/apps.alerts"


class GoogleAlertCenterCollector(ProvidedToken, WindowCollector):
    """Polls Alert Center alerts by creation time, oldest first."""

    source_type = "google:alerts"
    title = "Google Workspace Alert Center"
    config_fields = (
        SERVICE_ACCOUNT_FIELD,
        ADMIN_FIELD,
        ConfigField("customer_id", "Customer ID", required=False,
                    help="Without the leading `C`. Leave empty to use the customer of the "
                         "administrator the service account acts as."),
        LOOKBACK,
    )
    # Alerts are raised some time after the activity they describe.
    overlap_seconds = 600.0
    page_size = 100

    def configure(self) -> None:
        if self.token_provider is None:
            self.token_provider = service_account_provider(self, SCOPE)
        customer = self.config.get("customer_id")
        self.customer_id = str(customer).strip() if customer else None
        if self.customer_id and self.customer_id[:1] in ("C", "c"):
            self.customer_id = self.customer_id[1:]

    def is_rate_limited(self, response: Response) -> bool:
        # Quota errors arrive as 429, or as 403 with a reason such as `rateLimitExceeded`.
        if response.status == 429:
            return True
        return response.status == 403 and b"ateLimitExceeded" in response.body

    def build_request(self, stream: str, since: datetime, until: datetime, page: Any) -> Request:
        query = {"filter": 'createTime >= "%s"' % to_rfc3339(since),
                 "orderBy": "createTime asc", "pageSize": str(self.page_size)}
        if self.customer_id:
            query["customerId"] = self.customer_id
        if page is not None:
            query["pageToken"] = str(page)
        return Request("GET", "%s?%s" % (BASE_URL, urlencode(query)), self.bearer(),
                       timeout=self.request_timeout)

    def parse_page(self, stream: str, response: Response) -> Tuple[List[Any], Any]:
        body = json_body(response)
        if not isinstance(body, dict):
            return [], None
        alerts = body.get("alerts")
        token = body.get("nextPageToken")
        return (alerts if isinstance(alerts, list) else []), (token if token else None)

    def event_id(self, event: Dict[str, Any]) -> Optional[str]:
        ident = event.get("alertId")
        return ident if isinstance(ident, str) and ident else None

    def event_time(self, event: Dict[str, Any]) -> Optional[datetime]:
        return to_datetime(event.get("createTime"))
