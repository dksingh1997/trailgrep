"""Okta System Log collector (`okta:system`).

BETA: written from Okta's public API reference and tested only against a fake transport.
It has not been run against a live Okta organisation.

API: `GET https://<domain>/api/v1/logs?since=<time>&sortOrder=ASCENDING&limit=1000`
with `Authorization: SSWS <token>`. Further pages come from the `Link: rel="next"`
header. Rate limits answer 429 with `X-Rate-Limit-Reset` (epoch seconds).
"""

from __future__ import annotations

import re
from datetime import datetime
from typing import Any, Dict, List, Optional, Tuple
from urllib.parse import urlencode

from trailgrep.core.timeutil import to_rfc3339

from .base import (LOOKBACK, ConfigField, WindowCollector, clean_host, json_body, next_link,
                   to_datetime)
from .transport import Request, Response

_ADMIN_HOST = re.compile(
    r"^([a-z0-9-]+)-admin\.(okta\.com|oktapreview\.com|okta-emea\.com|okta-gov\.com)$")


class OktaSystemLogCollector(WindowCollector):
    """Polls the Okta System Log, oldest first."""

    source_type = "okta:system"
    title = "Okta System Log"
    config_fields = (
        ConfigField("domain", "Okta domain", help="For example `example.okta.com`."),
        ConfigField("api_token", "API token", secret=True,
                    help="Created under Security > API > Tokens by a read-only admin."),
        LOOKBACK,
    )
    rate_limit_reset_headers = ("x-rate-limit-reset",)
    page_size = 1000

    def configure(self) -> None:
        # The address most people have at hand is the admin console's
        # (example-admin.okta.com); the API lives on the organisation's own host.
        host = clean_host(self.config["domain"], "domain")
        self.base_url = "https://" + _ADMIN_HOST.sub(r"\1.\2", host)

    def _headers(self) -> Dict[str, str]:
        return {"Authorization": "SSWS %s" % self.config["api_token"],
                "Accept": "application/json"}

    def build_request(self, stream: str, since: datetime, until: datetime, page: Any) -> Request:
        if page is not None:
            return Request("GET", self.same_site(page, self.base_url), self._headers(),
                           timeout=self.request_timeout)
        query = urlencode({"since": to_rfc3339(since), "sortOrder": "ASCENDING",
                           "limit": str(self.page_size)})
        return Request("GET", "%s/api/v1/logs?%s" % (self.base_url, query), self._headers(),
                       timeout=self.request_timeout)

    def parse_page(self, stream: str, response: Response) -> Tuple[List[Any], Any]:
        body = json_body(response)
        items = body if isinstance(body, list) else []
        # Okta always returns a `next` link for a query without an upper bound, even on
        # the last page, so a page that is not full ends the query.
        more = next_link(response) if len(items) >= self.page_size else None
        return items, (self.same_site(more, self.base_url) if more else None)

    def event_id(self, event: Dict[str, Any]) -> Optional[str]:
        uuid = event.get("uuid")
        return uuid if isinstance(uuid, str) and uuid else None

    def event_time(self, event: Dict[str, Any]) -> Optional[datetime]:
        return to_datetime(event.get("published"))
