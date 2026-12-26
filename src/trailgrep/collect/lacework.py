"""Lacework FortiCNAPP collectors: alerts (`lacework:alerts`) and audit logs
(`lacework:audit`).

Documentation:
https://api.lacework.net/api/v2/docs/lacework-api-v2.0.yaml
https://docs.fortinet.com/document/forticnapp/latest/api-reference/932048/api-keys-and-access-tokens

BETA: written from the public FortiCNAPP API 2.0 specification and tested only against
a fake transport. Neither collector has been run against a live Lacework account.

API: `POST https://<account>.lacework.net/api/v2/access/tokens` with the header
`X-LW-UAKS: <secret key>` and the body `{"keyId": ..., "expiryTime": 3600}` gives
`{"token": ..., "expiresAt": ...}`. Then `GET /api/v2/Alerts` or `GET /api/v2/AuditLogs`
with `startTime` and `endTime` and a bearer token. An answer is `{"data": [...]}`, with
`paging.urls.nextPage` when there are more pages, or 204 with no body when there is
nothing. One request may span at most 7 days. Rate limits answer 429; `RateLimit-Reset`
is the number of seconds to wait.

Alerts carry the start of the period they cover and are raised after that period ends,
so the alert collector re-reads three hours on every poll and drops what it has already
delivered. Audit log records have no id; the collector tells them apart by content.
Keys work for one account only; organisation-wide access is not supported.
"""

from __future__ import annotations

import json
from datetime import datetime
from typing import Any, Dict, List, Optional, Tuple
from urllib.parse import urlencode

from trailgrep.core.timeutil import to_rfc3339

from .base import (LOOKBACK, ConfigField, ContentIds, WindowCollector, clean_host, json_body,
                   to_datetime)
from .oauth import BearerAuth
from .transport import Request, Response


class _LaceworkCollector(BearerAuth, WindowCollector):
    """Shared token handling, paging and rate-limit reading."""

    config_fields = (
        ConfigField("account", "Lacework account host",
                    help="For example `example.lacework.net`."),
        ConfigField("key_id", "API key ID"),
        ConfigField("secret", "API key secret", secret=True,
                    help="From an API key of a service user with read-only access."),
        LOOKBACK,
    )
    ascending = False
    max_window_seconds = 7 * 86400.0
    token_seconds = 3600
    path = ""

    def configure(self) -> None:
        self.base_url = "https://" + clean_host(self.config["account"], "account")

    def fetch_token(self) -> Tuple[str, Optional[float]]:
        headers = {"X-LW-UAKS": str(self.config["secret"]), "Content-Type": "application/json",
                   "Accept": "application/json"}
        body = json.dumps({"keyId": self.config["key_id"], "expiryTime": self.token_seconds})
        answer = self.token_request(Request(
            "POST", self.base_url + "/api/v2/access/tokens", headers, body.encode("utf-8"),
            timeout=self.request_timeout))
        expires = to_datetime(answer.get("expiresAt"))
        lifetime = expires.timestamp() - self.clock() if expires is not None else None
        return answer.get("token"), (lifetime if lifetime and lifetime > 0 else None)

    def retry_after(self, response: Response) -> Optional[float]:
        wait = WindowCollector.retry_after(self, response)
        if wait is None:
            try:  # seconds until the next request is allowed, not a clock time
                wait = max(0.0, float((response.header("ratelimit-reset") or "").strip()))
            except ValueError:
                wait = None
        return wait

    def build_request(self, stream: str, since: datetime, until: datetime, page: Any) -> Request:
        headers = self.bearer({"Content-Type": "application/json"})
        if page is not None:
            return Request("GET", self.same_site(page, self.base_url), headers,
                           timeout=self.request_timeout)
        query = urlencode({"startTime": to_rfc3339(since), "endTime": to_rfc3339(until)})
        return Request("GET", "%s%s?%s" % (self.base_url, self.path, query), headers,
                       timeout=self.request_timeout)

    def parse_page(self, stream: str, response: Response) -> Tuple[List[Any], Any]:
        if response.status == 204 or not response.body.strip():
            return [], None  # "No Data"
        body = json_body(response)
        if not isinstance(body, dict):
            return [], None
        data = body.get("data")
        paging = body.get("paging")
        urls = paging.get("urls") if isinstance(paging, dict) else None
        more = urls.get("nextPage") if isinstance(urls, dict) else None
        return (data if isinstance(data, list) else []), (
            self.same_site(more, self.base_url) if more else None)


class LaceworkAlertsCollector(_LaceworkCollector):
    """Polls alerts by the start of the period they cover."""

    source_type = "lacework:alerts"
    title = "Lacework alerts"
    path = "/api/v2/Alerts"
    overlap_seconds = 3 * 3600.0

    def event_id(self, event: Dict[str, Any]) -> Optional[str]:
        ident = event.get("alertId")
        if isinstance(ident, bool) or not isinstance(ident, (int, str)) or ident == "":
            return None
        return str(ident)

    def event_time(self, event: Dict[str, Any]) -> Optional[datetime]:
        return to_datetime(event.get("startTime"))


class LaceworkAuditCollector(_LaceworkCollector):
    """Polls the audit log of the Lacework account itself."""

    source_type = "lacework:audit"
    title = "Lacework audit logs"
    path = "/api/v2/AuditLogs"
    overlap_seconds = 300.0

    def configure(self) -> None:
        _LaceworkCollector.configure(self)
        # Records have no id. A digest of the content stands in.
        self.ids = ContentIds()

    def build_request(self, stream: str, since: datetime, until: datetime, page: Any) -> Request:
        if page is None:
            self.ids.reset()
        return _LaceworkCollector.build_request(self, stream, since, until, page)

    def event_id(self, event: Dict[str, Any]) -> Optional[str]:
        return self.ids.of(event)

    def event_time(self, event: Dict[str, Any]) -> Optional[datetime]:
        return to_datetime(event.get("createdTime"))
