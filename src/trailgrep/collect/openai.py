"""OpenAI organization audit log collector (`openai:audit`).

Documentation:
https://developers.openai.com/api/reference/resources/admin/subresources/organization/subresources/audit_logs/methods/list
https://developers.openai.com/api/docs/guides/admin-apis
https://developers.openai.com/api/docs/guides/rate-limits

BETA: written from OpenAI's public API reference and tested only against a fake
transport. It has not been run against a live OpenAI organization.

API: `GET https://api.openai.com/v1/organization/audit_logs` with an Admin API key as
bearer token, `effective_at[gte]` and `effective_at[lte]` (Unix seconds) and `limit=100`.
The answer is `{"data": [...], "last_id": ..., "has_more": ...}`; the next page is asked
for with `after=<last_id>`. The reference does not say in which order events come, so
the cursor moves only when a query has been read to its end. Rate limits answer 429
with `Retry-After`, `retry-after-ms` or `x-ratelimit-reset-requests` (such as `6m0s`);
`x-should-retry: false` means "do not retry now".
"""

from __future__ import annotations

import re
from datetime import datetime
from typing import Any, Dict, List, Optional, Tuple
from urllib.parse import urlencode

from .base import LOOKBACK, ConfigField, WindowCollector, clean_base_url, json_body, to_datetime
from .transport import Request, Response

_DURATION = re.compile(r"^(?:(\d+)h)?(?:(\d+)m(?!s))?(?:(\d+(?:\.\d+)?)s)?(?:(\d+)ms)?$")


def duration_seconds(value: Any) -> Optional[float]:
    """Seconds of a duration such as `1s`, `6m0s` or `250ms`; None when it is not one."""
    text = value.strip() if isinstance(value, str) else ""
    match = _DURATION.match(text) if text else None
    if not match:
        return None
    hours, minutes, seconds, millis = match.groups()
    return (int(hours or 0) * 3600 + int(minutes or 0) * 60 + float(seconds or 0)
            + int(millis or 0) / 1000.0)


class OpenAIAuditCollector(WindowCollector):
    """Polls the audit log of one OpenAI organization."""

    source_type = "openai:audit"
    title = "OpenAI audit logs"
    config_fields = (
        ConfigField("admin_key", "Admin API key", secret=True,
                    help="An Admin API key of the organization. A project API key is "
                         "refused by this endpoint."),
        ConfigField("base_url", "API URL", required=False, default="https://api.openai.com"),
        LOOKBACK,
    )
    ascending = False
    overlap_seconds = 300.0
    page_size = 100

    def configure(self) -> None:
        self.base_url = clean_base_url(self.config["base_url"], "base_url")

    def retry_after(self, response: Response) -> Optional[float]:
        wait = WindowCollector.retry_after(self, response)
        if wait is None:
            try:
                wait = max(0.0, float((response.header("retry-after-ms") or "").strip()) / 1000.0)
            except ValueError:
                wait = duration_seconds(response.header("x-ratelimit-reset-requests"))
        if (response.header("x-should-retry") or "").strip().lower() == "false":
            # Told not to retry: end this poll and let the scheduler come back later.
            wait = max(wait or 0.0, self.max_wait + 1.0)
        return wait

    def build_request(self, stream: str, since: datetime, until: datetime, page: Any) -> Request:
        query = {"effective_at[gte]": str(int(since.timestamp())),
                 "effective_at[lte]": str(int(until.timestamp())),
                 "limit": str(self.page_size)}
        if page is not None:
            query["after"] = str(page)
        headers = {"Authorization": "Bearer %s" % self.config["admin_key"],
                   "Accept": "application/json"}
        return Request("GET", "%s/v1/organization/audit_logs?%s" % (self.base_url,
                                                                    urlencode(query)),
                       headers, timeout=self.request_timeout)

    def parse_page(self, stream: str, response: Response) -> Tuple[List[Any], Any]:
        body = json_body(response)
        if not isinstance(body, dict):
            return [], None
        data = body.get("data")
        last = body.get("last_id")
        more = body.get("has_more") is True and isinstance(last, str) and last != ""
        return (data if isinstance(data, list) else []), (last if more else None)

    def event_id(self, event: Dict[str, Any]) -> Optional[str]:
        ident = event.get("id")
        return ident if isinstance(ident, str) and ident else None

    def event_time(self, event: Dict[str, Any]) -> Optional[datetime]:
        return to_datetime(event.get("effective_at"))
