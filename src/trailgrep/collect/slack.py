"""Slack Audit Logs API collector, Enterprise Grid only (`slack:audit`).

BETA: written from Slack's public Audit Logs API reference and tested only against a
fake transport. It has not been run against a live Enterprise Grid organisation.

API: `GET https://api.slack.com/audit/v1/logs` with `oldest` and `latest` in epoch
seconds, `limit` and `cursor`, and a bearer user token that holds `auditlogs:read`.
Entries come newest first; `response_metadata.next_cursor` is empty on the last page.
Rate limits answer 429 with `Retry-After` in seconds.
"""

from __future__ import annotations

from datetime import datetime
from typing import Any, Dict, List, Optional, Tuple
from urllib.parse import urlencode

from .base import LOOKBACK, ConfigField, WindowCollector, clean_base_url, json_body, to_datetime
from .transport import Request, Response


class SlackAuditCollector(WindowCollector):
    """Polls the organisation audit log."""

    source_type = "slack:audit"
    title = "Slack audit logs"
    config_fields = (
        ConfigField("token", "User token", secret=True,
                    help="An `xoxp-` token from an app installed on the organisation with "
                         "the `auditlogs:read` scope."),
        ConfigField("base_url", "API base URL", required=False, default="https://api.slack.com"),
        LOOKBACK,
    )
    ascending = False
    page_size = 1000

    def configure(self) -> None:
        self.base_url = clean_base_url(self.config["base_url"], "base_url")

    def build_request(self, stream: str, since: datetime, until: datetime, page: Any) -> Request:
        query = {"oldest": str(int(since.timestamp())), "latest": str(int(until.timestamp())),
                 "limit": str(self.page_size)}
        if page is not None:
            query["cursor"] = str(page)
        headers = {"Authorization": "Bearer %s" % self.config["token"],
                   "Accept": "application/json"}
        return Request("GET", "%s/audit/v1/logs?%s" % (self.base_url, urlencode(query)), headers,
                       timeout=self.request_timeout)

    def parse_page(self, stream: str, response: Response) -> Tuple[List[Any], Any]:
        body = json_body(response)
        if not isinstance(body, dict):
            return [], None
        entries = body.get("entries")
        metadata = body.get("response_metadata")
        token = metadata.get("next_cursor") if isinstance(metadata, dict) else None
        return (entries if isinstance(entries, list) else []), (token if token else None)

    def event_id(self, event: Dict[str, Any]) -> Optional[str]:
        ident = event.get("id")
        return ident if isinstance(ident, str) and ident else None

    def event_time(self, event: Dict[str, Any]) -> Optional[datetime]:
        return to_datetime(event.get("date_create"))
