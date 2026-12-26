"""GitLab audit event collector for an instance or for groups (`gitlab:audit`).

Documentation:
https://docs.gitlab.com/api/audit_events/
https://docs.gitlab.com/api/rest/#keyset-based-pagination
https://docs.gitlab.com/api/rest/authentication/
https://docs.gitlab.com/administration/settings/user_and_ip_rate_limits/

BETA: written from GitLab's public REST API reference and tested only against a fake
transport. It has not been run against a live GitLab instance or group.

API: `GET <base>/api/v4/audit_events` (instance; GitLab Self-Managed and GitLab Dedicated,
administrator only) or `GET <base>/api/v4/groups/<id>/audit_events` (group; Owner role),
with `created_after`, `created_before` and keyset pagination
(`pagination=keyset&order_by=id&sort=desc&per_page=100`). The token goes in the
`PRIVATE-TOKEN` header. Further pages come from the `Link: rel="next"` header and are
followed as given. Events come newest first. One instance query may span at most 30
days. Rate limits answer 429 with `Retry-After` and `RateLimit-Reset` (epoch seconds).

Project audit events have their own endpoint and are not read; on an instance they are
part of the instance audit events.
"""

from __future__ import annotations

import re
from datetime import datetime
from typing import Any, Dict, List, Optional, Tuple
from urllib.parse import quote, urlencode

from trailgrep.core.timeutil import to_rfc3339

from .base import (LOOKBACK, ConfigField, WindowCollector, clean_base_url, json_body, next_link,
                   to_datetime)
from .errors import ConfigError
from .transport import Request, Response

_GROUP = re.compile(r"^[A-Za-z0-9_][A-Za-z0-9_.\-]*(/[A-Za-z0-9_][A-Za-z0-9_.\-]*)*$")
_INSTANCE = "instance"


class GitLabAuditCollector(WindowCollector):
    """Polls the audit events of a whole instance, or of each configured group."""

    source_type = "gitlab:audit"
    title = "GitLab audit events"
    config_fields = (
        ConfigField("token", "Access token", secret=True,
                    help="With the `read_api` scope. For groups: a group access token "
                         "with the Owner role. For an instance: a personal access token "
                         "of an administrator."),
        ConfigField("groups", "Groups", required=False,
                    help="Comma-separated group IDs or full paths, for example "
                         "`example-org, example-org/platform`. Leave empty to read the "
                         "instance audit events of a self-managed or dedicated instance."),
        ConfigField("base_url", "GitLab URL", required=False, default="https://gitlab.com",
                    help="The address of a self-managed or dedicated instance."),
        LOOKBACK,
    )
    ascending = False
    max_window_seconds = 30 * 86400.0
    rate_limit_reset_headers = ("ratelimit-reset",)
    page_size = 100

    def configure(self) -> None:
        self.base_url = clean_base_url(self.config["base_url"], "base_url")
        value = self.config["groups"]
        parts = value.split(",") if isinstance(value, str) else list(value or [])
        self.groups: List[str] = []
        for part in parts:
            group = str(part).strip().strip("/")
            if not group:
                continue
            if not _GROUP.match(group):
                raise ConfigError("groups must be group IDs or full paths such as "
                                  "example-org/platform")
            if group not in self.groups:
                self.groups.append(group)

    def streams(self) -> List[str]:
        return ["group:%s" % group for group in self.groups] or [_INSTANCE]

    def _headers(self) -> Dict[str, str]:
        return {"PRIVATE-TOKEN": str(self.config["token"]), "Accept": "application/json"}

    def build_request(self, stream: str, since: datetime, until: datetime, page: Any) -> Request:
        if page is not None:
            return Request("GET", self.same_site(page, self.base_url), self._headers(),
                           timeout=self.request_timeout)
        path = "/api/v4/audit_events"
        if stream != _INSTANCE:
            path = "/api/v4/groups/%s/audit_events" % quote(stream.split(":", 1)[-1], safe="")
        query = urlencode({
            "created_after": to_rfc3339(since, "s"),
            "created_before": to_rfc3339(until, "s"),
            "pagination": "keyset",
            "per_page": str(self.page_size),
            "order_by": "id",
            "sort": "desc",
        })
        return Request("GET", "%s%s?%s" % (self.base_url, path, query), self._headers(),
                       timeout=self.request_timeout)

    def parse_page(self, stream: str, response: Response) -> Tuple[List[Any], Any]:
        body = json_body(response)
        more = next_link(response)
        return (body if isinstance(body, list) else []), (
            self.same_site(more, self.base_url) if more else None)

    def event_id(self, event: Dict[str, Any]) -> Optional[str]:
        ident = event.get("id")
        if isinstance(ident, bool) or not isinstance(ident, (int, str)) or ident == "":
            return None
        return str(ident)

    def event_time(self, event: Dict[str, Any]) -> Optional[datetime]:
        return to_datetime(event.get("created_at"))
