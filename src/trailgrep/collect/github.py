"""GitHub audit log collector for an enterprise or an organisation (`github:audit`).

BETA: written from GitHub's public REST API reference and tested only against a fake
transport. It has not been run against a live GitHub enterprise or organisation.

API: `GET <base>/enterprises/<slug>/audit-log` or `GET <base>/orgs/<org>/audit-log`
with `phrase=created:>=<time>`, `include=all`, `order=asc`, `per_page=100` and a bearer
token. Further pages come from the `Link: rel="next"` header. Rate limits answer 403 or
429 with `Retry-After` or `X-RateLimit-Reset` (epoch seconds).
"""

from __future__ import annotations

from datetime import datetime
from typing import Any, Dict, List, Optional, Tuple
from urllib.parse import quote, urlencode

from trailgrep.core.timeutil import to_rfc3339

from .base import (LOOKBACK, ConfigField, WindowCollector, clean_base_url, json_body, next_link,
                   to_datetime)
from .errors import ConfigError
from .transport import Request, Response

_SCOPES = {"enterprise": "enterprises", "organization": "orgs", "organisation": "orgs",
           "org": "orgs"}
_INCLUDES = ("web", "git", "all")


class GitHubAuditCollector(WindowCollector):
    """Polls the audit log of one enterprise or one organisation, oldest first."""

    source_type = "github:audit"
    title = "GitHub audit log"
    config_fields = (
        ConfigField("scope", "Scope", required=False, default="enterprise",
                    help="`enterprise` or `organization`."),
        ConfigField("name", "Enterprise or organisation slug"),
        ConfigField("token", "Access token", secret=True,
                    help="Needs the `read:audit_log` scope."),
        ConfigField("base_url", "API base URL", required=False, default="https://api.github.com",
                    help="Change only for GitHub Enterprise Server: `https://HOST/api/v3`."),
        ConfigField("include", "Events to include", required=False, default="all",
                    help="`web`, `git` or `all`."),
        LOOKBACK,
    )
    rate_limit_reset_headers = ("x-ratelimit-reset",)
    page_size = 100

    def configure(self) -> None:
        scope = str(self.config["scope"]).lower()
        if scope not in _SCOPES:
            raise ConfigError("scope must be `enterprise` or `organization`")
        if str(self.config["include"]).lower() not in _INCLUDES:
            raise ConfigError("include must be one of: %s" % ", ".join(_INCLUDES))
        self.base_url = clean_base_url(self.config["base_url"], "base_url")
        self.path = "/%s/%s/audit-log" % (_SCOPES[scope], quote(str(self.config["name"]), safe=""))

    def _headers(self) -> Dict[str, str]:
        return {"Authorization": "Bearer %s" % self.config["token"],
                "Accept": "application/vnd.github+json",
                "X-GitHub-Api-Version": "2022-11-28"}

    def is_rate_limited(self, response: Response) -> bool:
        # GitHub answers 403 as well as 429 when a primary or secondary limit is hit.
        if response.status == 429:
            return True
        return response.status == 403 and (
            response.header("retry-after") is not None
            or response.header("x-ratelimit-remaining") == "0")

    def build_request(self, stream: str, since: datetime, until: datetime, page: Any) -> Request:
        if page is not None:
            return Request("GET", self.same_site(page, self.base_url), self._headers(),
                           timeout=self.request_timeout)
        query = urlencode({
            "phrase": "created:>=%s" % to_rfc3339(since, "s"),
            "include": str(self.config["include"]).lower(),
            "order": "asc",
            "per_page": str(self.page_size),
        })
        return Request("GET", "%s%s?%s" % (self.base_url, self.path, query), self._headers(),
                       timeout=self.request_timeout)

    def parse_page(self, stream: str, response: Response) -> Tuple[List[Any], Any]:
        body = json_body(response)
        more = next_link(response)
        return (body if isinstance(body, list) else []), (
            self.same_site(more, self.base_url) if more else None)

    def event_id(self, event: Dict[str, Any]) -> Optional[str]:
        ident = event.get("_document_id")
        return ident if isinstance(ident, str) and ident else None

    def event_time(self, event: Dict[str, Any]) -> Optional[datetime]:
        return to_datetime(event.get("@timestamp")) or to_datetime(event.get("created_at"))
