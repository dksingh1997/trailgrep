"""Wiz collectors: the audit log (`wiz:audit`) and issues (`wiz:issues`).

Documentation: https://docs.wiz.io/dev/api-reference (sign-in required). What is public
is the outline: the Wiz API is GraphQL, reached at the tenant's API endpoint URL, and a
service account signs in with the OAuth 2.0 client-credentials grant.

BETA: written from the queries Wiz's SIEM integrations send and tested only against a
fake transport. Neither collector has been run against a live Wiz tenant; the reference
is behind a sign-in, so the field names below could not be checked against it.

API, in two steps:
1. `POST https://auth.app.wiz.io/oauth/token` with `grant_type=client_credentials`,
   `audience=wiz-api`, the client ID and the client secret gives a bearer token.
2. `POST <API endpoint URL>` with `{"query": ..., "variables": {"first": N, "after":
   cursor, "filterBy": {...}}}`. The answer is `{"data": {<field>: {"nodes": [...],
   "pageInfo": {"hasNextPage": bool, "endCursor": ...}}}}`. A refused query answers 200
   with `{"errors": [{"message": ..., "extensions": {"code": ...}}]}`.

Audit entries are filtered by `timestamp.after`; issues by `statusChangedAt.after`, so
an issue is delivered when it is created and again each time its status changes.
"""

from __future__ import annotations

import json
from datetime import datetime
from typing import Any, Dict, List, Optional, Tuple

from trailgrep.core.timeutil import to_rfc3339

from .base import (LOOKBACK, ConfigField, WindowCollector, clean_base_url, json_body,
                   to_datetime)
from .errors import AuthError, CollectorError, ConfigError
from .oauth import BearerAuth
from .transport import Request, Response

DEFAULT_AUTH_URL = "https://auth.app.wiz.io/oauth/token"
_DENIED = ("UNAUTHORIZED", "UNAUTHENTICATED", "FORBIDDEN", "ACCESS_DENIED")

AUDIT_QUERY = """\
query TrailgrepAuditLog($first: Int, $after: String, $filterBy: AuditLogEntryFilters) {
  auditLogEntries(first: $first, after: $after, filterBy: $filterBy) {
    nodes {
      id action requestId status timestamp actionParameters userAgent sourceIP
      serviceAccount { id name }
      user { id name }
    }
    pageInfo { hasNextPage endCursor }
  }
}"""

ISSUES_QUERY = """\
query TrailgrepIssues($first: Int, $after: String, $filterBy: IssueFilters) {
  issuesV2(first: $first, after: $after, filterBy: $filterBy) {
    nodes {
      id type status severity createdAt updatedAt dueAt resolvedAt statusChangedAt
      sourceRule {
        __typename
        ... on Control { id name }
        ... on CloudEventRule { id name }
        ... on CloudConfigurationRule { id name }
      }
      projects { id name slug businessUnit riskProfile { businessImpact } }
      entitySnapshot {
        id type nativeType name status cloudPlatform cloudProviderURL providerId region
        resourceGroupExternalId subscriptionExternalId subscriptionName tags externalId
      }
      serviceTickets { externalId name url }
      notes { createdAt updatedAt text user { name email } serviceAccount { name } }
    }
    pageInfo { hasNextPage endCursor }
  }
}"""


class _WizCollector(BearerAuth, WindowCollector):
    """Shared sign-in, GraphQL paging and error reading for the two feeds."""

    config_fields: Tuple[ConfigField, ...] = (
        ConfigField("api_url", "API endpoint URL",
                    help="From Tenant info in the Wiz portal, for example "
                         "`https://api.us17.app.wiz.io/graphql`."),
        ConfigField("client_id", "Client ID"),
        ConfigField("client_secret", "Client secret", secret=True,
                    help="Of a service account of type Custom integration with only "
                         "the API scope this source needs."),
        ConfigField("auth_url", "Token URL", required=False, default=DEFAULT_AUTH_URL,
                    help="Change only when Wiz gave you another token URL, for example "
                         "`https://auth.gov.wiz.io/oauth/token`."),
        LOOKBACK,
    )
    # The order of nodes is not documented, so the lower bound moves only when a query
    # has been read to its end.
    ascending = False
    overlap_seconds = 300.0
    page_size = 500
    query = ""
    field = ""          # the field of `data` that holds the connection
    time_filter = ""    # the filter that takes `{"after": <time>}`
    scope = ""          # the API scope the service account needs, for error text

    def configure(self) -> None:
        self.api_url = clean_base_url(self.config["api_url"], "api_url")
        if not self.api_url.lower().startswith("https://"):
            raise ConfigError("api_url must be the https API endpoint URL from Tenant info")
        self.auth_url = clean_base_url(self.config["auth_url"], "auth_url")

    def fetch_token(self) -> Tuple[str, Optional[float]]:
        return self.client_credentials(self.auth_url, self.config["client_id"],
                                       self.config["client_secret"],
                                       {"audience": "wiz-api"})

    def build_request(self, stream: str, since: datetime, until: datetime, page: Any) -> Request:
        variables: Dict[str, Any] = {
            "first": self.page_size,
            "filterBy": {self.time_filter: {"after": to_rfc3339(since)}}}
        if page is not None:
            variables["after"] = str(page)
        body = json.dumps({"query": self.query, "variables": variables}).encode("utf-8")
        return Request("POST", self.api_url, self.bearer({"Content-Type": "application/json"}),
                       body, timeout=self.request_timeout)

    def parse_page(self, stream: str, response: Response) -> Tuple[List[Any], Any]:
        body = json_body(response)
        if not isinstance(body, dict):
            return [], None
        errors = body.get("errors")
        if isinstance(errors, list) and errors:
            first = errors[0] if isinstance(errors[0], dict) else {}
            extensions = first.get("extensions")
            code = str(extensions.get("code") or "") if isinstance(extensions, dict) else ""
            message = self.redact(" ".join(str(first.get("message") or "").split())[:200])
            if code.upper() in _DENIED or "not authorized" in message.lower() \
                    or "access denied" in message.lower():
                raise AuthError(403, "the service account lacks the API scope %s: %s"
                                % (self.scope, message))
            raise CollectorError("%s: the query was refused: %s" % (self.source_type, message))
        data = body.get("data")
        found = data.get(self.field) if isinstance(data, dict) else None
        if not isinstance(found, dict):
            return [], None
        nodes = found.get("nodes")
        info = found.get("pageInfo")
        cursor = info.get("endCursor") if isinstance(info, dict) \
            and info.get("hasNextPage") is True else None
        return (nodes if isinstance(nodes, list) else []), (cursor or None)


class WizAuditCollector(_WizCollector):
    """Polls the Wiz audit log."""

    source_type = "wiz:audit"
    title = "Wiz audit log"
    query = AUDIT_QUERY
    field = "auditLogEntries"
    time_filter = "timestamp"
    scope = "admin:audit"

    def event_id(self, event: Dict[str, Any]) -> Optional[str]:
        ident = event.get("id")
        return ident if isinstance(ident, str) and ident else None

    def event_time(self, event: Dict[str, Any]) -> Optional[datetime]:
        return to_datetime(event.get("timestamp"))


class WizIssuesCollector(_WizCollector):
    """Polls Wiz issues whose status changed, newest state each time."""

    source_type = "wiz:issues"
    title = "Wiz issues"
    query = ISSUES_QUERY
    field = "issuesV2"
    time_filter = "statusChangedAt"
    scope = "read:issues"

    def event_id(self, event: Dict[str, Any]) -> Optional[str]:
        ident = event.get("id")
        if not isinstance(ident, str) or not ident:
            return None
        # A status change is a new event of the same issue.
        return "%s@%s" % (ident, event.get("statusChangedAt") or event.get("createdAt"))

    def event_time(self, event: Dict[str, Any]) -> Optional[datetime]:
        return to_datetime(event.get("statusChangedAt") or event.get("createdAt"))


__all__ = ["AUDIT_QUERY", "ISSUES_QUERY", "WizAuditCollector", "WizIssuesCollector"]
