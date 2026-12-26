"""Google Workspace Reports API collector (`google:workspace`).

BETA: written from Google's public Admin SDK reference and tested only against a fake
transport. It has not been run against a live Workspace domain.

API: `GET https://admin.googleapis.com/admin/reports/v1/activity/users/all/applications/<app>`
with `startTime`, `endTime`, `maxResults` and `pageToken`, newest first.

Access tokens for the scope `https://www.googleapis.com/auth/admin.reports.audit.readonly`
come from one of two places:

- `service_account_json` and `admin_email` in the config: the collector signs the
  service account's request itself (`google_auth.ServiceAccountTokens`) and acts as that
  administrator through domain-wide delegation. This is what the setup flow uses.
- a `token_provider` passed by the caller: a callable that returns a ready access token.
"""

from __future__ import annotations

from datetime import datetime
from typing import Any, Dict, List, Optional, Tuple
from urllib.parse import quote, urlencode

from trailgrep.core.timeutil import to_rfc3339

from .base import LOOKBACK, ConfigField, WindowCollector, json_body, to_datetime
from .errors import AuthError, CollectorError, ConfigError
from .google_auth import ServiceAccountTokens
from .transport import Request, Response

BASE_URL = "https://admin.googleapis.com/admin/reports/v1"
DEFAULT_APPLICATIONS = "login,admin,token,drive,user_accounts,groups,saml"
SCOPE = "https://www.googleapis.com/auth/admin.reports.audit.readonly"

SERVICE_ACCOUNT_FIELD = ConfigField(
    "service_account_json", "Service account key (JSON)", secret=True, required=False,
    help="The whole JSON key file of a Google Cloud service account whose client ID is "
         "authorised for domain-wide delegation with this source's scope.")
ADMIN_FIELD = ConfigField(
    "admin_email", "Administrator to act as", required=False,
    help="The email address of a Workspace administrator, for example "
         "`security-reader@example.com`. The service account reads the logs as this user.")


def service_account_provider(collector: Any, scope: str) -> Any:
    """The token provider of a Google collector that was given a key in its config, or
    a ConfigError that names what is missing the way `validate_config` does."""
    key = collector.config.get("service_account_json")
    admin = collector.config.get("admin_email")
    missing = [name for name, value in (("service_account_json", key),
                                        ("admin_email", admin)) if not value]
    if missing:
        raise ConfigError("%s: missing config field(s): %s"
                          % (collector.source_type, ", ".join(missing)))
    if "@" not in str(admin) or " " in str(admin).strip():
        raise ConfigError("admin_email must be the email address of a Workspace "
                          "administrator, for example security-reader@example.com")
    return ServiceAccountTokens(key, [scope], subject=str(admin), send=collector.send,
                                clock=collector.clock, timeout=collector.request_timeout)


class GoogleWorkspaceCollector(WindowCollector):
    """Polls one Reports API feed per configured application."""

    source_type = "google:workspace"
    title = "Google Workspace activity"
    config_fields = (
        SERVICE_ACCOUNT_FIELD,
        ADMIN_FIELD,
        ConfigField("applications", "Applications", required=False,
                    default=DEFAULT_APPLICATIONS,
                    help="Comma-separated Reports API application names, for example "
                         "`login,admin,token,drive`."),
        LOOKBACK,
    )
    ascending = False
    # Google publishes some activities minutes late; re-read a wider window than usual.
    overlap_seconds = 600.0
    page_size = 1000

    def configure(self) -> None:
        if self.token_provider is None:
            self.token_provider = service_account_provider(self, SCOPE)
        applications = self.config["applications"]
        if isinstance(applications, str):
            applications = applications.split(",")
        self.applications = [str(name).strip() for name in applications if str(name).strip()]
        if not self.applications:
            raise ConfigError("applications must name at least one Reports API application")

    def streams(self) -> List[str]:
        return list(self.applications)

    def _token(self) -> str:
        try:
            token = self.token_provider()
        except CollectorError:
            raise
        except Exception as err:  # noqa: BLE001 - the provider is caller-supplied code
            raise AuthError(401, "token provider failed: %s" % type(err).__name__)
        if not isinstance(token, str) or not token:
            raise AuthError(401, "token provider returned no access token")
        return token

    def secret_values(self) -> List[str]:
        values = WindowCollector.secret_values(self)
        hidden = getattr(self.token_provider, "secret_values", None)
        if callable(hidden):
            values.extend(hidden())
        return values

    def is_rate_limited(self, response: Response) -> bool:
        # Quota errors arrive as 403 with a reason such as `rateLimitExceeded`.
        if response.status == 429:
            return True
        return response.status == 403 and b"ateLimitExceeded" in response.body

    def build_request(self, stream: str, since: datetime, until: datetime, page: Any) -> Request:
        query = {"startTime": to_rfc3339(since), "endTime": to_rfc3339(until),
                 "maxResults": str(self.page_size)}
        if page is not None:
            query["pageToken"] = str(page)
        url = "%s/activity/users/all/applications/%s?%s" % (
            BASE_URL, quote(stream, safe=""), urlencode(query))
        headers = {"Authorization": "Bearer %s" % self._token(), "Accept": "application/json"}
        return Request("GET", url, headers, timeout=self.request_timeout)

    def parse_page(self, stream: str, response: Response) -> Tuple[List[Any], Any]:
        body = json_body(response)
        if not isinstance(body, dict):
            return [], None
        items = body.get("items")
        token = body.get("nextPageToken")
        return (items if isinstance(items, list) else []), (token if token else None)

    def event_id(self, event: Dict[str, Any]) -> Optional[str]:
        ident = event.get("id")
        if not isinstance(ident, dict) or ident.get("uniqueQualifier") is None:
            return None
        return "%s/%s/%s" % (ident.get("applicationName"), ident.get("time"),
                             ident.get("uniqueQualifier"))

    def event_time(self, event: Dict[str, Any]) -> Optional[datetime]:
        ident = event.get("id")
        return to_datetime(ident.get("time")) if isinstance(ident, dict) else None
