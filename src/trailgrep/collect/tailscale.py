"""Tailscale collectors: configuration audit logs (`tailscale:audit`) and network flow
logs (`tailscale:network`).

Documentation:
https://tailscale.com/api (Logging: "List configuration audit logs", "List network flow logs")
https://tailscale.com/docs/features/logging/audit-logging
https://tailscale.com/docs/features/logging/network-flow-logs
https://tailscale.com/docs/features/oauth-clients

BETA: written from Tailscale's public API reference and tested only against a fake
transport. Neither collector has been run against a live tailnet.

API: `GET https://api.tailscale.com/api/v2/tailnet/<tailnet>/logging/configuration` and
`.../logging/network`, each with `start` and `end` (RFC 3339, both inclusive). The answer
is `{"logs": [...]}`, oldest first, with everything in the time range at once: the API
has no pagination. To keep answers small the collectors ask for at most one day
(configuration) or 15 minutes (network) per request.

Authentication is a bearer token: either an API access token, or a token fetched from
`POST https://api.tailscale.com/api/v2/oauth/token` with the ID and secret of an OAuth
client. Those tokens last one hour and are renewed before they expire.

Neither kind of record has an id, so a digest of the record stands in. Tailscale says
that a later query for the same time range can return entries that were not there
before, so each poll re-reads a few minutes and drops what it already delivered.
"""

from __future__ import annotations

import re
from datetime import datetime
from typing import Any, Dict, List, Optional, Tuple
from urllib.parse import quote, urlencode

from trailgrep.core.timeutil import to_rfc3339

from .base import (LOOKBACK, ConfigField, ContentIds, WindowCollector, clean_base_url, json_body,
                   to_datetime)
from .errors import ConfigError
from .oauth import BearerAuth
from .transport import Request, Response

_TAILNET = re.compile(r"^[A-Za-z0-9][A-Za-z0-9._@-]*$|^-$")


class _TailscaleLogCollector(BearerAuth, WindowCollector):
    """Shared sign-in and the one-request-per-window read of a tailnet log."""

    ascending = True
    log_type = ""
    scope = ""
    time_fields: Tuple[str, ...] = ()

    @classmethod
    def _fields(cls) -> Tuple[ConfigField, ...]:
        return (
            ConfigField("client_id", "OAuth client ID", required=False,
                        help="Of an OAuth client with only the scope `%s`." % cls.scope),
            ConfigField("client_secret", "OAuth client secret", secret=True, required=False),
            ConfigField("api_key", "API access token", secret=True, required=False,
                        help="Instead of an OAuth client. It carries all permissions of "
                             "the user who created it and expires after at most 90 days."),
            ConfigField("tailnet", "Tailnet ID", required=False, default="-",
                        help="`-` means the tailnet that the credentials belong to."),
            ConfigField("base_url", "API URL", required=False,
                        default="https://api.tailscale.com"),
            LOOKBACK,
        )

    def configure(self) -> None:
        self.base_url = clean_base_url(self.config["base_url"], "base_url")
        tailnet = str(self.config["tailnet"])
        if not _TAILNET.match(tailnet):
            raise ConfigError("tailnet must be a tailnet ID such as example.com, or `-`")
        self.path = "/api/v2/tailnet/%s/logging/%s" % (quote(tailnet, safe=""), self.log_type)
        has_client = bool(self.config["client_id"]) and bool(self.config["client_secret"])
        if bool(self.config["client_id"]) != bool(self.config["client_secret"]):
            raise ConfigError("%s: client_id and client_secret go together" % self.source_type)
        if has_client == bool(self.config["api_key"]):
            raise ConfigError("%s: give either an OAuth client (client_id and client_secret) "
                              "or an api_key" % self.source_type)
        self.ids = ContentIds()

    def fetch_token(self) -> Tuple[str, Optional[float]]:
        if self.config["api_key"]:
            return str(self.config["api_key"]), None
        return self.client_credentials(
            self.base_url + "/api/v2/oauth/token", self.config["client_id"],
            self.config["client_secret"], {"scope": self.scope})

    def build_request(self, stream: str, since: datetime, until: datetime, page: Any) -> Request:
        self.ids.reset()
        query = urlencode({"start": to_rfc3339(since), "end": to_rfc3339(until)})
        return Request("GET", "%s%s?%s" % (self.base_url, self.path, query), self.bearer(),
                       timeout=self.request_timeout)

    def parse_page(self, stream: str, response: Response) -> Tuple[List[Any], Any]:
        body = json_body(response)
        logs = body.get("logs") if isinstance(body, dict) else None
        return (logs if isinstance(logs, list) else []), None

    def event_id(self, event: Dict[str, Any]) -> Optional[str]:
        return self.ids.of(event)

    def event_time(self, event: Dict[str, Any]) -> Optional[datetime]:
        for name in self.time_fields:
            when = to_datetime(event.get(name))
            if when is not None:
                return when
        return None


class TailscaleAuditCollector(_TailscaleLogCollector):
    """Polls the configuration audit log of a tailnet."""

    source_type = "tailscale:audit"
    title = "Tailscale configuration audit logs"
    log_type = "configuration"
    scope = "logs:configuration:read"
    time_fields = ("eventTime",)
    overlap_seconds = 300.0
    max_window_seconds = 86400.0
    max_age_seconds = 90 * 86400.0   # how long Tailscale keeps these logs


class TailscaleNetworkCollector(_TailscaleLogCollector):
    """Polls the network flow logs of a tailnet, 15 minutes per request."""

    source_type = "tailscale:network"
    title = "Tailscale network flow logs"
    log_type = "network"
    scope = "logs:network:read"
    time_fields = ("logged", "end", "start")
    overlap_seconds = 300.0
    max_window_seconds = 900.0
    max_age_seconds = 30 * 86400.0   # how long Tailscale keeps these logs
    max_pages = 40                   # a backlog is worked off over several polls
    max_seen = 50000


TailscaleAuditCollector.config_fields = TailscaleAuditCollector._fields()
TailscaleNetworkCollector.config_fields = TailscaleNetworkCollector._fields()
