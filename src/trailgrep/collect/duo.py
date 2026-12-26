"""Cisco Duo Admin API collectors: authentication logs (`duo:auth`) and administrator
activity logs (`duo:admin`).

BETA: written from Duo's public Admin API reference and tested only against a fake
transport. Neither collector has been run against a live Duo account.

API: `GET https://<api host>/admin/v2/logs/authentication` and `.../admin/v2/logs/activity`
with `mintime` and `maxtime` in epoch milliseconds, `sort=ts:asc`, `limit=1000` and
`next_offset` for further pages. Every request is signed: the date, method, host, path
and sorted parameters are joined with newlines and signed with HMAC-SHA1 using the
secret key; the integration key and the hex signature go in HTTP Basic authentication.
Duo answers 429 without a retry-after, so the collector backs off on its own.
"""

from __future__ import annotations

import base64
import email.utils
import hashlib
import hmac
from datetime import datetime
from typing import Any, Dict, List, Optional, Tuple
from urllib.parse import quote

from .base import (LOOKBACK, ConfigField, WindowCollector, clean_host, json_body, millis,
                   to_datetime)
from .errors import CollectorError
from .transport import Request, Response


def canonical_params(params: Dict[str, str]) -> str:
    """Parameters sorted by name and percent-encoded the way Duo signs them."""
    return "&".join(
        "%s=%s" % (quote(name, safe="~"), quote(str(params[name]), safe="~"))
        for name in sorted(params)
    )


def sign(secret_key: str, date: str, method: str, host: str, path: str,
         params: Dict[str, str]) -> str:
    """Hex HMAC-SHA1 signature of one Admin API request."""
    canonical = "\n".join([date, method.upper(), host.lower(), path, canonical_params(params)])
    return hmac.new(secret_key.encode("utf-8"), canonical.encode("utf-8"), hashlib.sha1).hexdigest()


class _DuoLogCollector(WindowCollector):
    """Shared paging and signing for the two v2 log endpoints."""

    config_fields = (
        ConfigField("api_host", "API host name",
                    help="For example `api-XXXXXXXX.duosecurity.com`."),
        ConfigField("integration_key", "Integration key"),
        ConfigField("secret_key", "Secret key", secret=True),
        LOOKBACK,
    )
    # Duo makes records available about two minutes after the event.
    lag_seconds = 120.0
    page_size = 1000
    path = ""
    items_key = ""

    def configure(self) -> None:
        self.host = clean_host(self.config["api_host"], "api_host")

    def build_request(self, stream: str, since: datetime, until: datetime, page: Any) -> Request:
        params = {
            "mintime": str(millis(since)),
            "maxtime": str(millis(until)),
            "limit": str(self.page_size),
            "sort": "ts:asc",
        }
        if page is not None:
            params["next_offset"] = str(page)
        date = email.utils.formatdate(self.clock())
        signature = sign(str(self.config["secret_key"]), date, "GET", self.host, self.path, params)
        basic = base64.b64encode(
            ("%s:%s" % (self.config["integration_key"], signature)).encode("utf-8")).decode("ascii")
        headers = {"Date": date, "Authorization": "Basic %s" % basic, "Accept": "application/json"}
        url = "https://%s%s?%s" % (self.host, self.path, canonical_params(params))
        return Request("GET", url, headers, timeout=self.request_timeout)

    def parse_page(self, stream: str, response: Response) -> Tuple[List[Any], Any]:
        body = json_body(response)
        if not isinstance(body, dict) or body.get("stat") != "OK":
            message = body.get("message") if isinstance(body, dict) else None
            raise CollectorError("Duo answered without stat OK: %s" % (message or "no message"))
        payload = body.get("response")
        payload = payload if isinstance(payload, dict) else {}
        items = payload.get(self.items_key)
        metadata = payload.get("metadata")
        offset = metadata.get("next_offset") if isinstance(metadata, dict) else None
        # The authentication log returns the offset as a `[timestamp, txid]` pair.
        if isinstance(offset, (list, tuple)):
            offset = ",".join(str(part) for part in offset)
        return (items if isinstance(items, list) else []), (offset if offset else None)


class DuoAuthCollector(_DuoLogCollector):
    """Polls Duo authentication logs."""

    source_type = "duo:auth"
    title = "Cisco Duo authentication logs"
    path = "/admin/v2/logs/authentication"
    items_key = "authlogs"

    def event_id(self, event: Dict[str, Any]) -> Optional[str]:
        txid = event.get("txid")
        return txid if isinstance(txid, str) and txid else None

    def event_time(self, event: Dict[str, Any]) -> Optional[datetime]:
        return to_datetime(event.get("isotimestamp")) or to_datetime(event.get("timestamp"))


class DuoAdminCollector(_DuoLogCollector):
    """Polls Duo administrator activity logs."""

    source_type = "duo:admin"
    title = "Cisco Duo administrator activity"
    path = "/admin/v2/logs/activity"
    items_key = "items"

    def event_id(self, event: Dict[str, Any]) -> Optional[str]:
        ident = event.get("activity_id")
        return ident if isinstance(ident, str) and ident else None

    def event_time(self, event: Dict[str, Any]) -> Optional[datetime]:
        return to_datetime(event.get("ts"))
