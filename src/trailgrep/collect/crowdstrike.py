"""CrowdStrike Falcon Event Streams collector (`crowdstrike:events`).

BETA: written from CrowdStrike's public API reference and tested only against a fake
transport. It has not been run against a live Falcon tenant. In particular the handling
of the long-lived stream response in the default transport is untried.

API, in three steps:
1. `POST <base>/oauth2/token` with the client ID and secret gives a bearer token.
2. `GET <base>/sensors/entities/datafeed/v2?appId=<id>&format=json` lists the stream
   partitions, each with a `dataFeedURL` and a short-lived session token.
3. `GET <dataFeedURL>&offset=<n>` with `Authorization: Token <session token>` is an
   endless response of one JSON event per line. Every event has `metadata.offset`.

An endless response does not fit a poll, so each poll reads every partition for a few
seconds and stops. The cursor is the last offset read on each partition. The next poll
asks for the stream from that same offset and drops events at or below it, which is
safe whether the vendor treats the offset as inclusive or exclusive.
"""

from __future__ import annotations

import json
import re
from typing import Any, Dict, List, Optional, Tuple
from urllib.parse import urlencode, urlsplit

from .base import Collector, ConfigField, Cursor, Event, clean_base_url, json_body
from .errors import AuthError, CollectorError, ConfigError
from .transport import Request

_APP_ID = re.compile(r"^[A-Za-z0-9_-]{1,32}$")


def _site(url: str) -> str:
    """The last two labels of a URL's host, for example `crowdstrike.com`."""
    return ".".join((urlsplit(url).hostname or "").lower().split(".")[-2:])


class CrowdStrikeEventStreamsCollector(Collector):
    """Reads each Event Streams partition for a short time on every poll."""

    source_type = "crowdstrike:events"
    title = "CrowdStrike Falcon Event Streams"
    config_fields = (
        ConfigField("base_url", "API base URL", required=False,
                    default="https://api.crowdstrike.com",
                    help="Depends on your Falcon cloud, for example "
                         "`https://api.us-2.crowdstrike.com` or "
                         "`https://api.eu-1.crowdstrike.com`."),
        ConfigField("client_id", "API client ID"),
        ConfigField("client_secret", "API client secret", secret=True,
                    help="The client needs the Event streams: Read scope."),
        ConfigField("app_id", "Application ID", required=False, default="trailgrep",
                    help="Names this reader of the stream. Use a different one for each "
                         "tool that reads the same stream."),
        ConfigField("stream_seconds", "Seconds to read per poll", required=False, default=20),
    )
    rate_limit_reset_headers = ("x-ratelimit-retryafter",)

    def configure(self) -> None:
        self.base_url = clean_base_url(self.config["base_url"], "base_url")
        self.app_id = str(self.config["app_id"])
        if not _APP_ID.match(self.app_id):
            raise ConfigError("app_id must be 1 to 32 letters, digits, `-` or `_`")
        try:
            self.stream_seconds = float(self.config["stream_seconds"])
        except (TypeError, ValueError):
            raise ConfigError("stream_seconds must be a number")
        if not 1 <= self.stream_seconds <= 300:
            raise ConfigError("stream_seconds must be between 1 and 300")
        self._token: Optional[str] = None
        self._token_expires = 0.0

    # -- authentication and discovery ---------------------------------------------------

    def _access_token(self) -> str:
        """A bearer token, cached in memory until shortly before it expires."""
        if self._token and self.clock() < self._token_expires - 60:
            return self._token
        body = urlencode({"client_id": self.config["client_id"],
                          "client_secret": self.config["client_secret"]}).encode("utf-8")
        headers = {"Content-Type": "application/x-www-form-urlencoded",
                   "Accept": "application/json"}
        answer = json_body(self.send(Request("POST", self.base_url + "/oauth2/token", headers,
                                             body, timeout=self.request_timeout)))
        token = answer.get("access_token") if isinstance(answer, dict) else None
        if not isinstance(token, str) or not token:
            raise AuthError(401, "the OAuth response holds no access token")
        try:
            lifetime = float(answer.get("expires_in") or 1800)
        except (TypeError, ValueError):
            lifetime = 1800.0
        self._token = token
        self._token_expires = self.clock() + lifetime
        return token

    def _list_streams(self) -> List[Dict[str, Any]]:
        query = urlencode({"appId": self.app_id, "format": "json"})
        headers = {"Authorization": "Bearer %s" % self._access_token(),
                   "Accept": "application/json"}
        answer = json_body(self.send(Request(
            "GET", "%s/sensors/entities/datafeed/v2?%s" % (self.base_url, query), headers,
            timeout=self.request_timeout)))
        resources = answer.get("resources") if isinstance(answer, dict) else None
        return [item for item in resources if isinstance(item, dict)] if isinstance(
            resources, list) else []

    def _discover(self) -> List[Dict[str, Any]]:
        cached = self._token is not None
        try:
            return self._list_streams()
        except AuthError:
            if not cached:
                raise
            self._token = None  # the cached token was revoked or expired early: get a new one
            return self._list_streams()

    # -- polling ------------------------------------------------------------------------

    def poll(self, cursor: Optional[Cursor] = None) -> Tuple[List[Event], Cursor]:
        """Read every partition once. See `base.py` for the contract."""
        self.errors = []
        offsets: Dict[str, int] = {}
        if isinstance(cursor, dict) and isinstance(cursor.get("partitions"), dict):
            offsets = {str(key): value for key, value in cursor["partitions"].items()
                       if isinstance(value, int) and not isinstance(value, bool)}
        events: List[Event] = []
        for index, resource in enumerate(self._discover()):
            partition = _partition(resource, index)
            try:
                found, last = self._read_partition(resource, offsets.get(partition))
            except CollectorError as err:
                self.errors.append(err)
                continue
            events.extend(found)
            if last is not None:
                offsets[partition] = last
        if self.errors and not events:
            raise self.errors[0]
        return events, {"version": 1, "partitions": offsets}

    def _read_partition(self, resource: Dict[str, Any],
                        last: Optional[int]) -> Tuple[List[Event], Optional[int]]:
        url = resource.get("dataFeedURL")
        session = resource.get("sessionToken")
        token = session.get("token") if isinstance(session, dict) else None
        if not isinstance(url, str) or not isinstance(token, str) or not token:
            raise CollectorError(
                "crowdstrike:events: stream discovery gave no feed URL or session token")
        # The feed lives on another host of the same vendor domain. Check before sending
        # the session token there.
        if _site(url) != _site(self.base_url):
            raise CollectorError("crowdstrike:events: refusing a feed URL on another domain")
        if last is not None:
            url += ("&" if "?" in url else "?") + "offset=%d" % last
        headers = {"Authorization": "Token %s" % token, "Accept": "application/json"}
        response = self.send(Request("GET", url, headers, timeout=max(1.0, self.stream_seconds),
                                     stream_seconds=self.stream_seconds))
        events: List[Event] = []
        for line in response.body.split(b"\n"):
            line = line.strip()
            if not line:
                continue  # keep-alive blank lines
            try:
                event = json.loads(line.decode("utf-8"))
            except ValueError:
                break  # a line cut off when the read window closed; it is read again next poll
            if not isinstance(event, dict):
                continue
            metadata = event.get("metadata")
            offset = metadata.get("offset") if isinstance(metadata, dict) else None
            if isinstance(offset, int) and not isinstance(offset, bool):
                if last is not None and offset <= last:
                    continue
                last = offset
            events.append(event)
        return events, last


def _partition(resource: Dict[str, Any], index: int) -> str:
    """The partition number at the end of the feed URL's path, else the list position."""
    url = resource.get("dataFeedURL")
    tail = urlsplit(url).path.rstrip("/").rsplit("/", 1)[-1] if isinstance(url, str) else ""
    return tail if tail.isdigit() else str(index)
