"""API collectors: poll vendor APIs for logs that are not delivered to object storage.

    from trailgrep.collect import get_collector_class

    collector = get_collector_class("okta:system")({"domain": "...", "api_token": "..."})
    events, cursor = collector.poll(cursor)

See `base.py` for the polling contract and `transport.py` for the injectable HTTP layer.
Every collector here is beta: none has been run against the live vendor API.
"""

from __future__ import annotations

from .base import Collector, ConfigField, WindowCollector
from .errors import (AuthError, CollectorError, ConfigError, HttpError, RateLimited,
                     TransportError, UrlRefused)
from .registry import COLLECTORS, collector_source_types, get_collector_class
from .transport import (CheckedTransport, Request, Response, Transport, checked_transport,
                        urllib_transport)

__all__ = [
    "AuthError", "COLLECTORS", "CheckedTransport", "Collector", "CollectorError",
    "ConfigError", "ConfigField", "HttpError", "RateLimited", "Request", "Response",
    "Transport", "TransportError", "UrlRefused", "WindowCollector", "checked_transport",
    "collector_source_types", "get_collector_class", "urllib_transport",
]
