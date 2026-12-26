"""Errors raised by collectors. Messages never contain secrets or query strings."""

from __future__ import annotations

from typing import Optional


class CollectorError(Exception):
    """Base class for everything a collector raises."""


class ConfigError(CollectorError):
    """The collector's configuration is missing a field or has a bad value."""


class UrlRefused(ConfigError):
    """The URL may not be reached: plain http, a private or local address, or a cloud
    metadata address. Never retried. See `trailgrep.collect.safeurl`."""


class TransportError(CollectorError):
    """The request never produced an HTTP response: DNS, connection or timeout failure."""


class HttpError(CollectorError):
    """The vendor answered with an error status."""

    def __init__(self, status: int, message: str):
        CollectorError.__init__(self, "HTTP %d: %s" % (status, message))
        self.status = status


class AuthError(HttpError):
    """The vendor rejected the credentials (401 or 403)."""


class RateLimited(HttpError):
    """The vendor is rate limiting and the wait is too long to sit out inside one poll.

    retry_after: seconds to wait before polling again, when the vendor said.
    """

    def __init__(self, status: int, message: str, retry_after: Optional[float] = None):
        HttpError.__init__(self, status, message)
        self.retry_after = retry_after
