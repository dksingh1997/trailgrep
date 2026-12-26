"""The AWS JSON protocol, shared by the SQS and Kinesis clients.

One POST per call: the operation is named in the `X-Amz-Target` header and the arguments
and the reply are JSON. Errors carry their code in a `__type` field.
"""

from __future__ import annotations

import json
import logging
import random
import time
from datetime import datetime, timezone
from typing import Any, Callable, Dict, Mapping, Optional

from .credentials import as_source, aws_host, default_credentials, resolve_region
from .http import Request, Transport, TransportError, urllib_transport
from .sigv4 import sha256_hex, sign_headers

log = logging.getLogger("trailgrep.aws")

THROTTLE_CODES = frozenset([
    "ThrottlingException", "Throttling", "RequestThrottled", "ThrottledException",
    "ProvisionedThroughputExceededException", "LimitExceededException",
    "KMSThrottlingException", "TooManyRequestsException"])
RETRY_CODES = THROTTLE_CODES | frozenset(["InternalFailure", "InternalError",
                                          "ServiceUnavailable", "RequestTimeout"])
EXPIRED_CODES = frozenset(["ExpiredToken", "ExpiredTokenException", "RequestExpired"])
RETRY_STATUSES = frozenset([429, 500, 502, 503, 504])


class AwsApiError(Exception):
    """An AWS service answered with an error. `code` is the short error name."""

    def __init__(self, code: str, message: str, status: int):
        Exception.__init__(self, "%s (HTTP %d): %s" % (code, status, message))
        self.code = code
        self.message = message
        self.status = status

    @property
    def throttled(self) -> bool:
        """True when the service asked the caller to slow down."""
        return self.code in THROTTLE_CODES


def parse_error(status: int, body: bytes, header_type: Optional[str] = None) -> AwsApiError:
    """Build an AwsApiError from an error reply of the JSON protocol."""
    code, message = header_type or "HTTP %d" % (status,), ""
    try:
        data = json.loads(body.decode("utf-8"))
    except (ValueError, UnicodeError):
        data = None
    if isinstance(data, dict):
        code = str(data.get("__type") or data.get("code") or code)
        message = str(data.get("message") or data.get("Message") or "")
    # `com.amazonaws.sqs#QueueDoesNotExist` and `Name:http://...` both reduce to the name.
    code = code.split("#")[-1].split(":")[0]
    return AwsApiError(code, message or "HTTP %d" % (status,), status)


class JsonClient(object):
    """Signs and sends JSON-protocol calls to one service in one region.

    service: the signing name (`sqs`, `kinesis`). target: the `X-Amz-Target` prefix.
    endpoint: overrides the regional endpoint, for emulators.
    """

    def __init__(self, service: str, target: str, json_version: str,
                 region: Optional[str] = None, credentials: Any = None,
                 endpoint: Optional[str] = None, transport: Optional[Transport] = None,
                 max_attempts: int = 4, timeout: float = 30.0,
                 environ: Optional[Mapping[str, str]] = None,
                 sleep: Callable[[float], None] = time.sleep,
                 clock: Callable[[], float] = time.time,
                 rand: Callable[[], float] = random.random):
        self.service = service
        self.region = region or resolve_region(None, environ) or "us-east-1"
        self.endpoint = (endpoint or "https://%s" % aws_host(service, self.region)).rstrip("/")
        self.max_attempts = max(1, max_attempts)
        self.timeout = timeout
        self._target = target
        self._content_type = "application/x-amz-json-%s" % (json_version,)
        self._credentials = (as_source(credentials) if credentials is not None
                             else default_credentials(region=self.region, environ=environ))
        self._transport = transport or urllib_transport
        self._sleep = sleep
        self._clock = clock
        self._rand = rand

    def __repr__(self) -> str:
        return "JsonClient(%r, region=%r)" % (self.service, self.region)

    def call(self, action: str, payload: Dict[str, Any], timeout: Optional[float] = None,
             retry: bool = True) -> Dict[str, Any]:
        """Run one operation and return its reply.

        retry: when False, a throttling or server error is raised at once, for callers
            that schedule their own retries.
        Raises AwsApiError for an error reply and TransportError when none arrives.
        """
        body = json.dumps(payload, separators=(",", ":")).encode("utf-8")
        url = self.endpoint + "/"
        attempt = 0
        while True:
            headers = {"Content-Type": self._content_type,
                       "X-Amz-Target": "%s.%s" % (self._target, action)}
            now = datetime.fromtimestamp(self._clock(), timezone.utc)
            signed = sign_headers("POST", url, headers, self._credentials.get(), self.region,
                                  self.service, sha256_hex(body), now)
            try:
                response = self._transport(Request("POST", url, signed, body,
                                                   timeout or self.timeout))
                reply = response.read()
            except TransportError as err:
                failure: Exception = err
            else:
                if response.status == 200:
                    try:
                        data = json.loads(reply.decode("utf-8")) if reply.strip() else {}
                    except (ValueError, UnicodeError):
                        raise AwsApiError("InvalidReply", "%s returned a reply that is not "
                                          "JSON" % (action,), 200)
                    return data if isinstance(data, dict) else {}
                failure = parse_error(response.status, reply,
                                      response.header("x-amzn-errortype"))
                if failure.code in EXPIRED_CODES and hasattr(self._credentials, "invalidate"):
                    self._credentials.invalidate()
                elif not (response.status in RETRY_STATUSES or failure.code in RETRY_CODES):
                    raise failure
            attempt += 1
            if not retry or attempt >= self.max_attempts:
                raise failure
            delay = min(20.0, 0.5 * (2 ** (attempt - 1))) * (0.5 + self._rand() / 2)
            log.info("%s %s failed (%s), retry %d in %.1fs", self.service, action,
                     getattr(failure, "code", type(failure).__name__), attempt, delay)
            self._sleep(delay)


__all__ = ["AwsApiError", "JsonClient", "THROTTLE_CODES", "parse_error"]
