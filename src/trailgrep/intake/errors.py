"""Errors the intake feature shows to a caller.

`IntakeError` is for the management API (listeners, the endpoint catalogue): the API
layer turns any exception with `status` and `to_dict()` into the usual error body.

`DoorRejected` is for the push doors (OTLP, the Elasticsearch-compatible endpoint, the
syslog listeners). Each door answers in the words of its own protocol, so this error
only carries what happened; the door shapes the reply. Neither ever holds a token.
"""

from __future__ import annotations

from typing import Any, Dict, Optional


class IntakeError(Exception):
    """An error the caller should see: `{"error": {"code", "message", ...}}`."""

    def __init__(self, message: str, code: str = "invalid_request", status: int = 400,
                 **details: Any):
        Exception.__init__(self, message)
        self.message = message
        self.code = code
        self.status = int(status)
        self.details = details

    def to_dict(self) -> Dict[str, Any]:
        error: Dict[str, Any] = {"code": self.code, "message": self.message}
        for name, value in self.details.items():
            if value is not None:
                error[name] = value
        return {"error": error}


def bad(message: str, field: Optional[str] = None, **details: Any) -> IntakeError:
    """A 400 for a request that cannot be used as sent."""
    return IntakeError(message, "invalid_request", 400, field=field, **details)


def not_found(message: str) -> IntakeError:
    return IntakeError(message, "not_found", 404)


def conflict(message: str, code: str = "conflict", **details: Any) -> IntakeError:
    return IntakeError(message, code, 409, **details)


class DoorRejected(Exception):
    """A push request, or a batch of syslog lines, that was not accepted.

    `status` is the HTTP status, `code` a short word for programs, `message` a sentence
    that says what to fix. `retry_after` is set when sending the same thing again later
    is the right answer (429 and 503).
    """

    def __init__(self, status: int, code: str, message: str,
                 retry_after: Optional[int] = None):
        Exception.__init__(self, message)
        self.status = int(status)
        self.code = code
        self.message = message
        self.retry_after = retry_after

    def to_dict(self) -> Dict[str, Any]:
        return {"error": {"code": self.code, "message": self.message}}


__all__ = ["DoorRejected", "IntakeError", "bad", "conflict", "not_found"]
