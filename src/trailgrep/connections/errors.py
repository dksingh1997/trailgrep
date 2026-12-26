"""Errors the connections feature shows to a caller.

Every message is a plain sentence that says what went wrong and what to do next. The
API layer turns any exception with `status` and `to_dict()` into the error body of the
API spec, so nothing here knows about HTTP beyond the status number.
"""

from __future__ import annotations

from typing import Any, Dict, Optional


class ConnectionsError(Exception):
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


def bad(message: str, field: Optional[str] = None, **details: Any) -> ConnectionsError:
    """A 400 for a request that cannot be used as sent."""
    return ConnectionsError(message, "invalid_request", 400, field=field, **details)


def not_found(what: str, ident: Any, hint: str) -> ConnectionsError:
    """A 404 that says where to look for the ids that do exist."""
    return ConnectionsError("There is no %s with the id %s. %s" % (what, ident, hint),
                            "not_found", 404)


def conflict(message: str, code: str = "conflict", **details: Any) -> ConnectionsError:
    return ConnectionsError(message, code, 409, **details)


def failed_checks(message: str, checks: Any, code: str = "checks_failed") -> ConnectionsError:
    """A 422 that carries the checks, so the page can show which one failed and its fix."""
    return ConnectionsError(message, code, 422, checks=checks)


__all__ = ["ConnectionsError", "bad", "conflict", "failed_checks", "not_found"]
