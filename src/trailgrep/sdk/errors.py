"""The one exception the SDK raises for a refused or failed API call."""

import json
from typing import Any, Dict, Optional

__all__ = ["ApiError"]

_GENERIC = {
    400: "The request was not accepted.",
    401: "Sign in or send an API key.",
    403: "Your role does not allow this.",
    404: "No such resource.",
    409: "The request conflicts with the current state.",
    429: "Too many requests. Wait and try again.",
    500: "Something went wrong on the server.",
    502: "The search engine did not answer.",
    503: "The service is not available.",
}


class ApiError(Exception):
    """An API call that did not succeed.

    status: the HTTP status, or 0 when no response arrived (the server could not be
        reached, the answer was not understood, or it broke off part way).
    code: the error code of the API, for example `invalid_query` or `not_found`.
    message: one sentence that says what went wrong and what to do.
    details: every other field of the error object, for example `position`, `field`
        or `needs`. They are also readable as attributes: `err.position`.
    method, path: the request that failed, when the client knows it (else None).
    """

    def __init__(self, status: int, code: str, message: str,
                 details: Optional[Dict[str, Any]] = None):
        Exception.__init__(self, message)
        self.status = int(status)
        self.code = code
        self.message = message
        self.details = dict(details or {})
        self.method = None  # type: Optional[str]
        self.path = None  # type: Optional[str]

    def __getattr__(self, name: str) -> Any:
        # Only reached when normal lookup fails: the extra fields of the error.
        if name.startswith("__") or name == "details":
            raise AttributeError(name)
        try:
            return self.details[name]
        except KeyError:
            raise AttributeError(name)

    def __str__(self) -> str:
        return self.message

    def __repr__(self) -> str:
        return "ApiError(%d, %r, %r)" % (self.status, self.code, self.message)

    def to_dict(self) -> Dict[str, Any]:
        """The error as the API sent it: `{"error": {"code", "message", ...}}`."""
        error = {"code": self.code, "message": self.message}  # type: Dict[str, Any]
        error.update(self.details)
        return {"error": error}

    @classmethod
    def from_response(cls, status: int, body: bytes) -> "ApiError":
        """Build the error for a response with a status of 400 or more."""
        parsed = None  # type: Any
        if body:
            try:
                parsed = json.loads(body.decode("utf-8"))
            except (ValueError, UnicodeDecodeError):
                parsed = None
        error = parsed.get("error") if isinstance(parsed, dict) else None
        if isinstance(error, dict) and isinstance(error.get("message"), str):
            details = {key: value for key, value in error.items()
                       if key not in ("code", "message")}
            for key, value in parsed.items():
                if key != "error":
                    details.setdefault(key, value)
            return cls(status, str(error.get("code") or "error"), error["message"], details)
        text = ""
        if parsed is None and body:
            text = " ".join(body.decode("utf-8", "replace").split())[:200]
        message = _GENERIC.get(status, "The request failed with status %d." % status)
        if text:
            message = "%s The server said: %s" % (message, text)
        return cls(status, "http_%d" % status, message)
