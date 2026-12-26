"""The error the query features raise for something the caller got wrong.

It carries `status` and `to_dict()`, which is all `trailgrep.api.router.error_response` needs
to send it, so this package never imports the HTTP layer.
"""

from typing import Any, Dict


class QueryApiError(Exception):
    def __init__(self, status: int, code: str, message: str, **details: Any):
        Exception.__init__(self, message)
        self.status = int(status)
        self.code = code
        self.message = message
        self.details = details

    def to_dict(self) -> Dict[str, Any]:
        error = {"code": self.code, "message": self.message}  # type: Dict[str, Any]
        for name, value in self.details.items():
            if value is not None:
                error[name] = value
        return {"error": error}


def bad_request(message: str, field: Any = None, code: str = "invalid_request") -> QueryApiError:
    return QueryApiError(400, code, message, field=field)


def forbidden(message: str, **details: Any) -> QueryApiError:
    return QueryApiError(403, "forbidden", message, **details)


def not_found(what: str) -> QueryApiError:
    return QueryApiError(404, "not_found", "No such %s." % what)


def conflict(message: str, code: str = "conflict", **details: Any) -> QueryApiError:
    return QueryApiError(409, code, message, **details)
