"""The error the lookups service raises. The API router turns it into the error body of the
API spec because it carries `status` and `to_dict()`."""

from typing import Any, Dict


class LookupsError(Exception):
    """A lookup table request that cannot be carried out. `message` is a plain sentence
    that says what is wrong and what to do."""

    def __init__(self, status: int, code: str, message: str, **details: Any) -> None:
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

    @classmethod
    def invalid(cls, message: str, **details: Any) -> "LookupsError":
        return cls(400, "invalid_lookup_table", message, **details)

    @classmethod
    def missing(cls, name: Any) -> "LookupsError":
        return cls(404, "not_found", "There is no lookup table named %s." % (name,))
