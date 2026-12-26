"""Errors raised by the metadata store.

Every error carries a short machine-readable `code` and an HTTP `status`, so the API
server can turn it into the error body from the API spec without a lookup table.
"""

from typing import Any, Dict, Optional


class StoreError(Exception):
    """Base class. `code` and `status` are overridden by subclasses."""

    code = "store_error"
    status = 500

    def __init__(self, message: str, **details: Any):
        super().__init__(message)
        self.message = message
        self.details = details

    def to_dict(self) -> Dict[str, Any]:
        """The API error body: {"error": {"code": ..., "message": ...}}."""
        error = {"code": self.code, "message": self.message}  # type: Dict[str, Any]
        for name, value in self.details.items():
            if value is not None:
                error[name] = value
        return {"error": error}


class BusyError(StoreError):
    """Another writer held the database for longer than this one was willing to wait.

    The change was not made and nothing was written, so the same request can be sent
    again as it is.
    """

    code = "busy"
    status = 503
    #: Seconds a caller is told to wait before it tries again (the Retry-After header).
    retry_after = 2


class UnknownKindError(StoreError):
    """The resource kind is not registered."""

    code = "unknown_kind"
    status = 400


class ValidationError(StoreError):
    """A body failed its kind's validation hook. `field` names the offending path."""

    code = "invalid_resource"
    status = 400

    def __init__(self, message: str, field: Optional[str] = None, **details: Any):
        super().__init__(message, field=field, **details)
        self.field = field


class NotFoundError(StoreError):
    """No record with that kind and id (or unique key)."""

    code = "not_found"
    status = 404


class VersionConflictError(StoreError):
    """An update or delete named a version that is no longer current.

    Read the record again, reapply the change and retry with the new version.
    """

    code = "version_conflict"
    status = 409

    def __init__(self, message: str, expected: Optional[int] = None,
                 actual: Optional[int] = None):
        super().__init__(message, expected=expected, actual=actual)
        self.expected = expected
        self.actual = actual


class DuplicateError(StoreError):
    """A unique constraint (id or unique name) is already taken."""

    code = "duplicate"
    status = 409


class SecretError(StoreError):
    """A secret could not be encrypted, decrypted or resolved.

    The message never contains the secret value.
    """

    code = "secret_error"
    status = 400


class SecretKeyMissingError(SecretError):
    """An inline secret was given but TRAILGREP_SECRET_KEY is not set."""

    code = "secret_key_missing"
    status = 500


class MigrationError(StoreError):
    """The database schema could not be brought to the version this code needs."""

    code = "migration_error"
    status = 500
