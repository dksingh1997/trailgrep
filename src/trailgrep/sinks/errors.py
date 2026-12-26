"""Errors raised by the sinks package.

No message built here may contain a secret value. Validation errors name the field that
is wrong, never its content.
"""

from typing import Optional


class SinkError(Exception):
    """Base class for every error in `trailgrep.sinks`."""

    code = "sink_error"

    def to_dict(self) -> dict:
        return {"code": self.code, "message": str(self)}


class SinkConfigError(SinkError, ValueError):
    """A sink's configuration is wrong. `field` names the offending setting."""

    code = "invalid_sink_config"

    def __init__(self, message: str, field: Optional[str] = None):
        super().__init__(message)
        self.field = field

    def to_dict(self) -> dict:
        out = {"code": self.code, "message": str(self)}
        if self.field:
            out["field"] = self.field
        return out


class UnknownSinkType(SinkConfigError):
    """No sink type is registered under that name."""

    code = "unknown_sink_type"


class UrlNotAllowed(SinkConfigError):
    """An outbound address was refused (wrong scheme, or a private or local address)."""

    code = "url_not_allowed"


class TemplateError(SinkError, ValueError):
    """An alert template cannot be parsed or rendered.

    line and column are 1-based positions in the template text when known, so a UI can
    point at the mistake.
    """

    code = "invalid_template"

    def __init__(self, message: str, line: Optional[int] = None, column: Optional[int] = None):
        super().__init__(message)
        self.message = message
        self.line = line
        self.column = column

    def __str__(self) -> str:
        if self.line is None:
            return self.message
        return "%s (line %d, column %d)" % (self.message, self.line, self.column or 1)

    def to_dict(self) -> dict:
        return {"code": self.code, "message": self.message, "line": self.line,
                "column": self.column}


class TransportError(SinkError):
    """The request could not be sent or no response arrived. Always safe to retry."""

    code = "transport_error"


class PermanentTransportError(TransportError):
    """The request cannot be sent and trying again will not help (for example the
    server does not offer encryption, or no object store is configured)."""

    code = "transport_refused"
