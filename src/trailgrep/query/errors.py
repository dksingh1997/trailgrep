"""Errors raised by the query package."""

from typing import Optional


class QueryError(ValueError):
    """A query that cannot be parsed or run.

    position is a character offset into the query text when the error has one, so a UI can
    underline it. Errors found after parsing (limits, unknown tables) have position None.
    """

    def __init__(self, message: str, position: Optional[int] = None):
        super().__init__(message)
        self.message = message
        self.position = position

    def __str__(self) -> str:
        if self.position is None:
            return self.message
        return "%s (at character %d)" % (self.message, self.position)

    def to_dict(self) -> dict:
        return {"message": self.message, "position": self.position}
