"""The REST API: request and response values, routes, dispatch and the service registry.

    from trailgrep.api import ApiError, Request, Response, Router, dispatch

See docs/spec/server.md.
"""

from .http import MAX_BODY_BYTES, ApiError, Request, Response
from .router import Route, Router, dispatch, error_response, to_response

__all__ = ["ApiError", "Request", "Response", "Route", "Router", "dispatch",
           "error_response", "to_response", "MAX_BODY_BYTES"]
