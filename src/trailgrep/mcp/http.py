"""Streamable HTTP: the MCP endpoint of the API server.

    response = handle_http(app, server, request)        # a trailgrep.api.Response

One JSON-RPC message per POST, answered with one JSON object. There is no session and
no stream to resume, as the 2026-07-28 revision defines the transport. The caller is
authenticated by the API server before this runs (an API key, permission `agents:use`).

What is checked here, in order:

1. `Origin`, when present, must be this server or an allowed origin (DNS rebinding).
2. Only POST. GET and DELETE answer 405; earlier revisions used them for streams and
   sessions, which do not exist here.
3. The body is one JSON-RPC request or notification. A notification is answered 202.
4. For a request with per-request `_meta`, the headers `MCP-Protocol-Version`,
   `Mcp-Method` and (for tools/call, resources/read, prompts/get) `Mcp-Name` must be
   present and equal the body. A mismatch is 400 with error -32020.
5. A handshake client (`initialize`, then requests without `_meta`) is served too. Its
   `MCP-Protocol-Version` header, when sent, must name a revision this server speaks.

Status codes: 400 for a malformed message, a missing `_meta` field, an unsupported
version or a header mismatch; 404 for an unknown method; 403 when the key may not use
MCP; otherwise 200 with the JSON-RPC response, including tool errors.

The response is never a stream, so there is nothing for a client to close in order to
cancel; a request runs to completion. Handshake clients may still POST
`notifications/cancelled`, which stops a request of the same API key that is in flight.
"""

import base64
import os
import urllib.parse
from typing import Any, Dict, List

from trailgrep.api import ApiError, Response

from . import jsonrpc
from .jsonrpc import JsonRpcError
from .server import (FORBIDDEN, LEGACY_VERSIONS, META_VERSION, MODERN_VERSIONS,
                     SUPPORTED_VERSIONS, McpServer)

__all__ = ["handle_http", "allowed_origins", "decode_header_value", "encode_header_value",
           "NAME_SOURCES"]

#: Methods whose `Mcp-Name` header mirrors a body field, and which field.
NAME_SOURCES = {"tools/call": "name", "prompts/get": "name", "resources/read": "uri"}
_SENTINEL_START = "=?base64?"
_SENTINEL_END = "?="
_BAD_REQUEST = (jsonrpc.PARSE_ERROR, jsonrpc.INVALID_REQUEST, jsonrpc.UNSUPPORTED_VERSION,
                jsonrpc.HEADER_MISMATCH, jsonrpc.MISSING_CLIENT_CAPABILITY)


def decode_header_value(value: str) -> str:
    """A header value, decoded when it uses the `=?base64?...?=` form."""
    if value.startswith(_SENTINEL_START) and value.endswith(_SENTINEL_END) \
            and len(value) >= len(_SENTINEL_START) + len(_SENTINEL_END):
        inner = value[len(_SENTINEL_START):-len(_SENTINEL_END)]
        try:
            return base64.b64decode(inner.encode("ascii"), validate=True).decode("utf-8")
        except Exception:  # noqa: BLE001
            raise JsonRpcError(jsonrpc.HEADER_MISMATCH, "Header mismatch: a header value "
                               "in the =?base64?...?= form is not valid Base64")
    return value


def encode_header_value(value: str) -> str:
    """A value as it must be sent in `Mcp-Name`: as it is when it is plain visible ASCII
    without surrounding space, otherwise in the Base64 form."""
    plain = all(0x21 <= ord(char) <= 0x7E or char == " " for char in value) \
        and value == value.strip() and value != "" \
        and not (value.startswith(_SENTINEL_START) and value.endswith(_SENTINEL_END))
    if plain:
        return value
    return "%s%s%s" % (_SENTINEL_START,
                       base64.b64encode(value.encode("utf-8")).decode("ascii"), _SENTINEL_END)


def allowed_origins(app: Any) -> List[str]:
    """Origins besides the server's own that may call the endpoint from a browser."""
    found = []  # type: List[str]
    config = getattr(app, "config", None)
    value = None
    if config is not None:
        getter = getattr(config, "get", None)
        if callable(getter):
            try:
                value = getter("mcp_allowed_origins")
            except Exception:  # noqa: BLE001
                value = None
    if not value:
        value = os.environ.get("TRAILGREP_MCP_ALLOWED_ORIGINS")
    if isinstance(value, str):
        value = value.split(",")
    for item in value or []:
        text = str(item).strip().rstrip("/").lower()
        if text:
            found.append(text)
    return found


def _origin_ok(app: Any, request: Any) -> bool:
    origin = request.header("origin")
    if not origin:
        return True  # not a browser: nothing to rebind
    origin = origin.strip().rstrip("/").lower()
    if origin == "null":
        return False
    if origin in allowed_origins(app):
        return True
    host = (request.header("host") or "").strip().lower()
    try:
        parts = urllib.parse.urlsplit(origin)
    except ValueError:
        return False
    return bool(host) and parts.scheme in ("http", "https") and parts.netloc == host


def _reply(value: Dict[str, Any], status: int) -> Response:
    return Response.json(value, status)


def _status(reply: Dict[str, Any], modern: bool) -> int:
    error = reply.get("error")
    if not isinstance(error, dict):
        return 200
    code = error.get("code")
    if code in _BAD_REQUEST:
        return 400
    if code == FORBIDDEN:
        return 403
    if code == jsonrpc.INTERNAL_ERROR:
        return 500
    if modern and code == jsonrpc.METHOD_NOT_FOUND:
        return 404
    if modern and code == jsonrpc.INVALID_PARAMS:
        return 400
    return 200


def _check_headers(request: Any, message: Dict[str, Any], modern: bool) -> None:
    """Raise `JsonRpcError` when the request's headers and body disagree."""
    header = request.header("mcp-protocol-version")
    method = message["method"]
    if not modern:
        if method == "initialize" or header is None:
            return
        header = header.strip()
        if header in MODERN_VERSIONS:
            raise JsonRpcError(jsonrpc.INVALID_PARAMS, "Invalid params: a %s request needs "
                               "_meta[\"%s\"] and the client capabilities in its params"
                               % (header, META_VERSION))
        if header not in LEGACY_VERSIONS:
            raise JsonRpcError(jsonrpc.UNSUPPORTED_VERSION, "Unsupported protocol version",
                               {"supported": list(SUPPORTED_VERSIONS), "requested": header})
        return
    body_version = (jsonrpc.meta_of(message) or {}).get(META_VERSION)
    if header is None:
        raise JsonRpcError(jsonrpc.HEADER_MISMATCH, "Header mismatch: the "
                           "MCP-Protocol-Version header is required")
    if header.strip() != body_version:
        raise JsonRpcError(jsonrpc.HEADER_MISMATCH, "Header mismatch: MCP-Protocol-Version "
                           "header value '%s' does not match body value '%s'"
                           % (header.strip(), body_version))
    sent = request.header("mcp-method")
    if sent is None:
        raise JsonRpcError(jsonrpc.HEADER_MISMATCH, "Header mismatch: the Mcp-Method header "
                           "is required")
    if sent.strip() != method:
        raise JsonRpcError(jsonrpc.HEADER_MISMATCH, "Header mismatch: Mcp-Method header "
                           "value '%s' does not match body value '%s'" % (sent.strip(), method))
    source = NAME_SOURCES.get(method)
    if source is None:
        return
    wanted = jsonrpc.params_of(message).get(source)
    name = request.header("mcp-name")
    if name is None:
        raise JsonRpcError(jsonrpc.HEADER_MISMATCH, "Header mismatch: the Mcp-Name header "
                           "is required for %s" % method)
    decoded = decode_header_value(name.strip())
    if not isinstance(wanted, str) or decoded != wanted:
        raise JsonRpcError(jsonrpc.HEADER_MISMATCH, "Header mismatch: Mcp-Name header value "
                           "'%s' does not match body value '%s'" % (decoded, wanted))


def handle_http(app: Any, server: McpServer, request: Any) -> Response:
    """Answer one HTTP request to the MCP endpoint."""
    if not _origin_ok(app, request):
        return _reply(jsonrpc.error(None, FORBIDDEN, "Forbidden: this Origin may not call "
                                    "the MCP endpoint"), 403)
    if request.method != "POST":
        return Response.json(
            jsonrpc.error(None, jsonrpc.INVALID_REQUEST, "Method not allowed: send each "
                          "JSON-RPC message as an HTTP POST. This endpoint has no GET "
                          "stream and no sessions to DELETE."), 405, [("Allow", "POST")])
    principal = getattr(request, "principal", None)
    if getattr(principal, "kind", None) not in ("api_key", "system"):
        raise ApiError.forbidden("The MCP endpoint takes an API key, not a browser session. "
                                 "Create a key with the role `agent` and send it as "
                                 "`Authorization: Bearer <key>`.")
    accept = (request.header("accept") or "").lower()
    if accept and not any(kind in accept for kind in ("application/json", "*/*",
                                                      "application/*")):
        return _reply(jsonrpc.error(None, jsonrpc.INVALID_REQUEST, "Not acceptable: the "
                                    "Accept header must list application/json"), 406)
    content_type = (request.header("content-type") or "").split(";")[0].strip().lower()
    if content_type != "application/json":
        return _reply(jsonrpc.error(None, jsonrpc.INVALID_REQUEST, "Unsupported media type: "
                                    "send Content-Type: application/json"), 415)
    request.source = "mcp"
    try:
        message = jsonrpc.parse(request.body)
        kind, message = jsonrpc.classify(message)
    except JsonRpcError as err:
        return _reply(err.response(), 400)
    connection = "http:%s" % (getattr(principal, "id", None) or "anonymous")
    if kind != "request":
        server.handle(message, request, connection)
        return Response.empty(202)
    modern = META_VERSION in (jsonrpc.meta_of(message) or {})
    try:
        _check_headers(request, message, modern)
    except JsonRpcError as err:
        return _reply(err.response(message["id"]), 400)
    reply = server.handle(message, request, connection)
    if reply is None:  # cancelled by the same caller while it ran
        return Response.empty(202)
    return _reply(reply, _status(reply, modern))
