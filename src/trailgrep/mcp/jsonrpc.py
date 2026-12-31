"""JSON-RPC 2.0 as the Model Context Protocol uses it.

    kind, message = classify(parse(text))        # "request" | "notification" | "response"
    result(7, {"tools": []})                      # a result response
    error(7, METHOD_NOT_FOUND, "Unknown method")  # an error response

A request has a string or whole-number id that is never null. A notification has no id
and gets no response. Batches (arrays) are not part of the current protocol revision and
are refused.
"""

import json
from typing import Any, Dict, Optional, Tuple

from trailgrep.core import jsondepth

__all__ = [
    "PARSE_ERROR", "INVALID_REQUEST", "METHOD_NOT_FOUND", "INVALID_PARAMS", "INTERNAL_ERROR",
    "HEADER_MISMATCH", "MISSING_CLIENT_CAPABILITY", "UNSUPPORTED_VERSION",
    "LEGACY_RESOURCE_NOT_FOUND", "JsonRpcError", "parse", "classify", "result", "error",
    "dumps",
]

PARSE_ERROR = -32700
INVALID_REQUEST = -32600
METHOD_NOT_FOUND = -32601
INVALID_PARAMS = -32602
INTERNAL_ERROR = -32603
#: Codes the 2026-07-28 revision defines in the range it reserves for itself.
HEADER_MISMATCH = -32020
MISSING_CLIENT_CAPABILITY = -32021
UNSUPPORTED_VERSION = -32022
#: "Resource not found" in revisions up to 2025-11-25. Sent to handshake clients only.
LEGACY_RESOURCE_NOT_FOUND = -32002

#: A message larger than this is refused before it is parsed.
MAX_MESSAGE_BYTES = 4 * 1024 * 1024


class JsonRpcError(Exception):
    """A failure that becomes a JSON-RPC error response."""

    def __init__(self, code: int, message: str, data: Any = None, request_id: Any = None):
        Exception.__init__(self, message)
        self.code = code
        self.message = message
        self.data = data
        self.request_id = request_id

    def response(self, request_id: Any = None) -> Dict[str, Any]:
        return error(self.request_id if request_id is None else request_id, self.code,
                     self.message, self.data)


def dumps(value: Any) -> str:
    """Compact JSON on one line: what goes on the wire and into a tool result."""
    return json.dumps(value, separators=(",", ":"), ensure_ascii=False, default=str)


def parse(raw: Any) -> Any:
    """The JSON value of one message. Raises `JsonRpcError` (parse error) when the text is
    not JSON, is not UTF-8 or is too large."""
    if isinstance(raw, (bytes, bytearray)):
        if len(raw) > MAX_MESSAGE_BYTES:
            raise JsonRpcError(PARSE_ERROR, "Parse error: the message is larger than %d bytes"
                               % MAX_MESSAGE_BYTES)
        try:
            raw = bytes(raw).decode("utf-8")
        except UnicodeDecodeError:
            raise JsonRpcError(PARSE_ERROR, "Parse error: the message is not UTF-8")
    if not isinstance(raw, str):
        raise JsonRpcError(PARSE_ERROR, "Parse error: the message is not text")
    if len(raw) > MAX_MESSAGE_BYTES:
        raise JsonRpcError(PARSE_ERROR, "Parse error: the message is larger than %d bytes"
                           % MAX_MESSAGE_BYTES)
    try:
        return jsondepth.loads(raw)
    except ValueError as err:
        raise JsonRpcError(PARSE_ERROR, "Parse error: %s" % (err,))
    except RecursionError:      # not a ValueError; without this it is a 500 and a trace
        raise JsonRpcError(PARSE_ERROR, "Parse error: the message is nested too deep to read")


def _valid_id(value: Any) -> bool:
    if isinstance(value, bool):
        return False
    if isinstance(value, str):
        return True
    return isinstance(value, int)


def classify(message: Any) -> Tuple[str, Dict[str, Any]]:
    """`(kind, message)` where kind is `request`, `notification` or `response`.

    Raises `JsonRpcError` (invalid request) for anything else. The error carries the
    request id when one could be read, so the reply can name it.
    """
    if isinstance(message, list):
        raise JsonRpcError(INVALID_REQUEST, "Invalid request: send one JSON-RPC message per "
                           "call; batches are not supported")
    if not isinstance(message, dict):
        raise JsonRpcError(INVALID_REQUEST, "Invalid request: a message is a JSON object")
    has_id = "id" in message
    request_id = message.get("id")
    known = request_id if has_id and _valid_id(request_id) else None
    if message.get("jsonrpc") != "2.0":
        raise JsonRpcError(INVALID_REQUEST, 'Invalid request: "jsonrpc" must be "2.0"',
                           request_id=known)
    if "method" in message:
        method = message["method"]
        if not isinstance(method, str) or not method:
            raise JsonRpcError(INVALID_REQUEST, 'Invalid request: "method" must be a '
                               "non-empty string", request_id=known)
        params = message.get("params")
        if params is not None and not isinstance(params, dict):
            raise JsonRpcError(INVALID_REQUEST if not has_id else INVALID_PARAMS,
                               'Invalid params: "params" must be an object',
                               request_id=known)
        if not has_id:
            return "notification", message
        if not _valid_id(request_id):
            raise JsonRpcError(INVALID_REQUEST, 'Invalid request: "id" must be a string or a '
                               "whole number, and not null")
        return "request", message
    if has_id and ("result" in message or "error" in message):
        return "response", message
    raise JsonRpcError(INVALID_REQUEST, 'Invalid request: a message needs a "method"',
                       request_id=known)


def result(request_id: Any, value: Dict[str, Any]) -> Dict[str, Any]:
    return {"jsonrpc": "2.0", "id": request_id, "result": value}


def error(request_id: Any, code: int, message: str, data: Any = None) -> Dict[str, Any]:
    """An error response. `request_id` is None only when the id could not be read."""
    body = {"code": int(code), "message": str(message)}  # type: Dict[str, Any]
    if data is not None:
        body["data"] = data
    out = {"jsonrpc": "2.0", "error": body}  # type: Dict[str, Any]
    out["id"] = request_id
    return out


def params_of(message: Dict[str, Any]) -> Dict[str, Any]:
    params = message.get("params")
    return params if isinstance(params, dict) else {}


def meta_of(message: Dict[str, Any]) -> Optional[Dict[str, Any]]:
    meta = params_of(message).get("_meta")
    return meta if isinstance(meta, dict) else None
