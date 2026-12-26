"""The OpenAPI 3 description of the API, built from the router.

    document = build(app.router, version="0.1.0", server_url="https://trailgrep.example.com")
    document["paths"]["/v1/cases/{id}"]["get"]["x-permission"]      # ["cases:read"]

Nothing about an endpoint is typed in here. Paths, methods, the permission
(`x-permission`), the audit action (`x-audit-action`) and the public and CSRF flags come
from the `Route` objects; summaries and parameters come from `trailgrep.api.docgen`, which
reads the handler's docstring and, when it has none, the route's line in the docstring
of its module. `x-summary-source` says where each summary came from, and
`x-trailgrep-summaries` at the top counts them, so the number of handlers that still have
no words of their own is in the document itself.

What the document does not have: request and response schemas. Handlers do not declare
them, so every body is described as a JSON object and the fields a handler reads are
listed by name only. A generated client gets the paths, parameters, security and error
shape right and treats bodies as free-form.
"""

import re
import threading
import weakref
from collections import OrderedDict
from typing import Any, Dict, List, Optional

from trailgrep.api import docgen
from trailgrep.api.router import Router

__all__ = ["build", "document_for", "summary_counts", "operation_id", "OPENAPI_VERSION"]

OPENAPI_VERSION = "3.0.3"
_PARAM = re.compile(r"\{([a-z_][a-z0-9_]*)(:path)?\}")
_WORD = re.compile(r"[^A-Za-z0-9]+")
_TYPES = {"text": "string", "integer": "integer", "boolean": "boolean", "list": "array"}
_ERRORS = (("400", "The request is not valid."), ("401", "No valid credential was sent."),
           ("403", "The caller's roles do not allow this."), ("404", "No such resource."),
           ("409", "The request conflicts with the current state."),
           ("413", "The request body is larger than this endpoint accepts."),
           ("429", "The caller's rate limit was reached."),
           ("500", "Something went wrong on the server."))
_cache = weakref.WeakKeyDictionary()  # type: Any
_cache_lock = threading.Lock()


def openapi_path(pattern: str) -> str:
    """`/scim/v2/{rest:path}` to `/scim/v2/{rest}`: OpenAPI has no rest-of-path form."""
    return _PARAM.sub(lambda match: "{%s}" % match.group(1), pattern)


def operation_id(method: str, pattern: str) -> str:
    """`GET /v1/cases/{id}` to `get_v1_cases_id`: unique because routes are."""
    return "%s_%s" % (method.lower(), _WORD.sub("_", pattern).strip("_") or "root")


def summary_counts(grouped: Any) -> Dict[str, int]:
    """How many summaries came from each place: `handler` (its docstring), `table`
    (docgen's own table), `module` (the module docstring) and `path` (worked out from
    the method and the path because nothing was written)."""
    return docgen.summary_counts(grouped)


def _security(endpoint: Any) -> List[Dict[str, List[str]]]:
    route = endpoint.route
    if endpoint.path == "/metrics":  # the server also lets the metrics token in
        return [{"metricsToken": []}, {"apiKey": []}, {"session": []}]
    if route.auth:
        return [{"apiKey": []}, {"session": []}]
    if endpoint.path.startswith(("/v1/collect/", "/services/collector")):
        return [{"receiverToken": []}]
    if endpoint.path.startswith("/scim/"):
        return [{"scimToken": []}]
    return []


def _short(sentence: str, limit: int = 120) -> str:
    """A summary line: the sentence, cut at a word and ended with `...` when it is long.
    The whole text is then in `description`."""
    if len(sentence) <= limit:
        return sentence
    cut = sentence[:limit - 3].rsplit(" ", 1)[0].rstrip(" ,;:(")
    return cut + "..."


def _operation(endpoint: Any, tag: str) -> Dict[str, Any]:
    route = endpoint.route
    first = endpoint.summary.split(". ")[0].rstrip(".") + "."
    operation = OrderedDict()  # type: Dict[str, Any]
    operation["operationId"] = operation_id(route.method, route.pattern)
    operation["summary"] = _short(first)
    if endpoint.summary != operation["summary"]:
        operation["description"] = endpoint.summary
    operation["tags"] = [tag]
    parameters = []  # type: List[Dict[str, Any]]
    for name in route.names:
        parameters.append({"name": name, "in": "path", "required": True,
                           "schema": {"type": "string"}})
    for name, kind, default in endpoint.query:
        schema = {"type": _TYPES.get(kind, "string")}  # type: Dict[str, Any]
        if schema["type"] == "array":
            schema["items"] = {"type": "string"}
        if default is not None:
            if schema["type"] == "integer" and re.match(r"^-?\d+$", default):
                schema["default"] = int(default)
            elif schema["type"] == "boolean":
                schema["default"] = default == "true"
            else:
                schema["default"] = default
        parameters.append({"name": name, "in": "query", "required": False, "schema": schema})
    if route.method == "POST" and route.auth:
        parameters.append({"$ref": "#/components/parameters/IdempotencyKey"})
    if parameters:
        operation["parameters"] = parameters
    if route.method in ("POST", "PUT", "PATCH"):
        schema = {"type": "object", "additionalProperties": True}  # type: Dict[str, Any]
        if endpoint.body:
            schema["properties"] = OrderedDict((name, {}) for name in endpoint.body)
        operation["requestBody"] = {"required": False,
                                    "content": {"application/json": {"schema": schema}}}
    responses = OrderedDict()  # type: Dict[str, Any]
    responses["200"] = {"description": "The request succeeded."}
    if route.method == "POST":
        responses["201"] = {"description": "The resource was created."}
    if route.method in ("DELETE", "POST", "PUT", "PATCH"):
        responses["204"] = {"description": "The request succeeded and there is no body."}
    for status, text in _ERRORS:
        if status in ("401", "403") and not route.auth:
            continue
        if status == "409" and route.method == "GET":
            continue
        if status == "413" and route.method in ("GET", "DELETE"):
            continue
        responses[status] = {"$ref": "#/components/responses/Error%s" % status}
    operation["responses"] = responses
    operation["security"] = _security(endpoint)
    operation["x-permission"] = list(route.permission)
    operation["x-public"] = not route.auth
    if route.audit:
        operation["x-audit-action"] = route.audit
    if not route.csrf:
        operation["x-csrf-exempt"] = True
    if getattr(route, "max_body", None):
        operation["x-max-body-bytes"] = int(route.max_body)
    operation["x-summary-source"] = endpoint.summary_from
    return operation


def build(router: Optional[Router] = None, version: str = "0.1.0",
          server_url: Optional[str] = None) -> Dict[str, Any]:
    """The OpenAPI document for every route of `router` (default: every route module)."""
    grouped = docgen.collect(router)
    ordered = [name for name in docgen.TITLES if name in grouped]
    ordered += sorted(name for name in grouped if name not in docgen.TITLES)
    paths = OrderedDict()  # type: Dict[str, Any]
    tags = []  # type: List[Dict[str, str]]
    total = 0
    for module in ordered:
        title, description = docgen.TITLES.get(
            module, (module.replace("_", " ").capitalize(),
                     "Endpoints of the %s route module." % module))
        tags.append({"name": title, "description": description})
        for endpoint in grouped[module]:
            item = paths.setdefault(openapi_path(endpoint.path), OrderedDict())
            item[endpoint.method.lower()] = _operation(endpoint, title)
            total += 1
    counts = summary_counts(grouped)
    error_schema = {
        "type": "object", "required": ["error"],
        "properties": {"error": {
            "type": "object", "required": ["code", "message"], "additionalProperties": True,
            "properties": {"code": {"type": "string"}, "message": {"type": "string"}}}}}
    document = OrderedDict()  # type: Dict[str, Any]
    document["openapi"] = OPENAPI_VERSION
    document["info"] = {
        "title": "Trailgrep API", "version": version,
        "description": "Search, detections, alerts, cases and administration of a Trailgrep "
                       "server. Generated from the routes the server registers."}
    document["servers"] = [{"url": server_url or docgen.EXAMPLE_BASE}]
    document["tags"] = tags
    document["paths"] = paths
    document["components"] = {
        "securitySchemes": {
            "apiKey": {"type": "http", "scheme": "bearer",
                       "description": "An API key: `Authorization: Bearer tgk_...`."},
            "session": {"type": "apiKey", "in": "cookie", "name": "trailgrep_session",
                        "description": "A browser session. Requests that change "
                                       "something also send `X-CSRF-Token`."},
            "receiverToken": {"type": "http", "scheme": "bearer",
                              "description": "The token of a push receiver."},
            "scimToken": {"type": "http", "scheme": "bearer",
                          "description": "A SCIM token."},
            "metricsToken": {"type": "http", "scheme": "bearer",
                             "description": "The value of TRAILGREP_METRICS_TOKEN."},
        },
        "parameters": {"IdempotencyKey": {
            "name": "Idempotency-Key", "in": "header", "required": False,
            "schema": {"type": "string", "maxLength": 255},
            "description": "Send the same key to repeat a request safely: the first "
                           "response is returned again for 24 hours."}},
        "schemas": {"Error": error_schema},
        "responses": OrderedDict(
            ("Error%s" % status, {
                "description": text,
                "content": {"application/json": {
                    "schema": {"$ref": "#/components/schemas/Error"}}}})
            for status, text in _ERRORS),
    }
    document["x-trailgrep-summaries"] = {
        "operations": total, "from": counts,
        "without_handler_docstring": total - counts.get("handler", 0),
        "written_nowhere": counts.get("path", 0)}
    return document


def document_for(app: Any) -> Dict[str, Any]:
    """The document for an app's router, built once and kept: routes do not change
    after start. Reading every handler's source takes about half a second."""
    router = app.router
    count = len(router.routes())
    with _cache_lock:
        found = _cache.get(router)
        if found is None or found[0] != count:  # a route was added since (tests do)
            config = getattr(app, "config", None) or {}
            try:
                url = config.get("public_url")
            except Exception:  # noqa: BLE001
                url = None
            from .app import VERSION
            found = _cache[router] = (count, build(router, VERSION, url))
        return found[1]
