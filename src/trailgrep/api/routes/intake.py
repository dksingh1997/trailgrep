"""More ways in for logs: syslog listeners, OTLP/HTTP, an Elasticsearch-compatible
endpoint, and the catalogue of every door.

    GET      /v1/intake/endpoints                        doors, URLs, forwarder snippets
    GET/POST /v1/intake/listeners                        syslog listeners
    GET/PUT/DELETE /v1/intake/listeners/{id}

    POST /v1/collect/otlp/{receiver_id}/v1/logs          OTLP/HTTP logs, protobuf or JSON
    POST /v1/collect/otlp/v1/logs                        the same; the token finds the receiver

    GET  /v1/collect/elastic/{receiver_id}               cluster info (HEAD too)
    GET  /v1/collect/elastic/{receiver_id}/_cluster/health
    POST /v1/collect/elastic/{receiver_id}/_bulk         index and create actions
    POST /v1/collect/elastic/{receiver_id}/{index}/_bulk
    *    /v1/collect/elastic/{receiver_id}/{rest}        what clients ask while setting up

The first group needs `connections:read` or `connections:write`, like the connections
themselves, and every change is audited. The collect routes are public routes that
check the receiver's own token, as the HTTP push and the Splunk HEC receivers do, and
they answer in the words of their protocol, not in the API's error body. The logic is
in `trailgrep.intake`.
"""

from typing import Any, Dict, List, Tuple

from trailgrep.api import Response
from trailgrep.intake import elastic, otlp

READ = "connections:read"
WRITE = "connections:write"
ELASTIC = "/v1/collect/elastic/{receiver_id}"


def register(router: Any) -> None:
    router.get("/v1/intake/endpoints", list_endpoints, permission=READ)
    router.get("/v1/intake/listeners", list_listeners, permission=READ)
    router.post("/v1/intake/listeners", create_listener, permission=WRITE,
                audit="intake_listener.create")
    router.get("/v1/intake/listeners/{id}", get_listener, permission=READ)
    router.put("/v1/intake/listeners/{id}", update_listener, permission=WRITE,
               audit="intake_listener.update")
    router.delete("/v1/intake/listeners/{id}", delete_listener, permission=WRITE,
                  audit="intake_listener.delete")

    router.post("/v1/collect/otlp/{receiver_id}/v1/logs", otlp_logs, auth=False, csrf=False)
    router.post("/v1/collect/otlp/v1/logs", otlp_logs, auth=False, csrf=False)

    router.get(ELASTIC, elastic_info, auth=False)
    router.get(ELASTIC + "/_cluster/health", elastic_health, auth=False)
    for add in (router.post, router.put):
        add(ELASTIC + "/_bulk", elastic_bulk, auth=False, csrf=False)
        add(ELASTIC + "/{index}/_bulk", elastic_bulk, auth=False, csrf=False)
    router.get(ELASTIC + "/{rest:path}", elastic_other, auth=False)
    for add in (router.post, router.put, router.delete):
        add(ELASTIC + "/{rest:path}", elastic_other, auth=False, csrf=False)


def _service(app: Any) -> Any:
    return app.service("intake")


def _detail(listener: Dict[str, Any]) -> Dict[str, Any]:
    return {name: listener.get(name) for name in ("name", "protocol", "host", "port",
                                                  "receiver_id", "enabled")}


# -- the catalogue and the listeners ---------------------------------------------------


def list_endpoints(app: Any, request: Any) -> Dict[str, Any]:
    """List the ways to send logs in, with settings to paste into each forwarder.
    `?receiver_id=` fills a receiver into the URLs and `?listener_id=` a syslog
    listener's port and protocol; the token is always a placeholder."""
    return _service(app).endpoints(request.str_query("receiver_id"),
                                   request.str_query("listener_id"))


def list_listeners(app: Any, request: Any) -> Dict[str, Any]:
    """List the syslog listeners with their status and counters."""
    return _service(app).listeners.list()


def create_listener(app: Any, request: Any) -> Response:
    """Create a syslog listener bound to the receiver of a push connection. Answers
    409 when the port is taken."""
    created = _service(app).listeners.create(request.json_object(), request.principal)
    app.audit(request, "intake_listener.create", created["id"], _detail(created))
    return Response.created(created, "/v1/intake/listeners/%s" % created["id"])


def get_listener(app: Any, request: Any) -> Dict[str, Any]:
    """Read one syslog listener: its settings, status and counters."""
    return _service(app).listeners.get(request.params["id"])


def update_listener(app: Any, request: Any) -> Dict[str, Any]:
    """Replace a syslog listener's settings. Disabling it closes its socket."""
    changed = _service(app).listeners.update(request.params["id"], request.json_object(),
                                             request.principal)
    app.audit(request, "intake_listener.update", changed["id"], _detail(changed))
    return changed


def delete_listener(app: Any, request: Any) -> None:
    """Delete a syslog listener and close its socket."""
    removed = _service(app).listeners.delete(request.params["id"], request.principal)
    app.audit(request, "intake_listener.delete", removed["id"], _detail(removed))


# -- OTLP ------------------------------------------------------------------------------


def otlp_logs(app: Any, request: Any) -> Response:
    """Receive OTLP/HTTP logs as protobuf or JSON. Answers in the request's encoding:
    an ExportLogsServiceResponse, with a partial success when records were rejected."""
    status, kind, body, headers = otlp.receive(app, request.headers, request.body,
                                               request.params.get("receiver_id"),
                                               request.query)
    return Response(status, body, kind, headers)


# -- Elasticsearch-compatible ----------------------------------------------------------


def _elastic(reply: Tuple[int, bytes, List[Tuple[str, str]]]) -> Response:
    status, body, headers = reply
    return Response(status, body, "application/json", headers)


def elastic_info(app: Any, request: Any) -> Response:
    """Answer an Elasticsearch client's first question: the name and version."""
    return _elastic(elastic.receive(app, "GET", request.headers, b"",
                                    request.params["receiver_id"], "", request.query))


def elastic_health(app: Any, request: Any) -> Response:
    """Answer an Elasticsearch client's cluster health check."""
    return _elastic(elastic.receive(app, "GET", request.headers, b"",
                                    request.params["receiver_id"], "_cluster/health",
                                    request.query))


def elastic_bulk(app: Any, request: Any) -> Response:
    """Receive an Elasticsearch bulk request. Index and create actions are stored;
    every action gets its own status in the answer."""
    return _elastic(elastic.receive(app, "POST", request.headers, request.body,
                                    request.params["receiver_id"], "_bulk", request.query,
                                    request.params.get("index")))


def elastic_other(app: Any, request: Any) -> Response:
    """Answer the calls Elasticsearch clients make while they set up (license,
    templates, lifecycle policies). Nothing is stored."""
    return _elastic(elastic.receive(app, request.method, request.headers, request.body,
                                    request.params["receiver_id"],
                                    request.params.get("rest", ""), request.query))
