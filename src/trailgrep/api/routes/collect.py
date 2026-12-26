"""Collect endpoints for automation, and the push receivers.

    GET/POST /v1/storage-accounts, GET/PUT/DELETE /v1/storage-accounts/{id}
    POST     /v1/storage-accounts/link         external ID, launch link, Terraform, CLI
    POST     /v1/storage-accounts/test         verify a role and its external ID; saves nothing
    POST     /v1/storage-accounts/{id}/test    the access checks of a saved account
    GET/POST /v1/index-rules, GET/PUT/DELETE /v1/index-rules/{id}
    POST     /v1/index-rules/preview
    GET/POST /v1/collect-rules, GET/PUT/DELETE /v1/collect-rules/{id}
    GET/POST /v1/backfills, GET/DELETE /v1/backfills/{id}, POST /v1/backfills/estimate

    POST /v1/collect/http/{receiver_id}        JSON object, array or NDJSON; gzip accepted
    POST /services/collector/event             Splunk HEC events (also /services/collector)
    POST /services/collector/raw               Splunk HEC raw lines
    GET  /services/collector/health

The first group needs `connections:read` or `connections:write`. The receivers are
public routes that check the receiver's own token, so a sender needs no Trailgrep user;
they are exempt from the browser CSRF check. The logic is in `trailgrep.connections`.
"""

from typing import Any, Dict, Optional

from trailgrep.api import Response
from trailgrep.connections import backfill as backfills
from trailgrep.connections import resources
from trailgrep.connections.manager import account_view
from trailgrep.connections.receivers import (HEC_INVALID_DATA, HEC_SERVER_BUSY, RETRY_SECONDS,
                                          PushRejected)

from .connections import checked_body

READ = "connections:read"
WRITE = "connections:write"


def register(router: Any) -> None:
    router.get("/v1/storage-accounts", list_accounts, permission=READ)
    router.post("/v1/storage-accounts", create_account, permission=WRITE,
                audit="storage_account.create")
    router.post("/v1/storage-accounts/link", link_account, permission=WRITE,
                audit="storage_account.link")
    router.post("/v1/storage-accounts/test", test_draft_account, permission=WRITE)
    router.get("/v1/storage-accounts/{id}", get_account, permission=READ)
    router.put("/v1/storage-accounts/{id}", update_account, permission=WRITE,
               audit="storage_account.update")
    router.delete("/v1/storage-accounts/{id}", delete_account, permission=WRITE,
                  audit="storage_account.delete")
    router.post("/v1/storage-accounts/{id}/test", test_account, permission=WRITE)

    router.get("/v1/index-rules", list_rules, permission=READ)
    router.post("/v1/index-rules", create_rule, permission=WRITE, audit="index_rule.create")
    router.post("/v1/index-rules/preview", preview_rule, permission=WRITE)
    router.get("/v1/index-rules/{id}", get_rule, permission=READ)
    router.put("/v1/index-rules/{id}", update_rule, permission=WRITE,
               audit="index_rule.update")
    router.delete("/v1/index-rules/{id}", delete_rule, permission=WRITE,
                  audit="index_rule.delete")

    router.get("/v1/collect-rules", list_collect, permission=READ)
    router.post("/v1/collect-rules", create_collect, permission=WRITE,
                audit="collect_rule.create")
    router.get("/v1/collect-rules/{id}", get_collect, permission=READ)
    router.put("/v1/collect-rules/{id}", update_collect, permission=WRITE,
               audit="collect_rule.update")
    router.delete("/v1/collect-rules/{id}", delete_collect, permission=WRITE,
                  audit="collect_rule.delete")

    router.get("/v1/backfills", list_backfills, permission=READ)
    router.post("/v1/backfills", start_backfill, permission=WRITE, audit="backfill.start")
    router.post("/v1/backfills/estimate", estimate_backfill, permission=WRITE,
                audit="backfill.estimate")
    router.get("/v1/backfills/{id}", get_backfill, permission=READ)
    router.delete("/v1/backfills/{id}", cancel_backfill, permission=WRITE,
                  audit="backfill.cancel")

    for pattern, handler in (("/v1/collect/http/{receiver_id}", push_json),
                             ("/services/collector", hec_event),
                             ("/services/collector/event", hec_event),
                             ("/services/collector/event/1.0", hec_event),
                             ("/services/collector/raw", hec_raw),
                             ("/services/collector/raw/1.0", hec_raw)):
        router.post(pattern, handler, auth=False, csrf=False)
    router.get("/services/collector/health", hec_health, auth=False)
    router.get("/services/collector/health/1.0", hec_health, auth=False)


def _service(app: Any) -> Any:
    return app.service("connections")


def _page(request: Any) -> Any:
    return request.int_query("limit", 50, 1, 500), request.str_query("cursor")


# -- storage accounts ------------------------------------------------------------------


def list_accounts(app: Any, request: Any) -> Dict[str, Any]:
    limit, cursor = _page(request)
    return resources.page(_service(app), "storage_accounts", account_view, limit, cursor)


def create_account(app: Any, request: Any) -> Response:
    created = resources.create_account(_service(app), request.json_object(),
                                       request.principal)
    return Response.created(created, "/v1/storage-accounts/%s" % created["id"])


def link_account(app: Any, request: Any) -> Dict[str, Any]:
    return _service(app).link(request.json_object())


def test_draft_account(app: Any, request: Any) -> Dict[str, Any]:
    """Verify a role and its external ID before anything is saved: the `test` request
    that `POST /v1/storage-accounts/link` hands out."""
    from trailgrep.connections import workbench
    return workbench.test_account(_service(app), request.json_object())


def get_account(app: Any, request: Any) -> Dict[str, Any]:
    return account_view(resources.need(_service(app), "storage_accounts",
                                       request.params["id"]))


def update_account(app: Any, request: Any) -> Dict[str, Any]:
    return resources.update_account(_service(app), request.params["id"],
                                    request.json_object(), request.principal)


def delete_account(app: Any, request: Any) -> None:
    resources.delete_account(_service(app), request.params["id"], request.principal)


def test_account(app: Any, request: Any) -> Dict[str, Any]:
    return resources.test_account(_service(app), request.params["id"],
                                  request.json_object(required=False))


# -- index rules -----------------------------------------------------------------------


def list_rules(app: Any, request: Any) -> Dict[str, Any]:
    limit, cursor = _page(request)
    filters = {}
    if request.str_query("storage_account_id"):
        filters["storage_account_id"] = request.str_query("storage_account_id")
    return resources.page(_service(app), "index_rules", resources.record_view, limit, cursor,
                          filters)


def create_rule(app: Any, request: Any) -> Response:
    created = resources.create_rule(_service(app), request.json_object(), request.principal)
    return Response.created(created, "/v1/index-rules/%s" % created["id"])


def preview_rule(app: Any, request: Any) -> Dict[str, Any]:
    return resources.preview_rule(_service(app), request.json_object())


def get_rule(app: Any, request: Any) -> Dict[str, Any]:
    return resources.record_view(resources.need(_service(app), "index_rules",
                                                request.params["id"]))


def update_rule(app: Any, request: Any) -> Dict[str, Any]:
    return resources.update_rule(_service(app), request.params["id"], request.json_object(),
                                 request.principal)


def delete_rule(app: Any, request: Any) -> None:
    resources.delete_rule(_service(app), request.params["id"], request.principal)


# -- collect rules ---------------------------------------------------------------------


def list_collect(app: Any, request: Any) -> Dict[str, Any]:
    limit, cursor = _page(request)
    filters = {"mode": request.str_query("mode")} if request.str_query("mode") else {}
    return resources.page(_service(app), "collect_rules", resources.collect_view, limit,
                          cursor, filters)


def create_collect(app: Any, request: Any) -> Response:
    created = resources.create_collect(_service(app), checked_body(app, request),
                                       request.principal)
    return Response.created(created, "/v1/collect-rules/%s" % created["id"])


def get_collect(app: Any, request: Any) -> Dict[str, Any]:
    return resources.collect_view(resources.need(_service(app), "collect_rules",
                                                 request.params["id"]))


def update_collect(app: Any, request: Any) -> Dict[str, Any]:
    return resources.update_collect(
        _service(app), request.params["id"],
        checked_body(app, request, collect_rule_id=request.params["id"]), request.principal)


def delete_collect(app: Any, request: Any) -> None:
    resources.delete_collect(_service(app), request.params["id"], request.principal)


# -- backfills -------------------------------------------------------------------------


def list_backfills(app: Any, request: Any) -> Dict[str, Any]:
    svc = _service(app)
    limit, cursor = _page(request)
    filters = {name: request.str_query(name) for name in ("index_rule_id", "status",
                                                          "connection_id")
               if request.str_query(name)}
    return resources.page(svc, "backfills", lambda record: backfills.view(svc, record),
                          limit, cursor, filters)


def start_backfill(app: Any, request: Any) -> Response:
    started = _service(app).start_backfill(request.json_object(), request.principal)
    return Response.created(started, "/v1/backfills/%s" % started["id"])


def estimate_backfill(app: Any, request: Any) -> Dict[str, Any]:
    return _service(app).estimate(request.json_object())


def get_backfill(app: Any, request: Any) -> Dict[str, Any]:
    svc = _service(app)
    return backfills.view(svc, resources.need(svc, "backfills", request.params["id"]))


def cancel_backfill(app: Any, request: Any) -> Dict[str, Any]:
    return backfills.cancel(_service(app), request.params["id"], request.principal)


# -- push receivers --------------------------------------------------------------------


def push_json(app: Any, request: Any) -> Dict[str, Any]:
    """Answers 200 with `{"accepted", "rejected", "received", "errors"}` once the events
    are stored. A request that cannot be accepted at all gets the API's error body."""
    return _service(app).receivers.json(request.params["receiver_id"], request.headers,
                                        request.body, request.query)


def _hec(app: Any, call: Any) -> Response:
    """Run an HEC handler and answer in HEC's own words: `{"text": ..., "code": ...}`."""
    service = app.services.get("connections")
    if service is None:
        return Response.json(dict(HEC_SERVER_BUSY), 503,
                             [("Retry-After", str(RETRY_SECONDS))])
    try:
        return Response.json(call(service.receivers))
    except PushRejected as err:
        # A paused connection or storage that is away: tell the forwarder when to try
        # again, as the JSON push and the intake endpoints do.
        wait = [("Retry-After", str(int(err.retry_after)))] if err.retry_after else None
        return Response.json(err.hec or dict(HEC_INVALID_DATA, text=err.message), err.status,
                             wait)


def hec_event(app: Any, request: Any) -> Response:
    return _hec(app, lambda receivers: receivers.hec_event(request.headers, request.body))


def hec_raw(app: Any, request: Any) -> Response:
    return _hec(app, lambda receivers: receivers.hec_raw(request.headers, request.body,
                                                         request.query))


def hec_health(app: Any, request: Any) -> Response:
    return _hec(app, lambda receivers: receivers.hec_health())
