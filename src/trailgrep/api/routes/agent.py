"""The AI analyst's routes. See docs/spec/api.md section 7 and docs/site/ai/ai-analyst.md.

    POST /v1/agent/triage/{alert_id}   triage one alert; writes a note on it
    POST /v1/agent/ask                 {"question": "...", "start"?, "end"?}
    GET  /v1/agent/runs                the caller's runs, newest first
    GET  /v1/agent/runs/{id}           one run with its tool calls and evidence
    GET  /v1/agent/status              configured or not, and why

All of them need the permission `agents:use`. The run routes answer 503
`agent_not_configured` when no API credential is set; `status` always answers and never
calls a model.
"""

from typing import Any

from trailgrep.api import ApiError, Request

PERMISSION = "agents:use"


def register(router: Any) -> None:
    router.post("/v1/agent/triage/{alert_id}", triage, permission=PERMISSION)
    router.post("/v1/agent/ask", ask, permission=PERMISSION)
    router.get("/v1/agent/runs", runs, permission=PERMISSION)
    router.get("/v1/agent/runs/{id}", run, permission=PERMISSION)
    router.get("/v1/agent/status", status, permission=PERMISSION)


def _service(app: Any) -> Any:
    found = app.services.get("agent")
    if found is None:
        from trailgrep.agent.service import create
        found = app.services["agent"] = create(app)
    return found


def status(app: Any, request: Request) -> Any:
    return _service(app).status()


def triage(app: Any, request: Request) -> Any:
    request.source = "agent"
    return _service(app).triage(request, request.params["alert_id"])


def ask(app: Any, request: Request) -> Any:
    request.source = "agent"
    body = request.json_object()
    unknown = sorted(set(body) - {"question", "start", "end"})
    if unknown:
        raise ApiError.bad_request("`%s` is not a field of this request. Send question, "
                                   "start and end." % unknown[0], field=unknown[0])
    return _service(app).ask(request, body.get("question"), body.get("start"), body.get("end"))


def runs(app: Any, request: Request) -> Any:
    """The caller's runs, newest first: `{"items", "next"}`. `limit` is 1 to 200 (default
    50), `kind` is `triage` or `ask`, `alert_id` keeps the runs about one alert, and
    `cursor` is the `next` of the page before. A caller with `audit:read` sees every
    run; anyone else sees their own."""
    limit = request.str_query("limit", "50")
    if not str(limit).isdigit() or not 1 <= int(limit) <= 200:
        raise ApiError.bad_request("`limit` must be a whole number from 1 to 200.",
                                   field="limit")
    kind = request.str_query("kind")
    if kind not in (None, "triage", "ask"):
        raise ApiError.bad_request("`kind` must be triage or ask.", field="kind")
    return _service(app).runs(request, kind=kind, target=request.str_query("alert_id"),
                              limit=int(limit), cursor=request.str_query("cursor"))


def run(app: Any, request: Request) -> Any:
    return _service(app).run(request, request.params["id"])
