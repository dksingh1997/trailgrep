# Spec: API server, routes and services

Status: v1, 24 Dec 2026. Read with `api.md` (endpoints), `product.md` (behaviour and
permissions) and `research/agent-rules.md`.

This spec fixes how the server is put together so that features can be written in
parallel. The contract modules already exist and are tested: `trailgrep/api/http.py`,
`trailgrep/api/router.py`, `trailgrep/api/routes/__init__.py`, `trailgrep/api/services.py`,
`trailgrep/api/testing.py`. Do not change them; ask for a change in your final report.

## 1. Layers

| Layer | Package | Rule |
|---|---|---|
| Feature logic | `trailgrep/<feature>/` | Plain Python. Takes a store, an engine and a clock. Knows nothing about HTTP |
| Service | `trailgrep/<feature>/service.py` | Builds the feature's long-lived object from the app (section 4) |
| Routes | `trailgrep/api/routes/<feature>.py` | Thin: read the request, call the service, shape the response |
| Server | `trailgrep/server/` | Socket, authentication, CSRF, audit, usage, scheduler, static files |

The CLI, the MCP server and the web app all go through the routes, so a rule enforced in a
route or service holds everywhere.

## 2. The app

Handlers and services receive `app`. The real one is `trailgrep.server.App`; tests use
`trailgrep.api.testing.FakeApp`, which has the same attributes.

| Attribute | What it is |
|---|---|
| `app.store` | `trailgrep.store.Store`. Resource kinds are already registered in `trailgrep/store/kinds.py` (rules, alerts, detections, cases, entities, dashboards, reports, playbooks, lookup_tables, connections and more). Use `create`, `get`, `find`, `list`, `update`, `patch`, `mutate`, `delete`; pass `actor=request.principal` on writes |
| `app.engine` | `trailgrep.engine.Engine`: the provider the `engine` setting names (`ChunkEngine` by default, or `QuickwitEngine`), or `FakeEngine` in tests |
| `app.auth`, `app.access` | `trailgrep.auth.Auth` and its `AccessControl` |
| `app.config` | Mapping of settings: `data_dir`, `engine_url`, `listen`, `public_url`, `objstore_url` |
| `app.services` | Name to service object. `app.service(name)` returns one or raises 503 `service_unavailable` |
| `app.now()` | Epoch seconds. Use it instead of `time.time()` so tests control time |
| `app.log(message)` | Server log line |
| `app.audit(request, action, target=None, detail=None, outcome="success")` | Records an `_audit` event. `request` may also be a `Principal` |
| `app.record_usage(metric, amount, **dimensions)` | Records a `_usage` event (`bytes_ingested`, `bytes_scanned`, `queries`, ...) |
| `app.query(request, text, start=None, end=None, limit=100, max_scan=None, source="api")` | Runs a query **as the caller**: allowed indexes, restriction filter and masked fields are applied, usage is recorded. Returns `trailgrep.query.Result`. `request` may be a `Principal`; background work passes `Principal.system()` |

Every feature that reads events for a user goes through `app.query`. Calling
`trailgrep.query.execute` directly skips the data scope and is allowed only for the system
principal (rule evaluation, health checks).

## 3. Routes

`trailgrep/api/routes/<feature>.py` defines `register(router)`; `load_all` finds it.
A module that fails to load is skipped and named in the status and at the start. The
server does not start when no route module is found at all (the folder cannot be
read) or when `core` or `auth` fails: it would answer 404 to every sign-in.

```python
from trailgrep.api import ApiError, Response

def register(router):
    router.get("/v1/cases", list_cases, permission="cases:read")
    router.post("/v1/cases", create_case, permission="cases:write", audit="case.create")
    router.get("/v1/cases/{id}", get_case, permission="cases:read")

def create_case(app, request):
    body = request.json_object()
    case = app.service("cases").create(body, actor=request.principal)
    return Response.created(case)
```

- A handler takes `(app, request)` and returns a `Response`, a JSON value (200), `None`
  (204) or `(status, value)`.
- `permission` is one name or several (any one is enough); names are in `product.md`
  section 7 and `trailgrep.auth.PERMISSIONS`. The dispatcher checks it. Checks that depend on
  the resource (an index outside the caller's scope, another user's keys) are made in the
  handler with `request.access.allowed(permission, resource)`.
- Errors: raise `ApiError(status, code, message, **details)` or its helpers
  (`ApiError.bad_request`, `.not_found`, `.forbidden`, `.conflict`). Store, auth, query and
  engine errors are translated for you. Messages are plain sentences that say what to do.
- Lists return `{"items": [...], "next": "<cursor or null>"}` and take `?limit=` (default
  50, maximum 500) and `?cursor=`. Single resources are returned as the object itself.
- **The web app's fixtures are the response contract.** `web/lib/endpoints.js` lists
  every endpoint the web app calls and `web/mock/` holds an example response for each.
  When a fixture exists for your endpoint, return that shape. If the fixture cannot be
  produced honestly, keep the server correct and report the difference.
- Secrets never leave the server: the store returns them redacted; do not call
  `store.reveal` in a route.
- A route that changes state names its `audit` action as `<noun>.<verb>`
  (`rule.promote`, `connection.pause`).
- Paths under `/v1/collect/` and `/services/collector/` are push receivers: `csrf=False`
  and their own token check.

Test routes with `trailgrep.api.testing.call(app, router, method, url, json_body)`, and test
at least one refusal per route module with a principal whose role lacks the permission.

## 4. Services

`trailgrep/<feature>/service.py`:

```python
NAME = "cases"
TICK_SECONDS = 60          # optional
def create(app): return CaseManager(app.store, now=app.now)
```

The service object may define `start()`, `stop()` and `tick(now)`. The server's scheduler
calls `tick(now)` every `TICK_SECONDS`; one slow tick never blocks another service. Tests
call `tick` directly. The planned names are listed in `trailgrep/api/services.py`
(`sysindex`, `lookups`, `connections`, `detect`, `cases`, `entities`, `health`,
`dashboards`, `reports`, `respond`, `agent`). A service uses another only through
`app.services.get(name)` and must work when it is absent.

## 5. Built-in indexes

`trailgrep/sysindex` owns three engine indexes, created on start: `trailgrep-audit`,
`trailgrep-usage`, `trailgrep-detections`, addressed in queries as `_index=_audit`, `_usage`,
`_detections`. Other features never write to them directly; they call `app.audit`,
`app.record_usage`, or the `sysindex` service's `write_detection(detection)`.

## 6. Who owns what

| Area | Paths |
|---|---|
| Server core | `trailgrep/server/`, `trailgrep/api/routes/core.py`, `auth.py`, `admin.py`, `query.py`, `indexes.py` |
| Connections | `trailgrep/connections/`, `trailgrep/api/routes/connections.py`, `collect.py` |
| Detections | `trailgrep/detect/`, `trailgrep/api/routes/detections.py` |
| Rule packs | `rules/` (YAML), `trailgrep/rulepacks/` |
| Translation | `trailgrep/translate/` (Sigma, SPL and competitor syntax to ours) |
| Built-in indexes | `trailgrep/sysindex/` |
| Cases, entities | `trailgrep/cases/`, `trailgrep/entities/`, `trailgrep/api/routes/cases.py`, `entities.py` |
| Health, dashboards, reports | `trailgrep/health/`, `trailgrep/dashboards/`, `trailgrep/reports/`, matching route modules |
| Response | `trailgrep/respond/`, `trailgrep/api/routes/playbooks.py` |
| Lookups | `trailgrep/lookups/`, `trailgrep/api/routes/lookups.py` |
| MCP and AI | `trailgrep/mcp/`, `trailgrep/agent/`, `skills/`, `trailgrep/api/routes/mcp.py`, `agent.py` |
| CLI and SDK | `trailgrep/cli/`, `trailgrep/sdk/`, `notebooks/` |
