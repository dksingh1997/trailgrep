"""Liveness, status, Home, the metrics page and the API description. See
docs/spec/api.md and docs/spec/product.md section 4.

    GET /healthz            no sign-in; says only that the process answers
    GET /readyz             no sign-in; ready when the database and the engine answer
    GET /v1/status          engine, sources, rules, sinks and the server's own parts
    GET /v1/home            everything the Home page shows, for this caller
    GET /metrics            the server's measurements in the Prometheus text format
    GET /v1/openapi.json    this API as an OpenAPI 3 document, built from the router
    GET /v1/admin/secrets           which key each stored secret is encrypted with
    POST /v1/admin/secrets/rotate   re-encrypt the stored secrets with the current key
    POST /v1/admin/restore/acknowledge   the keys, users and roles a restore gave back
                                         were looked at
"""

import json
import os
import threading
from typing import Any, Callable, Dict, List, Optional

from trailgrep.api import ApiError, Request
from trailgrep.api.http import Response
from trailgrep.store import timestamp

METRICS_PERMISSION = "settings:read"
#: Rotating the stored secrets is for administrators: of the built-in roles only
#: `admin` may change the settings.
SECRETS_PERMISSION = "settings:write"


#: How long `GET /readyz` waits for the database and for the engine, each, in seconds.
#: The answer has to come inside the timeout of the probe that asks, so the two
#: together must stay below that timeout (the Helm chart's probe waits 5 seconds).
READY_DATABASE_VARIABLE = "TRAILGREP_READY_DATABASE_SECONDS"
READY_ENGINE_VARIABLE = "TRAILGREP_READY_ENGINE_SECONDS"
DEFAULT_READY_SECONDS = 2.0
READY_SECONDS_LEAST, READY_SECONDS_MOST = 0.05, 30.0


def _ready_seconds(variable: str) -> float:
    """A bound of `GET /readyz` from the environment, read once when the program
    starts: from `READY_SECONDS_LEAST` to `READY_SECONDS_MOST`; the default when the
    variable is not set or is no number."""
    text = os.environ.get(variable, "").strip()
    try:
        found = float(text) if text else DEFAULT_READY_SECONDS
    except ValueError:
        found = DEFAULT_READY_SECONDS
    if found != found:
        found = DEFAULT_READY_SECONDS
    return max(READY_SECONDS_LEAST, min(found, READY_SECONDS_MOST))


READY_DATABASE_SECONDS: float = _ready_seconds(READY_DATABASE_VARIABLE)
READY_ENGINE_SECONDS: float = _ready_seconds(READY_ENGINE_VARIABLE)
#: The setting `GET /readyz` reads to see that the database opens. Nothing writes it.
READY_SETTING = "readyz"
_READY_LOCK = threading.Lock()


def register(router: Any) -> None:
    router.get("/healthz", healthz, auth=False)
    router.get("/readyz", readyz, auth=False)
    router.get("/v1/status", status, permission="health:read")
    router.get("/v1/home", home)
    # A scraper that sends the metrics token instead is let in by the server before
    # this route is reached (`App._metrics_door`); it never gets a principal.
    router.get("/metrics", metrics, permission=METRICS_PERMISSION)
    router.get("/v1/openapi.json", openapi)
    router.get("/v1/admin/secrets", secrets_status, permission=SECRETS_PERMISSION)
    router.post("/v1/admin/secrets/rotate", secrets_rotate, permission=SECRETS_PERMISSION,
                audit="secrets.rotate", max_body=4096)
    router.post("/v1/admin/restore/acknowledge", restore_acknowledge,
                permission=SECRETS_PERMISSION, audit="workspace.restore_acknowledged",
                max_body=4096)


def healthz(app: Any, request: Request) -> Any:
    """Liveness for load balancers and container probes. Without a sign-in it touches
    neither the engine nor the database, so it answers while they are slow. A caller
    who may read the settings also gets `process`: the role of this process (`primary`,
    `standby`, `api` or `worker`) and which process holds the worker lease."""
    answer = {"status": "ok", "time": timestamp(app.now())}
    access = getattr(request, "access", None)
    if access is not None and access.allowed(METRICS_PERMISSION):
        from trailgrep.server.home import process_state
        answer["process"] = process_state(app)
    return answer


class _Bounded(object):
    """One check, made on a thread of its own and waited for no longer than `seconds`.

    While a call has not come back no second one is started: every caller waits for the
    one that runs. A hung engine therefore holds one thread, however often it is asked.
    `ok` is None when the thread of the check could not be started (the process is out
    of threads): nothing was asked, and the next call tries again."""

    def __init__(self, seconds: float):
        self.seconds = seconds
        self._lock = threading.Lock()
        self._thread: Optional[threading.Thread] = None
        self._answer: List[bool] = []

    def ok(self, check: Callable[[], bool]) -> Optional[bool]:
        with self._lock:
            if self._thread is None or not self._thread.is_alive():
                answer: List[bool] = []
                thread = threading.Thread(target=self._run, args=(check, answer),
                                          name="trailgrep-readyz", daemon=True)
                try:
                    thread.start()
                except Exception:  # noqa: BLE001 - "can't start new thread"
                    self._thread = None
                    return None
                self._thread, self._answer = thread, answer
            thread, answer = self._thread, self._answer
        thread.join(self.seconds)
        return answer == [True]

    @staticmethod
    def _run(check: Callable[[], bool], answer: List[bool]) -> None:
        try:
            answer.append(check() is True)
        except Exception:  # noqa: BLE001 - whatever went wrong, it did not answer
            answer.append(False)


def _ready_checks(app: Any) -> Dict[str, _Bounded]:
    with _READY_LOCK:
        checks = getattr(app, "_ready_checks", None)
        if checks is None:
            checks = {"database": _Bounded(READY_DATABASE_SECONDS),
                      "engine": _Bounded(READY_ENGINE_SECONDS)}
            app._ready_checks = checks
    return checks


def _database_answers(app: Any) -> bool:
    """A read of one row on a connection of its own: each check runs on a new thread,
    and the store opens the database once for every thread."""
    app.store.get_setting(READY_SETTING, None)
    return True


def _engine_answers(app: Any) -> bool:
    """The engine's own cheap health call. A server without an engine has none to ask."""
    engine = getattr(app, "engine", None)
    alive = getattr(engine, "health", None)
    return engine is None or not callable(alive) or bool(alive())


def readyz(app: Any, request: Request) -> Any:
    """Readiness for load balancers and container probes. Ready when the database opens
    and the search engine answers its health call, each within its bound: two seconds,
    or what `TRAILGREP_READY_DATABASE_SECONDS` and `TRAILGREP_READY_ENGINE_SECONDS`
    say. Otherwise the answer is 503 with one word: `database`, `engine`, or `threads`
    when the process could not start the thread of a check. It needs
    no sign-in and says nothing else, a hung engine holds it no longer than the bound,
    and a process of every role answers it, a worker too."""
    checks = _ready_checks(app)
    for part, check in (("database", _database_answers), ("engine", _engine_answers)):
        found = checks[part].ok(lambda check=check: check(app))
        if found is not True:
            # None: the check was not made at all. The probe still gets its answer.
            body = {"status": "not ready", "reason": "threads" if found is None else part}
            return Response(503, json.dumps(body).encode("utf-8"))
    return {"status": "ready"}


def status(app: Any, request: Request) -> Any:
    """The state of the engine, the sources, the rules, the sinks and the server's own
    parts, for the caller's permissions."""
    from trailgrep.server.home import status as build
    return build(app, request)


def home(app: Any, request: Request) -> Any:
    """One response with every Home panel the caller may see. A panel whose service is
    not running is null and `reasons` says why."""
    from trailgrep.server.home import home as build
    return build(app, request)


def metrics(app: Any, request: Request) -> Any:
    """Requests by route and status, latency, ingest, queries, alerts, sink deliveries,
    scheduler lag and engine reachability, in the Prometheus text format. A monitoring
    system may send the metrics token (`TRAILGREP_METRICS_TOKEN`) as a bearer token instead
    of signing in.

    The page is one for the whole server: it counts every alert, every event that was
    ingested or read by a query and every audit event, whatever index they are of. So
    a caller who signed in reads it only when their data scope hides nothing; one whose
    roles show them a part of the data is refused, as for a figure of a whole index.
    The built-in indexes are a part of the data: an alert that the audit log made is
    counted here too, so the caller must read each of them (`Visibility.as_stored`)."""
    from trailgrep.server.visibility import Visibility
    if not Visibility.of(request).as_stored:
        raise ApiError.forbidden(
            "The metrics page counts the alerts and the events of the whole server, and "
            "your role shows you a part of the data, so the page is not shown to you. "
            "Ask someone whose role reads all of it, or let the monitoring system read "
            "the page with the metrics token.", reason="data_scope")
    registry = getattr(app, "metrics", None)
    if registry is None:
        raise ApiError.unavailable("This server keeps no metrics.", "service_unavailable")
    from trailgrep.server.metrics import page
    return page(registry)


def openapi(app: Any, request: Request) -> Any:
    """This API as an OpenAPI 3 document: every path and method the server registers,
    with its permission as `x-permission`. Any signed-in caller may read it."""
    from trailgrep.server.openapi import document_for
    return document_for(app)


def _secret_limit(request: Request) -> int:
    given = (getattr(request, "query", None) or {}).get("limit")
    if given in (None, ""):
        return 500
    try:
        limit = int(given)
    except (TypeError, ValueError):
        limit = 0
    if not 1 <= limit <= 5000:
        raise ApiError.bad_request("`limit` must be a whole number from 1 to 5000.",
                                   field="limit")
    return limit


def secrets_status(app: Any, request: Request) -> Any:
    """Which encryption key each stored secret is under: the id of the current key, the
    ids of the earlier keys the server was started with, how many stored values are
    under each, and the values that still wait for a rotation (`items`, at most
    `limit`, 500 unless given). A key id is a fingerprint of a key. No secret and no key
    is in the answer."""
    return app.store.secret_status(_secret_limit(request))


def restore_acknowledge(app: Any, request: Request) -> Any:
    """Say that the API keys, users and roles of this workspace were looked at after a
    restore that left them as of the backup (`trailgrep restore` into a data directory
    without the store of that workspace, or with `--credentials-as-of-backup`). Until
    then `GET /v1/status` is `degraded` with the reason `restore.access`, and health
    lists the part `credentials` as not settled. After a restore into a data directory
    without that store the credentials of the backup are held (an API key, a password,
    a single sign-on connection and a SCIM token of the backup is refused with 401
    `credentials_held`), and this call is their release. So it is made with a
    credential that is not held: the administrator key of the environment
    (`TRAILGREP_ADMIN_API_KEY`) or one made since the restore; on the server,
    `trailgrep admin acknowledge-restore` needs none. What was deleted while they were
    held stays deleted. The body is empty. Answers `acknowledged` (false, with nothing
    changed, when nothing waited, so the call is safe to repeat) and `restore`: what
    the last restore did with access, with `held` and, after a release, `released`,
    the number of API keys, users, SCIM tokens and single sign-on connections it let
    in; null on a workspace that was not restored. The audit log gets
    `workspace.restore_acknowledged` with who did it and the same numbers."""
    from trailgrep.server import restoreaccess
    done = restoreaccess.acknowledge(app.store, request.principal)
    if not done["acknowledged"]:
        request.audited = True  # type: ignore[attr-defined]  # nothing happened
    return done


def secrets_rotate(app: Any, request: Request) -> Any:
    """Re-encrypt every stored secret with the current key (`TRAILGREP_SECRET_KEY`). Run it
    after starting the server with the new key in `TRAILGREP_SECRET_KEY` and the previous
    one in `TRAILGREP_SECRET_KEY_OLD`. The body is empty: a key is never sent to the API.
    Answers `rotated`, the number of values rewritten (0 when all were current, so the
    call is safe to repeat), and the state afterwards. It is refused, and nothing is
    changed, when no key is set (`secret_key_missing`) or when a stored value is under
    a key the server was not given (`old_key_missing`)."""
    from trailgrep.store.errors import SecretError
    store = app.store
    before = store.secret_status(1)
    if not before["key_set"]:
        app.audit(request, "secrets.rotate", None,
                  {"reason": "TRAILGREP_SECRET_KEY is not set"}, "failure")
        raise ApiError.conflict(
            "TRAILGREP_SECRET_KEY is not set, so no secret is stored encrypted and there is "
            "nothing to rotate.", "secret_key_missing")
    if before["unreadable"]:
        missing = sorted(row["key_id"] for row in before["keys"]
                         if row["state"] == "unreadable")
        app.audit(request, "secrets.rotate", None,
                  {"reason": "a stored secret is under a key the server was not given",
                   "missing_key_ids": missing, "values": before["unreadable"]}, "failure")
        raise ApiError.conflict(
            "%d stored secret%s under a key this server was not started with (key id %s). "
            "Nothing was changed. Put that key in TRAILGREP_SECRET_KEY_OLD, restart, and "
            "rotate again." % (before["unreadable"],
                               " is" if before["unreadable"] == 1 else "s are",
                               ", ".join(missing)),
            "old_key_missing", missing_key_ids=missing)
    try:
        rotated = store.rotate_secrets(actor=request.principal)
    except SecretError as err:
        app.audit(request, "secrets.rotate", None,
                  {"reason": str(getattr(err, "message", None) or err)}, "failure")
        raise ApiError.conflict(
            "A stored secret cannot be read with the keys given, so nothing was "
            "changed: %s." % (getattr(err, "message", None) or err), "secret_unreadable")
    if rotated:
        request.audited = True  # type: ignore[attr-defined]  # the store recorded it
    else:
        app.audit(request, "secrets.rotate", None,
                  {"values": 0, "key_id": before["key_id"]})
    after = store.secret_status(1)
    return {"rotated": rotated, "key_id": after["key_id"],
            "old_key_ids": after["old_key_ids"],
            "old_keys_still_needed": bool(after["old"] or after["unreadable"]),
            "status": {key: after[key] for key in (
                "values", "current", "old", "unreadable", "references", "needs_rotation")}}
