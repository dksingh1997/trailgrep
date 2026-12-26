"""Demo data. The logic is in `trailgrep.demo`.

    GET    /v1/demo        whether the demo is loaded, its summary and, while it is
                           being loaded, how far that is
    POST   /v1/demo/seed   load the demo; body {"days", "events", "seed", "wait"}
    DELETE /v1/demo        remove what loading the demo made

Loading the default size takes a minute or two, so `POST /v1/demo/seed` starts the work
and answers 202 at once; poll `GET /v1/demo` until `state` is `ready`. With `"wait": true`
the request returns when the demo is loaded (the command line uses that). Loading a demo
that is already there changes nothing and answers 200.

`state` is the one thing to read: `absent`, `seeding`, `ready` or `failed`. `present` is
true exactly when `state` is `ready`, never while the demo is being loaded.

`DELETE /v1/demo` answers `{"removed": {kind: count}, "left": [...], "line": "..."}`:
what was removed, what stays behind with the reason (the demo's documents in the
built-in indexes, which take no deletions), and one sentence that says both.

Reading needs `health:read`, which every role has, so that anyone can see that they are
looking at demo data. Loading and removing need `settings:write`.
"""

import threading
import weakref
from typing import Any, Dict, Optional

from trailgrep import demo
from trailgrep.api import ApiError, Response

READ = "health:read"
WRITE = "settings:write"
MAX_DAYS = 30
MAX_EVENTS = 2000000

# What a load that runs outside its request is doing, per app. An entry remembers which
# app it belongs to, so that a later app at the same address does not inherit it.
_runs: Dict[int, Dict[str, Any]] = {}
_runs_lock = threading.Lock()


def _owner(app: Any) -> Any:
    try:
        return weakref.ref(app)
    except TypeError:
        return lambda: app


def _run(app: Any) -> Optional[Dict[str, Any]]:
    """The app's run, if it has one. Call with `_runs_lock` held."""
    run = _runs.get(id(app))
    if run is not None and run["app"]() is not app:
        del _runs[id(app)]
        return None
    return run


def register(router: Any) -> None:
    router.get("/v1/demo", get_demo, permission=READ)
    router.post("/v1/demo/seed", seed_demo, permission=WRITE, audit="demo.seed")
    router.delete("/v1/demo", remove_demo, permission=WRITE, audit="demo.remove")


def _view(app: Any) -> Dict[str, Any]:
    out = demo.status(app)
    out["progress"] = out["error"] = None
    if out["present"]:
        return out      # the stored state decides: loaded and complete, whatever a run says
    with _runs_lock:
        run = dict(_run(app) or {})
    if run.get("running"):
        out["state"], out["progress"] = "seeding", run.get("progress")
    elif run.get("error"):
        out["state"], out["error"] = "failed", run["error"]
    return out


def get_demo(app: Any, request: Any) -> Any:
    return _view(app)


def _number(body: Dict[str, Any], name: str, default: int, low: int, high: int) -> int:
    value = body.get(name, default)
    if isinstance(value, bool) or not isinstance(value, int) or not low <= value <= high:
        raise ApiError.bad_request("`%s` must be a whole number from %d to %d."
                                   % (name, low, high), field=name)
    return value


def _problem(err: demo.DemoError) -> ApiError:
    if err.code == "demo_busy":
        return ApiError.conflict(str(err), "demo_busy")
    if err.code == "no_data_dir":
        return ApiError.unavailable(str(err), "no_data_dir")
    return ApiError(500, err.code, str(err))


def seed_demo(app: Any, request: Any) -> Any:
    body = request.json_object(required=False)
    unknown = sorted(set(body) - {"days", "events", "seed", "wait"})
    if unknown:
        raise ApiError.bad_request("Unknown field `%s`. The demo is loaded with days, events, "
                                   "seed and wait." % unknown[0], field=unknown[0])
    options = {"days": _number(body, "days", 14, 1, MAX_DAYS),
               "events": _number(body, "events", 200000, 2000, MAX_EVENTS),
               "seed": _number(body, "seed", 1, 0, 2 ** 31)}
    wait = body.get("wait", False)
    if not isinstance(wait, bool):
        raise ApiError.bad_request("`wait` must be true or false.", field="wait")
    if demo.status(app)["present"]:
        return _view(app)
    try:
        demo.data_dir(app)
    except demo.DemoError as err:
        raise _problem(err)
    with _runs_lock:
        busy = bool((_run(app) or {}).get("running"))
        if not busy:
            run = _runs[id(app)] = {"app": _owner(app), "running": True,
                                    "progress": {"stage": "starting"}, "error": None}
    if busy:                      # a load is already running: report it, start nothing
        return Response.json(_view(app), status=202)

    def work() -> None:
        try:
            demo.seed(app, progress=lambda update: run.update(
                progress={name: value for name, value in update.items()
                          if name != "summary"}), **options)
        except Exception as err:  # noqa: BLE001 - kept for GET /v1/demo to show
            run["error"] = "%s: %s" % (type(err).__name__, err)
            app.log("demo: loading failed: %s" % run["error"])
            if wait:
                raise
        finally:
            run["running"] = False

    if wait:
        try:
            work()
        except demo.DemoError as err:
            raise _problem(err)
        return _view(app)
    threading.Thread(target=work, name="trailgrep-demo-seed", daemon=True).start()
    return Response.json(_view(app), status=202)


def remove_demo(app: Any, request: Any) -> Any:
    with _runs_lock:
        if (_run(app) or {}).get("running"):
            raise ApiError.conflict("The demo is being loaded right now. Remove it when that "
                                    "has finished.", "demo_busy")
        _runs.pop(id(app), None)
    try:
        return demo.unseed(app)
    except demo.DemoError as err:
        raise _problem(err)
