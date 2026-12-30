"""Rule packs shipped with the product. The logic is in `trailgrep.rulepacks.packs`.

    GET  /v1/rule-packs               every pack with its installation state
    GET  /v1/rule-packs/{id}          one pack and a summary of each of its rules
    POST /v1/rule-packs/{id}/install  install or upgrade; body {"status", "force"}
    POST /v1/rule-packs/{id}/status   give every rule of the pack one status; body {"status"}
    GET    /v1/rule-packs/{id}/maintenance-windows          ?ended=true adds the ones that are over
    POST   /v1/rule-packs/{id}/maintenance-windows          {"start"?, "end" or "duration", "reason"}
    DELETE /v1/rule-packs/{id}/maintenance-windows/{wid}

A maintenance window mutes every rule that was installed from the pack between two times:
the rules are still evaluated and their detections recorded (marked `muted`), but no alert
is opened and nothing is delivered. Muting a pack that has an active rule, and ending such
a window, needs `rules:promote`, like pausing an active rule; otherwise `rules:write`.

Reading needs `rules:read`. Installing needs `rules:write`, which is enough to bring a
pack in as staging or paused rules, the same as writing those rules by hand. Installing
rules as `active` needs `rules:promote` as well, and so do turning a whole pack on,
pausing a pack that has an active rule, and sending a pack that has an active or a paused
rule back to staging. A caller without `rules:promote` who upgrades a pack sees the
active rules that the upgrade rewrites go back to staging.

Every pack is listed with `update_available` and `update` (`{"new", "changed",
"removed"}`), counted from the content of the rules, so a pack that changed without a new
version number still says so. An upgrade takes out the rules the pack no longer ships: a
rule nobody edited is deleted (`removed` in the answer), an edited one is kept and paused
(`kept_modified`). Deleting a rule that is not in staging and pausing an active rule
need `rules:promote` here as everywhere; without it such a rule is left untouched and
named under `needs_promote`.

The folder with the packs is `config["rules_dir"]`, else `TRAILGREP_RULES_DIR`, else the
`rules` folder of the checkout.
"""

from typing import Any, Dict, List, Optional

from trailgrep.api import ApiError
from trailgrep.rulepacks import packs

READ = "rules:read"
WRITE = "rules:write"
PROMOTE = "rules:promote"


def register(router: Any) -> None:
    router.get("/v1/rule-packs", list_rule_packs, permission=READ)
    router.get("/v1/rule-packs/{id}", get_rule_pack, permission=READ)
    router.post("/v1/rule-packs/{id}/install", install_rule_pack, permission=WRITE,
                audit="rule_pack.install")
    router.post("/v1/rule-packs/{id}/status", set_rule_pack_status, permission=WRITE,
                audit="rule_pack.status")
    router.get("/v1/rule-packs/{id}/maintenance-windows", list_pack_windows, permission=READ)
    router.post("/v1/rule-packs/{id}/maintenance-windows", create_pack_window,
                permission=WRITE, audit="rule_pack.mute")
    router.delete("/v1/rule-packs/{id}/maintenance-windows/{wid}", delete_pack_window,
                  permission=WRITE, audit="rule_pack.unmute")


def _root(app: Any) -> Optional[str]:
    config = getattr(app, "config", None) or {}
    return config.get("rules_dir") or None


def _problem(err: packs.PackError) -> ApiError:
    if err.code == "not_found":
        return ApiError.not_found("rule pack")
    if err.code == "not_installed":
        return ApiError.conflict(str(err), "not_installed")
    return ApiError(500, "rule_pack_invalid", "The rule pack cannot be read: %s" % err)


def list_rule_packs(app: Any, request: Any) -> Any:
    try:
        return {"items": packs.pack_status(app.store, _root(app)), "next": None}
    except packs.PackError as err:
        raise _problem(err)


def get_rule_pack(app: Any, request: Any) -> Any:
    try:
        detail = packs.pack_detail(app.store, request.params["id"], _root(app))
    except packs.PackError as err:
        raise _problem(err)
    if isinstance(detail, dict):
        detail["lookup_tables"] = _pack_tables(app, request.params["id"])
    tuning = _tuning(app, required=False)
    if tuning is not None and isinstance(detail, dict):
        from trailgrep.detect.tuning import window_view
        now = app.now()
        windows = tuning.windows_of_pack(request.params["id"])
        detail["maintenance_windows"] = [window_view(window, now) for window in windows]
        detail["muted"] = any(window["start"] <= now < window["end"] for window in windows)
    return detail


def install_rule_pack(app: Any, request: Any) -> Any:
    body = request.json_object(required=False)
    unknown = sorted(set(body) - {"status", "force", "activate"})
    if unknown:
        raise ApiError.bad_request("Unknown field: %s. Send status, force and activate only."
                                   % ", ".join(unknown), field=unknown[0])
    status = body.get("status", "staging")
    if status not in packs.RULE_STATUSES:
        raise ApiError.bad_request("status must be one of %s." % ", ".join(packs.RULE_STATUSES),
                                   field="status")
    force = body.get("force", False)
    if not isinstance(force, bool):
        raise ApiError.bad_request("force must be true or false.", field="force")
    activate = body.get("activate", False)
    if not isinstance(activate, bool):
        raise ApiError.bad_request("activate must be true or false.", field="activate")
    if activate and status != "active":
        raise ApiError.bad_request("activate turns the whole pack on; send status active "
                                   "with it.", field="activate")
    can_promote = bool(request.access.allowed(PROMOTE))
    if status == "active" and not can_promote:
        raise ApiError.forbidden("Installing rules as active needs the permission "
                                 "rules:promote. Install them as staging instead.",
                                 needs=[PROMOTE])
    try:
        result = packs.install_pack(app.store, request.params["id"], status=status,
                                    actor=request.principal, force=force, root=_root(app),
                                    can_promote=can_promote, now=app.now(),
                                    tuned=lambda rule_id: rule_id in _tuned_rules(app))
        if activate:
            # An install keeps the status of rules that are there already. `activate`
            # is "turn this pack on" in one call: those are made active as well.
            turned = packs.set_pack_status(app.store, request.params["id"], "active",
                                           actor=request.principal, can_promote=can_promote,
                                           root=_root(app), now=app.now())
            result["activated"] = turned
    except packs.PackError as err:
        raise _problem(err)
    result["lookup_tables"] = _ensure_tables(app, request, request.params["id"])
    _reload_detections(app, request, "pack %s %s" % (request.params["id"],
                                                     result.get("version") or "install"))
    return result


def set_rule_pack_status(app: Any, request: Any) -> Any:
    """Turn a whole pack on, back to staging, or pause it."""
    body = request.json_object()
    unknown = sorted(set(body) - {"status"})
    if unknown:
        raise ApiError.bad_request("Unknown field: %s. Send status only." % ", ".join(unknown),
                                   field=unknown[0])
    status = body.get("status")
    if status not in packs.RULE_STATUSES:
        raise ApiError.bad_request("status must be one of %s." % ", ".join(packs.RULE_STATUSES),
                                   field="status")
    can_promote = bool(request.access.allowed(PROMOTE))
    if status == "active" and not can_promote:
        raise ApiError.forbidden("Making rules active needs the permission rules:promote.",
                                 needs=[PROMOTE])
    try:
        result = packs.set_pack_status(app.store, request.params["id"], status,
                                       actor=request.principal, can_promote=can_promote,
                                       root=_root(app), now=app.now())
    except packs.PackError as err:
        raise _problem(err)
    except PermissionError as err:
        # `packs.Refused` says which of the two it is: a pause, or a way back to staging.
        raise ApiError.forbidden(getattr(err, "message", None) or "Pausing a pack that has "
                                 "an active rule needs the permission rules:promote.",
                                 needs=[PROMOTE])
    _reload_detections(app, request, "pack %s set to %s" % (request.params["id"], status))
    return result


def _tuned_rules(app: Any) -> List[str]:
    """The rules that have a severity or dedup override. An upgrade treats them as
    edited, so it keeps one that the pack no longer ships instead of deleting it."""
    tuning = _tuning(app, required=False)
    try:
        return sorted(tuning.state.overrides()) if tuning is not None else []
    except Exception:  # noqa: BLE001 - without the list, only stored edits count
        return []


def _reload_detections(app: Any, request: Any = None, change: Optional[str] = None) -> None:
    """Tell a running detection service that the stored rules changed, by whom and how,
    so that it keeps the new rule bodies as versions made by the caller. Without a
    service, the rules are picked up when it starts."""
    service = (getattr(app, "services", None) or {}).get("detect")
    changed = getattr(service, "rules_changed", None)
    reload = getattr(service, "reload", None)
    try:
        if callable(changed):
            changed(getattr(request, "principal", None), change)
        elif callable(reload):
            reload(force=True)
    except Exception as err:  # noqa: BLE001 - the install itself succeeded
        log = getattr(app, "log", None)
        if callable(log):
            log("rule pack installed, but the detection service did not reload: %s" % err)


# ---------------------------------------------------------------------- lookup tables


def _declared_tables(app: Any, pack_id: str) -> List[Dict[str, Any]]:
    """The lookup tables the pack's rules read, as its `pack.yaml` declares them."""
    from trailgrep.detect import packtables
    try:
        return packtables.declared(packs.load_pack(pack_id, _root(app))["path"])
    except (packs.PackError, packtables.PackTablesError):
        return []


def _lookups(app: Any) -> Any:
    return (getattr(app, "services", None) or {}).get("lookups")


def _pack_tables(app: Any, pack_id: str) -> List[Dict[str, Any]]:
    """The pack's lookup tables with what they are now: `ok`, `empty` or `missing`."""
    from trailgrep.detect.packtables import table_state
    lookups = _lookups(app)
    return [dict(table, state=table_state(lookups, table["name"]))
            for table in _declared_tables(app, pack_id)]


def _ensure_tables(app: Any, request: Any, pack_id: str) -> Dict[str, Any]:
    """Create, empty, the lookup tables the pack provides and that are missing. That is
    a write to lookup tables, so it is done only for a caller who may write them; for
    anyone else the tables are named, and the rules that read them wait."""
    from trailgrep.detect import packtables
    tables = _declared_tables(app, pack_id)
    lookups = _lookups(app)
    if not tables:
        return {"created": [], "existing": [], "waiting": [], "errors": []}
    if lookups is None or not request.access.allowed("lookups:write"):
        state = packtables.ensure(None, tables)
        state["waiting"] = [table["name"] for table in tables
                            if packtables.table_state(lookups, table["name"]) == "missing"]
        state["existing"] = [table["name"] for table in tables
                             if table["name"] not in state["waiting"]]
        if state["waiting"] and lookups is not None:
            state["note"] = ("Creating the lookup tables of this pack needs the permission "
                             "lookups:write. The rules that read them wait until they exist.")
        return state
    return packtables.ensure(lookups, tables, request.principal)


# ---------------------------------------------------------------------- maintenance windows


def _tuning(app: Any, required: bool = True) -> Any:
    """The overrides and maintenance windows of the detect service."""
    if required:
        return app.service("detect").tuning
    return getattr((getattr(app, "services", None) or {}).get("detect"), "tuning", None)


def _known_pack(app: Any, pack_id: str) -> None:
    """404 for an id that is neither a shipped pack nor one with installed rules."""
    try:
        packs.load_pack(pack_id, _root(app))
    except packs.PackError as err:
        if err.code != "not_found" or not _tuning(app).pack_rules(pack_id):
            raise _problem(err)


def list_pack_windows(app: Any, request: Any) -> Any:
    from trailgrep.detect.tuning import window_view
    pack_id = request.params["id"]
    _known_pack(app, pack_id)
    now = app.now()
    items = [window_view(window, now) for window in
             _tuning(app).windows_of_pack(pack_id, request.bool_query("ended"))]
    return {"items": items, "total": len(items), "next": None}


def create_pack_window(app: Any, request: Any) -> Any:
    from trailgrep.api import Response
    from trailgrep.detect.tuning import window_view
    pack_id = request.params["id"]
    _known_pack(app, pack_id)
    window = _tuning(app).add_window("pack", pack_id, request.json_object(), request.principal,
                                     bool(request.access.allowed(PROMOTE)))
    shown = window_view(window, app.now())
    app.audit(request, "rule_pack.mute", {"kind": "rule_packs", "id": pack_id},
              {"window_id": shown["id"], "start": shown["start"], "end": shown["end"],
               "reason": shown["reason"], "rules": len(_tuning(app).pack_rules(pack_id))})
    return Response.created(shown)


def delete_pack_window(app: Any, request: Any) -> Any:
    from trailgrep.detect.tuning import window_view
    pack_id = request.params["id"]
    window = _tuning(app).delete_window("pack", pack_id, request.params["wid"],
                                        bool(request.access.allowed(PROMOTE)))
    shown = window_view(window, app.now())
    app.audit(request, "rule_pack.unmute", {"kind": "rule_packs", "id": pack_id},
              {"window_id": shown["id"], "start": shown["start"], "end": shown["end"],
               "ended_early": bool(window.get("ended"))})
    return {"deleted": not window.get("ended"), "ended": bool(window.get("ended")),
            "id": shown["id"], "end": shown["end"]}
