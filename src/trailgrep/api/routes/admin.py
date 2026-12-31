"""Administration: users, roles, API keys, settings, single sign-on, sessions, audit, usage.

    GET/POST /v1/users, GET/PATCH/DELETE /v1/users/{id}
    GET/POST /v1/roles, GET/PUT/DELETE /v1/roles/{id}
    GET/POST /v1/api-keys, DELETE /v1/api-keys/{id}          the key is shown once
    GET /v1/api-keys?unused_days=N&created_by=usr_...        stale keys; keys someone made
    GET/POST /v1/service-accounts, GET/PUT/DELETE /v1/service-accounts/{id}
    GET/POST /v1/service-accounts/{id}/keys                  the key is shown once
    DELETE /v1/service-accounts/{id}/keys/{key_id}
    GET /v1/settings, GET/PUT/DELETE /v1/settings/{name}
    GET/POST /v1/sso-connections, GET/PUT/DELETE /v1/sso-connections/{id}
    GET/POST /v1/scim-tokens, DELETE /v1/scim-tokens/{id}    the token is shown once
    GET /v1/sessions, DELETE /v1/sessions/{id}
    GET/DELETE /v1/users/{id}/sessions                       one user's sessions
    POST /v1/users/{id}/mfa/reset                            a lost authenticator
    GET /v1/audit?start=&end=&actor=&action=&outcome=&limit=
    GET /v1/usage?start=&end=&by=day

Everyone may list and revoke their own API keys and sessions; the handlers check the
owner, because the route permission cannot.

Every write here is a store change, and the store writes the audit event for a change in
the same transaction, with the actor, the target and what changed. So these handlers ask
the server not to add its own event for the request (`_stored`): one change, one event.

A handler that looks at what is stored and then writes does both in ONE store
transaction, and reads what it decides on inside it: is another administrator left, does
the role still give what the caller sent, does anybody hold the role. The transaction
takes the write lock of the database, so two such requests take turns, between the
threads of one server process and between the processes that share a data directory.
The second one decides on what the first one left, never on a copy read before it.

Who the caller is belongs to what is stored. The permission of a route is checked
before its handler asks for the write lock, so EVERY handler here that writes asks
again as the first statement inside its transaction (`_still_allowed`, `_caller_now`):
a caller who was disabled, signed out or stripped of the right while the request waited
for its turn changes nothing. A handler added here needs the same two lines; the test
of the route table fails for one that has no row.

A request that is refused inside such a transaction leaves nothing of what it had
written, and still leaves its audit event (`_deciding`).
"""

import functools
from contextlib import contextmanager
from typing import Any, Callable, Dict, Iterator, List, Mapping, Optional, Sequence

from trailgrep.api import ApiError, Request, Response
from trailgrep.auth.firstrun import ADMINISTRATOR, PERSON, SETUP
from trailgrep.auth.permissions import BUILTIN_ROLES
from trailgrep.auth.roleuse import RoleUse
from trailgrep.auth.roleuse import describe as describe_role_use
from trailgrep.store import ValidationError, VersionConflictError
from trailgrep.server.identity import (key_view, listing, page_args, record_view, role_body,
                                    role_body_problem, role_view,
                                    session_view, store_page, user_view)

_USER_FIELDS = ("roles", "active", "status", "password", "email", "name", "display_name",
                "unlock", "version")
_NEW_USER_FIELDS = ("username", "email", "password", "roles", "name", "display_name", "type")
_NEW_KEY_FIELDS = ("name", "roles", "user_id", "expires_at", "expires_in_days",
                   "allowed_cidrs")
_SERVICE_ACCOUNT_FIELDS = ("name", "description", "roles", "scope", "enabled")
_SERVICE_KEY_FIELDS = ("name", "roles", "expires_at", "expires_in_days", "allowed_cidrs")


def _stored(handler: Callable[[Any, Request], Any]) -> Callable[[Any, Request], Any]:
    """A write whose audit event the store has already written."""
    @functools.wraps(handler)
    def run(app: Any, request: Request) -> Any:
        result = handler(app, request)
        request.audited = True  # type: ignore[attr-defined]
        return result
    return run


@contextmanager
def _deciding(app: Any, request: Request) -> Iterator[None]:
    """The one store transaction of a handler that reads, decides and writes.

    A refusal undoes everything the request wrote, and must still be in the audit log:

    - a refusal of the grant ceiling keeps its own event, with what was asked and why
      (`GrantCeiling.deciding`);
    - the store marks a request as audited when it writes the event of the route's
      own action. When that write is undone with the rest, the mark goes too, so the
      server writes its event for a refused request as it does for any other.
    """
    marked = getattr(request, "audited", False)
    try:
        with app.auth.ceiling.deciding():
            yield
    except BaseException:
        request.audited = marked  # type: ignore[attr-defined]
        raise


def _keeping_admins(handler: Callable[[Any, Request], Any],
                    settings: Optional[Sequence[str]] = None
                    ) -> Callable[[Any, Request], Any]:
    """A write that can take the `admin` role, or the way in, from accounts it does not
    name: the role mapping of SCIM (the setting `scim`), a single sign-on connection
    that is turned off, deleted or pointed at another provider.

    The handler runs inside one store transaction. Who administers the workspace is
    looked at before the change and again after it, and a change that leaves no
    administrator is undone and answered 409 `last_admin` (`FirstRun.keeping`).
    `settings`: only the settings with these names are guarded; the others go
    straight to the handler."""
    @functools.wraps(handler)
    def keeping_admins(app: Any, request: Request) -> Any:
        if settings is not None and request.params.get("name") not in settings:
            return handler(app, request)
        with _deciding(app, request):
            with app.auth.firstrun.keeping():
                return handler(app, request)
    return keeping_admins


def _caller_now(app: Any, request: Request) -> Any:
    """What the caller may do as it is stored at this moment. 401 when the account
    was disabled or deleted, the session ended or the key revoked since the request
    was let in."""
    access = app.access.context(request.principal)
    if not access.live:
        raise ApiError.unauthenticated(
            "This account or key is no longer active. Sign in again.")
    return access


def _still_allowed(app: Any, request: Request, permission: str,
                   resource: Any = None) -> None:
    """Ask the caller's right again, as the first statement inside the transaction.

    The permission of a route is checked before its handler asks for the write lock.
    A request that waits for its turn behind the one that disables its caller, ends
    their session, revokes their key or takes the right away was let in on what was
    stored before. With the write lock held the answer is the one that holds: 401
    when the caller is no longer active, 403 when the right is gone, and nothing is
    changed. The server writes the audit event of the 403, as it does at the door.

    resource: for `keys:manage`, the user the key belongs to; everyone may manage
    their own keys while the workspace allows that (`self_service_keys`)."""
    if not _caller_now(app, request).allowed(permission, resource):
        raise ApiError.forbidden(
            "You no longer hold the permission %s: it was taken away while this request "
            "waited for its turn." % permission, needs=[permission])


def _same_version(record: Any, version: Any, what: str) -> None:
    """Compare the `version` a caller sent with the record read inside the write."""
    if version is None:
        return
    if isinstance(version, bool) or not isinstance(version, int):
        raise ValidationError("version must be an integer", field="version")
    if version != record.version:
        raise VersionConflictError(
            "%s %s was changed by someone else: you sent version %d, the current "
            "version is %d; read it again and retry"
            % (what, record.id, version, record.version),
            expected=version, actual=record.version)


def register(router: Any) -> None:
    users, config = "users:manage", "settings:write"
    router.get("/v1/users", list_users, permission="users:read")
    router.post("/v1/users", _stored(create_user), permission=users, audit="user.create")
    router.get("/v1/users/{id}", get_user, permission="users:read")
    router.patch("/v1/users/{id}", _stored(update_user), permission=users,
                 audit="user.update")
    router.delete("/v1/users/{id}", _stored(delete_user), permission=users,
                  audit="user.delete")

    router.get("/v1/roles", list_roles, permission="users:read")
    router.post("/v1/roles", _stored(create_role), permission=users, audit="role.create")
    router.get("/v1/roles/{id}", get_role, permission="users:read")
    router.put("/v1/roles/{id}", _stored(update_role), permission=users,
               audit="role.update")
    router.delete("/v1/roles/{id}", _stored(delete_role), permission=users,
                  audit="role.delete")

    router.get("/v1/api-keys", list_keys)
    router.post("/v1/api-keys", _stored(create_key), audit="api_key.create")
    router.delete("/v1/api-keys/{id}", _stored(revoke_key), audit="api_key.revoke")

    router.get("/v1/service-accounts", list_service_accounts, permission="users:read")
    router.post("/v1/service-accounts", _stored(create_service_account), permission=users,
                audit="service_account.create")
    router.get("/v1/service-accounts/{id}", get_service_account, permission="users:read")
    router.put("/v1/service-accounts/{id}", _stored(update_service_account),
               permission=users, audit="service_account.update")
    router.delete("/v1/service-accounts/{id}", _stored(delete_service_account),
                  permission=users, audit="service_account.delete")
    router.get("/v1/service-accounts/{id}/keys", list_service_account_keys,
               permission="keys:read")
    router.post("/v1/service-accounts/{id}/keys", _stored(create_service_account_key),
                permission="keys:manage", audit="api_key.create")
    router.delete("/v1/service-accounts/{id}/keys/{key_id}",
                  _stored(revoke_service_account_key), permission="keys:manage",
                  audit="api_key.revoke")

    router.get("/v1/settings", list_settings, permission="settings:read")
    router.get("/v1/settings/{name}", get_setting, permission="settings:read")
    # The setting `scim` holds the role mapping of SCIM, which can give `admin`.
    router.put("/v1/settings/{name}", _stored(_keeping_admins(put_setting, ("scim",))),
               permission=config, audit="setting.update")
    router.delete("/v1/settings/{name}",
                  _stored(_keeping_admins(delete_setting, ("scim",))), permission=config,
                  audit="setting.delete")

    router.get("/v1/sso-connections", list_sso, permission="settings:read")
    router.post("/v1/sso-connections", _stored(create_sso), permission=config,
                audit="sso_connection.create")
    router.get("/v1/sso-connections/{id}", get_sso, permission="settings:read")
    router.put("/v1/sso-connections/{id}", _stored(_keeping_admins(update_sso)),
               permission=config, audit="sso_connection.update")
    router.delete("/v1/sso-connections/{id}", _stored(_keeping_admins(delete_sso)),
                  permission=config, audit="sso_connection.delete")

    router.get("/v1/scim-tokens", list_scim_tokens, permission="settings:read")
    router.post("/v1/scim-tokens", _stored(create_scim_token), permission=config,
                audit="scim_token.create")
    router.delete("/v1/scim-tokens/{id}", _stored(revoke_scim_token), permission=config,
                  audit="scim_token.revoke")

    router.get("/v1/sessions", list_sessions)
    router.delete("/v1/sessions/{id}", _stored(revoke_session), audit="session.revoke")
    router.get("/v1/users/{id}/sessions", list_user_sessions, permission="users:read")
    router.delete("/v1/users/{id}/sessions", _stored(revoke_user_sessions),
                  permission=users, audit="session.revoke")
    router.post("/v1/users/{id}/mfa/reset", _stored(reset_user_mfa), permission=users,
                audit="mfa.reset")

    router.get("/v1/audit", audit_log, permission="audit:read")
    router.get("/v1/usage", usage, permission="usage:read")


_KEY_HINTS = {"role": "roles", "expires": "expires_at", "expiry": "expires_at",
              "expires_in": "expires_in_days", "ttl_days": "expires_in_days",
              "days": "expires_in_days", "user": "user_id", "owner": "user_id",
              "mail": "email", "display": "display_name", "pass": "password"}


def _only(body: Mapping[str, Any], allowed: Any, what: str) -> None:
    """Refuse a body that carries a field `what` does not have.

    These bodies decide who may do what and for how long. A misspelt field that was dropped
    without a word (`role` for `roles`, `expires` for `expires_at`) would give more than was
    asked for, so it is a fault and nothing is saved."""
    for key in body:
        if key in allowed:
            continue
        hint = _KEY_HINTS.get(str(key).lower())
        if hint in allowed:
            tail = "did you mean %s?" % hint
        else:
            tail = "the fields are %s." % ", ".join(sorted(allowed))
        raise ApiError.bad_request("%s is not a field of %s; %s Nothing was saved."
                                   % (key, what, tail), "unknown_field", field=str(key))


def _deleted(ident: str) -> Dict[str, Any]:
    return {"deleted": True, "id": ident}


def _names(app: Any) -> Dict[str, str]:
    """User id to a display name, for the owner column of keys and sessions."""
    return {record.id: record.body.get("email") or record.body.get("username")
            for record in app.store.list_all("users")}


# --------------------------------------------------------------------------- users


def _without_admin(body: Dict[str, Any]) -> None:
    """A user's stored body once `admin` is out of the roles they were given directly."""
    body["roles"] = [name for name in body.get("roles") or [] if name != "admin"]


def _keep_an_admin(app: Any, record: Any, what: str, leaves: bool = True) -> None:
    """The one check for a change that takes an account away (deleted, disabled:
    `leaves`) or takes the `admin` role out of the roles it was given directly
    (`leaves=False`). Call it inside the transaction of the change, before the change.
    It refuses a change that would leave:

    - no administrator, or no administrator who is a person: a service account with
      the role does not stand in for the last person who holds it;
    - nobody who can sign in, so that first-run setup would open again on a workspace
      that is in use, for whoever reaches the server first.

    What must stay is said in one place, `FirstRun.loss`, which SCIM and single
    sign-on ask too. Who counts as an administrator is one rule as well,
    `FirstRun.can_act_as`, which first-run setup asks: a disabled account, a service
    account without a key that works and a person with no password and no single
    sign-on link are administrators for nobody.

    An account that keeps the `admin` role another way (a role mapped by single
    sign-on or SCIM, or the role of a group) loses nothing when its direct roles
    change, and is not refused. The one exception to the person and to the setup rule
    is a server that runs with `TRAILGREP_ADMIN_API_KEY`: setup then asks for that
    key, so it opens for its holder only, and that way back in stays."""
    lost = app.auth.firstrun.loss(record.id, None if leaves else _without_admin)
    if lost in (ADMINISTRATOR, PERSON):
        raise ApiError.conflict(
            "%s is the only administrator, so you cannot %s. Give another user the "
            "admin role first." % (record.body.get("username"), what), "last_admin")
    if lost == SETUP:
        raise ApiError.conflict(
            "%s is the only person who can sign in, so you cannot %s: first-run setup "
            "would open again. Give another person an account first."
            % (record.body.get("username"), what), "last_admin")


def _revoke_but_keep_an_admin(app: Any, record: Any, actor: Any) -> None:
    """Revoke an API key, unless it is the last key that works of a service account that
    is the only administrator: the role would stay and nobody could use it. The look and
    the revocation are one transaction, so two such requests take turns."""
    with app.store.transaction():
        owner = record.body.get("user_id")
        first = app.auth.firstrun
        if first.is_administrator(owner) \
                and not first.administrators(without_key=record.id):
            raise ApiError.conflict(
                "This is the last API key of the only administrator, so you cannot revoke "
                "it. Give another user the admin role first, or create another key for "
                "this account.", "last_admin")
        app.auth.keys.revoke(record.id, actor)


def _users_shown(app: Any, request: Request, records: Any) -> List[Dict[str, Any]]:
    # Whether each user has two-step sign-in on is added for those who may manage users
    # (`users:manage`), for the Users page; a caller with `users:read` alone gets the
    # list without it. `mfa` is {"enabled", "methods", "enrolled_at"} and comes from the
    # public part of the factor: no secret, no recovery code. A service account has no
    # sign-in, so its `mfa` is always off.
    shown = [user_view(app, record) for record in records]
    if request.access.allowed("users:manage"):
        states = app.auth.mfa.states([record.id for record in records])
        for item in shown:
            item["mfa"] = states[item["id"]]
    return shown


def list_users(app: Any, request: Request) -> Any:
    # Service accounts are users of type `service` and are in this list too;
    # `?type=human` or `?type=service` lists one type only.
    wanted = request.str_query("type")
    if wanted is not None and wanted not in ("human", "service"):
        raise ApiError.bad_request("`type` must be human or service.", field="type")
    filters = {"type": wanted} if wanted else None
    args = page_args(request)
    page = app.store.list("users", filters, args["limit"], args["cursor"])
    return listing(_users_shown(app, request, page.items), page.next_cursor,
                   app.store.count("users", filters))


def get_user(app: Any, request: Request) -> Any:
    return _users_shown(app, request, [app.store.get("users", request.params["id"])])[0]


def create_user(app: Any, request: Request) -> Any:
    body = request.json_object()
    _only(body, _NEW_USER_FIELDS, "a new user")
    username = body.get("username") or body.get("email")
    if not isinstance(username, str) or not username.strip():
        raise ApiError.bad_request("A user needs a username or an email address.",
                                   field="username")
    # The password is hashed before the write lock is asked for: the hash is slow on
    # purpose, and under the lock every sign-in and every change would wait for it.
    # Who the caller is, what they may give and whether the roles exist is asked
    # after it, inside the transaction that writes the account.
    hashed = app.auth.password_hash(body.get("password"))
    with _deciding(app, request):
        _still_allowed(app, request, "users:manage")
        record = app.auth.create_user(
            username.strip(), body.get("password"), roles=body.get("roles") or [],
            actor=request.principal, hashed=hashed, email=body.get("email"),
            display_name=body.get("name") or body.get("display_name"),
            type=body.get("type"))
    shown = _users_shown(app, request, [record])[0]
    shown["invite_sent"] = False  # no email is sent; set a password or use single sign-on
    return Response.created(shown, "/v1/users/%s" % record.id)


def update_user(app: Any, request: Request) -> Any:
    body = request.json_object()
    unknown = sorted(key for key in body if key not in _USER_FIELDS)
    if unknown:
        raise ApiError.bad_request(
            "A user's %s cannot be changed here. You can change: roles, active, password, "
            "email, name, unlock." % ", ".join(unknown), field=unknown[0])
    ident = request.params["id"]
    actor = request.principal
    active = body.get("active")
    if body.get("status") in ("active", "disabled") and active is None:
        active = body["status"] == "active"
    # Hashed before the write lock is asked for, as for a new user (`create_user`).
    hashed = app.auth.password_hash(body.get("password"))
    with _deciding(app, request):
        _still_allowed(app, request, "users:manage")
        # Read with the write lock held: whether this user is an administrator is asked
        # of the record as it is now, not as it was before another request changed it.
        # A body that changes several things is one change: when one of them is
        # refused, none of them is made.
        record = app.store.get("users", ident)
        _same_version(record, body.get("version"), "user")
        if "roles" in body:
            roles = body["roles"]
            if not isinstance(roles, list):
                raise ApiError.bad_request("`roles` must be a list of role names.",
                                           field="roles")
            if "admin" not in roles:
                _keep_an_admin(app, record, "remove their admin role", leaves=False)
            app.auth.set_roles(ident, roles, actor)
        changes = {}
        if "email" in body:
            changes["email"] = body["email"]
        if "name" in body or "display_name" in body:
            changes["display_name"] = body.get("name") or body.get("display_name")
        if changes:
            app.store.patch("users", ident, changes, actor=actor)
        if isinstance(body.get("password"), str):
            keep = actor.session_id if actor.user_id == ident else None
            app.auth.set_password(ident, body["password"], actor, keep_session=keep,
                                  hashed=hashed)
        if body.get("unlock"):
            app.auth.unlock_user(ident, actor)
        if active is False:
            if actor.user_id == ident:
                raise ApiError.conflict("You cannot disable your own account.", "self_change")
            _keep_an_admin(app, record, "disable them")
            app.auth.disable_user(ident, actor)
        elif active is True:
            app.auth.enable_user(ident, actor)
    return _users_shown(app, request, [app.store.get("users", ident)])[0]


def delete_user(app: Any, request: Request) -> Any:
    ident = request.params["id"]
    # The look for another administrator and the deletion are one transaction. Two
    # deletions sent together take turns, and the second one counts who is left after
    # the first: it can no longer see an administrator who is on the way out.
    with app.store.transaction():
        _still_allowed(app, request, "users:manage")
        record = app.store.get("users", ident)
        if request.principal.user_id == ident:
            raise ApiError.conflict("You cannot delete your own account.", "self_change")
        _keep_an_admin(app, record, "delete them")
        app.auth.delete_user(ident, request.principal)
    return _deleted(ident)


# --------------------------------------------------------------------------- roles


def _role_users(app: Any) -> Dict[str, int]:
    counts = {}  # type: Dict[str, int]
    for record in app.store.list_all("users"):
        for name in set((record.body.get("roles") or []) + (record.body.get("sso_roles") or [])):
            counts[name] = counts.get(name, 0) + 1
    return counts


def list_roles(app: Any, request: Request) -> Any:
    counts = _role_users(app)
    return listing([role_view(role, counts.get(role["name"], 0))
                    for role in app.access.list_roles()])


def get_role(app: Any, request: Request) -> Any:
    name = request.params["id"]
    role = app.access.role(name)
    if role is None:
        raise ApiError.not_found("role")
    return role_view(role, _role_users(app).get(name, 0), app.store.find("roles", name))


def _not_builtin(name: str, what: str) -> None:
    if name in BUILTIN_ROLES:
        raise ApiError.conflict(
            "%s is a built-in role and cannot be %s. Create a role of your own with the "
            "permissions you need." % (name, what), "builtin_role")


def _role_body(body: Any, name: Any = None) -> Any:
    problem = role_body_problem(body)
    if problem:
        raise ApiError.bad_request(problem[1], "invalid_role", field=problem[0])
    return role_body(body, name)


def create_role(app: Any, request: Request) -> Any:
    body = _role_body(request.json_object())
    # A role starts with nobody holding it. Its name may still be written on an
    # account, a group or an API key from a role of that name that was deleted
    # (`trailgrep.auth.roleuse`); in the transaction that creates the role the name is
    # taken off them, so that none of them holds a role nobody gave it.
    # The caller is asked again, and what they hold is compared with the role, with
    # the write lock held: both are answered on what is stored at that moment.
    with _deciding(app, request):
        _still_allowed(app, request, "users:manage")
        app.auth.ceiling.check(request.principal, [body], "create a role that gives "
                               "more than you hold")
        record = app.store.create("roles", body, actor=request.principal)
        RoleUse(app.access).forget(
            record.id, request.principal,
            "a role named %s was created; the name was left from a role that is gone"
            % record.id)
    return Response.created(role_view(record.body, 0, record), "/v1/roles/%s" % record.id)


def update_role(app: Any, request: Request) -> Any:
    name = request.params["id"]
    _not_builtin(name, "changed")
    body = request.json_object()
    wanted = _role_body(body, name)
    # The role is read, compared with what was sent and written in one transaction. The
    # ceiling is skipped only when the role that is stored at the moment of the write
    # gives what was sent; a role read earlier may have been narrowed since, and
    # writing its old permissions back would hand out what the caller does not hold.
    with _deciding(app, request):
        _still_allowed(app, request, "users:manage")
        stored = app.store.find("roles", name)
        app.auth.ceiling.check_role_change(
            request.principal, stored.body if stored is not None else None, wanted,
            "change a role so that it gives more than you hold",
            {"kind": "roles", "id": name})
        record = app.store.update("roles", name, wanted, body.get("version"),
                                  request.principal)
    return role_view(record.body, _role_users(app).get(name, 0), record)


def delete_role(app: Any, request: Request) -> Any:
    """Delete a role nobody holds. While anything still gives it, the answer is 409
    `role_in_use`, and `in_use` in the error lists what: `kind` (`user`,
    `service_account`, `group`, `sso_connection`, `sso_user`, `scim_mapping`,
    `scim_user`, `api_key`), `count` and up to ten `names` of each."""
    name = request.params["id"]
    _not_builtin(name, "deleted")
    uses = RoleUse(app.access)
    # What gives the role is counted and the role is removed in one transaction.
    # Whatever gives a role (a change of a user, a new user, a service account, a
    # sign-in through single sign-on) looks the role up and writes the name in a
    # transaction of its own, so the two take turns: the role is refused to the one,
    # or the deletion is refused here. What carries the name and gets nothing from it
    # (an API key whose owner lost the role) has the name taken off, so that nothing
    # is left to come alive when a role of this name is created again.
    with app.store.transaction():
        _still_allowed(app, request, "users:manage")
        app.store.get("roles", name)
        found = uses.holders(name)
        if found:
            raise ApiError.conflict(
                "The role %s is still in use: %s. Take it from them first."
                % (name, describe_role_use(found)), "role_in_use", in_use=found)
        uses.forget(name, request.principal, "the role %s was deleted" % name)
        app.store.delete("roles", name, actor=request.principal)
    return _deleted(name)


# --------------------------------------------------------------------------- API keys


def list_keys(app: Any, request: Request) -> Any:
    """`?unused_days=N` keeps the keys nobody has used for N days (or that were never
    used and are older than that); `?created_by=<user id>` keeps the keys that person
    made, for whomever. With either, the answer is the whole list, not a page."""
    own = request.principal.user_id
    filters = None  # type: Optional[Dict[str, Any]]
    if not request.access.allowed("keys:read"):
        if not request.access.allowed("keys:read", own):
            raise ApiError.forbidden("Your role does not allow reading API keys.")
        filters = {"user_id": own}
    elif request.str_query("user_id"):
        filters = {"user_id": request.str_query("user_id")}
    owners = _names(app)
    unused, maker = request.str_query("unused_days"), request.str_query("created_by")
    if unused is None and maker is None:
        return store_page(app, request, "api_keys", filters,
                          lambda record: _key_shown(app, record, owners))
    found = app.store.list_all("api_keys", filters)
    if unused is not None:
        try:
            days = float(unused)
        except ValueError:
            days = -1.0
        if not 0 <= days <= 36500:
            raise ApiError.bad_request("unused_days must be a number of days from 0 to "
                                       "36500.", field="unused_days")
        found = app.auth.keys.unused(found, days)
    if maker is not None:
        found = [record for record in found if app.auth.keys.creator_of(record) == maker]
    return listing([_key_shown(app, record, owners) for record in found])


def _key_shown(app: Any, record: Any, owners: Mapping[str, str]) -> Dict[str, Any]:
    """A key as the API shows it, with who made it: `created_by_id` and
    `created_by_name`, and `created_by_other` with a note when that is someone other
    than the owner, so the owner sees a key that was made in their name. Also where it
    was last used from, the network ranges it is limited to, and whether it has run
    out or belongs to a service account."""
    shown = key_view(record, owners)
    shown.update(app.auth.keys.attribution(record, owners))
    shown.update(app.auth.keys.more(record))
    return shown


def create_key(app: Any, request: Request) -> Any:
    body = request.json_object()
    _only(body, _NEW_KEY_FIELDS, "a new API key")
    owner = body.get("user_id") or request.principal.user_id
    if not request.access.allowed("keys:manage", owner):
        raise ApiError.forbidden(
            "Your role does not allow creating API keys%s."
            % ("" if owner == request.principal.user_id else " for other users"),
            needs=["keys:manage"])
    if not isinstance(body.get("name"), str) or not body["name"].strip():
        raise ApiError.bad_request("Give the key a name that says what it is for.",
                                   field="name")
    # A key outlives the session it was made from. So the caller is asked again with
    # the write lock held, and the key is made on what is stored at that moment
    # (`ApiKeys.create`): a session that was ended while this request waited, or an
    # account that was disabled, leaves no key behind.
    with _deciding(app, request):
        _still_allowed(app, request, "keys:manage", owner)
        key, record = app.auth.keys.create(
            owner, body["name"].strip(), roles=body.get("roles"),
            expires_at=body.get("expires_at"), expires_in_days=body.get("expires_in_days"),
            actor=request.principal, allowed_cidrs=body.get("allowed_cidrs"))
    shown = _key_shown(app, record, _names(app))
    shown["key"] = key  # shown once, here; only its hash is stored
    return Response.created(shown)


def revoke_key(app: Any, request: Request) -> Any:
    with app.store.transaction():
        # The caller is asked as it is stored now, with the write lock held.
        access = _caller_now(app, request)
        record = app.store.get("api_keys", request.params["id"])
        if not access.allowed("keys:manage", record.body.get("user_id")):
            raise ApiError.forbidden("Your role does not allow revoking this API key.",
                                     needs=["keys:manage"])
        _revoke_but_keep_an_admin(app, record, request.principal)
    return _deleted(record.id)


# --------------------------------------------------------------------------- service accounts


def list_service_accounts(app: Any, request: Request) -> Any:
    """Every service account, oldest first, with its roles, its narrower data scope if
    it has one, who created it and when one of its keys was last used. The account that
    `TRAILGREP_ADMIN_API_KEY` creates is in the list."""
    names = _names(app)
    accounts = app.auth.service_accounts
    return listing([accounts.view(record, names) for record in accounts.list()])


def get_service_account(app: Any, request: Request) -> Any:
    """One service account. The id of a person answers 404."""
    accounts = app.auth.service_accounts
    return accounts.view(accounts.get(request.params["id"]), _names(app))


def create_service_account(app: Any, request: Request) -> Any:
    """Body: `name`, `roles`, and optionally `description`, `scope` (`indexes`,
    `restriction_filter`, `masked_fields`) and `enabled`. The roles and the scope must
    be within what the caller holds."""
    body = request.json_object()
    _only(body, _SERVICE_ACCOUNT_FIELDS, "a service account")
    accounts = app.auth.service_accounts
    with _deciding(app, request):
        _still_allowed(app, request, "users:manage")
        record = accounts.create(body.get("name"), body.get("roles") or [],
                                 request.principal, description=body.get("description"),
                                 scope=body.get("scope"), enabled=body.get("enabled"))
    return Response.created(accounts.view(record, _names(app)),
                            "/v1/service-accounts/%s" % record.id)


def update_service_account(app: Any, request: Request) -> Any:
    """Replace what can change: `roles` (required), `description` and `scope` (left
    out: cleared), `enabled` (left out: kept). `version` guards against a lost update."""
    body = request.json_object()
    _only(body, _SERVICE_ACCOUNT_FIELDS + ("version",), "a service account")
    accounts = app.auth.service_accounts
    # One transaction, as for a person: the caller is asked again and the account is
    # read with the write lock held, and the workspace keeps an administrator.
    with _deciding(app, request):
        _still_allowed(app, request, "users:manage")
        record = accounts.get(request.params["id"])
        if body.get("enabled") is False and request.principal.user_id == record.id:
            raise ApiError.conflict(
                "A key cannot turn off the service account it belongs to.", "self_change")
        if body.get("enabled") is False:
            _keep_an_admin(app, record, "turn them off")
        if isinstance(body.get("roles"), list) and "admin" not in body["roles"]:
            _keep_an_admin(app, record, "remove their admin role", leaves=False)
        updated = accounts.update(record.id, {key: value for key, value in body.items()
                                              if key != "version"},
                                  request.principal, body.get("version"))
    return accounts.view(updated, _names(app))


def delete_service_account(app: Any, request: Request) -> Any:
    """Delete a service account and every API key it has. A key cannot delete the
    account it belongs to."""
    accounts = app.auth.service_accounts
    with app.store.transaction():
        _still_allowed(app, request, "users:manage")
        record = accounts.get(request.params["id"])
        if request.principal.user_id == record.id:
            raise ApiError.conflict(
                "A key cannot delete the service account it belongs to.", "self_change")
        _keep_an_admin(app, record, "delete them")
        accounts.delete(record.id, request.principal)
    return _deleted(record.id)


def list_service_account_keys(app: Any, request: Request) -> Any:
    """The API keys of one service account, with who made each and when and from where
    it was last used. The secret is never in the list."""
    owners = _names(app)
    return listing([_key_shown(app, record, owners)
                    for record in app.auth.service_accounts.keys(request.params["id"])])


def create_service_account_key(app: Any, request: Request) -> Any:
    """Body: `name`, and optionally `roles` (a subset of the account's), `expires_at`
    or `expires_in_days`, and `allowed_cidrs`. The key is in the answer once."""
    body = request.json_object()
    _only(body, _SERVICE_KEY_FIELDS, "a new API key")
    if not isinstance(body.get("name"), str) or not body["name"].strip():
        raise ApiError.bad_request("Give the key a name that says what it is for.",
                                   field="name")
    with _deciding(app, request):
        _still_allowed(app, request, "keys:manage")
        key, record = app.auth.service_accounts.create_key(
            request.params["id"], body["name"].strip(), request.principal,
            roles=body.get("roles"), expires_at=body.get("expires_at"),
            expires_in_days=body.get("expires_in_days"),
            allowed_cidrs=body.get("allowed_cidrs"))
    shown = _key_shown(app, record, _names(app))
    shown["key"] = key  # shown once, here; only its hash is stored
    return Response.created(shown)


def revoke_service_account_key(app: Any, request: Request) -> Any:
    """Revoke one API key of a service account. It stops working at once. A key of
    another account answers 404 here."""
    with app.store.transaction():
        _still_allowed(app, request, "keys:manage")
        record = app.auth.service_accounts.key(request.params["id"],
                                               request.params["key_id"])
        _revoke_but_keep_an_admin(app, record, request.principal)
    return _deleted(record.id)


# --------------------------------------------------------------------------- settings


def _setting_view(record: Any) -> Dict[str, Any]:
    return {"name": record.id, "value": record.body.get("value"), "version": record.version,
            "updated_at": record.updated_at}


def list_settings(app: Any, request: Request) -> Any:
    return store_page(app, request, "settings", view=_setting_view)


def get_setting(app: Any, request: Request) -> Any:
    return _setting_view(app.store.get("settings", request.params["name"]))


def _field(path: Any, whole: Any = None) -> str:
    """Where in the request body a setting's value is wrong: `value`, or `value.<path>`."""
    return "value.%s" % path if path and path != whole else "value"


def _check_alert_sla(value: Any) -> None:
    """Refuse response-time targets the alert pages could not use, with the validator
    the detect package reads them with."""
    try:
        from trailgrep.detect import sla
    except ImportError:         # a build without the detect package has nothing to check
        return
    try:
        sla.validate(value)
    except sla.SlaError as err:
        raise ApiError.bad_request(err.message, field=_field(err.field, sla.SETTING))


def _check_entity_risk(value: Any) -> None:
    """Refuse weights the entity risk score could not use. The entities package checks
    the same when the store saves the setting; here it is checked whether or not that
    package was loaded."""
    try:
        from trailgrep.entities import risk
    except ImportError:
        return
    found = risk.problem(value)
    if found is not None:
        raise ApiError.bad_request(found[1], field=_field(found[0]))


#: Settings whose value has a known form, with what checks it before it is stored. A
#: value that fails is answered with 400 `invalid_request` and nothing is stored.
SETTING_CHECKS = {"alert_sla": _check_alert_sla, "entity_risk": _check_entity_risk}


def put_setting(app: Any, request: Request) -> Any:
    """Store the value of one setting: `{"value": ...}`. The settings whose form is
    known (`alert_sla`, `entity_risk`) are checked first, and a value they could not
    use is refused with 400 and the path of what to change in `field`. With `version`
    (the one `GET` gave) the value is stored only while the setting is still at that
    version; otherwise the answer is 409 `version_conflict` and nothing is stored.
    `version: 0` says that `GET` answered 404: the value is stored only while there is
    still no setting of that name.

    A setting is one value for the whole of what it configures, so writing it back
    from an older copy would undo what someone else changed or deleted since. Without
    `version` the value replaces whatever is there."""
    body = request.json_object()
    if "value" not in body:
        raise ApiError.bad_request('Send the new value as {"value": ...}.', field="value")
    check = SETTING_CHECKS.get(request.params["name"])
    if check is not None:
        check(body["value"])
    with app.store.transaction():
        _still_allowed(app, request, "settings:write")
        record = app.store.set_setting(request.params["name"], body["value"],
                                       request.principal, version=body.get("version"))
    return _setting_view(record)


def delete_setting(app: Any, request: Request) -> Any:
    name = request.params["name"]
    with app.store.transaction():
        _still_allowed(app, request, "settings:write")
        app.store.delete("settings", name, actor=request.principal)
    return _deleted(name)


# --------------------------------------------------------------------------- single sign-on


def list_sso(app: Any, request: Request) -> Any:
    return store_page(app, request, "sso_connections")


def get_sso(app: Any, request: Request) -> Any:
    return record_view(app.store.get("sso_connections", request.params["id"]))


def _sso_body(body: Mapping[str, Any]) -> Dict[str, Any]:
    return {key: value for key, value in body.items()
            if key not in ("id", "version", "created_at", "updated_at")}


def create_sso(app: Any, request: Request) -> Any:
    body = _sso_body(request.json_object())
    with app.store.transaction():
        _still_allowed(app, request, "settings:write")
        record = app.store.create("sso_connections", body, actor=request.principal)
    return Response.created(record_view(record), "/v1/sso-connections/%s" % record.id)


def update_sso(app: Any, request: Request) -> Any:
    body = request.json_object()
    with app.store.transaction():
        _still_allowed(app, request, "settings:write")
        record = app.store.update("sso_connections", request.params["id"],
                                  _sso_body(body), body.get("version"), request.principal)
    return record_view(record)


def delete_sso(app: Any, request: Request) -> Any:
    ident = request.params["id"]
    with app.store.transaction():
        _still_allowed(app, request, "settings:write")
        app.store.delete("sso_connections", ident, actor=request.principal)
    return _deleted(ident)


def list_scim_tokens(app: Any, request: Request) -> Any:
    return store_page(app, request, "scim_tokens")


def create_scim_token(app: Any, request: Request) -> Any:
    from trailgrep.auth.scim import Scim
    body = request.json_object()
    _only(body, ("name", "expires_in_days"), "a new SCIM token")
    if not isinstance(body.get("name"), str) or not body["name"].strip():
        raise ApiError.bad_request("Give the token a name, for example the identity "
                                   "provider it is for.", field="name")
    with app.store.transaction():
        _still_allowed(app, request, "settings:write")
        token, record = Scim(app.auth).create_token(
            body["name"].strip(), request.principal, body.get("expires_in_days"))
    shown = record_view(record)
    shown["token"] = token  # shown once, here; only its hash is stored
    shown["base_url"] = app.config["public_url"].rstrip("/") + "/scim/v2"
    return Response.created(shown)


def revoke_scim_token(app: Any, request: Request) -> Any:
    from trailgrep.auth.scim import Scim
    ident = request.params["id"]
    with app.store.transaction():
        _still_allowed(app, request, "settings:write")
        if not Scim(app.auth).revoke_token(ident, request.principal):
            raise ApiError.not_found("SCIM token")
    return _deleted(ident)


# --------------------------------------------------------------------------- sessions


def list_sessions(app: Any, request: Request) -> Any:
    principal = request.principal
    filters = {"user_id": principal.user_id}  # type: Optional[Dict[str, Any]]
    if request.access.allowed("users:read"):
        wanted = request.str_query("user_id")
        filters = {"user_id": wanted} if wanted else None
    owners = _names(app)
    return store_page(app, request, "sessions", filters,
                      lambda record: session_view(record, principal.session_id, owners),
                      order="desc")


def revoke_session(app: Any, request: Request) -> Any:
    with app.store.transaction():
        # The caller is asked as it is stored now, with the write lock held: a session
        # that was ended while this request waited ends no other session.
        access = _caller_now(app, request)
        record = app.store.get("sessions", request.params["id"])
        if record.body.get("user_id") != request.principal.user_id \
                and not access.allowed("users:manage"):
            raise ApiError.forbidden(
                "Your role does not allow ending other people's sessions.",
                needs=["users:manage"])
        app.auth.sessions.revoke(record.id, request.principal)
    return _deleted(record.id)


def list_user_sessions(app: Any, request: Request) -> Any:
    """One user's sessions that are still good, newest first: when each started and was
    last used, the address and the browser. Also says whether two-step sign-in is on for
    the user."""
    user = app.store.get("users", request.params["id"])
    owners = {user.id: user.body.get("username")}
    found = [session_view(record, request.principal.session_id, owners)
             for record in app.auth.sessions.list_for(user.id)]
    out = listing(found)
    out["mfa"] = app.auth.mfa.status(user.id)
    return out


def revoke_user_sessions(app: Any, request: Request) -> Any:
    """End every session of a user: they are signed out everywhere at once. The session
    making this request is kept when it is the caller's own. API keys are not touched;
    revoke those one by one, or disable the user."""
    with app.store.transaction():
        _still_allowed(app, request, "users:manage")
        user = app.store.get("users", request.params["id"])
        keep = request.principal.session_id if user.id == request.principal.user_id \
            else None
        ended = app.auth.sessions.revoke_all(user.id, request.principal,
                                             "revoked by an administrator", keep=keep)
    return {"revoked": ended, "user_id": user.id}


def reset_user_mfa(app: Any, request: Request) -> Any:
    """Remove a user's authenticator and recovery codes, for a lost phone. Body:
    `{"reason": "..."}` (optional, kept in the audit log). Every session of the user
    ends. If the workspace requires two-step sign-in, the user sets it up again at
    their next sign-in. Answers `reset: false` when there was nothing to remove."""
    body = request.json_object(required=False)
    _only(body, ("reason",), "an MFA reset")
    reason = body.get("reason")
    if reason is not None and (not isinstance(reason, str) or len(reason) > 500):
        raise ApiError.bad_request("reason must be text of at most 500 characters.",
                                   field="reason")
    # One transaction: the caller is asked again, and what the user holds is compared
    # with what the caller holds (`Auth.mfa_reset`), with the write lock held.
    with _deciding(app, request):
        _still_allowed(app, request, "users:manage")
        user = app.store.get("users", request.params["id"])
        removed = app.auth.mfa_reset(user.id, request.principal, reason)
    return {"reset": bool(removed), "user_id": user.id, "mfa": app.auth.mfa.status(user.id)}


# --------------------------------------------------------------------------- audit, usage


def audit_log(app: Any, request: Request) -> Any:
    """Audit events, newest first. `next` in the answer is the `cursor` of the page after
    it; send it back with the same filters."""
    from trailgrep.server.auditlog import read_audit
    return read_audit(app, request, request.str_query("start"), request.str_query("end"),
                      request.str_query("actor"), request.str_query("action"),
                      request.str_query("outcome"),
                      request.int_query("limit", 50, minimum=1, maximum=500),
                      cursor=request.str_query("cursor"))


def usage(app: Any, request: Request) -> Any:
    from trailgrep.server.usageview import usage_report
    return usage_report(app, request.str_query("start"), request.str_query("end"),
                        request.str_query("by", "day"))
