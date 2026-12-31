"""SCIM 2.0 provisioning (RFC 7643, RFC 7644) as a pure function.

    scim = Scim(auth)
    token, record = scim.create_token("okta", actor=principal)   # shown once
    status, body = scim.handle_scim("POST", "/Users", {}, payload, token)

`handle_scim` takes the method, the path below `/scim/v2`, the query parameters, the
parsed JSON body and the bearer token, and returns the HTTP status and the JSON body
(None for 204). The API server sends it with `Content-Type: application/scim+json`.

What SCIM may touch: users whose `source` is `scim` or `sso`, and groups whose `source`
is `scim`. Accounts made in Trailgrep itself (`local`) are invisible to SCIM and cannot be
changed or deleted by it, so a break-glass administrator survives a provisioning
mistake. Setting `active` to false deprovisions a user: every session and API key is
revoked at once.

A workspace without such a local account keeps an administrator all the same. A write
that would take the last one away (the user is deactivated or deleted, loses the SCIM
role value or the group that gave the `admin` role) is undone and answered 409, by the
rule the API uses (`FirstRun.keeping`), and the attempt is in the audit log.
"""

import hashlib
import hmac
import re
import secrets
from typing import Any, Dict, List, Mapping, Optional, Tuple

from trailgrep.store import DuplicateError, NotFoundError, StoreError, ValidationError
from trailgrep.store.records import parse_timestamp, timestamp

from . import restorehold
from . import scim_schema as docs
from .errors import CredentialsHeld, LastAdministrator
from .scim_filter import ScimProblem, apply_patch, matches, parse_filter

TOKEN_PREFIX = "pscim_"
_TOKEN = re.compile(r"^pscim_[A-Za-z0-9_-]{43}\Z")
_PREFIX = re.compile(r"^/?(scim/v2)?/?", re.IGNORECASE)
USER_SOURCES = ("scim", "sso")
Result = Tuple[int, Optional[Dict[str, Any]]]


def token_hash(token: str) -> str:
    return hashlib.sha256(token.encode("utf-8")).hexdigest()


class Scim:
    def __init__(self, auth: Any, base_url: str = "/scim/v2"):
        self.auth = auth
        self.store = auth.store
        self.base = base_url.rstrip("/")

    # --- tokens --------------------------------------------------------------------------

    def create_token(self, name: str, actor: Any = None,
                     expires_in_days: Optional[float] = None) -> Tuple[str, Any]:
        """Create a SCIM bearer token. Returns (token, record); the token is shown once
        and only its SHA-256 hash is stored."""
        token = TOKEN_PREFIX + secrets.token_urlsafe(32)
        body = {"name": name, "token_hash": token_hash(token), "prefix": token[:10]}
        if expires_in_days is not None:
            if isinstance(expires_in_days, bool) or expires_in_days <= 0:
                raise ValidationError("expires_in_days must be positive",
                                      field="expires_in_days")
            body["expires_at"] = timestamp(self.store.now() + expires_in_days * 86400)
        return token, self.store.create("scim_tokens", body, actor=actor, internal=True)

    def revoke_token(self, token_id: str, actor: Any = None) -> bool:
        try:
            self.store.delete("scim_tokens", token_id, actor=actor)
            return True
        except NotFoundError:
            return False

    def _actor(self, token: Any) -> Optional[Dict[str, Any]]:
        if isinstance(token, str) and token[:7].lower() == "bearer ":
            token = token[7:].strip()
        if not isinstance(token, str) or not _TOKEN.match(token):
            return None
        wanted = token_hash(token)
        record = self.store.get_by_unique("scim_tokens", wanted, private=True)
        if record is None or not hmac.compare_digest(
                str(record.body.get("token_hash", "")), wanted):
            return None
        now = self.store.now()
        expires = record.body.get("expires_at")
        if expires is not None and parse_timestamp(expires) <= now:
            return None
        # The right token, of a backup whose credentials wait for an administrator: a
        # token that was revoked after the backup would create accounts again. It is
        # recorded like a token that is not valid, with the reason.
        held = restorehold.refusal(self.store, "scim_tokens", record.id, "SCIM token")
        if held is not None:
            self.store.record_audit({"id": "anonymous", "type": "anonymous"},
                                    "auth.scim", outcome="failure",
                                    detail={"reason": held.reason, "token_id": record.id})
            raise held
        last = record.body.get("last_used_at")
        if last is None or now - parse_timestamp(last) >= 60:
            self.store.touch("scim_tokens", record.id, {"last_used_at": timestamp(now)},
                             wait=False)
        return {"id": record.id, "type": "scim", "name": record.body.get("name"),
                "via": "scim"}

    # --- dispatch ------------------------------------------------------------------------

    def handle_scim(self, method: str, path: str, query: Optional[Mapping[str, Any]] = None,
                    body: Any = None, token: Any = None) -> Result:
        """Serve one SCIM request. Every fault of SCIM's own is a SCIM error body.

        `body` is the decoded body, or a function that decodes it. The function is
        called once the token was accepted, so that nothing is decoded for a caller
        without one; what it raises is raised here."""
        actor = None
        try:
            try:
                actor = self._actor(token)
            except CredentialsHeld as held:
                # The provider is told why, so that its log says what ends it.
                return 401, docs.error(401, held.message)
            if actor is None:
                self.store.record_audit({"id": "anonymous", "type": "anonymous"},
                                        "auth.scim", outcome="failure",
                                        detail={"reason": "missing or invalid token"})
                return 401, docs.error(401, "a valid SCIM bearer token is required")
            if callable(body):
                body = body()
            return self._route(str(method).upper(), path, query or {}, body, actor)
        except LastAdministrator as refused:
            return self._refused(actor, str(method).upper(), path, refused)
        except ScimProblem as problem:
            return problem.status, docs.error(problem.status, problem.detail,
                                              problem.scim_type)
        except DuplicateError as err:
            return 409, docs.error(409, err.message, "uniqueness")
        except NotFoundError:
            return 404, docs.error(404, "resource not found")
        except ValidationError as err:
            return 400, docs.error(400, err.message, "invalidValue")
        except StoreError as err:
            return 500, docs.error(500, "the request could not be completed (%s)" % err.code)

    def _refused(self, actor: Any, method: str, path: str,
                 refused: LastAdministrator) -> Result:
        """A write that would have taken the last administrator away. Nothing of it is
        stored: the error undid the transaction. The identity provider is told why,
        and the attempt is in the audit log with the token that sent it."""
        parts = [part for part in _PREFIX.sub("", str(path), count=1).split("/") if part]
        kind = "users" if parts and parts[0].lower() == "users" else "groups"
        self.store.record_audit(
            actor, "access.denied",
            {"kind": kind, "id": parts[1]} if len(parts) > 1 else None, "denied",
            {"status": refused.status, "code": refused.code, "lost": refused.lost,
             "request": "%s %s/%s/{id}" % (method, self.base, kind.capitalize()),
             "reason": refused.message})
        return refused.status, docs.error(refused.status, refused.message)

    def _route(self, method: str, path: str, query: Mapping[str, Any], body: Any,
               actor: Dict[str, Any]) -> Result:
        parts = [part for part in _PREFIX.sub("", str(path), count=1).split("/") if part]
        if not parts:
            raise ScimProblem(404, "unknown SCIM endpoint")
        head, rest = parts[0].lower(), parts[1:]
        if len(rest) > 1:
            raise ScimProblem(404, "unknown SCIM endpoint")
        ident = rest[0] if rest else None
        if head in ("serviceproviderconfig", "schemas", "resourcetypes"):
            if method != "GET":
                raise ScimProblem(405, "this endpoint is read-only")
            return self._discovery(head, ident)
        if head not in ("users", "groups"):
            raise ScimProblem(404, "unknown SCIM endpoint")
        kind = "users" if head == "users" else "groups"
        if ident is None:
            if method == "GET":
                return 200, self._list(kind, query)
            if method == "POST":
                return 201, self._create(kind, self._payload(body), actor)
            raise ScimProblem(405, "use GET or POST on a collection")
        if method == "GET":
            return 200, self._resource(kind, self._owned(kind, ident))
        if method == "PUT":
            return 200, self._replace(kind, ident, self._payload(body), actor)
        if method == "PATCH":
            payload = self._payload(body)
            multi = ("emails", "roles", "groups") if kind == "users" else ("members",)
            # The read, the operations and the write are one transaction. The write puts
            # back every attribute of the resource, so the copy the operations are
            # applied to must be the stored one: read with the write lock held, a change
            # that another request made a moment earlier (the provider deactivated the
            # user, took a member out of the group) is in it and is kept.
            with self.store.transaction():
                current = self._resource(kind, self._owned(kind, ident))
                patched = apply_patch(current, payload.get(
                    "Operations", payload.get("operations")), multi)
                return 200, self._replace(kind, ident, patched, actor)
        if method == "DELETE":
            self._delete(kind, ident, actor)
            return 204, None
        raise ScimProblem(405, "method not allowed")

    @staticmethod
    def _payload(body: Any) -> Dict[str, Any]:
        if not isinstance(body, dict):
            raise ScimProblem(400, "the request body must be a JSON object", "invalidSyntax")
        return body

    def _discovery(self, head: str, ident: Optional[str]) -> Result:
        if head == "serviceproviderconfig":
            return 200, docs.service_provider_config(self.base)
        items = docs.schemas(self.base) if head == "schemas" else docs.resource_types(self.base)
        if ident is None:
            return 200, docs.list_response(items, len(items), 1)
        for item in items:
            if item["id"].lower() == ident.lower():
                return 200, item
        raise ScimProblem(404, "resource not found")

    # --- shared helpers --------------------------------------------------------------

    def _owned(self, kind: str, ident: str) -> Any:
        """The record, if SCIM may see it. Anything else is a plain 404."""
        record = self.store.find(kind, ident)
        allowed = USER_SOURCES if kind == "users" else ("scim",)
        if record is None or record.body.get("source") not in allowed:
            raise ScimProblem(404, "resource not found")
        return record

    def _meta(self, kind: str, record: Any) -> Dict[str, Any]:
        name = "User" if kind == "users" else "Group"
        return {"resourceType": name, "created": record.created_at,
                "lastModified": record.updated_at, "version": 'W/"%d"' % record.version,
                "location": "%s/%ss/%s" % (self.base, name, record.id)}

    def _resource(self, kind: str, record: Any, groups: Optional[List[Any]] = None,
                  usernames: Optional[Dict[str, Any]] = None) -> Dict[str, Any]:
        """The SCIM form of a record. `groups` and `usernames` are caches a listing
        passes in so that it does not read them again for every item."""
        body = record.body
        if kind == "groups":
            members = []
            for member in body.get("members") or []:
                if usernames is not None:
                    display = usernames.get(member)
                else:
                    user = self.store.find("users", member)
                    display = user.body.get("username") if user else None
                members.append({"value": member, "type": "User", "display": display,
                                "$ref": "%s/Users/%s" % (self.base, member)})
            resource = {"schemas": [docs.GROUP_SCHEMA], "id": record.id,
                        "displayName": body.get("name"), "members": members,
                        "meta": self._meta(kind, record)}
            if body.get("external_id"):
                resource["externalId"] = body["external_id"]
            return resource
        resource = {"schemas": [docs.USER_SCHEMA], "id": record.id,
                    "userName": body.get("username"), "active": body.get("active") is not False,
                    "meta": self._meta(kind, record)}
        if body.get("external_id"):
            resource["externalId"] = body["external_id"]
        if body.get("display_name"):
            resource["displayName"] = body["display_name"]
        name = {key: value for key, value in (
            ("formatted", body.get("display_name")), ("givenName", body.get("given_name")),
            ("familyName", body.get("family_name"))) if value}
        if name:
            resource["name"] = name
        if body.get("email"):
            resource["emails"] = [{"value": body["email"], "primary": True, "type": "work"}]
        resource["roles"] = [{"value": value} for value in body.get("scim_roles") or []]
        resource["groups"] = [
            {"value": group.id, "display": group.body.get("name"),
             "$ref": "%s/Groups/%s" % (self.base, group.id)}
            for group in (self.store.list_all("groups") if groups is None else groups)
            if group.body.get("source") == "scim"
            and record.id in (group.body.get("members") or [])]
        return resource

    def _list(self, kind: str, query: Mapping[str, Any]) -> Dict[str, Any]:
        def number(name: str, default: int) -> int:
            raw = query.get(name, default)
            raw = raw[0] if isinstance(raw, list) and raw else raw
            try:
                return int(raw)
            except (TypeError, ValueError):
                raise ScimProblem(400, "%s must be a whole number" % name, "invalidValue")

        start = max(1, number("startIndex", 1))
        count = min(max(0, number("count", docs.DEFAULT_COUNT)), docs.MAX_RESULTS)
        text = query.get("filter")
        text = text[0] if isinstance(text, list) and text else text
        node = parse_filter(text) if text else None
        allowed = USER_SOURCES if kind == "users" else ("scim",)
        records = [record for record in self.store.list_all(kind)
                   if record.body.get("source") in allowed]
        if kind == "users":
            groups = self.store.list_all("groups")
            resources = [self._resource(kind, record, groups=groups) for record in records]
        else:
            usernames = {user.id: user.body.get("username")
                         for user in self.store.list_all("users")}
            resources = [self._resource(kind, record, usernames=usernames)
                         for record in records]
        if node is not None:
            resources = [item for item in resources if matches(node, item)]
        page = resources[start - 1:start - 1 + count]
        return docs.list_response(page, len(resources), start)

    # --- users ---------------------------------------------------------------------------

    @staticmethod
    def _user_fields(payload: Mapping[str, Any]) -> Dict[str, Any]:
        """Trailgrep user fields from a SCIM User. Raises ScimProblem on a bad value."""
        username = payload.get("userName")
        if not isinstance(username, str) or not username.strip():
            raise ScimProblem(400, "userName is required", "invalidValue")
        active = payload.get("active", True)
        if isinstance(active, str) and active.lower() in ("true", "false"):
            active = active.lower() == "true"  # Entra ID sends booleans as text
        if not isinstance(active, bool):
            raise ScimProblem(400, "active must be true or false", "invalidValue")
        name = payload.get("name") if isinstance(payload.get("name"), dict) else {}
        given, family = name.get("givenName"), name.get("familyName")
        display = payload.get("displayName") or name.get("formatted") or " ".join(
            part for part in (given, family) if isinstance(part, str) and part) or None
        email = None
        emails = payload.get("emails")
        if isinstance(emails, list):
            items = [item for item in emails
                     if isinstance(item, dict) and isinstance(item.get("value"), str)]
            primary = [item for item in items if item.get("primary") in (True, "true", "True")]
            if primary or items:
                email = (primary or items)[0]["value"]
        elif emails is not None:
            raise ScimProblem(400, "emails must be a list", "invalidValue")
        roles = payload.get("roles")
        values = []  # type: List[str]
        if roles is not None:
            if not isinstance(roles, list) or not all(
                    isinstance(item, dict) and isinstance(item.get("value"), str)
                    and item["value"] for item in roles):
                raise ScimProblem(400, 'roles must be a list of objects such as '
                                       '{"value": "analyst"}', "invalidValue")
            values = list(dict.fromkeys(item["value"] for item in roles))
        external = payload.get("externalId")
        if external is not None and not isinstance(external, str):
            raise ScimProblem(400, "externalId must be text", "invalidValue")
        return {"username": username.strip(), "active": active, "external_id": external,
                "display_name": display if isinstance(display, str) else None,
                "given_name": given if isinstance(given, str) else None,
                "family_name": family if isinstance(family, str) else None,
                "email": email, "scim_roles": values}

    def _create(self, kind: str, payload: Dict[str, Any], actor: Dict[str, Any]) -> Dict[str, Any]:
        if kind == "groups":
            fields = self._group_fields(payload)
            record = self.store.create("groups", dict(
                {key: value for key, value in fields.items() if value is not None},
                roles=[], source="scim"), actor=actor)
            return self._resource(kind, record)
        fields = self._user_fields(payload)
        if self.store.get_by_unique("users", fields["username"]) is not None:
            raise ScimProblem(409, "a user with this userName already exists", "uniqueness")
        username = fields.pop("username")
        record = self.auth.create_user(username, roles=[], actor=actor, source="scim",
                                       **fields)
        return self._resource(kind, record)

    def _replace(self, kind: str, ident: str, payload: Dict[str, Any],
                 actor: Dict[str, Any]) -> Dict[str, Any]:
        """Write a whole resource. What it decides on (may SCIM touch this record, was
        the user active, are the members users that SCIM manages) is read inside the
        transaction of the write, never before it. So is who administers the workspace
        once the write is made: one that leaves no administrator is undone
        (`FirstRun.keeping`)."""
        keeping = self.auth.firstrun.keeping
        with self.store.transaction():
            record = self._owned(kind, ident)
            if kind == "groups":
                fields = self._group_fields(payload)

                def change_group(body: Dict[str, Any]) -> None:
                    body["name"] = fields["name"]
                    body["members"] = fields["members"]
                    if fields["external_id"]:
                        body["external_id"] = fields["external_id"]
                    else:
                        body.pop("external_id", None)

                with keeping(self._leaving(record, fields["members"])):
                    changed = self.store.mutate("groups", ident, change_group, actor=actor)
                return self._resource(kind, changed)
            fields = self._user_fields(payload)
            was_active = record.body.get("active") is not False

            def change_user(body: Dict[str, Any]) -> None:
                body["source"] = "scim"
                for key, value in fields.items():
                    if value is None:
                        body.pop(key, None)
                    else:
                        body[key] = value

            with keeping([ident]):
                updated = self.store.mutate("users", ident, change_user, actor=actor)
                if was_active and not fields["active"]:
                    reason = "deprovisioned through SCIM"
                    self.auth.sessions.revoke_all(ident, actor, reason)
                    self.auth.keys.revoke_all(ident, actor, reason)
                elif not was_active and fields["active"]:
                    self.store.touch("users", ident, {"auth_state": None})
            return self._resource(kind, updated)

    def _delete(self, kind: str, ident: str, actor: Dict[str, Any]) -> None:
        # One transaction: the record that is deleted is the one that was just seen to
        # be SCIM's. An account that was made local in between is not deleted. And the
        # workspace keeps an administrator, as for a write.
        with self.store.transaction():
            record = self._owned(kind, ident)
            if kind == "users":
                with self.auth.firstrun.keeping([ident]):
                    self.auth.delete_user(ident, actor)
            else:
                with self.auth.firstrun.keeping(self._leaving(record)):
                    self.store.delete("groups", ident, actor=actor)

    @staticmethod
    def _leaving(group: Any, staying: Any = ()) -> List[str]:
        """The members a change of this group can take the `admin` role from: those who
        stop being members, when the group gives that role. Any other group takes it
        from nobody, and nobody is looked up."""
        if "admin" not in (group.body.get("roles") or []):
            return []
        return [member for member in group.body.get("members") or []
                if member not in staying]

    # --- groups --------------------------------------------------------------------------

    def _group_fields(self, payload: Mapping[str, Any]) -> Dict[str, Any]:
        name = payload.get("displayName")
        if not isinstance(name, str) or not name.strip():
            raise ScimProblem(400, "displayName is required", "invalidValue")
        members = payload.get("members") or []
        if not isinstance(members, list):
            raise ScimProblem(400, "members must be a list", "invalidValue")
        ids = []  # type: List[str]
        for item in members:
            ident = item.get("value") if isinstance(item, dict) else None
            if not isinstance(ident, str) or not ident:
                raise ScimProblem(400, 'members must be objects such as {"value": "<user id>"}',
                                  "invalidValue")
            user = self.store.find("users", ident)
            if user is None or user.body.get("source") not in USER_SOURCES:
                raise ScimProblem(400, "member %s is not a user that SCIM manages"
                                  % ident[:80], "invalidValue")
            if ident not in ids:
                ids.append(ident)
        external = payload.get("externalId")
        if external is not None and not isinstance(external, str):
            raise ScimProblem(400, "externalId must be text", "invalidValue")
        return {"name": name.strip(), "members": ids, "external_id": external}


def handle_scim(auth: Any, method: str, path: str, query: Optional[Mapping[str, Any]] = None,
                body: Any = None, token: Any = None) -> Result:
    """Module-level form of `Scim(auth).handle_scim(...)`."""
    return Scim(auth).handle_scim(method, path, query, body, token)
