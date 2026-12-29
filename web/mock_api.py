"""The mock API behind `dev_server.py --mock`. Standard library only, Python 3.9.

It answers `/v1/*` from the JSON fixtures in `web/mock/`. Each fixture is the example
response of one endpoint and is the contract the real API server is built to match.
On top of the fixtures this module adds what a demo needs:

- fixture times are moved so that the newest data is "now" (`shift_times`);
- lists filter, search and page; items are found by id; writes change memory only;
- `/v1/me` and `/v1/home` follow the role in the `trailgrep_mock_role` cookie, and every
  endpoint checks that role's permissions, so access control can be seen working;
- query endpoints run against `_events.json` with `mock_query`.

Nothing here opens a socket: `MockApi.handle` takes a request and returns a `Response`.
"""

import copy
import json
import os
import re
from datetime import datetime, timedelta, timezone
from typing import Any, Callable, Dict, List, Optional, Tuple  # noqa: F401 (used in type comments)
from urllib.parse import unquote

import mock_query
from mock_matcher import QueryError, compile_filter

TIME_RE = re.compile(r"^(\d{4}-\d\d-\d\d)T(\d\d:\d\d:\d\d)(\.\d+)?Z$")
MONTH_RE = re.compile(r"^\d{4}-\d\d$")
WRITE_METHODS = ("POST", "PUT", "PATCH", "DELETE")
ROLE_COOKIE = "trailgrep_mock_role"
SIGNED_OUT_COOKIE = "trailgrep_mock_signed_out"
# The states of a server with no administrator yet (web/mock/_first_run.json).
FIRST_RUN_STATES = ("local", "key", "remote")
LIST_CONTROLS = ("limit", "offset", "q", "sort", "start", "end")

# First path segment after /v1 -> (permission to read, permission to write). A tuple
# means any one of them is enough.
CSRF_TOKEN = "mock-csrf-token"
PERMISSIONS = {
    "query": ("query:run", "query:run"),
    "alerts": ("alerts:read", "alerts:write"),
    "cases": ("cases:read", "cases:write"),
    "rules": ("rules:read", "rules:write"),
    "rule-packs": ("rules:read", "rules:write"),
    "sources": ("connections:read", "connections:write"),
    "connections": ("connections:read", "connections:write"),
    "storage-accounts": ("connections:read", "connections:write"),
    "index-rules": ("connections:read", "connections:write"),
    "collect-rules": ("connections:read", "connections:write"),
    "backfills": ("connections:read", "connections:write"),
    "sinks": ("sinks:read", "sinks:write"),
    "lookup-tables": ("lookups:read", "lookups:write"),
    "saved-queries": ("dashboards:read", "dashboards:write"),
    "dashboards": ("dashboards:read", "dashboards:write"),
    "reports": ("dashboards:read", "dashboards:write"),
    "compliance": ("dashboards:read", "dashboards:write"),
    "entities": ("entities:read", "entities:read"),
    "indexes": (("indexes:read", "query:run"), "settings:write"),
    "playbooks": (("settings:read", "alerts:write"), "settings:write"),
    "playbook-runs": ("alerts:read", "alerts:write"),
    "users": ("users:read", "users:manage"),
    "roles": ("users:read", "users:manage"),
    "permissions": ("users:read", "users:manage"),
    "api-keys": ("keys:read", "keys:manage"),
    "usage": ("usage:read", "usage:read"),
    "audit": ("audit:read", "audit:read"),
    "health": ("health:read", "health:read"),
    "demo": ("health:read", "settings:write"),
}
PERMISSION_OVERRIDES = {
    ("POST", "/v1/rules/{id}/promote"): "rules:promote",
    ("POST", "/v1/playbooks/{id}/run"): "alerts:write",
    ("POST", "/v1/playbooks/{id}/dry-run"): "alerts:write",
    ("POST", "/v1/playbook-runs/{id}/approve"): "settings:write",
    ("POST", "/v1/playbook-runs/{id}/reject"): "settings:write",
    # Building evidence is a read that takes its options in a body.
    ("POST", "/v1/compliance/packs/{id}/evidence"): "dashboards:read",
}
# Signing in, out and first-run setup are acted out; any other /v1/auth route answers
# from its fixture like the rest.
AUTH_TEMPLATES = ("/v1/auth/status", "/v1/auth/login", "/v1/auth/logout", "/v1/auth/setup")
# A fixture of a download holds the file as {content_type, filename, body}; it is served
# as that file, the way the server sends it.
FILE_KEYS = {"content_type", "filename", "body"}
# What an action endpoint changes on the stored item.
EFFECTS = {
    "/v1/connections/{id}/pause": {"status": "paused", "reason": "Paused in the demo"},
    "/v1/connections/{id}/resume": {"status": "healthy", "reason": "Events arriving as expected"},
    "/v1/rules/{id}/promote": {"status": "active"},
}
# Home panels and the permission each needs (None: everyone).
HOME_PANELS = [("needs_attention", None), ("getting_started", "connections:write"), ("ingest", "connections:read"),
               ("alerts", "alerts:read"), ("top_entities", "entities:read"), ("coverage", "rules:read"),
               ("month", "usage:read"), ("recent_activity", "audit:read")]
# An item on Home that links somewhere is shown only to callers who may open the link.
LINK_PERMISSIONS = [("/alerts", "alerts:read"), ("/connections", "connections:read"), ("/detections", "rules:read"),
                    ("/settings/sinks", "sinks:read"), ("/settings/api-keys", "keys:manage"), ("/settings/users", "users:manage")]


class Response(object):
    def __init__(self, status, body, content_type="application/json; charset=utf-8", headers=None):
        # type: (int, bytes, str, Optional[List[Tuple[str, str]]]) -> None
        self.status = status
        self.body = body
        self.headers = [("Content-Type", content_type)] + list(headers or [])

    def json(self):
        # type: () -> Any
        return json.loads(self.body.decode("utf-8"))

    def header(self, name):
        # type: (str) -> Optional[str]
        for key, value in self.headers:
            if key.lower() == name.lower():
                return value
        return None


def json_response(obj, status=200, headers=None):
    # type: (Any, int, Optional[List[Tuple[str, str]]]) -> Response
    return Response(status, json.dumps(obj).encode("utf-8"), headers=headers)


def error(status, code, message, position=None, details=None):
    # type: (int, str, str, Optional[int], Optional[Dict[str, Any]]) -> Response
    """The server's error shape: {"error": {"code", "message", ...}}. Whatever else there
    is to say (`field`, `needs`, `position`) sits flat beside the code, as the server
    writes it (src/trailgrep/api/http.py)."""
    body = {"code": code, "message": message}  # type: Dict[str, Any]
    if position is not None:
        body["position"] = position
    if details:
        body.update(details)
    return json_response({"error": body}, status)


def fixture_name(method, template):
    # type: (str, str) -> str
    """The same rule as fixtureName in web/lib/endpoints.js."""
    parts = []
    for segment in template.split("/"):
        if segment:
            m = re.match(r"^\{([a-z_]+)\}$", segment)
            parts.append(m.group(1).upper() if m else segment)
    return "%s_%s.json" % (method, "_".join(parts))


def holds(granted, needed):
    # type: (List[str], Any) -> bool
    """True when the granted list covers `needed` (a permission or a tuple: any of)."""
    if isinstance(needed, (tuple, list)):
        return any(holds(granted, one) for one in needed)
    resource = needed.split(":")[0]
    return "*" in granted or needed in granted or (resource + ":*") in granted


def required_permission(method, template):
    # type: (str, str) -> Any
    if (method, template) in PERMISSION_OVERRIDES:
        return PERMISSION_OVERRIDES[(method, template)]
    parts = template.split("/")
    pair = PERMISSIONS.get(parts[2] if len(parts) > 2 else "")
    if not pair:
        return None
    return pair[0] if method == "GET" else pair[1]


def shift_times(value, delta, days, key=None):
    # type: (Any, timedelta, int, Optional[str]) -> Any
    """Move every RFC 3339 string in a JSON value. Midnight values are day buckets and
    move by whole days so that they stay at midnight; all others move by `delta`."""
    if isinstance(value, dict):
        return dict((k, shift_times(v, delta, days, k)) for k, v in value.items())
    if isinstance(value, list):
        return [shift_times(v, delta, days, key) for v in value]
    if not isinstance(value, str):
        return value
    m = TIME_RE.match(value)
    if m:
        moment = datetime.strptime(m.group(1) + "T" + m.group(2), "%Y-%m-%dT%H:%M:%S")
        if m.group(2) == "00:00:00" and not m.group(3):
            moment += timedelta(days=days)
        else:
            moment += timedelta(seconds=int(delta.total_seconds()))
        return moment.strftime("%Y-%m-%dT%H:%M:%S") + (m.group(3) or "") + "Z"
    if key == "month" and MONTH_RE.match(value):
        return (datetime.strptime(value + "-15", "%Y-%m-%d") + timedelta(days=days)).strftime("%Y-%m")
    return value


def parse_cookies(header):
    # type: (Optional[str]) -> Dict[str, str]
    out = {}  # type: Dict[str, str]
    for part in (header or "").split(";"):
        if "=" in part:
            name, value = part.split("=", 1)
            out[name.strip()] = unquote(value.strip())
    return out


def _matches(value, wanted):
    # type: (Any, set) -> bool
    if isinstance(value, list):
        return any(_matches(v, wanted) for v in value)
    if value is None:
        return "none" in wanted or "" in wanted
    if isinstance(value, bool):
        return ("true" if value else "false") in wanted
    return str(value) in wanted


class MockApi(object):
    """In-memory API over a fixture directory. `now` is a function returning the time."""

    def __init__(self, fixture_dir, now=None, first_run=False):
        # type: (str, Optional[Callable[[], datetime]], Any) -> None
        """`first_run` starts with no administrator. True (or "local") shows the setup
        form; "key" makes it ask for the admin API key; "remote" acts as a server that
        takes setup only from its own machine while the browser is somewhere else."""
        self.dir = fixture_dir
        self.now = now or (lambda: datetime.now(timezone.utc))
        self.first_run = bool(first_run)
        self.first_run_state = first_run if first_run in FIRST_RUN_STATES else "local"
        self.jobs = {}  # type: Dict[str, Dict[str, Any]]
        self.counter = 0
        self.load()

    # --- loading ---------------------------------------------------------------

    def _read(self, name):
        # type: (str) -> Any
        with open(os.path.join(self.dir, name), "r", encoding="utf-8") as handle:
            return json.load(handle)

    def load(self):
        # type: () -> None
        meta = self._read("_meta.json")
        anchor = datetime.strptime(meta["anchor"], "%Y-%m-%dT%H:%M:%SZ").replace(tzinfo=timezone.utc)
        started = self.now()
        delta, days = started - anchor, (started.date() - anchor.date()).days

        def move(value):
            # type: (Any) -> Any
            return shift_times(value, delta, days)

        self.fixtures = {}  # type: Dict[Tuple[str, str], Any]
        self.routes = []  # type: List[Tuple[str, str, Any]]
        for entry in meta["endpoints"]:
            method, template = entry["method"], entry["path"]
            self.fixtures[(method, template)] = move(self._read(entry["fixture"]))
            pattern = "^" + re.sub(r"\\\{[a-z_]+\\\}", "([^/]+)", re.escape(template)) + "$"
            self.routes.append((method, template, re.compile(pattern)))
        # Literal segments win over parameters: /v1/rules/coverage before /v1/rules/{id}.
        self.routes.sort(key=lambda r: (r[1].count("{"), -len(r[1])))
        self.events = move(self._read("_events.json"))
        self.details = move(self._read("_details.json"))
        self.me = move(self._read("_me.json"))
        # _me.json is what the real server answered for each role's demo user. The mock
        # has no sessions, so every role shares one fixed token.
        for answer in self.me.values():
            answer["csrf_token"] = CSRF_TOKEN
        self.lists = {}  # type: Dict[str, List[Dict[str, Any]]]
        for (method, template), data in self.fixtures.items():
            if method == "GET" and "{" not in template and isinstance(data, dict) and isinstance(data.get("items"), list):
                self.lists[template] = copy.deepcopy(data["items"])

    # --- helpers ---------------------------------------------------------------

    def _match(self, method, path):
        # type: (str, str) -> Tuple[Optional[str], List[str], bool]
        other = False
        for route_method, template, regex in self.routes:
            m = regex.match(path)
            if m:
                if route_method == method:
                    return template, [unquote(g) for g in m.groups()], True
                other = True
        return None, [], other

    def _example(self, method, template):
        # type: (str, str) -> Any
        return copy.deepcopy(self.fixtures[(method, template)])

    def _find(self, list_template, key):
        # type: (str, str) -> Optional[Dict[str, Any]]
        for item in self.lists.get(list_template, []):
            if str(item.get("id", item.get("name"))) == key:
                return item
        return None

    def _item(self, template, key):
        # type: (str, str) -> Optional[Dict[str, Any]]
        """The detail object for one item: its stored detail (or the endpoint's example)
        with the list entry's current values on top."""
        parent = template.rsplit("/", 1)[0]
        entry = self._find(parent, key)
        if entry is None:
            return None
        detail = self.details.get(template, {}).get(key)
        if template == "/v1/compliance/packs/{id}":
            # A summary contains a control count, while the detail contains
            # the control list. Never substitute a different framework's example.
            return copy.deepcopy(detail)
        out = copy.deepcopy(detail or self.fixtures.get(("GET", template)) or {})
        out.update(copy.deepcopy(entry))
        return out

    def _stamp(self):
        # type: () -> str
        return self.now().strftime("%Y-%m-%dT%H:%M:%SZ")

    def _list(self, template, query):
        # type: (str, Dict[str, str]) -> Dict[str, Any]
        items = self.lists[template]
        out = list(items)
        for key, raw in query.items():
            if key in LIST_CONTROLS or not any(key in item for item in items):
                continue
            if key == "sla" and template == "/v1/alerts":
                # `sla=breached` or `sla=at_risk`: the flag of that name in the alert's `sla`.
                out = [item for item in out if isinstance(item.get("sla"), dict) and item["sla"].get(raw)]
                continue
            wanted = set(raw.split(","))
            out = [item for item in out if _matches(item.get(key), wanted)]
        needle = query.get("q", "").strip().lower()
        if needle:
            out = [item for item in out if needle in json.dumps(item).lower()]
        if items and "created_at" in items[0] and (query.get("start") or query.get("end")):
            lo = mock_query.iso(mock_query.parse_time(query.get("start", "-3650d"), self.now()))
            hi = mock_query.iso(mock_query.parse_time(query.get("end", "now"), self.now()))
            out = [item for item in out if lo <= (item.get("created_at") or "") <= hi]
        sort = query.get("sort", "")
        if sort:
            field = sort.lstrip("-")
            out.sort(key=lambda item: (item.get(field) is None, str(item.get(field) or "").lower()), reverse=sort.startswith("-"))
        try:
            limit = max(1, min(int(query.get("limit", 100)), 1000))
            offset = max(0, int(query.get("offset", 0)))
        except ValueError:
            limit, offset = 100, 0
        # The server's list shape. `next` is the cursor of the page after this one; the
        # mock pages by offset, so its cursor is the next offset as text.
        more = offset + limit < len(out)
        return {"items": copy.deepcopy(out[offset:offset + limit]), "total": len(out), "next": str(offset + limit) if more else None}

    # --- writes ----------------------------------------------------------------

    def _create(self, template, payload):
        # type: (str, Dict[str, Any]) -> Response
        items = self.lists[template]
        item_template = next((t for _m, t, _r in self.routes if t.startswith(template + "/{") and t.count("/") == template.count("/") + 1), None)
        by_name = bool(item_template and item_template.endswith("{name}"))
        new = self._example("POST", template)
        if not isinstance(new, dict):
            return json_response(new, 201)
        new.update(dict((k, v) for k, v in payload.items() if k != "id"))
        if by_name:
            name = str(payload.get("name") or "").strip()
            if not name:
                return error(400, "invalid_request", "A name is required.", details={"field": "name"})
            if self._find(template, name):
                return error(409, "conflict", "'%s' already exists. Choose another name." % name, details={"field": "name"})
            key = name
        else:
            self.counter += 1
            prefix = re.sub(r"[0-9]+$", "", str(new.get("id") or "new_"))
            key = "%s%d" % (prefix, 9000 + self.counter)
            new["id"] = key
        for field in ("created_at", "updated_at"):
            if field in new:
                new[field] = self._stamp()
        entry = dict((k, new.get(k)) for k in items[0].keys()) if items else dict(new)
        items.insert(0, entry)
        if item_template:
            self.details.setdefault(item_template, {})[key] = copy.deepcopy(new)
        return json_response(new, 201)

    def _update(self, template, key, payload):
        # type: (str, str, Dict[str, Any]) -> Response
        parent = template.rsplit("/", 1)[0]
        entry = self._find(parent, key)
        if entry is None:
            return self._missing(template, key)
        detail = self.details.setdefault(template, {}).setdefault(key, self._item(template, key) or {})
        changes = dict((k, v) for k, v in payload.items() if k != "id")
        if "updated_at" in detail or "updated_at" in entry:
            changes["updated_at"] = self._stamp()
        if payload.get("status") == "acknowledged" and "acknowledged_at" in entry and not entry["acknowledged_at"]:
            changes["acknowledged_at"] = self._stamp()
        if payload.get("status") == "closed" and "closed_at" in entry:
            changes["closed_at"] = self._stamp()
        detail.update(changes)
        entry.update(dict((k, v) for k, v in changes.items() if k in entry))
        return json_response(self._item(template, key))

    def _missing(self, template, key):
        # type: (str, str) -> Response
        thing = template.split("/")[2].rstrip("s").replace("-", " ")
        return error(404, "not_found", "There is no %s '%s'. It may have been deleted." % (thing, key))

    # --- special endpoints -----------------------------------------------------

    def _first_run(self):
        # type: () -> Dict[str, Any]
        """What the real server answered in this first-run state (`_first_run.json`)."""
        return copy.deepcopy(self._read("_first_run.json")[self.first_run_state])

    def _refused(self, code, state=None):
        # type: (str, Optional[str]) -> Response
        """A refusal of first-run setup, as the real server worded it."""
        found = self._read("_first_run.json")[state or self.first_run_state]["refused"][code]
        return Response(found["status"], json.dumps(found["body"]).encode("utf-8"))

    def _auth(self, method, template, payload):
        # type: (str, str, Dict[str, Any]) -> Response
        sign_in = [("Set-Cookie", "%s=; Max-Age=0; Path=/; SameSite=Strict" % SIGNED_OUT_COOKIE)]
        if template == "/v1/auth/status":
            body = self._example("GET", template)
            if self.first_run:
                first = self._first_run()["status"]
                body.update({"setup_required": True, "setup": first["setup"], "signed_in": False,
                             "demo_data_loaded": False})
            else:
                body["setup_required"] = False
                body["setup"] = {"required": False, "needs_bootstrap_key": False, "local_only": False,
                                 "allowed_from_this_address": False}
            return json_response(body)
        if template == "/v1/auth/logout":
            return json_response(self._example("POST", template), headers=[("Set-Cookie", "%s=1; Path=/; SameSite=Strict" % SIGNED_OUT_COOKIE)])
        # The codes, fields and words are the server's (src/trailgrep/api/routes/auth.py).
        email = str(payload.get("username") or payload.get("email") or "").strip()
        password = str(payload.get("password") or "")
        if template == "/v1/auth/login":
            if not email or not password:
                return error(400, "invalid_request", "`username` and `password` are required.", details={"field": "username" if not email else "password"})
            if self.first_run or password == "wrong":
                return error(401, "unauthenticated", "invalid user name or password")
            return json_response(self._example("POST", template), headers=sign_in)
        if not self.first_run:
            return self._refused("setup_done", "local")
        # The proof this install asks for comes first, as on the server.
        if self.first_run_state == "key":
            sent = str(payload.get("bootstrap_key") or "").strip()
            if not sent:
                return self._refused("bootstrap_key_required")
            if sent != self._first_run()["bootstrap_key"]:
                return self._refused("bootstrap_key_invalid")
        if self.first_run_state == "remote":
            return self._refused("setup_not_local")
        if not email:
            return error(400, "invalid_request", "Send a username (or an email address) and a password.")
        # A name can be taken before anyone can sign in: a service account holds it.
        if email == self._read("_first_run.json")["key"]["service_account"]:
            return self._refused("username_taken", "key")
        if password.lower() == email.lower():
            return self._refused("weak_password_is_username", "local")
        if len(password) < 12:
            return self._refused("weak_password", "local")
        self.first_run = False
        body = self._example("POST", template)
        name = str(payload.get("name") or payload.get("display_name") or email)
        body["user"].update({"name": name, "display_name": name, "email": email, "username": email})
        workspace = payload.get("workspace_name") or payload.get("workspace")
        if workspace:
            body["workspace"]["name"] = workspace
        return json_response(body, 201, headers=sign_in)

    def _home(self, me):
        # type: (Dict[str, Any]) -> Dict[str, Any]
        granted = me["permissions"]
        body = self._example("GET", "/v1/home")
        if not holds(granted, "alerts:read") and not holds(granted, "query:run"):
            panels = ["connections"]  # an ingest-only caller sees connection health only
        else:
            panels = [name for name, need in HOME_PANELS if need is None or holds(granted, need)]
            if holds(granted, "alerts:write") and not holds(granted, "rules:write"):
                panels.remove("alerts")
                panels.insert(0, "alerts")  # triage roles see alerts first
        def may_open(item):
            # type: (Dict[str, Any]) -> bool
            path = (item.get("link") or {}).get("path", "")
            need = next((perm for prefix, perm in LINK_PERMISSIONS if path.startswith(prefix)), None)
            return need is None or holds(granted, need)
        if isinstance(body.get("needs_attention"), dict):
            body["needs_attention"]["items"] = [item for item in body["needs_attention"].get("items") or [] if may_open(item)]
        for name in [key for key, value in body.items() if isinstance(value, dict) and key not in panels and key != "reasons"]:
            del body[name]
        # Like the server: only panels that have a value are listed to be drawn.
        body["panels"] = [name for name in panels if body.get(name) is not None]
        body.setdefault("reasons", {})
        return body

    def _entity(self, template, params, me):
        # type: (str, List[str], Dict[str, Any]) -> Dict[str, Any]
        """An entity page or its timeline. Any value opens; the numbers for values that
        are not in the entity list are the example's."""
        kind, value = params[0], params[1]
        body = self._example("GET", template)
        body.update({"kind": kind, "value": value})
        if template.endswith("/timeline"):
            items = []
            for event in self._events_for(me):
                if value in json.dumps(event):
                    ecs = event.get("ecs") or {}
                    action = (ecs.get("event") or {}).get("action")
                    items.append({"time": event["_time"], "source_type": event["_type"], "action": action,
                                  "outcome": (ecs.get("event") or {}).get("outcome"),
                                  "summary": "%s by %s" % (action, (ecs.get("user") or {}).get("name")),
                                  "event_id": event["_id"], "index": event.get("_index", "main")})
            body.update({"items": items[:200], "total": len(items)})
            return body
        entry = next((e for e in self.lists.get("/v1/entities", []) if e.get("kind") == kind and e.get("value") == value), None)
        if entry:
            body.update(copy.deepcopy(entry))
        return body

    def _events_for(self, me):
        # type: (Dict[str, Any]) -> List[Dict[str, Any]]
        """The events this caller may read: its indexes and its restriction filter."""
        scope = me.get("data_scope") or {}
        indexes = scope.get("indexes") or []
        events = self.events if "*" in indexes else [e for e in self.events if e.get("_index") in indexes]
        if scope.get("restriction_filter"):
            allowed = compile_filter(scope["restriction_filter"])
            events = [e for e in events if allowed(e)]
        return events

    def _query(self, method, template, params, query, payload, me):
        # type: (str, str, List[str], Dict[str, str], Dict[str, Any], Dict[str, Any]) -> Optional[Response]
        events, now = self._events_for(me), self.now()
        if template == "/v1/query":
            return json_response(mock_query.run_query(events, payload, now))
        if template == "/v1/query/validate":
            return json_response(mock_query.validate(payload))
        if template == "/v1/query/suggest":
            return json_response(mock_query.suggest(events, payload))
        if template == "/v1/query/histogram":
            return json_response(mock_query.histogram(events, payload, now))
        if template == "/v1/query/translate":
            return json_response(mock_query.translate(payload))
        if template == "/v1/query/export":
            content_type, filename, text = mock_query.export(events, payload, now)
            return Response(200, text.encode("utf-8"), content_type + "; charset=utf-8",
                            [("Content-Disposition", 'attachment; filename="%s"' % filename)])
        if template == "/v1/query/context":
            if not query.get("event_id"):
                return error(400, "invalid_request", "event_id is required.")
            found = mock_query.context(events, query)
            return json_response(found) if found else error(404, "not_found", "That event is not in the demo data.")
        if template == "/v1/query/tail":
            return self._tail(payload)
        if template == "/v1/query/jobs" and method == "POST":
            self.counter += 1
            job_id = "job_%06d" % self.counter
            self.jobs[job_id] = {"result": mock_query.run_query(events, payload, now), "at": self._stamp()}
            return json_response({"job_id": job_id, "status": "running"}, 202)
        if template != "/v1/query/jobs/{id}":
            return None  # the history and the list of jobs answer from their fixtures
        job = self.jobs.get(params[0])
        if job is None:
            return error(404, "not_found", "There is no query job '%s'. Jobs are kept for one hour." % params[0])
        if method == "DELETE":
            del self.jobs[params[0]]
            return json_response({"cancelled": True, "job_id": params[0]})
        result = copy.deepcopy(job["result"])
        rows = result["rows"] if result["rows"] is not None else result["events"]
        offset, limit = int(query.get("offset", 0) or 0), int(query.get("limit", 100) or 100)
        page = rows[offset:offset + limit]
        result["rows" if result["rows"] is not None else "events"] = page
        return json_response({"job_id": params[0], "status": "done", "progress": 1.0, "started_at": job["at"], "finished_at": job["at"],
                              "result": result, "offset": offset, "limit": limit, "total_rows": len(rows), "error": None})

    def _tail(self, payload):
        # type: (Dict[str, Any]) -> Response
        """Live tail, acted out: the first poll answers the captured events, every later
        one (it carries the cursor) says nothing new has arrived. A query with stages is
        refused the way the server refuses it."""
        if "|" in str(payload.get("query") or ""):
            return error(400, "unsupported_query",
                         "Live tail shows events as they arrive, so it takes a filter only: no stages after a |, no subquery "
                         "and no let. Remove everything from the first | on, or run the whole query as a search "
                         "(POST /v1/query, the search page), which aggregates.", details={"field": "query"})
        body = self._example("POST", "/v1/query/tail")
        after = payload.get("after")
        if after is not None and not isinstance(after, str):
            return error(400, "invalid_cursor", "`after` must be the `next` of the answer before, or latest.", details={"field": "after"})
        if after and after != "latest":
            body.update({"items": [], "more": False, "poll_after_ms": 2000, "lag_ms": None, "skipped": 0, "reset": False})
        return json_response(body)

    # --- entry point -----------------------------------------------------------

    def handle(self, method, path, query=None, headers=None, body=b""):
        # type: (str, str, Optional[Dict[str, str]], Optional[Dict[str, str]], bytes) -> Response
        """One request in, one Response out. Header names may be in any case."""
        query = dict(query or {})
        headers = dict((k.lower(), v) for k, v in (headers or {}).items())
        cookies = parse_cookies(headers.get("cookie"))
        method = method.upper()
        if path == "/v1/auth/oidc/start" and method == "GET":
            return Response(302, b"", headers=[("Location", "/"), ("Set-Cookie", "%s=; Max-Age=0; Path=/; SameSite=Strict" % SIGNED_OUT_COOKIE)])
        template, params, known = self._match(method, path.rstrip("/") or "/")
        if template is None:
            if known:
                return error(405, "method_not_allowed", "%s is not allowed on %s." % (method, path))
            return error(404, "not_found", "There is no API endpoint %s %s." % (method, path))
        payload = {}  # type: Any
        if method in WRITE_METHODS and body:
            try:
                payload = json.loads(body.decode("utf-8"))
            except (ValueError, UnicodeDecodeError):
                return error(400, "invalid_json", "The request body is not valid JSON.")
            if not isinstance(payload, dict):
                return error(400, "invalid_json", "The request body must be a JSON object.")
        if template in AUTH_TEMPLATES:
            return self._auth(method, template, payload)
        bearer = headers.get("authorization", "").lower().startswith("bearer ")
        if template != "/v1/status" and not bearer and (self.first_run or cookies.get(SIGNED_OUT_COOKIE) == "1"):
            return error(401, "unauthenticated", "Sign in to continue.")
        role = cookies.get(ROLE_COOKIE, "admin")
        role = role if role in self.me else "admin"
        me = self.me[role]
        if method in WRITE_METHODS and not bearer and headers.get("x-csrf-token") != me["csrf_token"]:
            return error(403, "csrf_failed", "The X-CSRF-Token header is missing or wrong. Read the token from GET /v1/me.")
        needed = required_permission(method, template)
        if needed and not holds(me["permissions"], needed):
            name = needed if isinstance(needed, str) else needed[0]
            return error(403, "forbidden", "Your role does not include %s. Ask an administrator to grant it." % name, details={"needs": [name]})
        try:
            return self._dispatch(method, template, params, query, payload, me, role)
        except QueryError as exc:
            return error(400, "invalid_query", exc.message, exc.position)

    def _dispatch(self, method, template, params, query, payload, me, role):
        # type: (str, str, List[str], Dict[str, str], Dict[str, Any], Dict[str, Any], str) -> Response
        if template == "/v1/me":
            body = copy.deepcopy(me)
            body["mock"] = {"role": role, "roles": sorted(self.me.keys())}
            return json_response(body)
        if template == "/v1/home":
            return json_response(self._home(me))
        if template.startswith("/v1/query"):
            answer = self._query(method, template, params, query, payload, me)
            if answer is not None:
                return answer
        if template == "/v1/indexes/{name}/fields":
            if self._find("/v1/indexes", params[0]) is None:
                return self._missing(template, params[0])
            events = [e for e in self._events_for(me) if e.get("_index") == params[0]]
            body = self._example("GET", template)
            hidden = ("_id", "_file", "_ingest_time", "_time")
            body.update({"index": params[0], "sample": len(events),
                         "fields": [f for f in mock_query.field_stats(events, top=int(query.get("top", 5) or 5)) if f["name"] not in hidden]})
            return json_response(body)
        if template.startswith("/v1/entities/{kind}/{value}"):
            return json_response(self._entity(template, params, me))
        if method == "GET" and template in self.lists:
            return json_response(self._list(template, query))
        if method == "POST" and template in self.lists:
            return self._create(template, payload)
        parent = template.rsplit("/", 1)[0]
        if template.endswith("}") and parent in self.lists:  # /v1/things/{id}
            if method == "GET":
                found = self._item(template, params[0])
                return json_response(found) if found is not None else self._missing(template, params[0])
            if method in ("PUT", "PATCH"):
                return self._update(template, params[0], payload)
            entry = self._find(parent, params[0])
            if entry is None:
                return self._missing(template, params[0])
            self.lists[parent].remove(entry)
            return json_response({"deleted": True, "id": params[0]})
        owner = re.match(r"^(/v1/[a-z\-]+)/\{[a-z_]+\}/", template)
        if owner and owner.group(1) in self.lists:  # /v1/things/{id}/sub
            item_template = template[:template.index("}") + 1]
            if self._find(owner.group(1), params[0]) is None:
                return self._missing(template, params[0])
            if template in EFFECTS:
                return self._update(item_template, params[0], EFFECTS[template])
            stored = self.details.get(template, {}).get(params[0])
            if method == "GET" and stored is not None:
                return json_response(copy.deepcopy(stored))
        example = self._example(method, template)
        if method == "GET" and isinstance(example, dict) and set(example) == FILE_KEYS:
            return Response(200, str(example["body"]).encode("utf-8"), str(example["content_type"]),
                            [("Content-Disposition", 'attachment; filename="%s"' % example["filename"])])
        return json_response(example)
