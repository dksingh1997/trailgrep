"""The real API server, in process, with a small deterministic data set.

    from mockgen import realapp
    demo = realapp.build()                    # the server app, seeded, clock running
    status, headers, body = demo.handle("GET", "/v1/auth/status", {}, b"")

`build` makes `trailgrep.server.App` over a temporary data directory and the in-memory
engine (`trailgrep.engine.fake.FakeEngine`), runs the real first-run setup for an
administrator and then fills it:

- with `trailgrep.demo.seed` when that package is there: a few thousand events of ten
  source types in four indexes, their connections, the core rule packs, the alerts and
  cases of its stories, saved queries and one user per built-in role;
- otherwise (the package is missing, or its seeding fails) with the small seeding in
  this file: events of three source types in the index `main`, four rules and the
  alerts they raise, a saved query. `Demo.seeded` says which one ran, and why.

Either way the users of the built-in roles get one known password, so every role can be
signed in to, and a dashboard is added. Everything goes through the server's own
handlers and services, so what the web app reads back is what a real deployment would
answer. `handle` is `App.handle`: real sign-in, the session cookie, the CSRF check, the
router's dispatch and the audit log.

Used by `dev_server.py --demo`, by the web tests (`tests/web/web_mock_bridge.py --demo`)
and by `mockgen/capture.py`, which writes the fixtures in `web/mock/` from its answers.

Everything here is invented: account 111122223333, example.com and the documentation
IP ranges. Python 3.9, standard library only.
"""

import json
import os
import sys
import tempfile
import time
from datetime import timedelta
from typing import Any, Dict, List, Optional, Tuple  # noqa: F401 (used in type comments)

HERE = os.path.dirname(os.path.abspath(__file__))
WEB = os.path.dirname(HERE)
ROOT = os.path.dirname(WEB)
for _path in (os.path.join(ROOT, "src"), WEB):
    if _path not in sys.path:
        sys.path.insert(0, _path)

from mockgen import events as event_source  # noqa: E402

# Signs the throwaway store's secrets and sessions. Never used outside a demo.
SECRET_KEY = "demo-only-secret-key-0123456789abcdef"
PASSWORD = "walnut-tram-Signal-88"
WORKSPACE = "Example Corp"
INDEX = "main"            # where the fallback seeding puts its events
ANCHOR = event_source.ANCHOR.timestamp()
# A fixed moment that is already past, one week before the anchor: the web tests run
# the server at it, so a test sees the same data on every run and never data from
# "later today".
TEST_NOW = ANCHOR - 7 * 86400
EVENT_SCALE = 8          # fallback: about 2,900 routine events plus the story
DEMO_EVENTS = 3000       # what trailgrep.demo.seed is asked for
DEMO_DAYS = 14           # the history trailgrep.demo makes (trailgrep.demo.logs.DAYS)
DEMO_SEED = 1
# role -> (user name, display name). The administrator is made by first-run setup; the
# others carry the names trailgrep.demo gives its users, so both seedings sign in alike.
# The demo's own `demo-ingest` is a service account: it has no password and never opens
# the web app, so the person who shows the app with the ingest role is someone else.
PEOPLE = {
    "admin": ("admin@example.com", "Dana Admin"),
    "detection_engineer": ("demo-detection-engineer", "Demo detection engineer"),
    "analyst": ("demo-analyst", "Demo analyst"),
    "reader": ("demo-reader", "Demo reader"),
    "ingest": ("demo-ingest-operator", "Demo ingest operator"),
}

RULES = [
    {"id": "aws.iam.user-created", "name": "IAM user created",
     "description": "A new IAM user was created. Attackers add users to keep access.",
     "severity": "high", "status": "active",
     "query": "_type=aws:cloudtrail eventName=CreateUser not errorCode:*",
     "window": "15m", "every": "5m", "group_by": ["userIdentity.arn"], "dedup": "1h",
     "tags": ["attack.persistence", "attack.t1136.003"], "sinks": [],
     "alert": {"title": "IAM user {{ requestParameters.userName }} created by {{ userIdentity.arn }}",
               "fields": [{"label": "Source IP", "value": "{{ sourceIPAddress }}"}],
               "runbook": "https://example.com/runbooks/iam-users"}},
    {"id": "aws.cloudtrail.logging-stopped", "name": "CloudTrail logging stopped or deleted",
     "description": "Someone tried to stop or delete a trail, which hides what follows.",
     "severity": "critical", "status": "active",
     "query": "_type=aws:cloudtrail eventName in (StopLogging, DeleteTrail)",
     "window": "15m", "every": "5m", "group_by": ["userIdentity.arn"], "dedup": "1h",
     "tags": ["attack.defense-evasion", "attack.t1562.008"], "sinks": [],
     "alert": {"title": "{{ eventName }} on a trail by {{ userIdentity.arn }}",
               "fields": [{"label": "Source IP", "value": "{{ sourceIPAddress }}"}]}},
    {"id": "okta.sign-in-failures", "name": "Okta sign-in failures from one address",
     "description": "Failed sign-ins from one address, the start of a password spray.",
     "severity": "medium", "status": "active",
     "query": "_type=okta:system eventType=user.session.start outcome.result=FAILURE",
     "window": "1h", "every": "10m", "group_by": ["client.ipAddress"], "dedup": "6h",
     "tags": ["attack.credential-access", "attack.t1110.003"], "sinks": [],
     "alert": {"title": "Failed Okta sign-ins from {{ client.ipAddress }}"}},
    {"id": "github.repo-made-public", "name": "GitHub repository made public",
     "description": "A private repository became public.",
     "severity": "low", "status": "staging",
     "query": "_type=github:audit action=repo.access visibility=public",
     "window": "15m", "every": "5m", "group_by": ["repo"], "dedup": "1d",
     "tags": ["attack.exfiltration"], "sinks": [],
     "alert": {"title": "{{ repo }} was made public by {{ actor }}"}},
]
SAVED_QUERY = {"name": "Activity from 203.0.113.66", "description": "Everything the unfamiliar address did.",
               "query": "ecs.source.ip=203.0.113.66", "start": "-24h", "end": "now", "shared": True,
               "tags": ["investigation"]}



class Clock(object):
    """The server's clock. Fixed while the data is seeded and in tests; `run()` lets it
    follow the wall clock, which is what a person looking at the demo wants."""

    def __init__(self, now):
        # type: (float) -> None
        self.time = float(now)
        self.offset = None  # type: Optional[float]

    def __call__(self):
        # type: () -> float
        return self.time if self.offset is None else time.time() + self.offset

    def run(self):
        # type: () -> None
        self.offset = self.time - time.time()


class _SteadyIds(object):
    """Stands in for `os` inside `trailgrep.store.records` while a demo is built.

    A record id is its millisecond and then ten bytes from the operating system. The
    demo makes many records in the same millisecond (ten dashboards, the alerts of one
    replayed minute) and then lists or walks them in id order, so with real random
    bytes two builds differ: other alerts are acknowledged, the dashboards change
    places, and no fixture can be compared with a fresh capture. A counter in place of
    the random bytes keeps "made later sorts later" and makes every build the same.
    Only the id maker sees this; passwords, sessions and keys keep the real source."""

    count = 0

    def __init__(self, real):
        # type: (Any) -> None
        self._real = real

    def urandom(self, size):
        # type: (int) -> bytes
        _SteadyIds.count += 1
        return _SteadyIds.count.to_bytes(size, "big")

    def __getattr__(self, name):
        # type: (str) -> Any
        return getattr(self._real, name)


def steady_ids(on=True):
    # type: (bool) -> None
    """Turn the counted ids on (while seeding and in tests) or off (a demo a person
    looks at, where the clock runs and ids come from the operating system again)."""
    from trailgrep.store import records
    real = getattr(records.os, "_real", records.os)
    records.os = _SteadyIds(real) if on else real


class Demo(object):
    """A seeded server app and the way to call it."""

    def __init__(self, app, clock, holder, first_run):
        # type: (Any, Clock, Any, bool) -> None
        self.app = app
        self.clock = clock
        self.first_run = first_run
        self.logs = []  # type: List[str]
        self._holder = holder  # the temporary directory; removed when this is closed
        self.seeded = {}  # type: Dict[str, Any]
        #: Where requests come from. The server lets only its own machine create the
        #: first administrator, unless it was started with an admin API key.
        self.remote_ip = "127.0.0.1"

    def handle(self, method, target, headers=None, body=b""):
        # type: (str, str, Optional[Dict[str, str]], bytes) -> Tuple[int, List[Tuple[str, str]], bytes, str]
        """One request through the real server: `(status, headers, body, content type)`."""
        from trailgrep.api import Request
        sent = dict((str(name).lower(), value) for name, value in (headers or {}).items())
        request = Request.build(method.upper(), target, body=body or None, headers=sent, remote_ip=self.remote_ip)
        if self.clock.offset is None:
            # A fixed clock would give two records made by two requests the same time,
            # and their order in a list would then depend on the random part of their
            # ids. One second per request keeps every run in the same order.
            self.clock.time += 1.0
        response = self.app.handle(request)
        content_type = response.content_type or "application/json; charset=utf-8"
        return response.status, list(response.headers), response.data(), content_type

    def client(self, role=None):
        # type: (Optional[str]) -> "Client"
        """A cookie-keeping caller; signed in as the user of `role` when one is given."""
        caller = Client(self)
        if role:
            caller.sign_in(role)
        return caller

    def data_paths(self):
        # type: () -> List[str]
        """The temporary directory under each name it goes by (a link in the path gives
        it two). Answers that hold a path hold one of these."""
        if self._holder is None:
            return []
        return sorted(set([self._holder.name, os.path.realpath(self._holder.name)]))

    def close(self):
        # type: () -> None
        try:
            self.app.close()
        finally:
            if self._holder is not None:
                self._holder.cleanup()
                self._holder = None


class Client(object):
    """What a browser does: keeps cookies and sends the CSRF token on writes."""

    def __init__(self, demo):
        # type: (Demo) -> None
        self.demo = demo
        self.cookies = {}  # type: Dict[str, str]
        self.csrf = None  # type: Optional[str]

    def call(self, method, target, body=None, raw=False):
        # type: (str, str, Any, bool) -> Tuple[int, Any]
        """`(status, parsed JSON body)`, or the body's text with `raw`."""
        headers = {"accept": "application/json"}
        if self.cookies:
            headers["cookie"] = "; ".join("%s=%s" % pair for pair in sorted(self.cookies.items()))
        if self.csrf and method.upper() not in ("GET", "HEAD", "OPTIONS"):
            headers["x-csrf-token"] = self.csrf
        data = b""
        if body is not None:
            data = json.dumps(body).encode("utf-8")
            headers["content-type"] = "application/json"
        status, reply_headers, payload, _ = self.demo.handle(method, target, headers, data)
        for name, value in reply_headers:
            if name.lower() != "set-cookie":
                continue
            pair, _, rest = value.partition(";")
            cookie, _, content = pair.partition("=")
            if not content or "max-age=0" in rest.lower():
                self.cookies.pop(cookie.strip(), None)
            else:
                self.cookies[cookie.strip()] = content
        text = payload.decode("utf-8", "replace")
        if raw:
            return status, text
        try:
            found = json.loads(text) if text else None
        except ValueError:
            found = text
        if isinstance(found, dict) and found.get("csrf_token"):
            self.csrf = found["csrf_token"]
        return status, found

    def must(self, method, target, body=None):
        # type: (str, str, Any) -> Any
        status, found = self.call(method, target, body)
        if status >= 300:
            raise RuntimeError("%s %s answered %d: %s" % (method, target, status, json.dumps(found)[:400]))
        return found

    def sign_in(self, role):
        # type: (str) -> Any
        username = PEOPLE[role][0]
        return self.must("POST", "/v1/auth/login", {"username": username, "password": PASSWORD})


def package_seed():
    # type: () -> Tuple[Any, Optional[str]]
    """`(trailgrep.demo.seed, None)`, or `(None, why)` when that package cannot be used."""
    try:
        import trailgrep.demo as package
    except Exception as exc:  # noqa: BLE001 - the package is optional
        return None, "trailgrep.demo cannot be imported (%s: %s)" % (type(exc).__name__, exc)
    found = getattr(package, "seed", None)
    if not callable(found):
        return None, "trailgrep.demo has no seed function"
    return found, None


def demo_events(now, scale=EVENT_SCALE):
    # type: (float, int) -> List[Dict[str, Any]]
    """The generator's events moved so that its anchor is `now`. Events carry no
    `_index`: the index is where they are stored, not a field of the event."""
    import mock_api
    events = event_source.build_events(scale=scale)
    moved = mock_api.shift_times(events, timedelta(seconds=now - ANCHOR), int((now - ANCHOR) // 86400))
    for event in moved:
        event.pop("_index", None)
    return moved


def seed_events(app, now, scale=EVENT_SCALE):
    # type: (Any, float, int) -> List[Dict[str, Any]]
    events = demo_events(now, scale)
    app.engine.add(INDEX, events)
    # The usage counters ingest would have written: bytes and events per day and source.
    totals = {}  # type: Dict[Tuple[str, str], List[int]]
    for event in events:
        key = (event["_time"][:10], event.get("_type") or "unknown")
        entry = totals.setdefault(key, [0, 0])
        entry[0] += len(json.dumps(event, separators=(",", ":")))
        entry[1] += 1
    for (day, source), (size, count) in sorted(totals.items()):
        app.store.add_usage(index=INDEX, source=source, when=day + "T12:00:00Z",
                            bytes_ingested=size, events_ingested=count)
    return events


def set_up(demo):
    # type: (Demo) -> Client
    """The real first-run setup: the administrator and the workspace's name."""
    admin = Client(demo)
    username, name = PEOPLE["admin"]
    admin.must("POST", "/v1/auth/setup", {"username": username, "email": username, "password": PASSWORD,
                                          "name": name, "workspace": WORKSPACE})
    return admin


def seed_people(demo):
    # type: (Demo) -> int
    """One user per other built-in role, each with the demo password. A user the demo
    package already made (it gives them no password) gets the password; a missing one
    is made."""
    app = demo.app
    for role in sorted(PEOPLE):
        if role == "admin":
            continue
        username, name = PEOPLE[role]
        user = app.store.get_by_unique("users", username)
        if user is None:
            app.auth.create_user(username, PASSWORD, roles=[role], email=username + "@example.com",
                                 display_name=name, type="human")
        else:
            app.auth.set_password(user.id, PASSWORD)
    return len(PEOPLE)


def seed_detections(demo, admin, now):
    # type: (Demo, Client, float) -> int
    """The rules, then the alerts they raise: the detection service is ticked through
    the two hours around the story in the events, as its scheduler would have."""
    for rule in RULES:
        admin.must("POST", "/v1/rules", rule)
    service = demo.app.services.get("detect")
    if service is None:
        return 0
    story = now - (3 * 60 + 10) * 60
    raised = 0
    for minutes in range(-60, 65, 5):
        demo.clock.time = story + minutes * 60
        raised += len(service.tick(demo.clock.time))
    service.drain()
    demo.clock.time = now
    return raised


def _start(now, first_run, data_dir, admin_key=None, listen=None):
    # type: (float, bool, Optional[str], Optional[str], Optional[str]) -> Demo
    from trailgrep.engine.fake import FakeEngine
    from trailgrep.server import App

    clock = Clock(now)
    steady_ids(True)
    holder = None
    if data_dir is None:
        holder = tempfile.TemporaryDirectory(prefix="trailgrep-demo-")
        data_dir = os.path.join(holder.name, "data")
    logs = []  # type: List[str]
    env = {"TRAILGREP_SECRET_KEY": SECRET_KEY}
    if admin_key:
        env["TRAILGREP_ADMIN_API_KEY"] = admin_key
    config = {"data_dir": data_dir, "scheduler": False}  # type: Dict[str, Any]
    if listen:
        config["listen"] = listen
    try:
        app = App(config, engine=FakeEngine(), clock=clock,
                  env=env, log=logs.append,
                  auth_overrides={"password_iterations": 1000})
    except Exception:
        if holder is not None:
            holder.cleanup()
        raise
    demo = Demo(app, clock, holder, first_run)
    demo.logs = logs
    whole(demo)
    return demo


class Incomplete(RuntimeError):
    """The server came up without a route module."""


def whole(demo):
    # type: (Demo) -> None
    """Raise `Incomplete` unless every route module of the server loaded.

    The server itself goes on without a feature whose routes do not load and says so in
    its status. A demo or a test that went on would meet the gap much later, as a 404
    from some page, with nothing to say why: so this says it at once, with the reason
    the server logged."""
    skipped = sorted((name, state) for name, state in demo.app.route_report.items() if state != "ok")
    if not skipped:
        return
    demo.close()
    raise Incomplete("The server started without the route module%s %s, so its endpoints would answer 404." % (
        "" if len(skipped) == 1 else "s", "; ".join("%s (%s)" % pair for pair in skipped)))


def _from_package(demo, seed, now, events, days):
    # type: (Demo, Any, float, int, float) -> None
    """Setup, then `trailgrep.demo.seed`, then the password of each role's user."""
    admin = set_up(demo)
    summary = seed(demo.app, days=days, events=events, now=now, seed=DEMO_SEED)
    demo.clock.time = now
    users = seed_people(demo)
    admin.call("POST", "/v1/auth/logout", {})
    sources = summary.get("sources") or {}
    indexes = [entry.get("name") for entry in summary.get("indexes") or [] if entry.get("events")]
    demo.seeded = {"by": "trailgrep.demo", "why": None, "events": summary.get("events", 0),
                   "source_types": sorted(sources), "indexes": indexes,
                   "rules": summary.get("rules", 0), "alerts": (summary.get("alerts") or {}).get("total", 0),
                   "cases": len(summary.get("cases") or []), "users": users}


def _from_here(demo, now, scale, why):
    # type: (Demo, float, int, Optional[str]) -> None
    """The small seeding of this file."""
    admin = set_up(demo)
    events = seed_events(demo.app, now, scale)
    users = seed_people(demo)
    seed_detections(demo, admin, now)
    admin.must("POST", "/v1/saved-queries", SAVED_QUERY)
    # The demo package installs the built-in dashboards; this seeding installs the first.
    for item in ((admin.call("GET", "/v1/dashboards/builtin")[1] or {}).get("items") or [])[:1]:
        admin.call("POST", "/v1/dashboards/builtin/%s/install" % item["name"], {})
    admin.call("POST", "/v1/auth/logout", {})
    demo.seeded = {"by": "web/mockgen/realapp.py", "why": why, "events": len(events),
                   "source_types": sorted(set(e.get("_type") for e in events)), "indexes": [INDEX],
                   "rules": len(RULES), "alerts": demo.app.store.count("alerts"), "cases": 0, "users": users}


def build(now=None, first_run=False, scale=EVENT_SCALE, live=False, data_dir=None, package=True,
          events=DEMO_EVENTS, days=DEMO_DAYS, admin_key=None, listen=None, fallback=True):
    # type: (Optional[float], bool, int, bool, Optional[str], bool, int, float, Optional[str], Optional[str], bool) -> Demo
    """The seeded server.

    now: the moment the data ends (default: the fixed anchor, so two builds are alike).
    first_run: nothing at all, not even an administrator: the app opens at setup.
    admin_key: with first_run, start the server with this admin API key: the setup
    page then asks for it (`bootstrap_key`).
    listen: with first_run, the address the server is told it listens on. A server on
    every interface takes setup only from its own machine (`Demo.remote_ip` says
    where a request comes from).
    live: let the clock run after seeding (the dev server); tests keep it fixed.
    data_dir: where the store goes (default: a temporary directory, removed on close).
    package: use `trailgrep.demo.seed` when it is there (events, days: what it is asked
    for); False, or a package that is missing or fails, gives this file's own seeding
    (scale: how many times its routine events).
    fallback: False makes a package that is missing or fails an error, raised as it
    is, instead of a reason for the small seeding. The web tests ask for that: they are
    written against the package's data and would fail one by one against other data.

    A server that comes up without a route module is an error either way (`whole`).
    """
    now = float(ANCHOR if now is None else now)
    demo = _start(now, first_run, data_dir, admin_key if first_run else None, listen if first_run else None)
    if first_run:
        demo.seeded = {"by": None, "why": "first run: an empty workspace", "events": 0, "source_types": [],
                       "indexes": [], "rules": 0, "alerts": 0, "cases": 0, "users": 0}
    else:
        seed, why = package_seed() if package else (None, "asked for the small seeding")
        if seed is None and package and not fallback:
            demo.close()
            raise RuntimeError("The demo data cannot be loaded: %s." % why)
        if seed is not None:
            try:
                _from_package(demo, seed, now, events, days)
            except Exception as exc:  # noqa: BLE001 - whatever it is, the demo still starts
                if demo._holder is None:
                    raise  # the caller's own directory is half filled: do not go on in it
                if not fallback:
                    demo.close()
                    raise
                why = "trailgrep.demo.seed failed (%s: %s)" % (type(exc).__name__, exc)
                demo.close()
                demo = _start(now, first_run, None)
                seed = None
        if seed is None:
            try:
                _from_here(demo, now, scale, why)
            except Exception as exc:  # noqa: BLE001 - say what led here, not only how it ended
                demo.close()
                raise RuntimeError("The small seeding failed (%s: %s). It was used because: %s." % (
                    type(exc).__name__, exc, why)) from exc
    if live:
        demo.clock.run()
        steady_ids(False)
    return demo
