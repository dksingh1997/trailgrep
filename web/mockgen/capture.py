"""Capture what the real server answers, to be written as the fixtures in web/mock/.

    from mockgen import capture
    found = capture.capture()
    found.bodies[("GET", "/v1/home")]     the response body, made repeatable
    found.me                              GET /v1/me for the user of each built-in role
    found.skipped[("GET", "/v1/cases")]   why an endpoint was not captured

The server is the real one, in process, over the seeded demo data (`realapp.build()`
with its clock fixed at the anchor), called the way a browser calls it: signed in, with
the session cookie and the CSRF token. Each endpoint of web/lib/endpoints.js is tried:

- the ones in RECIPES are called as written there (sign-in, Home, every query endpoint,
  saved queries, dashboards; reports, compliance packs and playbooks from
  `capture_more.py`);
- any other GET with no path parameter is called as the administrator;
- any other GET with one path parameter is called for the first item of its list.

An endpoint is left out, with the reason, when the server has no such route, when the
demo data has nothing for it (an empty list teaches the web app nothing), or when it is
a write with no recipe. build.py keeps the hand-written fixture for those.

Two runs give the same bytes: the clock is fixed, the data is seeded from fixed random
seeds, and the values that still differ from run to run (ids with a random part, tokens,
how many milliseconds a query took) are replaced by stable stand-ins in `Repeatable`.
Python 3.9, standard library only.
"""

import base64
import json
import os
import re
import sys
import time
from typing import Any, Callable, Dict, List, Optional, Tuple  # noqa: F401 (used in type comments)
from urllib.parse import quote

HERE = os.path.dirname(os.path.abspath(__file__))
WEB = os.path.dirname(HERE)
for _path in (WEB,):
    if _path not in sys.path:
        sys.path.insert(0, _path)

from mockgen import capture_more, realapp  # noqa: E402

Key = Tuple[str, str]
ROLES = ("admin", "detection_engineer", "analyst", "reader", "ingest")
# What the unfamiliar address did in AWS, without its bulk downloads: a handful of events
# in either seeding (web/mockgen/realapp.py). The story is days old in the demo
# package's data (ten of its fourteen days back), so it is asked for over the whole
# period.
STORY_QUERY = "ecs.source.ip=203.0.113.66 _type=aws:cloudtrail not eventName=GetObject"
STORY_RANGE = {"start": "-14d", "end": "now"}
TABLE_QUERY = "_type=aws:cloudtrail | stats count() as events by eventName | sort -events | head 8"

# A store id: a short prefix, an underscore and 26 characters, part time and part random.
_ID = re.compile(r"\b([a-z]{2,8})_[0-9a-z]{26}\b")
_REQUEST = re.compile(r"\breq_[0-9a-f]{16}\b")
# A check of past data lives in memory under a random name.
_JOB = re.compile(r"\bbt_[0-9a-f]{16}\b")
# A maintenance window of a rule is named with a random number too.
_WINDOW = re.compile(r"\bmw_[0-9a-f]{16}\b")
# The server process names itself with a random number when it starts.
_HOLDER = re.compile(r"\bh_[0-9a-f]{16}\b")
# The sentence about a demo load ends with how long it took on this machine.
_TOOK = re.compile(r"\bin \d+(?:\.\d+)? seconds\.")
_HEX = re.compile(r"\b[0-9a-f]{64}\b")
_TIMINGS = ("engine_ms", "total_ms", "duration_ms", "took_ms", "last_tick_ms", "uptime_seconds")
# A playbook step's key is made from a random number; a request it would send carries it.
_STEP_KEYS = ("idempotency_key", "Idempotency-Key")
_CURSORS = ("next", "cursor", "next_cursor")
# The ingest pipeline stamps events with the machine's clock, not the server's.
_INGESTED = time.strftime("%Y-%m-%dT%H:%M:%S.000Z", time.gmtime(realapp.ANCHOR))
# Where a real installation keeps its data; stands in for the temporary directory.
DATA_DIR = "/var/lib/trailgrep"
# A list longer than this is asked for again with `?limit=`, as a page.
PAGE = 25


class Repeatable(object):
    """Replaces what changes from run to run. The same value always gets the same
    stand-in within one capture, so an id in a list still matches the id in its detail."""

    def __init__(self, paths=()):
        # type: (Any) -> None
        self.names = {}  # type: Dict[str, str]
        self.counts = {}  # type: Dict[str, int]
        # The temporary directory under every name it goes by, longest first.
        self.paths = sorted(set(path for path in paths if path), key=len, reverse=True)

    def _stand_in(self, kind, value, width=4):
        # type: (str, str, int) -> str
        if value not in self.names:
            self.counts[kind] = self.counts.get(kind, 0) + 1
            self.names[value] = "%s_%0*d" % (kind, width, self.counts[kind])
        return self.names[value]

    def text(self, value):
        # type: (str) -> str
        for path in self.paths:
            value = value.replace(path, DATA_DIR)
        value = _ID.sub(lambda m: self._stand_in(m.group(1), m.group(0)), value)
        value = _REQUEST.sub(lambda m: self._stand_in("req", m.group(0)), value)
        value = _JOB.sub(lambda m: self._stand_in("bt", m.group(0)), value)
        value = _WINDOW.sub(lambda m: self._stand_in("mw", m.group(0)), value)
        value = _HOLDER.sub(lambda m: self._stand_in("h", m.group(0)), value)
        return _HEX.sub(lambda m: self._stand_in("token", m.group(0)), value)

    def cursor(self, value):
        # type: (str) -> str
        """A paging cursor may be base64 around the id of the last item of its page:
        the id inside gets its stand-in and the cursor keeps its form."""
        try:
            inner = base64.b64decode(value.encode("ascii"), validate=True).decode("utf-8")
        except (ValueError, UnicodeError):
            return self.text(value)
        changed = self.text(inner)
        return value if changed == inner else base64.b64encode(changed.encode("utf-8")).decode("ascii")

    def clean(self, value, key=None):
        # type: (Any, Optional[str]) -> Any
        if isinstance(value, dict):
            return dict((self.text(k), self.clean(v, k)) for k, v in value.items())
        if isinstance(value, list):
            return [self.clean(item, key) for item in value]
        if isinstance(value, str):
            if key in ("_ingest_time", "last_ingest_at"):
                return _INGESTED
            if key in _CURSORS:
                return self.cursor(value)
            if key in _STEP_KEYS:
                return self._stand_in("stepkey", value)
            return self.text(value)
        if key in _TIMINGS and isinstance(value, (int, float)) and not isinstance(value, bool):
            return 0
        return value


def _entity_risk(session):
    # type: (Any) -> Dict[str, Any]
    """The entities with the highest risk, the page of the first of them, and the same
    entity once it is on the watchlist (which adds a line to its score). The entity is
    taken off the watchlist again, so what is captured after this is as it was."""
    admin = session.admin
    listed = admin.must("GET", "/v1/entities?sort=risk&limit=10")
    out = {"list": listed}  # type: Dict[str, Any]
    if listed.get("items"):
        top = listed["items"][0]
        path = "/v1/entities/%s/%s" % (quote(str(top["kind"]), safe=""), quote(str(top["value"]), safe=""))
        out["page"] = admin.must("GET", path)
        out["at_least"] = admin.must("GET", "/v1/entities?min_risk=%d&limit=10" % max(1, int(top["risk"]["score"])))
        admin.must("PATCH", path, {"watched": True})
        out["watched_page"] = admin.must("GET", path)
        out["watchlist"] = admin.must("GET", "/v1/entities?watched=true")
        admin.must("PATCH", path, {"watched": False})
    return out


class Found(object):
    def __init__(self):
        # type: () -> None
        self.bodies = {}  # type: Dict[Key, Any]
        self.skipped = {}  # type: Dict[Key, str]
        self.me = {}  # type: Dict[str, Any]
        self.calls = {}  # type: Dict[Key, str]   what was sent, for the README
        self.seeded = {}  # type: Dict[str, Any]  which seeding filled the server
        #: The refusals of the second step of signing in, by name: {"status", "body"}.
        self.second_step = {}  # type: Dict[str, Any]
        #: Entities by risk: {"list", "page", "watched_page", "watchlist"} (`_entity_risk`).
        self.entity_risk = {}  # type: Dict[str, Any]
        self.pack_details = {}  # type: Dict[str, Any]


class Session(object):
    """The state a capture run carries from one recipe to the next."""

    def __init__(self, demo):
        # type: (Any) -> None
        self.demo = demo
        self.admin = demo.client()
        self.keep = {}  # type: Dict[str, Any]

    def event_id(self):
        # type: () -> str
        if "event" not in self.keep:
            found = self.admin.must("POST", "/v1/query", dict(STORY_RANGE, query=STORY_QUERY, limit=1))
            self.keep["event"] = found["events"][0]["_id"]
        return self.keep["event"]

    def index(self):
        # type: () -> str
        """An index that holds events: the first one the seeding filled."""
        return (self.demo.seeded.get("indexes") or [realapp.INDEX])[0]


def _export(session):
    # type: (Session) -> Tuple[int, Any, str]
    body = dict(STORY_RANGE, query=STORY_QUERY, format="csv",
                columns=["_time", "_type", "ecs.user.name", "ecs.event.action"])
    status, text = session.admin.call("POST", "/v1/query/export", body, raw=True)
    # The answer is the file itself. It is wrapped here only so that every endpoint has
    # a readable JSON fixture.
    return status, {"content_type": "text/csv", "filename": "trailgrep-export.csv", "body": text}, json.dumps(body)


def _setup_body(**more):
    # type: (**Any) -> Dict[str, Any]
    username, name = realapp.PEOPLE["admin"]
    return dict({"username": username, "email": username, "name": name, "password": realapp.PASSWORD,
                 "workspace": realapp.WORKSPACE}, **more)


def _setup(session):
    # type: (Session) -> Tuple[int, Any, str]
    fresh = realapp.build(first_run=True)
    try:
        body = _setup_body()
        status, found = fresh.client().call("POST", "/v1/auth/setup", body)
        shown = dict(body, password="(the password)")
        return status, found, json.dumps(shown)
    finally:
        fresh.close()


#: The admin API key the "key" state of first run is started with. Not a secret: it
#: opens a server that lives only in memory.
SETUP_KEY = "tgk_0123456789abcdef0123456789abcdef"
#: An address that is not the server's own machine (TEST-NET-2).
ELSEWHERE = "198.51.100.23"


def first_run():
    # type: () -> Dict[str, Any]
    """What a server with no administrator says, in each of its three states:

    - `local`:  no admin API key, asked from the server's own machine: the form;
    - `key`:    started with an admin API key: the form asks for it;
    - `remote`: no admin API key, asked from another machine: no form.

    For each, `status` is GET /v1/auth/status and `refused` the answers of
    POST /v1/auth/setup that the page has to explain, by error code. Written to
    web/mock/_first_run.json; the mock server and the page tests read it."""
    stable = Repeatable([])
    out = {}  # type: Dict[str, Any]

    def refusal(client, body, into, name=None):
        # type: (Any, Dict[str, Any], Dict[str, Any], Optional[str]) -> None
        status, found = client.call("POST", "/v1/auth/setup", body)
        error = found.get("error") if isinstance(found, dict) else None
        if status < 400 or not isinstance(error, dict):
            raise RuntimeError("First-run setup was expected to be refused and answered %d: %s" % (status, json.dumps(found)[:300]))
        into[name or error.get("code")] = {"status": status, "body": found}

    for state in ("local", "key", "remote"):
        fresh = realapp.build(first_run=True, admin_key=SETUP_KEY if state == "key" else None,
                              listen="0.0.0.0:8080" if state == "remote" else None)
        try:
            if state == "remote":
                fresh.remote_ip = ELSEWHERE
            client = fresh.client()
            refused = {}  # type: Dict[str, Any]
            entry = {"status": client.must("GET", "/v1/auth/status"), "refused": refused}
            if state == "key":
                refusal(client, _setup_body(), refused)
                refusal(client, _setup_body(bootstrap_key="not-the-key"), refused)
                # The admin API key belongs to a service account, and its name is taken.
                service = [user.body.get("username") for user in fresh.app.store.list("users").items
                           if user.body.get("type") == "service"]
                refusal(client, _setup_body(bootstrap_key=SETUP_KEY, username=service[0]), refused)
                entry["bootstrap_key"] = SETUP_KEY
                entry["service_account"] = service[0]
            if state == "remote":
                refusal(client, _setup_body(), refused)
            if state == "local":
                refusal(client, _setup_body(password="short"), refused)
                refusal(client, _setup_body(password=realapp.PEOPLE["admin"][0]), refused, "weak_password_is_username")
                client.must("POST", "/v1/auth/setup", _setup_body())
                refusal(fresh.client(), _setup_body(), refused)  # someone can sign in now
            out[state] = stable.clean(entry)
        finally:
            fresh.close()
    return out


def _json(session, method, target, body=None):
    # type: (Session, str, str, Any) -> Tuple[int, Any, str]
    status, found = session.admin.call(method, target, body)
    return status, found, "" if body is None else json.dumps(body)


def _settle(session, job_id):
    # type: (Session, str) -> None
    """Wait for a query job to end. Jobs run on a worker thread; a fixture taken while
    one is still queued or running would differ from run to run. The wait asks the job
    runner itself, not the API, so the clock does not move while the worker reads it."""
    from trailgrep.queryapi import service
    if not service.get(session.demo.app).jobs.wait(job_id, 10.0):
        raise RuntimeError("The query job %s did not finish in 10 seconds." % job_id)


def _start_job(session):
    # type: (Session) -> Tuple[int, Any, str]
    body = dict(STORY_RANGE, query=STORY_QUERY)
    status, found = session.admin.call("POST", "/v1/query/jobs", body)
    if status < 300:
        _settle(session, found["job_id"])
    return status, found, json.dumps(body)


def _job(session, method):
    # type: (Session, str) -> Tuple[int, Any, str]
    if "job" not in session.keep:
        made = session.admin.must("POST", "/v1/query/jobs", {"query": TABLE_QUERY, "start": "-24h", "end": "now"})
        session.keep["job"] = made["job_id"]
        _settle(session, made["job_id"])
    return _json(session, method, "/v1/query/jobs/" + session.keep["job"])


def _dashboard(session, method):
    # type: (Session, str) -> Tuple[int, Any, str]
    listed = session.admin.must("GET", "/v1/dashboards")
    ident = listed["items"][0]["id"]
    if method == "GET":
        return _json(session, "GET", "/v1/dashboards/" + ident)
    current = session.admin.must("GET", "/v1/dashboards/" + ident)
    panels = current["panels"] + [{"title": "Sign-in failures", "query": "_type=okta:system outcome.result=FAILURE | timechart span=1h count()",
                                   "chart": "timechart", "x": 0, "y": 8, "w": 6, "h": 4, "range": None}]
    return _json(session, "PUT", "/v1/dashboards/" + ident, dict(current, panels=panels, panel_count=len(panels)))


def _login(session):
    # type: (Session) -> Tuple[int, Any, str]
    body = {"username": realapp.PEOPLE["admin"][0], "password": realapp.PASSWORD}
    status, found = session.admin.call("POST", "/v1/auth/login", body)
    return status, found, json.dumps(dict(body, password="(the password)"))


RANGE = {"start": "-24h", "end": "now"}
# In the order they run. Sign-in comes second, sign-out last.
RECIPES = [
    (("GET", "/v1/auth/status"), lambda s: _json(s, "GET", "/v1/auth/status")),
    (("POST", "/v1/auth/login"), _login),
    (("GET", "/v1/me"), lambda s: _json(s, "GET", "/v1/me")),
    (("GET", "/v1/permissions"), lambda s: _json(s, "GET", "/v1/permissions")),
    (("POST", "/v1/query"), lambda s: _json(s, "POST", "/v1/query", dict(RANGE, query=TABLE_QUERY))),
    (("POST", "/v1/query/validate"), lambda s: _json(s, "POST", "/v1/query/validate", {"query": TABLE_QUERY})),
    (("POST", "/v1/query/suggest"), lambda s: _json(s, "POST", "/v1/query/suggest", dict(RANGE, query="eventNa", cursor=7))),
    (("POST", "/v1/query/histogram"), lambda s: _json(s, "POST", "/v1/query/histogram", dict(RANGE, query="*"))),
    (("POST", "/v1/query/export"), _export),
    (("POST", "/v1/query/translate"), lambda s: _json(s, "POST", "/v1/query/translate", {
        "source": "spl", "query": "search sourcetype=aws:cloudtrail errorCode=AccessDenied | stats count by user"})),
    (("GET", "/v1/query/context"), lambda s: _json(
        s, "GET", "/v1/query/context?event_id=%s&before=300s&after=300s&fields=ecs.user.name" % s.event_id())),
    (("POST", "/v1/query/jobs"), _start_job),
    (("GET", "/v1/query/jobs/{id}"), lambda s: _job(s, "GET")),
    (("GET", "/v1/query/jobs"), lambda s: _json(s, "GET", "/v1/query/jobs")),
    (("DELETE", "/v1/query/jobs/{id}"), lambda s: _job(s, "DELETE")),
    (("GET", "/v1/query/history"), lambda s: _json(s, "GET", "/v1/query/history")),
    # The app polls with POST, so the query text is in no URL.
    (("POST", "/v1/query/tail"), lambda s: _json(s, "POST", "/v1/query/tail", {"query": "_type=aws:cloudtrail", "limit": 5})),
    (("GET", "/v1/indexes/{name}"), lambda s: _json(s, "GET", "/v1/indexes/" + s.index())),
    (("GET", "/v1/indexes/{name}/fields"), lambda s: _json(s, "GET", "/v1/indexes/%s/fields?top=8" % s.index())),
    (("POST", "/v1/saved-queries"), lambda s: _json(s, "POST", "/v1/saved-queries", {
        "name": "Trail tampering", "description": "", "query": "eventName in (StopLogging, DeleteTrail)",
        "start": "-7d", "end": "now", "shared": True, "tags": []})),
    (("POST", "/v1/dashboards"), lambda s: _json(s, "POST", "/v1/dashboards", {
        "name": "Sign-ins", "description": "",
        "panels": [{"title": "Okta events", "query": "_type=okta:system | stats count() by eventType", "chart": "bar",
                    "x": 0, "y": 0, "w": 6, "h": 4, "range": None}]})),
    (("GET", "/v1/dashboards/{id}"), lambda s: _dashboard(s, "GET")),
    (("PUT", "/v1/dashboards/{id}"), lambda s: _dashboard(s, "PUT")),
] + capture_more.FIRST + [
    (("GET", "/v1/home"), lambda s: _json(s, "GET", "/v1/home")),
    # The demo is loaded already, so this changes nothing and answers what GET does.
    (("POST", "/v1/demo/seed"), lambda s: _json(s, "POST", "/v1/demo/seed", {})),
]  # type: List[Tuple[Key, Callable[[Session], Tuple[int, Any, str]]]]
# After every GET has been read: what these change is in no other fixture.
LAST = capture_more.LAST + [
    (("POST", "/v1/auth/logout"), lambda s: _json(s, "POST", "/v1/auth/logout", {})),
    (("POST", "/v1/auth/setup"), _setup),
]  # type: List[Tuple[Key, Callable[[Session], Tuple[int, Any, str]]]]


# Answers that describe the machine the capture ran on, so no two machines agree. None
# is left out now: the two health answers that report this machine's disk are captured
# and `_health` and `_health_storage` put steady sizes in their place.
MACHINE = {}  # type: Dict[Key, str]
# Lists the demo data leaves empty that are kept all the same: no page has an example of
# its own for them, and the empty answer is still the server's own shape.
EMPTY_OK = (("GET", "/v1/health/history"), ("GET", "/v1/agent/runs"),
            ("GET", "/v1/rules/{id}/maintenance-windows"), ("GET", "/v1/rule-packs/{id}/maintenance-windows"),
            ("GET", "/v1/indexes/{name}/deletions"), ("GET", "/v1/service-accounts/{id}/keys"),
            # A connection whose every record could be used has no rejected records.
            ("GET", "/v1/connections/{id}/rejects"),
            # No stored secret waits for a rotation in the demo; the counts are the answer.
            ("GET", "/v1/admin/secrets"))


def _usage(body):
    # type: (Any) -> Any
    """The server lists the rates in no fixed order when none has a retention."""
    if isinstance(body, dict) and isinstance(body.get("rates"), list):
        body["rates"] = sorted(body["rates"], key=lambda rate: json.dumps(rate, sort_keys=True))
    return body


def _case_export(body):
    # type: (Any) -> Any
    """Alerts that fired at the same moment come in no fixed order: table rows that
    start with the same time are put in the order of their text."""
    if not isinstance(body, dict) or not isinstance(body.get("content"), str):
        return body
    lines = body["content"].split("\n")
    at = 0
    while at < len(lines):
        end = at + 1
        stamp = lines[at].split("|")[1].strip() if lines[at].startswith("| 20") else None
        while stamp and end < len(lines) and lines[end].startswith("| " + stamp + " "):
            end += 1
        lines[at:end] = sorted(lines[at:end])
        at = end
    body["content"] = "\n".join(lines)
    return body


def _demo(body):
    # type: (Any) -> Any
    """How long the load took is a fact about the machine."""
    if isinstance(body, dict) and isinstance(body.get("summary"), dict) and "seconds" in body["summary"]:
        _no_stopwatch(body["summary"])
    return body


def _no_stopwatch(summary):
    # type: (Dict[str, Any]) -> None
    summary["seconds"] = 0
    if isinstance(summary.get("line"), str):
        summary["line"] = _TOOK.sub("in 0 seconds.", summary["line"])


def _settings(body):
    # type: (Any) -> Any
    """The stored record of the demo load holds the same measurement."""
    def walk(value):
        # type: (Any) -> None
        if isinstance(value, dict):
            if "seconds" in value and "rule_errors" in value:
                _no_stopwatch(value)
            for inner in value.values():
                walk(inner)
        elif isinstance(value, list):
            for inner in value:
                walk(inner)
    walk(body)
    return body


# Answers whose order the server leaves open, or that hold a measurement, put right
# after the stand-ins.
_DISK = re.compile(r"[\d.]+ [KMGT]?B free of [\d.]+ [KMGT]?B \(\d+%\) for (.+?); the data directory holds [\d.]+ [KMGT]?B, "
                   r"the store [\d.]+ [KMGT]?B")
DISK = {"free_bytes": 412600000000, "total_bytes": 500000000000, "free_fraction": 0.8252,
        "store_bytes": 17000000, "data_dir_bytes": 29700000}
DISK_TEXT = r"412.6 GB free of 500.0 GB (82%) for \1; the data directory holds 29.7 MB, the store 17.0 MB"


def _disk_words(part):
    # type: (Any) -> None
    """The sizes of the disk the capture ran on, in the sentences of the storage check."""
    if isinstance(part, dict):
        for key in ("summary", "detail", "reason"):
            if isinstance(part.get(key), str):
                part[key] = _DISK.sub(DISK_TEXT, part[key])


def _health(body):
    # type: (Any) -> Any
    for part in (body.get("components") or []) if isinstance(body, dict) else []:
        if isinstance(part, dict) and part.get("id") == "storage":
            _disk_words(part)
    return body


def _health_storage(body):
    # type: (Any) -> Any
    _disk_words(body)
    if isinstance(body, dict):
        for key, value in DISK.items():
            if key in body:
                body[key] = value
    return body


TIDY = {
    ("GET", "/v1/health"): _health,
    ("GET", "/v1/health/storage"): _health_storage,
    ("GET", "/v1/settings"): _settings,
    ("GET", "/v1/usage"): _usage,
    ("GET", "/v1/cases/{id}/export"): _case_export,
    ("GET", "/v1/demo"): _demo,
    ("POST", "/v1/demo/seed"): _demo,
}  # type: Dict[Key, Callable[[Any], Any]]
TIDY.update(capture_more.TIDY)


def _is_empty_list(body):
    # type: (Any) -> bool
    return isinstance(body, dict) and isinstance(body.get("items"), list) and not body["items"]


def _refusal(status, body):
    # type: (int, Any) -> str
    error = body.get("error") if isinstance(body, dict) else None
    code = error.get("code") if isinstance(error, dict) else None
    if status == 404 and code == "not_found":
        return "the server has no such route, or the demo data has no such item (404)"
    return "the server answered %d%s" % (status, " " + code if code else "")


def _page(session, target):
    # type: (Session, str) -> Tuple[int, Any, str]
    """GET `target`; a long list is asked for again as one page of `PAGE`, when the
    server pages it. `(status, body, what was sent beyond the path)`."""
    status, body = session.admin.call("GET", target)
    items = body.get("items") if isinstance(body, dict) else None
    if status == 200 and isinstance(items, list) and len(items) > PAGE:
        sent = "limit=%d" % PAGE
        again, page = session.admin.call("GET", "%s%s%s" % (target, "&" if "?" in target else "?", sent))
        if again == 200 and isinstance(page, dict) and isinstance(page.get("items"), list) and len(page["items"]) <= PAGE:
            return again, page, sent
    return status, body, ""


def _automatic(session, method, path, found):
    # type: (Session, str, str, Found) -> Tuple[Optional[int], Any, str]
    """A GET with no recipe: `(status, body, why not or what was sent)`; status None
    means not tried."""
    if method != "GET":
        return None, None, "a write with no recipe in mockgen/capture.py"
    if "{" not in path:
        return _page(session, path)
    head, _, tail = path.partition("/{")
    if "{" in tail:
        return None, None, "two path parameters and no recipe in mockgen/capture.py"
    parent = found.bodies.get(("GET", head))
    if parent is None:
        status, parent = session.admin.call("GET", head)
        if status != 200:
            return None, None, "its list, GET %s, was not captured" % head
    items = parent.get("items") if isinstance(parent, dict) else None
    if not items or not isinstance(items[0], dict):
        return None, None, "the demo data has none (GET %s is empty)" % head
    name = tail.split("}")[0]
    ident = items[0].get(name) or items[0].get("id") or items[0].get("name")
    if not isinstance(ident, str):
        return None, None, "the items of GET %s carry no %s" % (head, name)
    return _page(session, "%s/%s%s" % (head, ident, tail.split("}", 1)[1]))


def capture(endpoints=None):
    # type: (Optional[List[Tuple[str, str, str]]]) -> Found
    """Call the real server for every endpoint it can answer. `endpoints` is
    `[(name, method, path template)]`, by default the table in web/lib/endpoints.js."""
    if endpoints is None:
        import build
        endpoints = build.read_endpoints()
    wanted = [(method, path) for _name, method, path in endpoints]
    found = Found()
    raw = {}  # type: Dict[Key, Any]
    demo = realapp.build()
    try:
        session = Session(demo)

        def keep(key, status, body, sent):
            # type: (Key, int, Any, str) -> None
            if status >= 300:
                found.skipped[key] = _refusal(status, body)
            elif _is_empty_list(body) and key not in EMPTY_OK:
                found.skipped[key] = "the demo data has none (the list is empty)"
            else:
                raw[key] = body
                found.bodies[key] = body  # read by _automatic for the parent list
                found.calls[key] = sent

        recipes = dict(RECIPES + LAST)
        for key, recipe in RECIPES:
            if key in wanted:
                keep(key, *recipe(session))
        for key in wanted:
            if key in recipes:
                continue
            if key in MACHINE:
                found.skipped[key] = MACHINE[key]
                continue
            status, body, why = _automatic(session, key[0], key[1], found)
            if status is None:
                found.skipped[key] = why
            else:
                keep(key, status, body, why)
        me = {}
        for role in ROLES:
            me[role] = demo.client(role).must("GET", "/v1/me")
        found.seeded = dict(demo.seeded)
        paths = demo.data_paths()
        # Before the last recipes: they change alerts, sessions and the demo data itself.
        risk = _entity_risk(session)
        for key, recipe in LAST:
            if key in wanted:
                keep(key, *recipe(session))
        account = session.keep.get("account") or {}
        # Each request advances the demo clock by one second. Collect the
        # read-only pack details after the timed examples, in a new session
        # because the last recipes signed the original administrator out.
        packs = raw.get(("GET", "/v1/compliance/packs"), {}).get("items", [])
        if packs:
            admin = demo.client("admin")
            for pack in packs:
                pack_id = pack["id"]
                found.pack_details[pack_id] = admin.must(
                    "GET", "/v1/compliance/packs/" + quote(pack_id, safe=""))
    finally:
        demo.close()
    # One pass, in a fixed order, so that the stand-ins are numbered the same every run.
    stable = Repeatable(paths)
    found.bodies = {}
    for key in wanted:
        if key in raw:
            found.bodies[key] = TIDY.get(key, lambda body: body)(stable.clean(raw[key]))
    for role in ROLES:
        found.me[role] = stable.clean(me[role])
    for name, kept in (("verify", "login_refused"), ("enroll", "login_enroll"), ("wrong_code", "verify_wrong"),
                       ("expired", "verify_expired")):
        if kept in account:
            found.second_step[name] = stable.clean({"status": account[kept][0], "body": account[kept][1]})
    found.entity_risk = stable.clean(risk)
    return found


if __name__ == "__main__":
    result = capture()
    print("%d endpoints captured from the server, %d not:" % (len(result.bodies), len(result.skipped)))
    for (method, path), why in sorted(result.skipped.items()):
        print("  %-6s %-44s %s" % (method, path, why))
