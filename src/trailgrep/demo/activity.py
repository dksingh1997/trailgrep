"""What the people of Example Corp did after the alerts came in: cases, the alert queue,
the watchlist, and a few requests through the server itself.

Everything here is decided by the seed and by what an alert is about, never by an id or
by the wall clock, so two loads with the same seed and the same moment leave the same
alerts in the same state.
"""

from __future__ import annotations

import json
import random
from typing import Any, Dict, List, Optional, Tuple

from . import kube, stories
from . import world as w
from .content import _principal, _service, detection_store, saved_queries
from .objects import HOUR, iso

MINUTE = 60.0


def stable_key(alert: Dict[str, Any]) -> Tuple[Any, ...]:
    """What an alert is about: when it was raised, by which rule, for which group and
    about which event. The same in every load, which the id of an alert is not (its
    tail is random). Alerts are put in order with it."""
    return (float(alert.get("created") or 0.0), str(alert.get("rule_id") or ""),
            json.dumps(alert.get("group"), sort_keys=True, default=str),
            str(alert.get("event_time") or ""), str(alert.get("time") or ""))


def _chance(seed: Any, alert: Dict[str, Any]) -> random.Random:
    """The random choices for one alert: the same for the same alert in every load, and
    independent of how many other alerts there are."""
    return random.Random("%s/triage/%s" % (seed, "|".join(str(part)
                                                           for part in stable_key(alert))))


# -- cases -----------------------------------------------------------------------------------

CASES = (
    {"stories": ("okta-to-aws-takeover",),
     "title": "Okta push fatigue led to AWS access and a database backup download",
     "severity": "critical", "tags": ["demo", "account-takeover", "data-theft"],
     "notes": (
         "Maya confirmed by phone that she denied several pushes and then approved one by "
         "mistake. The approved push and everything after it came from 203.0.113.66, which "
         "no one else at Example Corp has used.",
         "The backups were read with a new access key of `svc-backup`, not with Maya's own "
         "session. Deactivating her Okta sessions does not stop that key: it has to be "
         "deleted in IAM as well.",
     ),
     "tasks": (("End Maya's Okta sessions and reset her factors", True),
               ("Delete the new access key of svc-backup", False),
               ("Start the trail prod-data-events again", False),
               ("Find out what the 48 backup parts hold and who must be told", False)),
     "closing": "The access key is deleted, the trail records again and nothing has come "
                "from 203.0.113.66 since. The 48 parts are the nightly backup of the orders "
                "database; legal has the list of customers in it.",
     "resolution": "Account takeover through push fatigue. Sessions ended, the stolen key "
                   "deleted, the trail restarted, number matching switched on for Okta "
                   "Verify. The backup download is with legal."},
    {"stories": ("github-token-theft", "kubernetes-node-breakout"),
     "title": "Stolen GitHub token reached the production cluster",
     "severity": "critical", "tags": ["demo", "source-code", "kubernetes"],
     "notes": (
         "The address that cloned 28 repositories with Daniel's token, 203.0.113.141, is "
         "the one that used the pipeline's service account a few hours later. The "
         "`k8s-manifests` and `secrets-bootstrap` repositories were among those cloned.",
         "The pod `debug-shell` in `payments` ran privileged with the node's root mounted, "
         "and osquery on the node shows bash connecting out to the same address on port "
         "4444. Treat the node as compromised.",
     ),
     "tasks": (("Revoke Daniel's personal access token", True),
               ("Rotate the token of the ci/deployer service account", False),
               ("Delete the debug-shell pod and replace the node", False))},
)


def open_cases(app: Any, told_stories: List[Dict[str, Any]], users: Dict[str, str],
               created: Dict[str, List[str]], now: float, clock: Any) -> List[Dict[str, Any]]:
    """Two cases over the alerts of the first three stories, with notes and tasks. A case
    is opened twenty minutes after the last of its alerts was raised. The first one is
    resolved a day and a half later (sooner in a short demo), with its tasks done and a
    resolution; the second is still in progress.

    Returns one entry per case: `{"id", "title", "severity", "alerts", "stories",
    "status", "opened_at", "resolved_at"}`, the times in epoch seconds.
    """
    from trailgrep.cases.manager import CaseManager
    from trailgrep.detect.alerting import epoch

    analyst = _principal(users, "demo-analyst")
    engineer = _principal(users, "demo-detection-engineer")
    by_id = {story["id"]: story for story in told_stories}
    moment = [now]
    manager = CaseManager(app.store, now=lambda: moment[0],
                          services=getattr(app, "services", None) or {})
    out = []
    for spec in CASES:
        told = [by_id[name] for name in spec["stories"] if name in by_id]
        alerts = [alert["id"] for story in told for alert in story["alerts"]]
        if not told or not alerts:
            continue
        raised = [epoch(alert["time"]) or now for story in told for alert in story["alerts"]]
        opened = moment[0] = min(now, max(raised) + 20 * MINUTE)
        steps = ["- %s: %s (`%s`)" % (step["time"], step["title"], step["query"])
                 for story in told for step in story["steps"]]
        with clock.at(moment[0]):
            record = manager.create({
                "title": spec["title"], "severity": spec["severity"], "status": "in_progress",
                "owner": "demo-analyst", "tags": list(spec["tags"]),
                "description": " ".join(story["summary"] for story in told),
                "alerts": alerts}, actor=analyst)
        created["cases"].append(record.id)
        moment[0] = min(now, moment[0] + 10 * MINUTE)
        with clock.at(moment[0]):
            manager.add_note(record.id, "What the logs show, in order:\n\n" + "\n".join(steps),
                             actor=analyst)
        for number, text in enumerate(spec["notes"]):
            moment[0] = min(now, moment[0] + 12 * MINUTE)
            with clock.at(moment[0]):
                manager.add_note(record.id, text, actor=engineer if number else analyst)
        tasks = []
        with clock.at(moment[0]):
            for text, done in spec["tasks"]:
                tasks.append((manager.add_task(record.id, {
                    "text": text, "assignee": "demo-analyst", "done": done},
                    actor=analyst), done))
        resolved = None
        closing = opened + min(38 * HOUR, 0.6 * (now - opened))
        if spec.get("resolution") and closing - moment[0] >= 20 * MINUTE:
            moment[0] = closing
            with clock.at(closing):
                for task, done in tasks:
                    if not done:
                        manager.update_task(record.id, task["id"], {"done": True},
                                            actor=analyst)
                manager.add_note(record.id, spec["closing"], actor=analyst)
                manager.update(record.id, {"status": "resolved",
                                           "resolution": spec["resolution"]}, actor=analyst)
            resolved = closing
        out.append({"id": record.id, "title": spec["title"], "severity": spec["severity"],
                    "alerts": len(alerts), "stories": [story["id"] for story in told],
                    "status": "resolved" if resolved is not None else "in_progress",
                    "opened_at": opened, "resolved_at": resolved})
    return out


# -- the alert queue -------------------------------------------------------------------------

#: Minutes from an alert being raised to someone acknowledging it, by severity. Most
#: alerts fall in the first range, which is inside the default response targets
#: (`trailgrep.detect.sla`); about one in twelve falls in the second, slow one, which for
#: critical, high and medium alerts is past the target.
ACKNOWLEDGE = {"critical": ((3, 13), (18, 32)), "high": ((6, 48), (65, 130)),
               "medium": ((12, 190), (250, 420)), "low": ((25, 480), (480, 900)),
               "info": ((40, 600), (600, 900))}
SLOW_SHARE = 0.08
#: Hours from the acknowledgement to the verdict, by severity: inside the targets.
CLOSE = {"critical": (0.8, 3.2), "high": (1.5, 16.0), "medium": (2.0, 40.0),
         "low": (1.0, 30.0), "info": (1.0, 30.0)}


def _verdict(rng: random.Random, severity: str) -> str:
    roll = rng.random()
    if severity in ("info", "low"):
        return "benign" if roll < 0.8 else "false_positive"
    return "benign" if roll < 0.45 else ("true_positive" if roll < 0.75 else "false_positive")


def triage(app: Any, alerts: List[Dict[str, Any]], told_stories: List[Dict[str, Any]],
           cases: List[Dict[str, Any]], users: Dict[str, str], clock: Any, now: float,
           seed: Any) -> Dict[str, int]:
    """Work through the alert queue the way a small team would have.

    Every change is made after the alert was raised. Most alerts are acknowledged
    inside their response target and a few are not. The alerts of the two cases are
    assigned and linked to their case: those of the resolved case all have their
    verdict, and in the open case the critical ones and a quarter of the others are
    still being worked. The DNS story is acknowledged and assigned, and partly closed.
    Everyday alerts older than a day and a half are mostly closed with a verdict. The
    newest story is left untouched, which is what the queue shows on arrival: open
    alerts, among them a critical one past its target.

    Which alert gets what depends on the seed and on `stable_key` only.
    Returns how many alerts are `open`, `acknowledged`, `closed`, `assigned`, `in_case`.

    The changes are made where every change of an alert is made, in the detect
    service's `update_alert`, as of the moment each would have happened. Nothing is
    told to a sink: these alerts were never sent to one when they were raised, and a
    workspace that has sinks of its own must not hear of two weeks of made-up history,
    so the alerts are closed with `notify=False`. Only an app that runs without the
    detect service, which has no delivery either, changes them in the store.
    """
    service = _service(app, "detect")
    through = getattr(service, "update_alert", None) \
        if getattr(service, "detections", None) is not None else None
    detections = detection_store(app)
    analyst = _principal(users, "demo-analyst")
    engineer = _principal(users, "demo-detection-engineer")
    story_of = {alert["id"]: story["id"] for story in told_stories for alert in story["alerts"]}
    case_of = {name: entry for entry in cases for name in entry["stories"]}
    newest = told_stories[-1]["id"] if told_stories else None
    counts = dict.fromkeys(("open", "acknowledged", "closed", "assigned", "in_case"), 0)

    def change(alert_id: str, moment: float, actor: Any, **changes: Any) -> bool:
        if moment > now - 60:
            return False                 # it would not have happened yet
        with clock.at(moment):
            if callable(through):
                through(alert_id, changes, actor, notify=False, now=moment)
            else:
                detections.update_alert(alert_id, changes, actor=actor, now=moment)
        return True

    for alert in sorted(alerts, key=stable_key):
        rng = _chance(seed, alert)
        raised = alert.get("created") or now
        severity = alert["severity"] if alert["severity"] in ACKNOWLEDGE else "info"
        low, high = ACKNOWLEDGE[severity][1 if rng.random() < SLOW_SHARE else 0]
        seen = raised + (low + rng.random() * (high - low)) * MINUTE
        low, high = CLOSE[severity]
        later = seen + (low + rng.random() * (high - low)) * HOUR
        story = story_of.get(alert["id"])
        case = case_of.get(story) if story is not None else None
        status, assigned = "open", False
        if story is not None and story == newest:
            pass                                             # hours old: nobody has looked
        elif case is not None:
            if change(alert["id"], seen, analyst, status="acknowledged",
                      assignee="demo-analyst", case_id=case["id"]):
                status, assigned = "acknowledged", True
                counts["in_case"] += 1
                done = case.get("resolved_at")
                if done is not None:        # every alert has its verdict before the case
                    working, later = False, max(seen + MINUTE, min(later, done - 15 * MINUTE))
                else:
                    working = severity == "critical" or rng.random() < 0.25
                if not working and change(alert["id"], later, analyst, status="closed",
                                          resolution="true_positive"):
                    status = "closed"
        elif story is not None:
            who = engineer if rng.random() < 0.5 else analyst
            if change(alert["id"], seen, who, status="acknowledged", assignee=who.username):
                status, assigned = "acknowledged", True
                if not str(alert["rule_id"]).startswith("correlation.") \
                        and rng.random() < 0.6 and change(
                            alert["id"], later, who, status="closed",
                            resolution="true_positive"):
                    status = "closed"
        else:
            recent = now - raised < 36 * HOUR
            if rng.random() < (0.45 if recent else 0.93) and change(
                    alert["id"], seen, analyst, status="acknowledged"):
                status = "acknowledged"
                if rng.random() < (0.3 if recent else 0.88) and change(
                        alert["id"], later, analyst, status="closed",
                        resolution=_verdict(rng, severity)):
                    status = "closed"
        counts[status] += 1
        counts["assigned"] += 1 if assigned else 0
    return counts


# -- the watchlist ---------------------------------------------------------------------------

#: `(story, kind, value, note)`: what the analysts keep an eye on, and why.
WATCHED = (
    ("github-token-theft", "ip", stories.INTRUDER_CODE,
     "Cloned 28 repositories with a stolen token and then used the ci/deployer service "
     "account. Anything from this address is part of the open case."),
    ("kubernetes-node-breakout", "user", kube.service_account("ci", "deployer")["username"],
     "Its token was used from outside the cluster. Watch it until the token is rotated."),
    ("okta-to-aws-takeover", "user", "maya.patel@" + w.DOMAIN,
     "Account taken over through push fatigue. The case is closed; watch for a repeat."),
)


def watch(app: Any, users: Dict[str, str], created: Dict[str, List[str]],
          cases: List[Dict[str, Any]], now: float, clock: Any) -> List[Dict[str, str]]:
    """Put the entities of `WATCHED` on the watchlist, each with a tag and a note, half an
    hour after its case was opened. An entity somebody has annotated already is left as
    it is. Returns `[{"kind", "value"}]` of the watched entities."""
    from trailgrep.entities.manager import EntityService
    from trailgrep.store.validators import entity_id

    analyst = _principal(users, "demo-analyst")
    opened = {name: entry["opened_at"] for entry in cases for name in entry["stories"]}
    moment = [now]
    service = EntityService(app.store, now=lambda: moment[0],
                            services=getattr(app, "services", None) or {})
    out = []
    for story, kind, value, note in WATCHED:
        if story not in opened:
            continue
        record_id = entity_id(kind, value)
        if not app.store.exists("entities", record_id):
            moment[0] = min(now, opened[story] + 30 * MINUTE)
            with clock.at(moment[0]):
                service.update(kind, value, {"watched": True, "tags": ["demo"]}, actor=analyst)
                service.add_note(kind, value, note, actor=analyst, author="demo-analyst")
            created["entities"].append(record_id)
        out.append({"kind": kind, "value": value})
    return out


# -- requests through the server -------------------------------------------------------------

#: Read-only routes the reader role is refused on.
REFUSED = ("/v1/users", "/v1/settings", "/v1/audit")
#: The only network range one key of the load may be used from: not this machine's.
ELSEWHERE = "192.0.2.0/24"


def use_the_app(app: Any, users: Dict[str, str], days: float) -> Dict[str, int]:
    """Make a few requests through the server, so that its audit log holds more than the
    loading of the demo: the reader asks for three things its role may not read, the
    analyst runs three of the saved queries, a key of the ingest account that is limited
    to another network range is used from here, and one sign-in as the analyst fails
    (the demo users have no password).

    Nothing is invented. Each audit entry is the server's own record of a request that
    was made, at the moment it was made, from this process: its address is 127.0.0.1.
    The three API keys used for it live for the length of this function and are never
    shown or logged. Needs the server app (`app.handle`); with anything else nothing is
    done. Returns `{"refused", "queries", "keys_refused", "sign_ins"}`: how many
    requests of each kind got the answer that was expected. Never raises.
    """
    from .workspace import ACTOR
    out = {"refused": 0, "queries": 0, "keys_refused": 0, "sign_ins": 0}
    handle = getattr(app, "handle", None)
    keys = getattr(getattr(app, "auth", None), "keys", None)
    if not callable(handle) or keys is None:
        return out
    made: List[str] = []

    def send(method: str, path: str, token: Optional[str] = None, body: Any = None) -> int:
        from trailgrep.api import Request
        headers = {"user-agent": "trailgrep-demo-loader"}
        if token is not None:
            headers["authorization"] = "Bearer %s" % token
        data = None
        if body is not None:
            data = json.dumps(body).encode("utf-8")
            headers["content-type"] = "application/json"
        return int(handle(Request.build(method, path, body=data, headers=headers,
                                        remote_ip="127.0.0.1")).status)

    def key_of(username: str, ranges: Optional[List[str]] = None) -> str:
        token, record = keys.create(users[username], "Demo: loading", expires_in_days=1,
                                    actor=ACTOR, allowed_cidrs=ranges)
        made.append(record.id)
        return token

    try:
        reader = key_of("demo-reader")
        for path in REFUSED:
            out["refused"] += 1 if send("GET", path, reader) == 403 else 0
        analyst = key_of("demo-analyst")
        start = "-%dd" % max(1, int(round(days)))
        for query in saved_queries(days)[:3]:
            answer = send("POST", "/v1/query", analyst,
                          {"query": query["query"], "start": start, "end": "now"})
            out["queries"] += 1 if answer == 200 else 0
        limited = key_of("demo-ingest", [ELSEWHERE])
        out["keys_refused"] += 1 if send("GET", "/v1/me", limited) in (401, 403) else 0
        wrong = "%032x" % random.SystemRandom().getrandbits(128)
        answer = send("POST", "/v1/auth/login", None,
                      {"username": "demo-analyst", "password": wrong})
        out["sign_ins"] += 1 if answer == 401 else 0
    except Exception as err:  # noqa: BLE001 - the demo is complete without these requests
        app.log("demo: the requests through the server stopped: %s" % type(err).__name__)
    finally:
        for key_id in made:
            try:
                keys.revoke(key_id, actor=ACTOR, reason="the demo is loaded")
            except Exception as err:  # noqa: BLE001 - it expires in a day
                app.log("demo: an API key of the load was not revoked: %s"
                        % type(err).__name__)
    return out


def epoch_text(moment: Optional[float]) -> Optional[str]:
    return None if moment is None else iso(moment)
