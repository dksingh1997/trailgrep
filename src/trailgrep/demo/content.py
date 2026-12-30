"""The records `trailgrep.demo.workspace.seed` puts around the logs, and their removal.

Each function creates one kind of thing and writes the ids it made into `created`, so
that `remove` can take out exactly those. Something that already existed under the same
name is used as it is and never recorded, so it is never removed.
"""

from __future__ import annotations

import contextlib
import json
import os
import random
import threading
import time
import zlib
from typing import Any, Callable, Dict, Iterator, List, Optional, Tuple

from . import logs
from .objects import DAY, HOUR, iso, iso_millis

ROLES = ("admin", "detection_engineer", "analyst", "reader", "ingest", "agent")
QUIET_AFTER = "30d"      # the demo's sources are not expected to deliver again
#: The built-in dashboards that have data in the demo (all but web traffic).
DASHBOARDS = ("overview", "aws-activity", "identity-sign-ins", "kubernetes-audit",
              "dns-activity", "network-flows", "github-activity", "detections-alerts",
              "ingest-usage", "product-audit")


class BackClock(object):
    """The store's clock while the demo is loaded. It is the store's own clock, except
    inside `at(moment)` in the thread that loads the demo: a record written there is
    created as of `moment`. That is how an alert about something that happened nine days
    ago gets a creation time nine days ago. Other threads never see the earlier time."""

    def __init__(self, inner: Callable[[], float]) -> None:
        self.inner = inner
        self.local = threading.local()

    def __call__(self) -> float:
        moment = getattr(self.local, "moment", None)
        return self.inner() if moment is None else moment

    @contextlib.contextmanager
    def at(self, moment: Optional[float]) -> Iterator[None]:
        before = getattr(self.local, "moment", None)
        self.local.moment = None if moment is None else float(moment)
        try:
            yield
        finally:
            self.local.moment = before


@contextlib.contextmanager
def backdated(store: Any) -> Iterator[BackClock]:
    """Put a `BackClock` in front of the store's clock for the length of the block."""
    before = getattr(store, "clock", None)
    clock = BackClock(before if callable(before) else time.time)
    if callable(before):
        store.clock = clock
    try:
        yield clock
    finally:
        if callable(before):
            store.clock = before


def _config(app: Any) -> Dict[str, Any]:
    return getattr(app, "config", None) or {}


def _service(app: Any, name: str) -> Any:
    return (getattr(app, "services", None) or {}).get(name)


def _demo_dir(app: Any) -> str:
    from .workspace import data_dir
    return data_dir(app)


# -- indexes, storage account, index rules, connections -----------------------------------

def connect(app: Any, made: Dict[str, Any], root: str, created: Dict[str, List[str]],
            now: float) -> Dict[str, Tuple[Any, str]]:
    """Create the indexes and one connection per source. Returns
    `{source: (IndexRule, connection id)}`."""
    from trailgrep.connections.ingestrules import build_rule

    from .workspace import ACCOUNT_NAME, ACTOR, CONNECTIONS, INDEXES, index_of
    store, engine = app.store, app.engine
    for name, profile, description, _ in INDEXES:
        if engine.index_exists(name):
            continue        # someone else's index of that name: used, never removed
        engine.create_index(name, retention_days=None, exist_ok=True, profile=profile)
        created["indexes"].append(name)
        if not store.exists("indexes", name):
            store.create("indexes", {"name": name, "description": description}, actor=ACTOR)
            created["index_records"].append(name)
    out: Dict[str, Tuple[Any, str]] = {}
    with store.transaction():
        account = store.get_by_unique("storage_accounts", ACCOUNT_NAME)
        if account is None:
            account = store.create("storage_accounts", {"name": ACCOUNT_NAME, "type": "local",
                                                        "path": root}, actor=ACTOR)
            created["storage_accounts"].append(account.id)
        for source in logs.SOURCES:
            name = CONNECTIONS[source]
            body: Dict[str, Any] = {"name": name, "source_type": source,
                                    "index": index_of(source), "enabled": True,
                                    "prefix": made["prefixes"][source],
                                    "storage_account_id": account.id}
            body.update(logs.reader_options(source))
            rule = store.get_by_unique("index_rules", name)
            if rule is None:
                rule = store.create("index_rules", body, actor=ACTOR)
                created["index_rules"].append(rule.id)
            # Paused until the demo has read the files itself (`finish_connections`
            # resumes it). A running connection is read by the scheduler as well, which
            # would take these files first: with today's ingest time instead of the
            # time they would have had, and without showing the events to the rules.
            connection = store.get_by_unique("connections", name)
            if connection is None:
                connection = store.create("connections", {
                    "name": name, "source_type": source, "method": "s3", "status": "paused",
                    "index": index_of(source), "index_rule_id": rule.id, "config": {},
                    "storage_account_id": account.id, "expected_cadence": QUIET_AFTER},
                    actor=ACTOR)
                created["connections"].append(connection.id)
            elif connection.body.get("status") != "paused":
                store.patch("connections", connection.id, {"status": "paused"}, actor=ACTOR)
            out[source] = (build_rule(rule.id, rule.body), connection.id)
    return out


def _states(app: Any) -> Tuple[Any, Any, bool]:
    """`(file state, runtime state, ours)`: the connections service's when it runs, else
    the same files opened here (`ours`, to be closed by the caller)."""
    service = _service(app, "connections")
    if service is not None and hasattr(service, "file_state") and hasattr(service, "state"):
        return service.file_state, service.state, False
    from trailgrep.connections.state import RuntimeState
    from trailgrep.ingest import SqliteFileState
    path = os.path.join(_demo_dir(app), "connections.db")
    return SqliteFileState(path), RuntimeState(path), True


def record_usage(app: Any, moment: float, counters: Dict[str, Any],
                 **dimensions: Any) -> None:
    """Add to the usage of the day `moment` falls on. With the sysindex service this is
    `app.record_usage` with `when`; without it the store's daily counters are written
    directly, because the app would count everything on today. Never raises."""
    try:
        sysindex = getattr(_service(app, "sysindex"), "record_usage", None)
        if callable(sysindex) or not hasattr(app.store, "add_usage"):
            for metric, amount in counters.items():
                if amount:
                    app.record_usage(metric, amount, when=iso(moment), **dimensions)
            return
        actor = dimensions.get("actor")
        wanted = {metric: int(amount) for metric, amount in counters.items() if int(amount) > 0}
        if wanted:
            app.store.add_usage(index=dimensions.get("index"),
                                actor=getattr(actor, "user_id", None),
                                source=dimensions.get("source_type") or dimensions.get("source"),
                                when=moment, **wanted)
    except Exception as err:  # noqa: BLE001 - the events are indexed
        app.log("demo: usage was not recorded: %s: %s" % (type(err).__name__, err))


def _arrival(event: Dict[str, Any], delays: Dict[str, float], now: float) -> None:
    """Give an event the ingest time it would have had: its own time plus the short wait
    of its file. The pipeline stamps the moment the demo is loaded, which would make a
    two-week-old event look two weeks late."""
    from trailgrep.detect.alerting import epoch
    happened = epoch(event.get("_time"))
    if happened is not None:
        wait = delays.get(event.get("_file"), 20.0)     # type: ignore[arg-type]
        event["_ingest_time"] = iso_millis(max(happened, min(happened + wait, now)))


KEPT_PER_OBJECT = 100     # refused records of one object that are kept with their text


class _Standin(object):
    """What `trailgrep.connections.rejects` needs of the connections service, for an app
    that runs without one: the store, the runtime state, the clock and the log."""

    def __init__(self, app: Any, runtime: Any) -> None:
        self.app, self.store, self.state, self.now = app, app.store, runtime, app.now


def _keeper(app: Any, runtime: Any, connection_id: str) -> Any:
    """What keeps the records a connection's reader refused, so that the connection's
    page lists them as skipped; None when this install has no such thing."""
    try:
        from trailgrep.connections import rejects
    except ImportError:
        return None
    record = app.store.find("connections", connection_id)
    if record is None or not hasattr(runtime, "add_rejects"):
        return None
    service = _service(app, "connections")
    svc = service if getattr(service, "state", None) is runtime else _Standin(app, runtime)
    return rejects.Keeper(svc, connection_id, record.body,
                          mask=rejects.mask_of(svc, record.body))


def ingest(app: Any, made: Dict[str, Any], root: str, rules: Dict[str, Tuple[Any, str]],
           replay: Any, say: Callable[[Dict[str, Any]], Any], now: float) -> Dict[str, int]:
    """Run every source's objects through the ingest pipeline into `app.engine`, show
    each event to `replay`, record the usage of each day, and keep the few records a
    reader refused where the connection's page shows them."""
    from trailgrep.ingest import IngestRunner
    from trailgrep.objstore import LocalStore

    from .workspace import DemoError
    files, runtime, ours = _states(app)
    counts: Dict[str, int] = {}
    # Between 6 seconds and 2.5 minutes from the event to its arrival, the same for the
    # events of one file.
    delays = {entry["key"]: 6.0 + zlib.crc32(entry["key"].encode("utf-8")) % 145
              for entry in made["files"]}
    try:
        store = LocalStore(root)
        for done, source in enumerate(logs.SOURCES):
            rule, connection_id = rules[source]
            observe = replay.observer(rule.index)

            def on_event(event: Dict[str, Any], observe: Any = observe) -> None:
                _arrival(event, delays, now)
                observe(event)

            keeper = _keeper(app, runtime, connection_id)
            runner = IngestRunner(store, app.engine, [rule], files, on_event=on_event,
                                  max_rejects=KEPT_PER_OBJECT if keeper is not None else 0)
            if keeper is not None:
                runner.on_object = lambda result, keeper=keeper, runner=runner: \
                    keeper.result(result, runner.max_attempts)
            totals = runner.run_once()
            if keeper is not None:
                keeper.flush()
            # One source has a few lines its reader cannot use, on purpose (`malformed`).
            planted = (made.get("malformed") or {}).get(source, 0)
            if totals.failed or totals.bad_records != planted or totals.rejected:
                raise DemoError("The demo's %s logs were not read cleanly: %d objects failed, "
                                "%d records were bad (%d were expected) and %d events were "
                                "refused." % (source, totals.failed, totals.bad_records,
                                              planted, totals.rejected), "ingest_failed")
            counts[source] = totals.events
            days: Dict[int, int] = {}
            for entry in made["files"]:
                if entry["source"] == source:
                    day = int(min(entry["delivered"], now)) // DAY * DAY
                    days[day] = days.get(day, 0) + entry["events"]
            whole = float(sum(days.values()) or 1)
            for day in sorted(days):
                record_usage(app, min(day + DAY // 2, now), {
                    "bytes_ingested": int(round(totals.raw_bytes * days[day] / whole)),
                    "events_ingested": days[day]},
                    index=rule.index, source_type=source, connection_id=connection_id)
            say({"stage": "ingest", "source": source, "done": done + 1,
                 "total": len(logs.SOURCES), "events": totals.events})
    finally:
        if ours:
            files.close()
            runtime.close()
    return counts


def query_usage(app: Any, users: Dict[str, str], start: float, now: float, seed: Any) -> None:
    """The searches the demo's people ran on each day, so that the usage pages show who
    searches and how much, not only what was ingested."""
    rng = random.Random("%s/usage" % (seed,))
    day = int(start) // DAY * DAY
    while day < now:
        weekend = time.gmtime(day).tm_wday >= 5
        for username, source, low, high in (("demo-analyst", "app", 18, 46),
                                            ("demo-detection-engineer", "app", 8, 30),
                                            ("demo-agent", "mcp", 6, 22),
                                            ("demo-reader", "api", 2, 9)):
            count = int(low + rng.random() * (high - low))
            count = count // 6 if weekend else count
            moment = min(day + 15 * HOUR + int(rng.random() * 5 * HOUR), now)
            if count and username in users and moment >= start:
                record_usage(app, moment, {
                    "queries_run": count,
                    "events_scanned": count * int(1500 + rng.random() * 9000)},
                    actor=_principal(users, username), source=source)
        day += DAY


def finish_connections(app: Any, made: Dict[str, Any], rules: Dict[str, Tuple[Any, str]],
                       now: float) -> None:
    """Give each connection the history it would have had: arrivals per hour, totals and
    the time of its last event, so that the Sources page shows them as healthy. Then
    resume it: `connect` paused it while the demo read its files."""
    import time

    from .workspace import ACTOR
    _, runtime, ours = _states(app)
    try:
        for source, (_, connection_id) in rules.items():
            hours: Dict[int, Dict[str, Any]] = {}
            first = last = newest = None
            events = size = 0
            for entry in made["files"]:
                if entry["source"] != source:
                    continue
                slot = hours.setdefault(int(entry["delivered"]) // HOUR, {
                    "when": entry["delivered"], "events": 0, "bytes": 0, "files": 0,
                    "lags": []})
                slot["events"] += entry["events"]
                slot["bytes"] += entry["bytes"]
                slot["files"] += 1
                if len(slot["lags"]) < 8:
                    slot["lags"].append(max(0.0, entry["delivered"] - entry["last"]))
                events += entry["events"]
                size += entry["bytes"]
                first = entry["delivered"] if first is None else min(first, entry["delivered"])
                last = entry["delivered"] if last is None else max(last, entry["delivered"])
                newest = entry["last"] if newest is None else max(newest, entry["last"])
            for slot in hours.values():
                runtime.add_hour(connection_id, slot["when"], lags=slot["lags"],
                                 events=slot["events"], bytes=slot["bytes"],
                                 arrivals=slot["files"], files=slot["files"])
            runtime.update(connection_id, live_since=time.time(), created_at=now,
                           first_arrival_at=first, last_arrival_at=last, events_total=events,
                           bytes_total=size, last_event_time=newest)
            record = app.store.find("connections", connection_id)
            if record is not None and record.body.get("status") == "paused":
                app.store.patch("connections", connection_id, {"status": "active"},
                                actor=ACTOR)
    finally:
        if ours:
            runtime.close()


# -- rules and detection -------------------------------------------------------------------

def install_packs(app: Any, packs: Any, created: Dict[str, List[str]],
                  bulk: Dict[str, List[str]], now: float) -> Dict[str, Any]:
    """Install the packs that are not installed yet, as active rules."""
    from trailgrep.rulepacks import packs as rulepacks

    from .workspace import ACTOR
    root = _config(app).get("rules_dir") or None
    shipped = {pack["id"] for pack in rulepacks.list_packs(root)}
    store = app.store
    names: List[str] = []
    with store.transaction():
        for pack in packs:
            if pack not in shipped:
                continue
            names.append(pack)
            if store.exists("rule_packs", pack):
                continue
            result = rulepacks.install_pack(store, pack, status="active", actor=ACTOR,
                                            root=root, now=now)
            created["rule_packs"].append(pack)
            bulk["rules"].extend(result["created"])
    count = sum(1 for record in store.list_all("rules", {"status": "active"})
                if record.body.get("pack") in names)
    return {"packs": names, "rules": count}


def load_rules(app: Any, packs: Any) -> List[Any]:
    """The loaded rules of the given packs."""
    from trailgrep.detect.rulebook import RuleBook
    detect = _service(app, "detect")
    book = getattr(detect, "rulebook", None) or RuleBook(app.store, app.now)
    loaded, _ = book.load()
    return [rule for rule, record in loaded if record.body.get("pack") in packs]


def detection_store(app: Any) -> Any:
    detect = _service(app, "detect")
    if detect is not None and getattr(detect, "detections", None) is not None:
        return detect.detections
    from trailgrep.detect.store import StoreDetectionStore
    return StoreDetectionStore(app.store)


def detection_writer(app: Any) -> Optional[Callable[[Dict[str, Any]], Any]]:
    """Writes a detection to the detections index, when the sysindex service runs."""
    writer = getattr(_service(app, "sysindex"), "write_detection", None)
    if not callable(writer):
        return None
    return lambda detection: writer(dict(detection))


def reload_detect(app: Any) -> None:
    detect = _service(app, "detect")
    if detect is not None and hasattr(detect, "reload"):
        try:
            detect.reload()
        except Exception as err:  # noqa: BLE001 - the next tick reloads
            app.log("demo: the detection service did not reload: %s: %s"
                    % (type(err).__name__, err))


def story_alerts(stories: List[Dict[str, Any]],
                 alerts: List[Dict[str, Any]]) -> List[Dict[str, Any]]:
    """Each story with the alerts its rules raised around the time it happened."""
    from .workspace import _epoch
    out = []
    for story in stories:
        low, high = _epoch(story["start"]) - HOUR, _epoch(story["end"]) + 300
        found = []
        for alert in alerts:
            moment = _alert_time(alert)
            if alert["rule_id"] in story["rules"] and moment is not None and low <= moment <= high:
                found.append((alert_order(alert), {
                    "id": alert["id"], "rule_id": alert["rule_id"],
                    "severity": alert["severity"], "time": alert["time"]}))
        found.sort(key=lambda pair: pair[0])
        out.append(dict(story, alerts=[item for _, item in found]))
    return out


def alert_order(alert: Dict[str, Any]) -> Tuple[Any, ...]:
    """Where an alert comes among the alerts of a load: by time, rule, group and event,
    never by its id, whose tail is random."""
    return (str(alert.get("time") or ""), str(alert.get("rule_id") or ""),
            json.dumps(alert.get("group"), sort_keys=True, default=str),
            str(alert.get("event_time") or ""))


def _alert_time(alert: Dict[str, Any]) -> Optional[float]:
    from trailgrep.detect.alerting import epoch
    return epoch(alert.get("event_time") or alert.get("time"))


# -- users, cases, saved queries, the alert destination ------------------------------------

def add_users(app: Any, created: Dict[str, List[str]]) -> Dict[str, str]:
    """One user per built-in role, `demo-<role>`. They have no password: an administrator
    sets one to try the role. Returns `{username: user id}`."""
    from .workspace import ACTOR
    auth = getattr(app, "auth", None)
    if auth is None:
        from trailgrep.auth import Auth
        auth = Auth(app.store)
    out: Dict[str, str] = {}
    for role in ROLES:
        username = "demo-%s" % role.replace("_", "-")
        user = app.store.get_by_unique("users", username)
        if user is None:
            user = auth.create_user(
                username, None, roles=[role], actor=ACTOR,
                display_name="Demo %s" % role.replace("_", " "),
                email="%s@example.com" % username,
                type="service" if role in ("ingest", "agent") else "human")
            created["users"].append(user.id)
        out[username] = user.id
    return out


def _principal(users: Dict[str, str], username: str) -> Any:
    from trailgrep.auth import Principal
    return Principal("user", user_id=users[username], username=username)


def add_dashboards(app: Any, users: Dict[str, str], created: Dict[str, List[str]],
                   days: float, clock: Any, now: float) -> List[str]:
    """Install the built-in dashboards that have data in the demo, owned by the demo
    administrator and shared with the workspace. The copies open on the whole demo
    period instead of the last day, so that the stories are on them. One that is
    installed already is left as it is. Each is installed a minute before the one
    listed before it, the first of `DASHBOARDS` last: a list by time of change, newest
    first, is then in the order of `DASHBOARDS` in every load. Returns the names of the
    dashboards."""
    from trailgrep.dashboards import service as dashboards
    service = _service(app, "dashboards") or dashboards.create(app)
    have = {entry["name"]: entry for entry in service.builtins()}
    owner = _principal(users, "demo-admin")
    span = {"start": "-%dd" % max(1, int(round(days))), "end": "now"}
    names = []
    for number, name in enumerate(DASHBOARDS):
        if name not in have:
            continue
        names.append(have[name]["title"])
        if not have[name]["installed"]:
            with clock.at(now - 3600 - 60 * number):
                record = service.install(name, actor=owner)
                created["dashboards"].append(record.id)
                service.update(record.id, {"range": span}, actor=owner, partial=True)
    return names


def flush_system_indexes(app: Any, now: float) -> None:
    """Have the sysindex service write what it buffered (the detections and the usage of
    the demo) now, so that the dashboards over the built-in indexes have data at once."""
    sysindex = _service(app, "sysindex")
    step = getattr(sysindex, "tick", None) or getattr(sysindex, "flush", None)
    if not callable(step):
        return
    try:
        step(now) if step.__name__ == "tick" else step()
    except Exception as err:  # noqa: BLE001 - its own next round writes them
        app.log("demo: the built-in indexes were not written yet: %s: %s"
                % (type(err).__name__, err))


def record_runs(app: Any, runs: Dict[str, Dict[str, Any]]) -> int:
    """Tell the detection service which rules the replay evaluated, so that each has a
    last run and a health instead of "not run yet": `trailgrep.detect.service.record_runs`,
    which also writes the runs to the service's state file, where they survive a
    restart. `runs` is rule id -> `{"time", "mode", "detections"}`. Returns how many
    rules were recorded; 0 when this install has no detection service to tell."""
    try:
        from trailgrep.detect.service import record_runs as record
    except ImportError:
        return 0
    try:
        return int(record(app, runs) or 0)
    except Exception as err:  # noqa: BLE001 - the demo is complete without a last run
        app.log("demo: the rule runs were not recorded: %s: %s" % (type(err).__name__, err))
        return 0


def forget_runs(app: Any, rule_ids: List[str]) -> None:
    """Take the runs of removed rules out of the detection state file. A running
    detection service does that itself when it reloads and finds the rules gone; this
    is for an app without one (the command that works on a data folder), where
    `record_runs` wrote straight to the file. The file itself is the service's and
    stays."""
    if not rule_ids or _service(app, "detect") is not None:
        return
    try:
        from trailgrep.detect import state as detect_state
    except ImportError:
        return
    folder = (getattr(app, "config", None) or {}).get("data_dir")
    if not folder or not os.path.exists(os.path.join(str(folder), detect_state.FILE_NAME)):
        return
    state = detect_state.open_state(app)
    try:
        for rule_id in rule_ids:
            state.reset_runs(rule_id)
    except Exception as err:  # noqa: BLE001 - the service forgets them at its next start
        app.log("demo: the rule runs were not removed: %s: %s" % (type(err).__name__, err))
    finally:
        state.close()


def saved_queries(days: float) -> List[Dict[str, Any]]:
    """The saved queries of the demo: name, description and query text."""
    start = "-%dd" % max(1, int(round(days)))
    rows = (
        ("Demo: everything from the three intruder addresses",
         "The addresses behind the demo's attack stories, across every source.",
         "ecs.source.ip=(203.0.113.66 203.0.113.141 203.0.113.201) "
         "| stats count() as events by ecs.source.ip, _type"),
        ("Demo: failed sign-ins by person",
         "Failed sign-ins in Okta, Google Workspace, Slack and 1Password.",
         "ecs.event.outcome=failure ecs.event.action=(user.session.start "
         "user.authentication.auth_via_mfa login_failure user_login_failed password_secret_bad) "
         "| stats count() as failures by ecs.user.email, ecs.event.provider"),
        ("Demo: AWS changes made by people",
         "Calls that change something, made through an Identity Center role.",
         "_type=aws:cloudtrail readOnly=false userIdentity.type=AssumedRole ecs.user.email=* "
         "| stats count() as calls by ecs.user.email, eventName"),
        ("Demo: large S3 downloads",
         "Bytes read from each bucket by each identity.",
         "_type=aws:cloudtrail eventName=GetObject "
         "| stats sum(additionalEventData.bytesTransferredOut) as bytes, count() as objects "
         "by userIdentity.arn, requestParameters.bucketName | where bytes > 1000000000"),
        ("Demo: rejected inbound connections by port",
         "What the security groups turned away.",
         "_type=aws:vpcflow action=REJECT "
         "| stats count() as flows, dc(srcaddr) as sources by dstport"),
        ("Demo: DNS lookups that did not resolve",
         "NXDOMAIN answers per client.",
         "_type=zeek:dns rcode_name=NXDOMAIN | stats count() as lookups by id.orig_h"),
        ("Demo: Kubernetes changes by user",
         "Creates, patches and deletes in the cluster.",
         "_type=k8s:audit verb=(create patch delete) "
         "| stats count() as changes by user.username, objectRef.resource, objectRef.namespace"),
    )
    return [{"name": name, "description": description, "query": query, "start": start,
             "end": "now", "sharing": "workspace", "tags": ["demo"]}
            for name, description, query in rows]


def add_saved_queries(app: Any, users: Dict[str, str], created: Dict[str, List[str]],
                      days: float, clock: Any, now: float) -> int:
    """The saved queries, each made a minute before the one listed before it, so that
    a list by time is in the same order in every load."""
    from .workspace import ACTOR
    have = {record.body.get("name") for record in app.store.list_all("saved_queries")}
    for number, body in enumerate(saved_queries(days)):
        if body["name"] in have:
            continue
        body.update(owner=users["demo-analyst"], owner_name="demo-analyst")
        with clock.at(now - 2 * 3600 - 60 * number):
            created["saved_queries"].append(
                app.store.create("saved_queries", body, actor=ACTOR).id)
    return len(saved_queries(days))


SINK = {"name": "Example: security team webhook", "type": "webhook", "enabled": False,
        "min_severity": "high",
        "description": "An example of an alert destination. It is switched off and points at "
                       "a made-up address; change the URL and switch it on to use it.",
        "config": {"url": "https://hooks.example.com/trailgrep/alerts"}}


def add_sink(app: Any, created: Dict[str, List[str]]) -> str:
    """A disabled example destination. Nothing is ever sent to it."""
    from trailgrep.sinks import validate_sink

    from .workspace import ACTOR
    if app.store.get_by_unique("sinks", SINK["name"]) is None:
        body = dict(SINK, config=dict(SINK["config"]))
        validate_sink(body)
        created["sinks"].append(app.store.create("sinks", body, actor=ACTOR).id)
    return str(SINK["name"])


# -- removal -------------------------------------------------------------------------------

def remove(app: Any, created: Dict[str, List[str]], bulk: Dict[str, List[str]],
           root: Optional[str]) -> Dict[str, int]:
    """Delete what the lists name, then the indexes and the log files. Things that are
    already gone are skipped. Returns how many of each kind were removed.

    The demo's own indexes are deleted, so this is a deletion of an index and keeps
    what every one of those keeps (`trailgrep.lifecycle.holds`): the gates of all the
    indexes that are going to be deleted are taken before anything is removed, their
    legal holds are looked at with the gates held, and the gates are kept until the
    indexes are gone. So either the demo is removed, or the removal is refused and
    nothing of the demo was touched: 409 `legal_hold` while one of its indexes is held,
    503 `index_busy` while one of them is being decided about for too long. A hold that
    is asked for while the removal runs waits for it and then finds no index."""
    from trailgrep.lifecycle import holds
    from trailgrep.queryapi.indexes import public_name
    names = list(created.get("indexes") or ())
    with holds.gates(app, names):
        for name in names:
            holds.require_none(holds.held(app, name), public_name(name),
                               "the demo data cannot be removed")
        return _remove(app, created, bulk, root)


def _remove(app: Any, created: Dict[str, List[str]], bulk: Dict[str, List[str]],
            root: Optional[str]) -> Dict[str, int]:
    """`remove`, with the gates of the demo's indexes held and none of them on hold."""
    from trailgrep.lifecycle import holds

    from .workspace import ACTOR
    store = app.store
    counts: Dict[str, int] = {}

    def drop(kind: str, ids: Any) -> None:
        gone = 0
        for record_id in ids or ():
            if store.exists(kind, record_id):
                store.delete(kind, record_id, actor=ACTOR)
                gone += 1
        counts[kind] = gone

    packs = set(created.get("rule_packs") or ())
    with store.transaction():
        drop("cases", created.get("cases"))
        drop("alerts", bulk.get("alerts"))
        drop("detections", bulk.get("detections"))
        drop("saved_queries", created.get("saved_queries"))
        drop("dashboards", created.get("dashboards"))
        drop("entities", created.get("entities"))
        drop("sinks", created.get("sinks"))
        auth = getattr(app, "auth", None)
        counts["users"] = 0
        for user_id in created.get("users") or ():
            if store.exists("users", user_id):
                if auth is not None:
                    auth.delete_user(user_id, actor=ACTOR)
                else:
                    store.delete("users", user_id, actor=ACTOR)
                counts["users"] += 1
        drop("connections", created.get("connections"))
        drop("index_rules", created.get("index_rules"))
        drop("storage_accounts", created.get("storage_accounts"))
        counts["rules"] = 0
        gone_rules: List[str] = []
        for rule_id in bulk.get("rules") or ():
            record = store.find("rules", rule_id)
            if record is not None and record.body.get("pack") in packs:
                store.delete("rules", rule_id, actor=ACTOR)
                gone_rules.append(rule_id)
                counts["rules"] += 1
        drop("rule_packs", created.get("rule_packs"))
    forget_runs(app, gone_rules)
    if created.get("connections"):
        _, runtime, ours = _states(app)
        try:
            for connection_id in created["connections"]:
                runtime.delete(connection_id)
        finally:
            if ours:
                runtime.close()
    counts["indexes"] = 0
    for name in created.get("indexes") or ():
        # Counted when there was something to remove: a second removal that waited for
        # this one finds the indexes gone and says so.
        gone = holds.exists(app, name)
        app.engine.delete_index(name, missing_ok=True)
        if name in (created.get("index_records") or ()) and store.exists("indexes", name):
            store.delete("indexes", name, actor=ACTOR)
            gone = True
        counts["indexes"] += 1 if gone else 0
    counts["files"] = _remove_files(root)
    return counts


def _remove_files(root: Optional[str]) -> int:
    """Delete the log files below `root`, then the folders that are left empty."""
    if not root or not os.path.isdir(root):
        return 0
    gone = 0
    for folder, _, names in os.walk(root, topdown=False):
        for name in names:
            os.remove(os.path.join(folder, name))
            gone += 1
        try:
            os.rmdir(folder)
        except OSError:
            pass
    try:
        os.rmdir(os.path.dirname(root))      # <data_dir>/demo, when nothing else is in it
    except OSError:
        pass
    return gone
