"""Fill a Trailgrep installation with the demo, and take it out again.

`seed(app)` writes Example Corp's logs under `<data_dir>/demo/logs`, points a local
storage account, one connection and one index rule per source at them, ingests them
through the ingest pipeline, installs the core rule packs as active rules, replays
detection over the period, works through the alert queue, opens two cases and adds saved
queries, the built-in dashboards, a disabled alert destination and one user per built-in
role. Everything is dated as it would have been had the two weeks really happened:
events arrive seconds after they occur, usage is counted on the day of the events, an
alert is created when its rule would have fired and acknowledged some time after that.

What `seed` made is written down in two settings, `demo` (state, summary, the ids of the
few things) and `demo_manifest` (the ids of rules, detections and alerts), so that
`unseed(app)` removes exactly that and nothing else.
"""

from __future__ import annotations

import contextlib
import os
import threading
import time
from typing import Any, Callable, Dict, List, Optional

from . import activity, content, logs
from .objects import iso
from .replay import Replay

SETTING = "demo"
MANIFEST = "demo_manifest"
ACCOUNT_NAME = "Demo logs"
ACTOR = "demo"

#: name, profile, description, source types
INDEXES = (
    ("demo-cloud", "full", "Demo data: AWS CloudTrail, Kubernetes audit and GitHub audit logs",
     ("aws:cloudtrail", "k8s:audit", "github:audit")),
    ("demo-identity", "full", "Demo data: Okta, Google Workspace, Slack and 1Password",
     ("okta:system", "google:workspace", "slack:audit", "1password:events")),
    ("demo-endpoint", "lean", "Demo data: osquery results from laptops and cluster nodes",
     ("osquery:results",)),
    ("demo-network", "lean", "Demo data: VPC flow logs and Zeek DNS logs",
     ("aws:vpcflow", "zeek:dns")),
)
CONNECTIONS = {
    "aws:cloudtrail": "Demo: AWS CloudTrail",
    "aws:vpcflow": "Demo: AWS VPC Flow Logs",
    "okta:system": "Demo: Okta System Log",
    "github:audit": "Demo: GitHub audit log",
    "google:workspace": "Demo: Google Workspace",
    "k8s:audit": "Demo: Kubernetes audit log",
    "zeek:dns": "Demo: Zeek DNS",
    "slack:audit": "Demo: Slack audit logs",
    "1password:events": "Demo: 1Password events",
    "osquery:results": "Demo: osquery results",
}
#: The rule packs for the demo's sources, plus the two that work across sources.
PACKS = ("aws", "okta", "github", "google-workspace", "kubernetes", "network", "slack",
         "onepassword", "endpoint", "cross-source", "correlation")

_busy = threading.Lock()


class DemoError(Exception):
    """The demo cannot be loaded or removed. `code` is a short machine-readable reason."""

    def __init__(self, message: str, code: str = "demo_failed") -> None:
        Exception.__init__(self, message)
        self.code = code


def data_dir(app: Any) -> str:
    config = getattr(app, "config", None) or {}
    found = config.get("data_dir") or getattr(app, "data_dir", None)
    if not found:
        raise DemoError("The demo needs a data directory to write its log files to; this "
                        "server has none.", "no_data_dir")
    return str(found)


def index_of(source: str) -> str:
    for name, _, _, sources in INDEXES:
        if source in sources:
            return name
    raise KeyError(source)


def status(app: Any) -> Dict[str, Any]:
    """`{"present", "state", "summary"}`: state is `absent`, `seeding` or `ready`."""
    saved = app.store.get_setting(SETTING)
    if not isinstance(saved, dict):
        return {"present": False, "state": "absent", "summary": None}
    ready = saved.get("state") == "ready"
    return {"present": ready, "state": "ready" if ready else "seeding",
            "summary": saved.get("summary") if ready else None}


def _save(store: Any, state: str, params: Dict[str, Any], created: Dict[str, List[str]],
          bulk: Dict[str, List[str]], summary: Optional[Dict[str, Any]] = None) -> None:
    with store.transaction():
        store.set_setting(SETTING, {"state": state, "params": params, "created": created,
                                    "summary": summary}, actor=ACTOR)
        store.set_setting(MANIFEST, bulk, actor=ACTOR)


def seed(app: Any, days: float = logs.DAYS, events: int = 200000,
         now: Optional[float] = None, seed: Any = 1,
         progress: Optional[Callable[[Dict[str, Any]], Any]] = None) -> Dict[str, Any]:
    """Load the demo and return its summary.

    days, events: how long a period to make and about how many events. now: the end of
    the period, `app.now()` when omitted. seed: the same seed and `now` give the same
    logs. progress: called with `{"stage": ...}` as the work moves on.

    When the demo is already there the stored summary is returned and nothing changes;
    call `unseed` first to load it with other settings. A run that stopped half way is
    cleaned up and started again.

    The summary: `seeded_at`, `start`, `end`, `days`, `seed`, `events`, `sources`
    (events per source type), `indexes`, `connections`, `rule_packs`, `rules`, `alerts`
    (`total`, `by_severity` and `by_status`), `cases` (each with its `status` and when
    it was opened and resolved), `stories` (each with its steps, the query that shows
    each step, the rules expected to fire and the alerts they raised), `saved_queries`,
    `dashboards`, `users`, `watchlist`, `skipped_records` (lines per source that its
    reader could not use, on purpose), `requests` (what was asked of the server itself
    for its audit log), `sink`, `not_replayed`, `line` (one sentence that says what was
    loaded, the same for every load of the same demo; also written to the log) and
    `seconds` (how long this load took).
    """
    if not _busy.acquire(False):
        raise DemoError("The demo is being loaded or removed right now. Try again when "
                        "that has finished.", "demo_busy")
    try:
        store = app.store
        saved = store.get_setting(SETTING)
        if isinstance(saved, dict) and saved.get("state") == "ready":
            return saved["summary"]
        if isinstance(saved, dict):
            _remove(app, saved)
        return _seed(app, float(days), int(events),
                     float(app.now() if now is None else now), seed,
                     progress or (lambda update: None))
    finally:
        _busy.release()


def _seed(app: Any, days: float, events: int, now: float, seed: Any,
          say: Callable[[Dict[str, Any]], Any]) -> Dict[str, Any]:
    started = time.monotonic()
    store = app.store
    root = os.path.join(data_dir(app), "demo", "logs")
    params = {"days": days, "events": events, "now": now, "seed": seed, "root": root}
    created: Dict[str, List[str]] = {kind: [] for kind in (
        "indexes", "index_records", "storage_accounts", "index_rules", "connections",
        "rule_packs", "saved_queries", "dashboards", "sinks", "users", "cases",
        "entities")}
    bulk: Dict[str, List[str]] = {"rules": [], "detections": [], "alerts": []}
    _save(store, "seeding", params, created, bulk)

    say({"stage": "generate", "done": 0, "total": len(logs.MODULES)})
    made = logs.generate(root, days=days, events=events, now=now, seed=seed, progress=say)

    say({"stage": "connections"})
    rules = content.connect(app, made, root, created, now)
    _save(store, "seeding", params, created, bulk)

    say({"stage": "rules"})
    installed = content.install_packs(app, PACKS, created, bulk, now)
    _save(store, "seeding", params, created, bulk)
    loaded = content.load_rules(app, PACKS)

    with content.backdated(store) as clock:
        replay = Replay(loaded, content.detection_store(app), _epoch(made["start"]),
                        _epoch(made["end"]), on_detection=content.detection_writer(app),
                        clock=clock)
        ingested = content.ingest(app, made, root, rules, replay, say, now)

        say({"stage": "detect"})

        def part(name: str) -> None:
            say({"stage": "detect", "part": name})

        # Evaluating the scheduled rules is most of this stage and writes nothing, so
        # it is done before the store is taken: whoever else writes meanwhile waits a
        # few seconds, not until every rule has run.
        replay.prepare(part)
        with store.transaction():
            outcome = replay.finish(part)
            bulk["detections"] = outcome["detections"]
            bulk["alerts"] = [alert["id"] for alert in outcome["alerts"]]
            _save(store, "seeding", params, created, bulk)

        say({"stage": "workspace"})
        # Nothing of the demo is sent to a destination. A server that tells the
        # destinations when a case changes is asked to leave the demo's cases out: they
        # were opened and resolved days ago, and a destination that got them would get
        # them for good, whatever `unseed` removes here.
        untold = getattr(app, "cases_untold", None)
        with store.transaction(), \
                (untold() if callable(untold) else contextlib.nullcontext()):
            users = content.add_users(app, created)
            stories = content.story_alerts(made["stories"], outcome["alerts"])
            cases = activity.open_cases(app, stories, users, created, now, clock)
            by_status = activity.triage(app, outcome["alerts"], stories, cases, users, clock,
                                        now, seed)
            watched = activity.watch(app, users, created, cases, now, clock)
            queries = content.add_saved_queries(app, users, created, days, clock, now)
            dashboards = content.add_dashboards(app, users, created, days, clock, now)
            sink = content.add_sink(app, created)
            content.finish_connections(app, made, rules, now)
        content.query_usage(app, users, _epoch(made["start"]), now, seed)
    _save(store, "seeding", params, created, bulk)
    requests = activity.use_the_app(app, users, days)

    by_severity = dict.fromkeys(("critical", "high", "medium", "low", "info"), 0)
    for alert in outcome["alerts"]:
        by_severity[alert["severity"]] = by_severity.get(alert["severity"], 0) + 1
    whole_days = int(days) if days == int(days) else days
    summary = {
        "seeded_at": iso(now), "start": made["start"], "end": made["end"],
        "days": whole_days,
        "seed": seed, "events": sum(ingested.values()), "sources": ingested,
        "indexes": [{"name": name, "profile": profile,
                     "events": sum(ingested.get(source, 0) for source in sources)}
                    for name, profile, _, sources in INDEXES],
        "connections": len(rules), "rule_packs": installed["packs"],
        "rules": installed["rules"], "rules_run": len(outcome["runs"]),
        "rules_fired": len(outcome["fired"]),
        "alerts": {"total": len(outcome["alerts"]), "by_severity": by_severity,
                   "by_status": by_status},
        "detections": len(outcome["detections"]),
        "cases": [dict(entry, opened_at=activity.epoch_text(entry["opened_at"]),
                       resolved_at=activity.epoch_text(entry["resolved_at"]))
                  for entry in cases],
        "stories": stories, "saved_queries": queries,
        "dashboards": dashboards, "users": sorted(users), "watchlist": watched,
        "skipped_records": dict(made.get("malformed") or {}), "requests": requests,
        "sink": sink, "not_replayed": sorted(outcome["skipped"]),
        "rule_errors": outcome["errors"],
    }
    content.reload_detect(app)
    content.record_runs(app, outcome["runs"])
    content.flush_system_indexes(app, now)
    # The sentence holds nothing that differs between two loads of the same demo; how
    # long this load took is in `seconds`, beside it.
    summary["line"] = (
        "Demo data loaded: %d events of %d source types over %s days in %d indexes (%s), "
        "%d connections, %d active rules of which %d fired, %d alerts (%s; %d open), "
        "%d cases, %d dashboards." % (
            summary["events"], len(ingested), whole_days, len(INDEXES),
            ", ".join(name for name, _, _, _ in INDEXES), len(rules), installed["rules"],
            len(outcome["fired"]), len(outcome["alerts"]),
            ", ".join("%d %s" % (count, name) for name, count in by_severity.items() if count),
            by_status["open"], len(cases), len(dashboards)))
    summary["seconds"] = round(time.monotonic() - started, 1)
    # `ready` is written last: until then `status` says `seeding` and `present` is false.
    _save(store, "ready", params, created, bulk, summary)
    app.log("demo: %s Loading took %.1f seconds." % (summary["line"], summary["seconds"]))
    say({"stage": "done", "summary": summary})
    return summary


def _epoch(text: str) -> float:
    import calendar
    return float(calendar.timegm(time.strptime(text, "%Y-%m-%dT%H:%M:%SZ")))


#: Why documents of the demo stay in the built-in indexes after it is removed.
_BUILT_IN = ("The built-in indexes take no deletions (`builtin_index`), and the engine "
             "removes single events only once their splits are mature. These documents "
             "leave when the retention of the index removes them.")


def _left(app: Any, removed: Dict[str, int], kept_indexes: List[str]) -> List[Dict[str, Any]]:
    """What a removal leaves behind, and why: `[{"what", "count", "why"}]`. The built-in
    indexes are listed when this install writes them."""
    out: List[Dict[str, Any]] = []
    if content._service(app, "sysindex") is not None:
        out = [
            {"what": "_detections", "count": removed.get("detections", 0),
             "why": "The detections of the demo's rules. " + _BUILT_IN},
            {"what": "_usage", "count": None,
             "why": "The ingest and query usage of the days the demo covers, and the "
                    "daily usage counters behind the usage pages. " + _BUILT_IN},
            {"what": "_audit", "count": None,
             "why": "What was recorded while the demo was loaded, used and removed. An "
                    "audit log is not edited. " + _BUILT_IN},
        ]
    for name in kept_indexes:
        out.append({"what": name, "count": None,
                    "why": "This index existed before the demo was loaded, so the demo "
                           "added its events to it and removing the demo leaves the index "
                           "and those events in place."})
    return out


def _counted(count: int, kind: str) -> str:
    """`2 saved queries`, `1 index`: a kind of thing with its count, in words."""
    words = kind.replace("_", " ")
    if count == 1:
        for ending, singular in (("ies", "y"), ("xes", "x"), ("s", "")):
            if words.endswith(ending):
                words = words[:-len(ending)] + singular
                break
    return "%d %s" % (count, words)


def _removal_line(removed: Dict[str, int], left: List[Dict[str, Any]]) -> str:
    """One sentence about a removal: what went and what stays."""
    gone = ", ".join(_counted(count, kind) for kind, count in sorted(removed.items()) if count)
    line = "Demo data removed: %s." % (gone or "nothing was left of it")
    built_in = [entry["what"] for entry in left if entry["what"].startswith("_")]
    others = [entry["what"] for entry in left if not entry["what"].startswith("_")]
    if built_in:
        line += (" Its documents in the built-in indexes %s stay until the retention of "
                 "each index removes them: built-in indexes take no deletions."
                 % ", ".join(built_in))
    if others:
        line += (" Left as it was, with the demo's events in it, because it existed "
                 "before the demo: %s." % ", ".join(others))
    return line


def unseed(app: Any) -> Dict[str, Any]:
    """Remove what `seed` made. Returns `{"removed": {kind: count}, "left": [...],
    "line": "..."}`: how many things of each kind were removed, what stays behind with
    the reason (`{"what", "count", "why"}`; the count is None where it is not known),
    and one sentence that says both, which is also written to the log. Without a demo
    the answer is `{"removed": {}}`."""
    if not _busy.acquire(False):
        raise DemoError("The demo is being loaded or removed right now. Try again when "
                        "that has finished.", "demo_busy")
    try:
        saved = app.store.get_setting(SETTING)
        if not isinstance(saved, dict):
            return {"removed": {}}
        made = saved.get("created") or {}
        kept = [name for name, _, _, _ in INDEXES if name not in (made.get("indexes") or ())]
        removed = _remove(app, saved)
        left = _left(app, removed, kept)
        line = _removal_line(removed, left)
        app.log("demo: %s" % line)
        return {"removed": removed, "left": left, "line": line}
    finally:
        _busy.release()


def _remove(app: Any, saved: Dict[str, Any]) -> Dict[str, int]:
    store = app.store
    created = saved.get("created") or {}
    bulk = store.get_setting(MANIFEST) or {}
    removed = content.remove(app, created, bulk, (saved.get("params") or {}).get("root"))
    with store.transaction():
        for name in (MANIFEST, SETTING):
            if store.exists("settings", name):
                store.delete("settings", name, actor=ACTOR)
    content.reload_detect(app)
    return removed
