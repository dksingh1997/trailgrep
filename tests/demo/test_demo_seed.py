"""`seed` and `unseed` on a FakeApp: what is created, idempotence, exact removal."""

import os

import pytest

from trailgrep import demo
from trailgrep.api.testing import FakeApp
from trailgrep.demo import content, workspace
from trailgrep.lifecycle import holds

NOW = 1797775200.0          # 2026-12-20T14:00:00Z
KINDS = ("storage_accounts", "index_rules", "connections", "indexes", "rules", "rule_packs",
         "alerts", "detections", "cases", "saved_queries", "dashboards", "sinks", "users",
         "entities", "settings")


def _counts(app):
    return {kind: app.store.count(kind) for kind in KINDS}


def _files(root):
    return sorted(os.path.join(folder, name) for folder, _, names in os.walk(root)
                  for name in names)


def test_a_small_run_finishes_in_a_few_seconds(seeded):
    assert seeded["seconds"] < 30
    assert seeded["updates"][-1]["stage"] == "done"
    assert {"generate", "connections", "rules", "ingest", "detect", "workspace"} <= {
        update["stage"] for update in seeded["updates"]}


def test_summary_counts_match_what_is_stored(seeded):
    app, summary = seeded["app"], seeded["summary"]
    assert summary["end"] == "2026-12-20T14:00:00Z" and summary["start"] == "2026-12-18T14:00:00Z"
    assert set(summary["sources"]) == set(demo.SOURCES)
    assert summary["events"] == sum(summary["sources"].values())
    for index in summary["indexes"]:
        assert len(app.engine.events(index["name"])) == index["events"] > 0
    assert summary["alerts"]["total"] == app.store.count("alerts")
    assert sum(summary["alerts"]["by_severity"].values()) == summary["alerts"]["total"]
    assert summary["alerts"]["by_severity"]["critical"] >= 3
    assert summary["detections"] == app.store.count("detections")
    assert summary["rules"] > 500
    assert summary["rule_errors"] == {}
    assert demo.status(app) == {"present": True, "state": "ready", "summary": summary}


def test_the_demo_is_present_only_once_the_load_has_finished(seeded):
    updates, answers = seeded["updates"], seeded["answers"]
    assert len(answers) == len(updates) > 10
    for update, answer in zip(updates[:-1], answers[:-1]):
        assert answer == {"present": False, "state": "seeding", "summary": None}, update
    assert updates[-1]["stage"] == "done"
    assert answers[-1] == {"present": True, "state": "ready", "summary": seeded["summary"]}


def test_more_than_one_index_and_profile(seeded):
    app = seeded["app"]
    profiles = {name: app.engine.index_caps(name).profile for name, _, _, _ in workspace.INDEXES}
    assert len(profiles) == 4
    assert set(profiles.values()) == {"full", "lean"}
    assert {record.id for record in app.store.list_all("indexes")} == set(profiles)


def test_connections_point_at_the_files(seeded):
    app = seeded["app"]
    accounts = app.store.list_all("storage_accounts")
    assert len(accounts) == 1 and accounts[0].body["type"] == "local"
    root = accounts[0].body["path"]
    assert os.path.isdir(root) and len(_files(root)) > 100
    connections = app.store.list_all("connections")
    assert sorted(record.body["source_type"] for record in connections) == sorted(demo.SOURCES)
    for record in connections:
        rule = app.store.get("index_rules", record.body["index_rule_id"])
        assert rule.body["storage_account_id"] == accounts[0].id
        assert rule.body["index"] == record.body["index"] == workspace.index_of(
            record.body["source_type"])
        assert record.body["status"] == "active" and record.body["method"] == "s3"


def test_connection_history_is_filled_in(seeded):
    from trailgrep.connections.state import RuntimeState
    app, summary = seeded["app"], seeded["summary"]
    state = RuntimeState(os.path.join(app.data_dir, "connections.db"))
    try:
        for record in app.store.list_all("connections"):
            saved = state.get(record.id)
            assert saved["events_total"] == summary["sources"][record.body["source_type"]]
            assert saved["first_arrival_at"] <= saved["last_arrival_at"] <= NOW
            assert state.hours(record.id, NOW - 3 * 86400)
    finally:
        state.close()


def test_users_queries_sink_and_cases(seeded):
    from trailgrep.query import parse
    app, summary = seeded["app"], seeded["summary"]
    users = {record.body["username"]: record.body for record in app.store.list_all("users")}
    assert sorted(users) == sorted("demo-%s" % role.replace("_", "-") for role in content.ROLES)
    assert {tuple(body["roles"]) for body in users.values()} == {(role,) for role in content.ROLES}
    assert all("password_hash" not in body for body in users.values())
    queries = app.store.list_all("saved_queries")
    assert len(queries) == summary["saved_queries"] >= 5
    for record in queries:
        parse(record.body["query"])
        result = app.query(None, record.body["query"], NOW - 2 * 86400, NOW, limit=50)
        assert result.records(), record.body["name"]
    sinks = app.store.list_all("sinks")
    assert len(sinks) == 1 and sinks[0].body["enabled"] is False
    assert [entry["status"] for entry in summary["cases"]] == ["resolved", "in_progress"]
    for entry in summary["cases"]:
        case = app.store.get("cases", entry["id"]).body
        assert len(case["alerts"]) == entry["alerts"] >= 3
        assert len(case["notes"]) >= 3 and len(case["tasks"]) >= 3
        assert case["status"] == entry["status"] and case["owner"] == "demo-analyst"
        statuses = set()
        for alert_id in case["alerts"]:
            alert = app.store.get("alerts", alert_id).body
            assert alert["case_id"] == entry["id"] and alert["assignee"] == "demo-analyst"
            statuses.add(alert["status"])
        if entry["status"] == "resolved":
            # Closed after its alerts had their verdict, with every task done.
            assert statuses == {"closed"} and all(task["done"] for task in case["tasks"])
            assert case["resolution"] and entry["opened_at"] < entry["resolved_at"]
            assert case["resolved_at"][:19] == entry["resolved_at"][:19] <= "2026-12-20T14:00:00"
        else:
            assert statuses <= {"acknowledged", "closed"} and "acknowledged" in statuses
            assert entry["resolved_at"] is None and not case.get("resolved_at")
            assert not all(task["done"] for task in case["tasks"])


def test_alerts_are_spread_over_the_period(seeded):
    app = seeded["app"]
    times = sorted(record.body["time"] for record in app.store.list_all("alerts"))
    assert times[0][:10] in ("2026-12-18", "2026-12-19") and times[-1][:10] == "2026-12-20"
    assert all(moment[:19] <= "2026-12-20T14:00:00" for moment in times)


def test_seeding_twice_changes_nothing(seeded):
    app, summary = seeded["app"], seeded["summary"]
    counts, files = _counts(app), _files(app.data_dir)
    events = {name: len(app.engine.events(name)) for name, _, _, _ in workspace.INDEXES}
    again = demo.seed(app, days=2, events=4000, seed=3)
    assert again == summary
    assert _counts(app) == counts
    assert _files(app.data_dir) == files
    assert {name: len(app.engine.events(name)) for name, _, _, _ in workspace.INDEXES} == events


def test_unseed_removes_exactly_what_seed_made(tmp_path):
    app = FakeApp(data_dir=str(tmp_path), now=lambda: NOW)
    app.auth.create_user("someone", None, roles=["reader"])
    app.engine.create_index("mine")
    app.store.create("indexes", {"name": "mine"})
    app.store.create("saved_queries", {"name": "my query", "query": "alice"})
    before, files = _counts(app), _files(app.data_dir)
    summary = demo.seed(app, days=1, events=2000, seed=5)
    assert _counts(app) != before
    from trailgrep.detect.state import open_state
    state = open_state(app)
    try:
        assert len(state.last_runs()) == summary["rules_run"] > 600
    finally:
        state.close()
    answer = demo.unseed(app)
    removed = answer["removed"]
    assert _counts(app) == before
    # Nothing of the demo stays in an app that writes no built-in index, and it says so.
    assert answer["left"] == [] and answer["line"].startswith("Demo data removed: ")
    assert "stay" not in answer["line"] and "%d alerts" % removed["alerts"] in answer["line"]
    assert removed["entities"] == len(summary["watchlist"]) == 3
    assert removed["connections"] == len(demo.SOURCES) and removed["indexes"] == 4
    assert removed["alerts"] > 20 and removed["rules"] > 500 and removed["files"] > 50
    assert removed["dashboards"] == len(content.DASHBOARDS)
    assert app.engine.index_exists("mine")
    assert not any(app.engine.index_exists(name) for name, _, _, _ in workspace.INDEXES)
    assert not os.path.exists(os.path.join(app.data_dir, "demo"))
    # The state files of the connections and detection services stay, as on any server;
    # nothing about the demo's rules is left in the detection one. So do the lock files
    # of the gates of the four indexes that were deleted: one empty file each, which
    # the server never removes (`trailgrep.lifecycle.holds`).
    left = [path for path in _files(app.data_dir) if path not in files]
    gates = [path for path in left
             if os.path.basename(os.path.dirname(path)) == holds.GATE_FOLDER]
    assert len(gates) == 4 and all(os.path.getsize(path) == 0 for path in gates), gates
    assert all(os.path.basename(path).startswith(("connections.db", "detect.db"))
               for path in left if path not in gates), left
    state = open_state(app)
    try:
        assert state.last_runs() == {} and state.rule_ids() == []
    finally:
        state.close()
    assert demo.status(app) == {"present": False, "state": "absent", "summary": None}
    assert demo.unseed(app) == {"removed": {}}


def test_unseed_leaves_packs_and_indexes_that_were_already_there(tmp_path):
    from trailgrep.rulepacks import packs
    app = FakeApp(data_dir=str(tmp_path), now=lambda: NOW)
    packs.install_pack(app.store, "slack", status="staging")
    rules = app.store.count("rules")
    app.engine.create_index("demo-endpoint")                    # an index of that name
    app.store.create("indexes", {"name": "demo-network"})        # a record without an index
    summary = demo.seed(app, days=1, events=2000, seed=5)
    assert app.store.count("rules") > rules
    answer = demo.unseed(app)
    removed = answer["removed"]
    # The index that was there before keeps the demo's events, and the answer says so.
    assert [entry["what"] for entry in answer["left"]] == ["demo-endpoint"]
    assert "existed before" in answer["left"][0]["why"]
    assert answer["line"].endswith("because it existed before the demo: demo-endpoint.")
    assert app.store.count("rules") == rules
    assert app.store.exists("rule_packs", "slack")
    assert {record.body["status"] for record in app.store.list_all("rules")} == {"staging"}
    assert removed["indexes"] == 3
    assert app.engine.index_exists("demo-endpoint")
    assert len(app.engine.events("demo-endpoint")) == summary["sources"]["osquery:results"]
    assert [record.id for record in app.store.list_all("indexes")] == ["demo-network"]
    assert not app.engine.index_exists("demo-network")


def test_a_run_that_stopped_half_way_is_cleaned_up_and_redone(tmp_path, monkeypatch):
    app = FakeApp(data_dir=str(tmp_path), now=lambda: NOW)

    def broken(*args, **options):
        raise RuntimeError("the engine went away")

    monkeypatch.setattr(content, "ingest", broken)
    with pytest.raises(RuntimeError):
        demo.seed(app, days=1, events=2000, seed=5)
    assert demo.status(app)["state"] == "seeding"
    assert app.store.count("connections") == len(demo.SOURCES)
    monkeypatch.undo()
    summary = demo.seed(app, days=1, events=2000, seed=5)
    assert demo.status(app)["present"]
    assert app.store.count("connections") == len(demo.SOURCES)
    assert app.store.count("alerts") == summary["alerts"]["total"]
    for index in summary["indexes"]:
        assert len(app.engine.events(index["name"])) == index["events"]


def test_no_data_directory_is_a_clear_error():
    app = FakeApp(now=lambda: NOW)
    with pytest.raises(demo.DemoError) as caught:
        demo.seed(app, days=1, events=2000)
    assert caught.value.code == "no_data_dir"


def test_the_scheduler_does_not_read_the_demo_files_first(tmp_path):
    """A running connection is read by the scheduler as well. If it took the demo's
    files before the demo did, the events would get today's ingest time, no rule would
    see them and the load would fail on the lines it planted. So the connections are
    paused until the demo has read them, and running afterwards."""
    try:
        from trailgrep.engine.fake import FakeEngine
        from trailgrep.server import App
        app = App({"data_dir": str(tmp_path / "data"), "scheduler": False},
                  engine=FakeEngine(), clock=lambda: NOW,
                  env={"TRAILGREP_SECRET_KEY": "k" * 40}, log=lambda line: None,
                  auth_overrides={"password_iterations": 1000})
    except Exception as err:  # noqa: BLE001 - the server package belongs to someone else
        pytest.skip("the server app could not be built here: %s" % err)
    service = content._service(app, "connections")
    if service is None or not hasattr(service, "tick"):
        pytest.skip("this app has no connections service")
    seen = []

    def note(update):
        if update.get("stage") in ("rules", "ingest"):
            statuses = {record.body["status"] for record in app.store.list_all("connections")}
            seen.append((update["stage"], statuses, service.tick(NOW)["ran"]))

    summary = demo.seed(app, days=2, events=4000, now=NOW, seed=3, progress=note)
    assert {stage for stage, _, _ in seen} == {"rules", "ingest"}
    assert all(statuses == {"paused"} and ran == 0 for _, statuses, ran in seen), seen
    assert {record.body["status"] for record in app.store.list_all("connections")} == {"active"}
    assert summary["events"] == sum(summary["sources"].values()) > 3000
    for index in summary["indexes"]:
        events = app.engine.events(index["name"])
        assert len(events) == index["events"] > 0
        # Every event has the ingest time the demo gave it, not the moment of the load.
        assert all(event["_ingest_time"] <= "2026-12-20T14:00:00.000Z" for event in events)
    assert demo.status(app)["state"] == "ready"


def test_the_scheduled_rules_are_evaluated_before_the_store_is_taken(tmp_path, monkeypatch,
                                                                     seeded):
    """Evaluating the scheduled rules is most of the detect stage and writes nothing. It
    must not run inside the transaction the stage writes in, or every other writer (a
    sign-in, a saved query, the scheduler) waits until the last rule has run."""
    from trailgrep.demo.replay import Replay
    app = FakeApp(data_dir=str(tmp_path / "data"), now=lambda: NOW)
    if not hasattr(app.store, "_local"):
        pytest.skip("this app's store does not say whether a transaction is open")
    seen = {"evaluate": [], "record": []}
    evaluate, record = Replay._evaluate, Replay._record

    def depth():
        return getattr(app.store._local, "depth", 0)

    def watched_evaluate(self, rule, events):
        seen["evaluate"].append(depth())
        return evaluate(self, rule, events)

    def watched_record(self, rule, report, read):
        seen["record"].append(depth())
        return record(self, rule, report, read)

    monkeypatch.setattr(Replay, "_evaluate", watched_evaluate)
    monkeypatch.setattr(Replay, "_record", watched_record)
    summary = demo.seed(app, days=2, events=4000, seed=3)
    assert seen["evaluate"] and set(seen["evaluate"]) == {0}, seen["evaluate"]
    assert seen["record"] and min(seen["record"]) >= 1, seen["record"]
    assert len(seen["record"]) <= len(seen["evaluate"])
    # The same load as the shared one, and the same outcome.
    for name in ("events", "rules", "rules_run", "rules_fired", "alerts", "detections"):
        assert summary[name] == seeded["summary"][name], name
