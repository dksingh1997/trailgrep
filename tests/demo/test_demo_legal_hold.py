"""Removing the demo against a legal hold on one of its indexes.

The removal of the demo deletes the demo's own indexes, so it is a deletion of an index
like `DELETE /v1/indexes/{name}` and has to keep the same promise: an index under legal
hold is not deleted, and a hold that answered 200 is true from that moment on. It used
to ask the engine for each index without a look at the hold and without the gate of the
index (`lifecycle.holds.gate`), so a held demo index went with the demo, and a hold
placed while the removal ran answered 200 for an index that was gone a moment later.

Now the removal takes the gate of every index it is going to delete before it removes
anything, looks at the holds with the gates held, and keeps them until the indexes are
gone. So it either removes the demo, or it is refused (409 `legal_hold`, 503
`index_busy`) and nothing of the demo is removed.

The tests drive the interleaving with an event at the step in question, not with a
sleep: the first request stands still there, the second is sent, and it must still be
waiting when the first goes on.
"""

import os
import threading

import pytest
from demo_hold_lib import (EARLY, EVENTS, NAMES, NOW, REASON, Killed, Sent, Step, data, error,
                           events, load_light)

from trailgrep import demo, lifecycle
from trailgrep.api import Router
from trailgrep.api.testing import FakeApp, call
from trailgrep.demo import content, logs, workspace
from trailgrep.engine import EngineError
from trailgrep.engine.fake import FakeEngine
from trailgrep.lifecycle import holds

DEMO = "/v1/demo"
KEPT = ("indexes", "connections", "index_rules", "storage_accounts")


def hold_of(name):
    return "/v1/indexes/%s/legal-hold" % name


@pytest.fixture
def app(tmp_path):
    os.makedirs(str(tmp_path / "data"))
    made = FakeApp(data_dir=str(tmp_path / "data"), now=lambda: NOW)
    # The test app builds its parts at their first use, and two threads that are both
    # the first would each build one. A server has them before it answers anything.
    assert made.store is not None and made.auth is not None and lifecycle.get(made) is not None
    yield made
    service = made.services.get("queryapi")
    if service is not None:
        service.stop()


@pytest.fixture
def api(app):
    from trailgrep.api.routes import demo as demo_routes
    from trailgrep.api.routes import indexes, query
    from trailgrep.api.routes import lifecycle as lifecycle_routes
    router = Router()
    for module in (query, indexes, lifecycle_routes, demo_routes):
        module.register(router)

    def send(method, url, body=None):
        return call(app, router, method, url, body)

    assert send("GET", "/v1/indexes").status == 200 and send("GET", DEMO).status == 200
    return send


@pytest.fixture
def root(tmp_path):
    """Where the demo's log files are: one file, so that the removal has one to take."""
    folder = tmp_path / "data" / "demo" / "logs"
    os.makedirs(str(folder / "cloudtrail"))
    (folder / "cloudtrail" / "one.json").write_text("{}\n")
    return folder


@pytest.fixture
def loaded(app, root):
    return load_light(app, root)


def state(app):
    """What a removal takes: the indexes with their events, the records, the demo."""
    return {"events": {name: len(app.engine.events(name)) for name in app.engine.list_indexes()},
            "records": {kind: app.store.count(kind) for kind in KEPT},
            "demo": demo.status(app)["state"]}


def held(app, name):
    record = app.store.find("indexes", name)
    return bool(record is not None and holds.view(record.body)["on"])


def whole_demo():
    return {"events": dict.fromkeys(NAMES, EVENTS),
            "records": {"indexes": 4, "connections": len(logs.SOURCES),
                        "index_rules": len(logs.SOURCES), "storage_accounts": 1},
            "demo": "ready"}


# ----------------------------------------------------------------- a hold that is there


def test_the_demo_is_not_removed_while_one_of_its_indexes_is_under_legal_hold(
        api, app, loaded, root):
    """The gap: the removal deleted the held index with the others and answered 200."""
    assert state(app) == whole_demo()
    assert api("POST", hold_of("demo-identity"), REASON).status == 200
    refused = api("DELETE", DEMO)
    assert sorted(app.engine.list_indexes()) == sorted(NAMES), \
        "the removal of the demo deleted an index under legal hold"
    assert refused.status == 409 and error(refused)["code"] == "legal_hold"
    assert error(refused)["index"] == "demo-identity"
    assert error(refused)["legal_hold"]["reference"] == "MATTER-17"
    assert "the demo data cannot be removed" in error(refused)["message"]
    # Nothing of the demo went: not the other indexes, not a record, not a file.
    assert state(app) == whole_demo() and held(app, "demo-identity")
    assert os.path.exists(str(root / "cloudtrail" / "one.json"))
    # Released, the demo goes as it always did.
    assert api("DELETE", hold_of("demo-identity"), {"reason": "Matter closed"}).status == 200
    gone = api("DELETE", DEMO)
    assert gone.status == 200 and data(gone)["removed"]["indexes"] == 4
    assert data(gone)["removed"]["files"] == 1 and data(gone)["left"] == []
    assert app.engine.list_indexes() == [] and app.store.count("indexes") == 0
    assert demo.status(app)["state"] == "absent"


def test_the_command_on_the_data_folder_is_refused_like_the_request(app, loaded):
    """`trailgrep demo --remove` without a server calls `unseed` itself."""
    lifecycle.get(app)
    record = app.store.get("indexes", "demo-network")
    app.store.update("indexes", "demo-network", dict(record.body, legal_hold=True, hold={
        "reason": "Litigation notice 2026-17", "reference": "MATTER-17", "by": None,
        "at": "2026-12-20T13:30:00Z", "until": None}))
    with pytest.raises(Exception) as told:
        demo.unseed(app)
    assert getattr(told.value, "code", None) == "legal_hold" and told.value.status == 409
    assert "demo-network is under legal hold since 2026-12-20T13:30:00Z" in str(told.value)
    assert state(app) == whole_demo()
    # It can be asked again: the refusal left nothing behind that says it is at work.
    with pytest.raises(Exception) as again:
        demo.unseed(app)
    assert getattr(again.value, "code", None) == "legal_hold"


def test_an_index_made_again_over_a_held_record_is_not_removed_with_the_demo(api, app, root):
    """The record of an index that was removed in the engine itself stays, with its
    hold. The demo makes the index again, and its removal must not take it."""
    app.engine.create_index("demo-network", profile="lean")
    assert api("POST", hold_of("demo-network"), REASON).status == 200
    app.engine.delete_index("demo-network")         # behind the server's back
    created = load_light(app, root)
    assert "demo-network" in created["indexes"] and "demo-network" not in created["index_records"]
    refused = api("DELETE", DEMO)
    assert "demo-network" in app.engine.list_indexes(), "a held index was deleted"
    assert refused.status == 409 and error(refused)["index"] == "demo-network"
    assert state(app) == whole_demo()


def test_a_hold_on_an_index_that_was_there_before_the_demo_does_not_stand_in_the_way(
        api, app, root):
    app.engine.create_index("demo-endpoint", profile="lean")
    app.engine.ingest("demo-endpoint", events("mine"))
    load_light(app, root)                           # the demo uses it and will leave it
    assert api("POST", hold_of("demo-endpoint"), REASON).status == 200
    gone = api("DELETE", DEMO)
    assert gone.status == 200 and data(gone)["removed"]["indexes"] == 3
    assert [entry["what"] for entry in data(gone)["left"]] == ["demo-endpoint"]
    assert app.engine.list_indexes() == ["demo-endpoint"] and held(app, "demo-endpoint")
    assert len(app.engine.events("demo-endpoint")) == EVENTS


def test_a_load_that_stopped_half_way_is_not_cleaned_up_over_a_held_index(
        api, app, loaded, monkeypatch):
    """Loading again removes what the load that stopped left, with the same removal."""
    saved = app.store.get_setting(workspace.SETTING)
    workspace._save(app.store, "seeding", saved["params"], saved["created"],
                    app.store.get_setting(workspace.MANIFEST))
    assert api("POST", hold_of("demo-cloud"), REASON).status == 200
    monkeypatch.setattr(workspace, "_seed", lambda *args, **options: {"line": "Loaded."})
    with pytest.raises(Exception) as told:
        demo.seed(app, days=1, events=2000)
    assert "demo-cloud" in app.engine.list_indexes(), "a held index was deleted"
    assert getattr(told.value, "code", None) == "legal_hold"
    assert state(app) == dict(whole_demo(), demo="seeding") and held(app, "demo-cloud")


# ------------------------------------------------------------- a hold at the same moment


def test_a_hold_asked_for_while_the_demo_is_being_removed_does_not_answer_200(
        api, app, loaded, monkeypatch):
    step = Step(monkeypatch, FakeEngine, "delete_index")    # at the first of its indexes
    removing = Sent(api, "DELETE", DEMO)
    assert step.entered.wait(10)
    holding = Sent(api, "POST", hold_of("demo-network"), REASON)    # the last one to go
    early = holding.answered_within(EARLY)
    step.leave.set()
    gone, answer = removing.done(), holding.done()
    assert gone.status == 200 and app.engine.list_indexes() == []
    assert answer.status != 200, \
        "a hold answered 200 for an index that the removal of the demo deleted"
    assert not early, "the hold answered while the removal of the demo was in flight"
    assert answer.status == 404 and error(answer)["code"] == "not_found"
    assert app.store.count("indexes") == 0, "a hold recorded for no index"
    assert [entry for entry in app.audit_log if entry["action"] == "index.hold"] == []


def test_a_hold_asked_for_before_the_removal_reaches_the_indexes_waits_too(
        api, app, loaded, monkeypatch):
    """The records of the demo are gone and no index was asked for yet."""
    step = Step(monkeypatch, content, "_states")
    removing = Sent(api, "DELETE", DEMO)
    assert step.entered.wait(10)
    assert app.store.count("connections") == 0 and len(app.engine.list_indexes()) == 4
    holding = Sent(api, "POST", hold_of("demo-cloud"), REASON)
    early = holding.answered_within(EARLY)
    step.leave.set()
    gone, answer = removing.done(), holding.done()
    assert gone.status == 200 and app.engine.list_indexes() == []
    assert answer.status == 404 and not early
    assert app.store.count("indexes") == 0


def test_the_removal_waits_for_a_hold_that_is_being_written_and_is_then_refused(
        api, app, loaded, monkeypatch):
    step = Step(monkeypatch, FakeEngine, "set_retention")   # the hold tells the engine
    holding = Sent(api, "POST", hold_of("demo-endpoint"), REASON)
    assert step.entered.wait(10)
    removing = Sent(api, "DELETE", DEMO)
    early = removing.answered_within(EARLY)
    step.leave.set()
    answer, refused = holding.done(), removing.done()
    assert answer.status == 200 and data(answer)["legal_hold"]["on"] is True
    assert sorted(app.engine.list_indexes()) == sorted(NAMES), \
        "the removal of the demo deleted an index whose hold was being written"
    assert not early
    assert refused.status == 409 and error(refused)["index"] == "demo-endpoint"
    assert state(app) == whole_demo() and held(app, "demo-endpoint")


def test_of_a_hold_and_a_removal_sent_together_exactly_one_wins(api, app, root):
    """No step stands still: whatever the threads do, never both."""
    for round_number in range(12):
        load_light(app, root)
        name = NAMES[round_number % len(NAMES)]
        start = threading.Barrier(2)
        answers = {}

        def send(what, method, url, body=None):
            start.wait(10)
            answers[what] = api(method, url, body)

        threads = [threading.Thread(target=send, args=("hold", "POST", hold_of(name), REASON)),
                   threading.Thread(target=send, args=("removal", "DELETE", DEMO))]
        for thread in threads:
            thread.start()
        for thread in threads:
            thread.join(60)
        outcome = (answers["hold"].status, answers["removal"].status)
        assert outcome in ((200, 409), (404, 200)), (outcome, name, round_number, state(app))
        if outcome == (200, 409):
            assert state(app) == whole_demo() and held(app, name)
            assert api("DELETE", hold_of(name), {"reason": "Matter closed"}).status == 200
            assert api("DELETE", DEMO).status == 200
        assert app.engine.list_indexes() == [] and app.store.count("indexes") == 0


# ------------------------------------------------------- other requests at the same moment


def test_of_two_removals_at_once_the_second_is_told_that_the_first_is_at_work(
        api, app, loaded, monkeypatch):
    step = Step(monkeypatch, FakeEngine, "delete_index")
    first = Sent(api, "DELETE", DEMO)
    assert step.entered.wait(10)
    second = api("DELETE", DEMO)                    # does not wait for the indexes
    assert second.status == 409 and error(second)["code"] == "demo_busy"
    step.leave.set()
    gone = first.done()
    assert gone.status == 200 and data(gone)["removed"]["indexes"] == 4
    assert step.calls == 4 and app.engine.list_indexes() == []
    assert data(api("DELETE", DEMO)) == {"removed": {}}


def test_the_removal_waits_for_a_change_of_the_retention_that_is_in_flight(
        api, app, loaded, monkeypatch):
    step = Step(monkeypatch, FakeEngine, "set_retention")   # the change tells the engine
    changing = Sent(api, "PATCH", "/v1/indexes/demo-cloud",
                    {"retention_days": 30, "confirm": "demo-cloud"})
    assert step.entered.wait(10)
    removing = Sent(api, "DELETE", DEMO)
    early = removing.answered_within(EARLY)
    step.leave.set()
    changed, gone = changing.done(), removing.done()
    assert not early, "the demo was removed under a change of one of its indexes"
    assert changed.status == 200 and data(changed)["applied"] is True
    assert gone.status == 200 and data(gone)["removed"]["indexes"] == 4
    assert app.engine.list_indexes() == []
    assert app.store.count("indexes") == 0, "a record was left for an index that is gone"


def test_a_change_of_the_retention_asked_for_while_the_demo_is_removed_finds_no_index(
        api, app, loaded, monkeypatch):
    step = Step(monkeypatch, FakeEngine, "delete_index")
    removing = Sent(api, "DELETE", DEMO)
    assert step.entered.wait(10)
    changing = Sent(api, "PATCH", "/v1/indexes/demo-network",
                    {"retention_days": 30, "confirm": "demo-network"})
    early = changing.answered_within(EARLY)
    step.leave.set()
    assert removing.done().status == 200
    answer = changing.done()
    assert not early, "a change was answered for an index that was being removed"
    assert answer.status == 404 and app.store.count("indexes") == 0


def test_the_removal_gives_up_and_removes_nothing_when_an_index_stays_busy(
        api, app, loaded, monkeypatch):
    monkeypatch.setattr(holds, "GATE_WAIT_SECONDS", 0.2)
    step = Step(monkeypatch, FakeEngine, "set_retention")
    changing = Sent(api, "PATCH", "/v1/indexes/demo-identity",
                    {"retention_days": 30, "confirm": "demo-identity"})
    assert step.entered.wait(10)
    answer = api("DELETE", DEMO)
    assert answer.status == 503 and error(answer)["code"] == "index_busy"
    assert error(answer)["index"] == "demo-identity"
    assert state(app) == whole_demo()
    step.leave.set()
    assert changing.done().status == 200
    assert api("DELETE", DEMO).status == 200 and app.engine.list_indexes() == []


# --------------------------------------------------------------------- when a step fails


def test_a_removal_the_engine_fails_gives_the_indexes_back_to_be_held(api, app, loaded,
                                                                      monkeypatch):
    real = FakeEngine.delete_index

    def second_fails(engine, name, missing_ok=True):
        if name == "demo-identity":
            raise EngineError("the engine could not remove the index", status=500)
        return real(engine, name, missing_ok)

    with monkeypatch.context() as patched:
        patched.setattr(FakeEngine, "delete_index", second_fails)
        failed = api("DELETE", DEMO)
    assert failed.status >= 500
    assert app.engine.list_indexes() == ["demo-endpoint", "demo-identity", "demo-network"]
    holding = Sent(api, "POST", hold_of("demo-identity"), REASON)
    assert holding.answered_within(10), "the gates stayed with a removal that failed"
    assert holding.done().status == 200
    # What the removal left is asked for again, and the hold is in its way now.
    refused = api("DELETE", DEMO)
    assert refused.status == 409 and error(refused)["index"] == "demo-identity"
    assert app.engine.list_indexes() == ["demo-endpoint", "demo-identity", "demo-network"]
    assert api("DELETE", hold_of("demo-identity"), {"reason": "Matter closed"}).status == 200
    assert api("DELETE", DEMO).status == 200 and app.engine.list_indexes() == []


def test_a_removal_that_dies_with_the_indexes_does_not_keep_them(api, app, loaded,
                                                                 monkeypatch):
    def killed(engine, name, missing_ok=True):
        raise Killed()

    with monkeypatch.context() as patched:
        patched.setattr(FakeEngine, "delete_index", killed)
        dying = Sent(api, "DELETE", DEMO)
        dying.thread.join(20)
        assert isinstance(dying.error, Killed)
    holding = Sent(api, "POST", hold_of("demo-network"), REASON)
    assert holding.answered_within(10), "the gates stayed with a removal that is gone"
    assert holding.done().status == 200 and held(app, "demo-network")
    assert api("DELETE", DEMO).status == 409
    assert len(app.engine.list_indexes()) == 4


# ------------------------------------------------------------------ the demo as it is loaded


def _everything(app):
    kinds = ("cases", "alerts", "detections", "saved_queries", "dashboards", "entities",
             "sinks", "users", "connections", "index_rules", "storage_accounts", "rules",
             "rule_packs", "indexes")
    files = sum(len(names) for _, _, names in os.walk(os.path.join(app.data_dir, "demo")))
    return {"records": {kind: app.store.count(kind) for kind in kinds}, "files": files,
            "events": {name: len(app.engine.events(name)) for name in app.engine.list_indexes()},
            "demo": demo.status(app)["state"]}


def test_a_loaded_demo_with_a_held_index_stays_whole_and_goes_after_the_release(tmp_path):
    """The same with the demo as `seed` loads it: rules, alerts, cases and all."""
    app = FakeApp(data_dir=str(tmp_path), now=lambda: NOW)
    summary = demo.seed(app, days=1, events=2000, seed=5)
    from trailgrep.api.routes import demo as demo_routes
    from trailgrep.api.routes import indexes, query
    from trailgrep.api.routes import lifecycle as lifecycle_routes
    router = Router()
    for module in (query, indexes, lifecycle_routes, demo_routes):
        module.register(router)

    def api(method, url, body=None):
        return call(app, router, method, url, body)

    assert api("POST", hold_of("demo-identity"), REASON).status == 200
    before = _everything(app)
    assert sum(before["events"].values()) == summary["events"] and before["files"] > 50
    assert before["records"]["rules"] > 500 and before["records"]["alerts"] > 5
    refused = api("DELETE", DEMO)
    assert refused.status == 409 and error(refused)["code"] == "legal_hold"
    assert error(refused)["index"] == "demo-identity"
    assert _everything(app) == before
    assert api("DELETE", hold_of("demo-identity"), {"reason": "Matter closed"}).status == 200
    gone = api("DELETE", DEMO)
    assert gone.status == 200 and data(gone)["removed"]["indexes"] == 4
    assert data(gone)["removed"]["rules"] == before["records"]["rules"]
    assert app.engine.list_indexes() == [] and demo.status(app)["state"] == "absent"
    service = app.services.get("queryapi")
    if service is not None:
        service.stop()
