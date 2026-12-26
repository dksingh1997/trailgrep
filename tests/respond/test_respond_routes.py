"""The playbook routes: the shapes they answer with and who may call them."""

import json

import pytest

from trailgrep.api.router import Router
from trailgrep.api.routes import playbooks as routes
from trailgrep.api.services import SERVICE_MODULES
from trailgrep.api.testing import FakeApp, call
from trailgrep.respond import service as respond_service

from respond_helpers import (NOW, OKTA_TOKEN, alert, audit_actions, close_step, make, note_step,
                             okta_step, person, playbook)


@pytest.fixture
def site():
    app, service, clock, wire = make()
    router = Router()
    routes.register(router)
    people = {"reader": person(app, "rhea", "reader"), "tomas": person(app, "tomas", "analyst"),
              "dana": person(app, "dana", "admin"), "erin": person(app, "erin", "admin")}
    return app, router, service, clock, wire, people


def create(app, router, who, *steps, **changes):
    made = call(app, router, "POST", "/v1/playbooks", playbook(*steps, **changes), principal=who)
    assert made.status == 201, made.json_body()
    return made


def test_the_service_module_is_registered_and_builds_on_the_app_contract():
    assert "trailgrep.respond.service" in SERVICE_MODULES
    assert respond_service.NAME == "respond" and respond_service.TICK_SECONDS > 0
    service = respond_service.create(FakeApp(now=lambda: NOW))
    assert service.tick() == {"recovered": 0, "started": 0, "held": 0, "expired": 0}


def test_create_read_change_and_delete(site):
    app, router, _service, _clock, _wire, people = site
    made = create(app, router, people["dana"], note_step(), okta_step(),
                  description="Suspends the user after a note.")
    body = made.json_body()
    assert dict(made.headers)["Location"] == "/v1/playbooks/%s" % body["id"]
    assert set(body) >= {"id", "name", "description", "trigger", "steps", "enabled",
                         "requires_approval", "max_runs_per_hour", "runs_30d", "updated_at",
                         "updated_by", "version"}
    assert body["updated_by"] == "dana" and body["requires_approval"] is True
    assert [(step["action"], step["risk"], step["requires_approval"])
            for step in body["steps"]] == [("add_alert_note", "low", False),
                                           ("okta.user.suspend", "high", True)]
    assert body["steps"][1]["params"]["api_token"]["has_secret"] is True
    assert OKTA_TOKEN not in json.dumps(body)
    path = "/v1/playbooks/%s" % body["id"]
    assert call(app, router, "GET", path, principal=people["tomas"]).json_body() == body

    patched = call(app, router, "PATCH", path, {"enabled": False}, principal=people["erin"])
    assert patched.status == 200 and patched.json_body()["enabled"] is False
    assert patched.json_body()["updated_by"] == "erin" and patched.json_body()["version"] == 2
    kept = app.store.reveal("playbooks", body["id"]).body["steps"][1]["params"]["api_token"]
    assert kept == OKTA_TOKEN

    replaced = call(app, router, "PUT", path, dict(patched.json_body(), name="Renamed"),
                    principal=people["dana"])
    assert replaced.status == 200 and replaced.json_body()["name"] == "Renamed"
    stale = call(app, router, "PUT", path, dict(patched.json_body(), name="Again"),
                 principal=people["dana"])
    assert stale.status == 409

    wrong = call(app, router, "PATCH", path, {"steps": [{"action": "format_disk"}]},
                 principal=people["dana"])
    assert wrong.status == 400 and wrong.json_body()["error"]["field"] == "steps.0.action"
    duplicate = call(app, router, "POST", "/v1/playbooks", playbook(name="Renamed"),
                     principal=people["dana"])
    assert duplicate.status == 409

    gone = call(app, router, "DELETE", path, principal=people["dana"])
    assert gone.json_body() == {"deleted": True, "id": body["id"]}
    assert call(app, router, "GET", path, principal=people["dana"]).status == 404


def test_the_list_filters_and_pages(site):
    app, router, _service, _clock, _wire, people = site
    create(app, router, people["dana"], name="C manual")
    create(app, router, people["dana"], name="A on alerts", trigger="alert",
           match={"severity": ["critical"]})
    create(app, router, people["dana"], name="B off", enabled=False)
    page = call(app, router, "GET", "/v1/playbooks?limit=2", principal=people["tomas"]).json_body()
    assert [item["name"] for item in page["items"]] == ["A on alerts", "B off"]
    assert page["total"] == 3 and page["next"] == "2"
    rest = call(app, router, "GET", "/v1/playbooks?limit=2&cursor=2",
                principal=people["tomas"]).json_body()
    assert [item["name"] for item in rest["items"]] == ["C manual"] and rest["next"] is None

    def names(query):
        found = call(app, router, "GET", "/v1/playbooks?" + query, principal=people["tomas"])
        return [item["name"] for item in found.json_body()["items"]]

    assert names("trigger=alert") == ["A on alerts"]
    assert names("enabled=false") == ["B off"]
    assert names("q=manual") == ["C manual"]


def test_the_action_catalog_says_what_each_action_risks(site):
    app, router, _service, _clock, _wire, people = site
    found = call(app, router, "GET", "/v1/playbooks/actions", principal=people["tomas"])
    items = {item["name"]: item for item in found.json_body()["items"]}
    assert found.json_body()["total"] == len(items) == 28
    assert items["crowdstrike.host.contain"]["undo"] == "crowdstrike.host.lift_containment"
    assert items["okta.user.suspend"]["undo"] is None
    assert items["jira.create_issue"]["outputs"] == ["key", "url", "id"]
    assert items["jira.create_issue"]["risk"] == "low"
    assert items["okta.user.suspend"]["risk"] == "high"
    assert items["okta.user.suspend"]["requires_approval"] is True
    assert items["notify"]["risk"] == "low" and items["close_alert"]["needs_alert"] is True
    secret = [param for param in items["okta.user.suspend"]["params"] if param["secret"]]
    assert [param["name"] for param in secret] == ["api_token"]


def test_run_approve_and_read_the_run(site):
    app, router, _service, _clock, wire, people = site
    ident = create(app, router, people["dana"], note_step(), okta_step(),
                   close_step()).json_body()["id"]
    found = alert(app)
    plan = call(app, router, "POST", "/v1/playbooks/%s/dry-run" % ident,
                {"alert_id": found.id}, principal=people["tomas"])
    assert plan.status == 200 and plan.json_body()["dry_run"] is True
    same = call(app, router, "POST", "/v1/playbooks/%s/run" % ident,
                {"alert_id": found.id, "dry_run": True}, principal=people["tomas"])
    assert same.status == 200 and same.json_body()["steps"] == plan.json_body()["steps"]
    assert app.store.count("playbook_runs") == 0

    asked = call(app, router, "POST", "/v1/playbooks/%s/run" % ident, {"alert_id": found.id},
                 principal=people["tomas"])
    run = asked.json_body()
    assert asked.status == 201 and run["status"] == "pending_approval"
    assert dict(asked.headers)["Location"] == "/v1/playbook-runs/%s" % run["id"]
    assert run["run_id"] == run["id"] and run["playbook_id"] == ident
    assert run["requested_by"] == "tomas" and "nonce" not in run
    assert [(step["action"], step["status"]) for step in run["steps"]] == [
        ("add_alert_note", "succeeded"), ("okta.user.suspend", "awaiting_approval"),
        ("close_alert", "pending")]
    path = "/v1/playbook-runs/%s" % run["id"]
    assert call(app, router, "GET", path, principal=people["reader"]).json_body() == run

    # The analyst may ask but not approve; an administrator who did not ask may.
    assert call(app, router, "POST", path + "/approve", principal=people["tomas"]).status == 403
    assert wire.requests == []
    done = call(app, router, "POST", path + "/approve", {"comment": "Confirmed by phone"},
                principal=people["dana"])
    assert done.status == 200 and done.json_body()["status"] == "succeeded"
    assert done.json_body()["approved_by"] == "dana" and len(wire.requests) == 1

    listed = call(app, router, "GET", "/v1/playbooks/%s/runs" % ident,
                  principal=people["reader"]).json_body()
    assert listed["total"] == 1 and listed["items"][0]["status"] == "succeeded"
    everywhere = call(app, router, "GET", "/v1/playbook-runs?status=succeeded&alert_id=%s"
                      % found.id, principal=people["reader"]).json_body()
    assert [item["id"] for item in everywhere["items"]] == [run["id"]]
    assert call(app, router, "GET", "/v1/playbook-runs?playbook_id=pb_other",
                principal=people["reader"]).json_body()["total"] == 0
    assert OKTA_TOKEN not in json.dumps([run, done.json_body(), listed, plan.json_body()])


def test_self_approval_is_refused_over_the_api(site):
    app, router, _service, _clock, wire, people = site
    ident = create(app, router, people["dana"], okta_step()).json_body()["id"]
    run = call(app, router, "POST", "/v1/playbooks/%s/run" % ident,
               {"alert_id": alert(app).id}, principal=people["dana"]).json_body()
    path = "/v1/playbook-runs/%s" % run["id"]
    refused = call(app, router, "POST", path + "/approve", principal=people["dana"])
    assert refused.status == 403 and refused.json_body()["error"]["reason"] == "requester"
    assert wire.requests == []
    # Without a signed-in caller the request is the system's, which cannot approve either.
    assert call(app, router, "POST", path + "/approve").status == 403
    rejected = call(app, router, "POST", path + "/reject", {"reason": "Wrong user"},
                    principal=people["dana"])
    assert rejected.status == 200 and rejected.json_body()["status"] == "rejected"
    assert call(app, router, "POST", path + "/approve", principal=people["erin"]).status == 409
    assert wire.requests == []


def test_cancel_and_bad_run_requests(site):
    app, router, _service, _clock, _wire, people = site
    ident = create(app, router, people["dana"], okta_step()).json_body()["id"]
    found = alert(app)
    run = call(app, router, "POST", "/v1/playbooks/%s/run" % ident, {"alert_id": found.id},
               principal=people["tomas"]).json_body()
    done = call(app, router, "POST", "/v1/playbook-runs/%s/cancel" % run["id"],
                {"reason": "Raised by mistake"}, principal=people["tomas"])
    assert done.status == 200 and done.json_body()["status"] == "cancelled"
    assert done.json_body()["reason"] == "Raised by mistake"
    path = "/v1/playbooks/%s/run" % ident
    for body, field in (({"alert": found.id}, "alert"), ({"alert_id": 7}, "alert_id"),
                        ({"dry_run": "yes"}, "dry_run"), ({"input": [1]}, "input")):
        wrong = call(app, router, "POST", path, body, principal=people["tomas"])
        assert wrong.status == 400 and wrong.json_body()["error"]["field"] == field
    unready = call(app, router, "POST", path, {}, principal=people["tomas"])
    assert unready.status == 400 and unready.json_body()["error"]["code"] == "step_not_ready"
    assert call(app, router, "POST", path, {"alert_id": "alr_nope"},
                principal=people["tomas"]).status == 404
    assert call(app, router, "POST", "/v1/playbooks/pb_nope/run", {},
                principal=people["tomas"]).status == 404
    assert call(app, router, "GET", "/v1/playbook-runs/run_nope",
                principal=people["tomas"]).status == 404
    assert call(app, router, "GET", "/v1/playbooks/pb_nope/runs",
                principal=people["tomas"]).status == 404


def test_the_off_switch_and_the_rate_limit_over_the_api(site):
    app, router, _service, _clock, _wire, people = site
    ident = create(app, router, people["dana"], note_step(),
                   max_runs_per_hour=1).json_body()["id"]
    found = alert(app)
    path = "/v1/playbooks/%s/run" % ident
    shown = call(app, router, "GET", "/v1/playbooks/settings", principal=people["tomas"])
    assert shown.json_body()["enabled"] is True
    off = call(app, router, "PUT", "/v1/playbooks/settings",
               {"enabled": False, "reason": "Maintenance"}, principal=people["dana"])
    assert off.status == 200 and off.json_body()["enabled"] is False
    assert off.json_body()["changed_by"] == "dana"
    refused = call(app, router, "POST", path, {"alert_id": found.id}, principal=people["tomas"])
    assert refused.status == 409 and refused.json_body()["error"]["code"] == "respond_disabled"
    assert call(app, router, "PUT", "/v1/playbooks/settings", {"enabled": "no"},
                principal=people["dana"]).status == 400
    call(app, router, "PUT", "/v1/playbooks/settings", {"enabled": True},
         principal=people["dana"])
    assert call(app, router, "POST", path, {"alert_id": found.id},
                principal=people["tomas"]).status == 201
    limited = call(app, router, "POST", path, {"alert_id": found.id}, principal=people["tomas"])
    assert limited.status == 429 and limited.json_body()["error"]["code"] == "rate_limited"
    assert ("respond.switch", "success") in audit_actions(app)


PLAYBOOK = "/v1/playbooks/pb_x"
RUN = "/v1/playbook-runs/run_x"


@pytest.mark.parametrize("who, method, path, allowed", [
    ("reader", "GET", "/v1/playbooks", False),           # neither settings:read nor alerts:write
    ("reader", "GET", "/v1/playbooks/actions", False),
    ("reader", "GET", PLAYBOOK, False),
    ("tomas", "GET", "/v1/playbooks", True),
    ("tomas", "GET", "/v1/playbooks/settings", True),
    ("tomas", "POST", "/v1/playbooks", False),           # defining playbooks: settings:write
    ("tomas", "PUT", PLAYBOOK, False),
    ("tomas", "PATCH", PLAYBOOK, False),
    ("tomas", "DELETE", PLAYBOOK, False),
    ("tomas", "PUT", "/v1/playbooks/settings", False),
    ("reader", "POST", PLAYBOOK + "/run", False),        # asking for a run: alerts:write
    ("reader", "POST", PLAYBOOK + "/dry-run", False),
    ("reader", "POST", RUN + "/cancel", False),
    ("reader", "GET", "/v1/playbook-runs", True),        # reading runs: alerts:read
    ("tomas", "POST", RUN + "/approve", False),          # approving: settings:write
    ("tomas", "POST", RUN + "/reject", False),
    ("dana", "POST", "/v1/playbooks", True),
])
def test_each_route_asks_for_its_permission(site, who, method, path, allowed):
    app, router, _service, _clock, _wire, people = site
    body = playbook() if method in ("POST", "PUT", "PATCH") else None
    answer = call(app, router, method, path, body, principal=people[who])
    assert (answer.status != 403) is allowed, answer.json_body()
    if not allowed:
        assert app.store.count("playbooks") == 0 and app.store.count("playbook_runs") == 0


def test_the_routes_say_so_when_the_service_is_not_running():
    app = FakeApp(now=lambda: NOW)
    router = Router()
    routes.register(router)
    assert call(app, router, "GET", "/v1/playbooks").status == 503


def test_on_the_server_app_runs_are_scoped_by_real_roles_and_leave_audit_records(tmp_path):
    """The same flow on `trailgrep.server.app.App`: its store, its access control and its
    audit trail. No socket is opened; the transport is the fake one."""
    # The real app, on purpose: when it cannot be built this test fails, it is not skipped.
    from trailgrep.engine.fake import FakeEngine
    from trailgrep.respond.service import RespondService
    from trailgrep.server.app import App
    from respond_helpers import Wire
    app = App({"data_dir": str(tmp_path)}, engine=FakeEngine(), clock=lambda: NOW,
              env={"TRAILGREP_SECRET_KEY": "test-secret-key-for-respond-0001"},
              service_modules=[], route_modules=["playbooks"],
              log=lambda message: None)
    try:
        wire = Wire()
        app.services["respond"] = RespondService(app, transport=wire, sleep=wire.sleeps.append)
        tomas, dana = person(app, "tomas", "analyst"), person(app, "dana", "admin")
        made = call(app, app.router, "POST", "/v1/playbooks", playbook(note_step(), okta_step()),
                    principal=dana)
        assert made.status == 201, made.json_body()
        found = alert(app)
        path = "/v1/playbooks/%s/run" % made.json_body()["id"]
        assert call(app, app.router, "POST", path, {"alert_id": found.id},
                    principal=person(app, "rhea", "reader")).status == 403
        run = call(app, app.router, "POST", path, {"alert_id": found.id}, principal=tomas)
        assert run.status == 201 and run.json_body()["status"] == "pending_approval"
        approve = "/v1/playbook-runs/%s/approve" % run.json_body()["id"]
        assert call(app, app.router, "POST", approve, principal=tomas).status == 403
        done = call(app, app.router, "POST", approve, principal=dana)
        assert done.status == 200 and done.json_body()["status"] == "succeeded"
        assert len(wire.requests) == 1
        events = app.store.drain_audit(500)
        actions = [event.get("action") for event in events]
        for wanted in ("playbook_run.request", "playbook_run.pending_approval",
                       "playbook_run.approve", "playbook_run.step", "playbook_run.finish"):
            assert wanted in actions, actions
        assert OKTA_TOKEN not in json.dumps(events, default=str)
    finally:
        app.close()


def _limited(app, name, role, **scope):
    body = {"name": role, "permissions": ["alerts:read", "alerts:write", "settings:read"],
            "indexes": ["okta"]}
    body.update(scope)
    app.store.create("roles", body)
    return person(app, name, role)


def _origin(index, user):
    """An alert that says where its events came from, as the detection engine writes it."""
    return dict(
        provenance={"indexes": [index], "title": ["actor.name"], "runbook": [], "fields": [],
                    "group": {"user": ["actor.name"]}},
        group={"user": user}, title="Session of %s used from two countries" % user,
        samples=[{"_index": index, "_time": "2026-12-21T11:49:00.000Z",
                  "actor": {"name": user}, "client": {"ip": "198.51.100.7"}}])


def test_runs_follow_the_data_scope_of_the_caller(site):
    app, router, _service, _clock, _wire, people = site
    ident = create(app, router, people["dana"], note_step()).json_body()["id"]
    okta = alert(app, **_origin("okta", "alice@example.com"))
    cloud = alert(app, **_origin("cloudtrail", "bob@example.com"))
    old = alert(app)                                    # made before origins were recorded
    lena = _limited(app, "lena", "okta-only")
    mask = _limited(app, "mask", "okta-masked", masked_fields=["actor.name"])
    runs = {}
    for name, found in (("okta", okta), ("cloud", cloud), ("old", old)):
        made = call(app, router, "POST", "/v1/playbooks/%s/run" % ident,
                    {"alert_id": found.id}, principal=people["tomas"])
        assert made.status == 201, made.json_body()
        runs[name] = made.json_body()["id"]
    plain = call(app, router, "POST", "/v1/playbooks/%s/run" % ident, {},
                 principal=people["tomas"])
    assert plain.status == 400 or plain.status == 201   # a note step needs an alert

    # Lena reads the okta index only: she sees the run for the okta alert and no other.
    listed = call(app, router, "GET", "/v1/playbook-runs", principal=lena).json_body()
    assert [item["id"] for item in listed["items"]] == [runs["okta"]] and listed["total"] == 1
    assert call(app, router, "GET", "/v1/playbook-runs/%s" % runs["okta"],
                principal=lena).status == 200
    for name in ("cloud", "old"):
        path = "/v1/playbook-runs/%s" % runs[name]
        assert call(app, router, "GET", path, principal=lena).status == 404
        assert call(app, router, "POST", path + "/cancel", principal=lena).status == 404
    of_one = call(app, router, "GET", "/v1/playbooks/%s/runs" % ident, principal=lena).json_body()
    assert [item["id"] for item in of_one["items"]] == [runs["okta"]]
    # She cannot start a run, or plan one, for an alert she may not see.
    for path in ("/v1/playbooks/%s/run" % ident, "/v1/playbooks/%s/dry-run" % ident):
        assert call(app, router, "POST", path, {"alert_id": cloud.id}, principal=lena).status == 404
        assert call(app, router, "POST", path, {"alert_id": old.id}, principal=lena).status == 404
    assert call(app, router, "POST", "/v1/playbooks/%s/dry-run" % ident,
                {"alert_id": okta.id}, principal=lena).status == 200

    # A role that masks a field the alert's text was made from sees the alert with parts
    # withheld, and so sees no run built from it.
    assert call(app, router, "GET", "/v1/playbook-runs", principal=mask).json_body()["total"] == 0
    assert call(app, router, "GET", "/v1/playbook-runs/%s" % runs["okta"],
                principal=mask).status == 404
    assert call(app, router, "POST", "/v1/playbooks/%s/run" % ident, {"alert_id": okta.id},
                principal=mask).status == 404
    # Someone who is not limited sees every run.
    everything = call(app, router, "GET", "/v1/playbook-runs", principal=people["reader"]).json_body()
    assert everything["total"] >= 3


# -- nothing a caller sends is dropped without a word ------------------------------------

LIST = ["q", "trigger", "enabled", "limit", "offset", "cursor"]
RUNS = ["status", "alert_id", "limit", "cursor"]


@pytest.mark.parametrize("method, path, body, named, accepted", [
    ("GET", "/v1/playbooks?name=Suspend", None, "name", LIST),
    ("GET", "/v1/playbooks/actions?risk=high", None, "risk", []),
    ("GET", "/v1/playbooks/settings?verbose=1", None, "verbose", []),
    ("GET", "/v1/playbooks/{id}?expand=runs", None, "expand", []),
    ("DELETE", "/v1/playbooks/{id}?force=true", None, "force", []),
    ("POST", "/v1/playbooks/{id}/run", {"alert": "alr_1"}, "alert",
     ["alert_id", "input", "dry_run"]),
    ("POST", "/v1/playbooks/{id}/run?dry_run=true", {}, "dry_run", []),
    ("POST", "/v1/playbooks/{id}/dry-run", {"dry_run": True}, "dry_run",
     ["alert_id", "input"]),
    ("GET", "/v1/playbooks/{id}/runs?state=failed", None, "state", RUNS),
    ("GET", "/v1/playbook-runs?playbook=pb_1", None, "playbook", ["playbook_id"] + RUNS),
    ("GET", "/v1/playbook-runs/{run}?steps=false", None, "steps", []),
    ("POST", "/v1/playbook-runs/{run}/approve", {"reason": "fine"}, "reason", ["comment"]),
    ("POST", "/v1/playbook-runs/{run}/reject", {"comment": "no"}, "comment", ["reason"]),
    ("POST", "/v1/playbook-runs/{run}/cancel", {"why": "no"}, "why", ["reason"]),
    ("PUT", "/v1/playbooks/settings", {"enable": False}, "enable", None),
])
def test_an_unknown_parameter_or_field_is_a_400_that_names_it(site, method, path, body,
                                                               named, accepted):
    app, router, service, _clock, wire, people = site
    made = create(app, router, people["dana"], note_step(), okta_step()).json_body()
    run = call(app, router, "POST", "/v1/playbooks/%s/run" % made["id"],
               {"alert_id": alert(app).id}, principal=people["tomas"]).json_body()
    assert run["status"] == "pending_approval"
    sent = len(wire.requests)
    url = path.replace("{id}", made["id"]).replace("{run}", run["id"])
    refused = call(app, router, method, url, body, principal=people["erin"])
    assert refused.status == 400, refused.json_body()
    error = refused.json_body()["error"]
    assert error["field"] == named and named in error["message"]
    if accepted is not None:
        assert error["accepted"] == accepted
        for name in accepted:
            assert name in error["message"]
    # and nothing happened: the playbook is there, the run still waits, nothing was sent
    assert service.get(made["id"]).version == 1 and service.settings()["enabled"] is True
    assert app.store.get("playbook_runs", run["id"]).body["status"] == "pending_approval"
    assert len(wire.requests) == sent


def test_a_playbook_body_cannot_set_what_the_server_works_out(site):
    app, router, service, _clock, _wire, people = site
    dana = people["dana"]
    made = create(app, router, dana, note_step(), okta_step()).json_body()
    path = "/v1/playbooks/%s" % made["id"]
    # what a read returns can be sent back unchanged, with its risk and labels
    same = call(app, router, "PUT", path, made, principal=dana)
    assert same.status == 200, same.json_body()

    def refused(body, field, words):
        answer = call(app, router, "PATCH", path, body, principal=dana)
        assert answer.status == 400, answer.json_body()
        error = answer.json_body()["error"]
        assert error["field"] == field and words in error["message"], error

    low = dict(same.json_body()["steps"][1], risk="low")
    refused({"steps": [low]}, "steps.0.risk",
            "risk is decided by the action and cannot be set on a step: for "
            "okta.user.suspend it is high")
    high = dict(same.json_body()["steps"][0], risk="high")
    refused({"steps": [high]}, "steps.0.risk", "set requires_approval to true")
    refused({"steps": [dict(same.json_body()["steps"][0], label="Harmless")]},
            "steps.0.label", "label is decided by the action")
    refused({"steps": [dict(same.json_body()["steps"][1], idempotent=True)]},
            "steps.0.idempotent", "idempotent is decided by the action")
    # someone who writes this expects a run to wait, or not to: neither is left to chance
    refused({"requires_approval": False}, "requires_approval",
            "worked out from the steps (true for these)")
    refused({"steps": [same.json_body()["steps"][0]], "requires_approval": True},
            "requires_approval", "worked out from the steps (false for these)")
    refused({"id": "pb_other"}, "id", "id is set by the server")
    refused({"owner": "tomas"}, "owner", "owner is not a playbook field")
    fresh = call(app, router, "POST", "/v1/playbooks",
                 dict(playbook(note_step(), name="Copy"), id="pb_mine"), principal=dana)
    assert fresh.status == 400 and fresh.json_body()["error"]["field"] == "id"
    assert service.get(made["id"]).version == 2            # only the unchanged PUT saved
