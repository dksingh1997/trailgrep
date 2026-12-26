"""Runs: order, approval, dry run, masking, retries, the rate limit and the off switch."""

import json

import pytest

from trailgrep.api.http import ApiError
from trailgrep.auth import Principal
from trailgrep.sinks.errors import TransportError
from trailgrep.sinks.model import Response as Sent
from trailgrep.store import NotFoundError
from trailgrep.store.records import timestamp

from respond_helpers import (ACCESS_TOKEN, ENTRA_SECRET, HOOK_TOKEN, OKTA_TOKEN, alert,
                             audit_actions, caller, close_step, make, note_step, okta_step,
                             person, playbook, sessions_step)

ENTRA_STEP = {"id": "entra", "action": "entra.user.disable", "params": {
    "tenant_id": "11111111-2222-3333-4444-555555555555", "client_id": "app-0001",
    "client_secret": ENTRA_SECRET, "user": "{{ alert.group.user }}"}}


def setup(*steps, **changes):
    """An app with one playbook, an analyst who asks, and two administrators."""
    app, service, clock, wire = make()
    people = {"tomas": person(app, "tomas", "analyst"), "dana": person(app, "dana", "admin"),
              "erin": person(app, "erin", "admin")}
    record = service.create(playbook(*steps, **changes), actor=people["dana"])
    found = alert(app)
    return app, service, clock, wire, people, record, found


def ask(app, service, who, record, found=None, **options):
    return service.run(caller(app, who), record.id, found.id if found is not None else None,
                       **options)


def states(run):
    return [(step["step"], step["status"]) for step in run["steps"]]


def refused(code, status, call, *args, **kwargs):
    with pytest.raises(ApiError) as caught:
        call(*args, **kwargs)
    assert (caught.value.status, caught.value.code) == (status, code), caught.value.to_dict()
    return caught.value


# ------------------------------------------------------------- order and records

def test_low_risk_steps_run_at_once_in_order_with_a_record_per_step():
    app, service, _clock, wire, people, record, found = setup(note_step(), close_step())
    run = ask(app, service, people["tomas"], record, found)
    assert run["status"] == "succeeded" and run["finished"] is True
    assert states(run) == [("note", "succeeded"), ("close", "succeeded")]
    assert run["requested_by"] == "tomas" and run["trigger"] == "manual"
    assert run["playbook_version"] == record.version and run["alert_id"] == found.id
    keys = [step["idempotency_key"] for step in run["steps"]]
    assert len(set(keys)) == 2 and all(len(key) == 32 for key in keys)
    assert all(step["attempts"] == 1 and step["finished_at"] for step in run["steps"])
    assert wire.requests == []
    stored = app.store.get("playbook_runs", run["id"]).body
    assert [step["status"] for step in stored["results"]] == ["succeeded", "succeeded"]
    body = app.store.get("alerts", found.id).body
    assert body["status"] == "closed" and body["notes"][0]["author"] == "tomas"


def test_every_change_of_state_is_audited():
    app, service, _clock, _wire, people, record, found = setup(note_step(), okta_step())
    run = ask(app, service, people["tomas"], record, found)
    service.approve(caller(app, people["dana"]), run["id"])
    assert audit_actions(app) == [
        ("playbook_run.request", "success"),
        ("playbook_run.step", "success"), ("playbook_run.step", "success"),
        ("playbook_run.pending_approval", "success"),
        ("playbook_run.approve", "success"),
        ("playbook_run.step", "success"), ("playbook_run.step", "success"),
        ("playbook_run.finish", "success")]
    steps = [event["detail"]["step_status"] for event in app.audit_log
             if event["action"] == "playbook_run.step"]
    assert steps == ["running", "succeeded", "running", "succeeded"]
    assert [event["actor"]["name"] for event in app.audit_log][-4:] == ["dana"] * 4
    assert all(event["target"]["id"] == run["id"] for event in app.audit_log)


def test_a_failing_step_stops_the_run_and_the_rest_is_skipped():
    app, service, _clock, wire, people, record, found = setup(
        note_step(), okta_step(), sessions_step(), close_step())
    wire.on("lifecycle/suspend", Sent(400, {}, b'{"errorCode":"E0000001"}'))
    run = ask(app, service, people["tomas"], record, found)
    run = service.approve(caller(app, people["dana"]), run["id"])
    assert run["status"] == "failed"
    assert states(run) == [("note", "succeeded"), ("suspend", "failed"),
                           ("sessions", "skipped"), ("close", "skipped")]
    assert "Step suspend (okta.user.suspend) failed: Okta answered 400" in run["error"]
    assert len(wire.requests) == 1                      # the sessions call was never made
    assert app.store.get("alerts", found.id).body["status"] == "open"
    assert audit_actions(app)[-2:] == [("playbook_run.step", "failure"),
                                       ("playbook_run.finish", "failure")]


def test_a_step_that_cannot_be_built_refuses_the_run_before_anything_happens():
    fixed = note_step(params={"note": "Containment requested"})
    app, service, _clock, wire, people, record, _found = setup(fixed, okta_step())
    lacking = alert(app, group={})
    error = refused("step_not_ready", 400, ask, app, service, people["tomas"], record, lacking)
    assert "Step 2 (okta.user.suspend)" in error.message
    assert "alert.group.user has no value: alert.group is empty" in error.message
    assert app.store.count("playbook_runs") == 0 and wire.requests == []
    assert app.store.get("alerts", lacking.id).body["notes"] == []   # step 1 did not run
    refused("step_not_ready", 400, ask, app, service, people["tomas"], record)  # no alert
    with pytest.raises(NotFoundError):
        service.run(caller(app, people["tomas"]), "pb_missing")
    refused("not_found", 404, service.run, caller(app, people["tomas"]), record.id, "alr_nope")


def test_run_input_is_checked_and_reaches_the_templates():
    app, service, _clock, wire, people, record, _found = setup(
        okta_step(user="{{ input.user }}"))
    for wrong in ("text", {"user": {"nested": 1}}, {"user": True}, {"k%d" % n: n for n in range(21)}):
        refused("invalid_request", 400, ask, app, service, people["tomas"], record, inputs=wrong)
    run = ask(app, service, people["tomas"], record, inputs={"user": "00u1abcd"})
    assert run["input"] == {"user": "00u1abcd"} and run["alert_id"] is None
    assert run["steps"][0]["requests"][0]["url"].endswith("/users/00u1abcd/lifecycle/suspend")
    assert wire.requests == []


# --------------------------------------------------------------------- approval

def test_a_high_risk_step_waits_and_nothing_is_sent_before_approval():
    app, service, _clock, wire, people, record, found = setup(note_step(), okta_step(),
                                                              close_step())
    run = ask(app, service, people["tomas"], record, found)
    assert run["status"] == "pending_approval" and run["requires_approval"] is True
    assert states(run) == [("note", "succeeded"), ("suspend", "awaiting_approval"),
                           ("close", "pending")]
    waiting = run["steps"][1]
    assert waiting["risk"] == "high" and waiting["attempts"] == 0
    assert waiting["summary"] == "Suspend the Okta user alice@example.com in example.okta.com"
    assert waiting["requests"][0]["sent"] is False     # what the approver is shown
    assert waiting["requests"][0]["url"].endswith("/users/alice%40example.com/lifecycle/suspend")
    assert wire.requests == []
    run = service.approve(caller(app, people["dana"]), run["id"], "Confirmed with the user")
    assert run["status"] == "succeeded" and run["approved_by"] == "dana"
    assert run["approval_comment"] == "Confirmed with the user"
    assert wire.urls() == ["POST https://example.okta.com/api/v1/users/alice%40example.com"
                           "/lifecycle/suspend"]
    assert run["steps"][1]["requests"][0]["sent"] is True


def test_the_one_who_asked_cannot_approve_even_with_the_permission():
    app, service, _clock, wire, people, record, found = setup(okta_step())
    run = ask(app, service, people["dana"], record, found)          # dana is an administrator
    error = refused("forbidden", 403, service.approve, caller(app, people["dana"]), run["id"])
    assert "someone else must approve" in error.message
    assert error.to_dict()["error"]["reason"] == "requester"
    assert wire.requests == []
    assert audit_actions(app)[-1] == ("playbook_run.approve", "denied")
    assert app.store.get("playbook_runs", run["id"]).body["status"] == "pending_approval"
    assert service.approve(caller(app, people["erin"]), run["id"])["status"] == "succeeded"


def test_an_api_key_counts_as_its_owner():
    app, service, _clock, wire, people, record, found = setup(okta_step())
    run = ask(app, service, people["dana"], record, found)
    _secret, key = app.auth.keys.create(people["dana"].user_id, "automation")
    as_key = Principal("api_key", user_id=people["dana"].user_id, username="dana",
                       key_id=key.id)
    error = refused("forbidden", 403, service.approve, caller(app, as_key), run["id"])
    assert error.to_dict()["error"]["reason"] == "requester" and wire.requests == []


def test_a_key_made_in_another_persons_name_counts_as_its_creator_too():
    """An administrator can create a key owned by someone else. Approving through it
    would be one person approving their own request."""
    app, service, _clock, wire, people, record, found = setup(okta_step())
    run = ask(app, service, people["dana"], record, found)
    _secret, key = app.auth.keys.create(people["erin"].user_id, "made by dana",
                                        actor=people["dana"])
    as_key = Principal("api_key", user_id=people["erin"].user_id, username="erin",
                       key_id=key.id)
    error = refused("forbidden", 403, service.approve, caller(app, as_key), run["id"])
    assert error.to_dict()["error"]["reason"] == "requester_key" and wire.requests == []
    assert audit_actions(app)[-1] == ("playbook_run.approve", "denied")
    # Erin herself, signed in, is a second person.
    assert service.approve(caller(app, people["erin"]), run["id"])["status"] == "succeeded"


def test_asking_through_a_key_made_in_another_persons_name_does_not_free_the_creator():
    app, service, _clock, wire, people, record, found = setup(okta_step())
    _secret, key = app.auth.keys.create(people["erin"].user_id, "made by dana",
                                        actor=people["dana"])
    as_key = Principal("api_key", user_id=people["erin"].user_id, username="erin",
                       key_id=key.id)
    run = ask(app, service, as_key, record, found)
    assert people["dana"].user_id in app.store.get(
        "playbook_runs", run["id"]).body["requester"]["behind"]
    error = refused("forbidden", 403, service.approve, caller(app, people["dana"]), run["id"])
    assert error.to_dict()["error"]["reason"] == "requester_key" and wire.requests == []
    # Deleting the key afterwards changes nothing: the run remembers who was behind it.
    app.store.delete("api_keys", key.id)
    error = refused("forbidden", 403, service.approve, caller(app, people["dana"]), run["id"])
    assert error.to_dict()["error"]["reason"] == "requester_key"


def test_a_key_someone_made_for_themselves_lets_another_person_approve():
    app, service, _clock, wire, people, record, found = setup(okta_step())
    run = ask(app, service, people["dana"], record, found)
    _secret, key = app.auth.keys.create(people["erin"].user_id, "erin's own",
                                        actor=people["erin"])
    as_key = Principal("api_key", user_id=people["erin"].user_id, username="erin",
                       key_id=key.id)
    assert service.approve(caller(app, as_key), run["id"])["status"] == "succeeded"


def test_the_system_and_people_without_the_permission_cannot_approve():
    app, service, _clock, wire, people, record, found = setup(okta_step())
    run = ask(app, service, people["tomas"], record, found)
    error = refused("forbidden", 403, service.approve, caller(app), run["id"])
    assert error.to_dict()["error"]["reason"] == "not_a_person"
    refused("forbidden", 403, service.approve, Principal.system(), run["id"])
    other = person(app, "omar", "analyst")
    error = refused("forbidden", 403, service.approve, caller(app, other), run["id"])
    assert error.to_dict()["error"]["reason"] == "no_permission"
    assert wire.requests == []
    assert [outcome for action, outcome in audit_actions(app)
            if action == "playbook_run.approve"] == ["denied"] * 3


def test_a_run_is_approved_once():
    app, service, _clock, wire, people, record, found = setup(okta_step())
    run = ask(app, service, people["tomas"], record, found)
    service.approve(caller(app, people["dana"]), run["id"])
    refused("not_pending_approval", 409, service.approve, caller(app, people["erin"]), run["id"])
    refused("not_pending_approval", 409, service.reject, caller(app, people["erin"]), run["id"])
    assert len(wire.requests) == 1


def test_reject_and_cancel_skip_what_is_left():
    app, service, _clock, wire, people, record, found = setup(note_step(), okta_step(),
                                                              close_step())
    run = ask(app, service, people["tomas"], record, found)
    done = service.reject(caller(app, people["dana"]), run["id"], "Not our user")
    assert done["status"] == "rejected" and done["rejected_by"] == "dana"
    assert done["reason"] == "Not our user"
    assert states(done) == [("note", "succeeded"), ("suspend", "skipped"), ("close", "skipped")]
    refused("not_pending_approval", 409, service.approve, caller(app, people["erin"]), run["id"])
    second = ask(app, service, people["tomas"], record, found)
    done = service.cancel(caller(app, people["tomas"]), second["id"])
    assert done["status"] == "cancelled" and done["cancelled_by"] == "tomas"
    refused("run_finished", 409, service.cancel, caller(app, people["tomas"]), second["id"])
    assert wire.requests == []
    assert ("playbook_run.reject", "success") in audit_actions(app)
    assert ("playbook_run.cancel", "success") in audit_actions(app)


def test_an_approval_is_for_the_playbook_as_it_was_shown():
    app, service, _clock, wire, people, record, found = setup(okta_step())
    run = ask(app, service, people["tomas"], record, found)
    # Changed behind the service's back: the approval is refused and the run is cancelled.
    app.store.mutate("playbooks", record.id, lambda body: body.update({"description": "new"}))
    error = refused("playbook_changed", 409, service.approve, caller(app, people["dana"]),
                    run["id"])
    assert "changed after this run was requested" in error.message
    assert service.run_view(service.run_record(run["id"]))["status"] == "cancelled"
    assert wire.requests == []


def test_saving_or_deleting_a_playbook_cancels_its_waiting_runs():
    app, service, _clock, wire, people, record, found = setup(okta_step())
    first = ask(app, service, people["tomas"], record, found)
    service.update(record.id, {"description": "Now documented"}, actor=people["dana"],
                   partial=True)
    assert service.run_record(first["id"]).body["status"] == "cancelled"
    second = ask(app, service, people["tomas"], record, found)
    service.delete(record.id, actor=people["dana"])
    assert service.run_record(second["id"]).body["status"] == "cancelled"
    assert app.store.find("playbooks", record.id) is None and wire.requests == []


# ---------------------------------------------------------- retries and timeouts

def test_a_non_idempotent_action_is_never_retried():
    app, service, _clock, wire, people, record, found = setup(okta_step(), close_step())
    wire.on("lifecycle/suspend", TransportError("timed out"))
    run = ask(app, service, people["tomas"], record, found)
    run = service.approve(caller(app, people["dana"]), run["id"])
    step = run["steps"][0]
    assert run["status"] == "failed" and step["attempts"] == 1
    assert len(wire.requests) == 1 and wire.sleeps == []
    assert "not tried again because this action is not idempotent" in step["error"]
    assert step["requests"][0]["sent"] is True and "status" not in step["requests"][0]


def test_an_idempotent_action_is_retried_on_a_passing_failure_at_most_three_times():
    app, service, _clock, wire, people, record, found = setup(sessions_step(), close_step())
    wire.on("/sessions", [Sent(503, {}, b"busy"), TransportError("timed out"),
                          Sent(204, {}, b"")])
    run = ask(app, service, people["tomas"], record, found)
    run = service.approve(caller(app, people["dana"]), run["id"])
    assert run["status"] == "succeeded" and run["steps"][0]["attempts"] == 3
    assert len(wire.requests) == 3 and wire.sleeps == [1.0, 3.0]

    wire.requests[:] = []
    wire.on("/sessions", Sent(503, {}, b"busy"))
    again = ask(app, service, people["tomas"], record, alert(app))
    again = service.approve(caller(app, people["dana"]), again["id"])
    assert again["status"] == "failed" and again["steps"][0]["attempts"] == 3
    assert len(wire.requests) == 3


def test_an_idempotent_action_is_not_retried_on_a_final_answer():
    app, service, _clock, wire, people, record, found = setup(sessions_step())
    wire.on("/sessions", Sent(403, {}, b"forbidden"))
    run = ask(app, service, people["tomas"], record, found)
    run = service.approve(caller(app, people["dana"]), run["id"])
    assert run["status"] == "failed" and len(wire.requests) == 1


def test_a_webhook_is_retried_only_when_it_is_declared_idempotent_and_keeps_its_key():
    hook = {"id": "hook", "action": "webhook", "params": {
        "url": "https://soar.example.com/hooks/contain", "bearer_token": HOOK_TOKEN,
        "json": {"run": "{{ run.id }}"}, "idempotent": True}}
    app, service, _clock, wire, people, record, found = setup(hook)
    wire.on("soar.example.com", [Sent(502, {}, b""), Sent(200, {}, b"ok")])
    run = ask(app, service, people["tomas"], record, found)
    planned = run["steps"][0]
    assert json.loads(planned["requests"][0]["body"]) == {"run": run["id"]}
    run = service.approve(caller(app, people["dana"]), run["id"])
    assert run["status"] == "succeeded" and run["steps"][0]["attempts"] == 2
    keys = {request.headers["Idempotency-Key"] for request in wire.requests}
    assert keys == {planned["idempotency_key"]} and len(wire.requests) == 2
    assert json.loads(wire.requests[0].body) == {"run": run["id"]}


def test_the_step_timeout_is_the_timeout_of_every_request_it_sends():
    step = dict(ENTRA_STEP, timeout_seconds=7)
    app, service, _clock, wire, people, record, found = setup(step)
    run = ask(app, service, people["tomas"], record, found)
    service.approve(caller(app, people["dana"]), run["id"])
    assert [request.timeout for request in wire.requests] == [7.0, 7.0]


# ------------------------------------------------------------ dry run and masks

def test_a_dry_run_shows_what_would_be_sent_and_changes_nothing():
    app, service, _clock, wire, people, record, found = setup(note_step(), okta_step(),
                                                              ENTRA_STEP, close_step())
    plan = service.dry_run(caller(app, people["tomas"]), record.id, found.id)
    assert plan["dry_run"] is True and plan["ok"] is True and plan["requires_approval"] is True
    assert [step["status"] for step in plan["steps"]] == ["ready"] * 4
    suspend, entra = plan["steps"][1], plan["steps"][2]
    assert suspend["requests"] == [{
        "method": "POST",
        "url": "https://example.okta.com/api/v1/users/alice%40example.com/lifecycle/suspend",
        "headers": {"Authorization": "[redacted]", "Accept": "application/json",
                    "Content-Type": "application/json", "User-Agent": "trailgrep-respond/1"},
        "body": "", "body_bytes": 0, "sent": False}]
    assert [request["method"] for request in entra["requests"]] == ["POST", "PATCH"]
    assert "client_secret=[redacted]" in entra["requests"][0]["body"]
    assert entra["requests"][1]["body"] == '{"accountEnabled":false}'
    assert plan["steps"][0]["detail"] == {"note": "Containment requested for alice@example.com"}
    assert wire.requests == [] and app.store.count("playbook_runs") == 0
    body = app.store.get("alerts", found.id).body
    assert body["status"] == "open" and body["notes"] == []
    assert audit_actions(app) == [("playbook.dry_run", "success")]
    for secret in (OKTA_TOKEN, ENTRA_SECRET):
        assert secret not in json.dumps(plan)


def test_a_dry_run_reports_a_step_that_cannot_be_built():
    fixed = note_step(params={"note": "Containment requested"})
    app, service, _clock, wire, people, record, _found = setup(fixed, okta_step())
    plan = service.dry_run(caller(app, people["tomas"]), record.id, alert(app, group={}).id)
    assert plan["ok"] is False
    assert [step["status"] for step in plan["steps"]] == ["ready", "error"]
    assert "alert.group.user has no value" in plan["steps"][1]["error"]
    assert wire.requests == []


def test_a_placeholder_that_names_nothing_is_an_error_and_never_empty_text():
    """The finding this fixes: `{{ alert.group_value }}` printed "" into a case title."""
    steps = [note_step(params={"note": "Seen {{ alert.nonexistent_field }}"}),
             {"id": "case", "action": "create_case",
              "params": {"title": "Backdoor user: {{ alert.group.account }}"}},
             note_step(id="who", params={
                 "note": "Owner {{ alert.assignee | default(\"nobody\") }}"
                         " for {{ alert.group_value }} ({{ alert.group_field }}),"
                         " rule {{ alert.rule_name }}"})]
    app, service, _clock, wire, people, record, found = setup(*steps)
    from trailgrep.cases.service import create as create_cases
    app.services["cases"] = create_cases(app)
    plan = service.dry_run(caller(app, people["tomas"]), record.id, found.id)
    assert plan["ok"] is False
    assert [step["status"] for step in plan["steps"]] == ["error", "error", "ready"]
    first, second, third = plan["steps"]
    assert "alert.nonexistent_field is not a field of the alert; available: " in first["error"]
    assert "group_value" in first["error"] and "rule_name" in first["error"]
    assert "alert.group.account is not set: alert.group has no account; available: user" \
        in second["error"]
    assert third["detail"]["note"] == ("Owner nobody for alice@example.com (user), rule Okta "
                                       "session used from two countries")
    # A manual run refuses to start; nothing was changed and no run was recorded.
    error = refused("step_not_ready", 400, ask, app, service, people["tomas"], record, found)
    assert "Step 1 (add_alert_note)" in error.message
    assert app.store.count("playbook_runs") == 0 and app.store.count("cases") == 0
    assert app.store.get("alerts", found.id).body["notes"] == []


def test_an_alert_started_run_with_an_unknown_placeholder_fails_before_sending():
    hook = {"id": "hook", "action": "webhook",
            "params": {"url": "https://soar.example.com/run?user={{ alert.group.account }}"}}
    app, service, clock, wire, people, record, _found = setup(
        note_step(), hook, trigger="alert", match={"severity": ["high"]})
    clock.now += 60
    found = alert(app, time="2026-12-21T12:00:30.000000Z")
    assert service.tick(clock.now)["started"] == 1
    run = service.run_view(app.store.list_all("playbook_runs")[0])
    assert run["status"] == "failed" and run["trigger"] == "alert"
    assert states(run) == [("note", "skipped"), ("hook", "failed")]
    assert "alert.group.account is not set" in run["error"]
    assert wire.requests == [] and app.store.get("alerts", found.id).body["notes"] == []


def test_secrets_never_reach_a_run_record_the_audit_trail_the_log_or_an_answer():
    app, service, _clock, wire, people, record, found = setup(note_step(), okta_step(),
                                                              ENTRA_STEP)
    echo = ("token %s and client_secret=%s rejected, bearer %s"
            % (OKTA_TOKEN, ENTRA_SECRET, ACCESS_TOKEN)).encode("ascii")
    wire.on("graph.microsoft.com", Sent(500, {}, echo))
    run = ask(app, service, people["tomas"], record, found)
    done = service.approve(caller(app, people["dana"]), run["id"])
    # Okta once, then the idempotent Entra step three times, a token and a PATCH each.
    assert done["status"] == "failed" and len(wire.requests) == 7
    everything = json.dumps([
        run, done, service.runs(), service.view(service.get(record.id)),
        app.store.get("playbook_runs", run["id"]).body, app.audit_log, app.logs,
        [event.body for event in app.store.list_all("playbook_runs")]], default=str)
    for secret in (OKTA_TOKEN, ENTRA_SECRET, ACCESS_TOKEN):
        assert secret not in everything
    assert "Microsoft Graph answered 500" in done["steps"][2]["error"]


# ------------------------------------------------- rate limit and the off switch

def test_the_rate_limit_is_per_playbook_and_per_hour():
    app, service, clock, _wire, people, record, found = setup(note_step(), max_runs_per_hour=2)
    other = service.create(playbook(note_step(), name="Another"), actor=people["dana"])
    ask(app, service, people["tomas"], record, found)
    ask(app, service, people["tomas"], record, found)
    error = refused("rate_limited", 429, ask, app, service, people["tomas"], record, found)
    assert error.to_dict()["error"]["limit"] == 2
    assert audit_actions(app)[-1] == ("playbook_run.request", "denied")
    assert ask(app, service, people["tomas"], other, found)["status"] == "succeeded"
    assert app.store.count("playbook_runs", {"playbook_id": record.id}) == 2
    clock.now += 3601
    assert ask(app, service, people["tomas"], record, found)["status"] == "succeeded"


def test_the_off_switch_refuses_runs_and_approvals_but_not_dry_runs():
    app, service, _clock, wire, people, record, found = setup(okta_step())
    waiting = ask(app, service, people["tomas"], record, found)
    off = service.set_enabled(caller(app, people["dana"]), False, "Vendor incident")
    assert off["enabled"] is False and off["reason"] == "Vendor incident"
    assert off["changed_by"] == "dana" and off["waiting_for_approval"] == 1
    refused("respond_disabled", 409, ask, app, service, people["tomas"], record, found)
    refused("respond_disabled", 409, service.approve, caller(app, people["dana"]), waiting["id"])
    assert service.dry_run(caller(app, people["tomas"]), record.id, found.id)[
        "respond_enabled"] is False
    assert wire.requests == []
    assert service.tick() == {"recovered": 0, "started": 0, "held": 0, "expired": 0}
    assert ("respond.switch", "success") in audit_actions(app)
    assert [outcome for action, outcome in audit_actions(app)
            if action in ("playbook_run.request", "playbook_run.approve")][-2:] == ["denied"] * 2
    service.set_enabled(caller(app, people["dana"]), True)
    assert service.approve(caller(app, people["dana"]), waiting["id"])["status"] == "succeeded"
    refused("invalid_request", 400, service.set_enabled, caller(app, people["dana"]), "off")


def test_switching_off_stops_a_run_before_its_next_step():
    app, service, _clock, wire, people, record, found = setup(okta_step(), sessions_step())
    wire.hook = lambda request: service.set_enabled(Principal.system(), False, "stop")
    run = ask(app, service, people["tomas"], record, found)
    run = service.approve(caller(app, people["dana"]), run["id"])
    assert run["status"] == "cancelled" and "switched off" in run["error"]
    assert states(run) == [("suspend", "succeeded"), ("sessions", "skipped")]
    assert len(wire.requests) == 1


def test_a_disabled_playbook_does_not_run():
    app, service, _clock, _wire, people, record, found = setup(note_step(), enabled=False)
    refused("playbook_disabled", 409, ask, app, service, people["tomas"], record, found)


# ------------------------------------------------------------------- the timer

def triggered(*steps, **match):
    return setup(*steps, trigger="alert", match=match or {"severity": ["high", "critical"],
                                                          "tags": ["account-*"]})


def test_a_matching_alert_starts_the_playbook_once_as_the_system():
    app, service, clock, wire, people, record, earlier = triggered(note_step(), okta_step())
    # The alert that was already open when the playbook was saved is not acted on.
    assert service.tick() == {"recovered": 0, "started": 0, "held": 0, "expired": 0}
    clock.now += 60
    found = alert(app, time=timestamp(clock.now - 10))
    assert service.tick() == {"recovered": 0, "started": 1, "held": 0, "expired": 0}
    assert service.tick() == {"recovered": 0, "started": 0, "held": 0, "expired": 0}
    runs = service.runs(playbook_id=record.id)
    assert runs["total"] == 1
    run = runs["items"][0]
    assert run["trigger"] == "alert" and run["requested_by"] == "system"
    assert run["alert_id"] == found.id and run["status"] == "pending_approval"
    assert wire.requests == []
    # Nobody asked for it, so any holder of the permission may approve.
    assert service.approve(caller(app, people["dana"]), run["id"])["status"] == "succeeded"
    assert app.store.get("alerts", found.id).body["notes"][0]["author"] == "system"


def test_alerts_that_do_not_match_are_too_old_or_predate_the_playbook_are_left_alone():
    app, service, clock, _wire, _people, record, _found = triggered(note_step())
    clock.now += 60
    fresh = timestamp(clock.now - 10)
    alert(app, severity="low", time=fresh)                       # wrong severity
    alert(app, tags=["malware"], time=fresh)                     # wrong tag
    alert(app, status="closed", time=fresh)                      # not open
    alert(app, time=timestamp(clock.now + 300))                  # a clock that runs ahead
    assert service.tick() == {"recovered": 0, "started": 0, "held": 0, "expired": 0}
    clock.now += 2 * 3600
    assert service.tick()["started"] == 0                        # by now more than an hour old
    stale = alert(app, time=timestamp(clock.now - 30))
    service.update(record.id, {"description": "saved again"}, partial=True)
    assert service.tick()["started"] == 0                        # raised before that save
    clock.now += 60
    matching = alert(app, time=timestamp(clock.now - 10))
    assert service.tick()["started"] == 1
    runs = service.runs(playbook_id=record.id)["items"]
    assert [run["alert_id"] for run in runs] == [matching.id] and stale.id != matching.id


def test_an_alert_the_playbook_cannot_act_on_leaves_one_failed_run():
    app, service, _clock, wire, _people, record, _found = triggered(okta_step())
    alert(app, group={"host": "db-1"}, time="2026-12-21T12:00:00.000000Z")
    assert service.tick()["started"] == 1 and service.tick()["started"] == 0
    run = service.runs(playbook_id=record.id)["items"][0]
    assert run["status"] == "failed" and "cannot be built for this alert" in run["error"]
    assert run["steps"][0]["status"] == "failed" and wire.requests == []


def test_alert_runs_beyond_the_rate_limit_wait_for_the_next_hour():
    app, service, clock, _wire, _people, record, _found = triggered(note_step(),
                                                                   **{"severity": ["high"]})
    service.update(record.id, {"max_runs_per_hour": 1}, partial=True)
    alert(app, time="2026-12-21T12:00:00.000000Z")
    alert(app, time="2026-12-21T12:00:00.000000Z")
    assert service.tick() == {"recovered": 0, "started": 1, "held": 1, "expired": 0}
    assert service.tick() == {"recovered": 0, "started": 0, "held": 1, "expired": 0}
    assert len([line for line in app.logs if "was not started" in line]) == 1
    clock.now += 3000
    alert(app, time="2026-12-21T12:49:00.000000Z")
    clock.now += 700
    assert service.tick()["started"] == 1


# ---------------------------------------------------------- after a server stop

def interrupted(*steps):
    """A run whose first step was being sent when the server stopped."""
    app, service, clock, wire, people, record, found = setup(*steps)
    run = ask(app, service, people["tomas"], record, found)

    def crash(body):
        body.update({"status": "running", "approved_by": "dana"})
        body["results"][0].update({"status": "running", "attempts": 1})

    app.store.mutate("playbook_runs", run["id"], crash)
    return app, service, clock, wire, run


def test_an_interrupted_step_is_not_repeated_unless_it_is_idempotent():
    app, service, clock, wire, run = interrupted(okta_step(), close_step())
    assert service.tick()["recovered"] == 0          # too recent: it may still be running
    clock.now += 600
    assert service.tick()["recovered"] == 1
    done = service.run_view(service.run_record(run["id"]))
    assert done["status"] == "failed" and wire.requests == []
    assert states(done) == [("suspend", "failed"), ("close", "skipped")]
    assert "not repeated because the action is not idempotent" in done["steps"][0]["error"]
    assert ("playbook_run.recover", "success") in audit_actions(app)
    assert service.tick()["recovered"] == 0


def test_an_interrupted_idempotent_step_is_run_again():
    app, service, clock, wire, run = interrupted(sessions_step(), close_step())
    clock.now += 600
    assert service.tick()["recovered"] == 1
    done = service.run_view(service.run_record(run["id"]))
    assert done["status"] == "succeeded" and len(wire.requests) == 1
    assert states(done) == [("sessions", "succeeded"), ("close", "succeeded")]


def test_runs_are_listed_newest_first_without_their_requests():
    app, service, clock, _wire, people, record, found = setup(note_step(), okta_step())
    first = ask(app, service, people["tomas"], record, found)
    clock.now += 5
    second = ask(app, service, people["tomas"], record, found)
    listed = service.runs(playbook_id=record.id, limit=1)
    assert listed["total"] == 2 and listed["items"][0]["id"] == second["id"]
    assert "requests" not in listed["items"][0]["steps"][0] and listed["next"]
    following = service.runs(playbook_id=record.id, limit=1, cursor=listed["next"])
    assert following["items"][0]["id"] == first["id"]
    assert service.runs(status="pending_approval")["total"] == 2
    assert service.runs(alert_id="alr_other")["total"] == 0
    assert service.view(service.get(record.id))["runs_30d"] == 2
