"""What a step gives back to the steps after it (`steps.<id>.<name>`), and the two
playbooks that ship as starting points. Every request goes to the recording transport."""

import copy
import json

import pytest

from trailgrep.api.router import Router
from trailgrep.api.routes import playbooks as routes
from trailgrep.api.testing import call
from trailgrep.respond import get_action, model
from trailgrep.respond.templates import get_template, templates
from trailgrep.sinks.model import Response as Sent
from trailgrep.store import ValidationError

from respond_helpers import (ACCESS_TOKEN, alert, audit_actions, caller, make, note_step, person,
                             playbook)

JIRA_TOKEN = "jira-token-SECRET-0031"
FALCON_SECRET = "falcon-client-SECRET-0032"
WAF_SECRET = "aws-waf-secret-SECRET-0033"
TICKET = {"id": "ticket", "action": "jira.create_issue", "params": {
    "base_url": "https://example.atlassian.net", "project": "SEC", "email": "soc@example.com",
    "api_token": JIRA_TOKEN, "summary": "Contain {{ alert.group.user }}"}}
LINK = {"id": "link", "action": "add_alert_note", "params": {
    "note": "Ticket {{ steps.ticket.key }}: {{ steps.ticket.url }}"}}
CREATED = Sent(201, {}, b'{"id": "10024", "key": "SEC-24"}')
DEVICE = "0123456789abcdef0123456789abcdef"


def setup(*steps, **changes):
    app, service, clock, wire = make()
    people = {"tomas": person(app, "tomas", "analyst"), "dana": person(app, "dana", "admin")}
    record = service.create(playbook(*steps, **changes), actor=people["dana"])
    return app, service, wire, people, record


def notes(app, found):
    return [note["text"] for note in app.store.get("alerts", found.id).body["notes"]]


# ------------------------------------------------------------------ steps.<id>

def test_a_later_step_reads_the_ticket_an_earlier_step_opened():
    app, service, wire, people, record = setup(TICKET, LINK)
    wire.on("atlassian.net", CREATED)
    found = alert(app)
    run = service.run(caller(app, people["tomas"]), record.id, found.id)
    assert run["status"] == "succeeded" and len(wire.requests) == 1
    assert notes(app, found) == ["Ticket SEC-24: https://example.atlassian.net/browse/SEC-24"]
    # the run keeps the key and the address, for the case timeline and for people
    kept = run["steps"][0]["detail"]
    assert (kept["key"], kept["url"]) == ("SEC-24",
                                          "https://example.atlassian.net/browse/SEC-24")
    assert JIRA_TOKEN not in json.dumps(run)


def test_a_dry_run_shows_a_stand_in_for_what_is_not_known_yet():
    app, service, wire, people, record = setup(TICKET, LINK)
    found = alert(app)
    plan = service.dry_run(caller(app, people["tomas"]), record.id, found.id)
    assert wire.requests == [] and notes(app, found) == []
    assert [step["error"] for step in plan["steps"]] == [None, None]
    assert "Ticket (key of step ticket, known once it has run): (url of step ticket, known " \
        "once it has run)" in json.dumps(plan["steps"][1])


def test_a_step_cannot_read_a_step_that_is_not_before_it_or_a_name_it_does_not_give():
    late = dict(LINK, id="first")
    cases = [
        ([late, TICKET], "steps.0.params.note reads steps.ticket, and no step before this one "
                         "has the id ticket; earlier steps: none"),
        ([note_step(), dict(LINK, params={"note": "{{ steps.tickets.key }}"})],
         "no step before this one has the id tickets; earlier steps: note"),
        ([TICKET, dict(LINK, params={"note": "{{ steps.ticket.number }}"})],
         "reads steps.ticket.number, which that step does not give back; it gives: key, url, "
         "id"),
        ([TICKET, dict(LINK, params={"note": "{{ steps.ticket }}"})],
         "which that step does not give back"),
        ([note_step(), dict(LINK, params={"note": "{{ steps.note.text }}"})],
         "it gives: nothing"),
        ([TICKET, {"id": "hook", "action": "webhook", "params": {
            "url": "https://soar.example.com/hooks/x",
            "json": {"ticket": {"key": "{{ steps.ticket.kee }}"}}}}],
         "steps.1.params.json.ticket.key reads steps.ticket.kee"),
    ]
    for steps, words in cases:
        with pytest.raises(ValidationError) as caught:
            model.clean(playbook(*steps))
        assert words in str(caught.value), steps
    # text that only looks like one, outside a placeholder, is left alone
    model.clean(playbook(note_step(params={"note": "See steps.ticket.key in the docs"})))


def test_a_step_whose_earlier_step_gave_no_value_stops_and_says_why():
    # GitHub answers 201 without an address: `url` is known to the playbook, empty in this run
    issue = {"id": "ticket", "action": "github.create_issue", "params": {
        "owner": "example", "repo": "security-ops", "token": JIRA_TOKEN, "title": "Contain"}}
    link = dict(LINK, params={"note": "Issue {{ steps.ticket.url }}"})
    app, service, wire, people, record = setup(issue, link)
    wire.on("api.github.com", Sent(201, {}, b'{"number": 7}'))
    found = alert(app)
    run = service.run(caller(app, people["tomas"]), record.id, found.id)
    assert run["status"] == "failed" and notes(app, found) == []
    assert [step["status"] for step in run["steps"]] == ["succeeded", "failed"]
    assert "steps.ticket.url is not set" in run["steps"][1]["error"]
    assert "available: key, number, repository" in run["steps"][1]["error"]
    # with a default the note is written all the same
    app, service, wire, people, record = setup(issue, dict(LINK, params={
        "note": 'Issue {{ steps.ticket.key }} {{ steps.ticket.url | default("(no address)") }}'}))
    wire.on("api.github.com", Sent(201, {}, b'{"number": 7}'))
    found = alert(app)
    run = service.run(caller(app, people["tomas"]), record.id, found.id)
    assert run["status"] == "succeeded"
    assert notes(app, found) == ["Issue example/security-ops#7 (no address)"]


def test_what_a_step_gave_back_survives_the_wait_for_approval():
    contain = {"id": "contain", "action": "crowdstrike.host.contain", "params": {
        "cloud": "us-1", "client_id": "falcon-client-0001", "client_secret": FALCON_SECRET,
        "hostname": "{{ alert.group_value }}"}}
    after = {"id": "after", "action": "add_alert_note", "params": {
        "note": "Ticket {{ steps.ticket.key }}, device {{ steps.contain.device_id }}"}}
    ticket = dict(TICKET, params=dict(TICKET["params"], summary="Contain {{ alert.group_value }}"))
    app, service, wire, people, record = setup(ticket, contain, after)
    wire.on("atlassian.net", CREATED)
    wire.on("/oauth2/token", Sent(201, {}, ('{"access_token": "%s"}' % ACCESS_TOKEN)
                                  .encode("ascii")))
    wire.on("/devices/queries/devices/v1", Sent(200, {}, json.dumps(
        {"resources": [DEVICE], "errors": []}).encode("utf-8")))
    wire.on("/devices/entities/devices-actions/v2", Sent(202, {}, b'{"resources": [{}]}'))
    found = alert(app, group={"host": "web-07.example.com"})
    run = service.run(caller(app, people["tomas"]), record.id, found.id)
    assert run["status"] == "pending_approval" and len(wire.requests) == 1
    done = service.approve(caller(app, people["dana"]), run["id"])
    assert done["status"] == "succeeded", done
    assert notes(app, found) == ["Ticket SEC-24, device %s" % DEVICE]
    assert done["steps"][1]["detail"]["device_id"] == DEVICE
    for secret in (JIRA_TOKEN, FALCON_SECRET, ACCESS_TOKEN):
        assert secret not in json.dumps(done)
        assert secret not in json.dumps(app.store.get("playbook_runs", run["id"]).body)
    assert ("playbook_run.step", "success") in audit_actions(app)


# ---------------------------------------------------------------- the templates

def test_two_templates_ship_and_each_waits_for_approval():
    found = {item["id"]: item for item in templates()}
    assert sorted(found) == ["block-attacking-address", "contain-compromised-host"]
    assert found["contain-compromised-host"]["name"] == "Contain a compromised host"
    assert found["block-attacking-address"]["name"] == "Block an attacking address"
    for item in found.values():
        cleaned = model.clean(copy.deepcopy(item["playbook"]))
        assert cleaned["requires_approval"] is True and cleaned["enabled"] is False
        assert cleaned["trigger"] == "manual"
        waits = [step["id"] for step in cleaned["steps"] if step["requires_approval"]]
        assert waits in (["contain"], ["block"])
        high = get_action(cleaned["steps"][1]["action"])
        assert high.risk == "high" and high.undo and item["undo"]
        steps = {step["id"] for step in cleaned["steps"]}
        assert item["fill_in"] and {entry["step"] for entry in item["fill_in"]} <= steps
        for entry in item["fill_in"]:
            assert entry["setting"] in cleaned["steps"][1]["params"], entry
        # a secret is a reference to the server's environment, never a value
        text = json.dumps(item)
        assert "env:TRAILGREP_SECRET_" in text and "SECRET-00" not in text
    # a copy is handed out: changing it changes nothing for the next caller
    templates()[0]["playbook"]["steps"].pop()
    assert len(get_template("contain-compromised-host")["playbook"]["steps"]) == 3
    with pytest.raises(LookupError) as caught:
        get_template("no-such-template")
    assert "contain-compromised-host, block-attacking-address" in str(caught.value)


@pytest.fixture
def site():
    app, _service, _clock, wire = make()
    router = Router()
    routes.register(router)
    people = {"reader": person(app, "rhea", "reader"), "tomas": person(app, "tomas", "analyst"),
              "dana": person(app, "dana", "admin")}
    return app, router, wire, people


def test_the_templates_route_lists_them_for_whoever_may_read_playbooks(site):
    app, router, _wire, people = site
    found = call(app, router, "GET", "/v1/playbooks/templates", principal=people["tomas"])
    body = found.json_body()
    assert found.status == 200 and body["total"] == 2 and body["next"] is None
    for item in body["items"]:
        assert sorted(item) == ["description", "fill_in", "for_alerts", "id", "name",
                                "playbook", "requires_approval", "undo"]
        assert item["requires_approval"] is True
        assert [step["requires_approval"] for step in item["playbook"]["steps"]] == [
            False, True, False]
        assert item["playbook"]["steps"][1]["risk"] == "high"
    assert call(app, router, "GET", "/v1/playbooks/templates?x=1",
                principal=people["tomas"]).status == 400
    # the same permission as the list of playbooks: settings:read or alerts:write
    assert call(app, router, "GET", "/v1/playbooks/templates",
                principal=people["reader"]).status == 403


def test_contain_a_compromised_host_saves_as_it_ships_and_runs_after_approval(site):
    app, router, wire, people = site
    body = call(app, router, "GET", "/v1/playbooks/templates",
                principal=people["tomas"]).json_body()["items"][0]["playbook"]
    assert body["name"] == "Contain a compromised host"
    made = call(app, router, "POST", "/v1/playbooks", body, principal=people["dana"])
    assert made.status == 201, made.json_body()
    saved = made.json_body()
    assert saved["requires_approval"] is True and saved["enabled"] is False
    assert FALCON_SECRET not in json.dumps(saved)
    # filled in with the caller's own client, and switched on
    body["enabled"] = True
    body["steps"][1]["params"].update(client_id="falcon-client-0001",
                                      client_secret=FALCON_SECRET)
    changed = call(app, router, "PUT", "/v1/playbooks/%s" % saved["id"], body,
                   principal=people["dana"])
    assert changed.status == 200, changed.json_body()
    assert FALCON_SECRET not in json.dumps(changed.json_body())
    wire.on("/oauth2/token", Sent(201, {}, ('{"access_token": "%s"}' % ACCESS_TOKEN)
                                  .encode("ascii")))
    wire.on("/devices/queries/devices/v1", Sent(200, {}, json.dumps(
        {"resources": [DEVICE]}).encode("utf-8")))
    wire.on("/devices/entities/devices-actions/v2", Sent(202, {}, b'{"resources": [{}]}'))
    found = alert(app, group={"host": "web-07.example.com"})
    asked = call(app, router, "POST", "/v1/playbooks/%s/run" % saved["id"],
                 {"alert_id": found.id}, principal=people["tomas"])
    run = asked.json_body()
    assert asked.status == 201 and run["status"] == "pending_approval", run
    assert [(step["step"], step["status"]) for step in run["steps"]] == [
        ("note", "succeeded"), ("contain", "awaiting_approval"), ("done", "pending")]
    assert wire.requests == []
    done = call(app, router, "POST", "/v1/playbook-runs/%s/approve" % run["id"],
                principal=people["dana"]).json_body()
    assert done["status"] == "succeeded", done
    assert wire.urls() == [
        "POST https://api.crowdstrike.com/oauth2/token",
        "GET https://api.crowdstrike.com/devices/queries/devices/v1"
        "?filter=hostname%3A%27web-07.example.com%27&limit=2",
        "POST https://api.crowdstrike.com/devices/entities/devices-actions/v2"
        "?action_name=contain"]
    assert notes(app, found) == [
        "Containment of the host web-07.example.com was requested by tomas.",
        "The host web-07.example.com is network-contained in CrowdStrike Falcon (device %s). "
        "Lift the containment when the host is clean." % DEVICE]
    assert FALCON_SECRET not in json.dumps(done) and ACCESS_TOKEN not in json.dumps(done)


def test_block_an_attacking_address_saves_as_it_ships_and_runs_after_approval(site):
    app, router, wire, people = site
    body = call(app, router, "GET", "/v1/playbooks/templates",
                principal=people["tomas"]).json_body()["items"][1]["playbook"]
    assert body["name"] == "Block an attacking address"
    body["enabled"] = True
    body["steps"][1]["params"].update(access_key_id="AKIAI44QH8DHBEXAMPLE",
                                      secret_access_key=WAF_SECRET)
    made = call(app, router, "POST", "/v1/playbooks", body, principal=people["dana"])
    assert made.status == 201, made.json_body()
    saved = made.json_body()
    held = {"IPSet": {"Addresses": ["198.51.100.4/32"], "IPAddressVersion": "IPV4"},
            "LockToken": "lock-0001"}
    wire.on("wafv2.", [Sent(200, {}, json.dumps(held).encode("utf-8")), Sent(200, {}, b"{}")])
    found = alert(app, group={"source_ip": "203.0.113.9"})
    plan = call(app, router, "POST", "/v1/playbooks/%s/dry-run" % saved["id"],
                {"alert_id": found.id}, principal=people["tomas"]).json_body()
    assert [step["error"] for step in plan["steps"]] == [None, None, None]
    assert wire.requests == []
    run = call(app, router, "POST", "/v1/playbooks/%s/run" % saved["id"],
               {"alert_id": found.id}, principal=people["tomas"]).json_body()
    assert run["status"] == "pending_approval" and wire.requests == []
    done = call(app, router, "POST", "/v1/playbook-runs/%s/approve" % run["id"],
                principal=people["dana"]).json_body()
    assert done["status"] == "succeeded", done
    assert json.loads(wire.requests[1].body)["Addresses"] == ["198.51.100.4/32",
                                                              "203.0.113.9/32"]
    assert "203.0.113.9/32" in notes(app, found)[1]
    assert WAF_SECRET not in json.dumps([saved, plan, run, done])
