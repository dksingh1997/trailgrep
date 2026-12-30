"""A run asked for through the SDK while its playbook is saved is a run of one version.

What a user would lose otherwise: a script asks for a run with `client.playbooks.run` at
the moment an administrator raises `approvals_required` of that playbook from 1 to 2
with `client.playbooks.update`. A run that names the saved version and still carries the
number of approvals of the version before would be sent after one person approved it.

What the docs promise (docs/site/respond/index.md, "Approval"): a run is made from one
version of the playbook; a run that is requested at the moment the playbook is saved is
either a run of the earlier version, which the save cancels, or a run of the saved
version with everything the saved version asks for.

Everything here goes through the client and `LocalTransport`: the real router, the real
store and the playbook service of a real app on a temp folder. The service is given a
transport that records and answers, so nothing is sent. The save is made by a second
client when the service has taken the request for the run and has not yet created it.
"""

from trailgrep.auth import Principal
from trailgrep.respond.service import RespondService
from trailgrep.sdk import Client, LocalTransport
from trailgrep.sinks.model import Response as Sent

from sdk_testlib import make_app

PASSWORD = "walnut-tram-Signal-88"
PLAYBOOK = {
    "name": "Contain a host",
    "steps": [{"id": "contain", "action": "webhook", "params": {
        "url": "https://soar.example.com/hooks/contain",
        "json": {"host": "{{ input.host }}", "run": "{{ run.id }}"}}}],
}


class Recorder(object):
    """A transport that sends nothing: it keeps each request and answers 200."""

    def __init__(self):
        self.requests = []

    def __call__(self, request):
        self.requests.append(request)
        return Sent(200, {}, b"{}")


def as_user(app, admin, name, role):
    user = admin.users.create("%s@example.com" % name, password=PASSWORD, roles=[role])
    principal = Principal("user", user_id=user["id"], username="%s@example.com" % name)
    return Client(transport=LocalTransport(app, principal))


def test_a_run_asked_for_through_the_sdk_during_a_save_is_of_one_version(tmp_path):
    app = make_app(tmp_path)
    try:
        wire = Recorder()
        respond = RespondService(app, transport=wire, sleep=lambda seconds: None)
        app.services["respond"] = respond
        admin = Client(transport=LocalTransport(app))
        tomas = as_user(app, admin, "tomas", "analyst")
        dana, erin, femi = (as_user(app, admin, name, "admin")
                            for name in ("dana", "erin", "femi"))
        made = dana.playbooks.create(PLAYBOOK)
        assert (made["version"], made["approvals_required"]) == (1, 1)

        real = respond._alert
        saved = []

        def the_request_is_taken_then_the_save(*args, **kwargs):
            if not saved:
                saved.append(dana.playbooks.update(made["id"], approvals_required=2))
            return real(*args, **kwargs)

        respond._alert = the_request_is_taken_then_the_save
        run = tomas.playbooks.run(made["id"], input={"host": "web-07.example.com"})
        respond._alert = real

        stored = admin.playbooks.get(made["id"])
        assert saved and (stored["version"], stored["approvals_required"]) == (2, 2)
        assert run["status"] == "pending_approval" and wire.requests == []
        assert (run["playbook_version"], run["approvals_required"]) == (2, 2), (
            "the playbook is at version 2, which asks for 2 approvals; the run the client "
            "got back is of version %r and needs %r"
            % (run["playbook_version"], run["approvals_required"]))

        after = erin.playbooks.approve_run(run["id"], comment="looks right")
        assert after["status"] == "pending_approval" and wire.requests == [], (
            "one person approved a run of a version that asks for two, and this was "
            "sent: %r" % [request.url for request in wire.requests])
        assert after["approvals_remaining"] == 1
        done = femi.playbooks.approve_run(run["id"])
        assert done["status"] == "succeeded"
        assert [request.url for request in wire.requests] == [
            "https://soar.example.com/hooks/contain"]
        assert admin.playbooks.get_run(run["id"])["playbook_version"] == 2
    finally:
        app.close()
