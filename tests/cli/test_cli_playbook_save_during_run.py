"""A playbook saved with `trailgrep config apply` while a run of it is asked for.

The command line has no command that runs or approves a playbook. Its way in to
playbooks is `trailgrep config apply`, which saves them. So this is the save that
arrives from the command line, in a process of its own on the data directory, at the
moment the server has taken a request for a run and has not yet created it.

What a user would lose otherwise: the document that is applied raises
`approvals_required` of the playbook from 1 to 2. A run that names the applied version
and still carries the number of approvals of the version before would be sent after
one person approved it.

What the docs promise (docs/site/respond/index.md, "Approval"): a run is made from one
version of the playbook, with everything that version asks for.

The server here is an app on the data directory with the playbook service given a
transport that records and answers. The command builds its own app on the same
directory, as it does when it is run beside a server. Nothing is timed.
"""

import yaml

from trailgrep.auth import Principal
from trailgrep.respond.service import RespondService
from trailgrep.sdk import Client, LocalTransport
from trailgrep.sinks.model import Response as Sent

from cli_testlib import Cli, session

PASSWORD = "walnut-tram-Signal-88"
NAME = "Contain a host"
PLAYBOOK = {
    "name": NAME,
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


def document_asking_for_two(cli, tmp_path):
    """The configuration of the server as a document, with the playbook changed to ask
    for two approvals."""
    path = str(tmp_path / "config.yaml")
    cli.ok("config", "export", "--out", path)
    with open(path, encoding="utf-8") as handle:
        document = yaml.safe_load(handle)
    found = [item for item in document["playbooks"] if item["name"] == NAME]
    assert len(found) == 1 and found[0]["approvals_required"] == 1
    found[0]["approvals_required"] = 2
    with open(path, "w", encoding="utf-8") as handle:
        yaml.safe_dump(document, handle, sort_keys=False)
    return path


def test_a_playbook_applied_from_the_command_line_while_a_run_is_asked_for(tmp_path):
    cli = Cli(tmp_path)
    with session(cli) as admin:
        app = admin.app
        wire = Recorder()
        respond = RespondService(app, transport=wire, sleep=lambda seconds: None)
        app.services["respond"] = respond
        tomas = as_user(app, admin, "tomas", "analyst")
        erin, femi = (as_user(app, admin, name, "admin") for name in ("erin", "femi"))
        made = admin.playbooks.create(PLAYBOOK)
        assert (made["version"], made["approvals_required"]) == (1, 1)
        path = document_asking_for_two(cli, tmp_path)

        real = respond._alert
        applied = []

        def the_request_is_taken_then_the_command(*args, **kwargs):
            if not applied:
                applied.append(cli.ok("config", "apply", "-f", path))
            return real(*args, **kwargs)

        respond._alert = the_request_is_taken_then_the_command
        run = tomas.playbooks.run(made["id"], input={"host": "web-07.example.com"})
        respond._alert = real

        assert applied and "~ updated  playbooks/%s" % NAME in applied[0].out, applied
        assert cli.apps[-1] is not app, "the command has an app of its own"
        stored = admin.playbooks.get(made["id"])
        assert (stored["version"], stored["approvals_required"]) == (2, 2)
        assert run["status"] == "pending_approval" and wire.requests == []
        assert (run["playbook_version"], run["approvals_required"]) == (2, 2), (
            "the command line saved version 2 of the playbook, which asks for 2 "
            "approvals; the run is of version %r and needs %r"
            % (run["playbook_version"], run["approvals_required"]))

        after = erin.playbooks.approve_run(run["id"])
        assert after["status"] == "pending_approval" and wire.requests == [], (
            "one person approved a run of a version that asks for two, and this was "
            "sent: %r" % [request.url for request in wire.requests])
        done = femi.playbooks.approve_run(run["id"])
        assert done["status"] == "succeeded"
        assert [request.url for request in wire.requests] == [
            "https://soar.example.com/hooks/contain"]
