"""Shared parts of the respond tests: a fixed clock, a transport that sends nothing,
synthetic people, alerts and playbooks. Every identifier here is made up."""

from trailgrep.api.http import Request
from trailgrep.api.testing import AllowAll, FakeApp
from trailgrep.auth import Principal
from trailgrep.respond.service import RespondService
from trailgrep.sinks.model import Response as Sent

NOW = 1797854400.0   # Monday 2026-12-21T12:00:00Z
OKTA_TOKEN = "okta-token-SECRET-0001"
ENTRA_SECRET = "entra-client-SECRET-0002"
GOOGLE_SECRET = "google-client-SECRET-0003"
GOOGLE_REFRESH = "google-refresh-SECRET-0004"
AWS_SECRET = "aws-secret-access-key-SECRET-0005"
GITHUB_TOKEN = "github-token-SECRET-0006"
HOOK_TOKEN = "hook-bearer-SECRET-0007"
ACCESS_TOKEN = "at-live-0123456789abcdef"
ALL_SECRETS = (OKTA_TOKEN, ENTRA_SECRET, GOOGLE_SECRET, GOOGLE_REFRESH, AWS_SECRET,
               GITHUB_TOKEN, HOOK_TOKEN, ACCESS_TOKEN)


class Clock(object):
    def __init__(self, now=NOW):
        self.now = now

    def __call__(self):
        return self.now


class Wire(object):
    """A transport that records every request and answers from a script. Nothing leaves
    the process. `on(text, answer)` sets the answer for URLs containing `text`: a
    response, an exception to raise, a function of the request, or a list of those to
    use one after another (the last one repeats)."""

    def __init__(self):
        self.requests = []
        self.script = []
        self.sleeps = []
        self.hook = None

    def on(self, needle, answer):
        self.script.insert(0, (needle, answer))
        return self

    def urls(self):
        return ["%s %s" % (request.method, request.url) for request in self.requests]

    def __call__(self, request):
        self.requests.append(request)
        if self.hook is not None:
            self.hook(request)
        for needle, answer in self.script:
            if needle not in request.url:
                continue
            if isinstance(answer, list):
                answer = answer.pop(0) if len(answer) > 1 else answer[0]
            if isinstance(answer, Exception):
                raise answer
            return answer(request) if callable(answer) else answer
        if "/token" in request.url:
            return Sent(200, {}, ('{"access_token": "%s"}' % ACCESS_TOKEN).encode("ascii"))
        return Sent(204 if request.method == "DELETE" else 200, {}, b"{}")


def make():
    clock = Clock()
    app = FakeApp(now=clock)
    wire = Wire()
    service = RespondService(app, transport=wire, sleep=wire.sleeps.append)
    app.services["respond"] = service
    return app, service, clock, wire


def person(app, name="tomas", *roles):
    user = app.auth.create_user(name, roles=list(roles or ["analyst"]))
    return Principal("user", user_id=user.id, username=name)


def caller(app, principal=None):
    """An API request from `principal` with the access the app really gives them."""
    principal = principal or Principal.system()
    found = Request.build("POST", "/v1/playbooks/x/run", principal=principal)
    found.access = AllowAll(principal) if principal.kind == "system" \
        else app.access.context(principal)
    return found


def alert(app, **changes):
    body = {"rule_id": "okta.session-hijack", "rule_name": "Okta session used from two "
            "countries", "status": "open", "severity": "high",
            "title": "Session of alice@example.com used from two countries",
            "group": {"user": "alice@example.com"}, "tags": ["account-takeover"],
            "time": "2026-12-21T11:50:00.000000Z", "notes": []}
    body.update(changes)
    return app.store.create("alerts", body)


def note_step(**changes):
    step = {"id": "note", "action": "add_alert_note",
            "params": {"note": "Containment requested for {{ alert.group.user }}"}}
    step.update(changes)
    return step


def okta_step(**params):
    settings = {"domain": "example.okta.com", "api_token": OKTA_TOKEN,
                "user": "{{ alert.group.user }}"}
    settings.update(params)
    return {"id": "suspend", "action": "okta.user.suspend", "params": settings}


def sessions_step(**params):
    settings = {"domain": "example.okta.com", "api_token": OKTA_TOKEN,
                "user": "{{ alert.group.user }}"}
    settings.update(params)
    return {"id": "sessions", "action": "okta.user.clear_sessions", "params": settings}


def close_step():
    return {"id": "close", "action": "close_alert", "params": {"resolution": "true_positive"}}


def playbook(*steps, **changes):
    body = {"name": "Contain a taken-over account", "steps": list(steps) or [note_step()]}
    body.update(changes)
    return body


def audit_actions(app):
    return [(event["action"], event["outcome"]) for event in app.audit_log]
