"""Scripted stand-ins for the model API. No test in this directory makes a network call."""

import copy
import itertools
import json

from trailgrep.agent.service import AgentService
from trailgrep.mcp.testing import agent_request, make_app, sample_events

ENV = {"ANTHROPIC_API_KEY": "test-key-not-real"}


class Block(object):
    """A content block as the SDK returns it: attributes, not keys."""

    def __init__(self, **fields):
        self.__dict__.update(fields)


_IDS = itertools.count(1)


def tool_use(name, arguments=None, call_id=None):
    return Block(type="tool_use", id=call_id or "toolu_%04d" % next(_IDS), name=name,
                 input=arguments if arguments is not None else {})


def thinking():
    return Block(type="thinking", thinking="", signature="sig")


def text(value):
    return Block(type="text", text=value if isinstance(value, str) else json.dumps(value))


class Response(object):
    def __init__(self, stop_reason, content, input_tokens=1000, output_tokens=100,
                 model="claude-opus-5-6"):
        self.stop_reason = stop_reason
        self.content = content
        self.model = model
        self.usage = Block(input_tokens=input_tokens, output_tokens=output_tokens,
                           cache_read_input_tokens=0, cache_creation_input_tokens=0)


def calls(*blocks, **options):
    return Response("tool_use", [thinking()] + list(blocks), **options)


def final(value, **options):
    return Response("end_turn", [thinking(), text(value)], **options)


VERDICT = {"verdict": "likely_true_positive", "confidence": "medium",
           "summary": "bob created a key for deploy-bot from an address new to him.",
           "findings": [{"finding": "The key was created for another user.", "tool_calls": [3]},
                        {"finding": "No such finding", "tool_calls": [99]}],
           "timeline": [{"time": "2026-12-24T09:00:00Z", "event": "CreateAccessKey by bob"}],
           "next_steps": ["Ask bob whether he made the key."]}
ANSWER = {"answer": "alice and bob signed in.", "confidence": "high",
          "findings": [{"finding": "Two users.", "tool_calls": [1]}], "next_steps": []}


class _Messages(object):
    def __init__(self, client, beta):
        self._client = client
        self._beta = beta

    def create(self, **params):
        return self._client._create(self._beta, params)


class _Beta(object):
    def __init__(self, client):
        self.messages = _Messages(client, True)


class FakeClient(object):
    """Answers `messages.create` from a script. A script item is a `Response`, an
    exception to raise, or a function `(params) -> Response`. When the script runs out,
    the last item repeats."""

    def __init__(self, script):
        self.script = list(script)
        self.requests = []
        self.messages = _Messages(self, False)
        self.beta = _Beta(self)

    def _create(self, beta, params):
        # Keep a deep copy: the harness must never edit what it already sent.
        kept = copy.deepcopy({key: value for key, value in params.items()
                              if key != "messages"})
        kept["messages"] = json.loads(json.dumps(params["messages"], default=_plain))
        kept["beta_endpoint"] = beta
        self.requests.append(kept)
        index = min(len(self.requests) - 1, len(self.script) - 1)
        item = self.script[index]
        if isinstance(item, BaseException):
            raise item
        if callable(item):
            return item(kept)
        return item

    def sent_text(self):
        """Everything that left the server, as one string."""
        return json.dumps(self.requests, default=_plain)


def _plain(value):
    return dict(value.__dict__) if hasattr(value, "__dict__") else str(value)


def tool_results(request):
    """The tool_result blocks of the last user message of one recorded request."""
    last = request["messages"][-1]
    assert last["role"] == "user"
    return [block for block in last["content"] if isinstance(block, dict)
            and block.get("type") == "tool_result"]


def make_alert(app, **changes):
    body = {"rule_id": "aws.iam.key-created", "rule_name": "Access key created",
            "severity": "high", "status": "open", "title": "Access key created for deploy-bot",
            "group": {"ecs.user.name": "bob"}, "count": 1, "assignee": None,
            "resolution": None, "case_id": None,
            "created_at": "2026-12-24T09:30:00.000Z",
            "window_start": "2026-12-24T09:00:00.000Z",
            "window_end": "2026-12-24T09:30:00.000Z",
            "samples": [dict(sample_events()["cloudtrail"][0], _index="cloudtrail")],
            "notes": []}
    body.update(changes)
    return app.store.create("alerts", body).id


def setup(script, env=None, role=None, clock=None, sdk_present=None):
    """`(app, service, client, request, alert_id)` with a scripted model."""
    app = make_app()
    app.store.create("rules", {"id": "aws.iam.key-created", "name": "Access key created",
                               "severity": "high", "status": "active",
                               "query": "eventName=CreateAccessKey", "window": "30m"})
    client = FakeClient(script)
    made = []

    def factory(config):
        made.append(config)
        return client

    service = AgentService(app, environ=dict(ENV if env is None else env),
                           client_factory=factory, clock=clock, sdk_present=sdk_present)
    service.clients_made = made
    app.services["agent"] = service
    request = agent_request(app, role=role) if role else agent_request(app)
    return app, service, client, request, make_alert(app)
