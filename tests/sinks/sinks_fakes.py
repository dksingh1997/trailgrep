"""Fakes shared by the sink tests. Nothing here opens a network connection."""

import copy

from trailgrep.sinks import get_sink_type, render_alert, sample_detection, sample_rule
from trailgrep.sinks.delivery import DeliveryState
from trailgrep.sinks.errors import TransportError
from trailgrep.sinks.model import Response

# 2026-12-20T10:05:00Z, the `_time` of the sample detection.
NOW = 1797761100.0
BASE_URL = "https://trailgrep.example.com"
ALERT_URL = BASE_URL + "/alerts/d_01JFM3Z8Q4X7T2V9B6KDNRHW5C"
RUNBOOK = "https://example.com/runbooks/iam-keys"
TITLE = "Access key created for deploy-bot by arn:aws:iam::111122223333:user/alice"
BODY_PLAIN = ("A principal created an access key for a different IAM user, a common persistence "
              "step.\n\n1 matching event in 5m for userIdentity.arn = "
              "arn:aws:iam::111122223333:user/alice.")
DEDUP_KEY = "aws.iam.access-key-created-for-another-user:977367eda7c4fae3"


class FakeClock(object):
    """A clock that only moves when something sleeps or a test advances it."""

    def __init__(self, start=NOW):
        self.time = float(start)
        self.sleeps = []

    def now(self):
        return self.time

    def sleep(self, seconds):
        self.sleeps.append(seconds)
        self.time += seconds

    def advance(self, seconds):
        self.time += seconds


class FakeTransport(object):
    """Answers from a queue, in order, and records every request it was sent.

    A queue entry is a status code, a (status, headers, body) tuple, a Response, or an
    exception to raise. When the queue is empty every request gets `default`.
    """

    def __init__(self, *answers, **options):
        self.queue = list(answers)
        self.requests = []
        self.default = options.get("default", 200)
        self.clock = options.get("clock")
        self.latency = options.get("latency", 0.0)

    def __call__(self, request):
        self.requests.append(request)
        if self.clock is not None and self.latency:
            self.clock.advance(self.latency)
        answer = self.queue.pop(0) if self.queue else self.default
        if isinstance(answer, BaseException):
            raise answer
        if isinstance(answer, type) and issubclass(answer, BaseException):
            raise answer("boom")
        if isinstance(answer, Response):
            return answer
        if isinstance(answer, tuple):
            status, headers, body = answer
            return Response(status, dict(headers), body if isinstance(body, bytes)
                            else str(body).encode("utf-8"))
        return Response(int(answer), {}, b"ok")


def timeout():
    return TransportError("timed out")


def detection(**changes):
    record = sample_detection()
    record.update(changes)
    return record


def rule(**alert):
    """The sample rule, with `alert` keys replaced or added."""
    record = copy.deepcopy(sample_rule())
    record["alert"].update(alert)
    return record


def build(sink_type, config=None, record=None, rule_record=None, action="trigger", now=NOW,
          sink_name=None, base_url=BASE_URL):
    """Validate, render, build and sign one request the way `deliver` does."""
    kind = get_sink_type(sink_type)
    settings = kind.validate(config if config is not None else kind.example_config())
    record = record if record is not None else sample_detection()
    template = settings.get(kind.payload_field) if kind.payload_field else None
    rendered = render_alert(record, kind.name,
                            rule=rule_record if rule_record is not None else sample_rule(),
                            sink={"name": sink_name or kind.name, "type": kind.name},
                            action=action, base_url=base_url, payload_template=template)
    request = kind.build_request(record, settings, rendered)
    return kind.sign(request, settings, now)


def sink(sink_type, config=None, **options):
    kind = get_sink_type(sink_type)
    record = {"id": "snk_%s" % sink_type, "name": "secops-%s" % sink_type, "type": sink_type,
              "config": config if config is not None else kind.example_config()}
    record.update(options)
    return record


class Harness(object):
    """One fake clock, transport, state and log, wired into `deliver` keyword arguments."""

    def __init__(self, *answers, **options):
        self.clock = FakeClock()
        self.transport = FakeTransport(*answers, clock=self.clock, **options)
        self.state = DeliveryState()
        self.log = []

    @property
    def args(self):
        return {"transport": self.transport, "sleep": self.clock.sleep, "now": self.clock.now,
                "state": self.state, "log": self.log, "rng": lambda: 1.0, "base_url": BASE_URL}
