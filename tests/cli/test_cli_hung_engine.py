"""A command that asks the engine whether it is there ends when the engine hangs.

`doctor`, `engine show` and `engine move` called the engine's health check and waited
for it without a bound: against an engine that accepts the connection and never
answers, the command never ended and said nothing.

The engine here blocks in `health()` until the test releases it. The bound is made
short for the test; nothing sleeps, and every assertion is made while the call is
still out.
"""

import threading

import pytest
from cli_testlib import Cli

from trailgrep.cli import context
from trailgrep.cli.commands import engine as engine_commands
from trailgrep.health import probe

SHORT = 0.05
URL = "http://engine.test:7280"
THREAD = "trailgrep-health-cli-engine"


class Hung(object):
    """An engine whose health check does not come back until `release` is set."""

    def __init__(self):
        self.entered, self.release = threading.Event(), threading.Event()
        self.calls = 0

    def health(self):
        self.calls += 1
        self.entered.set()
        self.release.wait(60.0)                      # the test releases it long before
        return True


class Answering(object):
    def __init__(self, alive=True, error=None):
        self.alive, self.error = alive, error

    def health(self):
        if self.error is not None:
            raise self.error
        return self.alive


@pytest.fixture
def hung(monkeypatch):
    monkeypatch.setattr(probe, "ENGINE_SECONDS", SHORT)
    engine = Hung()
    yield engine
    engine.release.set()


def still_out(engine):
    """The health call was made once and has not come back."""
    return engine.entered.is_set() and not engine.release.is_set() and engine.calls == 1


# --------------------------------------------------------------------------- the probe


def test_the_engine_probe_ends_and_says_that_the_engine_did_not_answer(hung, monkeypatch):
    monkeypatch.setattr(context, "_default_engine", lambda url, provider=None: hung)
    reachable, detail = context._default_engine_probe(URL)
    assert still_out(hung)
    assert reachable is False
    assert detail.startswith("no answer from %s: its health check has not answered for "
                             % URL), detail


def test_the_call_that_is_left_out_does_not_keep_the_command_from_ending(hung, monkeypatch):
    monkeypatch.setattr(context, "_default_engine", lambda url, provider=None: hung)
    assert context._default_engine_probe(URL)[0] is False
    left = [thread for thread in threading.enumerate() if thread.name == THREAD]
    assert left and all(thread.daemon for thread in left)


@pytest.mark.parametrize("engine, expected", [
    (Answering(True), (True, "answers at %s" % URL)),
    (Answering(False), (False, "no answer from %s" % URL)),
    (Answering(error=ConnectionError("refused")), (False, "ConnectionError: refused")),
])
def test_the_engine_probe_says_what_it_said_before_for_an_engine_that_comes_back(
        engine, expected, monkeypatch):
    monkeypatch.setattr(context, "_default_engine", lambda url, provider=None: engine)
    assert context._default_engine_probe(URL) == expected


def test_an_engine_that_cannot_be_opened_is_reported_and_not_raised(monkeypatch):
    def refuse(url, provider=None):
        raise ValueError("no such engine")
    monkeypatch.setattr(context, "_default_engine", refuse)
    assert context._default_engine_probe(URL) == (False, "ValueError: no such engine")


# ----------------------------------------------------------------------- the commands


def test_doctor_ends_and_fails_the_engine_check_while_the_engine_hangs(
        tmp_path, hung, monkeypatch):
    monkeypatch.setattr(context, "_default_engine", lambda url, provider=None: hung)
    cli = Cli(tmp_path, engine_probe=context._default_engine_probe)
    doctor = cli.run("doctor")
    assert still_out(hung)
    failed = [line for line in doctor.out.splitlines() if line.startswith("FAIL")]
    assert doctor.code == 3 and [line.split()[1] for line in failed] == ["engine"]
    assert "no answer from " in failed[0]
    assert "its health check has not answered for " in failed[0]


def test_engine_show_ends_and_says_that_a_hung_engine_does_not_answer(
        tmp_path, hung, monkeypatch):
    cli = Cli(tmp_path)
    monkeypatch.setattr(cli.engine, "health", hung.health)
    shown = cli.run("engine", "show")
    assert still_out(hung)
    assert shown.code != 0
    assert ["answers", "no"] in [line.split() for line in shown.out.splitlines()]
    assert "does not answer" in shown.err


def test_the_engine_commands_take_a_hung_engine_for_one_that_does_not_answer(hung):
    assert engine_commands._answers(hung) is False
    assert still_out(hung)


@pytest.mark.parametrize("engine, expected", [
    (Answering(True), True),
    (Answering(False), False),
    (Answering(error=ConnectionError("refused")), False),
])
def test_the_engine_commands_answer_as_before_for_an_engine_that_comes_back(
        engine, expected):
    assert engine_commands._answers(engine) is expected


def test_the_same_command_answers_again_once_the_engine_does(tmp_path, hung, monkeypatch):
    cli = Cli(tmp_path)
    monkeypatch.setattr(cli.engine, "health", hung.health)
    assert cli.run("engine", "show").code != 0
    hung.release.set()
    monkeypatch.undo()
    shown = cli.ok("engine", "show")
    assert ["answers", "yes"] in [line.split() for line in shown.out.splitlines()]
