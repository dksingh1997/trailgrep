"""A command that asks the engine whether it is there ends when the engine hangs.

`doctor`, `engine show` and `engine move` called the engine's health check and waited
for it without a bound: against an engine that accepts the connection and never
answers, the command never ended and said nothing.

The engine here blocks in `health()` until the test releases it. The bound is made
short for the test; nothing sleeps, and every assertion is made while the call is
still out.

`engine show` asked two more things without a bound: the search nodes of the built-in
engine, and the engine's listing of its indexes. They are blocked here the same way.
"""

import re
import threading

import pytest
from cli_testlib import Cli, events, one_error

import trailgrep.engine
from trailgrep.cli import context
from trailgrep.cli.commands import engine as engine_commands
from trailgrep.engine import EngineError
from trailgrep.engine.fake import FakeEngine
from trailgrep.health import probe

SHORT = 0.05
URL = "http://engine.test:7280"
THREAD = "trailgrep-health-cli-engine"
QUICKWIT_URL = "http://127.0.0.1:7280"
SPARE_URL = "http://127.0.0.1:9280"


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


# ------------------------------------------- engine show: the search nodes, the listing


class Blocked(object):
    """A call that does not come back until `release` is set."""

    def __init__(self):
        self.entered, self.release = threading.Event(), threading.Event()
        self.calls = 0

    def __call__(self):
        self.calls += 1
        self.entered.set()
        self.release.wait(60.0)                      # the test releases it long before
        return []

    @property
    def out(self):
        """It was called, and it has not come back."""
        return self.entered.is_set() and not self.release.is_set()


@pytest.fixture
def blocked(monkeypatch):
    monkeypatch.setattr(probe, "ENGINE_SECONDS", SHORT)
    monkeypatch.setattr(probe, "CHECK_SECONDS", SHORT)
    call = Blocked()
    yield call
    call.release.set()


def rows(result):
    return [re.split(r"\s{2,}", line, 1) for line in result.out.splitlines()]


def test_engine_show_ends_and_says_that_the_search_nodes_could_not_be_asked(
        tmp_path, blocked, monkeypatch):
    cli = Cli(tmp_path)
    monkeypatch.setattr(cli.engine, "survey_search_nodes", blocked, raising=False)
    shown = cli.ok("engine", "show")
    assert blocked.out and blocked.calls == 1
    said = [row[1] for row in rows(shown) if row[0] == "search nodes"]
    assert len(said) == 1 and said[0].startswith("could not be asked: no answer within ")
    assert not [row for row in rows(shown) if row[0] == "search node"]
    # The rest of the command is not lost: the engine answers and its index is listed.
    assert ["answers", "yes"] in rows(shown) and ["indexes", "1"] in rows(shown)


def test_engine_show_as_json_does_not_take_nodes_that_could_not_be_asked_for_none(
        tmp_path, blocked, monkeypatch):
    cli = Cli(tmp_path)
    monkeypatch.setattr(cli.engine, "survey_search_nodes", blocked, raising=False)
    shown = cli.ok("engine", "show", "--json").json()
    assert blocked.out
    assert "search_nodes" not in shown
    assert shown["search_nodes_error"].startswith("no answer within ")
    assert shown["answers"] is True and [item["index"] for item in shown["indexes"]] == ["main"]


def test_the_look_at_the_search_nodes_that_is_left_out_does_not_keep_the_command(
        tmp_path, blocked, monkeypatch):
    cli = Cli(tmp_path)
    monkeypatch.setattr(cli.engine, "survey_search_nodes", blocked, raising=False)
    cli.ok("engine", "show")
    left = [thread for thread in threading.enumerate()
            if thread.name == "trailgrep-health-cli-search-nodes"]
    assert left and all(thread.daemon for thread in left)


def test_engine_show_says_what_the_engine_said_when_it_could_not_ask_its_nodes(
        tmp_path, monkeypatch):
    def refuse():
        raise EngineError("search nodes are named, and\nthe key they share is not set")

    cli = Cli(tmp_path)
    monkeypatch.setattr(cli.engine, "survey_search_nodes", refuse, raising=False)
    why = "search nodes are named, and the key they share is not set"
    assert ["search nodes", "could not be asked: %s" % why] in rows(cli.ok("engine", "show"))
    shown = cli.ok("engine", "show", "--json").json()
    assert shown["search_nodes_error"] == why and "search_nodes" not in shown


@pytest.mark.parametrize("nodes", [None, []])
def test_engine_show_lists_the_search_nodes_it_was_told_of_as_before(tmp_path, monkeypatch,
                                                                     nodes):
    cli = Cli(tmp_path)
    monkeypatch.setattr(cli.engine, "survey_search_nodes", lambda: nodes, raising=False)
    shown = cli.ok("engine", "show", "--json").json()
    assert "search_nodes_error" not in shown
    assert shown.get("search_nodes", "absent") == ("absent" if nodes is None else [])
    said = [row for row in rows(cli.ok("engine", "show")) if row[0].startswith("search node")]
    assert said == ([] if nodes is None else [["search nodes", "0 of 0 answer"]])


def test_a_node_that_was_not_asked_is_not_said_to_be_down():
    node = {"address": "http://10.0.0.6:8291", "node": "10.0.0.6:8291", "answers": False,
            "ready": False, "workers": 0}
    where = "http://10.0.0.6:8291 (10.0.0.6:8291)"
    assert engine_commands._search_node(node) == "%s: does not answer" % where
    assert engine_commands._search_node(dict(node, asked=False)) == (
        "%s: was not asked, the look at the other nodes took all its time" % where)


def test_engine_show_ends_when_the_engine_answers_and_hangs_in_its_listing(
        tmp_path, blocked, monkeypatch):
    cli = Cli(tmp_path)
    monkeypatch.setattr(cli.engine, "list_indexes", blocked)
    shown = cli.run("engine", "show")
    assert blocked.out and blocked.calls == 1
    one_error(shown, 1, "could not list its indexes", "the listing has not answered for ")


def test_engine_show_says_what_the_engine_said_when_its_listing_fails(tmp_path, monkeypatch):
    def refuse():
        raise EngineError("the metastore is locked")

    cli = Cli(tmp_path)
    monkeypatch.setattr(cli.engine, "list_indexes", refuse)
    one_error(cli.run("engine", "show"), 1,
              "could not list its indexes: the metastore is locked")


# ------------------------------------------------------- engine move, the whole command


class HungFake(FakeEngine):
    """A fake engine whose health check does not come back until `release` is set."""

    def __init__(self):
        FakeEngine.__init__(self)
        self.entered, self.release = threading.Event(), threading.Event()
        self.asked = 0

    def health(self):
        self.asked += 1
        self.entered.set()
        self.release.wait(60.0)                      # the test releases it long before
        return True


@pytest.fixture
def engines(monkeypatch):
    """One fake engine per address. The deployment is on a fake Quickwit with the index
    `main`; `spare` is a second provider, registered the way one's own is, to move to."""
    monkeypatch.setattr(probe, "ENGINE_SECONDS", SHORT)
    opened = {}

    def open_engine(provider=None, url=None, environ=None, **options):
        return opened.setdefault(url.rstrip("/"), FakeEngine())

    monkeypatch.setattr(trailgrep.engine, "open_engine", open_engine)
    trailgrep.engine.register_provider("spare", FakeEngine, SPARE_URL)
    yield opened
    trailgrep.engine.unregister_provider("spare")
    for engine in opened.values():
        release = getattr(engine, "release", None)
        if release is not None:
            release.set()


def moving(tmp_path, engines):
    """A command runner for the deployment, and its two engines."""
    source = engines.setdefault(QUICKWIT_URL, FakeEngine())
    source.create_index("main", profile="lean")
    source.ingest("main", events())
    cli = Cli(tmp_path, engine_factory=lambda url: engines[url.rstrip("/")])
    cli.env["TRAILGREP_ENGINE"] = "quickwit"
    return cli, source, engines.setdefault(SPARE_URL, FakeEngine())


def test_engine_move_ends_and_copies_nothing_while_the_engine_in_use_hangs(
        tmp_path, engines):
    engines[QUICKWIT_URL] = HungFake()
    cli, source, target = moving(tmp_path, engines)
    result = cli.run("engine", "move", "--to", "spare")
    assert source.entered.is_set() and not source.release.is_set() and source.asked == 1
    one_error(result, 1, "engine in use", QUICKWIT_URL, "does not answer",
              "Nothing was copied")
    assert result.out == "" and target.list_indexes() == []


def test_engine_move_ends_and_copies_nothing_while_the_new_engine_hangs(tmp_path, engines):
    engines[SPARE_URL] = HungFake()
    cli, source, target = moving(tmp_path, engines)
    result = cli.run("engine", "move", "--to", "spare")
    assert target.entered.is_set() and not target.release.is_set() and target.asked == 1
    one_error(result, 1, "new engine", SPARE_URL, "does not answer", "Nothing was copied")
    assert result.out == "" and target.list_indexes() == []
    assert len(source.events("main")) == len(events())


def test_a_dry_run_of_engine_move_ends_as_well_while_an_engine_hangs(tmp_path, engines):
    engines[SPARE_URL] = HungFake()
    cli, _, target = moving(tmp_path, engines)
    result = cli.run("engine", "move", "--to", "spare", "--dry-run", "--json")
    assert not target.release.is_set()
    one_error(result, 1, "new engine", "does not answer")


def test_the_same_move_copies_and_verifies_once_the_engine_answers(tmp_path, engines):
    engines[SPARE_URL] = HungFake()
    cli, source, target = moving(tmp_path, engines)
    assert cli.run("engine", "move", "--to", "spare").code == 1
    target.release.set()
    result = cli.ok("engine", "move", "--to", "spare")
    assert "Every index verified." in result.out
    assert target.list_indexes() == ["main"]
    assert len(target.events("main")) == len(source.events("main")) == len(events())
