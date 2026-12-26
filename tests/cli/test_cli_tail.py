"""`trailgrep tail`: follow the events that match a filter, on the in-process app with the
fake engine. Time passes only when the command sleeps: the stand-in for `sleep` moves
the clock, adds events and, when its script is over, presses Ctrl-C."""

import json
import time

from cli_testlib import API_URL, NOW, Cli, Scripted, denied_cli, one_error, refused

REMOTE = ["--api-url", API_URL, "--api-key", "tgk_test"]


def event(number, ingested, team="a"):
    """An event as ingest writes it: with `_id` and the time it was ingested."""
    when = time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime(ingested))
    return {"_time": when, "_ingest_time": when, "_id": "%016x" % number,
            "_type": "custom:json", "msg": "live %d" % number, "team": team,
            "user": {"name": "dana lee"}}


class Sleeper(object):
    """`sleep` for a test: each call runs the next step of a script, and the call after
    the last step is Ctrl-C."""

    def __init__(self, *steps):
        self.cli = None
        self.steps = list(steps)
        self.calls = []

    def __call__(self, seconds):
        self.calls.append(seconds)
        if not self.steps:
            raise KeyboardInterrupt()
        self.steps.pop(0)(self.cli)


def arrive(*numbers_and_teams):
    """A step: 20 seconds pass and these events were ingested 15 seconds ago."""
    def step(cli):
        cli.clock.now += 20
        cli.engine.add("live", [event(number, cli.clock.now - 15 + place, team)
                                for place, (number, team) in enumerate(numbers_and_teams)])
    return step


def live(tmp_path, *steps):
    sleeper = Sleeper(*steps)
    cli = Cli(tmp_path, sleep=sleeper)
    sleeper.cli = cli
    cli.sleeper = sleeper
    cli.engine.add("live", [event(number, NOW - 600 + number) for number in range(1, 5)])
    return cli


def test_tail_shows_the_newest_events_then_each_new_one_once(tmp_path):
    cli = live(tmp_path, arrive((10, "a"), (11, "b")), lambda cli: None, arrive((12, "a")))
    result = cli.ok("tail", "team=a", "--last", "2", "--index", "live")
    assert result.out.splitlines() == [
        '2026-12-24T09:50:03Z  live  custom:json  msg="live 3" team=a user.name="dana lee"',
        '2026-12-24T09:50:04Z  live  custom:json  msg="live 4" team=a user.name="dana lee"',
        '2026-12-24T10:00:05Z  live  custom:json  msg="live 10" team=a user.name="dana lee"',
        '2026-12-24T10:00:25Z  live  custom:json  msg="live 12" team=a user.name="dana lee"']
    assert result.err == "note: Stopped after 4 events.\n"
    # It waited as long as the server said after each answer, and Ctrl-C ended it.
    assert cli.sleeper.calls == [2.0, 2.0, 2.0, 2.0]


def test_tail_as_json_lines_with_fields_and_the_ways_it_stops(tmp_path):
    cli = live(tmp_path, arrive((10, "a"), (11, "b")))
    lines = cli.ok("tail", "*", "--index", "live", "--last", "1", "--json").out.splitlines()
    assert [json.loads(line)["msg"] for line in lines] == ["live 4", "live 10", "live 11"]
    assert json.loads(lines[0]) == dict(event(4, NOW - 596), _index="live")

    # --last 0 starts with what arrives from now on; --count ends it.
    cli = live(tmp_path / "count", arrive((10, "a"), (11, "b"), (12, "a")))
    counted = cli.ok("tail", "*", "--index", "live", "--last", "0", "--count", "2",
                     "--fields", "_time, msg,user.name")
    assert counted.out.splitlines() == ["2026-12-24T10:00:05Z  live 10  dana lee",
                                        "2026-12-24T10:00:06Z  live 11  dana lee"]
    assert counted.err == "note: Stopped after 2 events (--count).\n"
    assert cli.sleeper.calls == [2.0]

    # --for ends it when the next wait would pass the time given.
    cli = live(tmp_path / "for", arrive((10, "a")), arrive((11, "a")), arrive((12, "a")))
    timed = cli.ok("tail", "team=a", "--index", "live", "--last", "0", "--for", "5s")
    assert [line.split("  ")[3].split(" ")[0] for line in timed.out.splitlines()] == \
        ['msg="live', 'msg="live']
    assert timed.err == "note: Stopped after 2 events (--for).\n"
    assert cli.sleeper.calls == [2.0, 2.0]


def test_tail_refuses_what_is_not_a_filter_and_bad_options(tmp_path):
    cli = live(tmp_path)
    staged = cli.run("tail", "team=a | stats count()")
    one_error(staged, 1, "Live tail shows events as they arrive, so it takes a filter only",
              "run the whole query as a search (trailgrep query)")
    assert staged.out == "" and cli.sleeper.calls == []
    one_error(cli.run("tail", "  "), 2, "Write a filter to follow")
    one_error(cli.run("tail", "*", "--last", "501"), 2, "--last must be between 0 and 500")
    one_error(cli.run("tail", "*", "--count", "0"), 2, "--count must be 1 or more")
    one_error(cli.run("tail", "*", "--for", "soon"), 2, "--for: 'soon' is not a duration")
    one_error(cli.run("tail", "*", "--start", "whenever"), 2, "--start: 'whenever' is not a time")
    one_error(cli.run("tail", "*", "--index", ","), 2, "--index: name an index")
    one_error(cli.run("tail"), 2, "the following arguments are required: filter")
    refused(denied_cli(tmp_path / "denied"), "tail", "*")


def test_tail_through_a_server_sends_the_cursor_back_and_says_what_the_server_said(tmp_path):
    def answer(items, cursor, **extra):
        found = {"items": items, "next": cursor, "more": False, "poll_after_ms": 500,
                 "skipped": 0, "reset": False, "meta": {"notes": []}}
        found.update(extra)
        return 200, found

    note = "The engine answered for 2 of 3 indexes."
    transport = Scripted(
        answer([event(1, NOW - 60)], "c1", meta={"notes": [note]}),
        answer([], "c2", meta={"notes": [note]}),            # the same remark: said once
        answer([event(2, NOW)], "c3", reset=True, skipped=7, poll_after_ms=250),
        answer([], "c4"))
    sleeper = Sleeper(lambda cli: None, lambda cli: None, lambda cli: None)
    cli = Cli(tmp_path, transport_factory=lambda url: transport, sleep=sleeper)
    result = cli.ok("tail", "team=a", "--index", "live,trail", "--start", "-1h", *REMOTE,
                    data_dir=False)
    assert [line.split("  ")[0] for line in result.out.splitlines()] == \
        ["2026-12-24T09:59:00Z", "2026-12-24T10:00:00Z"]
    assert [call["path"] for call in transport.calls] == ["/v1/query/tail"] * 4
    assert transport.calls[0]["body"] == {"query": "team=a", "limit": 10,
                                          "start": "2026-12-24T09:00:00Z",
                                          "index": ["live", "trail"]}
    assert [call["body"].get("after") for call in transport.calls] == [None, "c1", "c2", "c3"]
    assert transport.calls[1]["body"]["limit"] == 500
    assert sleeper.calls == [0.5, 0.5, 0.25, 0.5]
    assert result.err.splitlines() == [
        "note: " + note,
        "note: The tail fell too far behind and began again at the newest events; a search "
        "finds what lies between.",
        "note: 7 events were left out: more arrived in one second than one call reads. A "
        "search finds them.",
        "note: Stopped after 2 events."]
