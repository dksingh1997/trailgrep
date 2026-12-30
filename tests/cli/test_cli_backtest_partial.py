"""`rules backtest` says a partial result as one, and says each remark once.

The answer of a backtest lists what limited it in `warnings`, and again in `notes`
next to the remarks on repeats and exceptions. The command printed both lists, so every
warning stood twice. Its headline gave the number of alerts as the number, also when the
answer said that it is a lower bound: a reader of the first line took "2 alerts" for
the result of a range of which a part had not been evaluated.
"""

import pytest
import yaml
from cli_testlib import API_URL, Cli, Scripted

from trailgrep.engine.contract import EngineError

START = "2026-12-20T10:00:00Z"
END = "2026-12-20T10:30:00Z"
MIDDLE = 1797762000              # 10:20, the end of the second window of three
AWAY = "the search engine answered 503"
READERS = {
    "id": "test.read-by-key-maker", "name": "Reads by a principal that made a key",
    "severity": "high", "window": "10m", "every": "10m", "dedup": "10m",
    "group_by": ["userIdentity.arn"],
    "query": "let makers = {{ _type=aws:cloudtrail eventName=CreateAccessKey "
             "| stats count() by userIdentity.arn | fields userIdentity.arn }};\n"
             "_type=aws:cloudtrail eventName=GetObject userIdentity.arn in $makers"}
ANY_READ = {
    "id": "test.any-read", "name": "An object was read", "severity": "low",
    "window": "10m", "every": "10m", "dedup": "10m", "group_by": ["userIdentity.arn"],
    "query": "_type=aws:cloudtrail eventName=GetObject"}


def event(minute, second, name, actor, **more):
    found = {"_time": "2026-12-20T10:%02d:%02dZ" % (minute, second), "_type": "aws:cloudtrail",
             "eventName": name,
             "userIdentity": {"arn": "arn:aws:iam::111122223333:user/%s" % actor}}
    found.update(more)
    return found


def key_and_read():
    """A key made and an object read by alice in each of three ten-minute windows."""
    found = []
    for number in range(3):
        found.append(event(10 * number + 1, 0, "CreateAccessKey", "alice", _id="k%d" % number))
        found.append(event(10 * number + 2, 0, "GetObject", "alice", _id="r%d" % number))
    return found


def backtest(cli, rule, *more):
    path = cli.write("rules/%s.yml" % rule["id"], yaml.safe_dump(rule, sort_keys=False))
    return cli.ok("rules", "backtest", path, "--start", START, "--end", END, *more)


def notes(result):
    return [line for line in result.err.splitlines() if line.startswith("note: ")]


def away_once(cli, end):
    """The server's search fails once: for the first search whose range ends at `end`."""
    failed = []

    def prepare(app):
        real = app.query

        def query(request, text, start=None, end_=None, *rest, **options):
            if end_ == end and not failed:
                failed.append(end_)
                raise EngineError(AWAY)
            return real(request, text, start, end_, *rest, **options)

        app.query = query

    cli.prepare.append(prepare)
    return failed


def at_most(cli, rows):
    """The server's search returns at most `rows` events for one query."""
    def prepare(app):
        real = app.query

        def query(request, text, start=None, end=None, limit=100, *rest, **options):
            return real(request, text, start, end, min(limit, rows), *rest, **options)

        app.query = query

    cli.prepare.append(prepare)


# ----------------------------------------------------------------------- on the server


def test_a_backtest_with_a_failed_evaluation_says_at_least_and_says_why_once(tmp_path):
    """It was: "It would have raised 2 alerts", and the note twice."""
    cli = Cli(tmp_path)
    cli.engine.add("main", key_and_read())
    failed = away_once(cli, MIDDLE)
    result = backtest(cli, READERS)
    assert failed == [MIDDLE]
    assert result.out.splitlines()[:2] == [
        "Rule test.read-by-key-maker from 2026-12-20T10:00:00Z to 2026-12-20T10:30:00Z "
        "(query).",
        "It would have raised at least 2 alerts (0 more suppressed as repeats) from 0 events "
        "read."]
    said = notes(result)
    assert len(said) == 1 and said[0].startswith("note: 1 of 3 evaluations failed")
    assert "2026-12-20T10:20:00" in said[0] and AWAY in said[0]


def test_a_backtest_that_could_not_read_every_event_says_at_least(tmp_path):
    cli = Cli(tmp_path)
    cli.engine.add("main", [event(5, number, "GetObject", "user%d" % number, _id="r%d" % number)
                            for number in range(5)])
    at_most(cli, 2)
    result = backtest(cli, ANY_READ)
    assert result.out.splitlines()[1] == (
        "It would have raised at least 2 alerts (0 more suppressed as repeats) from 2 events "
        "read.")
    said = notes(result)
    assert len(said) == 1 and "more events in this range than were read" in said[0]
    assert "lower bound" in said[0]


def test_a_whole_backtest_gives_the_number_as_it_is_and_has_no_note(tmp_path):
    cli = Cli(tmp_path)
    cli.engine.add("main", key_and_read())
    result = backtest(cli, READERS)
    assert result.out.splitlines()[1] == (
        "It would have raised 3 alerts (0 more suppressed as repeats) from 0 events read.")
    assert result.err == ""


def test_a_remark_on_repeats_is_said_once_next_to_a_warning(tmp_path):
    """With a dedup period of an hour the three windows are one alert and two repeats,
    which the answer remarks on in `notes` alone. One of them fails here."""
    cli = Cli(tmp_path)
    cli.engine.add("main", key_and_read())
    away_once(cli, MIDDLE)
    result = backtest(cli, dict(READERS, dedup="1h"))
    assert result.out.splitlines()[1] == (
        "It would have raised at least 1 alert (1 more suppressed as repeats) from 0 events "
        "read.")
    said = notes(result)
    assert len(said) == 2 and said[0].startswith("note: 1 of 3 evaluations failed")
    assert said[1].startswith("note: 1 more evaluation(s) matched inside the dedup period")


def test_json_is_the_answer_of_the_server_with_both_lists(tmp_path):
    cli = Cli(tmp_path)
    cli.engine.add("main", key_and_read())
    away_once(cli, MIDDLE)
    found = backtest(cli, READERS, "--json").json()
    assert found["would_raise"] == 2 and found["partial"] is True and found["lower_bound"] is True
    assert len(found["warnings"]) == 1 and found["notes"] == found["warnings"]


# ----------------------------------------------------------------------- what a server answers


def answer(**fields):
    found = {"rule_id": "test.some-rule", "mode": "replay", "start": START, "end": END,
             "would_raise": 2, "suppressed": 0, "events_scanned": 7, "days": [],
             "partial": False, "lower_bound": False, "warnings": [], "notes": []}
    found.update(fields)
    return found


def asked(tmp_path, found):
    transport = Scripted((200, found))
    cli = Cli(tmp_path, transport_factory=lambda url: transport)
    result = cli.run("rules", "backtest", "test.some-rule", "--start", START, "--end", END,
                     "--api-url", API_URL, data_dir=False)
    assert result.code == 0, result
    return result


ONE, TWO = "The first thing that limited it.", "The second thing that limited it."


@pytest.mark.parametrize("fields, said", [
    pytest.param({"warnings": [ONE, TWO], "notes": [ONE, TWO]}, [ONE, TWO], id="both lists"),
    pytest.param({"warnings": [ONE], "notes": [ONE, TWO]}, [ONE, TWO], id="a remark more"),
    pytest.param({"warnings": [ONE, TWO], "notes": None}, [ONE, TWO], id="warnings alone"),
    pytest.param({"warnings": None, "notes": [ONE, TWO]}, [ONE, TWO], id="notes alone"),
    pytest.param({"warnings": [ONE, ONE], "notes": [TWO, ONE, TWO]}, [ONE, TWO],
                 id="twice in one list"),
    pytest.param({"warnings": [{"code": "cut"}], "notes": [{"code": "cut"}]},
                 ['{"code":"cut"}'], id="not a text"),
    pytest.param({"warnings": [], "notes": []}, [], id="none")])
def test_every_remark_of_an_answer_is_printed_once_and_in_its_order(tmp_path, fields, said):
    result = asked(tmp_path, answer(**fields))
    assert notes(result) == ["note: " + text for text in said]


@pytest.mark.parametrize("fields, headline", [
    pytest.param({"partial": True, "lower_bound": True}, "at least 2 alerts", id="both marks"),
    pytest.param({"partial": True}, "at least 2 alerts", id="partial alone"),
    pytest.param({"lower_bound": True}, "at least 2 alerts", id="lower bound alone"),
    pytest.param({"lower_bound": True, "would_raise": 1}, "at least 1 alert", id="one alert"),
    pytest.param({"partial": True, "would_raise": 0}, "at least 0 alerts", id="no alert"),
    pytest.param({}, "2 alerts", id="whole"),
    pytest.param({"partial": None, "lower_bound": None}, "2 alerts", id="marks left out")])
def test_the_headline_says_at_least_for_a_lower_bound(tmp_path, fields, headline):
    result = asked(tmp_path, answer(**fields))
    assert result.out.splitlines()[1] == (
        "It would have raised %s (0 more suppressed as repeats) from 7 events read." % headline)
