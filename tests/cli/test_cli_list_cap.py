"""A list command that stops at its cap with more to list says so.

The command line follows the pages of a list and prints them as one. Six lists stop at
a cap: `alerts list` and `cases list` at `--limit`, `sinks list`, `lookup list` and
`connections list` at 1,000 and `backfill status` at 500. A list that stopped there was
printed like a whole one. It now asks for one item more than it lists, and when there
is one it says so: a note on standard error, and `"more": true` in the object of
`--json`. A list the server made from part of its records is an error and never "No
case matches".
"""

import pytest

from cli_testlib import API_URL, Cli, Scripted, session, stamp


def raised(client, count):
    """`count` alerts of the last hour, as the detection service stores them."""
    for number in range(count):
        moment = stamp(600 + number)
        client.app.store.create("alerts", {
            "rule_id": "test.rule", "rule_name": "A rule", "severity": "high",
            "status": "open", "title": "Alert %d" % number, "count": 1,
            "created_at": moment, "time": moment})


def rows(result):
    return result.out.splitlines()[1:]


def test_alerts_list_says_when_it_stops_at_its_limit(tmp_path):
    cli = Cli(tmp_path)
    with session(cli) as client:
        raised(client, 5)
    cut = cli.ok("alerts", "list", "--limit", "2")
    assert len(rows(cut)) == 2
    assert cut.err == ("note: These are the newest 2 alerts since 2026-12-23T10:00:00Z; "
                       "more match. Raise --limit, or narrow with --since, --severity, "
                       "--status or --rule.\n")
    shown = cli.ok("alerts", "list", "--limit", "2", "--json")
    assert len(shown.json()["items"]) == 2 and shown.json()["more"] is True
    assert shown.err.startswith("note: These are the newest 2 alerts")
    # A list that is whole says nothing, at the limit and under it.
    for limit in ("5", "6", "100"):
        whole = cli.ok("alerts", "list", "--limit", limit)
        assert len(rows(whole)) == 5 and whole.err == "", limit
        assert sorted(cli.ok("alerts", "list", "--limit", limit, "--json").json()) == ["items"]
    assert len(rows(cli.ok("alerts", "list"))) == 5


def test_cases_list_says_when_it_stops_at_its_limit(tmp_path):
    cli = Cli(tmp_path)
    with session(cli) as client:
        for number in range(4):
            client.cases.create({"title": "Case %d" % number, "severity": "high"})
    cut = cli.ok("cases", "list", "--limit", "3")
    assert len(rows(cut)) == 3
    assert cut.err == ("note: These are the newest 3 cases; there are more. Raise --limit, "
                       "or narrow with --status.\n")
    assert cli.ok("cases", "list", "--limit", "3", "--json").json()["more"] is True
    whole = cli.ok("cases", "list", "--limit", "4")
    assert len(rows(whole)) == 4 and whole.err == ""
    assert sorted(cli.ok("cases", "list", "--status", "open", "--json").json()) == ["items"]


def remote(tmp_path, *answers):
    """A command line whose server answers from a script."""
    transport = Scripted(*answers)
    cli = Cli(tmp_path, transport_factory=lambda base_url: transport)
    cli.transport = transport
    return cli


def run(cli, *argv):
    return cli.run(*(list(argv) + ["--api-url", API_URL, "--api-key", "tgk_test"]),
                   data_dir=False)


def pages(count):
    """`count` items as a server hands them out: 100 a page, each page but the last
    with the cursor of the next."""
    answers = []
    for first in range(0, count, 100):
        page = {"items": [{"id": "item_%04d" % number, "name": "item %d" % number}
                          for number in range(first, min(count, first + 100))]}
        if first + 100 < count:
            page["next"] = "after-%d" % (first + 99)
        answers.append((200, page))
    return answers


@pytest.mark.parametrize("words, cap, said", [
    (("sinks", "list"), 1000, "note: These are the first 1000 alert destinations; there "
                              "are more. GET /v1/sinks lists them all, page by page.\n"),
    (("lookup", "list"), 1000, "note: These are the first 1000 lookup tables; there are "
                               "more. GET /v1/lookup-tables lists them all, page by "
                               "page.\n"),
    (("connections", "list"), 1000, "note: These are the first 1000 connections; there "
                                    "are more. Narrow with --source-type or --status.\n"),
    (("backfill", "status"), 500, "note: These are the first 500 backfills; there are "
                                  "more. GET /v1/backfills lists them all, page by page.\n"),
], ids=["sinks", "lookup tables", "connections", "backfills"])
def test_a_list_with_a_fixed_cap_says_when_it_stops_there(tmp_path, words, cap, said):
    cut = run(remote(tmp_path / "cut", *pages(cap + 150)), *words)
    assert cut.code == 0 and len(rows(cut)) == cap and cut.err == said, cut.err
    shown = run(remote(tmp_path / "json", *pages(cap + 1)), *(words + ("--json",)))
    assert len(shown.json()["items"]) == cap and shown.json()["more"] is True
    assert shown.err == said
    whole = run(remote(tmp_path / "whole", *pages(cap)), *words)
    assert whole.code == 0 and len(rows(whole)) == cap and whole.err == ""
    exact = run(remote(tmp_path / "exact", *pages(cap)), *(words + ("--json",)))
    assert sorted(exact.json()) == ["items"] and len(exact.json()["items"]) == cap


@pytest.mark.parametrize("words", [("alerts", "list"), ("cases", "list")])
def test_a_list_the_server_made_from_part_of_its_records_is_an_error(tmp_path, words):
    """The server stopped reading at its own bound and says `partial`. That is not an
    empty list: the command fails and prints no "No alert" or "No case"."""
    result = run(remote(tmp_path, (200, {"items": [], "partial": True})), *words)
    assert result.code == 1 and result.out == ""
    assert "not the whole list" in result.err
