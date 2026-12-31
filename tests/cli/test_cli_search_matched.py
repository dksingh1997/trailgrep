"""The last line of `trailgrep query` behind a `head`.

1,200 events match `msg=*ell*`, a filter that is checked event by event. `| head 5` has
its five and the search stops. The line said "5 events, 5 matched", which reads as "the
filter matches five events". It says "at least 5 matched" now, and `--json` has the
answer of the server: `"matched": null` and `"at_least": 5`.
"""

from cli_testlib import Cli, stamp

EVENTS = 1200       # above the number of values a pattern is looked up for in the index
ROWS = 5            # what `head 5` takes
ROW_CHECKED = "_index=msgs msg=*ell*"


def cli_with_messages(tmp_path):
    cli = Cli(tmp_path)
    cli.engine.add("msgs", [{"_time": stamp(number + 1), "_type": "custom:json",
                             "msg": "hello world %d" % number, "n": number}
                            for number in range(EVENTS)])
    return cli


def last_line(result):
    return result.out.splitlines()[-1]


def test_query_behind_a_head_does_not_print_its_rows_as_the_events_that_matched(tmp_path):
    cli = cli_with_messages(tmp_path)
    for stages in ("| head %d" % ROWS, "| eval x = 1 | head %d" % ROWS):
        result = cli.ok("query", "%s %s" % (ROW_CHECKED, stages))
        assert last_line(result).startswith(
            "%d events, at least %d matched, %d scanned, " % (ROWS, ROWS, ROWS)), stages
        assert "error" not in result.err      # one note: how the filter was checked
    table = cli.ok("query", "%s | head %d | stats count() as events" % (ROW_CHECKED, ROWS))
    assert last_line(table).startswith("1 row, at least %d matched, " % ROWS)


def test_query_behind_a_head_prints_the_servers_answer_as_json(tmp_path):
    cli = cli_with_messages(tmp_path)
    for argv in (["--json"], ["--format", "json"]):
        shown = cli.ok("query", "%s | head %d" % (ROW_CHECKED, ROWS), *argv).json()
        assert len(shown["events"]) == ROWS
        meta = shown["meta"]
        assert (meta["matched"], meta["at_least"], meta["more"]) == (None, ROWS, False)


def test_query_prints_a_total_where_there_is_one(tmp_path):
    """The controls: the index counted the filter; the search read to the end; the
    limit cut the result, which the line says with "more not shown"."""
    cli = cli_with_messages(tmp_path)
    counted = cli.ok("query", "_index=msgs | head %d" % ROWS)
    assert last_line(counted).startswith("%d events, %d matched, " % (ROWS, EVENTS))
    whole = cli.ok("query", "%s | sort n | head %d" % (ROW_CHECKED, ROWS))
    assert last_line(whole).startswith("%d events, %d matched, " % (ROWS, EVENTS))
    cut = last_line(cli.ok("query", ROW_CHECKED, "--limit", str(ROWS)))
    assert cut.startswith("%d events, %d matched, " % (ROWS, ROWS)) and "more not shown" in cut
    assert "at_least" not in cli.ok("query", "_index=msgs | head %d" % ROWS, "--json") \
        .json()["meta"]
