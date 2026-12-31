"""`meta` of `Client.query` behind a `head`, through the real app.

1,200 events match `msg=*ell*`, which is checked event by event. `| head 5` has its
five and the search stops: `rows.meta["matched"]` was 5 with `more` false, the same as
for a filter that matches five events. It is None now, and `meta["at_least"]` is 5.
"""

import pytest

from trailgrep.sdk import Client, LocalTransport

from sdk_testlib import make_app, stamp

EVENTS = 1200       # above the number of values a pattern is looked up for in the index
ROWS = 5            # what `head 5` takes
ROW_CHECKED = "_index=msgs msg=*ell*"


@pytest.fixture
def client(tmp_path):
    app = make_app(tmp_path)
    app.engine.add("msgs", [{"_time": stamp(number + 1), "_type": "custom:json",
                             "msg": "hello world %d" % number, "n": number}
                            for number in range(EVENTS)])
    yield Client(transport=LocalTransport(app))
    app.close()


def test_query_behind_a_head_has_no_matched_and_says_at_least(client):
    rows = client.query("%s | head %d" % (ROW_CHECKED, ROWS), start="-1h")
    assert len(rows) == ROWS and not rows.is_table
    assert rows.meta["matched"] is None and rows.meta["at_least"] == ROWS
    assert rows.meta["more"] is False and rows.meta["partial"] is False

    table = client.query("%s | head %d | stats count() as events" % (ROW_CHECKED, ROWS),
                         start="-1h")
    assert table == [{"events": ROWS}]
    assert table.meta["matched"] is None and table.meta["at_least"] == ROWS


def test_query_has_the_total_where_there_is_one(client):
    counted = client.query("_index=msgs | head %d" % ROWS, start="-1h")     # the index counts
    assert len(counted) == ROWS and counted.meta["matched"] == EVENTS
    assert "at_least" not in counted.meta
    whole = client.query("%s | sort n | head %d" % (ROW_CHECKED, ROWS), start="-1h")
    assert whole.meta["matched"] == EVENTS and "at_least" not in whole.meta
    cut = client.query(ROW_CHECKED, start="-1h", limit=ROWS)
    assert cut.meta["matched"] == ROWS and cut.meta["more"] is True
    assert "at_least" not in cut.meta


def test_query_iter_behind_a_head_gives_the_rows_and_is_whole(client):
    rows = client.query_iter("%s | head %d" % (ROW_CHECKED, ROWS), start="-1h", poll=0.01)
    assert len(list(rows)) == ROWS and rows.more is False
