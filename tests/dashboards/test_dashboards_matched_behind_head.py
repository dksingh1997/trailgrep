"""`meta` of a panel whose query stopped at a `head`.

3,000 events match `msg=*ell*`, which is checked row by row; `| head 5` has its five
and the read stops. A panel passes on the query's own `meta`. Its `matched` was 5 with
`more` false, the same as for a filter that matches five events. It is None now, with
`at_least` beside it. What the panel draws is made from the rows, and does not change.
"""

import pytest

from test_dashboards_cut import messages, run_one

EVENTS = 3000
ROWS = 5            # what `head 5` takes
ROW_CHECKED = "msg=*ell*"


@pytest.mark.parametrize("stages", ["| head 5", "| eval x = 1 | head 5"])
def test_a_panel_behind_a_head_passes_on_that_nobody_counted(stages):
    panel = run_one(messages(), "%s %s" % (ROW_CHECKED, stages), "stat")
    meta = panel["meta"]
    assert meta["matched"] is None and meta["at_least"] == ROWS
    assert meta["more"] is False and meta["partial"] is False and panel["partial"] is False
    # The number of the panel is the events the query returns: five, and that is whole.
    assert panel["data"]["value"] == ROWS and "at_least" not in panel["data"]


def test_a_table_behind_a_head_is_whole():
    panel = run_one(messages(), "%s | head %d | fields msg, n" % (ROW_CHECKED, ROWS), "table")
    assert panel["data"]["total_rows"] == ROWS and panel["data"]["truncated"] is False
    assert len(panel["data"]["rows"]) == ROWS
    assert panel["meta"]["matched"] is None and panel["meta"]["at_least"] == ROWS


@pytest.mark.parametrize("query", [
    "_type=t | head 5",                          # the index counts the filter
    ROW_CHECKED + " | sort n | head 5",          # a sort reads every event
    ROW_CHECKED + " | stats count() as events",
])
def test_a_panel_passes_on_a_total_where_there_is_one(query):
    panel = run_one(messages(), query, "table")
    assert panel["meta"]["matched"] == EVENTS and "at_least" not in panel["meta"]
