"""`meta` of a part of a report whose query stopped at a `head`.

1,200 events match `ecs.user.name=*ser*`, which is checked row by row; `| head 5` has
its five and the read stops. The JSON document carries the query's own `meta`. Its
`matched` was 5 with `more` false, the same as for a filter that matches five events.
It is None now, with `at_least` beside it. The figure of the part is what the query
returns, five, and the run is complete.
"""

import pytest

from test_reports_stage_count import only_block, ran

EVENTS = 1200       # above the number of values a pattern is looked up for in the index
ROWS = 5            # what `head 5` takes
ROW_CHECKED = "ecs.user.name=*ser*"


@pytest.mark.parametrize("kind", ["stat", "table"])
def test_a_part_behind_a_head_carries_that_nobody_counted(kind):
    _, service, _, run, wire, _ = ran("%s | head %d" % (ROW_CHECKED, ROWS), kind=kind,
                                      count=EVENTS)
    block = only_block(service, run)
    assert block["meta"]["matched"] is None and block["meta"]["at_least"] == ROWS
    assert block["meta"]["more"] is False and block["meta"]["partial"] is False
    # Five events is what the query returns: nothing is left out and nothing is marked.
    assert block["incomplete"] is None and block["cut"] is None
    if kind == "stat":
        assert block["data"]["value"] == ROWS and "at_least" not in block["data"]
    assert run["status"] == "delivered" and run["complete"] is True
    assert run["incomplete"] == [] and len(wire.requests) == 1


@pytest.mark.parametrize("query", [
    "* | head 5",                                  # the index counts the filter
    ROW_CHECKED + " | sort n | head 5",            # a sort reads every event
])
def test_a_part_carries_a_total_where_there_is_one(query):
    _, service, _, run, _, _ = ran(query, kind="table", count=EVENTS)
    block = only_block(service, run)
    assert block["meta"]["matched"] == EVENTS and "at_least" not in block["meta"]
    assert run["status"] == "delivered"
