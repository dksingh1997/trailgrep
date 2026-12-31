"""What the analyst is told, and what its evidence keeps, of a `run_query` behind `head`.

1,200 events match `msg=*world*`, a filter that is checked event by event; `| head 5`
has its five and the read stops. The model read `matched: 5` in the tool result and the
evidence line of the run said `matched=5`, as for a filter that matches five events.
Both now say that the number is a lower bound. No live model call is made here.
"""

import time

from agent_fakes import VERDICT, calls, final, setup, tool_results, tool_use
from trailgrep.mcp.testing import NOW

EVENTS = 1200       # above the number of values a pattern is looked up for in the index
ROWS = 5            # what `head 5` takes
ROW_CHECKED = "_index=msgs msg=*world*"


def run_with(query):
    app, service, client, request, alert_id = setup([])
    app.engine.add("msgs", [
        {"_time": time.strftime("%Y-%m-%dT%H:%M:%S.000Z", time.gmtime(NOW - 1 - number)),
         "_type": "custom:json", "msg": "hello world %d" % number} for number in range(EVENTS)])
    client.script = [calls(tool_use("run_query", {"query": query, "start": "-30d"})),
                     final(VERDICT)]
    run = service.triage(request, alert_id)
    assert run["status"] == "completed", run
    # The tool result as the model reads it: compact JSON between two lines of wrapping.
    return tool_results(client.requests[-1])[0]["content"], run["result"]["evidence"][0]


def test_the_rows_of_a_head_are_a_lower_bound_for_the_model_and_in_the_evidence():
    told, evidence = run_with("%s | head %d" % (ROW_CHECKED, ROWS))
    assert '"rows_total":%d,' % ROWS in told
    assert '"matched":%d,' % ROWS in told and '"matched_exact":false' in told
    assert "matched=%d, " % ROWS in evidence["result"]
    assert "matched_exact=False" in evidence["result"]
    query, = evidence["queries"]
    assert query["matched"] is None and query["at_least"] == ROWS


def test_a_total_is_a_total_for_the_model_and_in_the_evidence():
    told, evidence = run_with("_index=msgs | head %d" % ROWS)
    assert '"rows_total":%d,' % ROWS in told
    assert '"matched":%d,' % EVENTS in told and "matched_exact" not in told
    assert "matched=%d, " % EVENTS in evidence["result"]
    assert "matched_exact" not in evidence["result"]
    query, = evidence["queries"]
    assert query["matched"] == EVENTS and "at_least" not in query
