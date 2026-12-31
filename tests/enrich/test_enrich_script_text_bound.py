"""A transform script and the limit on the text a function makes.

A function of the query language gives null for a text longer than
`TRAILGREP_QUERY_MAX_VALUE_CHARS`. A search reads the null. A script must not go on
with it: it says it writes the value, and a script that silently wrote nothing in its
place would change events at ingest without a word. It stops, and the event is left as
it was, as for a value over the script's own limit.
"""

import pytest

from trailgrep import searchlimits
from trailgrep.ingest.transforms import apply_steps, compile_steps
from trailgrep.query import expr

METADATA = {"rule_id": "r1", "rule": "Test rule", "index": "main", "key": "logs/a.json.gz"}
GROW = "x = concat(x, x, x, x, x, x, x, x)"


def run(source, event, **step):
    steps = compile_steps([dict({"type": "script", "source": source}, **step)])
    return apply_steps(steps, dict(event), METADATA), steps[0].script


def test_a_script_stops_where_a_function_would_not_make_the_text():
    big = {"x": "y" * 40000}
    out, script = run("marker = 1\n%s\n%s\nafter = 1" % (GROW, GROW), big,
                      error_field="script_error")
    assert out == {"x": big["x"],
                   "script_error": "a value written to x is larger than 1048576 bytes"}
    assert script.errors == 1


def test_a_text_within_the_limit_is_written_as_before():
    out, script = run("marker = 1\n%s\nafter = 1" % GROW, {"x": "y" * 40000})
    assert out == {"x": "y" * 320000, "marker": 1, "after": 1}
    assert script.errors == 0


def test_a_value_the_script_gets_another_way_is_written():
    """The function gave null and the expression has an answer for a null: there is a
    value, and nothing is left out."""
    source = 'x = coalesce(concat(x, x, x, x, x, x, x, x, x, x, x, x, x, x, x, x), "short")'
    out, script = run(source, {"x": "y" * 100000})
    assert out == {"x": "short"} and script.errors == 0


def test_a_null_for_another_reason_still_skips_the_assignment():
    out, script = run("a = missing\nb = lower(missing)\nc = 1", {"x": "y"})
    assert out == {"x": "y", "c": 1} and script.errors == 0


def test_a_limit_set_below_the_scripts_own_is_named_for_what_it_is(monkeypatch):
    # The process reads TRAILGREP_QUERY_MAX_VALUE_CHARS once: this is what it then holds.
    monkeypatch.setattr(searchlimits, "_value_chars", 2048)
    out, script = run("marker = 1\n%s" % GROW, {"x": "y" * 1000}, error_field="why")
    assert out == {"x": "y" * 1000,
                   "why": "a text made for x is longer than 2048 characters, "
                          "the most a function makes"}
    assert script.errors == 1


def test_a_refused_text_drops_the_event_when_the_step_says_so():
    steps = compile_steps([{"type": "script", "source": "%s\n%s" % (GROW, GROW),
                            "on_error": "drop"}])
    assert apply_steps(steps, {"x": "y" * 40000}, METADATA) is None
    assert apply_steps(steps, {"x": "small"}, METADATA) == {"x": "small" * 64}


def test_the_count_of_unmade_texts_is_this_threads_own():
    import threading

    before = expr.unmade()
    seen = []

    def other():
        seen.append(expr.unmade())
        run("%s\n%s" % (GROW, GROW), {"x": "y" * 40000})
        seen.append(expr.unmade())

    thread = threading.Thread(target=other)
    thread.start()
    thread.join()
    assert seen == [0, 1]
    assert expr.unmade() == before


@pytest.mark.parametrize("statement", ['if x == "none" { y = 1 }', "y = len(x)"])
def test_a_script_that_makes_no_long_text_never_stops_for_it(statement):
    out, script = run(statement, {"x": "y" * 2000000})
    assert script.errors == 0 and out["x"] == "y" * 2000000
