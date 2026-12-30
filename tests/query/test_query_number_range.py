"""A number an event holds has the limit of a number a query writes: the largest a float
holds (`lexer._LARGEST`).

The lexer refuses a larger literal. A value in an event had no limit:

- `avg`, `stdev`, `var` and the percentiles ended in an uncaught OverflowError (a 500)
  when one value of the field was a whole number of more than 309 digits, as a number or
  as text, and `sum` of two floats near the limit answered `inf`;
- a numeric text was read with `int()` however long it was: a text of a million digits
  took 6.5 s on Python 3.9.6 in one call that nothing interrupts, and on Python 3.9.14 and
  later `int()` refuses more than 4,300 digits with a ValueError, which was not caught;
- `eval n = n * n`, twenty-two times, made a whole number of millions of digits in 43 s.
"""

import sys
import time

import pytest

from trailgrep.query import parse, run_stages
from trailgrep.query.expr import evaluate
from trailgrep.query.parser import parse_expr
from trailgrep.query.predicate import parse_number

LARGEST = int(sys.float_info.max)       # 309 digits
BEYOND = 10 ** 400


def _rows(text, events):
    return run_stages(list(events), parse("* | " + text).stages).rows


def _value(text, row):
    return evaluate(parse_expr(text), row)


# --------------------------------------------------------------------------- reading


def test_a_whole_number_in_text_is_read_up_to_the_largest_float():
    assert parse_number("1" + "0" * 308) == 10 ** 308
    assert parse_number(str(LARGEST)) == LARGEST
    assert parse_number("-" + str(LARGEST)) == -LARGEST
    assert parse_number(str(LARGEST + 1)) is None
    assert parse_number("-" + str(LARGEST + 1)) is None
    assert parse_number("9" * 309) is None
    assert parse_number("1" * 310) is None
    assert parse_number(str(BEYOND)) is None


def test_zeros_before_a_whole_number_do_not_count_as_its_digits():
    assert parse_number("-" + "0" * 500 + "42") == -42
    assert parse_number("+" + "0" * 400) == 0
    assert parse_number("0" * 400 + str(LARGEST)) == LARGEST
    assert parse_number("0" * 400 + "9" * 309) is None


def test_the_numbers_read_before_are_read_as_before():
    for text, wanted in (("42", 42), ("-7", -7), ("+7", 7), ("007", 7), ("0", 0),
                         ("18446744073709551616", 2 ** 64), ("1.5e3", 1500.0), (".5", 0.5),
                         ("1e308", 1e308), ("9" * 300, int("9" * 300))):
        found = parse_number(text)
        assert found == wanted and type(found) is type(wanted), text
    for text in ("1e400", "-1e400", "abc", "", "1_000", "0x10", " 42", None, 42):
        assert parse_number(text) is None, text


def test_the_digits_of_a_long_number_are_counted_and_not_read():
    """400,000 digits: about a second in `int()` on Python 3.9.6, a ValueError on 3.9.14."""
    text = "7" * 400000
    began = time.monotonic()
    assert parse_number(text) is None
    assert parse_number("-" + text) is None
    assert time.monotonic() - began < 0.5


# --------------------------------------------------------------------------- aggregates


_STATS = "stats sum(n), avg(n), stdev(n), var(n), p50(n), p95(n), count(n)"
_PLAIN = [{"n": 10}, {"n": 20.5}, {"n": "60"}]


@pytest.mark.parametrize("beyond", [str(BEYOND), "9" * 309, "-" + "9" * 309, str(LARGEST + 1)],
                         ids=["text", "309-digits", "negative", "one-more"])
def test_an_aggregate_passes_over_a_text_beyond_the_range_as_over_any_text(beyond):
    """Before: an OverflowError from avg, stdev, var and the percentiles."""
    wanted = _rows(_STATS, _PLAIN)[0]
    found = _rows(_STATS, _PLAIN[:2] + [{"n": beyond}] + _PLAIN[2:])[0]
    assert found[:6] == wanted[:6]
    assert (found[6], wanted[6]) == (4, 3)              # it is counted: it is a value
    grouped = _rows(_STATS + " by k", [dict(event, k="a") for event in _PLAIN] + [{"n": beyond, "k": "a"}])
    assert grouped == [["a"] + wanted[:6] + [4]]


@pytest.mark.parametrize("beyond, middle, high", [(BEYOND, 40.25, None), (-BEYOND, 15.25, 54.075)],
                         ids=["whole", "negative"])
def test_what_cannot_be_worked_out_of_a_whole_number_beyond_the_range_is_null(beyond, middle, high):
    """An event can hold a whole number that no float holds. Its sum is beyond the range,
    and so is every average and deviation it is part of. Before: OverflowError."""
    found = _rows(_STATS, _PLAIN + [{"n": beyond}])[0]
    assert found[:4] == [None, None, None, None]
    assert found[4] == middle                           # between two values that are numbers
    assert found[5] == (None if high is None else pytest.approx(high))
    assert found[6] == 4
    assert _rows("stats sum(n), avg(n)", [{"n": beyond}, {"n": 1.5}, {"n": 2}]) == [[None, None]]
    assert _rows("stats sum(n), avg(n)", [{"n": 1.5}, {"n": beyond}, {"n": 2}]) == [[None, None]]
    assert _rows("stats sum(n), avg(n)", [{"n": [beyond, 1.5, 2]}]) == [[None, None]]


def test_the_smallest_and_largest_of_whole_numbers_are_exact_whatever_their_size():
    """Comparing takes no float: min and max are as they were."""
    assert _rows("stats min(n), max(n)", [{"n": 5}, {"n": BEYOND}, {"n": 30}]) == [[5, BEYOND]]


def test_a_sum_that_leaves_the_range_is_null():
    assert _rows("stats sum(n)", [{"n": 1e308}, {"n": 1e308}]) == [[None]]           # was inf
    assert _rows("stats sum(n)", [{"n": 10 ** 308}, {"n": 10 ** 308}]) == [[None]]
    assert _rows("stats sum(n)", [{"n": -1e308}, {"n": -1e308}]) == [[None]]
    assert _rows("stats sum(n)", [{"n": 1e308}, {"n": 1e308}, {"n": -1e308}, {"n": -1e308}]) == [[None]]
    assert _rows("stats sum(n)", [{"n": 10 ** 308}, {"n": -(10 ** 308)}, {"n": 7}]) == [[7]]


def test_an_average_inside_the_range_is_given_when_its_sum_is_not():
    """Whole numbers add up exactly, so the sum can be beyond what a float holds while the
    average is not. Before: OverflowError."""
    assert _rows("stats avg(n)", [{"n": 10 ** 308}, {"n": 10 ** 308}]) == [[1e308]]
    assert _rows("stats avg(n)", [{"n": 10 ** 308}, {"n": 10 ** 308}, {"n": 1.5}]) == [[None]]
    assert _rows("stats avg(n)", [{"n": 1e308}, {"n": 1e308}]) == [[None]]            # was inf


def test_a_spread_too_large_for_a_float_is_null():
    """The square of a distance from the mean of 1e200 is beyond the range. Before:
    OverflowError."""
    events = [{"n": 1e200}, {"n": -1e200}, {"n": 3e200}]
    assert _rows("stats stdev(n), var(n)", events) == [[None, None]]
    assert _rows("stats stdev(n), var(n)", [{"n": 10 ** 200}, {"n": 3}]) == [[None, None]]
    assert _rows("stats stdev(n)", [{"n": 2}, {"n": 4}, {"n": 4}, {"n": 4}, {"n": 5},
                                    {"n": 5}, {"n": 7}, {"n": 9}])[0][0] == pytest.approx(2.13809, abs=1e-5)


def test_a_percentile_between_two_values_far_apart_is_between_them():
    """The distance between -1e308 and 1e308 is beyond the range; their middle is not."""
    assert _rows("stats p50(n)", [{"n": -1e308}, {"n": 1e308}]) == [[0.0]]
    assert _rows("stats p25(n)", [{"n": -1e308}, {"n": 1e308}])[0][0] == pytest.approx(-5e307, rel=1e-12)
    assert _rows("stats p50(n)", [{"n": -(10 ** 308)}, {"n": 10 ** 308}]) == [[0]]
    assert _rows("stats p50(n)", [{"n": 1}, {"n": 2}, {"n": 4}]) == [[2]]
    assert _rows("stats p50(n)", [{"n": 1}, {"n": 2.5}]) == [[1.75]]


# --------------------------------------------------------------------------- arithmetic


def test_arithmetic_gives_null_beyond_the_range_and_not_a_longer_number():
    assert _value("n * n", {"n": 10 ** 154}) == 10 ** 308
    assert _value("n * n", {"n": 10 ** 155}) is None
    assert _value("n + 1", {"n": LARGEST}) is None
    assert _value("n - 1", {"n": LARGEST}) == LARGEST - 1
    assert _value("0 - n", {"n": LARGEST}) == -LARGEST
    assert _value("0 - n - 1", {"n": LARGEST}) is None
    assert _value("n + 1", {"n": BEYOND}) is None
    assert _value("n / 2", {"n": BEYOND}) is None
    assert _value("n * 0.5", {"n": BEYOND}) is None
    assert _value("tonumber(t)", {"t": str(BEYOND)}) is None
    assert _value("tonumber(t)", {"t": str(LARGEST)}) == LARGEST
    assert _value("abs(n)", {"n": -BEYOND}) is None
    assert _value("json_extract(doc, \"n\")", {"doc": "{\"n\": 1%s}" % ("0" * 400)}) is None


def test_squaring_a_number_over_and_over_ends_in_null():
    """Twelve squarings of 17 were a number of 5,040 digits, twenty-two one of 5 million
    digits that took 43 s."""
    text = "eval m = n" + " | eval m = m * m" * 7
    assert _rows(text + " | fields m", [{"n": 17}]) == [[17 ** 128]]
    began = time.monotonic()
    assert _rows(text + " | eval m = m * m" * 5 + " | fields m", [{"n": 17}]) == [[None]]
    assert time.monotonic() - began < 1


# --------------------------------------------------------------------------- comparing


def test_a_long_run_of_digits_is_compared_and_sorted_as_the_text_it_is():
    """Before: read as a number, for as long as that took (so it was larger than 5), and a
    ValueError on Python 3.9.14. As text it is compared by its characters, as `abc` is."""
    long_text = "1" * 400000
    events = [{"n": long_text, "id": 1}, {"n": 6, "id": 2}, {"n": "8", "id": 3}, {"n": 2, "id": 4}]
    began = time.monotonic()
    assert [row[0] for row in _rows("where n > 5 | fields id", events)] == [2, 3]
    assert [row[0] for row in _rows("sort n | fields id", events)] == [4, 2, 3, 1]
    assert [row[0] for row in _rows("sort -n | fields id", events)] == [1, 3, 2, 4]
    assert _rows("where n == \"%s\" | fields id" % long_text, events) == [[1]]
    assert time.monotonic() - began < 2
