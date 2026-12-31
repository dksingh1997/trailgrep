"""What a query can make of one value is bounded: the text one function makes by
`TRAILGREP_QUERY_MAX_VALUE_CHARS`, and what `eval` and `rex` keep by the memory budget.

Before, neither was. Inside the budgets the API server sets (30 s, 256 MiB), with no
crafted data:

- `eval a = concat(a, a)`, twenty-three times over one event, kept 192 MiB;
- `replace(replace(replace(msg, "a", <100 a>), ...), ...)` on a field of 1,000 characters
  made a text of 1,308 MiB in one expression;
- `mvjoin(tags, msg)` on 10,000 values and a text of 10,000 characters made 96 MiB;
- `eval a = concat(msg, msg, msg, msg) | eval b = concat(a, a)` kept 12 KB for every
  record: 242 MiB for 20,000 events, none of it charged to the budget.

The limit bounds each text, and an expression has as many on the way to its value as it
has function calls. So what one record's expression makes is held against the memory
budget as well, a long text that `min`, `max`, `first` or `last` keeps for a group is
charged, and so is one that `let` binds.
"""

import random
import re
import tracemalloc

import pytest

from trailgrep import searchguard, searchlimits
from trailgrep.engine.fake import FakeEngine
from trailgrep.query import execute, expr, parse, run_stages
from trailgrep.query.errors import QueryError
from trailgrep.query.expr import _substitute_within, compile_expr, evaluate
from trailgrep.query.parser import parse_expr

MIB = 1 << 20
LIMIT = searchlimits.DEFAULT_VALUE_CHARS


def _value(text, row):
    return evaluate(parse_expr(text), row)


def _rows(text, events):
    return run_stages(list(events), parse("* | " + text).stages).rows


def _peak_of(call):
    """The most memory `call` held at one time, in bytes above what was held before it,
    and what it raised (None when it returned)."""
    tracing = tracemalloc.is_tracing()
    if not tracing:
        tracemalloc.start()
    raised = None
    try:
        tracemalloc.reset_peak()
        before = tracemalloc.get_traced_memory()[0]
        try:
            call()
        except Exception as err:  # noqa: BLE001 - the test looks at what it was
            raised = err
        peak = tracemalloc.get_traced_memory()[1]
    finally:
        if not tracing:
            tracemalloc.stop()
    return peak - before, raised


@pytest.fixture
def limit(monkeypatch):
    """Sets the most characters a function may make, as the setting would."""
    def set_to(chars):
        monkeypatch.setattr(searchlimits, "_value_chars", chars)
    return set_to


# --------------------------------------------------------------------------- one function


def test_a_function_gives_null_for_a_text_longer_than_the_limit(limit):
    limit(2000)
    row = {"a": "x" * 1000, "b": "y" * 1000, "c": "z"}
    assert _value("concat(a, b)", row) == "x" * 1000 + "y" * 1000        # 2,000: the limit itself
    assert _value("concat(a, b, c)", row) is None                        # 2,001
    assert _value("len(concat(a, b, c))", row) is None
    assert _value("urlencode(concat(a, \" \", b))", {"a": "/" * 400, "b": "/" * 400}) is None   # 2,403
    assert _value("upper(a)", {"a": "\u00df" * 1001}) is None            # 2,002: SS for each sharp s
    assert _value("strftime(t, f)", {"t": "2026-12-30T10:00:00Z", "f": "%A " * 400}) is None
    assert _value("json_extract(doc, \"k\")", {"doc": "{\"k\": [\"%s\"]}" % ("\u00e9" * 400)}) is None
    assert _value("coalesce(concat(a, b, c), \"none\")", row) == "none"


def test_a_function_hands_on_a_text_of_an_event_however_long_it_is(limit):
    """An event can hold a text longer than the limit. A function that does not make it
    longer gives it back: what is refused is growth, not size."""
    limit(1024)
    long_text = "Error " * 500                                           # 3,000 characters
    row = {"msg": long_text, "tags": [long_text]}
    assert _value("lower(msg)", row) == long_text.lower()
    assert _value("upper(msg)", row) == long_text.upper()
    assert _value("trim(msg)", row) == long_text.strip()
    assert _value("concat(msg)", row) == long_text
    assert _value("concat(msg, \"\")", row) == long_text
    assert _value("tostring(msg)", row) == long_text
    assert _value("substr(msg, 1)", row) == long_text[1:]
    assert _value("replace(msg, \"Error\", \"Fault\")", row) == long_text.replace("Error", "Fault")
    assert _value("replace(msg, \"Error \", \"\")", row) == ""
    assert _value("mvjoin(tags, \", \")", row) == long_text
    assert _value("urldecode(msg)", row) == long_text
    assert _value("coalesce(msg, \"none\")", row) == long_text
    assert _value("if(len(msg) > 5, msg, \"short\")", row) == long_text
    assert _value("concat(msg, \"!\")", row) is None                     # one character longer
    assert _value("replace(msg, \"Error\", \"Errors\")", row) is None
    assert _value("mvjoin(tags, \", \")", {"tags": [long_text, "x"]}) is None


def test_doubling_a_text_over_and_over_does_not_grow_past_the_limit():
    """16 characters doubled twenty-three times were 128 million characters, kept. The
    seventeenth doubling is null now, and `concat` of nulls is the empty text."""
    text = "head 1 | eval a = \"0123456789abcdef\"" + " | eval a = concat(a, a)" * 23

    def run():
        with searchguard.budget(30), searchlimits.budget(256 * MIB, 50000):
            return run_stages([{"n": 1}], parse("* | " + text + " | fields a").stages).rows

    peak, raised = _peak_of(run)
    assert raised is None
    assert run() == [[""]]
    assert peak < 8 * MIB, "held %.1f MiB" % (peak / float(MIB))
    sixteen = "head 1 | eval a = \"0123456789abcdef\"" + " | eval a = concat(a, a)" * 16 + " | fields a"
    assert _rows(sixteen, [{"n": 1}]) == [["0123456789abcdef" * 65536]]   # 1,048,576: the limit


def test_a_replacement_is_measured_before_it_is_made():
    """Three nested replacements of a for 100 a on 1,000 characters are a text of a
    thousand million characters. Before: 1,308 MiB at the second level alone."""
    wide = "a" * 100
    inner = "msg"
    for _ in range(3):
        inner = "replace(%s, \"a\", \"%s\")" % (inner, wide)
    row = {"msg": "a" * 1000}
    peak, raised = _peak_of(lambda: _value(inner, row))
    assert raised is None and _value(inner, row) is None
    assert peak < 4 * MIB, "held %.1f MiB" % (peak / float(MIB))
    assert _value("replace(msg, \"a\", \"%s\")" % wide, row) == "a" * 100000
    assert _value("len(replace(replace(msg, \"a\", \"%s\"), \"a\", \"aaaaaaaaaa\"))" % wide, row) == 1000000
    assert _value("replace(replace(msg, \"a\", \"%s\"), \"a\", \"aaaaaaaaaaa\")" % wide, row) is None


def test_a_replacement_that_names_a_group_is_measured_as_well(limit):
    limit(4096)
    row = {"msg": "key=value " * 100}                                    # 1,000 characters
    assert _value("replace(msg, \"(\\\\w+)=(\\\\w+)\", \"\\\\2=\\\\1\")", row) == "value=key " * 100
    assert _value("replace(msg, \"(\\\\w+)=(\\\\w+)\", \"\\\\1=\\\\1\\\\1\\\\2\")", row) == "key=keykeyvalue " * 100
    grown = "replace(msg, \"(?P<k>\\\\w+)=\", \"\\\\g<k>\\\\g<k>\\\\g<k>\\\\g<k>\\\\g<k>\\\\g<k>\\\\g<k>\\\\g<k>\\\\g<k>\\\\g<k>\\\\g<k>\\\\g<k>=\")"
    assert _value(grown, row) is None                                    # 4,300 characters
    assert _value("replace_first(msg, \"(?P<k>\\\\w+)=\", \"\\\\g<k>\\\\g<k>=\")", row) == "keykey=value " + "key=value " * 99
    with pytest.raises(QueryError, match="bad replacement"):
        _value("replace(msg, \"(\\\\w+)=\", \"\\\\7\")", row)


@pytest.mark.parametrize("seed", range(20))
def test_a_measured_replacement_is_the_replacement(seed):
    """The path that measures gives what `re.sub` gives, empty matches and all."""
    rng = random.Random(seed)
    patterns = ["a", "a*", "(a)|(b)", "x*", "(\\w)(\\w)?", "", "b+", "(?P<n>[ab])c?", "\\b", "(a)(x)?"]
    templates = ["", "-", "\\1", "[\\g<0>]", "\\1\\1", "\\n", "<\\g<1>>", "z"]
    for _ in range(40):
        text = "".join(rng.choice("abc x") for _ in range(rng.randint(0, 12)))
        pattern = re.compile(rng.choice(patterns))
        template = rng.choice(templates)
        for count in (0, 1):
            try:
                wanted = pattern.sub(template, text, count=count)
            except (re.error, IndexError):
                with pytest.raises((re.error, IndexError)):
                    _substitute_within(pattern, template, text, count)
                continue
            assert _substitute_within(pattern, template, text, count) == wanted, (pattern.pattern, template, text, count)


def test_joining_the_values_of_a_field_is_measured_before_it_is_made():
    """10,000 values joined by a text of 10,000 characters are 100 million characters."""
    row = {"tags": ["t"] * 10000, "msg": "m" * 10000}
    peak, raised = _peak_of(lambda: _value("mvjoin(tags, msg)", row))
    assert raised is None and _value("mvjoin(tags, msg)", row) is None
    assert peak < 4 * MIB, "held %.1f MiB" % (peak / float(MIB))
    assert _value("mvjoin(tags, \", \")", row) == ", ".join(["t"] * 10000)
    assert _value("len(mvjoin(tags, \"y\"))", {"tags": ["x" * 1023] * 1024}) == LIMIT - 1
    assert _value("mvjoin(tags, \"yy\")", {"tags": ["x" * 1023] * 1024}) is None


# --------------------------------------------------------------------------- what is kept


def _events(count):
    return [{"n": i, "msg": "event %06d " % i + "m" * 3000} for i in range(count)]


def test_what_eval_keeps_is_charged_to_the_memory_budget():
    """12 KB for each of 3,000 records is 36 MiB: more than a budget of 16 MiB."""
    plan = parse("* | eval a = concat(msg, msg, msg, msg) | stats count()")

    def run():
        with searchlimits.budget(16 * MIB, 50000):
            run_stages(_events(3000), plan.stages)

    peak, raised = _peak_of(run)
    assert isinstance(raised, searchlimits.LimitExceeded) and "memory" in str(raised)
    assert peak < 32 * MIB, "held %.1f MiB under a budget of 16 MiB" % (peak / float(MIB))
    with searchlimits.budget(64 * MIB, 50000):
        assert run_stages(_events(3000), plan.stages).rows == [[3000]]


def test_what_eval_keeps_in_a_table_is_charged_as_well():
    plan = parse("* | stats count() by n, msg | eval a = concat(msg, msg, msg, msg) | stats count()")
    with pytest.raises(searchlimits.LimitExceeded, match="memory"):
        with searchlimits.budget(40 * MIB, 50000):
            run_stages(_events(3000), plan.stages)


def test_what_rex_keeps_is_charged_to_the_memory_budget():
    """Four groups that each take nearly the whole text: 12 KB for each record."""
    plan = parse("* | rex field=msg \"(?=.(?P<a>.*))(?=..(?P<b>.*))(?=...(?P<c>.*))....(?P<d>.*)\" | stats count()")
    with pytest.raises(searchlimits.LimitExceeded, match="memory"):
        with searchlimits.budget(16 * MIB, 50000):
            run_stages(_events(3000), plan.stages)
    short = parse("* | rex field=msg \"event (?P<number>\\d+)\" | stats dc(number)")
    with searchlimits.budget(MIB, 50000):
        assert run_stages(_events(3000), short.stages).rows == [[3000]]


@pytest.mark.parametrize("text", [
    "eval a = msg", "eval a = coalesce(msg, \"none\")", "eval a = if(n > 5, msg, \"few\")",
    "eval a = case(n > 5, msg, \"few\")", "eval a = lower(substr(msg, 0, 12))", "eval a = n * 2",
    "eval a = len(lower(msg))", "where len(concat(msg, msg)) > 5", "eval a = split(substr(msg, 0, 12), \" \")",
])
def test_what_was_there_before_and_what_is_small_is_not_charged(text):
    """A value an event already holds takes no more memory when `eval` names it again, a
    text made on the way to a number is gone at once, and a value the size of an ordinary
    field is bounded by the events a search reads, as those are."""
    plan = parse("* | %s | stats count()" % text)
    with searchlimits.budget(MIB, 50000):
        assert run_stages(_events(3000), plan.stages).rows == [[3000]]


def test_a_list_that_eval_keeps_is_charged_by_what_it_holds():
    plan = parse("* | eval parts = split(msg, \"m\") | stats count()")       # 3,001 texts a record
    with pytest.raises(searchlimits.LimitExceeded, match="memory"):
        with searchlimits.budget(16 * MIB, 50000):
            run_stages(_events(3000), plan.stages)


FOUR = "concat(msg, msg, msg, msg)"                                      # 12 KB of a record's 3 KB


@pytest.mark.parametrize("text", [
    "eval a = if(n >= 0, %s, \"none\")" % FOUR, "eval a = coalesce(nothing, %s)" % FOUR,
    "eval a = case(n < 0, \"none\", %s)" % FOUR, "eval a = case(n >= 0, %s, \"none\")" % FOUR,
    "eval a = mvindex(split(concat(msg, \"|\", msg, msg, msg, msg), \"|\"), 1)",
])
def test_what_eval_keeps_is_charged_when_a_choice_or_a_list_stands_between(text):
    """`if`, `coalesce` and `case` give one of their arguments as it is, and `mvindex` one
    value of a list: what `eval` keeps was made one call further in."""
    plan = parse("* | %s | stats count()" % text)
    with pytest.raises(searchlimits.LimitExceeded, match="memory"):
        with searchlimits.budget(16 * MIB, 50000):
            run_stages(_events(3000), plan.stages)
    with searchlimits.budget(64 * MIB, 50000):
        assert run_stages(_events(3000), plan.stages).rows == [[3000]]


@pytest.mark.parametrize("aggregate", ["max", "min", "first", "last"])
def test_a_long_text_that_an_aggregate_keeps_for_a_group_is_charged(aggregate):
    """One text for each group, and a search may have fifty thousand groups: 12 KB for
    each of 3,000 is 36 MiB."""
    plan = parse("* | stats %s(%s) by n" % (aggregate, FOUR))
    with pytest.raises(searchlimits.LimitExceeded, match="memory"):
        with searchlimits.budget(16 * MIB, 50000):
            run_stages(_events(3000), plan.stages)
    with searchlimits.budget(64 * MIB, 50000):
        assert len(run_stages(_events(3000), plan.stages).rows) == 3000


def test_an_aggregate_is_charged_for_what_it_keeps_and_not_for_what_it_sees():
    """One group keeps one text however many records it sees, and a field of an event is
    the event's own: neither takes memory that the events do not."""
    with searchlimits.budget(4 * MIB, 50000):
        one = run_stages(_events(3000), parse("* | stats max(%s), min(%s), first(%s), last(%s)"
                                              % (FOUR, FOUR, FOUR, FOUR)).stages).rows
        assert [len(value) for value in one[0]] == [12052] * 4
        own = run_stages(_events(3000), parse("* | stats max(msg), min(msg), first(msg), last(msg) by n").stages)
        assert len(own.rows) == 3000


START = 1798624800      # 2026-12-30T10:00:00Z


def test_what_a_query_binds_with_let_is_charged():
    """A bound value stays for as long as the query runs, and a query may bind as many as
    it likes: forty texts of a million characters, each within the limit."""
    engine = FakeEngine()
    engine.create_index("t")
    engine.add("t", [{"_time": "2026-12-30T10:01:00Z", "n": 1}])
    doubled = "let a0 = \"%s\"; " % ("x" * 1000) + "".join(
        "let a%d = concat($a%d, $a%d); " % (i, i - 1, i - 1) for i in range(1, 11))
    forty = "".join("let b%d = concat($a10, \"%d\"); " % (i, i) for i in range(40))
    query = parse(doubled + forty + "_index=t | stats count()")

    def run():
        with searchlimits.budget(16 * MIB, 50000):
            return execute(query, engine, START - 3600, START + 86400).rows

    peak, raised = _peak_of(run)
    assert isinstance(raised, searchlimits.LimitExceeded) and "memory" in str(raised)
    assert peak < 24 * MIB, "held %.1f MiB under a budget of 16 MiB" % (peak / float(MIB))
    with searchlimits.budget(64 * MIB, 50000):
        assert execute(query, engine, START - 3600, START + 86400).rows == [[1]]


# --------------------------------------------------------------------------- what is held on the way


def _field(chars):
    return "abcdefghij" * (chars // 10)


def test_what_an_expression_makes_on_the_way_is_held_against_the_memory_budget():
    """Each text is within the limit, and a query can ask for as many as it likes: forty
    copies of a field of 300,000 characters are 12 MiB that nothing counted. The search
    ends now when one record's expression has made more than the budget has left."""
    row = {"a": _field(300000)}
    tree = parse_expr("len(concat(%s))" % ", ".join(["lower(a)", "upper(a)"] * 20))

    def run():
        with searchlimits.budget(4 * MIB, 50000):
            return evaluate(tree, row)

    peak, raised = _peak_of(run)
    assert isinstance(raised, searchlimits.LimitExceeded) and "memory" in str(raised)
    assert peak < 6 * MIB, "held %.1f MiB under a budget of 4 MiB" % (peak / float(MIB))
    with searchlimits.budget(64 * MIB, 50000):
        assert evaluate(tree, row) is None         # too long for one text, and no more than that
    assert evaluate(tree, row) is None             # outside a search nothing is counted


def test_what_one_record_held_is_gone_at_the_next():
    """Four texts of 300,000 characters for each of fifty records, under a budget of four
    MiB: no record's expression holds more than 1.2 MiB."""
    msg = _field(300000)
    events = [{"n": i, "msg": msg} for i in range(50)]
    plan = parse("* | where len(concat(lower(msg), \"\")) + len(upper(msg)) + len(substr(msg, 1)) > 5"
                 " | stats count()")
    with searchlimits.budget(4 * MIB, 50000):
        assert run_stages(events, plan.stages).rows == [[50]]


def test_the_same_record_again_and_another_expression_start_from_nothing():
    row = {"a": _field(300000)}
    twice = compile_expr(parse_expr("len(lower(a)) + len(upper(a))"))
    with searchlimits.budget(MIB, 50000):
        for _ in range(100):
            assert twice(row, None) == 600000
    # Twenty aggregates of one stage, each an expression of its own, on the same record.
    aggregates = ", ".join("max(len(lower(substr(msg, %d))))" % i for i in range(1, 21))
    with searchlimits.budget(4 * MIB, 50000):
        rows = run_stages([{"msg": _field(300000)}], parse("* | stats " + aggregates).stages).rows
    assert rows == [[300000 - i for i in range(1, 21)]]


def test_a_text_that_is_handed_on_is_not_held():
    """`tostring` of a text, `trim` of a text with nothing to trim and `substr` from the
    start give the text they were given: sixty of them make nothing."""
    row = {"a": _field(300000), "n": 1}
    handed = parse_expr("in(n, %s)" % ", ".join(["tostring(a)", "trim(a)", "substr(a, 0)"] * 20))
    with searchlimits.budget(MIB, 50000):
        assert evaluate(handed, row) is False
    made = parse_expr("in(n, %s)" % ", ".join(["lower(a)"] * 60))
    with pytest.raises(searchlimits.LimitExceeded):
        with searchlimits.budget(MIB, 50000):
            evaluate(made, row)


def test_a_list_that_split_makes_is_held_by_what_its_parts_weigh():
    """A list weighs more than the text it was made of: every part is a text of its own.
    Thirty lists of 100,000 parts are 177 MiB, from a field of 300,000 characters."""
    row = {"a": "ab," * 100000, "n": 1}
    tree = parse_expr("in(n, %s)" % ", ".join(["split(a, \",\")"] * 30))

    def run():
        with searchlimits.budget(16 * MIB, 50000):
            return evaluate(tree, row)

    peak, raised = _peak_of(run)
    assert isinstance(raised, searchlimits.LimitExceeded) and "memory" in str(raised)
    assert peak < 24 * MIB, "held %.1f MiB under a budget of 16 MiB" % (peak / float(MIB))
    with searchlimits.budget(MIB, 50000):          # a few short parts are not worth a count
        assert evaluate(parse_expr("mvcount(split(a, \".\"))"), {"a": "h7.example.com"}) == 3


def test_making_a_long_text_is_a_look_at_the_deadline():
    """The stages look at the deadline every 1,024 records, which says little when one
    record's expression works on texts of a million characters."""
    looks = []

    def gone():
        looks.append(1)
        return len(looks) > 8

    tree = parse_expr("len(concat(a, a))")
    with searchguard.budget(30, gone):
        opened = len(looks)
        for _ in range(5):
            assert evaluate(tree, {"a": "x" * 100}) == 200        # short: no look
        assert len(looks) == opened
        for _ in range(5):
            assert evaluate(tree, {"a": "x" * 600}) == 1200       # 1,200 characters: a look each
        assert len(looks) == opened + 5
        with pytest.raises(searchguard.SearchCancelled):          # and not a null in its place
            for _ in range(5):
                evaluate(tree, {"a": "x" * 600})


def test_every_function_is_known_to_make_a_text_or_not():
    """A function that is added says which it is: what makes a text is measured, held and
    charged, and the rest is not looked at."""
    hands_on = {"if", "coalesce", "case", "mvindex"}
    no_text = {"isnull", "len", "contains", "startswith", "endswith", "match", "tonumber", "round",
               "abs", "floor", "ceil", "cidrmatch", "now", "in", "sha256", "md5", "entropy",
               "mvcount", "is_private_ip", "time_bucket", "to_epoch"}
    assert set(expr._TABLE) == expr.MAKERS | hands_on | no_text
    assert not expr.MAKERS & (hands_on | no_text) and not hands_on & no_text
    assert expr._MEASURED <= expr.MAKERS
    long_text = "2026-12-30T10:00:00Z " * 500
    for name in sorted(no_text):
        low, high = expr._TABLE[name][1], expr._TABLE[name][2]
        for count in range(low, (high if high is not None else low + 2) + 1):
            value = expr.FUNCTIONS[name](*[long_text] * count)
            assert not isinstance(value, (str, list)) or len(value) <= 64, (name, count)


# --------------------------------------------------------------------------- the setting


def test_the_limit_is_a_setting_with_a_range():
    read = searchlimits.read_value_chars
    name = searchlimits.VALUE_CHARS_SETTING
    assert name == "TRAILGREP_QUERY_MAX_VALUE_CHARS"
    assert read({}) == read({name: ""}) == read({name: "  "}) == 1048576
    assert read({name: "1024"}) == 1024 and read({name: " 65536 "}) == 65536
    assert read({name: "1073741824"}) == 1073741824
    for bad in ("1023", "0", "-1", "1073741825", "64k", "1e6", "4096.0", "many", "9" * 40):
        with pytest.raises(ValueError) as caught:
            read({name: bad})
        assert str(caught.value).startswith(
            "TRAILGREP_QUERY_MAX_VALUE_CHARS must be a whole number between 1024 and 1073741824")


def test_the_limit_is_read_from_the_environment_once(monkeypatch):
    monkeypatch.setattr(searchlimits, "_value_chars", None)
    monkeypatch.setenv("TRAILGREP_QUERY_MAX_VALUE_CHARS", "2048")
    assert searchlimits.max_value_chars() == 2048
    assert _value("concat(a, a)", {"a": "x" * 1024}) == "x" * 2048
    assert _value("concat(a, a, \"!\")", {"a": "x" * 1024}) is None
    monkeypatch.setenv("TRAILGREP_QUERY_MAX_VALUE_CHARS", "4096")
    assert searchlimits.max_value_chars() == 2048                        # the process has read it


def test_a_setting_that_cannot_be_used_is_said_and_not_taken_for_a_null(monkeypatch):
    """A process that did not check its settings when it started (the server does) says so
    at the first text that needs the limit, in the words of the setting."""
    monkeypatch.setattr(searchlimits, "_value_chars", None)
    monkeypatch.setenv("TRAILGREP_QUERY_MAX_VALUE_CHARS", "plenty")
    assert _value("concat(a, a)", {"a": "x" * 100}) == "x" * 200         # short: not asked for
    for text in ("concat(a, a)", "mvjoin(a, a)", "replace(a, \"x\", \"xy\")"):
        with pytest.raises(QueryError, match="TRAILGREP_QUERY_MAX_VALUE_CHARS must be a whole number"):
            _value(text, {"a": "x" * 5000})


def test_the_server_refuses_to_start_with_a_setting_that_cannot_be_used(tmp_path):
    """The server's settings declare the variable, with the default and the range the
    reader has, so a value that cannot be used stops the server when it starts."""
    from trailgrep.server import config
    name, kind, default = "query_max_value_chars", "int", searchlimits.DEFAULT_VALUE_CHARS
    assert config.SETTINGS[name][:2] == (kind, default)
    assert config._RANGES[name] == (searchlimits.MIN_VALUE_CHARS, searchlimits.MOST_VALUE_CHARS)
    assert "TRAILGREP_" + name.upper() == searchlimits.VALUE_CHARS_SETTING
    assert config.load_config({})[name] == default
    assert config.load_config({searchlimits.VALUE_CHARS_SETTING: "4096"})[name] == 4096
    for bad, said in (("12", "must be between 1024 and 1073741824, not 12"),
                      ("plenty", "must be a whole number, not 'plenty'")):
        with pytest.raises(config.ConfigError) as caught:
            config.load_config({searchlimits.VALUE_CHARS_SETTING: bad})
        assert str(caught.value) == "query_max_value_chars (TRAILGREP_QUERY_MAX_VALUE_CHARS) " + said
        with pytest.raises(ValueError):
            searchlimits.read_value_chars({searchlimits.VALUE_CHARS_SETTING: bad})
    # Every process that runs a query reads it from its own environment: not from the file.
    assert name in config.ENVIRONMENT_ONLY
    path = tmp_path / "trailgrep.yaml"
    path.write_text("query_max_value_chars: 4096\n", encoding="utf-8")
    with pytest.raises(config.ConfigError, match="cannot be set in the config file"):
        config.load_config({"TRAILGREP_CONFIG": str(path)})
