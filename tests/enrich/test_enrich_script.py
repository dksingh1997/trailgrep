"""The transform language: what it does, where it stops, and every way out we could
think of trying."""

import builtins
import copy
import os
import sys
import time

import pytest

pytest.importorskip("trailgrep.query.parser")
pytest.importorskip("trailgrep.query.expr")

from trailgrep.enrich import exprs                                        # noqa: E402
from trailgrep.enrich.script import (MAX_BLOCK_DEPTH, MAX_SOURCE_BYTES, MAX_STATEMENTS,  # noqa: E402
                                  ScriptError, compile_script)
from trailgrep.ingest.transforms import TransformError, apply_steps, compile_steps  # noqa: E402

METADATA = {"rule_id": "r1", "rule": "Test rule", "index": "main", "key": "logs/a.json.gz"}


def run(source, event, **options):
    """Run a script over an event; returns the event, or None when it was dropped."""
    result, reason = compile_script(source, **options).run(event)
    assert reason is None, reason
    return result


def error(source):
    with pytest.raises(ScriptError) as caught:
        compile_script(source)
    return caught.value


# -- statements ------------------------------------------------------------------------


def test_assignment_computes_fields_from_expressions():
    out = run('''
        user = lower(coalesce(actor.email, actor.name))
        total = bytes_in + bytes_out
        big = total > 100
        client.geo.country = "NL"
        label = concat(user, ":", tostring(total))
    ''', {"actor": {"name": "Alice"}, "bytes_in": 70, "bytes_out": 50})
    assert out == {"actor": {"name": "Alice"}, "bytes_in": 70, "bytes_out": 50, "user": "alice",
                   "total": 120, "big": True, "client": {"geo": {"country": "NL"}},
                   "label": "alice:120"}


def test_a_null_result_leaves_the_field_as_it_was():
    assert run("n = tonumber(raw)", {"raw": "abc", "n": "kept"}) == {"raw": "abc", "n": "kept"}
    assert run("n = missing", {}) == {}
    assert run("n = 1 / 0", {"n": 5}) == {"n": 5}


def test_del_and_rename():
    out = run('''
        del debug, request.body, not_there
        rename src_ip source.ip
        rename old to new
        rename absent to nowhere
    ''', {"debug": True, "request": {"body": "x", "id": 7}, "src_ip": "198.51.100.7", "old": 1})
    assert out == {"request": {"id": 7}, "source": {"ip": "198.51.100.7"}, "new": 1}
    # A top-level key that contains a dot is found by its dotted name.
    assert run("rename user.name who", {"user.name": "alice"}) == {"who": "alice"}
    assert run("del user.name", {"user.name": "alice", "x": 1}) == {"x": 1}


def test_drop_and_drop_if():
    assert run('drop if level == "debug"', {"level": "debug"}) is None
    assert run('drop if level == "debug"', {"level": "info"}) == {"level": "info"}
    assert run("drop", {"a": 1}) is None
    # Nothing after a drop runs; a failed or null condition does not drop.
    assert run("drop if tonumber(x) > 5", {"x": "abc"}) == {"x": "abc"}
    assert run("a = 1\ndrop\nb = 2", {}) is None


def test_if_else_chains():
    source = '''
        if status >= 500 {
            severity = "high"
        } else if status >= 400 {
            severity = "medium"
        } else {
            severity = "low"
        }
    '''
    assert run(source, {"status": 503})["severity"] == "high"
    assert run(source, {"status": 404})["severity"] == "medium"
    assert run(source, {"status": 200})["severity"] == "low"
    assert run(source, {})["severity"] == "low"
    nested = '''
        if a { if b { r = "both" } else { r = "only a" } } else { r = "neither" }
        if a {
            drop if c
        }
    '''
    assert run(nested, {"a": 1, "b": 1})["r"] == "both"
    assert run(nested, {"a": 1})["r"] == "only a"
    assert run(nested, {})["r"] == "neither"
    assert run(nested, {"a": 1, "c": 1}) is None
    # No else, a false condition, an empty block.
    assert run("if a { x = 1 }", {}) == {}
    assert run("if a { }\ny = 2", {"a": 1}) == {"a": 1, "y": 2}


def test_comments_semicolons_and_layout():
    out = run('''# a comment on its own line
        a = 1   # a comment after a statement
        b = 2; c = 3 ;
        d = "a # inside a string is not a comment; neither is this ;"
        e = (1 +
             2)        # an open parenthesis continues on the next line
        f = 1 +
            2          # so does an operator at the end of the line
        if a == 1 { g = 1; h = 2 }
    ''', {})
    assert out == {"a": 1, "b": 2, "c": 3,
                   "d": "a # inside a string is not a comment; neither is this ;",
                   "e": 3, "f": 3, "g": 1, "h": 2}
    assert run("a=1\r\nb=2\r\n", {}) == {"a": 1, "b": 2}


def test_field_names_that_look_like_keywords():
    out = run('drop = 1\nif_x = 2\ndel_me = 3\nrename = "r"\ndelete.flag = 4\n`odd name` = 5', {})
    assert out == {"drop": 1, "if_x": 2, "del_me": 3, "rename": "r", "delete": {"flag": 4},
                   "odd name": 5}
    assert run('if drop == 1 { ok = true }', {"drop": 1})["ok"] is True


def test_time_is_the_only_reserved_field_a_script_may_set():
    assert run("_time = started", {"started": "2026-12-20T10:00:00Z"})["_time"] == \
        "2026-12-20T10:00:00.000Z"
    assert run("_time = started", {"started": 1797760800})["_time"] == "2026-12-20T10:00:00.000Z"
    # A value that is not a time leaves the time alone.
    assert run("_time = started", {"started": "soon", "_time": "kept"})["_time"] == "kept"
    for source in ("_id = 1", "_raw = 1", "_all.x = 1", "del _time", "del _raw",
                   "rename a _index", "rename _time t", "_ = 1", "__class__ = 1"):
        assert "reserved" in str(error(source)), source
    # Reading reserved fields is fine.
    assert run("copy = _raw", {"_raw": "line"})["copy"] == "line"


# -- errors carry a line and a column --------------------------------------------------


@pytest.mark.parametrize("source,line,column,message", [
    ("a = ", 1, 5, "expected an expression"),
    ("a = 1\nb = = 2", 2, 5, "expected a value"),
    ("a = 1\n\n   c = nosuch(1)", 3, 8, "unknown function"),
    ("a = (1 + 2", 1, 11, ""),
    ("a = 1 + 2)", 1, 10, "closes nothing"),
    ("if a { b = 1", 1, 13, "never closed"),
    ("a = 1\n}", 2, 1, "closes nothing"),
    ("if a\n  b = 1", 1, 5, "expected `{` after the condition, found the end of the line"),
    ("if a { b = 1 } else b = 2", 1, 21, "expected `{` after `else`"),
    ("else { a = 1 }", 1, 1, "`else` without an `if`"),
    ("a 1", 1, 3, "expected `=` after the field name a"),
    ("a == 1", 1, 3, "expected `=` after the field name a"),
    ("a = 1 b = 2", 1, 7, "expected an operator or the end of the expression"),
    ("del a b", 1, 7, "expected the end of the statement"),
    ("del", 1, 4, "expected a field name after `del`"),
    ("del a,", 1, 7, "expected a field name after `,`"),
    ("rename a", 1, 9, "expected the new name"),
    ("rename a to ", 1, 13, "expected the new name"),
    ("a = 'unclosed", 1, 5, ""),
    ("  a..b = 1", 1, 4, "expected `=` after the field name a"),
    ("a = 1\nb = match(x, \"(\")", 2, 5, "regular expression"),
    ("x = $name", 1, 5, "bindings exist only in queries"),
    ("= 5", 1, 1, "expected a statement"),
    ("5 = a", 1, 1, ""),
    ("a = (1 # c\n)", 1, 8, "comment cannot be inside parentheses"),
])
def test_parse_errors_say_where(source, line, column, message):
    found = error(source)
    assert (found.line, found.column) == (line, column), str(found)
    assert message in found.message, str(found)
    assert str(found).startswith("line %d, column %d: " % (line, column))


def test_script_step_error_names_the_step_and_the_place():
    with pytest.raises(TransformError, match=r"step 2 \(script\): line 2, column 5: "):
        compile_steps([{"type": "add_field", "field": "a", "value": 1},
                       {"type": "script", "source": "a = 1\nb = "}])


@pytest.mark.parametrize("source,message", [
    ("", "'source' must be text"),
    ("   \n# only a comment\n", "the script has no statements"),
    (5, "'source' must be text"),
    (None, "missing 'source'"),
    (["a = 1"], "'source' must be text"),
])
def test_script_step_refuses_a_script_that_is_not_one(source, message):
    spec = {"type": "script", "source": source}
    if source is None:
        del spec["source"]
    with pytest.raises(TransformError, match=r"step 1 \(script\): .*" + message):
        compile_steps([spec])


@pytest.mark.parametrize("change,message", [
    ({"max_ms": 0}, "'max_ms' must be at least"),
    ({"max_ms": 10 ** 9}, "'max_ms' must be at most"),
    ({"max_ms": "fast"}, "'max_ms' must be a number"),
    ({"on_error": "raise"}, "'on_error' must be one of"),
    ({"error_field": "_error"}, "reserved"),
    ({"language": "python"}, "unknown option 'language'"),
    ({"allow_python": True}, "unknown option 'allow_python'"),
])
def test_script_step_refuses_bad_options(change, message):
    with pytest.raises(TransformError, match=r"step 1 \(script\): .*" + message):
        compile_steps([dict({"type": "script", "source": "a = 1"}, **change)])


# -- there is no way out ---------------------------------------------------------------

ESCAPES = [
    # Python statements
    "import os", "from os import system", "import os; os.system('id')", "exec('1')",
    "while true { a = 1 }", "for x in items { a = x }", "loop { a = 1 }", "def f() { a = 1 }",
    "fn f() { a = 1 }", "lambda: 1", "return 1", "goto start", "with open('x') as f { a = 1 }",
    "class A { }", "try { a = 1 }", "raise 1", "assert 1", "global a", "print(1)",
    # Python builtins and dunders as functions
    "a = __import__('os')", "a = eval('1+1')", "a = exec('x=1')", "a = open('/etc/hosts')",
    "a = getattr(x, 'y')", "a = globals()", "a = locals()", "a = vars()", "a = dir()",
    "a = compile('1', 'f', 'eval')", "a = type(x)", "a = str(x)", "a = print(x)",
    "a = input()", "a = breakpoint()", "a = exit()", "a = system('id')", "a = popen('id')",
    "a = os.system('id')", "a = subprocess.run('id')", "a = sys.exit(1)",
    "a = importlib.import_module('os')", "a = chr(65)", "a = setattr(a, 'b', 1)",
    "a = env('HOME')", "a = getenv('HOME')", "a = read_file('/etc/hosts')", "a = file('x')",
    "a = http_get('http://example.com')", "a = shell('id')", "a = lookup('t', x)",
    # calling the result of something, methods, attributes of values
    "a = x.upper()", "a = x.__class__()", "a = ''.join(x)", "a = x.__class__.__mro__()",
    "a = lower(x)(1)", "a = (lower)(x)", "a = x()", "a = \"\".__class__",
    "a = ().__class__.__bases__[0].__subclasses__()", "a = lower.__globals__['os']",
    # indexing, slicing, comprehensions, literals of other languages
    "a = x[0]", "a = x[1:2]", "a = x['key']", "a = [1, 2]", "a = {1: 2}", "a = {\"k\": 1}",
    "a = [y for y in x]", "a = (y for y in x)", "a = {y for y in x}", "a = x if y else z",
    "a = lambda x: 1", "a = f'{x}'", "a = b'bytes'", "a = 1 if 1 else 2", "a = *x", "a = **x",
    "a = x ** 9999999", "a = 1 << 9999", "a = x @ y", "a = x := 1", "a = x // 2 ... 3",
    "a = `ls`()", "a = $(ls)", "a = ${HOME}", "a = %{IP}", "a = <script>", "a = x -> y",
    "a = x; import os", "a = 1\nimport os", "a = 1 # c\nexec('x')",
    # query-only parts of the expression language
    "a = $var", "a = toscalar(search x)", "a = x in lookuptable(\"t\")", "a = x in $set",
    "a = x in (search y)", "a = lookuptable(\"t\")", "a = search index=main", "a = x | stats count",
    "a = eval(x)", "a = let(x, 1)",
    # assigning to things that are not fields
    "lower(x) = 1", "x.y() = 1", "x[0] = 1", "\"x\" = 1", "1 = 1", "(a) = 1", "a, b = 1, 2",
    "a += 1", "a -= 1", "a := 1", "a.__class__() = 1", "del x[0]", "del lower(x)",
    "del *", "rename a b c", "rename a, b", "drop unless x", "drop a", "drop if",
    "if { a = 1 }", "if a: b = 1", "if a then b = 1", "if (a) b = 1", "if a { b = 1 } elif c { }",
    "if a { b = 1 } else if { }", "{ a = 1 }", "a = { b = 1 }", "if a {{ b = 1 }}",
]


@pytest.mark.parametrize("source", ESCAPES)
def test_every_attempt_to_leave_the_language_is_a_compile_error(source):
    with pytest.raises(TransformError):
        compile_script(source)
    with pytest.raises(TransformError, match=r"step 1 \(script\)"):
        compile_steps([{"type": "script", "source": source}])


def test_the_escape_list_covers_what_python_would_run():
    # A reminder of why the list matters: most of those lines are valid Python.
    valid = 0
    for source in ESCAPES:
        try:
            compile(source, "<escape>", "exec")
            valid += 1
        except SyntaxError:
            pass
    assert valid > 40


def test_dotted_names_are_fields_never_attributes():
    event = {"x": "text", "os": {"environ": "a field"}}
    out = run("a = x.__class__\nb = os.environ\nc = x.upper\nd = x.__class__.__name__", event)
    assert out == {"x": "text", "os": {"environ": "a field"}, "b": "a field"}
    assert run("a = lower.__globals__\nb = x.__class__.__mro__", {"x": "text"}) == {"x": "text"}
    # Writing to such a name makes an ordinary nested field.
    assert run("a.__class__ = 1", {}) == {"a": {"__class__": 1}}
    # Inside an expression `=` compares and `name:word` is a search term; neither is
    # an assignment or a Python lambda.
    assert run("a = b = 1", {"b": 1}) == {"b": 1, "a": True}
    assert run("a = lambda: 1", {"lambda": "1"}) == {"lambda": "1", "a": True}
    # A field can be called anything, including the names of Python things.
    names = run('import_module = 1\nos.system = 2\neval = 3\nexec = eval + 1', {})
    assert names == {"import_module": 1, "os": {"system": 2}, "eval": 3, "exec": 4}


def test_string_values_are_data_never_code():
    hostile = ["__import__('os').system('id')", "{0.__class__}", "%s%s%s%n", "${jndi:ldap://x}",
               "{{7*7}}", "$(id)", "`id`", "\\x00", "a = 1; drop", "' or 1=1 --", "%(x)s",
               "{x.__class__.__mro__}", "\\g<0>" * 10, "(?P<x>" * 5]
    for text in hostile:
        out = run('''
            copy = payload
            joined = concat(payload, "|", payload)
            same = payload == payload
            shown = tostring(payload)
            swapped = replace("abc", "b", "X")
        ''', {"payload": text})
        assert out["copy"] == text and out["joined"] == text + "|" + text
        assert out["same"] is True and out["shown"] == text and out["swapped"] == "aXc"
    # Text from the event used as a pattern or a replacement cannot raise or run anything.
    for text in hostile:
        compile_script('a = replace(m, payload, "x")\nb = replace(m, "a", payload)\n'
                       'c = match(m, payload)\nd = extract(m, payload)').run(
            {"m": "a message", "payload": text})


def test_a_script_cannot_reach_python_while_it_runs(tmp_path):
    script = compile_script('''
        a = lower(concat(x, "/", y))
        if match(a, "^[a-z/]+$") { b = sha256(a) } else { b = md5(a) }
        c = split(a, "/")
        d = json_extract(doc, "k")
        e = urldecode(urlencode(a))
        f = strftime(1797760800, "%Y-%m-%d")
        g = cidrmatch("198.51.100.0/24", ip)
        h = base64_decode("aGVsbG8=")
        rename x to z
        del y
        drop if isnull(a)
    ''')
    # Compiled already. From here on nothing may open a file, evaluate code, start a
    # process or open a socket, and nothing new may be imported.
    touched = []
    imported = []
    saved = []

    def block(owner, name):
        def blocked(*args, **kwargs):
            touched.append(name)
            raise AssertionError("%s was called from a script" % (name,))
        saved.append((owner, name, getattr(owner, name)))
        setattr(owner, name, blocked)

    real_import = builtins.__import__

    def spy(name, *args, **kwargs):
        imported.append(name)
        return real_import(name, *args, **kwargs)

    import socket
    import subprocess
    before = set(sys.modules)
    try:
        for name in ("open", "eval", "exec", "compile", "input", "breakpoint"):
            block(builtins, name)
        for name in ("system", "popen", "remove", "unlink", "rename", "mkdir", "listdir",
                     "putenv", "chdir", "kill", "execv", "fork"):
            if hasattr(os, name):
                block(os, name)
        block(subprocess, "Popen")
        block(socket, "socket")
        builtins.__import__ = spy
        result, reason = script.run({"x": "Abc", "y": "Def", "doc": '{"k": 1}',
                                     "ip": "198.51.100.7"})
    finally:
        builtins.__import__ = real_import
        for owner, name, original in reversed(saved):
            setattr(owner, name, original)
    assert reason is None and touched == []
    # The standard library itself imports `re` and `time` again inside re.compile and
    # strftime; both were loaded long before, and nothing else is asked for.
    assert set(imported) <= {"re", "time"}
    assert set(sys.modules) == before
    assert result["a"] == "abc/def" and result["z"] == "Abc" and "y" not in result
    assert result["c"] == ["abc", "def"] and result["h"] == "hello" and result["g"] is True
    assert list(tmp_path.iterdir()) == []


def test_only_the_documented_functions_exist():
    from trailgrep.query.expr import FUNCTIONS
    dangerous = {"eval", "exec", "open", "import", "__import__", "getattr", "setattr", "system",
                 "env", "getenv", "read", "write", "file", "http", "fetch", "shell", "load",
                 "lookup", "lookuptable", "search", "subquery", "python", "call", "apply"}
    assert not dangerous & set(FUNCTIONS)
    for name in FUNCTIONS:
        assert name.isidentifier() and not name.startswith("_")


# -- limits ----------------------------------------------------------------------------


def test_static_limits_on_the_script_itself():
    with pytest.raises(TransformError, match="larger than %d bytes" % (MAX_SOURCE_BYTES,)):
        compile_script("a = 1\n" * 4000)
    with pytest.raises(TransformError, match="larger than"):
        compile_script("a = \"" + "é" * 9000 + "\"")          # bytes, not characters
    many = "\n".join("a=1" for _ in range(MAX_STATEMENTS + 1))
    assert len(many) < MAX_SOURCE_BYTES
    with pytest.raises(ScriptError, match="more than %d statements" % (MAX_STATEMENTS,)):
        compile_script(many)
    compile_script("\n".join("a=1" for _ in range(MAX_STATEMENTS)))
    deep = "if a {" * (MAX_BLOCK_DEPTH + 1) + "b = 1" + "}" * (MAX_BLOCK_DEPTH + 1)
    with pytest.raises(ScriptError, match="nested more than %d deep" % (MAX_BLOCK_DEPTH,)):
        compile_script(deep)
    compile_script("if a {" * MAX_BLOCK_DEPTH + "b = 1" + "}" * MAX_BLOCK_DEPTH)
    with pytest.raises(TransformError):
        compile_script("a = " + "(" * 3000 + "1" + ")" * 3000)
    with pytest.raises(TransformError):
        compile_script("a = " + "not " * 3000 + "b")
    with pytest.raises(TransformError, match="more than 64 arguments"):
        compile_script("a = concat(" + ", ".join(["x"] * 65) + ")")


def test_a_script_runs_each_statement_at_most_once():
    script = compile_script("\n".join("n%d = %d" % (n, n) for n in range(MAX_STATEMENTS)))
    started = time.perf_counter()
    result, reason = script.run({})
    assert reason is None and len(result) == MAX_STATEMENTS
    assert time.perf_counter() - started < 1.0          # the longest script there can be


def test_the_time_budget_stops_a_run_and_undoes_its_changes():
    ticks = iter(range(0, 10 ** 6))

    def clock():
        return next(ticks) * 0.010                      # every look at the clock is 10 ms later

    script = compile_script('''
        a = 1
        nested.deep.value = 2
        del keep
        rename old to new
        list = split("a,b", ",")
        b = 3
    ''', max_ms=35.0, clock=clock)
    event = {"keep": "me", "old": "value", "nested": {"other": True}, "a": "before"}
    before = copy.deepcopy(event)
    result, reason = script.run(event)
    assert "ran longer than its budget of 35 ms" in reason
    assert result is event and event == before
    assert script.errors == 1 and "budget" in script.last_error


def test_a_generous_budget_changes_nothing():
    script = compile_script("a = 1\nb = 2", max_ms=10000.0)
    assert script.run({}) == ({"a": 1, "b": 2}, None)
    assert script.errors == 0


def test_a_value_that_is_too_large_stops_the_run_and_is_undone():
    script = compile_script('''
        first = "kept until the script fails"
        x = concat(x, x)
        x = concat(x, x)
        x = concat(x, x)
        x = concat(x, x)
    ''', max_value_bytes=1000)
    event = {"x": "0123456789" * 10}
    result, reason = script.run(event)
    assert "a value written to x is larger than 1000 bytes" in reason
    assert event == {"x": "0123456789" * 10}
    # Under the limit the same script is fine.
    assert len(compile_script("x = concat(x, x)", max_value_bytes=1000).run(
        {"x": "0123456789" * 10})[0]["x"]) == 200


def test_everything_a_script_writes_to_one_event_is_limited_too():
    source = "\n".join('f%d = x' % (n,) for n in range(50))
    script = compile_script(source, max_value_bytes=1000)
    event = {"x": "y" * 900}
    result, reason = script.run(event)
    assert "wrote more than 4000 bytes to one event" in reason
    assert event == {"x": "y" * 900}


def test_an_expression_that_could_build_a_huge_value_is_not_evaluated():
    big = "x" * 200000
    started = time.perf_counter()
    for source in ('a = replace(m, "", m)',                     # 200000 * 200000 characters
                   'a = len(replace(m, "", m))',
                   'a = mvjoin(split(m, ""), m)',
                   'a = replace(replace(m, "", m), "", m)',
                   'a = replace(m, "x", concat(m, m))',
                   'if len(replace(m, "", m)) > 0 { a = 1 }',
                   'drop if contains(replace(m, "", m), "x")'):
        result, reason = compile_script(source).run({"m": big})
        assert reason is None and result == {"m": big}, source
    assert time.perf_counter() - started < 2.0
    # The same expressions on small values are evaluated.
    assert run('a = replace(m, "", m)', {"m": "ab"})["a"] == "abaabbab"
    assert run('a = mvjoin(split(m, ","), "--")', {"m": "a,b"})["a"] == "a--b"


def test_ordinary_expressions_are_not_measured():
    for text in ('lower(a)', 'a == "x" and b > 5', 'concat(a, " ", b)', 'replace(a, "\\\\s+", " ")',
                 'coalesce(a, b, "none")', 'if(len(a) > 5, substr(a, 0, 5), a)'):
        assert exprs.compile_expression(text).measured is False, text
    for text in ('replace(a, "x", b)', 'mvjoin(a, b)', 'replace(a, "", "' + "y" * 100 + '")'):
        assert exprs.compile_expression(text).measured is True, text


# -- odd event data never raises -------------------------------------------------------


@pytest.mark.parametrize("event", [
    {}, {"a": None}, {"a": []}, {"a": {}}, {"a": [None, {"b": 1}]}, {"a": "x" * 10000},
    {"a": float("1e308")}, {"a": float("inf")}, {"a": float("nan")}, {"a": True}, {"a": -0.0},
    {"a": {"b": {"c": [1, "2", None]}}}, {"a": "\x00\ud800"}, {"a": 10 ** 30}, {"a": {"b": "c"}},
    {"a": [[1, [2, [3]]]]}, {"a.b": 1, "a": {"b": 2}}, {"": 1}, {"a": {"": {"": 1}}},
])
def test_a_script_never_raises_on_odd_event_data(event):
    script = compile_script('''
        n = a + 1
        s = concat(a, a.b, a.b.c)
        u = upper(a)
        t = tonumber(a) * 2
        a.b = 1
        a.b.c = 2
        rename a.b.c to moved.here
        del a.b, a
        if a > 5 or a.b == "c" or len(a) > 2 { flag = true } else { flag = false }
        m = replace(a, a, a)
        j = json_extract(a, "b")
        x = mvjoin(a, ",")
        k = split(a, a)
        drop if isnull(flag)
    ''')
    result, reason = script.run(copy.deepcopy(event))
    assert reason is None
    assert result is None or type(result) is dict


# -- the step --------------------------------------------------------------------------


def test_script_step_in_a_chain():
    steps = compile_steps([
        {"type": "parse_kv", "field": "message"},
        {"type": "script", "source": '''
            status = tonumber(status)
            if status >= 500 { severity = "high" } else { severity = "low" }
            drop if user == "healthcheck"
            del message
        '''},
    ])
    assert apply_steps(steps, {"message": "user=alice status=503"}, METADATA) == {
        "user": "alice", "status": 503, "severity": "high"}
    assert apply_steps(steps, {"message": "user=healthcheck status=200"}, METADATA) is None


def test_script_step_on_error_and_error_field():
    source = "marker = 1\nx = concat(x, x, x, x, x, x, x, x)\nx = concat(x, x, x, x, x, x, x, x)"
    big = {"x": "y" * 40000}
    kept = compile_steps([{"type": "script", "source": source}])
    assert apply_steps(kept, dict(big), METADATA) == big            # unchanged, not dropped
    assert kept[0].script.errors == 1
    noted = compile_steps([{"type": "script", "source": source, "error_field": "script_error"}])
    out = apply_steps(noted, dict(big), METADATA)
    assert out["x"] == big["x"] and "marker" not in out
    assert "larger than" in out["script_error"]
    dropped = compile_steps([{"type": "script", "source": source, "on_error": "drop"}])
    assert apply_steps(dropped, dict(big), METADATA) is None
    assert apply_steps(dropped, {"x": "small"}, METADATA)["marker"] == 1


def test_script_step_respects_when():
    steps = compile_steps([{"type": "script", "source": "seen = true",
                            "when": 'kind == "login"'}])
    assert apply_steps(steps, {"kind": "login"}, METADATA) == {"kind": "login", "seen": True}
    assert apply_steps(steps, {"kind": "other"}, METADATA) == {"kind": "other"}
