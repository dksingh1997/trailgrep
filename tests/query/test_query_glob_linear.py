"""A wildcard filter is matched piece by piece, never by trying every way to place its stars.

`msg=*w*w*w*w*w*z` used to become the regular expression `.*w.*w.*w.*w.*w.*z`, and
`msg:*w*w*w*w*w*z` and the bare term one regular expression over the whole text. For a
value of n such letters and k stars that is n**k steps inside `re`, which looks at no
deadline and lets no other thread run. The matcher now cuts the glob at its stars and
takes each piece at the first place it fits; the answers are those of the regular
expression, which stays here as the reference.
"""
import json
import os
import random
import re
import subprocess
import sys

import pytest

from trailgrep.core.tokenize import tokenize
from trailgrep.query import ast
from trailgrep.query.predicate import _glob_match, _glob_test, _phrase_test, compile_predicate

SEED = 20261224
CASES = 4000
SLOW_LIMIT_SECONDS = 300


def ref_glob(pattern, text):
    parts = [".*" if ch == "*" else "." if ch == "?" else re.escape(ch) for ch in pattern]
    return re.fullmatch("".join(parts), text, re.DOTALL) is not None


def ref_phrase(patterns, wildcard, text):
    tokens = tokenize(text)
    same = ref_glob if wildcard else (lambda pattern, token: pattern == token)
    return any(
        all(same(pattern, tokens[i + j]) for j, pattern in enumerate(patterns))
        for i in range(len(tokens) - len(patterns) + 1)
    )


def word(rng, alphabet, low, high):
    return "".join(rng.choice(alphabet) for _ in range(rng.randint(low, high)))


def test_whole_value_globs_agree_with_the_regex_on_random_small_cases():
    rng = random.Random(SEED)
    for _ in range(CASES):
        pattern = word(rng, "ab*?" * 4 + "c\n\u00e9. ", 0, 7)
        match = _glob_match(pattern)
        # `_glob_test` is only built for a value that holds a wildcard.
        test = _glob_test(pattern) if "*" in pattern or "?" in pattern else match
        for _ in range(4):
            text = word(rng, "ab" * 5 + "c\n\u00e9. ", 0, 9)
            wanted = ref_glob(pattern, text)
            assert match(text) is wanted, (pattern, text)
            assert test(text) is wanted, (pattern, text)


def test_phrases_agree_with_the_regex_on_random_small_cases():
    rng = random.Random(SEED + 1)
    for _ in range(CASES):
        wildcard = rng.random() < 0.75
        alphabet = "ab*?" * 4 + "c1\u00e9" if wildcard else "ab" * 4 + "c1\u00e9"
        patterns = [word(rng, alphabet, 1, 5) for _ in range(rng.randint(1, 3))]
        test = _phrase_test(patterns, wildcard)
        for _ in range(4):
            text = rng.choice(["", "", " ", "-"])
            for _ in range(rng.randint(0, 5)):
                text += word(rng, "abAB" * 3 + "c1\u00e9\u00c9", 1, 5)
                text += rng.choice([" ", "-", ". ", "_", "/", "\n"])
            if rng.random() < 0.5:
                text = text.rstrip(" -._/\n")
            assert bool(test(text)) is ref_phrase(patterns, wildcard, text), (patterns, text)


@pytest.mark.parametrize("pattern, text, expected", [
    ("a*b", "ab", True),
    ("a*b", "a", False),          # the first and the last piece may not share a letter
    ("ab*ab", "ab", False),
    ("ab*ab", "abab", True),
    ("*a*a", "a", False),
    ("*a*a", "ba-a", True),
    ("a*a*", "aa", True),
    ("*ab*", "xaab", True),
    ("a**b", "ab", True),         # two stars are one
    ("a*b*c", "abcbc", True),     # the last piece stands at the end, not at its first place
    ("a*b*c", "abcb", False),
    ("*b?*c", "bc", False),       # `?` is exactly one character
    ("*b?*c", "bxc", True),
    ("*?b*?b", "ab", False),
    ("*?b*?b", "abab", True),
    ("a?", "a", False),
    ("a?", "ab", True),
    ("a?", "abc", False),         # no star: the whole text
    ("?", "\n", True),
    ("?*", "", False),
    ("a*?", "a\n", True),
    ("*.*", "a.b", True),         # a dot is a dot
    ("*.*", "ab", False),
    ("*a?c*", "xa\u00e9cx", True),
    ("*+*(*", "1+(2", True),
])
def test_whole_value_glob_edges(pattern, text, expected):
    assert ref_glob(pattern, text) is expected
    assert _glob_match(pattern)(text) is expected
    assert _glob_test(pattern)(text) is expected


@pytest.mark.parametrize("patterns, text, expected", [
    (["a"], "aa", False),                 # a token pattern without a star is the whole token
    (["a"], "x a y", True),
    (["a", "*b"], "a ab", True),
    (["a", "*b"], "ba ab", False),
    (["a", "*b"], "ba a/xb", True),
    (["*a*a"], "ab-ba", False),           # a token ends where the letters end
    (["*a*a"], "ab-bara", True),
    (["a*b*c"], "ABXBC", True),           # text is lowercased, as its tokens are
    (["a*b*c", "*"], "abc", False),       # `*` is one token, not none
    (["a*b*c", "*"], "abc d", True),
    (["?*?"], "a", False),
    (["?*?"], "x \u00e9\u00e9", True),
    (["*w*w*z"], "w" * 254 + "z", False),  # a token of 255 bytes is no token
    (["*w*w*z"], "w" * 253 + "z", True),
])
def test_wildcard_phrase_edges(patterns, text, expected):
    assert ref_phrase(patterns, True, text) is expected
    assert bool(_phrase_test(patterns, True)(text)) is expected


SLOW = r"""
import json
from trailgrep.query import ast
from trailgrep.query.predicate import compile_predicate

GLOB = "*w*w*w*w*w*z"
run = "w" * 3000
words = " ".join(["w" * 200] * 15)
out = {}
for name, field, op, miss, hit in (
        ("equals", "msg", "=", run, run + "z"),
        ("has", "msg", ":", words, words + " " + "w" * 200 + "z"),
        ("bare", None, ":", words, words + " " + "w" * 200 + "z")):
    check = compile_predicate(ast.Term(field, op, ast.Value(GLOB, False)))
    out[name] = [check({"msg": miss}), check({"msg": hit})]
print(json.dumps(out, sort_keys=True))
"""


def test_five_stars_over_three_thousand_letters_are_answered():
    """With one regex for the glob this is 3000**5 steps for `=`, and 200**5 for each word
    of `:` and of the bare term: it would not end. It runs in a process of its own, so that
    a matcher that goes back over the text fails here instead of holding the whole run."""
    env = dict(os.environ, PYTHONPATH=os.pathsep.join(path for path in sys.path if path))
    done = subprocess.run([sys.executable, "-c", SLOW], env=env, timeout=SLOW_LIMIT_SECONDS,
                          stdout=subprocess.PIPE, stderr=subprocess.PIPE)
    assert done.returncode == 0, done.stderr.decode("utf-8", "replace")
    assert json.loads(done.stdout.decode("utf-8")) == {
        "bare": [False, True], "equals": [False, True], "has": [False, True]}


def test_control_two_stars_give_the_same_answers():
    for field, op in (("msg", "="), ("msg", ":"), (None, ":")):
        check = compile_predicate(ast.Term(field, op, ast.Value("*w*w*z", False)))
        assert check({"msg": "w" * 100}) is False
        assert check({"msg": "w" * 100 + "z"}) is True
