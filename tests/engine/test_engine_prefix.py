"""A deployment's index ids in the engine carry a prefix that the environment can set."""

import os
import subprocess
import sys

import pytest

from trailgrep import engine

SRC = os.path.join(os.path.dirname(os.path.dirname(os.path.dirname(os.path.abspath(__file__)))),
                   "src")


def run(prefix, code):
    env = dict(os.environ, PYTHONPATH=SRC)
    env.pop(engine.PREFIX_VARIABLE, None)
    if prefix is not None:
        env[engine.PREFIX_VARIABLE] = prefix
    return subprocess.run([sys.executable, "-c", code], env=env, capture_output=True,
                          text=True, timeout=60)


def test_default_prefix():
    assert engine.index_prefix_from({}) == "trailgrep-"
    assert engine.index_prefix_from({engine.PREFIX_VARIABLE: "  "}) == "trailgrep-"


@pytest.mark.parametrize("value", ["acme-", "acme-prod-", "t1-", "a-"])
def test_accepted_prefixes(value):
    assert engine.index_prefix_from({engine.PREFIX_VARIABLE: value}) == value


@pytest.mark.parametrize("value", ["acme", "Acme-", "-acme-", "1acme-", "acme_prod-", "a" * 32 + "-",
                                   "acme-*", "acme/", "acme -"])
def test_refused_prefixes(value):
    with pytest.raises(ValueError) as caught:
        engine.index_prefix_from({engine.PREFIX_VARIABLE: value})
    assert engine.PREFIX_VARIABLE in str(caught.value)


def test_the_whole_process_uses_the_prefix_of_its_environment():
    code = ("from trailgrep.engine import engine_index_id, INDEX_PREFIX\n"
            "from trailgrep.sysindex import names\n"
            "print(INDEX_PREFIX, engine_index_id('aws-cloudtrail'))\n")
    done = run("acme-prod-", code)
    assert done.returncode == 0, done.stderr
    assert done.stdout.split() == ["acme-prod-", "acme-prod-aws-cloudtrail"]
    done = run(None, code)
    assert done.stdout.split() == ["trailgrep-", "trailgrep-aws-cloudtrail"]


def test_built_in_indexes_follow_the_prefix():
    code = ("from trailgrep.sysindex import names\n"
            "import inspect\n"
            "found = [v for v in vars(names).values() if hasattr(v, 'engine_id') or hasattr(v, 'engine_index')]\n"
            "text = ' '.join(str(getattr(v, 'engine_id', None) or getattr(v, 'engine_index', None)) for v in found)\n"
            "print(text or inspect.getsource(names).count('INDEX_PREFIX'))\n")
    done = run("acme-", code)
    assert done.returncode == 0, done.stderr
    out = done.stdout.strip()
    assert out and "trailgrep-" not in out, out


def test_a_bad_prefix_stops_the_process_with_a_clear_message():
    done = run("Not Valid", "import trailgrep.engine")
    assert done.returncode != 0
    assert engine.PREFIX_VARIABLE in done.stderr and "end with a hyphen" in done.stderr
