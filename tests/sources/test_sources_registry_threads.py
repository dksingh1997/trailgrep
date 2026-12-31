"""Threads that ask for a source type while the registry is being loaded.

The registry said "loaded" before it had imported its first module. A server that starts
its connections together asks from several threads at once: all but the first were told
that `custom:json`, `aws:cloudtrail` or `syslog:rfc5424` is no source type, compiled
their pipelines without one, and stored events with the time they arrived as `_time`,
without normalised fields and with syslog lines unparsed, for the life of the process.

The registry is loaded once in a process, so each case runs in a process of its own.
"""
import json
import os
import subprocess
import sys

import pytest

REPO = os.path.dirname(os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

CHILD = r'''
import json, sys, threading
import trailgrep.sources as sources

threads, names = int(sys.argv[1]), sys.argv[2].split(",")
gate = threading.Barrier(threads)
found = []
lock = threading.Lock()


def ask(number):
    gate.wait(30)
    if number % 3 == 2:
        got = len(sources.list_sources())
    else:
        got = sources.get_source(names[number % len(names)]) is not None
    with lock:
        found.append(got)


workers = [threading.Thread(target=ask, args=(number,)) for number in range(threads)]
for worker in workers:
    worker.start()
for worker in workers:
    worker.join(120)
print(json.dumps({"found": found, "after": len(sources.list_sources()),
                  "alive": sum(worker.is_alive() for worker in workers)}))
'''


def asked(threads, names):
    env = dict(os.environ, PYTHONPATH=os.pathsep.join(
        [os.path.join(REPO, "src")] + [p for p in os.environ.get("PYTHONPATH", "").split(
            os.pathsep) if p]), PYTHONDONTWRITEBYTECODE="1")
    done = subprocess.run([sys.executable, "-c", CHILD, str(threads), ",".join(names)],
                          env=env, stdout=subprocess.PIPE, stderr=subprocess.PIPE, timeout=300)
    assert done.returncode == 0, done.stderr.decode("utf-8", "replace")[-2000:]
    return json.loads(done.stdout.decode("utf-8"))


@pytest.mark.parametrize("attempt", range(5))
def test_every_thread_that_asks_at_the_start_is_given_the_source_type(attempt):
    said = asked(12, ["custom:json", "aws:cloudtrail", "syslog:rfc5424"])
    assert said["alive"] == 0
    every = said["after"]
    assert every > 20
    # Each thread found its source type, or counted every source type there is.
    assert sorted(said["found"], key=str) == sorted([True] * 8 + [every] * 4, key=str), said


def test_a_name_that_is_no_source_type_is_still_none_for_every_thread():
    said = asked(6, ["no:such-source"])
    assert said["alive"] == 0
    assert said["found"].count(False) == 4 and said["found"].count(said["after"]) == 2, said
