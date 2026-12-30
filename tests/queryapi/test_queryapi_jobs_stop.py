"""A manager of query jobs that stops while its workers are in the middle of a search.

`JobManager.stop` tells every search to stop and waits for the worker threads. The wait
was two seconds for every worker, one after another: eight workers whose search does
not look at the signal held the stop of the server for sixteen seconds.

What holds: `STOP_SECONDS` is one time for all the workers together.

No thread and no clock of the machine: the workers are stand-ins that say how long a
wait for them takes, and the time is a number the test reads.
"""

import pytest

from trailgrep.queryapi import jobs as jobs_module
from trailgrep.queryapi.service import QueryApi


class Time(object):
    def __init__(self):
        self.now = 50.0

    def __call__(self):
        return self.now


class Waited(object):
    """Stands in for a worker thread. A wait for it takes `takes` seconds (None: it
    does not end, so the wait takes all the time it is given)."""

    def __init__(self, clock, takes=None):
        self.clock, self.takes = clock, takes
        self.asked = []

    def join(self, timeout=None):
        assert timeout is not None, "a wait with no end"
        self.asked.append(timeout)
        self.clock.now += timeout if self.takes is None else min(timeout, self.takes)

    def is_alive(self):
        return self.takes is None


@pytest.mark.parametrize("workers", [1, 2, 8])
def test_stop_waits_one_time_for_all_the_workers(app, monkeypatch, workers):
    """Workers whose search does not look at the signal to stop. It was two seconds
    for each of them."""
    clock = Time()
    monkeypatch.setattr(jobs_module, "monotonic", clock, raising=False)
    manager = QueryApi(app, workers=workers).jobs
    threads = [Waited(clock) for _ in range(workers)]
    manager._threads = list(threads)
    manager.stop()
    assert clock.now - 50.0 == 2.0, "it was 2 seconds for each of them"
    assert [thread.asked for thread in threads] == [[2.0]] + [[0.0]] * (workers - 1)
    assert manager._threads == []
    assert jobs_module.STOP_SECONDS == 2.0


def test_workers_that_end_are_not_waited_for(app, monkeypatch):
    clock = Time()
    monkeypatch.setattr(jobs_module, "monotonic", clock, raising=False)
    manager = QueryApi(app, workers=3).jobs
    threads = [Waited(clock, takes=0.25), Waited(clock, takes=0.0), Waited(clock)]
    manager._threads = list(threads)
    manager.stop()
    assert clock.now - 50.0 == 2.0
    assert [thread.asked[0] for thread in threads] == [2.0, 1.75, 1.75]


def test_the_time_a_manager_waits_is_a_setting(app, monkeypatch):
    clock = Time()
    monkeypatch.setattr(jobs_module, "monotonic", clock, raising=False)
    monkeypatch.setattr(jobs_module, "STOP_SECONDS", 0.0, raising=False)
    manager = QueryApi(app, workers=2).jobs
    threads = [Waited(clock), Waited(clock)]
    manager._threads = list(threads)
    manager.stop()
    assert clock.now == 50.0 and [thread.asked for thread in threads] == [[0.0], [0.0]]

    name = jobs_module.STOP_VARIABLE
    assert name == "TRAILGREP_QUERY_JOB_STOP_SECONDS"

    def read():
        return jobs_module._seconds(name, jobs_module.DEFAULT_STOP_SECONDS, 0.0,
                                    jobs_module.STOP_SECONDS_MOST)
    monkeypatch.delenv(name, raising=False)
    assert read() == 2.0
    for text, expected in [("7.5", 7.5), ("0", 0.0), ("-1", 0.0), ("600", 60.0),
                           ("soon", 2.0), ("nan", 2.0), ("", 2.0)]:
        monkeypatch.setenv(name, text)
        assert read() == expected, text
