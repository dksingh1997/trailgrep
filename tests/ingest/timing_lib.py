"""Timing for the tests that check a step takes time in proportion to its text."""

import gc
import time

#: How many timings `best_time` takes.
RUNS = 3


def best_time(call, runs=RUNS):
    """The shortest of `runs` timings of `call()`, in seconds, with the garbage collector
    held off while they are taken.

    One timing is the time of the call and of whatever else happened meanwhile: a pass of
    the garbage collector over all that a long test run has left in memory, or a pause of
    a shared machine. On GitHub one such pause took a second, in a call that takes 40 ms.
    A step whose time grows with the square of its text is slow every time, so the
    shortest of a few timings still shows it."""
    collecting = gc.isenabled()
    gc.disable()
    try:
        best = None
        for _ in range(runs):
            started = time.perf_counter()
            call()
            spent = time.perf_counter() - started
            if best is None or spent < best:
                best = spent
        return best
    finally:
        if collecting:
            gc.enable()
