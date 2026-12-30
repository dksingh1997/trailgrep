"""A call that may never come back, waited for no longer than a bound.

    names = bounded(app, "check.engine", engine.list_indexes, ENGINE_SECONDS)
    why = engine_answers(app)       # None, or why the engine did not answer in time

The health code asks things that can hang: an engine on a network mount that stopped
answering, a disk, a database. A check that waits for ever reports nothing, and what it
holds meanwhile (a lock, a request thread, a scheduler job) waits with it. So every such
call is made on a thread of its own and waited for up to a bound:

- while a call has not come back no second one is started: whoever asks waits for the
  one that is out, and once it has been out for longer than the bound is told so at
  once. A hung call therefore holds one thread, however often and by however many it is
  asked;
- a call that has not come back is never an answer: `bounded` raises `Unfinished`, and
  the caller reports the part as failing or unknown, with how long it has waited;
- a call for which no thread could be started was not made, which says nothing about
  what it would have asked: `bounded` raises `NotAsked`, and the part is not checked.

Two bounds, each read from the environment once when the program starts:

- `TRAILGREP_HEALTH_ENGINE_SECONDS`: how long the engine may take to say that it is
  there (its health call and the listing of its indexes); 5 seconds, 0.05 to 120;
- `TRAILGREP_HEALTH_CHECK_SECONDS`: how long one whole check may take (the six checks of
  the health service, the disk and audit checks of the platform monitor, and the look
  at the search nodes that `trailgrep engine show` prints); 30 seconds, 0.05 to 600.
"""

import os
import threading
import time
from typing import Any, Callable, Dict, List, Optional

__all__ = ["ENGINE_SECONDS", "CHECK_SECONDS", "Probe", "Outcome", "Unfinished", "NotAsked",
           "probe", "bounded", "alone", "engine_answers", "words"]

ENGINE_SECONDS_VARIABLE = "TRAILGREP_HEALTH_ENGINE_SECONDS"
DEFAULT_ENGINE_SECONDS = 5.0
ENGINE_SECONDS_LEAST, ENGINE_SECONDS_MOST = 0.05, 120.0
CHECK_SECONDS_VARIABLE = "TRAILGREP_HEALTH_CHECK_SECONDS"
DEFAULT_CHECK_SECONDS = 30.0
CHECK_SECONDS_LEAST, CHECK_SECONDS_MOST = 0.05, 600.0


def _seconds(variable: str, default: float, least: float, most: float) -> float:
    """A bound from the environment, read once when the program starts: from `least`
    to `most`; the default when the variable is not set or is no number."""
    text = os.environ.get(variable, "").strip()
    try:
        found = float(text) if text else default
    except ValueError:
        found = default
    if found != found:
        found = default
    return max(least, min(found, most))


ENGINE_SECONDS: float = _seconds(ENGINE_SECONDS_VARIABLE, DEFAULT_ENGINE_SECONDS,
                                 ENGINE_SECONDS_LEAST, ENGINE_SECONDS_MOST)
CHECK_SECONDS: float = _seconds(CHECK_SECONDS_VARIABLE, DEFAULT_CHECK_SECONDS,
                                CHECK_SECONDS_LEAST, CHECK_SECONDS_MOST)
_PROBES_LOCK = threading.Lock()


def words(seconds: float) -> str:
    """`0.2 seconds`, `5 seconds`, `3 minutes`: how long a call has been out."""
    if seconds < 1:
        return "%.1f seconds" % max(0.0, seconds)
    if seconds < 120:
        return "%d second%s" % (int(seconds), "" if int(seconds) == 1 else "s")
    return "%d minutes" % (int(seconds) // 60)


class Unfinished(Exception):
    """A call that has not come back within its bound. `seconds`: how long it has been
    out."""

    def __init__(self, seconds: float, what: str = "it"):
        Exception.__init__(self, "%s has not answered for %s" % (what, words(seconds)))
        self.seconds = seconds


class NotAsked(RuntimeError):
    """No thread could be started for a call, so the call was not made."""


class Outcome(object):
    """What became of a call: `done` with its `value` or the `error` it raised, or not
    done yet after `seconds`."""

    __slots__ = ("done", "value", "error", "seconds")

    def __init__(self, done: bool, value: Any = None, error: Optional[BaseException] = None,
                 seconds: float = 0.0):
        self.done, self.value, self.error, self.seconds = done, value, error, seconds


class Probe(object):
    """One call at a time, on a thread of its own, waited for no longer than a bound."""

    def __init__(self, name: str):
        self.name = name
        #: What the call that is out is asking, in words, when the call says so itself:
        #: whoever waits for it can then say what has not answered.
        self.doing = "it"
        self._lock = threading.Lock()
        self._thread = None  # type: Optional[threading.Thread]
        self._box = []  # type: List[Outcome]
        self._started = 0.0

    @property
    def out_for(self) -> Optional[float]:
        """Seconds the call that is out has been out; None when none is."""
        with self._lock:
            if self._thread is None or not self._thread.is_alive() or self._box:
                return None
            return time.monotonic() - self._started

    def settle(self, seconds: float) -> bool:
        """Wait up to `seconds` for the call that is out. True when none is out."""
        with self._lock:
            thread = self._thread
        if thread is not None:
            thread.join(seconds)
        return thread is None or not thread.is_alive()

    def ask(self, call: Callable[[], Any], seconds: float) -> Outcome:
        """The outcome of `call`, or of the call that is already out, waited for until
        that call has been out for `seconds`."""
        with self._lock:
            if self._thread is None or not self._thread.is_alive():
                box = []  # type: List[Outcome]
                thread = threading.Thread(target=self._run, args=(call, box),
                                          name="trailgrep-health-%s" % self.name, daemon=True)
                try:
                    thread.start()
                except RuntimeError as err:     # no thread to be had: it was not asked
                    return Outcome(True, error=NotAsked(
                        "no thread could be started for it (%s)" % err))
                self._thread, self._box, self._started = thread, box, time.monotonic()
            thread, box, started = self._thread, self._box, self._started
        left = seconds - (time.monotonic() - started)
        if left > 0:
            thread.join(left)
        if box:
            return box[0]
        if not thread.is_alive():
            return Outcome(True, error=RuntimeError("the call ended without an answer"))
        return Outcome(False, seconds=time.monotonic() - started)

    @staticmethod
    def _run(call: Callable[[], Any], box: List[Outcome]) -> None:
        try:
            box.append(Outcome(True, value=call()))
        except Exception as err:  # noqa: BLE001 - what it raised is its outcome
            box.append(Outcome(True, error=err))


def probe(app: Any, name: str) -> Probe:
    """The probe of `app` for one kind of call. An app keeps one for each name, so that
    everyone who asks the same thing waits for the same call."""
    with _PROBES_LOCK:
        probes = getattr(app, "_health_probes", None)  # type: Optional[Dict[str, Probe]]
        if probes is None:
            probes = {}
            try:
                app._health_probes = probes
            except Exception:  # noqa: BLE001 - an app that takes no attributes
                pass
        found = probes.get(name)
        if found is None:
            found = probes[name] = Probe(name)
        return found


def bounded(app: Any, name: str, call: Callable[[], Any], seconds: float,
            what: str = "it") -> Any:
    """What `call` returns, when it comes back within `seconds`. Raises what it raised,
    `Unfinished` when it has not come back, or `NotAsked` when it could not be made."""
    outcome = probe(app, name).ask(call, seconds)
    if not outcome.done:
        raise Unfinished(outcome.seconds, what)
    if outcome.error is not None:
        raise outcome.error
    return outcome.value


def alone(name: str, call: Callable[[], Any], seconds: float, what: str = "it") -> Any:
    """`bounded` for a caller without an app to keep the probe, such as a command that
    asks once. A call that hangs keeps its thread; the thread is a daemon, so it does
    not keep the command from ending."""
    outcome = Probe(name).ask(call, seconds)
    if not outcome.done:
        raise Unfinished(outcome.seconds, what)
    if outcome.error is not None:
        raise outcome.error
    return outcome.value


def engine_answers(app: Any) -> Optional[str]:
    """Ask the engine whether it is there: its health call, when it has one, and then a
    listing of its indexes, the two together waited for no longer than `ENGINE_SECONDS`.
    An engine that says it is healthy and then does not list its indexes cannot be
    searched or written, so it has not answered. None when it answered; otherwise why it
    did not, in words. Raises `NotAsked` when it could not be asked. The platform
    monitor and the metrics page ask through here, so a hung engine holds one thread
    for both."""
    engine = getattr(app, "engine", None)
    alive = getattr(engine, "health", None)
    asked = probe(app, "engine")

    def ask() -> bool:
        if callable(alive):
            asked.doing = "its health check"
            if not alive():
                return False
            if not callable(getattr(engine, "list_indexes", None)):
                return True
        asked.doing = "the listing of its indexes"
        engine.list_indexes()
        return True

    try:
        outcome = asked.ask(ask, ENGINE_SECONDS)
        if not outcome.done:
            return "%s has not answered for %s" % (asked.doing, words(outcome.seconds))
        if outcome.error is not None:
            raise outcome.error
        if not outcome.value:
            return "it does not answer its health check"
    except NotAsked:
        raise
    except Exception as err:  # noqa: BLE001 - whatever went wrong, it is unreachable
        return " ".join(str(err).split())[:300] or type(err).__name__
    return None
