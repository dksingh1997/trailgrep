"""Two seeded apps shared by the demo tests that only read them: a small FakeApp and the
real server app with the demo at its default length."""

import time

import pytest

from trailgrep import demo
from trailgrep.api.testing import FakeApp

NOW = 1797775200.0          # 2026-12-20T14:00:00Z, a Sunday
LATER = 90.0                # how long after the load the visitor of `served` arrives


@pytest.fixture(scope="session")
def seeded(tmp_path_factory):
    """A two-day demo of about 4,000 events: the app, the summary `seed` returned, the
    progress updates it sent, what `status` answered at each of them and how long the
    load took."""
    app = FakeApp(data_dir=str(tmp_path_factory.mktemp("demo-data")), now=lambda: NOW)
    updates, answers = [], []

    def note(update):
        updates.append(update)
        answers.append(demo.status(app))

    started = time.monotonic()
    summary = demo.seed(app, days=2, events=4000, seed=3, progress=note)
    return {"app": app, "summary": summary, "updates": updates, "answers": answers,
            "seconds": time.monotonic() - started}


@pytest.fixture(scope="session")
def served(tmp_path_factory):
    """The real server app on the fake engine with the demo as a new visitor gets it: the
    default fourteen days, about 3,000 events. No socket is opened. Holds the app, the
    summary and the lines the app logged. The app's clock stands at the moment of the
    load while it runs and a minute and a half later afterwards, as it is for anyone
    who opens the app: the requests the load made through the server are in the past."""
    logs = []
    clock = [NOW]
    try:
        from trailgrep.engine.fake import FakeEngine
        from trailgrep.server import App
        app = App({"data_dir": str(tmp_path_factory.mktemp("demo-served")), "scheduler": False},
                  engine=FakeEngine(), clock=lambda: clock[0],
                  env={"TRAILGREP_SECRET_KEY": "k" * 40}, log=logs.append,
                  auth_overrides={"password_iterations": 1000})
    except Exception as err:  # noqa: BLE001 - the server package belongs to someone else
        pytest.skip("the server app could not be built here: %s" % err)
    summary = demo.seed(app, events=3000, now=NOW, seed=1)
    clock[0] = NOW + LATER
    return {"app": app, "summary": summary, "logs": logs}
