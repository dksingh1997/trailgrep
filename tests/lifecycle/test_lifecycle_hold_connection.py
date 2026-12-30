"""A connection that makes an index under a held name, through the API.

The record of the index `evidence` is under legal hold and the index was removed in
the search engine itself. `POST /v1/connections` with that index and a retention of 7
days makes the index again. The engine must not be given the period: it keeps every
event of an index under hold. (`test_lifecycle_hold_new_index.py` has the same for the
function underneath; this is the request as a user sends it.)
"""

import os
import sys
import time

import pytest

HERE = os.path.dirname(os.path.abspath(__file__))
PATH = os.path.join(os.path.dirname(HERE), "connections")
if PATH not in sys.path:
    sys.path.insert(0, PATH)

from connections_conftest import (  # noqa: E402
    Clients, ConnectionsService, FakeTransport, collect_routes, connection_routes)

from lifecycle_testlib import lose_index  # noqa: E402
from trailgrep import lifecycle  # noqa: E402
from trailgrep.api import Router  # noqa: E402
from trailgrep.api.testing import FakeApp, call  # noqa: E402
from trailgrep.engine.chunk.engine import ChunkEngine  # noqa: E402

HOLD = {"reason": "Litigation notice 2026-17", "reference": "MATTER-17"}


class Clock(object):
    def __init__(self):
        self.now = float(int(time.time()))

    def __call__(self):
        return self.now


@pytest.fixture
def world(tmp_path, monkeypatch):
    """The app with the built-in engine in a folder, its connections service, and the
    routes of indexes, the lifecycle and connections. The lifecycle service has made
    its daily comparison, as on a server that has been running."""
    # The answer of a new connection carries a card of the shipped rules for its source
    # type, made by reading every rule file. It has nothing to do with the index.
    from trailgrep.connections import manager
    monkeypatch.setattr(manager.RuleCards, "_card", lambda cards, source_type: {
        "available": 0, "active": None, "pack_id": None, "packs": []})
    clock = Clock()
    data = tmp_path / "data"
    data.mkdir()
    engine = ChunkEngine(str(tmp_path / "chunks"), scan_workers=0)
    app = FakeApp(str(data), engine=engine, now=clock,
                  config={"public_url": "https://trailgrep.example.com"})
    clients = Clients(app.config, collector_transport=FakeTransport(), clock=clock,
                      sleep=lambda seconds: None)
    app.services["connections"] = ConnectionsService(app, clients=clients)
    from trailgrep.api.routes import indexes, query
    from trailgrep.api.routes import lifecycle as lifecycle_routes
    router = Router()
    for module in (query, indexes, lifecycle_routes, connection_routes, collect_routes):
        module.register(router)

    def api(method, url, body=None):
        answer = call(app, router, method, url, body)
        return answer.status, answer.json_body()

    status, _ = api("POST", "/v1/indexes", {"name": "evidence", "retention_days": 30})
    assert status == 201
    status, held = api("POST", "/v1/indexes/evidence/legal-hold", HOLD)
    assert status == 200 and held["retention"]["engine_days"] is None
    life = lifecycle.get(app)
    life.tick()                         # the daily comparison of this day is done
    lose_index(engine, "evidence")      # removed in the search engine itself
    assert app.store.find("indexes", "evidence").body["legal_hold"] is True
    yield app, engine, api, life, clock
    service = app.services.get("queryapi")
    if service is not None:
        service.stop()


def test_a_connection_that_makes_an_index_under_a_held_name_gives_the_engine_no_period(
        world):
    app, engine, api, life, clock = world
    status, made = api("POST", "/v1/connections", {
        "source_type": "custom:json", "method": "push", "name": "App logs",
        "index": "evidence", "retention_days": 7, "skip_checks": True})
    assert status == 201, made
    assert engine.retention("evidence") is None, (
        "the engine holds a retention period for an index whose record is under legal "
        "hold, right after the connection made it")
    status, shown = api("GET", "/v1/indexes/evidence")
    assert status == 200 and shown["legal_hold"]["on"] is True
    assert shown["retention_engine_days"] is None
    clock.now += 3700                   # the next hourly round of the lifecycle service
    life.tick()
    assert engine.retention("evidence") is None


def test_the_same_name_made_again_with_post_indexes_is_held(world):
    app, engine, api, life, clock = world
    status, made = api("POST", "/v1/indexes", {"name": "evidence", "retention_days": 7})
    assert status == 201, made
    assert made["legal_hold"]["on"] is True
    assert engine.retention("evidence") is None
