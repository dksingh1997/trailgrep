"""Loss of a real receipt must survive the engine, scoped execution and API layers."""

from pathlib import Path

import pytest
from server_testlib import PASSWORD, make_app, stamp

from trailgrep.api import ApiError
from trailgrep.auth import Principal
from trailgrep.engine.chunk import store
from trailgrep.engine.chunk.engine import ChunkEngine
from trailgrep.health.checks import check_engine


@pytest.mark.parametrize("scoped", [False, True])
@pytest.mark.parametrize("allow", [False, True])
def test_missing_receipt_at_the_api(tmp_path, monkeypatch, scoped, allow):
    monkeypatch.setattr(store, "SEAL_SECONDS", 600)
    engine = ChunkEngine(str(tmp_path / "chunks"), scan_workers=0,
                         background_maintenance=False)
    for name in (["main", "other"] if scoped else ["main"]):
        engine.create_index(name)
        engine.ingest(name, [{"_time": stamp(30), "_type": "custom:json", "team": "a",
                              "msg": "needle"}])
    folder = engine._folder("main")
    receipt, = folder.survey().receipts.values()
    (Path(folder.path) / receipt).unlink()
    engine.close()

    engine = ChunkEngine(str(tmp_path / "chunks"), scan_workers=0,
                         background_maintenance=False)
    app = make_app(tmp_path, engine=engine, config={"search_allow_partial_results": allow})
    try:
        principal = Principal.system()
        if scoped:
            # Distinct policies force the per-index merge path.
            for name, condition in (("main", "team=a"), ("other", "team=a or team=b")):
                app.store.create("roles", {"name": name + "-only", "permissions": ["query:run"],
                                           "indexes": [name], "restriction_filter": condition})
            user = app.auth.create_user("reader@example.com", PASSWORD,
                                        roles=["main-only", "other-only"])
            principal = Principal("user", user_id=user.id, username="reader@example.com")
        if allow:
            result = app.query(principal, "msg:needle")
            assert result.meta["partial"] and result.meta["unacknowledged"]
            assert len(result.events) == int(scoped)
        else:
            with pytest.raises(ApiError) as caught:
                app.query(principal, "msg:needle")
            assert (caught.value.status, caught.value.code) == (503, "incomplete_index")
        assert app.metrics.value("trailgrep_queries_total",
                                 {"source": "api", "outcome": "integrity"}) == 1
        assert engine.verify_index("main")["unresolved"] == 1
        assert check_engine(app, app.now())["level"] == "fail"
        assert app.index_verification["failed"] == 0
        assert app.index_verification["unresolved"] == 1
        assert "trailgrep_index_integrity_ok 0" in app.metrics.render()
    finally:
        app.close()
