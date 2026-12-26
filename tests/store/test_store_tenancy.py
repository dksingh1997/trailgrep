"""The ownership check and creation of a new database happen in the same transaction."""

import sqlite3
from concurrent.futures import ThreadPoolExecutor

import pytest

from trailgrep.core.tenancy import TENANT_ID, tenant_id
from trailgrep.store import Store
from trailgrep.store.errors import MigrationError
from trailgrep.store.schema import database_tenant


@pytest.mark.parametrize("bad", ["", ".", "..", "a/b", "A", "-a", "a-", "a b", "acme\n",
                                 "x" * 25, None])
def test_no_implicit_default_for_invalid_tenant(bad):
    with pytest.raises(ValueError, match=TENANT_ID):
        tenant_id({TENANT_ID: bad})


def test_tenant_reopens_only_its_own_store(db_path):
    env = {TENANT_ID: "acme-2"}
    with Store(db_path, env=env) as db:
        db.set_setting("workspace", {"name": "Renamed"})
    for other in ({}, {TENANT_ID: "acme"}):
        with pytest.raises(MigrationError, match="different tenant"):
            Store(db_path, env=other)
    with Store(db_path, env=env) as db:
        assert db.get_setting("workspace") == {"name": "Renamed"}
        assert db.tenant_id == "acme-2"


def test_cannot_claim_standalone_data(db_path):
    with Store(db_path, env={}) as db:
        db.set_setting("workspace", {"name": "Legacy"})
    with pytest.raises(MigrationError, match="standalone"):
        Store(db_path, env={TENANT_ID: "new"})
    with Store(db_path, env={}) as db:
        assert db.get_setting("workspace") == {"name": "Legacy"}
        assert db.tenant_id is None


def test_database_binding_is_atomic(db_path):
    # Enable WAL first so this exercises contention for the migration transaction.
    with sqlite3.connect(db_path) as conn:
        conn.execute("PRAGMA journal_mode=WAL")
    conn.close()

    def claim(name):
        try:
            with Store(db_path, env={TENANT_ID: name}) as db:
                return db.tenant_id
        except MigrationError:
            return None

    with ThreadPoolExecutor(2) as pool:
        winners = list(filter(None, pool.map(claim, ("alpha", "beta"))))
    assert len(winners) == 1
    with sqlite3.connect(db_path) as conn:
        assert database_tenant(conn) == winners[0]
    conn.close()


def test_empty_binding_is_never_a_standalone_store(db_path):
    with Store(db_path, env={TENANT_ID: "alpha"}) as db:
        with db.transaction() as conn:
            conn.execute("DELETE FROM tenant_binding")
    with pytest.raises(MigrationError, match="invalid tenant"):
        Store(db_path, env={})
