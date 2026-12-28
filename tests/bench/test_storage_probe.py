import pytest

from bench.harness.storage_probe import Incompatible, probe
from trailgrep.objstore import LocalStore


def test_probe_only_touches_own_key(tmp_path):
    store = LocalStore(str(tmp_path))
    store.put("existing", b"untouched")
    assert probe(store)["winners"] == 1
    assert [obj.key for obj in store.list()] == ["existing"]


def test_probe_rejects_unsafe_store(tmp_path, monkeypatch):
    store = LocalStore(str(tmp_path))
    monkeypatch.setattr(store, "put_if_match", lambda *args: True)
    with pytest.raises(Incompatible, match="conditional race"):
        probe(store)
    assert not list(store.list())
