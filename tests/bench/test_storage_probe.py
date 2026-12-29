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


def test_failed_initial_create_never_deletes_an_existing_key(tmp_path, monkeypatch):
    from bench.harness import storage_probe as p

    store = LocalStore(str(tmp_path))
    monkeypatch.setattr(p.secrets, "token_hex", lambda n: "preexisting")
    store.put("probe-preexisting", b"untouched")
    with pytest.raises(Incompatible, match="initial conditional create"):
        probe(store)
    assert p.read_tagged(store, "probe-preexisting")[0] == b"untouched"


@pytest.mark.parametrize("operation", ["tagged read", "range read", "list after create",
                                       "stale overwrite accepted", "lost winning write", "delete"])
def test_probe_rejects_inconsistent_storage_and_attempts_cleanup(tmp_path, operation, monkeypatch):
    from bench.harness import storage_probe as p

    store = LocalStore(str(tmp_path))
    original_read = p.read_tagged
    original_match = p.put_if_match
    original_list = store.list
    if operation == "range read":
        monkeypatch.setattr(p, "read_range", lambda *args: b"")
    elif operation == "list after create":
        monkeypatch.setattr(store, "list", lambda prefix: [])
    elif operation == "stale overwrite accepted":
        monkeypatch.setattr(p, "put_if_match", lambda s, key, body, tag:
                            body == b"stale" or original_match(s, key, body, tag))
    elif operation == "delete":
        monkeypatch.setattr(store, "delete", lambda key: None)
    else:
        def inconsistent(*args):
            body, tag = original_read(*args)
            if operation == "tagged read":
                return body, None
            return (body if body == b"original" else b"wrong"), tag

        monkeypatch.setattr(p, "read_tagged", inconsistent)
    with pytest.raises(Incompatible, match=operation):
        probe(store)
    assert len(list(original_list())) == int(operation == "delete")
