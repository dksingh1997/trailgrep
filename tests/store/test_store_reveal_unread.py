"""`Store.reveal(..., unread=)` collects the secrets it cannot read instead of raising."""

import pytest

from trailgrep.store import SecretError, Store


def test_reveal_collects_what_it_cannot_read_only_when_asked(tmp_path):
    env = {"TRAILGREP_SECRET_KEY": "k" * 32, "TRAILGREP_SECRET_ONE": "value-one"}
    store = Store(str(tmp_path / "trailgrep.db"), env=env)
    store.set_setting("several", [{"name": "a", "token": "env:TRAILGREP_SECRET_ONE"},
                                  {"name": "b", "token": "env:TRAILGREP_SECRET_TWO"},
                                  {"name": "c", "token": "typed"}])
    with pytest.raises(SecretError, match="TRAILGREP_SECRET_TWO is not set"):
        store.reveal("settings", "several")
    unread = {}
    value = store.reveal("settings", "several", unread=unread).body["value"]
    assert [item["token"] for item in value] == ["value-one", "env:TRAILGREP_SECRET_TWO",
                                                 "typed"]
    assert list(unread) == [("value", 1, "token")]
    assert "TRAILGREP_SECRET_TWO is not set" in unread[("value", 1, "token")].message
    env["TRAILGREP_SECRET_TWO"] = "value-two"
    unread = {}
    assert store.reveal("settings", "several", unread=unread).body["value"][1]["token"] \
        == "value-two" and unread == {}
    store.close()
