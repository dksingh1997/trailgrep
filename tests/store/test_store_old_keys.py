"""`TRAILGREP_SECRET_KEY_OLD` stands for the key the server ran with, whatever that key
holds.

The current key is used exactly as it is given. The old variable was cut at every comma
and each piece was stripped, so a key with a comma in it, or with white space at an end
(the last byte of a key file), became another key the moment it was "moved to" the old
variable, as the rotation procedure says to do. Its secrets were then reported as being
under a key the server was not started with, and the key could never be rotated away
from. A piece under 16 characters stopped the server with a message that blamed
`TRAILGREP_SECRET_KEY`.

The value is now read every way it can be meant (`trailgrep.store.secrets.old_keys`).
All keys here are invented.
"""

import pytest

from trailgrep.store import Store
from trailgrep.store.errors import SecretError
from trailgrep.store.secrets import SecretBox, old_keys

NEW = "test-key-not-real-second-0002"
PLAIN = "test-key-not-real-first-0001"
ODD_KEYS = [
    "test-key-not-real,with-a-comma-0001",      # a comma inside the key
    "test-key-not-real-trailing-0001 ",         # a space at the end
    " test-key-not-real-leading-0001",          # and at the start
    "test-key-not-real-0001,tail",              # a comma with a short piece after it
    "test-key-not-real-0001\n",                 # the newline of a key file
    ",test-key-not-real-0001,",                 # commas at both ends
    "test-key-not-real , spaced-out-key-0001",  # a comma with spaces around it
]
IDS = ["comma", "trailing-space", "leading-space", "short-piece", "newline", "outer-commas",
       "spaced-comma"]


def box(key, old=None):
    env = {"TRAILGREP_SECRET_KEY": key}
    if old is not None:
        env["TRAILGREP_SECRET_KEY_OLD"] = old
    return SecretBox.from_env(env)


@pytest.mark.parametrize("key", ODD_KEYS, ids=IDS)
def test_a_key_the_server_ran_with_is_the_same_key_in_the_old_variable(key):
    token = box(key).encrypt("s3cret", "sinks/1/token")
    rotating = box(NEW, key)
    assert rotating.decrypt(token, "sinks/1/token") == "s3cret"
    assert box(key).key_id in rotating.old_key_ids() and not rotating.is_current(token)


@pytest.mark.parametrize("key", ODD_KEYS, ids=IDS)
def test_the_store_rotates_away_from_such_a_key(tmp_path, key):
    path = str(tmp_path / "trailgrep.db")
    store = Store(path, env={"TRAILGREP_SECRET_KEY": key})
    made = store.create("sinks", {"name": "hook", "type": "webhook", "config": {
        "url": "https://hooks.example.test/x", "hmac_secret": "hmac-not-real-1"}})
    store.close()
    for given in ({"env": {"TRAILGREP_SECRET_KEY": NEW, "TRAILGREP_SECRET_KEY_OLD": key}},
                  # the other way a store is given its key: by the caller, not the environment
                  {"secret_key": NEW, "env": {"TRAILGREP_SECRET_KEY_OLD": key}}):
        store = Store(path, **given)
        found = store.secret_status()
        assert (found["old"], found["unreadable"]) == (1, 0), found
        assert store.reveal("sinks", made.id).body["config"]["hmac_secret"] == "hmac-not-real-1"
        store.close()
    store = Store(path, env={"TRAILGREP_SECRET_KEY": NEW, "TRAILGREP_SECRET_KEY_OLD": key})
    assert store.rotate_secrets() == 1 and store.rotate_secrets() == 0
    store.close()
    store = Store(path, env={"TRAILGREP_SECRET_KEY": NEW})        # the old key is removed
    assert store.secret_status()["current"] == 1
    assert store.reveal("sinks", made.id).body["config"]["hmac_secret"] == "hmac-not-real-1"
    store.close()


def test_a_list_of_earlier_keys_is_still_a_list():
    other = "test-key-not-real-third-0003"
    first = box(PLAIN).encrypt("one", "a")
    second = box(other).encrypt("two", "a")
    for text in ("%s,%s" % (PLAIN, other), " %s , %s " % (PLAIN, other),
                 "%s,,%s," % (other, PLAIN)):
        rotating = box(NEW, text)
        assert rotating.decrypt(first, "a") == "one" and rotating.decrypt(second, "a") == "two"
        # The ids of the keys that were listed come first.
        assert rotating.old_key_ids()[:2] == [box(key).key_id for key in old_keys(text)[:2]]


def test_one_plain_key_is_read_as_one_key():
    assert old_keys(PLAIN) == [PLAIN]
    assert box(NEW, PLAIN).old_key_ids() == [box(PLAIN).key_id]
    assert old_keys(None) == [] and old_keys("") == [] and old_keys("  \n") == []
    assert box(NEW).old_key_ids() == [] and box(NEW, "").old_key_ids() == []


def test_every_reading_is_given_once_and_a_short_one_is_left_out():
    assert old_keys("test-key-not-real-0001,tail") == [
        "test-key-not-real-0001", "test-key-not-real-0001,tail"]
    assert old_keys("test-key-not-real-trailing-0001 ") == [
        "test-key-not-real-trailing-0001", "test-key-not-real-trailing-0001 "]
    assert old_keys("%s,%s" % (PLAIN, NEW)) == [PLAIN, NEW, "%s,%s" % (PLAIN, NEW)]


@pytest.mark.parametrize("text", ["short", "a,b,c", "fifteen-chars-x", " , tail ,"])
def test_a_value_that_holds_no_key_is_an_error_that_names_the_right_variable(tmp_path, text):
    with pytest.raises(SecretError) as refused:
        box(NEW, text)
    assert "TRAILGREP_SECRET_KEY_OLD" in str(refused.value)
    assert "TRAILGREP_SECRET_KEY must" not in str(refused.value)
    with pytest.raises(SecretError):
        Store(str(tmp_path / "trailgrep.db"), secret_key=NEW,
              env={"TRAILGREP_SECRET_KEY_OLD": text})


def test_a_wrong_old_key_still_reads_nothing():
    token = box(PLAIN).encrypt("s3cret", "a")
    with pytest.raises(SecretError):
        box(NEW, "test-key-not-real-other-0009").decrypt(token, "a")
    with pytest.raises(SecretError):                 # a piece of the key is not the key
        box(NEW, PLAIN[:20]).decrypt(token, "a")
