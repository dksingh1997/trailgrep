"""`move`: an object gets another key.

A push receiver writes a buffer object under a provisional key and gives it its own
key when its request is accepted. What it relies on: after a move the object is under
the new key, whole; a move of an object that is not there leaves nothing under the new
key; and whoever deletes the object under its old key stops a move that has not
finished, also in a store that can only copy and delete.
"""

import io

import pytest

from trailgrep.objstore import LocalStore, move

DATA = b'{"msg": "one"}\n{"msg": "two"}\n'
OLD = "collect/cr_0123/app/2026/12/20/11/a.ndjson.gz.arriving"
NEW = "collect/cr_0123/app/2026/12/20/11/a.ndjson.gz"


@pytest.fixture
def store(tmp_path):
    return LocalStore(str(tmp_path / "root"))


def keys(store):
    return [info.key for info in store.list("")]


def read(store, key):
    with store.open(key) as stream:
        return stream.read()


class Plain(object):
    """A store with the five methods every store has and no step that moves an
    object: a bucket, or the store of a plugin."""

    def __init__(self):
        self.objects = {}
        self.calls = []

    def list(self, prefix=""):
        return iter(sorted(key for key in self.objects if key.startswith(prefix)))

    def open(self, key):
        if key not in self.objects:
            raise FileNotFoundError(key)
        return io.BytesIO(self.objects[key])

    def put(self, key, data):
        self.calls.append(("put", key))
        self.objects[key] = bytes(data)

    def exists(self, key):
        return key in self.objects

    def delete(self, key):
        self.calls.append(("delete", key))
        self.objects.pop(key, None)


def test_a_local_folder_moves_an_object_in_one_step(store):
    store.put(OLD, DATA)
    assert move(store, OLD, NEW) is True
    assert keys(store) == [NEW]
    assert read(store, NEW) == DATA


def test_a_local_folder_makes_the_folder_of_the_new_key(store):
    store.put("a.bin", DATA)
    store.move("a.bin", "deep/down/b.bin")
    assert keys(store) == ["deep/down/b.bin"]


def test_a_move_of_an_object_that_is_not_there_leaves_nothing(store):
    with pytest.raises(FileNotFoundError):
        move(store, OLD, NEW)
    assert keys(store) == []


def test_a_local_folder_replaces_what_was_under_the_new_key(store):
    store.put(NEW, b"older")
    store.put(OLD, DATA)
    move(store, OLD, NEW)
    assert keys(store) == [NEW] and read(store, NEW) == DATA


def test_a_store_without_the_step_copies_and_deletes():
    store = Plain()
    store.put(OLD, DATA)
    assert move(store, OLD, NEW) is False
    assert store.objects == {NEW: DATA}
    assert store.calls[1:] == [("put", NEW), ("delete", OLD)]


def test_a_store_without_the_step_leaves_nothing_when_the_object_is_not_there():
    store = Plain()
    with pytest.raises(FileNotFoundError):
        move(store, OLD, NEW)
    assert store.objects == {} and store.calls == []


def test_a_delete_of_the_old_key_stops_a_move_that_copies():
    """The object is deleted under its old key while the copy is written. The copy is
    taken away again: whoever deleted the object finds nothing under the new key
    afterwards, and can rely on that."""
    class Deleted(Plain):
        def put(self, key, data):
            Plain.put(self, key, data)
            if key == NEW:
                self.objects.pop(OLD, None)     # someone else deletes it just now

    store = Deleted()
    store.put(OLD, DATA)
    with pytest.raises(FileNotFoundError):
        move(store, OLD, NEW)
    assert store.objects == {}


def test_an_old_key_that_cannot_be_deleted_is_no_error_of_a_move_that_copies():
    """The object is under the new key, whole. That it is under the old one as well
    is for whoever looks after old keys."""
    class Stubborn(Plain):
        def delete(self, key):
            raise OSError("the store did not answer")

    store = Stubborn()
    store.put(OLD, DATA)
    assert move(store, OLD, NEW) is False
    assert store.objects == {OLD: DATA, NEW: DATA}


def test_a_copy_that_fails_leaves_the_object_under_its_old_key():
    class Full(Plain):
        def put(self, key, data):
            if key == NEW:
                raise OSError("no room")
            Plain.put(self, key, data)

    store = Full()
    store.put(OLD, DATA)
    with pytest.raises(OSError):
        move(store, OLD, NEW)
    assert store.objects == {OLD: DATA}
