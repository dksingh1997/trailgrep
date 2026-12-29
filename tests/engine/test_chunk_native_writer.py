"""Native hash batches must have exactly the same keys as the Python writer."""

import random

import pytest

from trailgrep.engine.chunk import native, rows, tokenindex


@pytest.mark.parametrize("seed", range(8))
def test_token_hashes_equal_python(seed):
    if not native.available() or not native.can_hash_ascii():
        pytest.skip("build the current Rust library")
    rand = random.Random(seed)
    values = ["42", "23", "a.1.2.3", "1\x002", "HELLO_world", "9 " + "A" * 255 + " 8",
              "a" * 254, "A" * 255, "1—2", "ıſKK", "x.A" * 20, "", "3---4"]
    values += ["".join(chr(rand.randrange(128)) for i in range(rand.randrange(300)))
               for j in range(120)]
    values *= 2
    reference, left, batch = set(), set(), []
    assert rows._add_all_tokens(values, reference, set()) == rows._add_all_tokens(
        values, left, set(), batch)
    actual = {tokenindex.token_hash(v) for v in left}
    actual.update(native.ascii_hashes(batch))
    assert actual == {tokenindex.token_hash(v) for v in reference}


def test_older_library_can_still_write(monkeypatch):
    if not native.available():
        pytest.skip("build a Rust library")
    monkeypatch.setattr(native._library(), "ascii_hashes", None)
    assert not native.can_hash_ascii()
