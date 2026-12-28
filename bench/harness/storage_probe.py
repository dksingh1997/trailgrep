"""Prove the storage primitives required by a distributed receipt-enabled job.

Writes one unpredictable key under the explicitly selected *test* prefix. It
never modifies existing objects, never lists credentials and removes its own key.
"""

import argparse
import concurrent.futures
import json
import secrets
from typing import Any

from trailgrep.objstore import open_store, put_if_absent, put_if_match, read_range, read_tagged


class Incompatible(Exception):
    pass


def require(ok: bool, operation: str) -> None:
    if not ok:
        raise Incompatible(operation)


def probe(store: Any) -> dict:
    key = "probe-" + secrets.token_hex(16)
    owned = False
    try:
        require(put_if_absent(store, key, b"original") is True, "initial conditional create")
        owned = True
        require(put_if_absent(store, key, b"unexpected") is False, "duplicate create accepted")
        body, tag = read_tagged(store, key)
        require(body == b"original" and bool(tag), "tagged read")
        require(read_range(store, key, 1, 4) == b"rigi", "range read")
        require([item.key for item in store.list(key)] == [key], "list after create")
        values = [("winner-%d" % n).encode() for n in range(4)]
        with concurrent.futures.ThreadPoolExecutor(4) as pool:
            won = list(pool.map(lambda data: put_if_match(store, key, data, tag), values))
        require(won.count(True) == 1 and won.count(False) == 3, "conditional race")
        require(put_if_match(store, key, b"stale", tag) is False, "stale overwrite accepted")
        require(read_tagged(store, key)[0] == values[won.index(True)], "lost winning write")
    finally:
        if owned:
            store.delete(key)
    require(not store.exists(key), "delete")
    return {"ok": True, "competing_writers": 4, "winners": 1}


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--test-prefix", required=True)
    args = parser.parse_args()
    try:
        result = probe(open_store(args.test_prefix))
    except Exception as err:
        # Provider errors may contain signed URLs and user-supplied resource names.
        print(json.dumps({"ok": False, "error": str(err) if isinstance(err, Incompatible)
                          else type(err).__name__}))
        return 1
    print(json.dumps(result))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
