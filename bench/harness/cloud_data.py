"""Stage or verify the 24 GB fleet corpus in a dedicated cloud run prefix.

Run fleet_drills prepare first. Supply credentials through the environment only.
    python3 -m bench.harness.cloud_data stage --raw DIR --oracle DIR --url gs://bucket/RUN/raw/
    python3 -m bench.harness.cloud_data verify --raw DIR --oracle DIR --url gs://bucket/RUN/raw/
"""

from __future__ import annotations

import argparse
import gzip
import hashlib
import json
import os
import re
import sys
import time
from contextlib import closing
from pathlib import Path

from trailgrep.objstore import open_listed, open_store, put_if_absent

EXPECTED = (200, 19_392_070, 23_892_234_520)  # files, rows, uncompressed bytes
MAX_FILE = 128 << 20  # the conditional-write API takes one compressed file as bytes
URL = re.compile(r"(?:az|gs|s3)://[a-z0-9][a-z0-9.-]*/(?:[a-zA-Z0-9][a-zA-Z0-9._-]*/)+raw/?")


class Failure(Exception):
    """Only fixed diagnostics may go to stderr. Provider errors can contain credentials."""


def require(ok, message):
    if not ok:
        raise Failure(message)


def digest(stream):
    sha = hashlib.sha256()
    size = 0
    for block in iter(lambda: stream.read(1 << 20), b""):
        sha.update(block)
        size += len(block)
    return size, sha.hexdigest()


def local_files(raw, oracle):
    manifest = json.loads((oracle / "manifest.json").read_text(encoding="utf-8"))
    entries = manifest["files"]
    require((len(entries), manifest["rows"], manifest["raw_bytes"]) == EXPECTED,
            "Expected the complete 24 GB benchmark oracle.")
    require(raw.is_dir() and not raw.is_symlink(), "Invalid raw directory.")
    keys = set()
    for folder in raw.iterdir():
        require(not folder.is_symlink() and folder.is_dir(), "Unexpected item in raw directory.")
        for path in folder.iterdir():
            require(not path.is_symlink() and path.is_file() and path.name.endswith(".gz"),
                    "Unexpected item in raw tree.")
            keys.add(path.relative_to(raw).as_posix())
    require(len(keys) == len(entries) and keys == {entry[0] for entry in entries},
            "Raw files differ from the oracle's file list.")
    result = {}
    total = 0
    for key, _, packed, expected in entries:
        with (raw / key).open("rb") as stream:
            before = os.fstat(stream.fileno())
            require(0 < packed <= MAX_FILE and before.st_size == packed,
                    "Compressed source size differs or exceeds the per-file limit.")
            with gzip.GzipFile(fileobj=stream, mode="rb") as unzipped:
                size, sha = digest(unzipped)
            require(sha == expected, "Local source does not match the oracle's SHA-256.")
            total += size
            stream.seek(0)
            result[key] = digest(stream)
            require(os.fstat(stream.fileno()).st_mtime_ns == before.st_mtime_ns
                    and result[key][0] == packed, "Local source changed while checking it.")
    require(total == manifest["raw_bytes"] and sum(row[1] for row in entries) == manifest["rows"]
            and sum(v[0] for v in result.values()) == manifest["gzip_bytes"],
            "Source totals do not match the oracle.")
    return result


def retry(operation):
    for attempt in range(3):
        try:
            return operation()
        except Failure:
            raise
        except Exception:
            if attempt == 2:
                raise Failure("Storage operation failed. Check credentials and retry.") from None
            time.sleep(0.5 * (2 ** attempt))


def listing(store, files):
    items = {}
    for info in store.list():
        require(info.key in files and info.key not in items,
                "Unexpected or duplicate remote object. Use a fresh run prefix.")
        require(bool(info.etag), "Cannot verify a remote object without an ETag.")
        require(info.size == files[info.key][0], "Remote object has a different size.")
        items[info.key] = info
    return items


def readback(store, info):
    stream, confirm = open_listed(store, info)
    with closing(stream):
        result = digest(stream)
        if confirm:
            confirm()
    return result


def run(action, raw, oracle, url):
    require(URL.fullmatch(url), "Use az://, s3:// or gs:// with a dedicated RUN/raw/ prefix "
            "and no URL options.")
    files = local_files(raw, oracle)
    store = open_store(url)
    existing = retry(lambda: listing(store, files))
    missing = sorted(files.keys() - existing.keys())
    require(action == "stage" or not missing, "Remote files are missing.")
    for key, item in existing.items():
        require(retry(lambda: readback(store, item)) == files[key],
                "Remote SHA-256 mismatch. Use a fresh run prefix.")
    for key in missing:
        with (raw / key).open("rb") as stream:
            data = stream.read(files[key][0] + 1)
        require((len(data), hashlib.sha256(data).hexdigest()) == files[key],
                "Local source changed before upload.")
        # A timeout after a successful upload can return False on retry. Whether
        # another writer won or the first attempt succeeded, read back the winner.
        created = retry(lambda: put_if_absent(store, key, data))
        require(created is not None, "Conditional creation unavailable. Refusing to overwrite.")
        del data
    current = retry(lambda: listing(store, files))
    require(current.keys() == files.keys(), "Remote object set is incomplete.")
    for key, item in current.items():
        if key in existing:
            require(item.etag == existing[key].etag, "An existing object changed. Retry.")
        else:
            require(retry(lambda: readback(store, item)) == files[key],
                    "Uploaded object differs from source. Use a fresh run prefix.")
    if missing:
        final = retry(lambda: listing(store, files))
        require({k: v.etag for k, v in final.items()} == {k: v.etag for k, v in current.items()},
                "Remote files changed during verification. Retry.")
    return {"ok": True, "mode": action, "verified_files": len(files), "reused": len(existing),
            "gzip_bytes": sum(pair[0] for pair in files.values()),
            "raw_bytes": EXPECTED[2], "rows": EXPECTED[1]}


class Parser(argparse.ArgumentParser):
    def error(self, message):
        self.exit(2, "Invalid arguments. Use --help for usage.\n")


def main(argv=None):
    parser = Parser(description=__doc__)
    parser.add_argument("action", choices=["stage", "verify"])
    parser.add_argument("--raw", type=Path, required=True)
    parser.add_argument("--oracle", type=Path, required=True)
    parser.add_argument("--url", required=True)
    args = parser.parse_args(argv)
    try:
        print(json.dumps(run(**vars(args)), sort_keys=True))
        return 0
    except Failure as err:
        print(str(err), file=sys.stderr)
    except Exception:
        print("Cannot validate source, oracle or storage settings.", file=sys.stderr)
    return 1


if __name__ == "__main__":
    sys.exit(main())
