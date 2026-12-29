"""Take a disposable loopback S3 stand-in offline during a real read and write.

Run this standalone with no network other than loopback. This is a storage
retry and consistency check. Use fleet_drills --plan store-away for the
separate multi-container test.
"""

import json
import os
import socket
import tempfile
import threading
import time
from concurrent.futures import ThreadPoolExecutor
from contextlib import closing
from pathlib import Path
from unittest.mock import patch

from trailgrep.engine.chunk.engine import ChunkEngine

from . import s3_standin


def _check(value, reason):
    if not value:
        raise RuntimeError(reason)


def _events(start):
    return [{"_id": "row-%03d" % i, "_time": "2026-01-01T00:00:00Z", "sequence": i}
            for i in range(start, start + 50)]


def _read(engine):
    result = engine.search(["isolation"], {"size": 100, "track_total_hits": True})
    hits = result["hits"]
    total = hits["total"]
    count = total["value"]
    _check(total["relation"] == "eq" and count in (50, 100) and not result.get("partial")
           and not result.get("timed_out") and not result["_shards"]["failed"],
           "partial or unexpected result during storage isolation")
    _check(len(hits["hits"]) == count and
           {hit["_source"]["sequence"] for hit in hits["hits"]} == set(range(count)),
           "missing or duplicate records")
    return count


def _run(root, outage):
    def serve(port):
        store = s3_standin.serve(str(root / "store"), port)
        threading.Thread(target=store.serve_forever, daemon=True).start()
        return store

    def open_node(name):
        return closing(ChunkEngine("s3://standin/isolated", chunk_rows=20, scan_workers=0,
                                   cache_dir=str(root / name), lease_settle=0))

    server = serve(0)
    address = server.server_address
    os.environ["TRAILGREP_S3_ENDPOINT"] = "http://127.0.0.1:%d" % address[1]
    try:
        with open_node("writer") as writer, open_node("reader") as reader:
            writer.create_index("isolation")
            _check(writer.ingest("isolation", _events(0))["ingested"] == 50, "seed failed")
            server.shutdown()
            server.server_close()
            server = None
            with socket.socket() as probe:
                _check(probe.connect_ex(address) != 0, "store remained reachable")
            with ThreadPoolExecutor(2) as pool:
                start = time.monotonic()
                read = pool.submit(_read, reader)
                write = pool.submit(writer.ingest, "isolation", _events(50))
                time.sleep(outage)
                elapsed = time.monotonic() - start
                pending = not read.done() and not write.done()
                server = serve(address[1])
                observed = read.result()
                _check(write.result() == {"ingested": 50, "rejected": 0} and pending,
                       "requests did not survive the outage")
            with open_node("fresh") as fresh:
                _check(_read(fresh) == 100, "incomplete read after recovery")
                audit = fresh.verify_index("isolation", deep=True)
                _check(audit["events"] == 100 and not audit["unresolved"], "failed deep audit")
            return {"offline_seconds": round(elapsed, 3), "overlapping_read": observed,
                    "written": 50, "verified": 100, "attempts": 8}
    finally:
        if server is not None:
            server.shutdown()
            server.server_close()


def run():
    with tempfile.TemporaryDirectory() as folder:
        env = {"HOME": folder, "AWS_ACCESS_KEY_ID": s3_standin.ACCESS_KEY,
               "AWS_SECRET_ACCESS_KEY": s3_standin.SECRET_KEY, "AWS_REGION": "us-east-1",
               "TRAILGREP_BUCKET_ATTEMPTS": "8", "TRAILGREP_BUCKET_IDLE_CONNECTIONS": "0",
               "TRAILGREP_CHUNK_CACHE_DIR": str(Path(folder) / "cache")}
        with patch.dict(os.environ, env, clear=True):
            return _run(Path(folder), 20)


if __name__ == "__main__":
    print(json.dumps(run()))
