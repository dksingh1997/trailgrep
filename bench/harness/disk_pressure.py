"""Linux-only fault drill. Mount a new 32 MiB tmpfs at /tg-test-disk in Docker."""

from __future__ import annotations

import errno
import json
import os
import shutil
import sys
import threading
from pathlib import Path

from trailgrep.cluster.ingestnode import Claimer, NodeSettings, job_status
from trailgrep.cluster.writerlimits import MIN_FREE
from trailgrep.engine import open_engine

ROOT = Path("/tg-test-disk")
MIB = 1 << 20


def require(ok, message):
    if not ok:
        raise RuntimeError(message)


def isolated():
    if not Path("/.dockerenv").is_file() or not ROOT.is_dir() or ROOT.is_symlink():
        return False
    mounted = any(line.split()[4] == str(ROOT) and " - tmpfs " in line
                  for line in Path("/proc/self/mountinfo").read_text().splitlines())
    return mounted and shutil.disk_usage(ROOT).total == 32 * MIB and not any(ROOT.iterdir())


def run():
    require(isolated(), "Needs a new, empty, dedicated 32 MiB Docker tmpfs")
    sys.path.insert(0, str(Path(__file__).resolve().parents[2] / "tests" / "ingest"))
    from test_ingest_support import cloudtrail_file, sample_event

    os.environ[MIN_FREE] = str(4 * MIB)
    source = ROOT / "source"
    source.mkdir()
    settings = NodeSettings(
        source=source.as_uri(), job="disk-test", engine="chunk", engine_url=str(ROOT / "index"),
        rule=dict(id="pressure", name="Disk test", index="disk", source_type="aws:cloudtrail",
                  prefix="", key_regex=r"\.json\.gz$"), partitions=4, batch_events=50, batch_bytes=MIB,
        lease_seconds=30.0, list_seconds=0.0, options={"scan_workers": 0, "chunk_rows": 100})

    def write():
        return Claimer(settings, threading.Event()).run()

    def add(n):
        (source / ("%d.json.gz" % n)).write_bytes(
            cloudtrail_file([sample_event(100 * n + i) for i in range(100)]))

    add(0)
    first = write()
    require(first["events"] == 100, "seed failed")
    add(1)
    pad = ROOT / "pad"
    with pad.open("xb", buffering=0) as stream:
        try:
            for _ in range(34):
                stream.write(bytes(MIB))
        except OSError as err:
            if err.errno != errno.ENOSPC:
                raise
        else:
            raise RuntimeError("ENOSPC injection did not happen")
        # Leave room for housekeeping, still below the 4 MiB admission floor.
        stream.truncate(30 * MIB)
    try:
        require(shutil.disk_usage(ROOT).free < 4 * MIB, "not below the disk floor")
        paused = write()
        status = job_status(settings)
        require(not paused["ok"] and not paused["events"] and not status["held"]
                and status["events"] == 100, "storage pressure did not protect committed data")
    finally:
        pad.unlink()
    resumed = write()
    status = job_status(settings)
    require(resumed["ok"] and resumed["events"] == 100 and status["events"] == 200
            and not status["left"] and not status["failed"], "did not recover")
    engine = open_engine("chunk", settings.engine_url, scan_workers=0)
    try:
        report = engine.verify_index("disk", deep=True)
        require(report["events"] == 200 and not report["unresolved"], "deep audit failed")
    finally:
        engine.close()
    replay = write()
    require(replay["ok"] and not replay["events"], "unexpected replay")
    print(json.dumps(dict(enospc=True, paused=paused["events"], resumed=resumed["events"],
                          replay=replay["events"], final=status["events"], held=status["held"])))


if __name__ == "__main__":
    run()
