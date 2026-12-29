"""Rehearse a stopped local deployment's recovery, using disposable data only.

    PYTHONPATH=src python3 -m bench.harness.restore_drill

No user-supplied paths, network clients, credentials or running server required.
"""

from __future__ import annotations

import argparse
import gzip
import hashlib
import json
import os
import shutil
import tarfile
import tempfile
import threading
from collections import Counter
from contextlib import closing
from pathlib import Path
from typing import Any

INDEX = "recovery"
GROUPS = "_index=recovery | stats count() as n by eventName"
FILTER = "_index=recovery eventName=GetUser | stats count() as n"


class DrillError(RuntimeError):
    pass


def require(condition: bool, message: str) -> None:
    if not condition:
        raise DrillError(message)


def inventory(root: Path) -> dict[str, str]:
    """Checksum every file, including hidden files and ingestion state."""
    require(root.is_dir() and not root.is_symlink(), "invalid snapshot root")
    files = {}
    for path in sorted(root.rglob("*")):
        require(not path.is_symlink(), "unexpected symbolic link")
        if path.is_dir():
            continue
        require(path.is_file(), "unexpected special file")
        digest = hashlib.sha256()
        with path.open("rb") as stream:
            for block in iter(lambda: stream.read(1 << 20), b""):
                digest.update(block)
        files[path.relative_to(root).as_posix()] = digest.hexdigest()
    return files


def check(root: Path, expected: dict[str, str]) -> None:
    require(bool(expected) and inventory(root) == expected, "snapshot inventory mismatch")


def event(number: int) -> dict[str, Any]:
    return {"eventID": "drill-%04d" % number,
            "eventTime": "2026-12-01T00:%02d:%02dZ" % divmod(number, 60),
            "eventName": ("GetUser", "CreateRole", "ListRoles")[number % 3],
            "eventSource": "iam.amazonaws.com", "sequence": number}


def source(folder: Path, name: str, start: int, end: int) -> None:
    data = {"Records": [event(n) for n in range(start, end)]}
    with (folder / (name + ".json.gz")).open("xb") as stream:
        stream.write(gzip.compress(json.dumps(data).encode(), mtime=0))


def engine(index: Path) -> Any:
    from trailgrep.engine import open_engine

    return open_engine("chunk", str(index), scan_workers=0, search_nodes=(),
                       background_maintenance=False)


def _ingest_report(raw: Path, index: Path, stop_after: int = 0) -> dict:
    from trailgrep.cluster.ingestnode import Claimer, NodeSettings

    settings = NodeSettings(
        source=raw.as_uri(), job="recovery", engine="chunk", engine_url=str(index),
        rule={"id": "recovery", "name": "Recovery", "index": INDEX,
              "source_type": "aws:cloudtrail", "key_regex": r"\.json\.gz$"},
        partitions=1, batch_events=32)
    stop = threading.Event()
    with closing(engine(index)) as local:
        claimer = Claimer(settings, stop, engine=local)
        if stop_after:
            original = local.ingest
            calls = 0

            def pause(name, batch):
                nonlocal calls
                answer = original(name, batch)
                calls += 1
                if calls == stop_after:
                    stop.set()  # finish the durable checkpoint and release the lease
                return answer

            local.ingest = pause
        return claimer.run()


def ingest(raw: Path, index: Path, stop_after: int = 0) -> dict:
    report = _ingest_report(raw, index, stop_after)
    require(report["ok"] and not any(report[key] for key in
            ("failed", "errors", "bad_records", "rejected", "changed")),
            "writer reported an ingestion error or a modified object")
    return report


def validate(index: Path, count: int, query: str) -> dict:
    from trailgrep.query import execute, parse

    with closing(engine(index)) as local:
        response = local.search([INDEX], {"query": {"match_all": {}}, "size": count + 1,
                                          "track_total_hits": True})
        require(not response.get("partial") and not response["timed_out"]
                and not response["_shards"]["failed"]
                and response["hits"]["total"] == {"value": count, "relation": "eq"},
                "unexpected event count or incomplete search")
        rows = response["hits"]["hits"]
        require(len(rows) == count, "wrong number of returned events")
        identities = {}
        for hit in rows:
            row = hit["_source"]
            expected = event(row["sequence"])
            require(all(row[k] == v for k, v in expected.items()), "changed event contents")
            identities[row["eventID"]] = row["_id"]
        require(set(identities) == {event(i)["eventID"] for i in range(count)}
                and len(set(identities.values())) == count, "missing or duplicate identities")

        def run(text: str) -> list:
            found = execute(parse(text), local, None, None, limit=100, max_scan=1000)
            require(found.meta.get("exact") and not found.meta.get("partial")
                    and not found.meta.get("approximate"), "inexact query")
            return found.records()

        expected_counts = Counter(event(i)["eventName"] for i in range(count))
        groups = run(query)
        require(len(groups) == len(expected_counts) and
                {r["eventName"]: r["n"] for r in groups} == expected_counts, "wrong groups")
        require(run(FILTER) == [{"n": expected_counts["GetUser"]}], "wrong filtered count")
        return identities


def damaged_copies(root: Path, archive: Path, snapshot: Path, manifest: dict) -> list[str]:
    from trailgrep.server import backup

    rejected = []
    bad = root / "bad.tar"
    shutil.copyfile(archive, bad)
    with tarfile.open(bad, "r:") as content:
        offset = content.getmember("databases/trailgrep.db").offset_data
    with bad.open("r+b") as stream:
        stream.seek(offset)
        stream.write(b"!")  # alter SQLite data without breaking the enclosing tar
    require(bool(backup.verify(str(bad))), "damaged database accepted by verify")
    target = root / "rejected"
    try:
        backup.restore(str(bad), str(target))
    except backup.BackupError:
        require(not (target / "trailgrep.db").exists(), "damaged metadata was installed")
        rejected.append("metadata")
    else:
        raise DrillError("damaged database restored")

    for name, pattern in (("segment", "*.tgs"), ("checkpoint", "*.state.json")):
        broken = root / ("bad-" + name)
        shutil.copytree(snapshot, broken)
        path = next(broken.rglob(pattern))
        if name == "segment":
            with path.open("r+b") as stream:
                old = stream.read(1)[0]
                stream.seek(0)
                stream.write(bytes([old ^ 1]))
        else:
            path.unlink()
        # Inventory catches damage during transfer. Independently challenge
        # the product so a working checksum cannot hide an unsafe resume.
        if name == "segment":
            from trailgrep.engine import EngineError
            with closing(engine(broken)) as local:
                try:
                    local.verify_index(INDEX, deep=True)
                except EngineError:
                    pass
                else:
                    raise DrillError("deep verification accepted a damaged segment")
        else:
            report = _ingest_report(root / "source", broken)
            require(not report["ok"] and report["events"] == 0 and
                    "checkpoint" in str(report["errors"]).lower(),
                    "writer did not refuse missing checkpoint")
            validate(broken, 96, GROUPS)
        try:
            check(broken, manifest)
        except DrillError:
            rejected.append(name)
        else:
            raise DrillError("damaged %s copy accepted" % name)
    return rejected


def progress_copies(root: Path, raw: Path, early: Path, snapshot: Path) -> list[str]:
    """Test the writer directly, independently of the inventory verifier."""
    rejected = []
    for case in ("checkpoint_and_witness", "job_store", "job", "parts", "lease_only",
                 "older_progress", "newer_progress"):
        copy = root / ("progress-" + case)
        old_index = case == "newer_progress"
        count = 32 if old_index else 96
        shutil.copytree(early if old_index else snapshot, copy)
        progress = copy / "_ingest"
        job = progress / "recovery"
        if case in ("job_store", "older_progress", "newer_progress"):
            shutil.rmtree(progress)
            if case != "job_store":
                shutil.copytree((snapshot if old_index else early) / "_ingest", progress)
        elif case == "parts":
            shutil.rmtree(job / "parts")
        elif case == "job":
            (job / "job.json").unlink()
        else:
            for path in (job / "parts").iterdir():
                if ".lease." not in path.name:
                    path.unlink()
            if case == "lease_only":
                (job / "job.json").unlink()
        before = validate(copy, count, GROUPS)
        report = _ingest_report(raw, copy)
        require(not report["ok"] and report["events"] == 0 and
                "StaleJob" in str(report["errors"]), "unsafe writer resume: " + case)
        require(validate(copy, count, GROUPS) == before, "changed the index: " + case)
        rejected.append(case)

    # A missing lease is recoverable. Test two new holders so a leftover
    # higher witness from before the restore cannot strand the second one.
    copy = root / "lease-free"
    shutil.copytree(snapshot, copy)
    lease, = copy.rglob("*.lease.*")
    lease.unlink()
    require(ingest(raw, copy, stop_after=1)["events"] == 32 and
            ingest(raw, copy)["events"] == 15 and ingest(raw, copy)["events"] == 0,
            "lease-free copy could not resume exactly across restarts")
    validate(copy, 143, GROUPS)
    return rejected


def exercise() -> dict:
    from trailgrep.server import backup
    from trailgrep.store import Store

    with tempfile.TemporaryDirectory(prefix="trailgrep-restore-drill-") as folder:
        root = Path(folder).resolve()
        data, raw, index = root / "db", root / "source", root / "index"
        data.mkdir()
        raw.mkdir()
        source(raw, "a", 0, 73)
        source(raw, "b", 73, 143)
        with Store(str(data / "trailgrep.db"), env={}) as store:
            saved = store.create("saved_queries", {"name": "Recovery", "query": GROUPS})
        early = root / "early"
        require(ingest(raw, index, stop_after=1)["events"] == 32, "first batch missing")
        shutil.copytree(index, early)
        require(ingest(raw, index, stop_after=2)["events"] == 64,
                "expected a partial object at the checkpoint")
        before = validate(index, 96, GROUPS)

        # Nothing has the databases, index, or checkpoints open now. Copy the
        # entire index tree separately because the SQLite archive excludes it.
        archive, snapshot = root / "metadata.tar", root / "snapshot"
        db = backup.backup(str(data), str(archive), verify_copy=True)
        require(not backup.verify(str(archive)), "backup failed verification")
        manifest = inventory(index)
        require(any(k.endswith(".state.json") for k in manifest), "missing writer progress")
        shutil.copytree(index, snapshot)
        check(snapshot, manifest)
        rejected = damaged_copies(root, archive, snapshot, manifest)
        progress = progress_copies(root, raw, early, snapshot)

        recovery = root / "recovered"
        restored = recovery / "index"
        recovery.mkdir()
        check(snapshot, manifest)
        shutil.copytree(snapshot, restored)
        check(restored, manifest)
        backup.restore(str(archive), str(recovery / "db"))
        with Store(str(recovery / "db" / "trailgrep.db"), env={}) as store:
            record = store.get("saved_queries", saved.id)
            require(record.body == saved.body and record.version == saved.version,
                    "saved query differs after recovery")
        query = record.body["query"]
        require(validate(restored, 96, query) == before, "restored identities differ")

        # The original input files keep their object identities. Add one
        # distinct object after the snapshot and resume with a fresh writer.
        source(raw, "c", 143, 154)
        replay = ingest(raw, restored)
        require(replay["events"] == 58, "writer did not resume at the saved offset")
        final = validate(restored, 154, query)
        require(all(final[k] == v for k, v in before.items()), "prior events changed")
        again = ingest(raw, restored)
        require(again["events"] == 0 and again["objects"] == 0, "writer replayed completed files")
        require(validate(restored, 154, query) == final, "restart changed the index")
        check(index, manifest)
        check(snapshot, manifest)
        return {"ok": True, "databases": len(db["databases"]), "index_files": len(manifest),
                "snapshot_events": len(before), "resumed_events": replay["events"],
                "verified_events": len(final), "replayed_on_restart": again["events"],
                "damaged_copies_rejected": rejected, "progress_copies_rejected": progress}


def main() -> None:
    argparse.ArgumentParser(description=__doc__).parse_args()
    # Do not pick up live engine addresses, monitoring listeners or overrides.
    for name in tuple(os.environ):
        if name.startswith("TRAILGREP_"):
            del os.environ[name]
    os.environ["TRAILGREP_CHUNK_NATIVE"] = "off"
    print(json.dumps(exercise(), sort_keys=True))


if __name__ == "__main__":
    main()
