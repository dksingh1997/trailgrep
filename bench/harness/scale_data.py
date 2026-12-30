"""Build and stage a repeatable custom:json scale workload.

Each gzip shard contains one canonical JSON object per line. A dense lab_id and
lab_group = g00..g15 (id modulo 16) make exact counts independent of schema.
payload holds either a generated security event or a normalized external record.
Only the generated workload is synthetic. Wrapping other data does not redact it.

Keep manifest.json, manifest.sha256 and hashes.bin on the verifier, outside the
raw prefix. Pin the printed manifest_sha256 with the test record. hashes.bin
contains 32 bytes per event, in ID order, for a complete streaming index audit.
"""

from __future__ import annotations

import argparse
import gzip
import hashlib
import json
import math
import re
import sys
from concurrent.futures import ProcessPoolExecutor
from contextlib import closing
from pathlib import Path
from urllib.parse import urlsplit

from trailgrep.engine.fake import stored_event
from trailgrep.objstore import open_listed, open_store, put_if_absent

MB = 1_000_000
MAX_RECORD = 4 * MB
MAX_FILES = 150_000
MAX_SYNTHETIC = 1024
SCHEMA = "scale-jsonl-v1"
SUFFIX = re.compile(r".*\.(?:jsonl?|ndjson)(?:\.gz)?$", re.I)
HEX = re.compile(r"[0-9a-f]{64}")


class DataError(ValueError):
    """Only fixed diagnostics suitable for the CLI, never paths, records or credentials."""


def require(condition, reason):
    if not condition:
        raise DataError(reason)


def canonical(record):
    return json.dumps(record, sort_keys=True, ensure_ascii=False, allow_nan=False,
                      separators=(",", ":")).encode("utf-8")


def _unique(pairs):
    result = {}
    for key, value in pairs:
        require(key not in result, "Duplicate JSON field")
        result[key] = value
    return result


def _objects(stream):
    """Decode a bounded window at a time, including a single large Records array."""
    decoder = json.JSONDecoder(object_pairs_hook=_unique)
    text, pos, eof = "", 0, False

    def more():
        nonlocal text, pos, eof
        chunk = stream.read(256 * 1024)
        text, pos, eof = text[pos:] + chunk, 0, not chunk

    def peek():
        nonlocal pos
        while True:
            while pos < len(text) and text[pos] in " \t\r\n":
                pos += 1
            if pos < len(text) or eof:
                return text[pos:pos + 1]
            more()

    lead = peek()
    # A standard CloudTrail archive wraps one array in {"Records": [...]}.
    wrapper = re.compile(r'\{\s*"Records"\s*:\s*\[').match(text, pos)
    array = bool(wrapper) or lead == "["
    if array:
        pos = wrapper.end() if wrapper else pos + 1
    first, separated = True, False
    while peek():
        if array and peek() == "]":
            break
        if not first:
            if array:
                require(peek() == ",", "Missing JSON array separator")
                pos += 1
                peek()
            else:
                require(separated, "Missing JSON record separator")
        while True:
            try:
                obj, end = decoder.raw_decode(text, pos)
                break
            except json.JSONDecodeError:
                require(not eof and len(text) - pos < MAX_RECORD,
                        "Invalid, incomplete or oversized JSON record")
                more()
        require(isinstance(obj, dict), "Expected a JSON object per event")
        require(end - pos <= MAX_RECORD, "Record too large")
        pos = end
        if pos == len(text) and not eof:
            more()
        separated = pos < len(text) and text[pos] in " \r\n\t"
        first = False
        yield obj
    if array:
        require(peek() == "]", "Incomplete JSON array")
        pos += 1
        if wrapper:
            require(peek() == "}", "Incomplete or unsupported CloudTrail wrapper")
            pos += 1
        require(not peek(), "Trailing data after array")


def _paths(path):
    require(not path.is_symlink(), "Symlinks in input are not supported")
    if path.is_file():
        require(SUFFIX.fullmatch(path.name), "Expected JSON, JSONL or NDJSON, optionally gzipped")
        yield path
    else:
        require(path.is_dir(), "Missing input or unsupported file type")
        for child in sorted(path.iterdir()):
            yield from _paths(child)


def _external(path):
    for item in _paths(path):
        opener = gzip.open if item.name.lower().endswith(".gz") else open
        with opener(item, "rt", encoding="utf-8-sig") as stream:
            count = 0
            for obj in _objects(stream):
                count += 1
                yield obj
            require(count, "An input file has no events")


def _row(number, payload):
    # Fixed benchmark time range makes event order independent of local wall time.
    day, seconds = divmod((number // 1000) % (28 * 86400), 86400)
    stamp = "2026-01-%02dT%02d:%02d:%02dZ" % (
        1 + day, seconds // 3600, seconds // 60 % 60, seconds % 60)
    return {"@timestamp": stamp, "lab_id": number, "lab_group": "g%02d" % (number % 16),
            "payload": payload}


def _synthetic(number, seed):
    """Deterministic audit-shaped records. These are not provider exports."""
    token = hashlib.sha256(f"{seed}/{number}".encode()).hexdigest()
    user = int(token[:4], 16) % 4096
    service, action = (
        ("cloud-storage", "ReadObject"), ("cloud-storage", "WriteObject"),
        ("iam", "AssumeRole"), ("identity", "SignIn"), ("git", "Clone"),
        ("cloud-storage", "ListObjects"), ("compute", "DescribeInstances"),
        ("identity", "RefreshSession"),
    )[int(token[4], 16) % 8]
    return _row(number, {
        "eventID": token[:32], "eventName": action, "service": service,
        "outcome": "denied" if token[5] == "0" else "allowed",
        "userIdentity": {"userName": f"analyst-{user}", "account": f"tenant-{user % 8}",
                         "session": token[32:48], "authentication": "federated"},
        "request": {"sourceIPAddress": f"192.0.2.{user % 254 + 1}", "requestID": token[32:],
                    "transport": "HTTPS", "client": "lab-agent", "region": "lab-west",
                    "resource": f"projects/project-{user % 64}/artifacts/{token[16:24]}",
                    "bytes": int(token[8:14], 16)},
        "response": {"durationMs": int(token[14:17], 16), "trace": token},
        "context": {"environment": "scale-lab", "version": "1", "interactive": False},
    })


def _key(i):
    return f"part-{i:08d}.jsonl.gz"


def _digest(stream):
    digest = hashlib.sha256()
    for block in iter(lambda: stream.read(1 << 20), b""):
        digest.update(block)
    return digest.hexdigest()


def _shard(root, index, start, lines):
    """Stream directly to disk. Only a single encoded event must fit in memory."""
    require(index < MAX_FILES, "Too many shards. Increase --file-mb")
    key = _key(index)
    path = root / "raw" / key
    raw_hash = hashlib.sha256()
    size = count = 0
    with (root / (key + ".digests")).open("xb") as digests, path.open("xb") as out:
        with gzip.GzipFile(filename="", fileobj=out, mode="wb", compresslevel=1, mtime=0) as gz:
            for line in lines:
                digests.write(hashlib.sha256(line).digest())
                data = line + b"\n"
                gz.write(data)
                size += len(data)
                raw_hash.update(data)
                count += 1
    with path.open("rb") as source:
        packed_hash = _digest(source)
    return dict(key=key, start=start, rows=count, raw_bytes=size, gzip_bytes=path.stat().st_size,
                sha256=raw_hash.hexdigest(), gzip_sha256=packed_hash)


def _generate(task):
    root, index, start, count, seed, target = task

    def lines():
        size = 0
        for i in range(start, start + count):
            line = canonical(_synthetic(i, seed))
            require(len(line) + 1 <= MAX_SYNTHETIC, "Synthetic record exceeds shard plan")
            yield line
            size += len(line) + 1
            if size >= target:
                break

    return _shard(root, index, start, lines())


def _synthetic_shards(root, limit, seed, target, workers):
    # A fixed conservative row budget gives every worker a disjoint ID range.
    # Only the final shard can end early. Varying workers leaves the bytes intact.
    index, start = 0, 0
    count = limit // MAX_SYNTHETIC
    pool = ProcessPoolExecutor(max_workers=workers) if workers > 1 else None
    try:
        while target > 0:
            batch = min(workers, max(1, target // limit))
            tasks = [(root, index + j, start + j * count, count, seed, target)
                     for j in range(batch)]
            for part in (pool.map(_generate, tasks) if pool else map(_generate, tasks)):
                yield part
                start += part["rows"]
                target -= part["raw_bytes"]
                index += 1
    finally:
        if pool:
            pool.shutdown()


def _external_shards(root, limit, path):
    def events():
        for number, obj in enumerate(_external(path)):
            # Match the engine's canonical UTC date representation at any depth.
            row = canonical(stored_event(_row(number, obj)))
            require(len(row) + 1 <= MAX_RECORD, "Input event exceeds 4 MB after normalization")
            yield row

    rows = events()
    current = next(rows, None)

    def batch():
        nonlocal current
        size = 0
        while current is not None and (not size or size + len(current) + 1 <= limit):
            size += len(current) + 1
            yield current
            current = next(rows, None)

    start = index = 0
    while current is not None:
        part = _shard(root, index, start, batch())
        yield part
        start += part["rows"]
        index += 1


def prepare(root, *, gb=None, source=None, seed=42, file_mb=32, workers=1):
    """Write to a new private directory. An incomplete build has no committed manifest."""
    root = Path(root)
    require((gb is None) != (source is None), "Select exactly one of --gb or --input")
    require(1 <= workers <= 64, "Use 1 to 64 workers")
    require(math.isfinite(file_mb) and MAX_SYNTHETIC <= file_mb * MB <= 64 * MB,
            "--file-mb must be between 0.001024 and 64 MB")
    limit = int(file_mb * MB)
    origin = "external" if source is not None else "synthetic"
    if source is not None:
        path = Path(source)
        require(path.resolve() not in (root.resolve(), *root.resolve().parents),
                "Place the output outside the input directory")
        parts = _external_shards(root, limit, path)
        target = None
    else:
        require(math.isfinite(gb) and 0 < gb <= 10_000, "Expected a positive size up to 10 TB")
        target = math.ceil(gb * 1_000_000_000)
        require(target <= limit * MAX_FILES, "Use a larger --file-mb for this size")
        parts = _synthetic_shards(root, limit, seed, target, workers)
    root.mkdir(mode=0o700, parents=True, exist_ok=False)
    (root / "raw").mkdir()
    files = []
    digest = hashlib.sha256()
    with (root / "hashes.bin").open("xb") as out:
        for part in parts:
            files.append(part)
            tmp = root / (part["key"] + ".digests")
            require(tmp.stat().st_size == part["rows"] * 32, "Incomplete row fingerprints")
            with tmp.open("rb") as stream:
                for block in iter(lambda: stream.read(1 << 20), b""):
                    digest.update(block)
                    out.write(block)
            tmp.unlink()
    require(files, "No input events")
    manifest = dict(schema=SCHEMA, origin=origin, files=files, hashes_sha256=digest.hexdigest(),
                    seed=seed if target else None, target_bytes=target, file_limit_bytes=limit)
    for field in ("rows", "raw_bytes", "gzip_bytes"):
        manifest[field] = sum(item[field] for item in files)
    data = canonical(manifest)
    (root / "manifest.json").write_bytes(data)
    sha = hashlib.sha256(data).hexdigest()
    (root / "manifest.sha256").write_text(sha + "\n")
    return dict(manifest, manifest_sha256=sha)


def load_manifest(root):
    """Validate the reference layout. Hash stream integrity is rechecked during audit."""
    root = Path(root)
    data = (root / "manifest.json").read_bytes()
    sha = hashlib.sha256(data).hexdigest()
    require((root / "manifest.sha256").read_text().strip() == sha, "Manifest SHA-256 mismatch")
    m = json.loads(data, object_pairs_hook=_unique)
    require(m["schema"] == SCHEMA and m["origin"] in ("synthetic", "external"),
            "Unrecognized dataset")
    require(0 < len(m["files"]) <= MAX_FILES, "Invalid file count")
    rows = 0
    for i, item in enumerate(m["files"]):
        require(item["key"] == _key(i) and item["start"] == rows and
                all(type(item[k]) is int and item[k] > 0 for k in ("rows", "raw_bytes", "gzip_bytes"))
                and item["raw_bytes"] <= 64 * MB and item["gzip_bytes"] <= 65 * MB
                and HEX.fullmatch(item["sha256"]) and HEX.fullmatch(item["gzip_sha256"]),
                "Invalid shard inventory")
        rows += item["rows"]
    require(all(sum(item[k] for item in m["files"]) == m[k]
                for k in ("rows", "raw_bytes", "gzip_bytes")), "Invalid dataset totals")
    require(HEX.fullmatch(m["hashes_sha256"]) and (root / "hashes.bin").stat().st_size == 32 * rows,
            "Invalid event reference")
    return dict(m, manifest_sha256=sha)


def require_destination(manifest, url, allow_external=False):
    """Validate the store root before any network operation."""
    parsed = urlsplit(url)
    cloud = re.fullmatch(r"(?:az|s3|gs)://[a-z0-9][a-z0-9.-]*/(?:[A-Za-z0-9][\w.-]*/)+raw/?", url)
    local = (parsed.scheme == "file" and parsed.netloc in ("", "localhost")
             and parsed.path.startswith("/") and parsed.path.rstrip("/").endswith("/raw")
             and not parsed.query and not parsed.fragment)
    require(local or cloud, "Use a dedicated file:///.../raw or cloud RUN/raw prefix without options")
    require(local or manifest["origin"] == "synthetic" or allow_external,
            "External data needs explicit --allow-external-upload for cloud use")


def _local(root, item):
    folder = Path(root) / "raw"
    require(re.fullmatch(r"part-[0-9]{8}\.jsonl\.gz", item["key"]) and
            0 < item["gzip_bytes"] <= 65 * MB, "Invalid local shard")
    path = folder / item["key"]
    require(not folder.is_symlink() and not path.is_symlink() and path.is_file(),
            "Expected a regular input file")
    with path.open("rb") as stream:
        data = stream.read(item["gzip_bytes"] + 1)
    require(len(data) == item["gzip_bytes"] and
            hashlib.sha256(data).hexdigest() == item["gzip_sha256"], "Local file SHA-256 mismatch")
    return data


def stage_file(root, store, item):
    """Create a single immutable object. If already present, confirm the winner's bytes."""
    data = _local(root, item)
    created = put_if_absent(store, item["key"], data)
    require(created is not None, "Conditional writes unavailable")
    del data
    with closing(store.open(item["key"])) as stream:
        require(_digest(stream) == item["gzip_sha256"], "Stored file SHA-256 mismatch")
    return created


def run(action, root, url, allow_external=False):
    """Upload new objects only or verify an entire immutable source inventory."""
    require(action in ("stage", "verify"), "Expected stage or verify")
    m = load_manifest(root)
    require_destination(m, url, allow_external)
    with (Path(root) / "hashes.bin").open("rb") as stream:
        require(_digest(stream) == m["hashes_sha256"], "Reference SHA-256 mismatch")
    expected = {item["key"]: item for item in m["files"]}
    store = open_store(url)

    def listing():
        found = {}
        for info in store.list():
            require(info.key in expected and info.key not in found and info.etag
                    and info.size == expected[info.key]["gzip_bytes"], "Unexpected stored object")
            found[info.key] = info
        return found

    before = listing()
    require(action == "stage" or before.keys() == expected.keys(), "Missing objects")
    for key, info in before.items():
        item = expected[key]
        _local(root, item)
        source, confirm = open_listed(store, info)
        with closing(source):
            require(_digest(source) == item["gzip_sha256"], "Stored file SHA-256 mismatch")
            if confirm:
                confirm()
    reused = len(before)
    for key, item in expected.items():
        if key not in before:
            reused += int(not stage_file(root, store, item))
    after = listing()
    require(after.keys() == expected.keys() and
            all(after[key].etag == info.etag for key, info in before.items()),
            "Source inventory changed during validation")
    return dict(ok=True, mode=action, verified_files=len(after), reused=reused,
                rows=m["rows"], raw_bytes=m["raw_bytes"], gzip_bytes=m["gzip_bytes"],
                manifest_sha256=m["manifest_sha256"])


def main(argv=None):
    parser = argparse.ArgumentParser(description=__doc__)
    sub = parser.add_subparsers(dest="action", required=True)
    prep = sub.add_parser("prepare")
    prep.add_argument("--out", type=Path, required=True, help="new private dataset directory")
    choice = prep.add_mutually_exclusive_group(required=True)
    choice.add_argument("--gb", type=float, help="synthetic decimal GB, rounded up to a whole record")
    choice.add_argument("--input", type=Path, help="authorized local JSON/JSONL file or tree, optional gzip")
    prep.add_argument("--seed", type=int, default=42)
    prep.add_argument("--file-mb", type=float, default=32,
                      help="maximum expanded decimal MB per file, except single larger records")
    prep.add_argument("--workers", type=int, default=1, help="synthetic generator workers")
    for name in ("stage", "verify"):
        command = sub.add_parser(name)
        command.add_argument("--data", type=Path, required=True)
        command.add_argument("--url", required=True)
        command.add_argument("--allow-external-upload", action="store_true",
                             help="only for data approved for this cloud destination")
    args = parser.parse_args(argv)
    try:
        if args.action == "prepare":
            m = prepare(args.out, gb=args.gb, source=args.input, seed=args.seed,
                        file_mb=args.file_mb, workers=args.workers)
            result = dict(m, ok=True, files=len(m["files"]))
        else:
            result = run(args.action, args.data, args.url, args.allow_external_upload)
    except Exception as err:
        # Provider exceptions can echo credentials and decoder exceptions may contain input.
        detail = str(err) if isinstance(err, DataError) else type(err).__name__
        print(json.dumps({"ok": False, "error": detail}), file=sys.stderr)
        return 1
    print(json.dumps(result, sort_keys=True))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
