"""Download public seed datasets into `bench/data/public/` (which git ignores).

    python3 -m bench.datasets.fetch --list
    python3 -m bench.datasets.fetch flaws-cloudtrail stratus-detonation-logs
    python3 -m bench.datasets.fetch --all

The datasets are the ones named in research/public-datasets.md. Each lands in its own
folder together with `LICENCE-NOTE.txt` (where it came from and what its licence allows)
and `fetch.json` (what was downloaded, with sizes and SHA-256 sums). Nothing here is
ever committed: flaws.cloud has no stated licence, so it may only be fetched at run time.

Downloaded files and archives are untrusted. Only https is used, sizes are capped, and
archives are checked before anything is unpacked: an archive with an absolute path, a
`..` segment, a link or a special file in it is refused as a whole.
"""

from __future__ import annotations

import argparse
import hashlib
import json
import os
import re
import shutil
import stat
import sys
import tarfile
import urllib.error
import urllib.parse
import urllib.request
import zipfile
from datetime import datetime, timezone
from typing import Any, Dict, Iterator, List, Optional, Tuple

HERE = os.path.dirname(os.path.abspath(__file__))
DEFAULT_DEST = os.path.join(os.path.dirname(HERE), "data", "public")
USER_AGENT = "trailgrep-bench-fetch/1"
CHUNK = 1 << 20
MB = 1024 * 1024

DATASETS = {
    "flaws-cloudtrail": {
        "title": "flaws.cloud CloudTrail logs (Summit Route)",
        "kind": "archive",
        "url": "https://summitroute.com/downloads/flaws_cloudtrail_logs.tar",
        "file": "flaws_cloudtrail_logs.tar",
        "expected_bytes": 251688960,
        "max_bytes": 400 * MB,
        "max_unpacked_bytes": 8000 * MB,
        "about": "https://summitroute.com/blog/2020/10/09/public_dataset_of_cloudtrail_logs_from_flaws_cloud/",
        "licence": "None stated",
        "terms": "The publisher gives no licence. Download it at run time for local testing only. Do not commit "
        "it, or anything derived from it, to a repository, and do not redistribute it.",
        "contents": "About 1.94 million CloudTrail events from 2017-02-12 to 2020-10-07, in gzip files of "
        '100,000 events, each wrapped as {"Records": [...]}. Mostly attacker traffic; no per-event labels.',
    },
    "stratus-detonation-logs": {
        "title": "Stratus Red Team detonation logs (DataDog)",
        "kind": "github",
        "repo": "DataDog/stratus-red-team",
        "paths": r"^docs/detonation-logs/[^/]+\.json$",
        "host": "raw",
        "max_files": 200,
        "max_bytes": 20 * MB,
        "about": "https://github.com/DataDog/stratus-red-team",
        "licence": "Apache-2.0",
        "terms": "May be copied and redistributed under the Apache License 2.0; keep the copyright and NOTICE "
        "files of the source repository with any copy.",
        "contents": "One JSON array of CloudTrail events per AWS attack technique, with anonymised regions and ids.",
    },
    "splunk-attack-data-cloud": {
        "title": "Splunk attack_data: AWS CloudTrail, Okta and GitHub samples",
        "kind": "github",
        "repo": "splunk/attack_data",
        "paths": r"^datasets/attack_techniques/T[0-9.]+/[^/]*(aws|okta|github)[^/]*/[^/]+\.(json|log|txt|yml|yaml)$",
        "host": "lfs",
        "max_files": 400,
        "max_bytes": 64 * MB,
        "about": "https://github.com/splunk/attack_data",
        "licence": "Apache-2.0",
        "terms": "May be copied and redistributed under the Apache License 2.0; keep the copyright and NOTICE "
        "files of the source repository with any copy.",
        "contents": "Raw log samples, one folder per MITRE ATT&CK technique id, with a YAML description beside "
        "each. CloudTrail samples are one event per line; some files are OCSF.",
    },
}  # type: Dict[str, Dict[str, Any]]


class FetchError(Exception):
    """A download failed or was refused."""


class UnsafeArchive(FetchError):
    """An archive holds a member that must not be unpacked."""


# -- safe paths ------------------------------------------------------------------------


def safe_relative_path(name: str) -> str:
    """Check a path taken from an archive or a file listing and return it with `/` separators.

    Raises UnsafeArchive for an empty name, an absolute path (POSIX or Windows), a drive
    letter, a NUL byte, or any `..` segment.
    """
    if not name or "\x00" in name:
        raise UnsafeArchive("empty or malformed member name %r" % (name,))
    normal = name.replace("\\", "/")
    if normal.startswith("/") or re.match(r"^[A-Za-z]:", normal):
        raise UnsafeArchive("absolute path in archive: %r" % (name,))
    parts = [part for part in normal.split("/") if part not in ("", ".")]
    if not parts or ".." in parts:
        raise UnsafeArchive("path leaves the target folder: %r" % (name,))
    return "/".join(parts)


def target_path(dest: str, relative: str) -> str:
    """The file path for `relative` under `dest`, refusing anything that resolves outside it."""
    root = os.path.realpath(dest)
    path = os.path.realpath(os.path.join(root, *relative.split("/")))
    if path == root or os.path.commonpath([root, path]) != root:
        raise UnsafeArchive("path leaves the target folder: %r" % (relative,))
    return path


# -- archives --------------------------------------------------------------------------


def check_tar(
    archive: tarfile.TarFile, max_unpacked_bytes: int
) -> List[Tuple[tarfile.TarInfo, str]]:
    """Validate every member of a tar file and return the regular files with their safe paths."""
    files = []
    total = 0
    for member in archive.getmembers():
        if member.isdir() and member.name.strip("./") == "":
            continue  # the archive's own root folder, `.` or `./`
        relative = safe_relative_path(member.name)
        if member.issym() or member.islnk():
            raise UnsafeArchive("link in archive: %r" % (member.name,))
        if member.isdir():
            continue
        if not member.isfile():
            raise UnsafeArchive("special file in archive: %r" % (member.name,))
        total += member.size
        if total > max_unpacked_bytes:
            raise UnsafeArchive("archive unpacks to more than %d bytes" % max_unpacked_bytes)
        files.append((member, relative))
    return files


def check_zip(
    archive: zipfile.ZipFile, max_unpacked_bytes: int
) -> List[Tuple[zipfile.ZipInfo, str]]:
    """Validate every member of a zip file and return the regular files with their safe paths."""
    files = []
    total = 0
    for member in archive.infolist():
        relative = safe_relative_path(member.filename)
        kind = stat.S_IFMT(member.external_attr >> 16)  # zero when the archive records no file type
        if kind == stat.S_IFLNK:
            raise UnsafeArchive("link in archive: %r" % (member.filename,))
        if member.filename.endswith("/") or kind == stat.S_IFDIR:
            continue
        if kind not in (0, stat.S_IFREG):
            raise UnsafeArchive("special file in archive: %r" % (member.filename,))
        total += member.file_size
        if total > max_unpacked_bytes:
            raise UnsafeArchive("archive unpacks to more than %d bytes" % max_unpacked_bytes)
        files.append((member, relative))
    return files


def _copy_limited(source: Any, path: str, limit: int) -> int:
    """Copy a stream to `path`, stopping with an error past `limit` bytes. Returns the size."""
    os.makedirs(os.path.dirname(path), exist_ok=True)
    written = 0
    with open(path, "wb") as handle:
        while True:
            block = source.read(CHUNK)
            if not block:
                break
            written += len(block)
            if written > limit:
                raise UnsafeArchive("%s is larger than it declared" % os.path.basename(path))
            handle.write(block)
    return written


def safe_extract(archive_path: str, dest: str, max_unpacked_bytes: int = 8000 * MB) -> List[str]:
    """Unpack a tar (plain or compressed) or zip file into `dest` and return the paths written.

    Every member is checked first; if one is unsafe, UnsafeArchive is raised and nothing
    is written. Files are created with ordinary permissions, whatever the archive says.
    """
    os.makedirs(dest, exist_ok=True)
    written = []
    if zipfile.is_zipfile(archive_path):
        with zipfile.ZipFile(archive_path) as archive:
            for member, relative in check_zip(archive, max_unpacked_bytes):
                with archive.open(member) as source:
                    _copy_limited(source, target_path(dest, relative), member.file_size)
                written.append(relative)
        return written
    if not tarfile.is_tarfile(archive_path):
        raise FetchError("%s is neither a tar nor a zip file" % archive_path)
    with tarfile.open(archive_path, "r:*") as archive:
        for member, relative in check_tar(archive, max_unpacked_bytes):
            source = archive.extractfile(member)
            if source is None:
                raise UnsafeArchive("cannot read member %r" % (member.name,))
            with source:
                _copy_limited(source, target_path(dest, relative), member.size)
            written.append(relative)
    return written


# -- downloads -------------------------------------------------------------------------


def _open(url: str, timeout: float = 60.0) -> Any:
    if not url.startswith("https://"):
        raise FetchError("only https downloads are allowed: %s" % url)
    request = urllib.request.Request(url, headers={"User-Agent": USER_AGENT, "Accept": "*/*"})
    try:
        response = urllib.request.urlopen(request, timeout=timeout)
    except (urllib.error.URLError, OSError) as err:
        raise FetchError("cannot download %s: %s" % (url, err))
    if not response.geturl().startswith("https://"):
        response.close()
        raise FetchError("%s redirected away from https" % url)
    return response


def download(url: str, path: str, max_bytes: int) -> Dict[str, Any]:
    """Download `url` to `path` (through a `.part` file) and return its size and SHA-256.

    The download is abandoned once it grows past `max_bytes`.
    """
    os.makedirs(os.path.dirname(path), exist_ok=True)
    part = path + ".part"
    digest = hashlib.sha256()
    size = 0
    try:
        with _open(url) as response, open(part, "wb") as handle:
            while True:
                block = response.read(CHUNK)
                if not block:
                    break
                size += len(block)
                if size > max_bytes:
                    raise FetchError("%s is larger than the %d byte limit" % (url, max_bytes))
                digest.update(block)
                handle.write(block)
        os.replace(part, path)
    finally:
        if os.path.exists(part):
            os.remove(part)
    return {"url": url, "bytes": size, "sha256": digest.hexdigest()}


def fetch_json(url: str, max_bytes: int = 64 * MB) -> Any:
    """Download and parse a JSON document."""
    with _open(url) as response:
        body = response.read(max_bytes + 1)
    if len(body) > max_bytes:
        raise FetchError("%s is larger than the %d byte limit" % (url, max_bytes))
    return json.loads(body.decode("utf-8"))


def github_files(repo: str, pattern: str) -> Tuple[str, List[str], bool]:
    """Paths in a GitHub repository's default branch that match `pattern`.

    Returns `(branch, paths, truncated)`; `truncated` is GitHub saying the listing is
    incomplete, which happens for very large repositories.
    """
    branch = fetch_json("https://api.github.com/repos/%s" % repo)["default_branch"]
    if not re.match(r"^[A-Za-z0-9._\-/]+$", branch):
        raise FetchError("unexpected branch name %r" % (branch,))
    tree = fetch_json("https://api.github.com/repos/%s/git/trees/%s?recursive=1" % (repo, branch))
    wanted = re.compile(pattern)
    paths = sorted(
        item["path"]
        for item in tree.get("tree", [])
        if item.get("type") == "blob" and wanted.search(item["path"])
    )
    return branch, paths, bool(tree.get("truncated"))


def github_file_url(repo: str, branch: str, path: str, host: str) -> str:
    """The download address of one repository file; `host` is `raw` or, for Git LFS content, `lfs`."""
    quoted = "/".join(urllib.parse.quote(part) for part in path.split("/"))
    if host == "lfs":
        return "https://media.githubusercontent.com/media/%s/%s/%s" % (repo, branch, quoted)
    return "https://raw.githubusercontent.com/%s/%s/%s" % (repo, branch, quoted)


# -- datasets --------------------------------------------------------------------------


def licence_note(name: str, spec: Dict[str, Any]) -> str:
    """The text written beside a dataset: its source, licence and what that allows."""
    lines = [
        spec["title"],
        "",
        "Dataset:   %s" % name,
        "Source:    %s" % spec.get("url", spec.get("about")),
        "About:     %s" % spec["about"],
        "Licence:   %s" % spec["licence"],
        "",
        spec["terms"],
        "",
        "Contents:  %s" % spec["contents"],
        "",
        "Fetched by bench/datasets/fetch.py. This folder is ignored by git; keep it that way.",
        "",
    ]
    return "\n".join(lines)


def fetch_archive(spec: Dict[str, Any], folder: str) -> Dict[str, Any]:
    """Download one archive and unpack it under `<folder>/files/`."""
    archive = os.path.join(folder, spec["file"])
    got = download(spec["url"], archive, spec["max_bytes"])
    if spec.get("expected_bytes") and got["bytes"] != spec["expected_bytes"]:
        print(
            "note: %s is %d bytes, expected %d; the publisher may have updated it"
            % (spec["file"], got["bytes"], spec["expected_bytes"]),
            file=sys.stderr,
        )
    unpacked = safe_extract(archive, os.path.join(folder, "files"), spec["max_unpacked_bytes"])
    os.remove(archive)
    return {"downloads": [got], "files": len(unpacked)}


def fetch_github(spec: Dict[str, Any], folder: str) -> Dict[str, Any]:
    """Download the matching files of a GitHub repository under `<folder>/files/`."""
    branch, paths, truncated = github_files(spec["repo"], spec["paths"])
    if truncated:
        print(
            "note: GitHub's file listing of %s is incomplete; some files may be missing"
            % spec["repo"],
            file=sys.stderr,
        )
    if not paths:
        raise FetchError("no file in %s matches %s" % (spec["repo"], spec["paths"]))
    skipped = max(0, len(paths) - spec["max_files"])
    downloads = []
    for path in paths[: spec["max_files"]]:
        relative = safe_relative_path(path)
        target = target_path(os.path.join(folder, "files"), relative)
        got = download(
            github_file_url(spec["repo"], branch, path, spec["host"]), target, spec["max_bytes"]
        )
        got["path"] = relative
        downloads.append(got)
    return {
        "downloads": downloads,
        "files": len(downloads),
        "branch": branch,
        "skipped_over_limit": skipped,
        "listing_truncated": truncated,
    }


def fetch_dataset(name: str, dest: str = DEFAULT_DEST, force: bool = False) -> Dict[str, Any]:
    """Fetch one dataset into `<dest>/<name>/` and return what was written.

    A dataset that is already there is left alone unless `force` is set, in which case
    its folder is removed and fetched again.
    """
    if name not in DATASETS:
        raise FetchError("unknown dataset %s; known: %s" % (name, ", ".join(sorted(DATASETS))))
    spec = DATASETS[name]
    folder = os.path.join(dest, name)
    record_path = os.path.join(folder, "fetch.json")
    if os.path.exists(record_path) and not force:
        with open(record_path, "r", encoding="utf-8") as handle:
            record = json.load(handle)
        record["already_present"] = True
        return record
    if os.path.isdir(folder):
        shutil.rmtree(folder)
    os.makedirs(folder)
    with open(os.path.join(folder, "LICENCE-NOTE.txt"), "w", encoding="utf-8") as handle:
        handle.write(licence_note(name, spec))
    result = (
        fetch_archive(spec, folder) if spec["kind"] == "archive" else fetch_github(spec, folder)
    )
    record = {
        "dataset": name,
        "title": spec["title"],
        "licence": spec["licence"],
        "fetched_at": datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ"),
        "bytes": sum(item["bytes"] for item in result["downloads"]),
    }
    record.update(result)
    with open(record_path, "w", encoding="utf-8") as handle:
        json.dump(record, handle, indent=1, sort_keys=True)
        handle.write("\n")
    return record


def iter_listing() -> Iterator[str]:
    """One line per known dataset, for `--list`."""
    for name in sorted(DATASETS):
        spec = DATASETS[name]
        yield "%-26s %-12s %s" % (name, spec["licence"], spec["title"])


def main(argv: Optional[List[str]] = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__.split("\n")[0])
    parser.add_argument("names", nargs="*", help="datasets to fetch")
    parser.add_argument("--all", action="store_true", help="fetch every known dataset")
    parser.add_argument("--list", action="store_true", help="list the known datasets and stop")
    parser.add_argument(
        "--dest", default=DEFAULT_DEST, help="target folder (default: bench/data/public)"
    )
    parser.add_argument(
        "--force", action="store_true", help="fetch again even if the dataset is present"
    )
    args = parser.parse_args(argv)
    if args.list or not (args.names or args.all):
        for line in iter_listing():
            print(line)
        return 0
    failed = 0
    for name in sorted(DATASETS) if args.all else args.names:
        try:
            record = fetch_dataset(name, args.dest, args.force)
        except FetchError as err:
            print("%s: FAILED: %s" % (name, err), file=sys.stderr)
            failed += 1
            continue
        state = "already present" if record.get("already_present") else "fetched"
        print(
            "%s: %s, %d files, %d bytes, licence: %s"
            % (name, state, record["files"], record["bytes"], record["licence"])
        )
    return 1 if failed else 0


if __name__ == "__main__":
    raise SystemExit(main())
