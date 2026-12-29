"""Bind a benchmark summary to the capture from which it was computed.

These checksums detect changes and accidental run mixups. They do not provide
authenticity, so callers must independently trust the recording machine.
"""

from __future__ import annotations

import hashlib
import json
import re
import subprocess
from pathlib import Path


def revision(value):
    return isinstance(value, str) and bool(re.fullmatch("[0-9a-f]{40}", value)) and value != "0" * 40


def checkout(tree):
    def git(*args):
        return subprocess.check_output(["git", *args], cwd=tree, text=True,
                                       stderr=subprocess.DEVNULL).strip()

    if Path(git("rev-parse", "--show-toplevel")).resolve() != Path(tree).resolve():
        raise ValueError("the measured tree must be a Git worktree root")
    if git("status", "--porcelain", "--untracked-files=normal"):
        raise ValueError("the measured tree has local changes")
    return git("rev-parse", "HEAD")


def checksum(path):
    h = hashlib.sha256()
    with Path(path).open("rb") as f:
        for block in iter(lambda: f.read(1 << 20), b""):
            h.update(block)
    return h.hexdigest()


def digest(document):
    return hashlib.sha256(json.dumps(document, sort_keys=True, separators=(",", ":"),
                                     allow_nan=False).encode()).hexdigest()


def capture(root, configuration, oracle):
    """Hash only inputs to the judge. The report and bucket are not inputs."""
    paths = [root / configuration, root / "events.jsonl", *sorted((root / "logs").iterdir())]
    return {"oracle": digest(oracle),
            "files": {p.relative_to(root).as_posix(): checksum(p) for p in paths if p.is_file()}}


def seal(report, inputs):
    report["capture_sha256"] = digest(inputs)
    report["report_sha256"] = digest(report)
    return report


def verified(report):
    body = dict(report)
    checksum = body.pop("report_sha256", None)
    return (checksum == digest(body)
            and bool(re.fullmatch("[0-9a-f]{64}", str(body.get("capture_sha256", "")))))
