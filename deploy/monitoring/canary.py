"""Write one synthetic JSON object, verify one exact match, export coarse timings.

Run on an independent host, with a dedicated prefix watched by a custom:json
ingest job. The monitor needs permission to create and remove its own objects there and a separate
query:run API key restricted to the canary index. Never prints input data,
transport errors, routes, identifiers or credentials.
"""

from __future__ import annotations

import argparse
import http.client
import json
import os
from pathlib import Path
import tempfile
import time
import urllib.parse
import uuid
from datetime import datetime, timezone

from trailgrep.objstore import open_store


INDEX = "trailgrep-canary"
MAX_REPLY = 65536
REASONS = {"ok", "config", "upload", "query", "unavailable", "incomplete", "duplicate",
           "timeout", "cleanup"}


class ProbeFailure(ValueError):
    """A bounded metric value. Never include an exception or request in this label.

    seconds: what was measured before the failure. Only a failed cleanup has it: the
    event was found, so its timing is still reported.
    """

    def __init__(self, reason, seconds=None):
        super().__init__(reason)
        self.seconds = seconds


class ProbeTimeout(TimeoutError):
    """Distinguish zero matches from an unavailable API."""


def query_body(marker):
    return {"index": INDEX, "query": 'probe_id="%s" | stats count() as n' % marker}


def client(url, token):
    origin = urllib.parse.urlsplit(url)
    if (not origin.hostname or origin.username is not None or origin.query or origin.fragment
            or origin.path not in ("", "/") or not token or not token.isprintable()):
        raise ValueError("invalid origin or credentials")
    if origin.scheme == "https":
        connect = http.client.HTTPSConnection
    elif origin.scheme == "http" and origin.hostname in ("127.0.0.1", "::1", "localhost"):
        connect = http.client.HTTPConnection
    else:
        raise ValueError("use HTTPS or a loopback API")
    headers = {"Authorization": "Bearer " + token, "Content-Type": "application/json"}

    def query(body, remaining):
        conn = connect(origin.hostname, origin.port, timeout=min(5.0, remaining))
        try:
            conn.request("POST", "/v1/query", json.dumps(body), headers)
            response = conn.getresponse()
            if response.status in (404, 429, 502, 503, 504):
                return None
            if response.status != 200:
                raise ValueError("query failed")
            raw = response.read(MAX_REPLY + 1)
            if len(raw) > MAX_REPLY:
                raise ValueError("unexpected response length")
            declared = (response.getheader("Content-Length") or "").strip()
            if declared.isdigit() and len(raw) < int(declared):
                # The connection ended inside the body. A read with a size returns
                # what arrived and raises nothing, so this is told from the header:
                # the API went away, it did not give a wrong answer.
                return None
            return json.loads(raw)
        finally:
            conn.close()

    return query


def measure(source, query, timeout, clock=time.monotonic, sleep=time.sleep):
    """End-to-end time from the start of upload through the first exact API answer."""
    marker = uuid.uuid4().hex
    event = {"timestamp": datetime.now(timezone.utc).isoformat(), "probe_id": marker}
    body = query_body(marker)
    started = clock()
    deadline = started + timeout
    key = "probe-" + marker + ".json"
    try:
        source.put(key, (json.dumps(event) + "\n").encode())
    except Exception:
        raise ProbeFailure("upload") from None
    elapsed = None
    try:
        elapsed = _wait(query, body, started, deadline, clock, sleep)
        return elapsed
    finally:
        try:
            source.delete(key)
        except Exception:
            # Cleanup is a warning. Never let it replace a failed investigation,
            # and never let it hide how long the search took.
            if elapsed is not None:
                raise ProbeFailure("cleanup", elapsed) from None


def _wait(query, body, started, deadline, clock, sleep):
    first = None
    status = "timeout"
    while clock() < deadline:
        try:
            result = query(body, max(0.001, deadline - clock()))
        except (OSError, http.client.IncompleteRead):
            result = None
        except Exception:
            raise ProbeFailure("query") from None
        status = "unavailable" if result is None else "timeout"
        if result is not None:
            if not isinstance(result, dict) or not isinstance(result.get("meta"), dict):
                raise ProbeFailure("incomplete")
            meta = result["meta"]
            if (meta.get("partial") or meta.get("approximate") or meta.get("unacknowledged")
                    or meta.get("exact") is not True or meta.get("more")
                    or result.get("columns") != ["n"]):
                raise ProbeFailure("incomplete")
            rows = result.get("rows")
            if (not isinstance(rows, list) or len(rows) != 1 or not isinstance(rows[0], list)
                    or len(rows[0]) != 1 or type(rows[0][0]) is not int or rows[0][0] < 0):
                raise ProbeFailure("incomplete")
            count = rows[0][0]
            if count > 1:
                raise ProbeFailure("duplicate")
            if first is not None and not count:
                raise ProbeFailure("incomplete")
            if count and clock() <= deadline:
                if first is not None:
                    return first
                first = clock() - started
        # Leave time for a second observation, even on a one-second test.
        remaining = max(0.0, deadline - clock())
        sleep(min(1.0, remaining / 2 if first is not None and result is not None else remaining))
    raise ProbeTimeout(status)


def write_metrics(path, seconds, reason=None):
    """An atomic replacement for the node_exporter textfile collector.

    seconds: the time to the first exact match, or None when there was none. With
    `cleanup` the match was found and only the source object stayed behind, so
    `trailgrep_canary_ok` is 1 and the timing is written.
    """
    if reason not in REASONS:
        reason = "ok" if seconds is not None else "config"
    lines = ["# TYPE trailgrep_canary_ok gauge", "trailgrep_canary_ok %d" % (seconds is not None),
             "# TYPE trailgrep_canary_result gauge",
             'trailgrep_canary_result{reason="%s"} 1' % reason,
             "# TYPE trailgrep_canary_last_attempt_timestamp_seconds gauge",
             "trailgrep_canary_last_attempt_timestamp_seconds %d" % time.time()]
    if seconds is not None:
        lines += ["# TYPE trailgrep_canary_time_to_search_seconds gauge",
                  "trailgrep_canary_time_to_search_seconds %.6f" % seconds]
    with tempfile.NamedTemporaryFile(dir=path.parent, mode="w", delete=False) as handle:
        temp = Path(handle.name)
        try:
            handle.write("\n".join(lines) + "\n")
            handle.flush()
            os.fchmod(handle.fileno(), 0o644)
            os.replace(temp, path)
        finally:
            temp.unlink(missing_ok=True)


def main(argv=None):
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--source", required=True, help="Dedicated folder or bucket prefix URL")
    parser.add_argument("--api", required=True, help="HTTPS origin or HTTP on loopback")
    parser.add_argument("--token-file", type=Path, required=True)
    parser.add_argument("--output", type=Path, required=True, help="Collector filename ending .prom")
    parser.add_argument("--timeout", type=int, default=120)
    args = parser.parse_args(argv)
    if not 1 <= args.timeout <= 3600 or args.output.suffix != ".prom":
        parser.error("use --timeout 1..3600 and --output ending in .prom")
    seconds = None
    reason = "config"
    try:
        if args.token_file.resolve() == args.output.resolve():
            return 2
        query = client(args.api, args.token_file.read_text().strip())
        seconds = measure(open_store(args.source), query, args.timeout)
        reason = "ok"
    except (ProbeFailure, ProbeTimeout) as error:
        reason = str(error)
        seconds = getattr(error, "seconds", None)
    except Exception:  # noqa: BLE001 - other errors may identify the source or contain credentials
        pass
    try:
        write_metrics(args.output, seconds, reason)
    except OSError:
        return 2
    # A run that left its object behind is not a clean run, whatever it measured.
    return 0 if reason == "ok" else 1


if __name__ == "__main__":
    raise SystemExit(main())
