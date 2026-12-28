"""Write one synthetic JSON object, verify one exact match, export coarse timings.

Run on an independent host, with a dedicated prefix watched by a custom:json
ingest job. The monitor needs permission to create objects there and a separate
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
    source.put("probe-" + marker + ".json", (json.dumps(event) + "\n").encode())
    while clock() < deadline:
        try:
            result = query(body, max(0.001, deadline - clock()))
        except (ConnectionError, TimeoutError, http.client.IncompleteRead):
            result = None
        if result is not None:
            meta = result.get("meta") or {}
            if (meta.get("partial") or meta.get("approximate") or meta.get("exact") is not True
                    or meta.get("more") or result.get("columns") != ["n"]):
                raise ValueError("incomplete result")
            rows = result.get("rows")
            if rows == [[1]] and clock() <= deadline:
                return clock() - started
            if rows != [[0]]:
                raise ValueError("unexpected count")
        sleep(max(0, min(1.0, deadline - clock())))
    raise TimeoutError("no exact result")


def write_metrics(path, seconds):
    """An atomic replacement for the node_exporter textfile collector."""
    lines = ["# TYPE trailgrep_canary_ok gauge", "trailgrep_canary_ok %d" % (seconds is not None),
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
    try:
        if args.token_file.resolve() == args.output.resolve():
            return 2
        query = client(args.api, args.token_file.read_text().strip())
        seconds = measure(open_store(args.source), query, args.timeout)
    except Exception:  # noqa: BLE001 - other errors may identify the source or contain credentials
        pass
    try:
        write_metrics(args.output, seconds)
    except OSError:
        return 2
    return 0 if seconds is not None else 1


if __name__ == "__main__":
    raise SystemExit(main())
