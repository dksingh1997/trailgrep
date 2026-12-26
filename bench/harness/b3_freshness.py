"""B3, freshness: how long after a file is written its events can be searched.

    python3 -m bench.harness.b3_freshness --rounds 10 --commit-timeout 10

Each round writes one small CloudTrail file into a temporary store folder, runs
`IngestRunner.run_once`, then polls a query for a marker token that only that file
contains. The time is split into the ingest call and the wait for the engine to commit.
The probe uses its own index (`<prefix>-cloudtrail`, prefix `freshness` by default),
which is deleted afterwards unless `--keep` is given.
"""

from __future__ import annotations

import argparse
import gzip
import json
import shutil
import tempfile
import time
import uuid
from datetime import datetime, timezone
from typing import Any, Dict, List, Optional

from . import common, trailgrep_api

ACCOUNT = "111122223333"
REGION = "us-east-1"


def probe_records(count: int, marker: str, when: datetime) -> List[Dict[str, Any]]:
    """`count` plain CloudTrail records stamped `when`; the first carries `marker` in its user agent."""
    stamp = when.strftime("%Y-%m-%dT%H:%M:%SZ")
    records = []
    for number in range(count):
        agent = (
            "trailgrep-freshness-probe/1.0 %s" % marker
            if number == 0
            else "aws-sdk-go-v2/1.30.3 os/linux lang/go#1.22.5"
        )
        records.append(
            {
                "eventVersion": "1.09",
                "userIdentity": {
                    "type": "AssumedRole",
                    "principalId": "AROAEXAMPLEPROBE00000:probe",
                    "arn": "arn:aws:sts::%s:assumed-role/freshness-probe/probe" % ACCOUNT,
                    "accountId": ACCOUNT,
                    "accessKeyId": "ASIAEXAMPLEPROBE0000",
                },
                "eventTime": stamp,
                "eventSource": "ec2.amazonaws.com",
                "eventName": "DescribeInstances",
                "awsRegion": REGION,
                "sourceIPAddress": "203.0.113.10",
                "userAgent": agent,
                "requestParameters": {"maxResults": 100 + number},
                "responseElements": None,
                "requestID": str(uuid.uuid4()),
                "eventID": str(uuid.uuid4()),
                "readOnly": True,
                "eventType": "AwsApiCall",
                "managementEvent": True,
                "recipientAccountId": ACCOUNT,
                "eventCategory": "Management",
            }
        )
    return records


def probe_object(count: int, marker: str, when: datetime) -> Any:
    """The key and gzipped body of one probe file, named as CloudTrail names its deliveries."""
    key = "AWSLogs/%s/CloudTrail/%s/%s/%s_CloudTrail_%s_%s_%s.json.gz" % (
        ACCOUNT,
        REGION,
        when.strftime("%Y/%m/%d"),
        ACCOUNT,
        REGION,
        when.strftime("%Y%m%dT%H%MZ"),
        marker[-16:],
    )
    body = json.dumps(
        {"Records": probe_records(count, marker, when)}, separators=(",", ":")
    ).encode("utf-8")
    return key, gzip.compress(body)


def one_round(
    store: Any, runner: Any, engine: Any, index: str, events: int, timeout: float, poll: float
) -> Dict[str, Any]:
    """Write one file, ingest it and wait until its marker can be found."""
    marker = "probe" + uuid.uuid4().hex
    when = datetime.now(timezone.utc)
    key, body = probe_object(events, marker, when)
    query = trailgrep_api.parse_query("_index=%s %s" % (index, marker))
    start, end = int(when.timestamp()) - 3600, int(when.timestamp()) + 3600

    def found() -> bool:
        return trailgrep_api.result_size(trailgrep_api.execute(query, engine, start, end, limit=1)) > 0

    written = time.monotonic()
    store.put(key, body)
    totals = trailgrep_api.run_once(runner)
    ingested = time.monotonic()
    waited = common.wait_until(found, timeout, poll)
    return {
        "events_sent": totals["events"],
        "rejected": totals["rejected"],
        "found": waited is not None,
        "ingest_seconds": round(ingested - written, 3),
        "commit_wait_seconds": common.rounded(waited, 3),
        "total_seconds": round(ingested - written + waited, 3) if waited is not None else None,
    }


def run(
    engine_url: str,
    index_prefix: str = "freshness",
    rounds: int = 10,
    events: int = 200,
    commit_timeout: int = 10,
    timeout: float = 120.0,
    poll: float = 0.25,
    pause: float = 1.3,
    keep: bool = False,
) -> Dict[str, Any]:
    """Measure freshness over several rounds and return every round plus a summary."""
    engine = trailgrep_api.make_engine(engine_url)
    common.require_engine(engine, engine_url)
    rules = trailgrep_api.index_rules(index_prefix, ("aws:cloudtrail",))
    index = rules[0].index
    engine.delete_index(index)
    engine.create_index(index, commit_timeout_secs=commit_timeout, exist_ok=True)
    folder = tempfile.mkdtemp(prefix="trailgrep-freshness-")
    try:
        store = trailgrep_api.local_store(folder)
        runner = trailgrep_api.ingest_runner(store, engine, rules)
        measured = []
        for number in range(rounds):
            measured.append(one_round(store, runner, engine, index, events, timeout, poll))
            if number + 1 < rounds:
                time.sleep(
                    pause
                )  # not a multiple of the commit interval, so rounds hit different phases
    finally:
        shutil.rmtree(folder, ignore_errors=True)
        if not keep:
            engine.delete_index(index)
    totals = [item["total_seconds"] for item in measured if item["found"]]
    return {
        "summary": {
            "rounds": rounds,
            "found": len(totals),
            "timed_out": rounds - len(totals),
            "total_seconds": common.summarize(totals),
            "ingest_seconds": common.summarize([item["ingest_seconds"] for item in measured]),
            "commit_wait_seconds": common.summarize(
                [item["commit_wait_seconds"] for item in measured if item["found"]]
            ),
        },
        "rounds": measured,
    }


def main(argv: Optional[List[str]] = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__.split("\n")[0])
    parser.add_argument(
        "--engine-url", default=common.DEFAULT_ENGINE_URL, help="search engine address"
    )
    parser.add_argument(
        "--index-prefix", default="freshness", help="the probe index is <prefix>-cloudtrail"
    )
    parser.add_argument("--rounds", type=int, default=10, help="files to write, one after another")
    parser.add_argument("--events", type=int, default=200, help="events per file")
    parser.add_argument(
        "--commit-timeout", type=int, default=10, help="index commit timeout in seconds"
    )
    parser.add_argument("--timeout", type=float, default=120.0, help="seconds to wait for one file")
    parser.add_argument("--poll", type=float, default=0.25, help="seconds between searches")
    parser.add_argument("--pause", type=float, default=1.3, help="seconds between rounds")
    parser.add_argument("--keep", action="store_true", help="leave the probe index in place")
    parser.add_argument("--out", default=common.RAW_DIR, help="folder for the raw JSON result")
    parser.add_argument("--label", default="", help="short tag added to the result file name")
    args = parser.parse_args(argv)
    started = common.now_iso()
    results = run(
        args.engine_url,
        args.index_prefix,
        args.rounds,
        args.events,
        args.commit_timeout,
        args.timeout,
        args.poll,
        args.pause,
        args.keep,
    )
    params = {
        "rounds": args.rounds,
        "events_per_file": args.events,
        "commit_timeout": args.commit_timeout,
        "poll_seconds": args.poll,
        "timeout_seconds": args.timeout,
    }
    path = common.write_result("b3_freshness", params, results, started, None, args.out, args.label)
    common.finish(path, results["summary"])
    return 1 if results["summary"]["timed_out"] else 0


if __name__ == "__main__":
    raise SystemExit(main())
