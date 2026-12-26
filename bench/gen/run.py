"""Plan the output files, generate them in parallel and write the answer key.

The work is cut into units, one per output file. Each unit has its own random generator
seeded from `(seed, source, partition, window index)`, so the bytes of a file do not
depend on how many workers run or in which order units finish.
"""

from __future__ import annotations

import json
import multiprocessing
import os
import shutil
import time
import zlib
from dataclasses import asdict, dataclass, replace
from typing import Any, Dict, List, Optional, Tuple

from .cloudtrail import CloudTrailSource
from .common import ENCODE, Unit
from .github import GitHubSource
from .okta import OktaSource
from .rhythm import Rhythm, window_weight
from .rng import make_rng
from .scenarios import Instance, build_scenarios, instance_record
from .timefmt import DAY_MS, iso_seconds, parse_time
from .world import COMPANY, DOMAIN, GITHUB_ORG, HOME_REGION, World, build_world, world_summary

DEFAULT_END = "2026-12-21T00:00:00Z"
SOURCE_ORDER = ("cloudtrail", "okta", "github")
CADENCES = (5, 10, 15, 30, 60, 120, 180, 240, 360, 720, 1440)  # minutes between file deliveries
OWNED = ("AWSLogs", "okta", "github", "manifest.json", "answer_key.json", "world.json")
GB = 1000**3

SOURCE_INFO = {
    "aws:cloudtrail": {
        "prefix": "AWSLogs/",
        "format": "cloudtrail",
        "compression": "gzip",
        "time_field": "eventTime",
        "id_field": "eventID",
    },
    "okta:system": {
        "prefix": "okta/",
        "format": "jsonl",
        "compression": "gzip",
        "time_field": "published",
        "id_field": "uuid",
    },
    "github:audit": {
        "prefix": "github/",
        "format": "jsonl",
        "compression": "gzip",
        "time_field": "@timestamp",
        "id_field": "_document_id",
    },
}

NOTES = [
    "Attackers only ever use addresses in 198.51.100.0/24 and 192.0.2.0/24. Ordinary traffic never does.",
    "Ordinary traffic never contains these event names; they appear only inside scenarios: StopLogging, DeleteTrail, "
    "CreateUser, AttachUserPolicy, PutBucketAcl, user.account.privilege.grant, system.api_token.create, "
    "protected_branch.destroy, repository_secret_scanning.disable, repository_secret_scanning_push_protection.disable. "
    "Root never signs in outside the root scenario.",
    "Look-alikes in ordinary traffic that a rule should not fire on: tools rotating their own access key "
    "(CreateAccessKey where the caller is the target), PutBucketPolicy with a TLS-only deny statement whose principal "
    'is "*", PutBucketPublicAccessBlock with every setting true, AttachRolePolicy with non-administrator policies, '
    "single mistaken Okta push denials, mistyped passwords and lockouts, failed sign-ins from internet addresses, "
    "CI systems cloning many repositories with app tokens or deploy keys, and protected_branch.policy_override.",
    "Employees do not travel in the ordinary traffic, so the only sign-ins from a second country are in scenarios.",
]


@dataclass
class Options:
    """Everything that decides the output. Same values, same bytes."""

    out: str
    gb: float = 1.0  # uncompressed size target, in units of 10**9 bytes
    days: float = 7.0
    end: str = DEFAULT_END
    seed: int = 1
    workers: int = 1  # does not change the output
    cloudtrail_share: float = 0.7
    okta_share: float = 0.2
    github_share: float = 0.1
    employees: int = 400
    min_file_kb: int = 256  # coarsen the delivery cadence until files average this size
    gzip_level: int = 6
    scenario_instances: int = 1  # 0 switches the attack scenarios off

    def shares(self) -> Dict[str, float]:
        """Share of the bytes per source, scaled to add up to 1."""
        raw = {
            "cloudtrail": max(0.0, self.cloudtrail_share),
            "okta": max(0.0, self.okta_share),
            "github": max(0.0, self.github_share),
        }
        total = sum(raw.values())
        if total <= 0:
            raise ValueError("at least one source needs a share above zero")
        return dict((name, value / total) for name, value in raw.items())

    def settings(self) -> Dict[str, Any]:
        """The options that affect the output, for the manifest and answer key."""
        out = asdict(self)
        del out["out"], out["workers"]
        return out

    def time_range(self) -> Tuple[int, int]:
        end = parse_time(self.end)
        if self.days <= 0 or self.gb <= 0:
            raise ValueError("--days and --gb must be above zero")
        return end - int(self.days * DAY_MS), end


def build_sources(world: World) -> Dict[str, Any]:
    """The three event sources, sharing one rhythm."""
    rhythm = Rhythm(world)
    return {
        "cloudtrail": CloudTrailSource(world, rhythm),
        "okta": OktaSource(world, rhythm),
        "github": GitHubSource(world, rhythm),
    }


def plan(options: Options, sources: Dict[str, Any], instances: List[Instance]) -> List[Unit]:
    """Decide every output file: its time window, byte budget, path and injected scenario events."""
    start, end = options.time_range()
    shares = options.shares()
    units = []  # type: List[Unit]
    where = {}  # type: Dict[Tuple[str, str], Tuple[int, int, int]]
    for name in SOURCE_ORDER:
        if shares[name] <= 0:
            continue
        source = sources[name]
        for partition in source.partitions():
            size = options.gb * GB * shares[name] * partition.share
            per_day = size / options.days
            minutes = next(
                (c for c in CADENCES if per_day * c / 1440.0 >= options.min_file_kb * 1024),
                CADENCES[-1],
            )
            window = minutes * 60000
            count = max(1, -(-(end - start) // window))
            bounds = [
                (start + i * window, min(end, start + (i + 1) * window)) for i in range(count)
            ]
            weights = [window_weight(a, b, partition.rate) for a, b in bounds]
            total = sum(weights)
            where[(name, partition.key)] = (len(units), window, count)
            for index, ((a, b), weight) in enumerate(zip(bounds, weights)):
                tag = source.file_tag(options.seed, partition.key, index)
                units.append(
                    Unit(
                        name,
                        partition.key,
                        index,
                        a,
                        b,
                        int(size * weight / total),
                        source.path(partition.key, b, tag),
                    )
                )
    for instance in instances:
        for item in instance.events:
            first, window, count = where[(item.source, item.partition)]
            unit = units[first + min(count - 1, (item.ms - start) // window)]
            unit.injected.append((item.ms, ENCODE(item.event)))
            item.file = unit.path
    return units


def gzip_bytes(data: bytes, level: int) -> bytes:
    """Gzip `data` with a header that has no timestamp or file name, so output is reproducible."""
    packer = zlib.compressobj(level, zlib.DEFLATED, 31)
    return packer.compress(data) + packer.flush()


_STATE = {}  # type: Dict[str, Any]


def _init_worker(seed: int, employees: int) -> None:
    world = build_world(seed, employees)
    _STATE["seed"] = seed
    _STATE["sources"] = build_sources(world)


def run_unit(job: Tuple[Unit, str, int]) -> Dict[str, Any]:
    """Generate one file. Runs in a worker process that `_init_worker` prepared."""
    unit, out, level = job
    started = time.process_time()
    source = _STATE["sources"][unit.source]
    rng = make_rng(_STATE["seed"], "unit", unit.source, unit.partition, unit.index)
    reserved = sum(len(text) + 1 for _ms, text in unit.injected)
    sink = source.generate(replace(unit, budget=max(1, unit.budget - reserved)), rng)
    rows = sink.rows + unit.injected
    rows.sort()
    body = source.wrap([text for _ms, text in rows])
    made = time.process_time()
    packed = gzip_bytes(body, level)
    path = os.path.join(out, unit.path)
    os.makedirs(os.path.dirname(path), exist_ok=True)
    with open(path, "wb") as handle:
        handle.write(packed)
    done = time.process_time()
    return {
        "path": unit.path,
        "type": source.type_id,
        "bytes": len(body),
        "gzip_bytes": len(packed),
        "events": len(rows),
        "start": iso_seconds(unit.start),
        "end": iso_seconds(unit.end),
        "_cpu": done - started,
        "_cpu_generate": made - started,
    }


def sample_entities(world: World) -> Dict[str, Any]:
    """Busy, ordinary entities that benchmark queries can look up and expect to find."""
    engineers = [p for p in world.employees if p.github_login and p.aws and not p.okta_admin]
    person = max(engineers, key=lambda p: (p.activity, p.email))
    prod = world.account("prod")
    tool = prod.iam_users[0]
    role = max(prod.roles, key=lambda r: (r.weight, r.name))
    repo = max(world.repos, key=lambda r: (r.weight, r.name))
    return {
        "employee_email": person.email,
        "employee_name": person.name,
        "employee_okta_id": person.okta_id,
        "employee_github_login": person.github_login,
        "employee_home_ip": person.home_ip,
        "employee_country": person.place.country,
        "office_ip": person.place.office_ips[0],
        "account_id": prod.id,
        "account_name": prod.name,
        "region": HOME_REGION,
        "iam_user_name": tool.name,
        "iam_user_arn": tool.arn,
        "iam_access_key_id": tool.access_keys[0],
        "role_name": role.name,
        "bucket": prod.buckets[1],
        "nat_ip": prod.nat_ips[HOME_REGION][0],
        "repository": repo.full_name,
        "okta_app": world.apps[3].label,
    }


def answer_key(options: Options, world: World, instances: List[Instance]) -> Dict[str, Any]:
    """The document written as `answer_key.json`."""
    start, end = options.time_range()
    return {
        "version": 1,
        "generator": options.settings(),
        "time_range": {
            "start": iso_seconds(start),
            "end": iso_seconds(end),
            "start_epoch": start // 1000,
            "end_epoch": end // 1000,
            "days": options.days,
        },
        "sources": SOURCE_INFO,
        "world": {
            "company": COMPANY,
            "domain": DOMAIN,
            "github_org": GITHUB_ORG,
            "accounts": [
                {"name": a.name, "id": a.id, "environment": a.env} for a in world.accounts
            ],
            "employees": len(world.employees),
            "repositories": len(world.repos),
            "sample": sample_entities(world),
        },
        "notes": NOTES,
        "scenarios": [instance_record(instance) for instance in instances],
    }


def _write_json(path: str, document: Any) -> None:
    with open(path, "w", encoding="utf-8") as handle:
        json.dump(document, handle, indent=1, sort_keys=True)
        handle.write("\n")


def _prepare_folder(out: str, overwrite: bool) -> None:
    if os.path.isdir(out) and os.listdir(out):
        if not overwrite:
            raise ValueError("%s is not empty; choose a new folder or pass overwrite" % out)
        for name in OWNED:  # remove only what an earlier run of this generator wrote
            path = os.path.join(out, name)
            if os.path.isdir(path):
                shutil.rmtree(path)
            elif os.path.exists(path):
                os.remove(path)
    os.makedirs(out, exist_ok=True)


def generate(
    options: Options, overwrite: bool = False, progress: Optional[Any] = None
) -> Dict[str, Any]:
    """Write the dataset into `options.out` and return a summary with sizes and speed.

    Files written: the log files, `manifest.json` (every file with its size and event
    count), `answer_key.json` (the injected attacks) and `world.json` (the entities).
    """
    wall = time.time()
    start, end = options.time_range()
    shares = options.shares()
    world = build_world(options.seed, options.employees)
    sources = build_sources(world)
    instances = build_scenarios(world, start, end, options.scenario_instances)
    names = {"cloudtrail": "aws:cloudtrail", "okta": "okta:system", "github": "github:audit"}
    skipped = [i.id for i in instances if any(shares[e.source] <= 0 for e in i.events)]
    instances = [i for i in instances if i.id not in skipped]
    units = plan(options, sources, instances)
    _prepare_folder(options.out, overwrite)
    _write_json(os.path.join(options.out, "world.json"), world_summary(world))
    _write_json(os.path.join(options.out, "answer_key.json"), answer_key(options, world, instances))

    jobs = [(unit, options.out, options.gzip_level) for unit in units]
    results = []
    workers = max(1, int(options.workers))
    if workers == 1:
        _init_worker(options.seed, options.employees)
        for job in jobs:
            results.append(run_unit(job))
            if progress:
                progress(len(results), len(jobs))
    else:
        chunk = max(1, min(64, len(jobs) // (workers * 8)))
        with multiprocessing.Pool(workers, _init_worker, (options.seed, options.employees)) as pool:
            for result in pool.imap_unordered(run_unit, jobs, chunksize=chunk):
                results.append(result)
                if progress:
                    progress(len(results), len(jobs))
    results.sort(key=lambda item: item["path"])
    cpu = sum(item.pop("_cpu") for item in results)
    cpu_generate = sum(item.pop("_cpu_generate") for item in results)
    totals = {}  # type: Dict[str, Dict[str, int]]
    for item in results:
        bucket = totals.setdefault(
            item["type"], {"files": 0, "bytes": 0, "gzip_bytes": 0, "events": 0}
        )
        bucket["files"] += 1
        for field_name in ("bytes", "gzip_bytes", "events"):
            bucket[field_name] += item[field_name]
    overall = {"files": len(results)}
    for field_name in ("bytes", "gzip_bytes", "events"):
        overall[field_name] = sum(bucket[field_name] for bucket in totals.values())
    manifest = {
        "version": 1,
        "generator": options.settings(),
        "time_range": {"start": iso_seconds(start), "end": iso_seconds(end)},
        "totals": overall,
        "by_type": totals,
        "scenario_instances": len(instances),
        "files": results,
    }
    _write_json(os.path.join(options.out, "manifest.json"), manifest)
    megabytes = overall["bytes"] / 1e6
    return {
        "out": options.out,
        "files": overall["files"],
        "events": overall["events"],
        "bytes": overall["bytes"],
        "gzip_bytes": overall["gzip_bytes"],
        "compression_ratio": round(overall["gzip_bytes"] / float(overall["bytes"]), 4),
        "by_type": totals,
        "scenarios": len(instances),
        "scenarios_skipped": skipped,
        "source_types": [names[n] for n in SOURCE_ORDER if shares[n] > 0],
        "wall_seconds": round(time.time() - wall, 2),
        "cpu_seconds": round(cpu, 2),
        "workers": workers,
        "mb_per_second_per_core": round(megabytes / cpu, 1) if cpu else None,
        "mb_per_second_per_core_before_gzip": round(megabytes / cpu_generate, 1)
        if cpu_generate
        else None,
        "mb_per_second_wall": round(megabytes / max(1e-9, time.time() - wall), 1),
    }
