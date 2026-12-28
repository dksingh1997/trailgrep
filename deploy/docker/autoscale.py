"""Opt-in Compose controller for one existing Trailgrep search or ingest fleet."""

import argparse
import json
import math
from pathlib import Path
import subprocess
import sys
import time


class Policy:
    """Sustained load adds one replica. Only an entirely quiet fleet shrinks."""

    def __init__(self, low, high, cores, cooldown):
        if not 1 <= low <= high or not math.isfinite(cores) or cores <= 0 or cooldown < 0:
            raise ValueError("require 1 <= min <= max, positive CPUs and nonnegative cooldown")
        self.low, self.high, self.cores, self.cooldown = low, high, cores, cooldown
        self.reset()

    def reset(self, until=0):
        self.members, self.hot, self.quiet, self.until = (), 0, 0, until

    def target(self, members, samples, now):
        count = len(members)
        if not count or len(samples) != count or count > self.high:
            raise ValueError("start the fleet within its configured bounds and check Docker stats")
        if members != self.members:
            self.reset(self.until)
            self.members = members
        if now < self.until:
            return count
        usage = [cpu / self.cores for cpu, memory in samples]
        pressure = max(memory for cpu, memory in samples) >= 85
        self.hot = self.hot + 1 if sum(usage) / count >= 75 and not pressure else 0
        self.quiet = self.quiet + 1 if max(usage) <= 20 and not pressure else 0
        if not pressure and (count < self.low or (count < self.high and self.hot >= 3)):
            return count + 1
        if count > self.low and self.quiet >= 6:
            return count - 1
        return count


def docker(*words):
    return subprocess.check_output(["docker", *words], text=True, timeout=120)


def percent(text):
    if not text.endswith("%"):
        raise ValueError("missing Docker resource metric")
    value = float(text[:-1])
    if not math.isfinite(value) or value < 0:
        raise ValueError("invalid Docker resource metric")
    return value


class Fleet:
    def __init__(self, project, service):
        if service not in ("search", "ingest"):
            raise ValueError("only search and ingest are scalable")
        self.service = service
        path = Path(__file__).resolve().with_name("docker-compose.cluster.yml")
        self.compose = ["compose", "-p", project, "-f", str(path), "--profile", "ingest"]

    def members(self):
        ids = docker(*self.compose, "ps", "--all", "--quiet", self.service).split()
        if not ids or len(set(ids)) != len(ids):
            raise ValueError("no stable fleet to scale")
        states = docker("inspect", "--format", "{{.State.Status}}", *ids).split()
        if states != ["running"] * len(ids):
            raise ValueError("fleet is transitioning, waiting for all replicas")
        return tuple(sorted(ids))

    def sample(self):
        ids = self.members()
        output = docker("stats", "--no-stream", "--no-trunc", "--format", "{{json .}}", *ids)
        samples = {}
        for line in output.splitlines():
            row = json.loads(line)
            samples[row["ID"]] = (percent(row["CPUPerc"]), percent(row["MemPerc"]))
        if set(samples) != set(ids):
            raise ValueError("missing or stale container statistics")
        return ids, list(samples.values())

    def resize(self, members, target):
        if self.members() != members:
            raise ValueError("fleet changed since sample")
        docker(*self.compose, "up", "-d", "--no-build", "--pull", "never", "--no-deps",
               "--no-recreate", "--scale", "%s=%d" % (self.service, target), self.service)


def main(argv=None):
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("service", choices=["search", "ingest"])
    parser.add_argument("--project", default="trailgrep-cluster")
    parser.add_argument("--min", type=int, default=2)
    parser.add_argument("--max", type=int, required=True)
    parser.add_argument("--cpus-per-node", type=float, required=True)
    parser.add_argument("--interval", type=int, default=15, help="seconds between samples")
    parser.add_argument("--cooldown", type=int, default=120, help="seconds after a change")
    parser.add_argument("--apply", action="store_true", help="apply decisions (default dry run)")
    parser.add_argument("--once", action="store_true", help="report one sample and exit")
    args = parser.parse_args(argv)
    if args.interval < 1:
        parser.error("interval must be positive")
    try:
        policy = Policy(args.min, args.max, args.cpus_per_node, args.cooldown)
    except ValueError as err:
        parser.error(str(err))
    fleet = Fleet(args.project, args.service)
    while True:
        try:
            members, samples = fleet.sample()
            target = policy.target(members, samples, time.monotonic())
            change = len(members) != target
            if change and args.apply:
                fleet.resize(members, target)
            print(json.dumps(dict(service=args.service, replicas=len(members), target=target,
                                  applied=change and args.apply, cpu_memory_pct=samples)), flush=True)
            if change:
                policy.reset(time.monotonic() + policy.cooldown)
        except (OSError, ValueError, KeyError, TypeError, subprocess.SubprocessError) as err:
            policy.reset(policy.until)
            print("Scaling paused: %s" % err, file=sys.stderr, flush=True)
            if args.once:
                return 1
        if args.once:
            return 0
        time.sleep(args.interval)


if __name__ == "__main__":
    try:
        sys.exit(main())
    except KeyboardInterrupt:
        pass
