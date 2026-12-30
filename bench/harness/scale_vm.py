"""Run the variable-size Azure workload using the existing three-host TLS lab."""

from __future__ import annotations

import argparse
import json
import os
import subprocess
import sys
import time
from pathlib import Path

from .three_vm import Lab, docker, require


def checked_fleet(lab):
    """Check live job state and authenticated readiness before and after a fault."""
    command = [
        "run", "--rm", *lab.common, "--env-file", lab.root / "metrics.env",
        "--entrypoint", "python", lab.image, "-m", "bench.harness.scale_vm",
        "_check", "--base", lab.base, "--nodes", lab.nodes,
    ]
    return json.loads(docker(*command, capture=True))


def fault(lab, target):
    """Run on A. The SSH alias and the remote run must both identify this lab."""
    require(lab.vm == "a" and target in ("b", "c"), "Use A to target B or C")
    trial = lab.out / "trial"
    state = json.loads((trial / "run.json").read_text())
    require(state["stage"] == "ingest" and target in state["targets"], "Not a planned fault")
    with (trial / "mixed.jsonl").open() as stream:
        tail = None
        for line in stream:
            tail = json.loads(line)
    require(tail and 0 < tail["max_seen"] < state["input"]["rows"]
            and 0 <= time.time() - tail["at"] < 20, "Need fresh traffic and unfinished writes")
    check = checked_fleet(lab)
    require(check["ready"] and 0 < check["events"] < state["input"]["rows"]
            and check["left"] > 0 and check["held"] > 0,
            "Need nine ready nodes and work in flight")
    # Reserve before SSH, so an ambiguous outcome cannot be retried as a clean fault.
    path = lab.out / ("fault-" + target + ".json")
    with path.open("x") as stream:
        started = time.time()
        result = subprocess.run(
            ["ssh", "-o", "BatchMode=yes", "-o", "StrictHostKeyChecking=yes", "tg-" + target,
             "cd /opt/tg-lab/current && python3 -m bench.harness.scale_vm crash --expect",
             lab.out.name + "-" + target, "--image", lab.image],
            capture_output=True, text=True, timeout=150, check=True)
        restarted = time.time()
        while not checked_fleet(lab)["ready"]:
            require(time.time() - restarted < 120, "Readiness did not recover")
            time.sleep(2)
        proof = dict(target=target, start=started, end=restarted, ready=time.time(),
                     in_flight=check, roles=json.loads(result.stdout))
        json.dump(proof, stream)
        # Only the lab group can traverse the 2770 parent. The tool container
        # reads this nonsecret summary under UID 10001, not the SSH user's UID.
        os.fchmod(stream.fileno(), 0o644)
    print(json.dumps(proof))


def inside(args):
    """Only the pinned image needs application dependencies."""
    from . import scale

    os.umask(0o027)
    args.out = Path("/evidence/trial")
    args.data = Path("/evidence/dataset")
    raw, index = args.base + "/raw", args.base + "/index"
    if args.action == "_check":
        metrics = scale.scale_metrics
        ready = all(metrics.probe(url).get("node_ready") == 1
                    for url in metrics.targets(args.nodes).values())
        status = scale.node("status", raw, index, 120)
        print(json.dumps(dict(ready=ready, events=status["events"], held=status["held"],
                              left=status["left"])))
        return 0
    if args.action == "_drive":
        args.clients = scale.clients(args.clients)
        result = scale.drive(args, raw, index, args.nodes, args.revision)
    else:
        result = scale.finish(args, raw, index)
    print(json.dumps({"stage": result["stage"], "passed": result["passed"]}))
    return 0 if result["stage"] == "awaiting_audit" or result["passed"] else 1


def controller(lab, args):
    require(lab.vm == "a", "Run this step on A")
    volumes = ["-v", str(lab.out) + ":/evidence"]
    if args.action == "prepare":
        cmd = ["bench.harness.scale_data", "prepare", "--out", "/evidence/dataset",
               "--seed", args.seed, "--file-mb", args.file_mb, "--workers", args.workers]
        if args.input:
            source = lab.root / "input"
            require(source.is_dir() and not source.is_symlink(), "Use a dedicated input folder")
            volumes.extend(["-v", str(source) + ":/input:ro"])
            cmd.extend(["--input", "/input"])
        else:
            cmd.extend(["--gb", args.gb])
        # Generation and normalization need neither credentials nor a network.
        docker("run", "--rm", "--network", "none", "--no-healthcheck", "--pull=never",
               *volumes, "-v", str(Path(__file__).resolve().parents[1]) + ":/lab/bench:ro",
               "-w", "/lab", "-e", "PYTHONPATH=/lab", "--entrypoint", "python",
               lab.image, "-m", *cmd)
        return
    cmd = ["bench.harness.scale_vm", "_" + args.action, "--base", lab.base,
           "--timeout", args.timeout]
    if args.allow_external_upload:
        cmd.append("--allow-external-upload")
    if args.action == "drive":
        volumes.extend(["--env-file", lab.root / "signing.env",
                        "--env-file", lab.root / "metrics.env"])
        cmd.extend(["--nodes", lab.nodes, "--revision", lab.image.split(":")[1],
                    "--query-timeout", args.query_timeout,
                    "--clients", args.clients, "--mixed-clients", args.mixed_clients,
                    "--seconds", args.seconds, "--duration-seconds", args.duration_seconds,
                    "--targets", args.targets])
    docker("run", "--rm", *lab.common, *volumes,
           "--entrypoint", "python", lab.image, "-m", *cmd)


def main(argv=None):
    parser = argparse.ArgumentParser(description=__doc__)
    actions = parser.add_subparsers(dest="action", required=True)
    check = actions.add_parser("_check")
    check.add_argument("--base", required=True)
    check.add_argument("--nodes", required=True)
    for step in ("probe", "start", "inspect", "status", "stop-writers", "stop-reader", "remove"):
        actions.add_parser(step)
    crash = actions.add_parser("crash", help="internal verified SSH target")
    crash.add_argument("--expect", required=True)
    crash.add_argument("--image", required=True)
    inject = actions.add_parser("fault", help="record one planned crash from A")
    inject.add_argument("--target", required=True, choices=("b", "c"))
    prep = actions.add_parser("prepare")
    selection = prep.add_mutually_exclusive_group(required=True)
    selection.add_argument("--gb", type=float)
    selection.add_argument("--input", action="store_true", help="mount the lab input/ directory")
    prep.add_argument("--seed", type=int, default=42)
    prep.add_argument("--file-mb", type=float, default=32)
    prep.add_argument("--workers", type=int, default=4)
    for step in ("drive", "finish", "_drive", "_finish"):
        sub = actions.add_parser(step)
        if step.startswith("_"):
            sub.add_argument("--base", required=True)
        if step == "_drive":
            sub.add_argument("--nodes", required=True)
            sub.add_argument("--revision", required=True)
        sub.add_argument("--timeout", type=float, default=7200)
        sub.add_argument("--allow-external-upload", action="store_true")
        if step.endswith("drive"):
            sub.add_argument("--query-timeout", type=float, default=120,
                             help="per-query budget in seconds for mixed, cold and warm searches")
            sub.add_argument("--clients", default="1,5,10,25,50,100")
            sub.add_argument("--mixed-clients", type=int, default=2)
            sub.add_argument("--seconds", type=float, default=60)
            sub.add_argument("--duration-seconds", type=float, default=0)
            sub.add_argument("--targets", choices=("none", "b", "bc"), default="none")
    args = parser.parse_args(argv)
    try:
        if args.action.startswith("_"):
            return inside(args)
        lab = Lab(Path(os.environ.get("TG_LAB", "/srv/tg-lab")), scale=True)
        if args.action in ("prepare", "drive", "finish"):
            controller(lab, args)
        elif args.action == "fault":
            fault(lab, args.target)
        else:
            if args.action == "crash":
                require(lab.vm in ("b", "c") and args.expect == lab.out.name + "-" + lab.vm
                        and lab.image == args.image, "Different target, run or image")
            lab.run(args.action)
    except Exception as exc:
        reason = str(exc) if type(exc).__name__ == "TrialError" else type(exc).__name__
        parser.exit(1, "Scale step failed (%s). Inspect the private trial directory.\n" % reason)
    return 0


if __name__ == "__main__":
    sys.exit(main())
