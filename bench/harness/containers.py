"""Start a node of the cluster harness in a container of its own instead of a process.

    python3 -m bench.harness.cluster ingest ... --docker trailgrep:local --cpus 2

A container is given what a small machine has: a file system of its own (the volume of
the image, so a data folder and a cache that no other node sees), processes of its own,
a share of the processors (`--cpus`) and of the memory (`--memory`), and a network
between it and the bucket. What it does not have is a machine of its own: every
container runs on the one computer, so the nodes still share its disk and its memory
bus, and the bucket is still the stand-in on that computer.

The image is the one `deploy/docker/Dockerfile` builds. Its entry point is the
`trailgrep` command, so a node is started with the words a machine would be given.
Only the settings of the node go in (`TRAILGREP_*` and `AWS_*`); nothing else of the
environment of the harness does. An address on the loopback of the computer is
rewritten to the name a container reaches the computer under.

This module only puts the `docker run` words together; `cluster.Node` runs them.
"""

from __future__ import annotations

import os
import re
from typing import Dict, List, Optional

#: The volume of the image: the node keeps its data folder and its cache here.
HOME = "/var/lib/trailgrep"
#: The name a container reaches the computer it runs on under (Docker Desktop; on Linux
#: the `--add-host` below gives the same name).
HOST = "host.docker.internal"
_LOOPBACK = re.compile(r"(?<=://)(?:127\.0\.0\.1|localhost)(?=[:/]|$)")
_LISTEN = re.compile(r"^127\.0\.0\.1:(\d+)$")
#: Settings that name a file of the computer, which a container does not have.
_HOST_FILES = ("AWS_SHARED_CREDENTIALS_FILE", "AWS_CONFIG_FILE")


def node_environment(env: Dict[str, str]) -> Dict[str, str]:
    """The settings a node in a container is started with, out of the environment a
    node process would get."""
    out: Dict[str, str] = {}
    for name in sorted(env):
        if not name.startswith(("TRAILGREP_", "AWS_")):
            continue
        value = env[name]
        if name in _HOST_FILES:
            value = "/dev/null"
        out[name] = _LOOPBACK.sub(HOST, value)
    return out


def inside(value: str, home: str) -> str:
    """A path below the folder of the node on the computer, as the path in its volume."""
    home = home.rstrip("/")
    if value == home or value.startswith(home + "/"):
        return HOME + value[len(home):]
    return value


def node_words(words: List[str], home: str) -> List[str]:
    """The words after `trailgrep` for a node in a container: paths below the folder of
    the node are those of its volume, and an address to listen on is every interface of
    the container (`run_words` publishes the port on the loopback of the computer)."""
    out: List[str] = []
    for word in words:
        found = _LISTEN.match(word)
        out.append("0.0.0.0:%s" % found.group(1) if found else inside(word, home))
    return out


def published(words: List[str]) -> List[int]:
    """The ports a node listens on, from its `--listen` words."""
    ports: List[int] = []
    for at, word in enumerate(words[:-1]):
        found = _LISTEN.match(words[at + 1]) if word == "--listen" else None
        if found:
            ports.append(int(found.group(1)))
    return ports


def run_words(image: str, name: str, words: List[str], env: Dict[str, str], home: str,
              cpus: Optional[float] = None, memory: Optional[str] = None) -> List[str]:
    """`docker run ...` for one node. `words` are the words after `trailgrep`, `env` the
    environment a node process would get and `home` its folder on the computer."""
    for word in words:
        if word.startswith("/") and inside(word, home) == word and os.path.exists(word):
            raise ValueError("a node in a container cannot read %s: give it a bucket" % word)
    out = ["docker", "run", "--rm", "--name", name, "--add-host", HOST + ":host-gateway"]
    if cpus:
        out += ["--cpus", "%g" % cpus]
    if memory:
        out += ["--memory", memory]
    for port in published(words):
        out += ["--publish", "127.0.0.1:%d:%d" % (port, port)]
    for key, value in node_environment(env).items():
        out += ["--env", "%s=%s" % (key, inside(value, home))]
    return out + [image] + node_words(words, home)
