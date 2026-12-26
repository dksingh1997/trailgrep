"""osquery results for the demo (`osquery:results`), the endpoint source.

One JSON object per result row, as `osqueryd` writes them, delivered by a Firehose stream:
`<yyyy>/<mm>/<dd>/<hh>/osquery-results-1-<time>-<id>.gz`.
"""

from __future__ import annotations

import time
from typing import Any, Dict, List, Tuple

from . import world as w
from .objects import HOUR, Output, Period, Raw, by_hour, dumps, folders, gz, machine_weight, \
    ndjson, people_weight, spread

SOURCE = "osquery:results"
SHARE = 0.04
PREFIX = "osquery/"

_MAC = ("/Applications/Google Chrome.app/Contents/MacOS/Google Chrome",
        "/Applications/Slack.app/Contents/MacOS/Slack",
        "/Applications/Meetings.app/Contents/MacOS/Meetings",
        "/Applications/1Password.app/Contents/MacOS/1Password",
        "/Applications/Visual Studio Code.app/Contents/MacOS/Electron",
        "/usr/bin/git", "/usr/bin/ssh", "/usr/bin/curl", "/opt/homebrew/bin/kubectl",
        "/opt/homebrew/bin/terraform", "/usr/sbin/softwareupdate")
_LINUX = ("/usr/lib/firefox/firefox", "/usr/bin/git", "/usr/bin/ssh", "/usr/bin/curl",
          "/usr/bin/docker", "/usr/bin/make", "/usr/local/bin/kubectl", "/usr/bin/code",
          "/usr/bin/slack")
_NODE = ("/usr/bin/kubelet", "/usr/bin/containerd", "/usr/bin/containerd-shim-runc-v2",
         "/usr/sbin/runc", "/usr/sbin/chronyd", "/usr/bin/aws-iam-authenticator")
_NETWORKED = ("Chrome", "Slack", "Meetings", "firefox", "git", "ssh", "curl", "kubectl",
              "terraform", "docker", "kubelet", "containerd", "chronyd", "slack", "1Password")
_DAYS = ("Mon", "Tue", "Wed", "Thu", "Fri", "Sat", "Sun")
_MONTHS = ("Jan", "Feb", "Mar", "Apr", "May", "Jun", "Jul", "Aug", "Sep", "Oct", "Nov", "Dec")


def result(moment: float, host: str, name: str, columns: Dict[str, str],
           action: str = "added") -> Dict[str, Any]:
    """One differential result row. Column values are text, as osquery writes them."""
    now = time.gmtime(moment)
    return {"name": name, "hostIdentifier": host,
            "calendarTime": "%s %s %2d %02d:%02d:%02d %d UTC" % (
                _DAYS[now.tm_wday], _MONTHS[now.tm_mon - 1], now.tm_mday, now.tm_hour,
                now.tm_min, now.tm_sec, now.tm_year),
            "unixTime": int(moment), "epoch": 0, "counter": int(moment) // 60 % 100000,
            "numerics": False, "columns": columns, "action": action}


def process(moment: float, host: str, path: str, uid: str, pid: int, parent: int,
            cmdline: str = "") -> Dict[str, Any]:
    return result(moment, host, "pack_incident-response_process_events", {
        "pid": str(pid), "path": path, "cmdline": cmdline or path, "uid": uid,
        "parent": str(parent), "time": str(int(moment))})


def connection(moment: float, host: str, path: str, uid: str, pid: int, local: str,
               local_port: int, remote: str, remote_port: int) -> Dict[str, Any]:
    return result(moment, host, "pack_incident-response_socket_events", {
        "action": "connect", "pid": str(pid), "path": path, "uid": uid, "family": "2",
        "protocol": "6", "local_address": local, "local_port": str(local_port),
        "remote_address": remote, "remote_port": str(remote_port), "time": str(int(moment))})


def _host(world: w.World, rng: Any, moment: float, people: bool) -> Tuple[str, str, Any, str]:
    """`(host name, address, programs, user id)` of a laptop or a cluster node."""
    if not people:
        slot = int(rng.random() * len(world.nodes))
        return world.nodes[slot], world.node_ips[slot], _NODE, "0"
    person = w.pick(rng, world.people)
    for _ in range(3):
        if people_weight(moment, person.place()[6]) >= 0.3:
            break
        person = w.pick(rng, world.people)
    return (person.laptop, person.laptop_ip, _LINUX if person.linux else _MAC,
            "1000" if person.linux else "501")


def _one(world: w.World, rng: Any, moment: float, people: bool) -> Dict[str, Any]:
    host, address, programs, uid = _host(world, rng, moment, people)
    pid = 400 + int(rng.random() * 60000)
    roll = rng.random()
    if roll < 0.40:
        return process(moment, host, w.pick(rng, programs), uid, pid, 1 + int(rng.random() * 900))
    if roll < 0.78:
        path = w.pick(rng, [path for path in programs
                            if any(word in path for word in _NETWORKED)])
        inside = rng.random() < 0.3
        remote = ("10.0.%d.%d" % (1 + int(rng.random() * 4), 10 + int(rng.random() * 200))
                  if inside else "192.0.2.%d" % (10 + int(rng.random() * 200)))
        return connection(moment, host, path, uid, pid, address,
                          32768 + int(rng.random() * 28000), remote,
                          w.pick(rng, (443, 443, 443, 22, 6443) if inside else (443,)))
    if roll < 0.86:
        return result(moment, host, "pack_incident-response_listening_ports", {
            "pid": str(pid), "port": str(w.pick(rng, (22, 631, 5000, 7000, 8080, 10250))),
            "protocol": "6", "family": "2", "address": address})
    if roll < 0.93 and people:
        return result(moment, host, "pack_incident-response_logged_in_users", {
            "type": "user", "user": host.split(".")[0].split("-", 1)[1], "tty": "console",
            "host": "", "time": str(int(moment)), "pid": str(pid)},
            "added" if rng.random() < 0.6 else "removed")
    name, version = w.pick(rng, (("openssl", "3.4.0"), ("git", "2.47.1"), ("curl", "8.11.0"),
                                 ("python3", "3.12.7"), ("node", "22.11.0")))
    return result(moment, host, "pack_vuln-management_installed_packages",
                  {"name": name, "version": version, "source": "package manager"})


def background(world: w.World, rng: Any, period: Period,
               total: int) -> List[Tuple[float, Any]]:
    out: List[Tuple[float, Any]] = []
    for moment in spread(rng, period, int(total * 0.75), people_weight):
        out.append((moment, _one(world, rng, moment, True)))
    for moment in spread(rng, period, int(total * 0.25), machine_weight):
        out.append((moment, _one(world, rng, moment, False)))
    return out


def write(world: w.World, out: Output, records: List[Tuple[float, Any]]) -> None:
    for hour, chunk in by_hour(records):
        name = w.token(w.HEX, 32, world.seed, "osquery", hour)
        key = "%s%s/osquery-results-1-%s-%s-%s-%s-%s-%s.gz" % (
            PREFIX, folders(hour, hour=True),
            time.strftime("%Y-%m-%d-%H-%M-%S", time.gmtime(hour + HOUR - 60)),
            name[:8], name[8:12], name[12:16], name[16:20], name[20:])
        bad = sum(1 for _, record in chunk if isinstance(record, Raw))
        out.put(SOURCE, key, gz(ndjson(record for _, record in chunk)), len(chunk) - bad,
                chunk[0][0], chunk[-1][0], hour + HOUR + 60, malformed=bad)


def cut_off(world: w.World, rng: Any, moment: float) -> Raw:
    """A result line that stops half way, as when the agent is stopped while it writes."""
    person = w.pick(rng, world.people)
    line = dumps(result(moment, person.laptop, "pack_vuln-management_installed_packages",
                        {"name": "openssl", "version": "3.4.0", "source": "package manager"}))
    return Raw(line[:int(len(line) * (0.45 + 0.3 * rng.random()))])


#: A line that is JSON but no result: the empty batch a log forwarder wrote.
EMPTY_BATCH = Raw("[]")
