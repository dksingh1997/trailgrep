"""OSSEC HIDS alerts in JSON (`ossec:alerts`).

With `<jsonout_output>yes</jsonout_output>` the OSSEC manager writes each alert as one
JSON object per line to `alerts.json`. Format:
https://www.ossec.net/docs/docs/formats/alerts.html
"""

from __future__ import annotations

import re
from typing import Any, Dict, Iterable, Optional, Tuple

from . import SourceType, register
from ._common import FAILURE, SUCCESS, as_dict, as_list, ecs, first, integer, ip, safe, text

# Rule groups that say how an authentication or an access attempt ended.
_FAILED = frozenset(("authentication_failed", "authentication_failures", "invalid_login",
                     "access_denied", "login_denied", "win_authentication_failed"))
_SUCCEEDED = frozenset(("authentication_success",))
# "(agent-name) 192.0.2.10->/var/log/secure": the agent in front of the log file.
_AGENT = re.compile(r"^\(([^)]+)\)")


def groups_outcome(groups: Iterable[str]) -> Optional[str]:
    """`failure` or `success` when the rule groups say so, otherwise None."""
    names = set(groups)
    if names & _FAILED:
        return FAILURE
    if names & _SUCCEEDED:
        return SUCCESS
    return None


def _groups(value: Any) -> Iterable[str]:
    """Rule groups from OSSEC's `"syslog,sshd,"` string or from a list."""
    if isinstance(value, str):
        return [name.strip() for name in value.split(",") if name.strip()]
    return [name for name in as_list(value) if isinstance(name, str)]


def _host(event: Dict[str, Any]) -> Optional[str]:
    for value in (event.get("hostname"), event.get("location")):
        found = text(value)
        if found is None:
            continue
        agent = _AGENT.match(found)
        if agent:
            return agent.group(1)
        if "->" not in found and "/" not in found:
            return found
    return None


@safe
def normalize(event: Dict[str, Any]) -> Dict[str, Any]:
    """Map one alert to the `ecs` object."""
    rule = as_dict(event.get("rule"))
    comment = first(rule.get("comment"), rule.get("description"))
    if comment is None and text(event.get("id")) is None:
        return {}
    actor = text(event.get("srcuser"))
    target = text(event.get("dstuser"))
    host = _host(event)
    return ecs({
        "event.action": comment,
        "event.outcome": groups_outcome(_groups(rule.get("group"))),
        "event.provider": "ossec",
        # A decoder that finds one user stores it as dstuser; sudo and su give both.
        "user.name": actor or target,
        "user.target.name": target if actor and target else None,
        "source.ip": ip(event.get("srcip")),
        "source.port": integer(event.get("srcport")),
        "destination.ip": ip(event.get("dstip")),
        "destination.port": integer(event.get("dstport")),
        "resource.name": host,
        "resource.type": "host" if host else None,
    })


SETUP = """\
1. On the OSSEC manager add `<jsonout_output>yes</jsonout_output>` to the `<global>`
   section of `/var/ossec/etc/ossec.conf` and restart OSSEC. Alerts are then written
   to `/var/ossec/logs/alerts/alerts.json`, one JSON object per line.
2. Ship that file to S3 with the log forwarder you already run.
3. Allow the role that Trailgrep ingests with to call `s3:ListBucket` and `s3:GetObject`
   on the bucket.
4. In Trailgrep add an S3 source of type `ossec:alerts` with the bucket and the prefix.
5. For Wazuh, which grew out of OSSEC and writes a richer alert, use `wazuh:alerts`.
"""

# The first three samples are alerts of the example on the OSSEC page above, unchanged. The
# fourth shows the fields the sshd decoder adds for a failed login.
SAMPLES: Tuple[Dict[str, Any], ...] = (
    {
        "rule": {"level": 5, "comment": "Syslogd restarted.", "sidid": 1005,
                 "group": "syslog,errors,"},
        "id": "1510376401.0",
        "TimeStamp": 1510376401000,
        "location": "/var/log/messages",
        "full_log": "Nov 11 00:00:01 ix syslogd[72090]: restart",
        "hostname": "ix",
        "program_name": "syslogd",
    },
    {
        "rule": {"level": 5, "comment": "Server TLS certificate verification failed.",
                 "sidid": 53508, "group": "syslog,smtpd,"},
        "id": "1510376417.172",
        "TimeStamp": 1510376417000,
        "decoder": "smtpd",
        "location": "(junction) 192.168.17.17->/var/log/maillog",
        "full_log": "Nov 11 00:00:16 junction smtpd[86532]: smtp-out: Server certificate "
                    "verification failed on session 99fc1afc58067419",
        "hostname": "(junction) 192.168.17.17->/var/log/maillog",
        "program_name": "smtpd",
    },
    {
        "rule": {"level": 3, "comment": "Successful sudo to ROOT executed", "sidid": 5402,
                 "group": "syslog,sudo"},
        "id": "1510376428.465",
        "TimeStamp": 1510376428000,
        "decoder": "sudo",
        "srcuser": "root",
        "dstuser": "root",
        "location": "/var/log/syslog-ng/messages",
        "full_log": "Nov  5 15:35:03 ubnt sudo:     root : TTY=unknown ; PWD=/ ; USER=root ; "
                    "COMMAND=/usr/bin/vtysh.pl -c show ip route summary json",
        "url": "/",
        "status": "/usr/bin/vtysh.pl -c show ip route summary json",
        "hostname": "ubnt",
        "program_name": "sudo",
    },
    {
        "rule": {"level": 5, "comment": "SSHD authentication failed.", "sidid": 5716,
                 "group": "syslog,sshd,authentication_failed,"},
        "id": "1797765900.1024",
        "TimeStamp": 1797765900000,
        "decoder": "sshd",
        "srcip": "203.0.113.80",
        "dstuser": "admin",
        "location": "(bastion-01) 10.0.1.25->/var/log/secure",
        "full_log": "Dec 20 11:25:00 bastion-01 sshd[20431]: Failed password for admin from "
                    "203.0.113.80 port 44321 ssh2",
        "hostname": "(bastion-01) 10.0.1.25->/var/log/secure",
        "program_name": "sshd",
    },
)

SOURCE = register(SourceType(
    id="ossec:alerts",
    title="OSSEC alerts",
    category="endpoint",
    connection=("s3", "push"),
    default_format="jsonl",
    timestamp_paths=("TimeStamp", "timestamp"),
    normalize=normalize,
    setup=SETUP,
    samples=SAMPLES,
))
