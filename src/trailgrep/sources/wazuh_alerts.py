"""Wazuh alerts (`wazuh:alerts`).

The Wazuh manager writes every alert as one JSON object per line to
`/var/ossec/logs/alerts/alerts.json`: `rule` (with `groups` and `mitre`), `agent`,
`manager`, the decoded fields under `data`, and the original line in `full_log`.
Reference: https://documentation.wazuh.com/current/user-manual/manager/event-logging.html
"""

from __future__ import annotations

from typing import Any, Dict, Tuple

from . import SourceType, register
from ._common import as_dict, as_list, dig, ecs, first, integer, ip, safe, text
from .ossec_alerts import groups_outcome


@safe
def normalize(event: Dict[str, Any]) -> Dict[str, Any]:
    """Map one alert to the `ecs` object."""
    rule = as_dict(event.get("rule"))
    description = text(rule.get("description"))
    if description is None and text(event.get("id")) is None:
        return {}
    data = as_dict(event.get("data"))
    windows = as_dict(dig(data, "win", "eventdata"))
    actor = first(data.get("srcuser"), windows.get("subjectUserName"))
    target = first(data.get("dstuser"), windows.get("targetUserName"))
    groups = [name for name in as_list(rule.get("groups")) if isinstance(name, str)]
    host = text(dig(event, "agent", "name"))
    return ecs({
        "event.action": description,
        "event.outcome": groups_outcome(groups),
        "event.provider": "wazuh",
        "user.name": actor or target,
        "user.target.name": target if actor and target else None,
        "source.ip": ip(data.get("srcip")) or ip(windows.get("ipAddress")),
        "source.port": integer(data.get("srcport")),
        "destination.ip": ip(data.get("dstip")),
        "destination.port": integer(data.get("dstport")),
        "resource.name": host,
        "resource.type": "host" if host else None,
    })


SETUP = """\
1. Alerts are written by the Wazuh manager, not by the agents. On the manager check
   that `<jsonout_output>yes</jsonout_output>` is set in the `<global>` section of
   `/var/ossec/etc/ossec.conf` (it is by default).
2. Ship `/var/ossec/logs/alerts/alerts.json` to S3 with the log forwarder you already
   run. The file rotates daily into `/var/ossec/logs/alerts/<year>/<month>/`.
3. Allow the role that Trailgrep ingests with to call `s3:ListBucket` and `s3:GetObject`
   on the bucket.
4. In Trailgrep add an S3 source of type `wazuh:alerts` with the bucket and the prefix.
5. Only events that matched a rule at or above `log_alert_level` become alerts. To
   keep everything the agents send, also ship `archives.json` to a `custom:json` source.
"""

# Written from the alert fields the Wazuh documentation describes (the page above has no
# complete alert to quote): a failed SSH login, a sudo to root and a changed file.
SAMPLES: Tuple[Dict[str, Any], ...] = (
    {
        "timestamp": "2026-12-20T11:30:12.345+0000",
        "rule": {
            "level": 5, "description": "sshd: authentication failed.", "id": "5716",
            "mitre": {"id": ["T1110.001", "T1021.004"],
                      "tactic": ["Credential Access", "Lateral Movement"],
                      "technique": ["Password Guessing", "SSH"]},
            "firedtimes": 3, "mail": False,
            "groups": ["syslog", "sshd", "authentication_failed"],
            "pci_dss": ["10.2.4", "10.2.5"], "gdpr": ["IV_35.7.d", "IV_32.2"],
        },
        "agent": {"id": "001", "name": "web-01", "ip": "10.0.1.25"},
        "manager": {"name": "wazuh-manager"},
        "id": "1797766212.123456",
        "full_log": "Dec 20 11:30:11 web-01 sshd[20431]: Failed password for root from "
                    "203.0.113.80 port 44321 ssh2",
        "predecoder": {"program_name": "sshd", "timestamp": "Dec 20 11:30:11",
                       "hostname": "web-01"},
        "decoder": {"parent": "sshd", "name": "sshd"},
        "data": {"srcip": "203.0.113.80", "srcport": "44321", "dstuser": "root"},
        "location": "/var/log/auth.log",
    },
    {
        "timestamp": "2026-12-20T11:31:40.008+0000",
        "rule": {
            "level": 3, "description": "Successful sudo to ROOT executed.", "id": "5402",
            "mitre": {"id": ["T1548.003"],
                      "tactic": ["Privilege Escalation", "Defense Evasion"],
                      "technique": ["Sudo and Sudo Caching"]},
            "firedtimes": 1, "mail": False, "groups": ["syslog", "sudo"],
            "pci_dss": ["10.2.5", "10.2.2"],
        },
        "agent": {"id": "002", "name": "db-01", "ip": "10.0.2.14"},
        "manager": {"name": "wazuh-manager"},
        "id": "1797766300.123999",
        "full_log": "Dec 20 11:31:39 db-01 sudo:    alice : TTY=pts/0 ; PWD=/home/alice ; "
                    "USER=root ; COMMAND=/usr/bin/cat /etc/shadow",
        "predecoder": {"program_name": "sudo", "timestamp": "Dec 20 11:31:39",
                       "hostname": "db-01"},
        "decoder": {"parent": "sudo", "name": "sudo", "ftscomment": "First time user "
                    "executed the sudo command"},
        "data": {"srcuser": "alice", "dstuser": "root", "tty": "pts/0",
                 "pwd": "/home/alice", "command": "/usr/bin/cat /etc/shadow"},
        "location": "/var/log/auth.log",
    },
    {
        "timestamp": "2026-12-20T11:33:02.771+0000",
        "rule": {
            "level": 7, "description": "Integrity checksum changed.", "id": "550",
            "mitre": {"id": ["T1565.001"], "tactic": ["Impact"],
                      "technique": ["Stored Data Manipulation"]},
            "firedtimes": 2, "mail": False, "groups": ["ossec", "syscheck",
                                                       "syscheck_entry_modified",
                                                       "syscheck_file"],
            "pci_dss": ["11.5"],
        },
        "agent": {"id": "001", "name": "web-01", "ip": "10.0.1.25"},
        "manager": {"name": "wazuh-manager"},
        "id": "1797766382.124512",
        "full_log": "File '/etc/ssh/sshd_config' modified\nMode: realtime\nChanged "
                    "attributes: size,mtime,md5,sha1,sha256\n",
        "syscheck": {
            "path": "/etc/ssh/sshd_config", "mode": "realtime", "event": "modified",
            "size_before": "3289", "size_after": "3312", "uname_after": "root",
            "changed_attributes": ["size", "mtime", "md5", "sha1", "sha256"],
        },
        "decoder": {"name": "syscheck_integrity_changed"},
        "location": "syscheck",
    },
)

SOURCE = register(SourceType(
    id="wazuh:alerts",
    title="Wazuh alerts",
    category="endpoint",
    connection=("s3", "push"),
    default_format="jsonl",
    timestamp_paths=("timestamp",),
    normalize=normalize,
    setup=SETUP,
    samples=SAMPLES,
))
