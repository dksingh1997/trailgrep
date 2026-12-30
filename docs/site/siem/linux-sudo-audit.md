---
title: "How to audit sudo commands on Linux with auditd"
description: "Connect a sudo decision to a login identity, an executed program and the resulting system change using Linux audit records."
order: 860
---

# How to audit sudo commands on Linux with auditd

A Linux service restarted at 11:20. The sudo log shows that Priya opened a root shell at 11:03 and Marco requested a service restart at 11:19. Which session caused the interruption?

Start with the service manager's record of the restart. If it identifies a client process, follow that process back to a login session. Don't assign the restart to Marco just because his command was the closest in time. Sudo can authorize a command that the service manager later rejects.

## What the sudo log can establish

Check the host, invoking user, terminal, working directory, target user and `COMMAND` in the sudo event. Look for a rejection or authentication error before treating the entry as an accepted request. Depending on how the host is configured, these events may be in the system journal, a distribution's authentication log or a central sudo log.

Priya's entry may tell you only that sudo allowed her to open a shell. Commands she typed inside that shell may appear in process execution records, sudo subcommand logs or an authorized session recording. If sudo logged an exit status, check which process it belongs to. The exit status of a shell tells you little about a command run halfway through the session.

## Connect a privileged process to the login

Suppose Marco's login UID is `1000` and the host assigned audit session `12`. Limit the search to that host's [Linux audit logs](../ingestion/sources/linux-auditd.md) and the restart interval. Use the UID mapping that was in effect that day.

```query
_type=linux:auditd type=SYSCALL auid=1000 ses=12
| sort _time
| table _time, serial, pid, ppid, auid, uid, euid, exe, success, exit
```

The audit login ID (`auid`) normally stays with descendants of the login even as privileges change. The effective UID (`euid`) tells you which user identity the process used for the recorded operation. An unset login ID, often `4294967295`, can't identify a person.

For `auid=1000` and `euid=0`, follow the parent process and sudo records to see how a process from Marco's session came to act as root.

The connector's sample for session 12 shows a different situation. Serial `8850` records a failed `openat` by `/usr/bin/cat` with `euid=1000`. It gives you no evidence of root access or a service restart.

## Reassemble one operation

Linux Audit can split a single operation across several records. A filter on the login UID alone can hide the records containing the arguments or path. Try this second search on the sample data.

```query
_type=linux:auditd serial=5207
| table timestamp, serial, type, exe, cwd, name, success, exit
```

At the same timestamp, `SYSCALL` identifies `/usr/bin/less`, `CWD` supplies `/root` and `PATH` names `/var/log/audit/audit.log`. These three records describe one file operation. The successful open returned file descriptor `4`. That number is unrelated to the program's eventual exit status. Keep the host, timestamp and serial together when matching records across a fleet.

For the restart, look for an execution event and its `EXECVE` arguments, if collected. Handle arguments as sensitive data. Compare the service name, session, process ancestry and result with the service manager's job history and the [approved change](privileged-access-audit.md). If both sessions could have issued the request and the manager recorded no caller, keep the operator unidentified.
