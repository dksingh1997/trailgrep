---
title: "Windows event 4625 explained with a lockout investigation"
description: "Read the target account, logon type, status and substatus in a failed Windows logon and trace a lockout back to the caller."
order: 850
---

# Windows event 4625 explained with a lockout investigation

Windows Security event `4625` records a failed logon on the computer where the attempt was made. If the status is `0xC0000234`, Windows reported a locked account. The event in front of you may be one of many retries after the lockout. Look earlier to find out why it happened.

## Read the target before the subject

Consider the failed logon in Trailgrep's [Windows Security samples](../ingestion/sources/windows-security.md). This search uses the nested Windows event format. For a flat export, look for `EventID` and `TargetUserName` at the top level. In Winlogbeat, check `winlog.event_id` and `winlog.event_data`.

```query
_type=windows:security Event.System.EventID=4625
| table Event.System.Computer, Event.EventData.SubjectUserName, Event.EventData.TargetUserName, Event.EventData.LogonType, Event.EventData.Status, Event.EventData.SubStatus, Event.EventData.IpAddress
```

The computer is `DC01.contoso.local` and the subject is `DC01$`. That machine account describes the security context reporting the attempt. The failed logon was for `CONTOSO\Auditor`. The logon type is `2`, meaning interactive, and `127.0.0.1` is the computer's own loopback address. Blocking that address would do nothing to address the lockout.

Read `Status` and `SubStatus` together. In this example `0xC0000234` supplies the reason and `0x0` adds no detail. A generic failure such as `0xC000006D` can instead carry a more useful substatus, such as `0xC000006A` for a bad password or `0xC0000064` for an unknown username. Trailgrep uses a nonzero `SubStatus` ahead of `Status` in `ecs.error.code`, so a normalized search can show the more specific reason first.

## Let the logon type narrow the search

| Type | Where to look next |
| --- | --- |
| `2` Interactive | Check the local sign-in time and caller process on the reporting computer. |
| `3` Network | Look up the source address and workstation, then check connections to services such as file shares. |
| `4` Batch | Compare the failure time with scheduled tasks and their configured identities. |
| `5` Service | Check service startup and recovery attempts, especially after a password rotation. |
| `10` RemoteInteractive | Compare Remote Desktop session records with gateway and client logs. |

A type `3` failure at a file server can originate from a scheduled task on another computer. The type describes the logon at the destination. To identify the program, follow the connection back to the client.

## Find the first bad credential

For a domain account, locate event `4740` on the domain controllers around the first reported lockout. Check the account SID and the caller computer name, when present. Work back from that time across the relevant hosts. Include Kerberos pre-authentication failures (`4771`) or NTLM credential validation events (`4776`) where the domain controllers collect them.

A job on `REPORTS02` runs every five minutes. Suppose a file server reports bad passwords from that host at 09:00, 09:05 and 09:10, then locked-account failures from 09:15 onward. Look for a task start at each of those times and compare the configured account with the target on the file server. If the failures began just after a password rotation, check when the task's saved credential last changed. Unlocking the account alone could leave it locked again after the next few runs.

Have the owner correct a stale credential and confirm a normal run completes without fresh failures. If the source tried many unrelated accounts, investigate a [possible password spray](password-spraying-detection.md). Check for successful `4624` logons too. One successful session deserves its own review even after the failures stop.
