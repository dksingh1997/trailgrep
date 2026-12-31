---
title: "Tracing PowerShell launches by desktop AI agents with Sysmon"
description: "Follow Sysmon process GUIDs from a desktop agent through a helper to PowerShell and check which network activity belongs to that process."
order: 350
---

# Tracing PowerShell launches by desktop AI agents with Sysmon

To check whether a desktop agent launched PowerShell, find PowerShell's Sysmon process creation event and follow its parent process GUID back to the program that started it. If the chain ends at a shared terminal or editor, you'll need the agent's tool history to identify who requested the command.

Consider a developer who asks an agent to summarize a build failure. A network alert flags PowerShell on the same laptop seconds later. The developer also has a terminal open running tests. Both processes use the same Windows account.

## Start with the process that made the connection

Sysmon's network connection logging is disabled by default. Check which configuration was active at the time. If you have a network connection event (ID 3), copy its computer name, UTC time and `ProcessGuid`. Find the process creation event (ID 1) with that GUID on the same computer. Expand the time range backward if the shell was already running when the agent started. Windows can reuse a numeric process ID after a process exits.

This Trailgrep search uses the flat NXLog fields in the [Windows Sysmon sample](../ingestion/sources/windows-sysmon.md). Replace the host with the affected computer. With Winlogbeat, check `winlog.computer_name` and look under `winlog.event_data` for the process fields.

```query
_type=windows:sysmon ecs.event.action=ProcessCreate Hostname=WIN-OUNNPISDHIG
| sort EventTime
| table EventTime, User, ParentImage, ParentProcessGuid, Image, ProcessGuid
```

The sample returns one launch. The child is `nxlog.exe` and its recorded parent is `sh.exe`. The PowerShell network and DNS samples come from a different computer, `ws-0142.example.com`. Those two records share a process GUID, but the samples contain no matching PowerShell launch. You can't attribute that connection to the shell in the table.

## Walk back through the helper

On the developer's laptop, look up PowerShell's `ParentProcessGuid` among the process creation events. If it identifies a terminal helper, follow that helper's own parent. An editor that appears at the top of both chains may host terminals for the developer and the agent.

Check the [agent's tool log](ai-agent-audit-logs.md) for a terminal session ID, launch time and child process ID. Compare those with the terminal's session records and the Sysmon chain. Inspect command lines only in a restricted view since they can contain credentials. A launch record alone can't tell you what PowerShell returned or whether any file left the device. Check [network evidence](network-siem-investigation.md) separately.

## Make a known launch easy to recognize

In a disposable workspace, have the agent print a unique test label in a fresh shell. Run a differently labeled command by hand in the editor. Then repeat both commands in shells that are already open. Compare the process trees and tool records. A long-running shell can execute a second command without producing another process creation event for PowerShell.

If the trees are identical and the tool log can't distinguish the sessions, give the agent a dedicated terminal helper that records the run ID and each launch. Repeat the test before treating a parent image name as evidence of agent activity.
