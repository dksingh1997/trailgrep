---
title: "Detection as code from a failing test to a safe rollout"
description: "Review a detection change for payroll approvals, test what it should miss and check the deployment for silent gaps or unintended rule deletions."
order: 690
---

# Detection as code from a failing test to a safe rollout

A payroll application starts recording rejected attempts to approve a payment. By lunchtime, the SOC is investigating employees for approving their own expenses even though the application stopped them. The rule has always compared two user IDs. Until today the audit feed contained only completed approvals.

Detection as code gives a team a way to review and release changes to detection logic. Keep the rule, its tests and the reason for changing it in version control. For this incident, the most important addition to the repository is a copy of the event that fooled the old rule.

## Make the old rule fail first

Use sanitized records from the payroll feed. This example uses a [custom JSON source](../ingestion/custom-sources.md) with `app=payroll`. Preserve each field's name, type and location, including the difference between a missing field and an empty value. The example below assumes the application identifies the employee who submitted the expense and the person who made the decision with IDs from the same directory.

Run the rejected example against the old rule first. The test should expect zero alerts and get one. That failure captures the bug. If the team also wants to investigate rejected attempts, give them a separate rule and a different alert title.

The revised rule below requires a completed approval. Its third test protects against a second mistake, treating a supervisor's approval as a self-approval.

```yaml
id: example.payroll.self-approval
name: Employee approved their own expense
status: staging
severity: high
window: 5m
every: 1m
group_by: [expense_id]
query: |
  _type=custom:json app=payroll action=approval result=approved
  employee_id:* approver_id:* expense_id:*
  | where employee_id == approver_id
tests:
  - name: employee approved own expense
    now: "2026-12-01T09:05:00Z"
    events:
      - {_time: "2026-12-01T09:01:00Z", _type: "custom:json", app: payroll, action: approval, result: approved, employee_id: A7, approver_id: A7, expense_id: E1}
    expect: {alerts: 1, groups: [E1]}
  - name: self-approval rejected
    now: "2026-12-01T09:05:00Z"
    events:
      - {_time: "2026-12-01T09:02:00Z", _type: "custom:json", app: payroll, action: approval, result: rejected, employee_id: A7, approver_id: A7, expense_id: E2}
    expect: {alerts: 0}
  - name: supervisor approved expense
    now: "2026-12-01T09:05:00Z"
    events:
      - {_time: "2026-12-01T09:03:00Z", _type: "custom:json", app: payroll, action: approval, result: approved, employee_id: A7, approver_id: B2, expense_id: E3}
    expect: {alerts: 0}
```

Save the example under `rules/` in a test project with Trailgrep installed. Run the same check locally and in continuous integration.

```bash
python3 -m trailgrep.detect.check rules/ --strict --quiet
```

Try removing `result=approved`. The rejected test should fail. Restore it, then remove the ID comparison. The supervisor test should fail. Those two checks tell a reviewer what each line protects.

## Review the change in alert volume

Ask the payroll team when the application began including `result`. If older workers still omit it, the new condition could silence approved self-payments from those workers. Count missing outcomes by application version and [check collection](siem-logging.md) before rollout.

Backtest both versions across a payroll cycle. For each expense ID that disappears from the results, check whether the application rejected it, omitted the outcome or used a different value for approval. Only the rejected attempts should disappear without further review.

## Inspect the deployment as a whole

Use a separate staging rule ID if an existing production rule must stay active during the trial. Check that no active correlation consumes the trial detections. In Trailgrep, [staging](../detections/staging-and-promotion.md) still records them.

Run a [sync preview](../detections/detection-as-code.md) on the exact archive you plan to deploy. By default, a sync can delete previously synced rules absent from that archive. A proposal to edit one payroll rule should have a good explanation for any deletion. Check the status of each changed rule too.

After promotion, verify that a controlled self-approval reaches the intended queue and that a rejected attempt stays out. Keep the last reviewed archive ready for rollback. If the failure came from an exception added through the console, restoring the archive won't undo it. Review the live exceptions separately.
