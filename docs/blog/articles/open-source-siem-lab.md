# An open-source SIEM lab should last past installation day

The easiest screenshot in a security lab is the first event. The revealing one is the same event after an upgrade, a collector interruption and a replay.

If your shortlist includes Wazuh, an Elastic or Graylog deployment, AlienVault OSSIM or Prelude, first record the exact version, license and maintenance status of each component you plan to use. A familiar project name on an older tutorial is a starting point for that inventory. Verify what you can actually install and support today.

## Day one establishes the baseline

Use a small, synthetic dataset. Retain the original file, expected unique identifiers, counts per source and a few high-value records. Record the time from arrival to first successful query. Save a search that groups events by source type and another that opens one specific record.

Create a restricted reader for the lab. Have that person repeat both searches and save the expected visibility separately from the administrator’s results.

## Day two tests the work your team will own

Pause a test collector while records continue to accumulate. Resume it, then wait for the documented backlog to clear. Compare missing and duplicated identifiers. Capture any rejected records and explain which component can replay each one.

Next restore a copy of the saved search and its configuration in a clean environment. Check the restricted reader again. Record how long it took, what you had to reconstruct manually and where you needed privileged access.

The most useful deliverable is a list of recurring responsibilities with owners. A ten-minute installation can still leave you with a difficult recovery procedure.

## Run the baseline in Trailgrep

Choose the last 14 days of [demo data](../../site/getting-started/demo-data.md).

```query
* | stats count() as events by _type
```

Save the result, then read the [replay guide](../../site/ingestion/replay.md) before experimenting with your own disposable source. Repeat the original fixed interval so advancing time cannot distort the comparison.
