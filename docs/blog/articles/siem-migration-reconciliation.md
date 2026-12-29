# How to reconcile two SIEMs before switching off the old one

The old system says 1,002 events. The replacement says 1,002. The change window ends in twenty minutes. Is that enough evidence to switch?

Start with the investigation you most need to preserve. A team moving from QRadar, LogRhythm, FortiSIEM, Exabeam, ManageEngine Log360 or SolarWinds Security Event Manager will have different dependencies. The same reconciliation method can expose what the migration missed.

## Trace a detection back to its inputs

Pick a rule with an owner. List its data sources, parser fields, lookups, exceptions, schedule and destination. Have the owner mark which of those are essential to the decision. A field used only in the alert description can still matter if it is the only way to find the account.

## Account for each difference

Export stable source identifiers from a closed interval on both sides. Where an ID is only unique within an account, include that account in the key. Compare the number of copies of every key.

| Observation | First check |
| --- | --- |
| ID occurs only in the original | Delivery lag, exclusions and rejection reasons |
| ID occurs only in the replacement | Wider input scope or a different time boundary |
| Same ID appears twice | Retries, replay boundaries and duplicated exports |
| ID matches but the rule differs | Field type, missing value, lookup version and time window |

Repeat the comparison with a reader account. A migration can preserve every event and still accidentally expose an extra index.

## Make the cutover reversible

Agree on the last safe point for switching back, preserve the old configuration and select a single sender for live alerts. Record who accepted each remaining difference and why.

## Start with one workload in Trailgrep

In a seeded workspace, check the leaders over 14 days.

```query
_type=github:audit | stats count() as actions by actor | sort -actions | head 5
```

Then remove the limit and inspect individual records. Use the [SIEM augmentation guide](../../site/use-cases/siem-augmentation.md) to plan a parallel evaluation while the old workflow remains available.
