# A practical test for next-generation SIEM claims

An investigation view draws a line from a developer’s account to a cloud workload. Both appeared behind the same public IP address. Is that enough to treat them as one incident?

A useful evaluation of a next-generation SIEM tests how the product handles a plausible but wrong explanation. Use the same blind exercise whether your shortlist includes CrowdStrike, Palo Alto Networks, Panther, SentinelOne or Sophos. Keep the evidence and the scoring independent of the vendor demo.

## Give the analyst three small timelines

In the first, one synthetic identity accesses several repositories and a later workload change shares a verified session identifier. In the second, two unrelated users share an office gateway. In the third, remove the identity feed but leave the other records intact.

Ask someone who did not prepare the fixtures to reconstruct each sequence. Have them record which events they used, what connects them, how confident they are and which source would resolve any remaining ambiguity.

## Score how the system handles uncertainty

Award credit for linking the first sequence with supporting records. Penalize joining the second on address alone. In the third, look for a visible data gap and a way to inspect the remaining evidence.

Repeat the exercise after limiting the analyst’s permissions. A summary, entity view or export must respect the same visibility boundary as the underlying search. Keep automated containment disabled during this trial so a mistaken relationship cannot affect a real account.

## Try one pivot in Trailgrep

In the [fictional workspace](../../site/getting-started/demo-data.md), search the last 14 days.

```query
_type=github:audit action=git.clone actor_ip=203.0.113.141 | stats dc(repository) as repositories by actor
```

Our small run counted 28 distinct repositories for one actor. Inspect the [entity history](../../site/triage/entities.md) and adjacent events. That number measures breadth of access. You still need independent evidence before linking the actor to a workload change.
