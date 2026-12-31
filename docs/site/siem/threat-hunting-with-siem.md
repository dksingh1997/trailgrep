---
title: "Threat hunting with a SIEM when you have no suspect account"
description: "Find an unusual pattern in 1Password item usage, test it against the account's normal activity and decide which evidence warrants an investigation."
order: 630
---

# Threat hunting with a SIEM when you have no suspect account

Which deserves a closer look, a person who used a password manager 80 times or someone who used it 34 times? If the first person filled the same three logins all month and the second copied or revealed 34 different items in six minutes, the smaller count is more interesting.

A threat hunt starts with a behavior you can look for across accounts. In this exercise the hypothesis is that someone collected credentials in bulk from a shared vault. A short burst of activity across many items would fit. So would an authorized migration. Ask the vault owner which rotations and migrations took place during the search interval.

## Find the account from the behavior

Select the last 14 days of [Trailgrep's demo](../getting-started/demo-data.md). Start with item usage and distinguish how many times a person acted from how many different items they touched.

```query
_type=1password:events action=(reveal secure-copy) item_uuid:* vault_uuid:*
| stats dc(item_uuid) as items, count() as actions by user.email, vault_uuid, client.app_name
| sort -items
| head 5
```

In the default demo, Olivia Brown used 1Password for Web to access 34 distinct items in one vault. That figure measures breadth. One item can generate several actions, and a two-week total can't tell you how close together they occurred.

This first pass deliberately leaves out routine fills. If the [1Password connection](../ingestion/sources/1password-events.md) collects only sign-ins, you can't run this hunt. Check for a known item action and allow time for the client to sync before interpreting an empty result.

## Test the timing and the comparison group

Remove the limit and look across Olivia's clients and vaults.

```query
_type=1password:events user.email=olivia.brown@example.com action=(reveal secure-copy)
| stats dc(item_uuid) as items, count() as uses, earliest() as first, latest() as last by client.app_name, vault_uuid
| sort -items
```

The web activity spans five minutes and 52 seconds. Compare that interval with the browser extension rows. Routine usage varies with the demo's start date.

Select six minutes starting at the first web event. The following breakdown gives 22 reveals and 12 secure copies.

```query
_type=1password:events user.email=olivia.brown@example.com action=(reveal secure-copy) client.app_name="1Password for Web"
| stats count() by action
```

For a useful [peer comparison](ueba-in-siem.md), choose people with similar duties and access to the same vault. Repeat the six-minute search during an approved rotation. A user who rarely opens the vault and a team that rotates credentials every Friday make poor comparison groups.

## Look for an independent sign-in

The sign-in records use a different user field. Move the start of the search back five minutes to include the period before the first item action.

```query
_type=1password:events target_user.email=olivia.brown@example.com client.app_name="1Password for Web"
| table _time, client.ip_address, category, type, client.app_name
```

A successful web sign-in from `203.0.113.201` precedes the burst by two minutes. Open the item events and compare their client addresses. Check the device, ask the vault owner for the work order and compare its list of items with the observed IDs. Keep the secret values out of the investigation.

## Decide what the hunt established

The evidence supports a burst of access. To establish whether a credential was used, follow the [item version to the receiving service](1password-agent-vault.md). If the owner disputes the work or the item list exceeds the approved scope, involve identity response and check the [other activity from that address](email-investigation.md).

If the vault owner confirms all 34 items were part of a rotation, save that case as a test for a future rule. Then rerun the first search without `client.app_name` in the grouping. A person switching between the web app and the browser extension can move well down the original ranking while touching just as many items.
