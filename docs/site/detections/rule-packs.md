---
title: Rule packs
description: Install the detection rules that ship with Trailgrep, upgrade them without losing your edits, and see which ATT&CK techniques they cover.
order: 20
---

# Rule packs

A rule pack is a set of detection rules that ships with Trailgrep for one kind of log
source, such as AWS, Google Cloud or Azure. Install a pack when you connect a source and
want detections on it without writing each rule yourself. Installing copies the rules
into your rule store. From then on they are ordinary detection rules: you can edit,
pause, promote or delete them, and a later upgrade leaves your edits alone.

## Install a pack

List the packs to see what ships and what is installed:

```bash
curl -s -H "Authorization: Bearer $TRAILGREP_API_KEY" \
  "$TRAILGREP_API_URL/v1/rule-packs"
```

Install the Google Cloud pack:

```bash
curl -s -X POST -H "Authorization: Bearer $TRAILGREP_API_KEY" \
  -H "Content-Type: application/json" \
  -d '{"status": "staging"}' \
  "$TRAILGREP_API_URL/v1/rule-packs/gcp/install"
```

The answer says what happened to each rule. `created` holds 41 rule ids on a first
install; two are shown here.

```json
{
  "id": "gcp",
  "name": "Google Cloud",
  "version": "1",
  "previous_version": null,
  "forced": false,
  "created": [
    "gcp.bigquery.table-exported-to-storage",
    "gcp.billing.project-billing-changed"
  ],
  "updated": [],
  "unchanged": [],
  "changed": [],
  "removed": [],
  "kept_modified": [],
  "needs_promote": [],
  "demoted": [],
  "errors": [],
  "status": "installed",
  "rule_count": 41
}
```

The rules arrive in `staging`. A staging rule runs and records detections but delivers to
no sink, so you can watch what a pack would alert on before anyone is paged. Promote the
rules you want once you have looked at their matches.

> **Note** The requests on this page were run through the project's in-process test
> harness, which calls the same route handlers without a network connection. They were
> not sent to a running server with `curl`.

## What a pack rule contains

Each rule is one YAML file in the format of any other detection rule. On top of the
query, every rule in the AWS, Google Cloud and Azure packs has:

- a description that says why the activity matters;
- a severity, a window, a `group_by` and a `dedup` period;
- ATT&CK tactic and technique tags;
- an alert title and fields built from the matching event (see
  [Alert formatting](alert-formatting.md));
- a list of known false positives;
- three investigation questions, each with the query that answers it;
- links to the cloud provider's documentation;
- tests: at least one set of events that must fire the rule and one that must not.

This is the query of `aws.iam.root-access-key-created`, a rule from the AWS pack:

```query
_type=aws:cloudtrail eventSource=iam.amazonaws.com eventName=CreateAccessKey userIdentity.type=Root
  not errorCode:*
```

Rule ids have the form `<pack>.<service>.<name>`, and the file of a rule is
`rules/<pack>/<service>/<name>.yaml`.

## The cloud packs

| Pack id | Source types the rules read | Rules |
| --- | --- | --- |
| `aws` | `aws:cloudtrail`, `aws:guardduty`, `aws:securityhub`, `aws:config`, `aws:s3access`, `aws:vpcflow` | 221 |
| `gcp` | `gcp:audit` | 41 |
| `azure` | `azure:activity` | 39 |

A rule only matches when its source type is being ingested. Installing a pack for a
source you have not connected does no harm; its rules stay quiet.

Rules per service folder:

- **`aws`**: `iam` 32, `ec2` 28, `s3` 20, `guardduty` 14, `signin` 9, `cloudtrail` 8,
  `bedrock` 7, `lambda` 7, `rds` 7, `ssm` 7, `sts` 7, `organizations` 6, `config` 5,
  `secretsmanager` 5, `vpc` 5, `eks` 4, `kms` 4, `securityhub` 4, and one to three each
  for 25 more services.
- **`gcp`**: `iam` 10, `compute` 8, `gke` 4, `logging` 4, `sql` 3, `storage` 3, and one
  each for `bigquery`, `billing`, `kms`, `orgpolicy`, `resourcemanager`,
  `secretmanager`, `securitycenter`, `serviceusage` and `vertexai`.
- **`azure`**: `compute` 7, `authorization` 6, `monitor` 3, `network` 3, `storage` 3,
  `cognitiveservices` 2, `keyvault` 2, `security` 2, `sql` 2, and one each for
  `activity`, `aks`, `automation`, `cosmosdb`, `managedidentity`, `recoveryservices`,
  `resources`, `sentinel` and `web`.

Every other folder under `rules/` that has a `pack.yaml` is a pack too and appears in
the same list. This page describes the three cloud packs in detail.

## All packs

999 rules ship in 24 packs. A test fails when this table and the rule files disagree.

| Pack id | Name | Rules |
| --- | --- | --- |
| `atlassian` | Atlassian | 14 |
| `auth0` | Auth0 | 18 |
| `aws` | Amazon Web Services | 221 |
| `azure` | Microsoft Azure | 39 |
| `cloud-security-tools` | Cloud security tools | 13 |
| `correlation` | Correlation | 28 |
| `cross-source` | Cross-source | 20 |
| `duo` | Cisco Duo | 18 |
| `email` | Email | 9 |
| `endpoint` | Endpoint | 97 |
| `entra` | Microsoft Entra ID | 55 |
| `gcp` | Google Cloud | 41 |
| `github` | GitHub | 50 |
| `gitlab` | GitLab | 24 |
| `google-workspace` | Google Workspace | 50 |
| `kubernetes` | Kubernetes | 59 |
| `m365` | Microsoft 365 | 33 |
| `network` | Network | 66 |
| `okta` | Okta | 66 |
| `onepassword` | 1Password | 19 |
| `saas` | Other SaaS | 16 |
| `slack` | Slack | 22 |
| `snowflake` | Snowflake | 16 |
| `teleport` | Teleport | 5 |

The `network` pack has the rules for web traffic. They are written on the normalized
`ecs.*` fields, so the same rule reads load balancer, CDN and web server access logs
(`aws:alb`, `aws:cloudfront`, `cloudflare:http`, `nginx:access`, `apache:access`,
`fastly:http`) and HTTP seen on the wire by Zeek and Suricata (`zeek:http`,
`suricata:eve`). The `teleport` pack is small on purpose: five rules for the events
that matter most on an access plane.

No two shipped rules should alert on the same events for the same reason. A test runs
every rule on the example events of every other rule and fails when two rules fire on
each other's examples, unless the pair is listed with what each rule is for. Two such
rules that sit in different packs and read the same source types are one detection
shipped twice; the test fails on that whatever the list says.

Each detection is in the pack that is about its source. Mailbox rules, forwarding,
delegation, transport rules and mail protection policies of Exchange Online are in the
`m365` pack and not in `email`; changes to the Tailscale access policy and new Tailscale
keys are in `network` and not in `saas`. Earlier builds shipped copies of these in
`email` (six rules, ids starting `email.m365.`) and `saas` (`saas.tailscale-policy-file-changed`,
`saas.tailscale-api-key-created`). If you installed those packs before, the pack entry
says that an update is waiting, and the next install takes these eight rules out: the
ones nobody edited are deleted and listed under `removed`, the ones you edited are kept,
paused and listed under `kept_modified`. See [Upgrade a pack](#upgrade-a-pack).

## Lookup tables a pack needs

Some rules compare events with a list: domains seen before, addresses of botnet
controllers. A pack's `pack.yaml` names every lookup table its rules read under
`lookup_tables`, and says who provides it:

| `provided_by` | Meaning |
| --- | --- |
| `pack` | Installing the pack creates the table, empty, with its columns and a description of how to fill it |
| `threat_feed` | A [threat intelligence feed](../transform/threat-intelligence.md) fills it once the feed is turned on |
| `builtin` | It ships with Trailgrep |

| Pack | Table | Provided by | Read by |
| --- | --- | --- | --- |
| `network` | `known_domains` | `pack` | `network.dns.newly-seen-domain` |
| `cross-source` | `feodo_tracker` | `threat_feed` | `cross.threat-intel.connection-to-botnet-controller` |
| `cross-source` | `tor_exit_nodes` | `threat_feed` | `cross.threat-intel.sign-in-from-tor-exit-node` |

The answer of an install has `lookup_tables` with the tables it `created`, the ones
that were `existing` (they and their rows are left alone), the ones that are not there
yet and that the rules are `waiting` for, and `errors`. Creating a table needs
`lookups:write`; without it the install goes through and a `note` says so.
`GET /v1/rule-packs/{id}` lists the tables with their `state`: `missing`, `empty` or
`ok`.

A rule whose table is missing or empty is not evaluated and does not fail. It says so
in [rule health](rule-health.md) and starts by itself
once the table has rows. A test walks every shipped rule and fails when a rule reads a
table that its pack does not declare.

## Coverage

The tables below are generated from the `tags` of the rules by
`trailgrep.rulepacks.packs.coverage_table`, and a test fails when this page and the rules
disagree. The first table counts rules and distinct techniques per pack. The second
counts rules per ATT&CK tactic. The third counts rules per technique. A rule with two
tactics or two techniques is counted under each, so a column adds up to more than the
number of rules in the pack.

| Pack | Rules | Techniques |
| --- | --- | --- |
| Amazon Web Services | 221 | 79 |
| Google Cloud | 41 | 34 |
| Microsoft Azure | 39 | 32 |

| Tactic | Amazon Web Services | Google Cloud | Microsoft Azure |
| --- | --- | --- | --- |
| Reconnaissance | 1 | 0 | 0 |
| Resource development | 2 | 0 | 0 |
| Initial access | 30 | 4 | 2 |
| Execution | 8 | 2 | 4 |
| Persistence | 55 | 10 | 7 |
| Privilege escalation | 42 | 9 | 5 |
| Defense evasion | 64 | 12 | 15 |
| Credential access | 21 | 1 | 8 |
| Discovery | 17 | 2 | 1 |
| Lateral movement | 17 | 2 | 1 |
| Collection | 11 | 2 | 1 |
| Command and control | 3 | 0 | 0 |
| Exfiltration | 28 | 5 | 2 |
| Impact | 37 | 9 | 11 |

| Technique | Amazon Web Services | Google Cloud | Microsoft Azure |
| --- | --- | --- | --- |
| `T1021` | 1 | 0 | 0 |
| `T1021.004` | 2 | 0 | 0 |
| `T1021.007` | 3 | 0 | 0 |
| `T1037` | 2 | 2 | 0 |
| `T1040` | 1 | 0 | 0 |
| `T1046` | 2 | 0 | 0 |
| `T1048` | 1 | 0 | 0 |
| `T1059` | 2 | 0 | 1 |
| `T1069.003` | 2 | 0 | 0 |
| `T1070` | 3 | 1 | 1 |
| `T1078.004` | 30 | 0 | 1 |
| `T1087.004` | 6 | 0 | 0 |
| `T1090.003` | 1 | 0 | 0 |
| `T1098` | 20 | 1 | 2 |
| `T1098.001` | 8 | 3 | 1 |
| `T1098.003` | 16 | 5 | 4 |
| `T1098.004` | 4 | 2 | 1 |
| `T1098.006` | 1 | 1 | 0 |
| `T1110` | 1 | 0 | 0 |
| `T1110.001` | 1 | 0 | 0 |
| `T1110.003` | 1 | 0 | 0 |
| `T1133` | 9 | 1 | 1 |
| `T1136.003` | 2 | 1 | 0 |
| `T1190` | 6 | 2 | 1 |
| `T1199` | 5 | 0 | 0 |
| `T1204.003` | 1 | 0 | 0 |
| `T1213` | 1 | 0 | 0 |
| `T1484` | 2 | 1 | 1 |
| `T1484.002` | 2 | 0 | 0 |
| `T1485` | 15 | 5 | 5 |
| `T1486` | 3 | 0 | 0 |
| `T1489` | 1 | 2 | 0 |
| `T1490` | 8 | 3 | 3 |
| `T1496` | 0 | 1 | 0 |
| `T1496.001` | 8 | 2 | 2 |
| `T1496.004` | 7 | 1 | 2 |
| `T1525` | 3 | 0 | 0 |
| `T1526` | 4 | 2 | 1 |
| `T1528` | 0 | 0 | 2 |
| `T1530` | 12 | 3 | 1 |
| `T1531` | 1 | 0 | 1 |
| `T1535` | 3 | 1 | 0 |
| `T1537` | 19 | 3 | 1 |
| `T1538` | 1 | 0 | 0 |
| `T1546` | 3 | 0 | 1 |
| `T1548.005` | 11 | 3 | 0 |
| `T1550.001` | 7 | 1 | 0 |
| `T1552` | 2 | 0 | 5 |
| `T1552.001` | 4 | 0 | 1 |
| `T1552.004` | 1 | 0 | 0 |
| `T1552.005` | 4 | 0 | 0 |
| `T1555` | 2 | 0 | 0 |
| `T1555.006` | 4 | 1 | 1 |
| `T1556` | 1 | 0 | 0 |
| `T1556.006` | 1 | 0 | 0 |
| `T1556.007` | 1 | 1 | 0 |
| `T1562` | 1 | 0 | 0 |
| `T1562.001` | 20 | 3 | 8 |
| `T1562.007` | 10 | 3 | 4 |
| `T1562.008` | 18 | 7 | 4 |
| `T1565` | 1 | 0 | 0 |
| `T1567` | 1 | 0 | 1 |
| `T1567.002` | 0 | 1 | 0 |
| `T1571` | 1 | 0 | 0 |
| `T1572` | 1 | 0 | 0 |
| `T1578.001` | 2 | 0 | 0 |
| `T1578.002` | 3 | 1 | 2 |
| `T1578.003` | 1 | 0 | 0 |
| `T1578.005` | 5 | 0 | 0 |
| `T1580` | 4 | 1 | 1 |
| `T1584.001` | 1 | 0 | 0 |
| `T1585.002` | 1 | 0 | 0 |
| `T1595` | 1 | 0 | 0 |
| `T1606.002` | 1 | 0 | 0 |
| `T1609` | 1 | 1 | 1 |
| `T1610` | 1 | 1 | 0 |
| `T1611` | 2 | 1 | 0 |
| `T1619` | 3 | 0 | 0 |
| `T1648` | 5 | 0 | 1 |
| `T1649` | 1 | 0 | 0 |
| `T1651` | 3 | 0 | 2 |
| `T1666` | 4 | 0 | 0 |

## Check what is installed

`GET /v1/rule-packs` returns every pack under `items`. Each entry has the fields of the
pack plus its state in your rule store:

| Field | Meaning |
| --- | --- |
| `status` | `available` (not installed), `installed`, or `update_available` |
| `update_available` | `true` when an install would change something. Always `false` for a pack that is not installed |
| `update` | What the next install would do, in numbers: `new` (rules it creates), `changed` (rules it replaces with the shipped version) and `removed` (rules it takes out because the pack dropped them) |
| `version` | The version that ships with this copy of Trailgrep |
| `installed_version` | The version you installed, or `null` |
| `installed_at` | When the pack was last installed |
| `added` | Shipped rules that are not in your rule store: new in the pack, or deleted by you. The next install creates them. `update.new` is their number |
| `outdated` | Rules the pack has changed since you installed it. The next install updates them. `update.changed` is their number |
| `changed` | Rules you edited. An install keeps your version |
| `removed` | Rules you installed that the pack no longer ships and that are still in your rule store. The next install takes them out. `update.removed` is their number |
| `kept_modified` | Rules the pack no longer ships that an earlier install kept, paused, because you had edited them |

`update_available` does not depend on the version number. Trailgrep keeps a digest of every
rule as it was installed and compares it with the rule that ships, rule by rule, so a
pack that gained, changed or dropped rules under the same version still says so. Here
the `saas` pack dropped two rules and kept version 1:

```json
{
  "id": "saas",
  "version": "1",
  "installed_version": "1",
  "status": "update_available",
  "update_available": true,
  "update": {"new": 0, "changed": 0, "removed": 2},
  "added": [],
  "outdated": [],
  "changed": [],
  "removed": [
    "saas.tailscale-api-key-created",
    "saas.tailscale-policy-file-changed"
  ],
  "kept_modified": []
}
```

The other fields of the entry are left out here. A new version number with the same
rules also counts as an update; its three numbers are zero.

`GET /v1/rule-packs/{id}` returns the same entry for one pack with a `rules` list. Each
rule has its `id`, `name`, `severity`, `description`, `tactics`, `techniques`,
`source_types`, its `status` in your rule store, and a `state`: `not_installed`,
`installed`, `outdated` or `changed`.

## Upgrade a pack

Install the pack again. The same request installs and upgrades.

- Rules you did not touch are replaced by the shipped version and listed under
  `updated`. They keep their status, so an active rule stays active.
- Rules that are new in the pack are created with the `status` you send, and listed
  under `created`.
- Rules you edited are left as they are and listed under `changed`.
- Rules the pack no longer ships, and that nobody edited, are deleted and listed under
  `removed`. Their alerts stay.
- Rules the pack no longer ships, and that you edited, are kept, paused and listed under
  `kept_modified`. A kept rule is yours from then on: later installs and a status set on
  the whole pack leave it alone, and you can resume, change or delete it.
- Rules that are already identical to the shipped version are listed under `unchanged`.

The upgrade of the `saas` pack above, after the severity of one of the two dropped
rules was changed by hand:

```json
{
  "id": "saas",
  "name": "Other SaaS",
  "version": "1",
  "previous_version": "1",
  "forced": false,
  "created": [],
  "updated": [],
  "unchanged": [
    "saas.openai-access-controls-removed",
    "saas.openai-api-key-created-or-rescoped"
  ],
  "changed": [],
  "removed": [
    "saas.tailscale-api-key-created"
  ],
  "kept_modified": [
    "saas.tailscale-policy-file-changed"
  ],
  "needs_promote": [],
  "demoted": [],
  "errors": [],
  "status": "installed",
  "rule_count": 16
}
```

`unchanged` holds 16 rule ids; two are shown. The two dropped rules were put into the
rule store by hand for this example, as an earlier build had installed them.

An upgrade takes out only rules that are still the pack's. A dropped rule whose `pack`
key you removed or changed, or that a [rule sync](detection-as-code.md) manages, is not
touched and not listed.

A rule counts as edited when its query, schedule, severity, tags, alert block, tests or
any other content differs from both the version you installed and the version that
ships. Changing only the status of a rule is not an edit. Writing a duration another way,
such as `60m` for `1h`, is not an edit either. For a rule the pack dropped, an
[exception or a severity or dedup override](tuning-and-exceptions.md) on the rule also
counts as an edit, so a rule you tuned is kept.

To replace your edits with the shipped rules, send `force`:

```json
{"force": true}
```

> **Warning** `force` overwrites every edited rule in the pack. There is no per-rule
> choice in this request. Copy the rules you want to keep before you send it.

A rule that already exists under a pack rule's id, and that the pack did not install,
is treated as edited: it is kept and listed under `changed`.

An upgrade reads the rules of the pack once and then goes through them, which takes a
moment for a few hundred rules. A rule that someone edits, promotes, pauses or deletes
in that moment is looked at again before the upgrade writes it:

- An edit that was saved while the upgrade ran is an edit. Without `force` the rule is
  kept and listed under `changed`, or under `kept_modified` when the pack dropped it.
- The status that a rule keeps is the one it has when the upgrade writes it. A rule that
  was paused while the upgrade ran stays paused.
- A rule that was promoted while a caller without `rules:promote` upgrades the pack is
  treated like any active rule: it goes back to `staging` and is listed under `demoted`
  when the upgrade rewrites it, and it is left alone and listed under `needs_promote`
  when the pack dropped it.
- An exception or an override that was added to a rule the pack dropped counts when it
  was answered before the upgrade takes the rule out: the rule is kept, paused and
  listed under `kept_modified`. The upgrade looks at the rule, its exceptions and its
  override in the same step in which it deletes or pauses it. A request that arrives
  in that step waits for it and then finds the rule gone (404) or paused.

A rule that an upgrade could not write, because the store refused it at that moment,
is named under `errors`. It stays a rule of the pack that is behind: the pack keeps
`update_available`, lists the rule under `outdated` and not under `changed`, and the
next install writes it.

Two installs of the same pack at the same moment are both answered. Each rule is written
by one of them, and the install that finishes second goes through the pack once more and
records what is stored then. So a rule that the other install replaced is not taken for
a rule that was edited here, and the answer of the second install still lists what it
created, updated and removed itself.

`POST /v1/rule-packs/{id}/status` works the same way. When a caller without
`rules:promote` pauses a pack and one of its rules is promoted at that moment, that rule
stays active and is named under `errors`.

## Request and permissions

The body of `POST /v1/rule-packs/{id}/install` is optional and has three fields.

| Field | Default | Meaning |
| --- | --- | --- |
| `status` | `staging` | Status of the rules that are created: `staging`, `active` or `paused` |
| `force` | `false` | Overwrite rules that were edited |
| `activate` | `false` | With `"status": "active"`: also make the rules that are already installed active. An install alone keeps the status of rules that exist, so this is the one call that turns a whole pack on. The answer lists them under `activated` |

Any other field, another status, or a `force` that is not `true` or `false` is answered
with `400`. An unknown pack id is answered with `404`.

| Request | Permission |
| --- | --- |
| `GET /v1/rule-packs`, `GET /v1/rule-packs/{id}` | `rules:read` |
| `POST /v1/rule-packs/{id}/install` | `rules:write` |
| The same with `"status": "active"` | `rules:write` and `rules:promote` |
| `POST /v1/rule-packs/{id}/status` with `{"status": ...}` | `rules:write`, and `rules:promote` for `active`, for `paused` when the pack has an active rule, and for `staging` when the pack has an active or a paused rule |

Without `rules:promote` a request for `paused` or `staging` on such a pack is refused
with 403 and no rule is changed, as the same request is for one rule: the caller could
otherwise take a whole pack out of service, and delete its rules once they are in
staging.

A caller without `rules:promote` can still upgrade a pack. Active rules that the upgrade
rewrites go back to `staging` and are listed under `demoted`, which is what happens when
that caller edits an active rule by hand. Deleting a rule that is not in staging and
pausing an active rule need `rules:promote` in an upgrade as they do one rule at a time:
a dropped rule that such a caller may not delete or pause is left as it is and listed
under `needs_promote`, and the pack keeps saying that an update is waiting until someone
with `rules:promote` installs it.

## Install from Python

The same functions are available without the API. This example uses a throwaway
in-memory store:

```python
from trailgrep.rulepacks import packs
from trailgrep.store import Store

store = Store(":memory:", secret_key="an-example-secret-key-0123456789")
result = packs.install_pack(store, "azure")
print(len(result["created"]), "rules created at version", result["version"])

store.patch("rules", "azure.keyvault.vault-deleted-or-purged", {"severity": "critical"})
result = packs.install_pack(store, "azure")
print("kept:", result["changed"])

for entry in packs.pack_status(store):
    if entry["id"] in ("aws", "azure", "gcp"):
        print(entry["id"], entry["status"], entry["installed_version"], entry["changed"])

result = packs.install_pack(store, "azure", force=True)
print("overwritten:", result["updated"])
```

It prints:

```text
39 rules created at version 1
kept: ['azure.keyvault.vault-deleted-or-purged']
aws available None []
azure installed 1 ['azure.keyvault.vault-deleted-or-purged']
gcp available None []
overwritten: ['azure.keyvault.vault-deleted-or-purged']
```

`packs.list_packs()` returns the packs on disk, `packs.load_pack("aws")` returns one
pack with its rules, and `packs.coverage_table()` returns the tables in the Coverage
section as Markdown.

## Where packs live

Packs are read from the `rules` folder of the source checkout. Set `TRAILGREP_RULES_DIR` to
read them from another folder. Each pack is a folder with a `pack.yaml` and one subfolder per
service:

```text
rules/gcp/pack.yaml
rules/gcp/iam/service-account-key-created.yaml
rules/gcp/storage/bucket-made-public.yaml
```

The `pack.yaml` of the Google Cloud pack, with the description shortened:

```yaml
id: gcp
name: Google Cloud
description: Detections over Google Cloud audit logs.
version: 1
source_types:
  - "gcp:audit"
maintainer: Trailgrep
```

The rule count is not stored in the file. It is counted from the rule files each time
the pack is read. Files whose name starts with `_` are skipped.

Check a pack before you install it or after you change a rule. The
[rule checker](testing-rules.md) loads every rule and runs its tests in the detection
engine:

```bash
PYTHONPATH=src python3 -m trailgrep.detect.check rules/aws rules/gcp rules/azure --quiet
```

```text
301 rule(s), 696 test(s): 696 passed, 0 failed, 0 error(s)
```

`PYTHONPATH=src` is needed when you run the checker from a source checkout.

A second checker, `python3 -m trailgrep.rulepacks.check`, needs no detection engine and
also checks pack conventions such as the ATT&CK tags. It checks the keys and the query of
a [first-seen rule](first-seen-rules.md) but does not run its tests: it reports each of
them as skipped, with "first-seen tests run in the detection engine". The command above
runs them.

## Limits

- **Some rules need logs that are off by default.** Five rules in the `aws` pack read S3
  object-level data events from CloudTrail: `aws.s3.bulk-download`,
  `aws.s3.objects-deleted-in-bulk`, `aws.s3.ransom-note-uploaded`,
  `aws.s3.sse-c-encryption-burst` and `aws.s3.object-lock-retention-bypassed`. Three
  rules in the `gcp` pack read Data Access audit logs:
  `gcp.storage.bulk-download-with-copy-tool`, `gcp.secretmanager.secrets-accessed-in-bulk`
  and `gcp.vertexai.model-calls-across-regions-or-denied`. Without those logs the rules
  never match.
- **Azure rules that inspect what was written depend on the request body.** Rules such
  as the privileged role assignment and the open network security rule read
  `properties.requestbody` of the activity record. Azure leaves it out of some records,
  and the rule cannot match those.
- **Thresholds are starting points.** Burst rules use fixed counts, such as 30 object
  reads by one identity. Tune them to your environment by editing the rule; the edit
  survives upgrades.
- **No lookup tables or threat intelligence.** The three cloud packs use only the
  events themselves, so they do not know your accounts, your corporate address ranges or
  known bad addresses. Rules about external accounts compare the caller's account with
  the resource's account where the event carries both.
- **Tested against synthetic events.** Every rule's tests use events built to the
  documented shape of each log. The rules have not been run against a live cloud
  account.
- **One version per pack.** A pack has a single version number. You cannot install an
  older version of a pack from a newer copy of Trailgrep.
- **An upgrade deletes a dropped rule that you only promoted or paused.** A status is
  not an edit, so an active rule that the pack no longer ships and that nobody edited is
  deleted, and no longer raises alerts. The answer names it under `removed`. To keep such
  a rule, save it under an id of your own before you upgrade.
- **Dropped rules from an installation made by an earlier build.** Earlier builds listed
  a dropped rule without keeping its digest. For such a rule Trailgrep cannot compare
  content, so it counts as edited, and is kept and paused, when anything was written to
  it after it was installed, a status change included.
- **There is no preview of an upgrade.** `update` on the pack entry says how many rules
  an install would create, replace and take out, and `added`, `outdated` and `removed`
  name them; the install itself has no dry run.
