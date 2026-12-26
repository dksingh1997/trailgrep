---
title: Detection recall
description: How many known AWS attack techniques the shipped rules detect, measured on public attack logs, and how to run the measurement yourself.
order: 70
---

# Detection recall

Recall is the share of known attacks that raise a detection. Trailgrep measures it for the
AWS [rule pack](rule-packs.md) on the Stratus Red Team detonation logs, a public set of
CloudTrail logs with one file per attack technique. Read this page to see which techniques
the pack detects, and run the check yourself after you change a rule.

## Run the check

From the root of the repository:

```bash
PYTHONPATH=src python3 -m bench.recall.stratus
```

The first lines and the last line of the output:

```text
Stratus Red Team detonation logs: 36 of 36 techniques detected (recall 1.00) with 221 rules from rules/aws

technique                                                    events  result  rules that raised a detection
aws.credential-access.ec2-get-password-data                      34  HIT     aws.ec2.windows-password-data-retrieved
aws.credential-access.ec2-steal-instance-credentials             45  HIT     aws.ssm.shell-command-sent-to-instances

wrote bench/results/recall-stratus.json and bench/results/recall-stratus.md
```

The logs are not part of the repository. The check reads them from
`bench/data/stratus/raw/stratus-red-team-main/docs/detonation-logs`. Pass another folder
with `--data`, another rule folder with `--rules`.

> **Note** The download of the logs was not run for this page. The files were already in
> place. They come from the `docs/detonation-logs` folder of the stratus-red-team project,
> which is under the Apache-2.0 license.

## Result

The AWS pack detects 36 of the 36 techniques. It detected 25 before the 11 misses were
read and rules were fixed or added for them.

| Technique | Events | Detected | Rules that raised a detection |
| --- | --- | --- | --- |
| `aws.credential-access.ec2-get-password-data` | 34 | yes | `aws.ec2.windows-password-data-retrieved` |
| `aws.credential-access.ec2-steal-instance-credentials` | 45 | yes | `aws.ssm.shell-command-sent-to-instances` |
| `aws.credential-access.secretsmanager-batch-retrieve-secrets` | 5 | yes | `aws.secretsmanager.secrets-retrieved-in-batch` |
| `aws.credential-access.secretsmanager-retrieve-secrets` | 21 | yes | `aws.secretsmanager.secrets-read-in-bulk` |
| `aws.credential-access.ssm-retrieve-securestring-parameters` | 10 | yes | `aws.ssm.parameters-decrypted-in-bulk` |
| `aws.defense-evasion.cloudtrail-delete` | 1 | yes | `aws.cloudtrail.trail-deleted` |
| `aws.defense-evasion.cloudtrail-event-selectors` | 1 | yes | `aws.cloudtrail.management-events-excluded` |
| `aws.defense-evasion.cloudtrail-stop` | 1 | yes | `aws.cloudtrail.logging-stopped` |
| `aws.defense-evasion.dns-delete-logs` | 1 | yes | `aws.route53.dns-query-logging-or-firewall-removed` |
| `aws.defense-evasion.organizations-leave` | 3 | yes | `aws.organizations.leave-organization-refused` |
| `aws.defense-evasion.vpc-remove-flow-logs` | 1 | yes | `aws.ec2.flow-logs-deleted` |
| `aws.discovery.ec2-download-user-data` | 19 | yes | `aws.ec2.instance-user-data-read-in-bulk` |
| `aws.execution.ec2-launch-unusual-instances` | 3 | yes | `aws.ec2.gpu-or-very-large-instance-launch-refused` |
| `aws.execution.ec2-user-data` | 35 | yes | `aws.ec2.instance-user-data-modified` |
| `aws.execution.ssm-send-command` | 56 | yes | `aws.ssm.shell-command-sent-to-instances` |
| `aws.execution.ssm-start-session` | 29 | yes | `aws.ssm.sessions-started-on-several-instances` |
| `aws.exfiltration.ec2-security-group-open-port-22-ingress` | 1 | yes | `aws.ec2.security-group-opened-to-internet-on-sensitive-port` |
| `aws.exfiltration.ec2-share-ami` | 1 | yes | `aws.ec2.ami-shared-publicly-or-externally` |
| `aws.exfiltration.ec2-share-ebs-snapshot` | 1 | yes | `aws.ec2.snapshot-shared-with-external-account` |
| `aws.exfiltration.ec2-share-ebs-volume` | 1 | yes | `aws.ram.external-principal-added-to-resource-share` |
| `aws.exfiltration.rds-share-snapshot` | 1 | yes | `aws.rds.snapshot-shared-publicly-or-externally` |
| `aws.impact.bedrock-invoke-model` | 15 | yes | `aws.bedrock.model-access-requested` |
| `aws.initial-access.console-login-without-mfa` | 1 | yes | `aws.signin.console-login-without-mfa` |
| `aws.lateral-movement.ec2-instance-connect` | 3 | yes | `aws.ec2.instance-connect-ssh-key-pushed` |
| `aws.lateral-movement.ec2-serial-console-send-ssh-public-key` | 4 | yes | `aws.ec2.instance-connect-ssh-key-pushed`, `aws.ec2.serial-console-access-enabled` |
| `aws.persistence.iam-backdoor-role` | 1 | yes | `aws.iam.role-trust-policy-allows-external-account` |
| `aws.persistence.iam-backdoor-user` | 1 | yes | `aws.iam.access-key-created-for-another-user` |
| `aws.persistence.iam-create-admin-user` | 3 | yes | `aws.iam.access-key-created-for-another-user`, `aws.iam.admin-policy-attached-to-user`, `aws.iam.backdoor-user-created` |
| `aws.persistence.iam-create-backdoor-role` | 2 | yes | `aws.iam.admin-policy-attached-to-role`, `aws.iam.role-trust-policy-allows-external-account` |
| `aws.persistence.iam-create-user-login-profile` | 3 | yes | `aws.iam.login-profile-created-for-another-user` |
| `aws.persistence.lambda-backdoor-function` | 1 | yes | `aws.lambda.function-policy-allows-everyone-or-external-account` |
| `aws.persistence.lambda-layer-extension` | 1 | yes | `aws.lambda.layer-added-to-function-by-person` |
| `aws.persistence.lambda-overwrite-code` | 1 | yes | `aws.lambda.function-code-updated-by-person` |
| `aws.persistence.rolesanywhere-create-trust-anchor` | 2 | yes | `aws.rolesanywhere.trust-anchor-or-profile-created` |
| `aws.persistence.sts-federation-token` | 2 | yes | `aws.sts.federation-token-requested` |
| `aws.privilege-escalation.iam-update-user-login-profile` | 1 | yes | `aws.iam.login-profile-password-reset-by-another-principal` |

## How it is measured

Each technique file is checked on its own:

1. The events are normalized as on ingest, with the `aws:cloudtrail` source type. They get
   `_type`, `_time` and the `ecs.*` fields.
2. Every rule of the pack is loaded as active.
3. The events are given to the detection evaluator in the order of their time. This is the
   code the server runs. The check has no matcher of its own.
4. The clock is the time of the events. The evaluator runs at every minute from the first
   event until no rule window can hold an event any more. Nothing depends on the time of
   day, so the same files and rules always give the same result.

A technique counts as detected when at least one rule records a detection.

When a technique is missed, the check lists the nearest rules and why each stayed quiet.
A nearest rule is one whose query names an event name that occurs in the file. The reason
comes from running the rule's own filter one condition at a time. This is the reason one
rule gave before it was fixed:

```text
no event passes the filter: `not errorCode:*` is false for 30 of 30 (errorCode is Client.UnauthorizedOperation)
```

The technique asked for the Windows password of 30 instances and every call was refused.
The rule only counted calls that succeeded. It now counts refused calls too.

## Limits

- **The check says nothing about false alarms.** Each file holds one clean attack and no
  ordinary activity. A rule that alerts on every call would score full marks.
- **It is not an independent estimate.** The rules were changed after the misses on these
  same files were read. The number shows that these techniques stay detected. It does not
  predict recall on attacks nobody has looked at.
- **A detection is not always of the defining step.** `ec2-steal-instance-credentials` is
  detected through the Run Command call that reads the credentials. Their use from an
  outside address is not detected here, because one file gives no baseline for it.
- **One trace per technique.** A variant that uses another API call or another request
  shape can still be missed.
- **Only AWS.** There is no such check for the Google Cloud and Azure packs.
- **No search node.** The check runs in one process and uses the in-memory engine for
  scheduled rules. It does not test how a search node evaluates a rule.

## Alerts on other logs

A second check counts the alerts of every rule on public CloudTrail logs that were not
written for the rules:

```bash
PYTHONPATH=src python3 -m bench.recall.noise
```

It reads the Invictus IR AWS dataset (MIT license): 2,900 events, about one hour of an
account in which attacks were simulated with Stratus Red Team. The pack raises 54 alerts
from 34 of its 221 rules:

```text
Invictus IR AWS attack simulation, CloudTrail: 2900 events from 55 file(s), 2023-07-10T11:42:18.000Z to 2023-07-10T12:37:50.000Z (0.04 days)
  54 alert(s) from 34 of 221 rules; 55 rules matched at least one event
  rule                                                            severity  matched  alerts  suppressed  groups  top group
  aws.secretsmanager.secret-deleted-without-recovery              medium         17      17          68      17  1
  aws.iam.instance-profile-role-changed                           medium          6       3          22       3  1
  aws.cloudtrail.trail-deleted                                    critical        2       2           8       2  1
  aws.ec2.gpu-or-very-large-instance-launch-refused               medium          2       2           8       2  1
```

The other 30 rules raise one alert each. Most of these alerts are true detections of the
simulated attacks, so this hour is not a measure of noise. `secret-deleted-without-recovery`
alerts once per deleted secret, which is 17 alerts for one cleanup.

The seven [first-seen rules](first-seen-rules.md) of the pack are judged here the way
the live rules judge: window by window, in the order the events happened, against a
memory that starts empty. Four of them match events in this hour and none raises an
alert, because no identity has a week of history. Their rows carry `still_learning`,
the number of new values that raised nothing for that reason. To see what these rules
do on your own account you need logs that span more than their learning period.

> **Warning** The alert rate of the pack in an ordinary production account is not measured.
> No public dataset of everyday company CloudTrail was available. Put a pack in
> [staging](staging-and-promotion.md) on your own logs first, and use
> [tuning and exceptions](tuning-and-exceptions.md) for the rules that are loud there.

The check can also read the public flaws.cloud logs with `--flaws-files 2`. Their publisher
states no license, so numbers from them are printed and not stored in the repository.
Pass `--json` with a path that is not committed, such as one under `bench/data`, to keep
them on your machine.

## Web rules on Zeek HTTP logs

A third check covers the web rules of the `network` pack on Zeek `http.log` records
(`zeek:http`):

```bash
PYTHONPATH=src python3 -m bench.recall.web
```

It downloads nothing. Each case is a short piece of web traffic made by the check
itself, with the rules that must raise an alert on it, or none for ordinary traffic.
The cases are shaped after what a public capture of a web scan looks like in Zeek: the
default user agents of DirBuster, Nikto and the Nmap scripting engine, a wordlist run in
which nearly every answer is 404, URLs that climb out of the web root. The records go
through the ingest pipeline and the evaluator, as in the Stratus check.

12 of 12 attack cases detected; 2 of 2 quiet cases without an alert (0 alerts on quiet traffic). 11 rules of `rules/network` are written for `zeek:http`.

| Case | Events | Result | Alerts by rule | Missed |
| --- | --- | --- | --- | --- |
| DirBuster wordlist run, 3,000 requests | 3000 | detected | `admin-path-probing` 1, `directory-brute-force` 1, `scanner-user-agent` 1 |  |
| Wordlist run with a browser user agent | 600 | detected | `admin-path-probing` 1, `directory-brute-force` 1 |  |
| Nikto scan with traversal tests | 60 | detected | `path-traversal-request` 1, `scanner-user-agent` 1, `sensitive-file-served` 1 |  |
| Nmap scripting engine HTTP probes | 8 | detected | `scanner-user-agent` 1 |  |
| Traversal and /etc/passwd requests from a browser agent | 3 | detected | `path-traversal-request` 1 |  |
| Requests for .env, .git, wp-config, web.config refused | 7 | detected | `sensitive-file-probe` 1 |  |
| /.env answered with 200 | 1 | detected | `sensitive-file-served` 1 |  |
| Ten administrative paths probed | 10 | detected | `admin-path-probing` 1 |  |
| sqlmap provoking sixty 500 answers | 60 | detected | `scanner-user-agent` 1, `server-error-burst-from-client` 1 |  |
| 180 answers of 5xx to twelve clients | 180 | detected | `server-error-burst-on-host` 1 |  |
| JNDI lookup string in URL and user agent | 1 | detected | `jndi-or-shellshock-injection` 1 |  |
| POST to a PHP file under /uploads answered with 200 | 1 | detected | `script-in-upload-directory-executed` 1 |  |
| Forty visitors, 800 requests | 800 | clean | none |  |
| Health checks and a link checker | 360 | clean | none |  |

`Alerts by rule` is what would have been opened. A scan of 3,000 requests from one
address is one alert for each rule that covers it, not one per request: the rules count
the requests of one client together and their dedup period is six hours.

> **Warning** These cases are synthetic. They show that the rules read Zeek records and
> fire on the patterns they are written for; they do not measure how the rules behave on
> your traffic. Put the pack in [staging](staging-and-promotion.md) first.

## First-seen rules on labelled histories

A fourth check covers the [first-seen rules](first-seen-rules.md) of the `aws`, `okta`,
`github` and `kubernetes` packs:

```bash
PYTHONPATH=src python3 -m bench.recall.firstseen
```

It downloads nothing. Each case is a short history made by the check itself, as raw
records of the source: twenty days of the usual activity of an identity, and then
something that is new for it, with the rule that must raise it. The quiet cases are
histories in which nothing is new, or in which the identity is too young to have a
baseline. The records go through the ingest pipeline and the evaluator. Countries for
the CloudTrail cases are set by the check, where a deployment has the GeoIP step.

15 of 15 cases with something new detected; 8 of 8 quiet cases without an alert (0 alerts on quiet histories). 15 first-seen rules ship in the packs `aws`, `okta`, `github`, `kubernetes`.

| Case | Events | Result | Alerts by rule | Missed |
| --- | --- | --- | --- | --- |
| Console sign-in from Brazil after twenty days from Ireland | 21 | detected | `aws.signin.console-login-from-new-country` 1 |  |
| First console sign-in of an identity | 21 | detected | `aws.signin.console-login-by-new-identity` 1 |  |
| Long-term key used from another address | 21 | detected | `aws.iam.access-key-used-from-new-address` 1 |  |
| IAM user assumes a role it never assumed | 21 | detected | `aws.sts.user-assumed-new-role` 1 |  |
| Role session chains to a role never reached from that role | 21 | detected | `aws.sts.role-assumed-new-role` 1 |  |
| IAM user makes its first CreateAccessKey call | 21 | detected | `aws.iam.sensitive-action-first-use-by-user` 1 |  |
| Deployment role makes its first StopLogging call | 21 | detected | `aws.iam.sensitive-action-first-use-by-role` 1 |  |
| Okta sign-in from Brazil after twenty days from Ireland | 21 | detected | `okta.signin-from-new-country` 1 |  |
| Admin Console opened from Brazil | 21 | detected | `okta.admin-console-from-new-country` 1 |  |
| Admin Console opened with Windows and Firefox instead of macOS and Chrome | 21 | detected | `okta.admin-console-from-new-device` 1 |  |
| Admin Console opened from another autonomous system | 21 | detected | `okta.admin-console-from-new-network` 1 |  |
| GitHub account active from Brazil | 21 | detected | `github.activity-from-new-country` 1 |  |
| GitHub account acts through a personal access token for the first time | 21 | detected | `github.programmatic-access-first-used` 1 |  |
| CI service account lists the secrets of another namespace | 21 | detected | `k8s.secret.first-read-by-service-account` 1 |  |
| Engineer opens a shell in another team's namespace | 21 | detected | `k8s.pod.exec-first-in-namespace` 1 |  |
| AWS: what every identity does every day, once more | 84 | clean | none |  |
| AWS: a user made three days ago does new things | 5 | clean | none |  |
| Okta: the usual country, device and network | 42 | clean | none |  |
| Okta: back in a country visited three weeks ago | 26 | clean | none |  |
| Okta: a user with two days of history signs in from abroad | 3 | clean | none |  |
| GitHub: the usual country and token, and activity on the website | 22 | clean | none |  |
| Kubernetes: the usual namespaces | 42 | clean | none |  |
| Kubernetes: a read of another namespace's secrets that was refused | 21 | clean | none |  |

Every shipped first-seen rule has one case, and on each case only that rule fires.

> **Warning** These cases are synthetic, and each holds one identity. They show that the
> rules read the fields their sources carry, wait out the learning period and fire once.
> They do not measure how often something is new in your organisation: a first-seen rule
> is as loud as your identities are varied. Put the rules in
> [staging](staging-and-promotion.md) first.
