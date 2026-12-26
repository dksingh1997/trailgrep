Stratus Red Team detonation logs: 36 of 36 techniques detected (recall 1.00) with 221 rules.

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
