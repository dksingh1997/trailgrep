# First-seen rules on labelled histories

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
