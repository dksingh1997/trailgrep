"""Synthetic GitHub audit log events, in the shape of audit log streaming.

`git_event` and `web_event` build single events. `GitHubSource` fills a file with ordinary
activity: engineers cloning, fetching and pushing, pull requests and reviews, workflow
runs, bots, and the long tail of settings changes. The attack scenarios reuse the two
builders.
"""

from __future__ import annotations

from typing import Any, Dict, List, Optional

from .common import Partition, Sink, Unit, employee_network
from .rhythm import Rhythm, TimeSampler
from .rng import Weighted, between, pick, rand_b64, rand_hex, rand_uuid, stable_seed, stable_uuid
from .timefmt import Clock, hour_of_week
from .world import GITHUB_ENTERPRISE, GITHUB_ORG, Employee, Repo, World

TYPE_ID = "github:audit"
PAT_CLASSIC = "Personal access token (classic)"

# What people do in the web interface: (action, weight). Fields are added by `_details`.
WEB_ACTIONS = (
    ("pull_request.create", 20),
    ("pull_request_review.submit", 25),
    ("pull_request_review_comment.create", 20),
    ("pull_request.merge", 16),
    ("pull_request.create_review_request", 12),
    ("pull_request.close", 3),
    ("pull_request.ready_for_review", 3),
    ("pull_request.reopen", 0.5),
    ("pull_request.converted_to_draft", 0.5),
    ("pull_request_review.dismiss", 0.5),
    ("pull_request_review_comment.update", 2),
    ("issue_comment.update", 3),
    ("issue_comment.destroy", 0.5),
    ("org.sso_response", 30),
    ("workflows.rerun_workflow_run", 3),
    ("workflows.cancel_workflow_run", 2),
    ("workflows.approve_workflow_job", 0.5),
    ("workflows.delete_workflow_run", 0.5),
    ("repo.download_zip", 2),
    ("repo.update_actions_secret", 1.5),
    ("repo.create_actions_secret", 1),
    ("repo.remove_actions_secret", 0.3),
    ("repo.add_member", 0.8),
    ("repo.remove_member", 0.4),
    ("repo.update_member", 0.3),
    ("repo.add_topic", 0.5),
    ("repo.create", 0.5),
    ("repo.rename", 0.1),
    ("repo.archived", 0.1),
    ("repo.change_merge_setting", 0.2),
    ("repo.update_default_branch", 0.1),
    ("repo.actions_enabled", 0.1),
    ("repo.destroy", 0.05),
    ("repo.pages_cname", 0.05),
    ("protected_branch.create", 0.5),
    ("protected_branch.update_admin_enforced", 0.2),
    ("protected_branch.update_required_approving_review_count", 0.3),
    ("protected_branch.update_required_status_checks_enforcement_level", 0.3),
    ("protected_branch.policy_override", 1.5),
    ("protected_branch.rejected_ref_update", 2),
    ("protected_branch.dismiss_stale_reviews", 0.1),
    ("protected_branch.update_require_code_owner_review", 0.1),
    ("required_status_check.create", 0.3),
    ("required_status_check.destroy", 0.1),
    ("repository_ruleset.create", 0.1),
    ("repository_ruleset.update", 0.15),
    ("repository_secret_scanning.enable", 0.2),
    ("repository_secret_scanning_push_protection.enable", 0.2),
    ("secret_scanning_alert.resolve", 0.5),
    ("secret_scanning_push_protection.bypass", 0.3),
    ("repository_vulnerability_alert.dismiss", 0.8),
    ("dependabot_alerts.enable", 0.1),
    ("dependabot_security_updates.enable", 0.1),
    ("repository_dependency_graph.enable", 0.1),
    ("team.add_member", 0.8),
    ("team.remove_member", 0.4),
    ("team.add_repository", 0.6),
    ("team.remove_repository", 0.2),
    ("team.create", 0.1),
    ("team.update_repository_permission", 0.2),
    ("team.promote_maintainer", 0.05),
    ("team.change_parent_team", 0.03),
    ("org.add_member", 0.3),
    ("org.remove_member", 0.2),
    ("org.invite_member", 0.3),
    ("org.update_member", 0.1),
    ("org.oauth_app_access_requested", 0.2),
    ("org.oauth_app_access_approved", 0.1),
    ("org.update_actions_secret", 0.3),
    ("org.create_actions_secret", 0.1),
    ("org.audit_log_export", 0.1),
    ("org.runner_group_runners_added", 0.2),
    ("org_credential_authorization.grant", 0.8),
    ("org_credential_authorization.revoke", 0.2),
    ("org_credential_authorization.deauthorized", 0.1),
    ("personal_access_token.request_created", 0.3),
    ("personal_access_token.access_granted", 0.3),
    ("personal_access_token.access_revoked", 0.1),
    ("integration_installation.repositories_added", 0.3),
    ("integration_installation.repositories_removed", 0.1),
    ("integration_installation.create", 0.1),
    ("integration_installation_request.create", 0.2),
    ("hook.create", 0.3),
    ("hook.destroy", 0.1),
    ("hook.config_changed", 0.2),
    ("hook.events_changed", 0.2),
    ("hook.active_changed", 0.05),
    ("environment.update_actions_secret", 0.5),
    ("environment.create_actions_secret", 0.3),
    ("environment.add_protection_rule", 0.1),
    ("environment.update_protection_rule", 0.1),
    ("public_key.create", 0.3),
    ("public_key.delete", 0.1),
    ("public_key.verify", 0.2),
    ("codespaces.create", 1),
    ("codespaces.destroy", 0.8),
    ("codespaces.connect", 4),
    ("codespaces.allow_permissions", 0.5),
    ("copilot.cfb_seat_assignment_created", 0.2),
    ("copilot.cfb_seat_assignment_reused", 0.1),
    ("oauth_authorization.create", 1),
    ("oauth_access.create", 1.5),
    ("oauth_access.regenerate", 0.1),
    ("checks.delete_logs", 0.1),
    ("workflows.disable_workflow", 0.05),
    ("workflows.enable_workflow", 0.05),
    ("ip_allow_list_entry.create", 0.03),
    ("ip_allow_list_entry.update", 0.02),
    ("project.create", 0.1),
    ("discussion_post.update", 0.2),
    ("repo.register_self_hosted_runner", 0.3),
    ("repo.remove_self_hosted_runner", 0.3),
    ("repo.set_actions_retention_limit", 0.03),
    ("repo.staff_unlock", 0.01),
    ("merge_queue.update", 0.1),
    ("pages_protected_domain.create", 0.02),
    ("sponsors.sponsor_sponsorship_create", 0.01),
)

# What automation does: (action, weight).
BOT_ACTIONS = (
    ("workflows.prepared_workflow_job", 30),
    ("workflows.created_workflow_run", 22),
    ("workflows.completed_workflow_run", 22),
    ("repo.self_hosted_runner_online", 5),
    ("repo.self_hosted_runner_offline", 5),
    ("org.self_hosted_runner_online", 3),
    ("org.self_hosted_runner_offline", 3),
    ("packages.package_version_published", 5),
    ("packages.package_published", 3),
    ("packages.package_version_deleted", 0.4),
    ("artifact.destroy", 1.5),
    ("repository_vulnerability_alert.create", 2),
    ("repository_vulnerability_alert.resolve", 1.2),
    ("secret_scanning_alert.create", 0.3),
    ("pull_request.create", 3),
    ("pull_request.merge", 1.5),
    ("pull_request.close", 0.8),
    ("integration_installation.version_updated", 0.1),
    ("business.sso_response", 2),
    ("repository_advisory.publish", 0.02),
    ("dependabot_alerts_new_repos.enable", 0.01),
    ("code_scanning.alert_created", 0.8),
    ("code_scanning.alert_closed_became_fixed", 0.6),
)

_OPERATIONS = (
    (
        "create",
        ("create", "add", "grant", "enable", "invite", "publish", "register", "request", "approve"),
    ),
    (
        "remove",
        (
            "destroy",
            "delete",
            "remove",
            "revoke",
            "disable",
            "cancel",
            "deauthorized",
            "dismiss",
            "close",
        ),
    ),
    ("access", ("access", "download", "clone", "fetch", "connect", "export")),
    ("authentication", ("sso_response", "login", "verify")),
)
_WORKFLOWS = (
    "CI",
    "Build and test",
    "Deploy",
    "Lint",
    "Release",
    "Security scan",
    "Docs",
    "Nightly",
    "CodeQL",
    "Publish image",
)
_BRANCHES = (
    "main",
    "main",
    "main",
    "develop",
    "release/2026.12",
    "feature/retry-logic",
    "fix/timeout",
    "chore/deps",
    "feature/new-endpoint",
    "hotfix/null-check",
)
_TITLES = (
    "Fix flaky test in %s",
    "Bump %s dependencies",
    "Add retry to %s client",
    "Refactor %s config loading",
    "Update %s runbook",
    "Remove dead code from %s",
    "Add metrics for %s",
    "Handle empty response in %s",
    "Speed up %s build",
    "Add feature flag for %s",
)


def operation_type(action: str) -> str:
    """GitHub's `operation_type` for an action name."""
    verb = action.rsplit(".", 1)[-1]
    for operation, words in _OPERATIONS:
        if any(word in verb for word in words):
            return operation
    return "modify"


def _base(
    world: World, ms: int, action: str, actor: str, actor_id: int, document: str
) -> Dict[str, Any]:
    return {
        "@timestamp": ms,
        "_document_id": document,
        "action": action,
        "actor": actor,
        "actor_id": actor_id,
    }


def git_event(
    world: World,
    rng: Any,
    ms: int,
    action: str,
    actor: str,
    actor_id: int,
    ip: str,
    country: str,
    repo: Repo,
    protocol: str = "ssh",
    user_agent: str = "git/2.43.0",
    email: Optional[str] = None,
    token: Optional[Dict[str, Any]] = None,
    bot: bool = False,
) -> Dict[str, Any]:
    """A `git.clone`, `git.fetch` or `git.push` event. `token` adds token fields for HTTPS access."""
    out = _base(
        world, ms, action, actor, actor_id, rand_b64(rng, 22).replace("+", "-").replace("/", "_")
    )
    out.update(
        {
            "actor_ip": ip,
            "actor_is_bot": bot,
            "actor_location": {"country_code": country},
            "business": GITHUB_ENTERPRISE,
            "business_id": world.github_business_id,
        }
    )
    if email:
        out["external_identity_nameid"] = email
        out["external_identity_username"] = email
    if token:
        out.update(token)
    out.update(
        {
            "org": GITHUB_ORG,
            "org_id": world.github_org_id,
            "repo": repo.full_name,
            "repository": repo.full_name,
            "repository_id": repo.id,
            "repository_public": repo.visibility == "public",
            "transport_protocol": 1 if protocol == "http" else 2,
            "transport_protocol_name": protocol,
            "user": "",
            "user_agent": user_agent,
            "user_id": 0,
        }
    )
    return out


def web_event(
    world: World,
    rng: Any,
    ms: int,
    action: str,
    actor: str,
    actor_id: int,
    ip: Optional[str],
    country: Optional[str],
    user_agent: Optional[str],
    repo: Optional[Repo] = None,
    email: Optional[str] = None,
    bot: bool = False,
    **details: Any,
) -> Dict[str, Any]:
    """Any event that is not a git operation. Extra keyword arguments become event fields."""
    out = _base(
        world, ms, action, actor, actor_id, rand_b64(rng, 22).replace("+", "-").replace("/", "_")
    )
    if ip:
        out["actor_ip"] = ip
    out["actor_is_bot"] = bot
    if country:
        out["actor_location"] = {"country_code": country}
    out.update(
        {"business": GITHUB_ENTERPRISE, "business_id": world.github_business_id, "created_at": ms}
    )
    if email:
        out["external_identity_nameid"] = email
        out["external_identity_username"] = email
    out.update(
        {"operation_type": operation_type(action), "org": GITHUB_ORG, "org_id": world.github_org_id}
    )
    if repo is not None:
        out.update(
            {
                "repo": repo.full_name,
                "repo_id": repo.id,
                "public_repo": repo.visibility == "public",
                "visibility": repo.visibility,
            }
        )
    out["request_id"] = rand_uuid(rng)
    if user_agent:
        out["user_agent"] = user_agent
    out.update(details)
    return out


def pat_fields(person: Employee) -> Dict[str, Any]:
    """Token fields GitHub adds when a classic personal access token was used."""
    return {
        "hashed_token": person.github_hashed_token,
        "programmatic_access_type": PAT_CLASSIC,
        "token_id": person.github_token_id,
        "token_scopes": "repo,workflow,read:org",
    }


class GitHubSource(object):
    """Generates ordinary GitHub audit activity for the organisation."""

    name = "github"
    type_id = TYPE_ID

    def __init__(self, world: World, rhythm: Rhythm):
        self.world = world
        self.rhythm = rhythm
        self.clock = Clock()
        rhythm.add_group(
            "github", [person.idx for person in world.employees if person.github_login]
        )
        self.rate, self.p_human = rhythm.mixed("github", 0.55)
        self.web_actions = Weighted(WEB_ACTIONS)
        self.bot_actions = Weighted(BOT_ACTIONS)
        self.repo_picker = Weighted([(repo, repo.weight) for repo in world.repos])
        self.engineers = [person for person in world.employees if person.github_login]

    # -- planning ------------------------------------------------------------------

    def partitions(self) -> List[Partition]:
        return [Partition("github", 1.0, self.rate)]

    def path(self, partition: str, end: int, tag: str) -> str:
        """Where an audit log stream delivery ending at `end` lands: `github/<yyyy>/<mm>/<dd>/...`."""
        stamp = self.clock.seconds(end)[:19].replace("T", "-").replace(":", "-")
        return "github/%s/github-audit-log-%s-%s.json.gz" % (self.clock.day_path(end), stamp, tag)

    @staticmethod
    def file_tag(seed: int, partition: str, index: int) -> str:
        return stable_uuid(seed, "github-file", index)

    @staticmethod
    def wrap(texts: List[str]) -> bytes:
        """The file body: one JSON event per line."""
        return ("\n".join(texts) + "\n").encode("ascii")

    # -- generation ----------------------------------------------------------------

    def generate(self, unit: Unit, rng: Any) -> Sink:
        sampler = TimeSampler(unit.start, unit.end, self.rate)
        sink = Sink(unit.budget)
        last = unit.end - 1
        while not sink.full:
            ms = sampler.sample(rng)
            hour = hour_of_week(ms)
            if rng.random() < self.p_human[hour]:
                person = self.rhythm.pick(rng, "github", hour)
                if rng.random() < 0.62:
                    self._git(sink, rng, person, ms, last)
                else:
                    self._web(sink, rng, person, ms, last)
            elif rng.random() < 0.45:
                self._ci_git(sink, rng, ms, last)
            else:
                self._automation(sink, rng, ms, last)
        return sink

    def _repo_for(self, rng: Any, person: Employee) -> Repo:
        if person.repos and rng.random() < 0.88:
            return self.world.repos[
                person.repos[int(rng.random() * rng.random() * len(person.repos))]
            ]
        return self.repo_picker.pick(rng)

    def _git(self, sink: Sink, rng: Any, person: Employee, ms: int, last: int) -> None:
        ip, _kind = employee_network(self.world, person, ms)
        http = person.idx % 3 == 0  # a third of engineers use HTTPS with a token
        token = pat_fields(person) if http else None
        for _ in range(1 + int(rng.expovariate(1.0 / 3.0))):
            repo = self._repo_for(rng, person)
            roll = rng.random()
            action = "git.fetch" if roll < 0.62 else ("git.push" if roll < 0.9 else "git.clone")
            if not sink.add(
                ms,
                git_event(
                    self.world,
                    rng,
                    ms,
                    action,
                    person.github_login,
                    person.github_id,
                    ip,
                    person.place.country,
                    repo,
                    "http" if http else "ssh",
                    person.git_ua,
                    person.email,
                    token,
                ),
            ):
                return
            ms = min(last, ms + between(rng, 500, 180000))

    def _web(self, sink: Sink, rng: Any, person: Employee, ms: int, last: int) -> None:
        ip, _kind = employee_network(self.world, person, ms)
        for _ in range(1 + int(rng.expovariate(1.0 / 2.0))):
            action = self.web_actions.pick(rng)
            repo = (
                None
                if action.startswith(
                    (
                        "org.",
                        "org_credential",
                        "oauth_",
                        "personal_access_token",
                        "team.create",
                        "copilot",
                        "ip_allow_list",
                        "public_key",
                        "business.",
                    )
                )
                else self._repo_for(rng, person)
            )
            details = self._details(rng, action, repo, person, ms)
            if not sink.add(
                ms,
                web_event(
                    self.world,
                    rng,
                    ms,
                    action,
                    person.github_login,
                    person.github_id,
                    ip,
                    person.place.country,
                    person.browser_ua,
                    repo,
                    person.email,
                    **details,
                ),
            ):
                return
            ms = min(last, ms + between(rng, 2000, 300000))

    def _ci_git(self, sink: Sink, rng: Any, ms: int, last: int) -> None:
        """Runners and deploy tooling fetching code: many clones, but with app tokens and deploy keys."""
        login, bot_id = self.world.bots[3 + int(rng.random() * 2)]
        ip = self.world.ci_ips[int(rng.random() * len(self.world.ci_ips))]
        token = {
            "programmatic_access_type": pick(
                rng,
                (
                    "GitHub App server-to-server token",
                    "Deploy key",
                    "GitHub App server-to-server token",
                ),
            ),
            "token_id": 0,
        }
        for _ in range(1 + int(rng.expovariate(1.0 / 2.0))):
            repo = self.repo_picker.pick(rng)
            action = "git.clone" if rng.random() < 0.7 else "git.fetch"
            if not sink.add(
                ms,
                git_event(
                    self.world,
                    rng,
                    ms,
                    action,
                    login,
                    bot_id,
                    ip,
                    "US",
                    repo,
                    "http",
                    "git/2.%d.%d" % (between(rng, 43, 47), between(rng, 0, 2)),
                    None,
                    token,
                    bot=True,
                ),
            ):
                return
            ms = min(last, ms + between(rng, 200, 20000))

    def _automation(self, sink: Sink, rng: Any, ms: int, last: int) -> None:
        action = self.bot_actions.pick(rng)
        repo = self.repo_picker.pick(rng)
        if action.startswith("workflows."):
            person = self.engineers[int(rng.random() * len(self.engineers))]
            actor, actor_id = (
                (person.github_login, person.github_id)
                if rng.random() < 0.7
                else self.world.bots[1]
            )
        elif "runner" in action or action.startswith(("packages.", "artifact.")):
            actor, actor_id = self.world.bots[1]
        else:
            actor, actor_id = self.world.bots[int(rng.random() * 3)]
        details = self._details(rng, action, repo, None, ms)
        sink.add(
            ms,
            web_event(
                self.world,
                rng,
                ms,
                action,
                actor,
                actor_id,
                None,
                None,
                None,
                repo,
                bot=actor.endswith("[bot]"),
                **details,
            ),
        )

    def _details(
        self, rng: Any, action: str, repo: Optional[Repo], person: Optional[Employee], ms: int
    ) -> Dict[str, Any]:
        """Action-specific fields."""
        group = action.split(".", 1)[0]
        if group.startswith("pull_request"):
            number = between(rng, 1, 6000)
            name = repo.name if repo else "repo"
            out = {
                "pull_request_id": stable_seed(name, number) % 2000000000,
                "pull_request_title": pick(rng, _TITLES) % name,
                "pull_request_url": "https://github.com/%s/%s/pull/%d" % (GITHUB_ORG, name, number),
            }  # type: Dict[str, Any]
            if group != "pull_request":
                out["review_id"] = between(rng, 1000000000, 2100000000)
            return out
        if group == "workflows":
            started = ms - between(rng, 20000, 900000)
            out = {
                "workflow_id": stable_seed(repo.name if repo else "", "wf") % 90000000,
                "workflow_run_id": between(rng, 7000000000, 12000000000),
                "name": pick(rng, _WORKFLOWS),
                "head_branch": pick(rng, _BRANCHES),
                "head_sha": rand_hex(rng, 40),
                "event": pick(
                    rng, ("push", "pull_request", "pull_request", "schedule", "workflow_dispatch")
                ),
                "run_attempt": 1,
                "run_number": between(rng, 1, 9000),
                "started_at": self.clock.millis(started),
                "trigger_id": between(rng, 100000, 99999999),
            }
            if action.endswith("completed_workflow_run"):
                out.update(
                    {
                        "completed_at": self.clock.millis(ms),
                        "conclusion": pick(
                            rng,
                            ("success", "success", "success", "success", "failure", "cancelled"),
                        ),
                    }
                )
            if action.endswith("workflow_job"):
                out.update(
                    {
                        "job_name": pick(
                            rng, ("build", "test", "lint", "deploy", "integration", "package")
                        ),
                        "runner_labels": ["ubuntu-latest"]
                        if rng.random() < 0.7
                        else ["self-hosted", "linux", "x64"],
                        "job_workflow_ref": "%s/%s/.github/workflows/%s.yml@refs/heads/main"
                        % (
                            GITHUB_ORG,
                            repo.name if repo else "repo",
                            pick(rng, ("ci", "deploy", "release", "lint")),
                        ),
                    }
                )
            return out
        if group in ("protected_branch", "required_status_check"):
            out = {"name": pick(rng, ("main", "main", "release/*", "develop"))}
            if action.endswith("policy_override"):
                out.update(
                    {
                        "overridden_codes": ["review_policy_not_satisfied"],
                        "reasons": [
                            {
                                "code": "review_policy_not_satisfied",
                                "message": "At least 1 approving review is required by reviewers with write access.",
                            }
                        ],
                        "after": rand_hex(rng, 40),
                        "before": rand_hex(rng, 40),
                        "branch": "refs/heads/main",
                    }
                )
            elif action.endswith("rejected_ref_update"):
                out.update(
                    {
                        "reasons": [
                            {
                                "code": "required_status_checks",
                                "message": 'Required status check "CI" is expected.',
                            }
                        ],
                        "after": rand_hex(rng, 40),
                        "before": rand_hex(rng, 40),
                        "branch": "refs/heads/main",
                    }
                )
            return out
        if group == "team":
            people = self.engineers
            return {
                "team": "%s/%s"
                % (
                    GITHUB_ORG,
                    pick(rng, ("platform", "payments", "web", "mobile", "infra", "sre", "data")),
                ),
                "user": people[int(rng.random() * len(people))].github_login,
            }
        if action in (
            "org.add_member",
            "org.remove_member",
            "org.invite_member",
            "org.update_member",
            "repo.add_member",
            "repo.remove_member",
            "repo.update_member",
        ):
            people = self.engineers
            return {
                "user": people[int(rng.random() * len(people))].github_login,
                "permission": pick(rng, ("read", "write", "write", "maintain", "admin")),
            }
        if action == "org.sso_response":
            return {
                "issuer": "https://sso.example.com/saml2/example-corp",
                "sso_response_type": "saml",
            }
        if group == "hook":
            return {
                "hook_id": between(rng, 100000000, 499999999),
                "events": ["push", "pull_request"],
                "config": {
                    "content_type": "json",
                    "insecure_ssl": "0",
                    "url": "https://hooks.example.com/github/%s" % rand_hex(rng, 8),
                },
            }
        if "secret" in action and group in ("repo", "org", "environment"):
            return {
                "key": pick(
                    rng,
                    (
                        "AWS_ROLE_ARN",
                        "NPM_TOKEN",
                        "DOCKER_PASSWORD",
                        "SLACK_WEBHOOK",
                        "SONAR_TOKEN",
                        "DEPLOY_KEY",
                    ),
                )
            }
        if "runner" in action:
            return {
                "runner_id": between(rng, 1, 4000),
                "runner_name": "runner-%s" % rand_hex(rng, 6),
                "runner_labels": ["self-hosted", "linux", pick(rng, ("x64", "arm64"))],
            }
        if group == "packages":
            return {
                "package": "%s/%s" % (GITHUB_ORG, repo.name if repo else "pkg"),
                "version": "%d.%d.%d"
                % (between(rng, 0, 9), between(rng, 0, 60), between(rng, 0, 99)),
            }
        if group in ("repository_vulnerability_alert", "secret_scanning_alert", "code_scanning"):
            return {
                "alert_number": between(rng, 1, 900),
                "alert_id": between(rng, 100000, 99999999),
            }
        if (
            group in ("personal_access_token", "org_credential_authorization")
            and person is not None
        ):
            return {
                "user": person.github_login,
                "token_id": person.github_token_id,
                "hashed_token": person.github_hashed_token,
                "programmatic_access_type": PAT_CLASSIC,
            }
        if group == "codespaces":
            return {
                "name": "%s-%s"
                % (
                    pick(rng, ("fuzzy", "crispy", "silver", "curly", "legendary", "solid")),
                    rand_hex(rng, 12),
                ),
                "machine_type": pick(rng, ("basicLinux32gb", "standardLinux32gb", "premiumLinux")),
            }
        return {}
