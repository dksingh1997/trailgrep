"""GitHub audit log events for the demo (`github:audit`).

Written the way audit log streaming to S3 delivers them:
`<yyyy>/<mm>/<dd>/<hh>/<mm>/<id>.json.gz`, each a gzipped file of JSON lines.
"""

from __future__ import annotations

import base64
from typing import Any, Dict, List, Optional, Tuple

from . import world as w
from .objects import Output, Period, by_span, folders, gz, ndjson, people_weight, spread

SOURCE = "github:audit"
SHARE = 0.04
PREFIX = "github/"

GIT = "git/2.47.1"
ORG_ID = 500001
BUSINESS_ID = 4242


def hashed_token(world: w.World, owner: str) -> str:
    """What the audit log shows in place of a token: a base64 SHA-256."""
    return base64.b64encode(w.digest(world.seed, "github-token", owner)).decode("ascii")


def repos_of(world: w.World, person: w.Person) -> List[str]:
    """The handful of repositories a developer works in."""
    count = len(world.repositories)
    return [world.repositories[(person.index * 3 + step * 5) % count] for step in range(4)]


def entry(world: w.World, rng: Any, moment: float, action: str, actor: str, actor_id: int,
          address: Optional[str], country: Optional[str], agent: str,
          fields: Optional[Dict[str, Any]] = None, bot: bool = False) -> Dict[str, Any]:
    millis = int(moment * 1000)
    out: Dict[str, Any] = {
        "@timestamp": millis, "_document_id": w.text_from(rng, w.ALNUM + "-_", 22),
        "action": action, "actor": actor, "actor_id": actor_id}
    if address is not None:
        out["actor_ip"] = address
    out["actor_is_bot"] = bot
    if country is not None:
        out["actor_location"] = {"country_code": country}
    out.update({"business": w.GITHUB_ENTERPRISE, "business_id": BUSINESS_ID,
                "created_at": millis, "org": w.GITHUB_ORG, "org_id": ORG_ID})
    out.update(fields or {})
    out["user_agent"] = agent
    return out


def token_fields(world: w.World, owner: str, token_id: int) -> Dict[str, Any]:
    return {"programmatic_access_type": "Personal access token (classic)",
            "token_id": token_id, "token_scopes": "repo,read:org",
            "hashed_token": hashed_token(world, owner)}


def git(world: w.World, rng: Any, moment: float, action: str, person: w.Person, repository: str,
        address: str, country: str, with_token: bool, agent: str = GIT) -> Dict[str, Any]:
    """`git.clone`, `git.fetch` or `git.push`, over HTTPS with a token or over SSH."""
    fields: Dict[str, Any] = {
        "repository": repository, "repository_public": False,
        "transport_protocol": 1 if with_token else 2,
        "transport_protocol_name": "http" if with_token else "ssh"}
    if with_token:
        fields.update(token_fields(world, person.github or person.email,
                                   900001 + person.index))
    return entry(world, rng, moment, action, person.github or person.email, person.github_id,
                 address, country, agent, fields)


def _one(world: w.World, rng: Any, moment: float) -> Dict[str, Any]:
    person = w.pick(rng, world.technical)
    for _ in range(3):
        if people_weight(moment, person.place()[6]) >= 0.3:
            break
        person = w.pick(rng, world.technical)
    address = person.address(rng.random() < 0.6)
    country = person.place()[3]
    repository = w.pick(rng, repos_of(world, person))
    action = w.weighted(rng, (("git.fetch", 34), ("git.push", 18), ("git.clone", 12),
                              ("pull_request.create", 7), ("pull_request_review.submit", 9),
                              ("pull_request.merge", 6), ("workflows.created_workflow_run", 8),
                              ("workflows.completed_workflow_run", 6)))
    if action.startswith("git."):
        return git(world, rng, moment, action, person, repository, address, country,
                   person.index % 3 == 0)
    repo_id = 700001 + world.repositories.index(repository)
    if action.startswith("workflows."):
        fields = {"repo": repository, "repo_id": repo_id, "public_repo": False,
                  "workflow_id": 30001 + repo_id % 7, "workflow_run_id": rng.getrandbits(33),
                  "name": w.pick(rng, ("CI", "Deploy", "Lint", "Release")),
                  "head_branch": "main", "event": "push", "trigger_id": None}
        if action.endswith("completed_workflow_run"):
            fields["conclusion"] = "success" if rng.random() < 0.9 else "failure"
        return entry(world, rng, moment, action, person.github, person.github_id, None, None,
                     "GitHub Actions", fields)
    number = 100 + int(rng.random() * 900)
    fields = {"repo": repository, "repo_id": repo_id, "public_repo": False,
              "pull_request_id": rng.getrandbits(31),
              "pull_request_title": w.pick(rng, (
                  "Fix flaky test", "Bump dependencies", "Add retry to client",
                  "Refactor config loading", "Update runbook", "Improve error messages",
                  "Add metrics for queue depth", "Remove dead code")),
              "pull_request_url": "https://git.example.com/%s/pull/%d" % (repository, number)}
    return entry(world, rng, moment, action, person.github, person.github_id, address, country,
                 w.FIREFOX if person.linux else w.CHROME, fields)


def background(world: w.World, rng: Any, period: Period,
               total: int) -> List[Tuple[float, Any]]:
    return [(moment, _one(world, rng, moment))
            for moment in spread(rng, period, total, people_weight)]


def write(world: w.World, out: Output, records: List[Tuple[float, Any]]) -> None:
    for slot, chunk in by_span(records, 1800):
        name = w.token(w.HEX, 32, world.seed, "github", slot)
        key = "%s%s/%s-%s-%s-%s-%s.json.gz" % (PREFIX, folders(slot + 1800, minute=True),
                                               name[:8], name[8:12], name[12:16], name[16:20],
                                               name[20:])
        out.put(SOURCE, key, gz(ndjson(record for _, record in chunk)), len(chunk),
                chunk[0][0], chunk[-1][0], slot + 1800 + 30)
