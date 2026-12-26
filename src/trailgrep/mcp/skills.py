"""Skill files: procedures an agent loads to do one job with the tools.

    skills = load_skills()                 # every skill under skills/, sorted by name
    skill = find_skill("triage-alert")

A skill is `skills/<name>/SKILL.md`: front matter with `name` and `description`, then
Markdown. The directory is the one beside `src/` in a source checkout; the environment
variable `TRAILGREP_SKILLS_DIR` names another. The server offers each skill as a prompt and
as a resource, so a client can load one without having the files.
"""

import os
import re
from typing import Any, Dict, List, Optional

import yaml

__all__ = ["Skill", "load_skills", "find_skill", "skills_dir", "parse_skill",
           "tool_names_in", "query_blocks"]

_NAME = re.compile(r"^[a-z0-9][a-z0-9-]{1,63}$")
_FENCE = re.compile(r"^```([A-Za-z0-9_-]*)\s*\n(.*?)^```\s*$", re.MULTILINE | re.DOTALL)
_CODE = re.compile(r"`([a-z][a-z0-9_]*)(?:\([^`]*\))?`")
MAX_SKILL_BYTES = 64 * 1024


class Skill(object):
    __slots__ = ("name", "description", "body", "path", "meta")

    def __init__(self, name: str, description: str, body: str, path: Optional[str],
                 meta: Dict[str, Any]):
        self.name = name
        self.description = description
        self.body = body
        self.path = path
        self.meta = meta

    @property
    def text(self) -> str:
        """The whole file as it is given to an agent."""
        return "---\nname: %s\ndescription: %s\n---\n\n%s" % (
            self.name, self.description, self.body.strip() + "\n")


def skills_dir() -> str:
    chosen = os.environ.get("TRAILGREP_SKILLS_DIR")
    if chosen:
        return chosen
    from trailgrep.core.resources import shipped_dir
    found = shipped_dir("skills")     # the checkout's folder, else the copy inside a wheel
    if found:
        return found
    here = os.path.dirname(os.path.abspath(__file__))
    return os.path.join(os.path.dirname(os.path.dirname(os.path.dirname(here))), "skills")


def parse_skill(text: str, path: Optional[str] = None) -> Skill:
    """A skill from file text. Raises ValueError saying what is wrong."""
    if not text.startswith("---"):
        raise ValueError("%s: a skill starts with front matter between --- lines" % path)
    parts = text.split("\n---", 1)
    if len(parts) != 2:
        raise ValueError("%s: the front matter is not closed with ---" % path)
    try:
        meta = yaml.safe_load(parts[0][3:])
    except yaml.YAMLError as err:
        raise ValueError("%s: the front matter is not YAML: %s" % (path, err))
    if not isinstance(meta, dict):
        raise ValueError("%s: the front matter must be a mapping" % path)
    name = meta.get("name")
    description = meta.get("description")
    if not isinstance(name, str) or not _NAME.match(name):
        raise ValueError("%s: `name` must be lower-case letters, digits and hyphens" % path)
    if not isinstance(description, str) or not description.strip():
        raise ValueError("%s: `description` is required" % path)
    body = parts[1].lstrip("\n")
    return Skill(name, " ".join(description.split()), body, path, meta)


def load_skills(directory: Optional[str] = None) -> List[Skill]:
    """Every readable skill in the directory. A missing directory gives an empty list; a
    broken file is skipped, because one bad skill must not hide the others."""
    root = directory or skills_dir()
    found = []  # type: List[Skill]
    try:
        names = sorted(os.listdir(root))
    except OSError:
        return found
    for name in names:
        path = os.path.join(root, name, "SKILL.md")
        try:
            if os.path.getsize(path) > MAX_SKILL_BYTES:
                continue
            with open(path, "r", encoding="utf-8") as handle:
                skill = parse_skill(handle.read(), path)
        except (OSError, ValueError):
            continue
        if skill.name == name:
            found.append(skill)
    return found


def find_skill(name: Any, directory: Optional[str] = None) -> Optional[Skill]:
    for skill in load_skills(directory):
        if skill.name == name:
            return skill
    return None


def query_blocks(text: str) -> List[str]:
    """The contents of every fenced block tagged `query`."""
    return [body.strip() for tag, body in _FENCE.findall(text) if tag == "query"]


def tool_names_in(text: str) -> List[str]:
    """Names written as `name` or `name(...)` in inline code that look like tool names
    (lower case with an underscore). The skill test checks each one exists."""
    outside = _FENCE.sub("", text)
    found = []  # type: List[str]
    for name in _CODE.findall(outside):
        if "_" in name and name not in found:
            found.append(name)
    return found
