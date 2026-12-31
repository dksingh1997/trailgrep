"""Shared helpers for the tests of `deploy/` and `docs/site/getting-started/`.

Standard library plus PyYAML only. Three small parsers live here:

- a YAML loader that understands CloudFormation short-form tags (`!Ref`, `!Sub`, ...);
- a scanner for Terraform (HCL) files that finds blocks and attributes, which is enough
  to check variables and to pull IAM policy documents out of the modules;
- readers for the specs, so tests compare `deploy/` with `docs/spec/` and not with a
  second hand-written copy of the same facts.
"""

import os
import re
import sys
from typing import Any, Dict, Iterator, List, Optional, Set, Tuple

import yaml

ROOT = os.path.dirname(os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
DEPLOY = os.path.join(ROOT, "deploy")
DOCS = os.path.join(ROOT, "docs", "site", "getting-started")
SPEC = os.path.join(ROOT, "docs", "spec")

SKIP_DIRS = {".terraform", "__pycache__", ".git", "node_modules"}


def read(path: str) -> str:
    with open(path, encoding="utf-8") as handle:
        return handle.read()


def rel(path: str) -> str:
    return os.path.relpath(path, ROOT)


def walk(root: str, suffixes: Tuple[str, ...] = ()) -> List[str]:
    """Every file under `root` (sorted), optionally only those ending in `suffixes`."""
    found = []  # type: List[str]
    for folder, dirs, names in os.walk(root):
        dirs[:] = sorted(d for d in dirs if d not in SKIP_DIRS)
        for name in sorted(names):
            if not suffixes or name.endswith(suffixes):
                found.append(os.path.join(folder, name))
    return found


# ------------------------------------------------------------------------- specs

_VAR = re.compile(r"\bTRAILGREP_[A-Z][A-Z0-9_]*\b")


def spec_variables() -> Set[str]:
    """Every `TRAILGREP_*` variable that api.md or cli.md defines."""
    api = read(os.path.join(SPEC, "api.md"))
    cli = read(os.path.join(SPEC, "cli.md"))
    names = set(_VAR.findall(api)) | set(_VAR.findall(cli))
    # api.md section 6 lists the names without the prefix: "all prefixed `TRAILGREP_`:
    # `DATA_DIR`, `ENGINE_URL` (default ...), ...".
    section = api.split("## 6. Configuration", 1)
    if len(section) == 2:
        body = section[1].split("\n## ", 1)[0]
        for token in re.findall(r"`([A-Z][A-Z0-9_]*)`", body):
            if not token.startswith("TRAILGREP"):
                names.add("TRAILGREP_" + token)
    names.discard("TRAILGREP_")
    return names


def server_variables() -> Set[str]:
    """Every `TRAILGREP_*` variable the server reads: one per setting, the secrets, the file.

    Read from `trailgrep.server.config`, so a setting the server gains (TLS, rate limits,
    the metrics token) may be named in `deploy/` without a second list to keep in step.
    """
    src = os.path.join(ROOT, "src")
    if src not in sys.path:
        sys.path.insert(0, src)
    from trailgrep.server import config
    names = set("TRAILGREP_" + name.upper() for name in config.SETTINGS)
    names |= set("TRAILGREP_" + name.upper() for name in config._SECRET_NAMES)
    names.add("TRAILGREP_CONFIG")
    return names


#: Variables that are not settings of the server: the chunk engine, the object stores
#: and the nodes of a deployment on several machines read them themselves. Each is
#: listed with the module that reads it (`tests/deploy/test_deploy_hygiene.py` checks).
ENGINE_VARIABLES = {
    "TRAILGREP_CLUSTER_TLS_CERT": "trailgrep/cluster/transport.py",
    "TRAILGREP_CLUSTER_TLS_KEY": "trailgrep/cluster/transport.py",
    "TRAILGREP_CLUSTER_REQUIRE_TLS": "trailgrep/cluster/transport.py",
    "TRAILGREP_NODE_METRICS_LISTEN": "trailgrep/cluster/telemetry.py",
    "TRAILGREP_CLUSTER_KEY": "trailgrep/cluster/__init__.py",
    "TRAILGREP_CHUNK_SEARCH_NODES": "trailgrep/cluster/__init__.py",
    "TRAILGREP_CHUNK_SEARCH_NODE_TIMEOUT": "trailgrep/cluster/remotefan.py",
    "TRAILGREP_CHUNK_SEARCH_NODE_CONNECT_TIMEOUT": "trailgrep/cluster/remotefan.py",
    "TRAILGREP_CHUNK_SEARCH_NODE_PROBE_SECONDS": "trailgrep/cluster/remotefan.py",
    "TRAILGREP_CHUNK_SEARCH_NODE_HEDGE_SECONDS": "trailgrep/cluster/remotefan.py",
    "TRAILGREP_CHUNK_SCAN_WORKERS": "trailgrep/engine/chunk/fanout.py",
    "TRAILGREP_CHUNK_CACHE_DIR": "trailgrep/engine/chunk/remote.py",
    "TRAILGREP_CHUNK_CACHE_BYTES": "trailgrep/engine/chunk/remote.py",
    "TRAILGREP_INGEST_ALL_FILES": "trailgrep/cli/commands/node.py",
    "TRAILGREP_S3_ENDPOINT": "trailgrep/objstore/__init__.py",
    "TRAILGREP_S3_REGION": "trailgrep/objstore/__init__.py",
    "TRAILGREP_S3_ADDRESSING_STYLE": "trailgrep/objstore/__init__.py",
}


def known_variables() -> Set[str]:
    """What a file under `deploy/` may name: the specs' variables, the server's, and
    the ones the engine and the nodes read themselves."""
    return spec_variables() | server_variables() | set(ENGINE_VARIABLES)


def used_variables(text: str) -> Set[str]:
    return set(_VAR.findall(text))


def cli_commands() -> Set[str]:
    """First words of every command in the cli.md table: `serve`, `doctor`, `rules`, ..."""
    cli = read(os.path.join(SPEC, "cli.md"))
    return set(re.findall(r"`trailgrep ([a-z][a-z-]*)", cli))


def cli_subcommands() -> Dict[str, Set[str]]:
    """Map of command to the sub-commands cli.md names, e.g. rules -> {validate, test, ...}."""
    cli = read(os.path.join(SPEC, "cli.md"))
    found = {}  # type: Dict[str, Set[str]]
    for command, rest in re.findall(r"`trailgrep ([a-z][a-z-]*)((?: [a-z|\\-]+)*)", cli):
        subs = found.setdefault(command, set())
        words = rest.split()
        if words:
            for word in words[0].replace("\\|", "|").split("|"):
                if word:
                    subs.add(word)
    return found


def api_paths() -> Set[str]:
    """Every URL path that api.md names, such as `/healthz` and `/v1/query`."""
    api = read(os.path.join(SPEC, "api.md"))
    return set(re.findall(r"(/(?:v1|healthz|mcp|services)[A-Za-z0-9_/{}-]*)", api))


def spec_default_port(name: str) -> int:
    """Default port of `LISTEN` or `ENGINE_URL` as written in api.md section 6. For
    `ENGINE_URL` it is the port of the Quickwit address, which the text names first."""
    api = read(os.path.join(SPEC, "api.md"))
    match = re.search(r"`%s` \(default\s+`[^`]*?:(\d+)`[^)]*\)" % re.escape(name), api)
    if not match:
        raise AssertionError("api.md does not state a default for %s" % name)
    return int(match.group(1))


# ---------------------------------------------------------------- CloudFormation

CFN_TAGS = (
    "Ref", "Sub", "GetAtt", "Join", "If", "Equals", "Not", "And", "Or", "Select", "Split",
    "FindInMap", "ImportValue", "Base64", "Cidr", "GetAZs", "Condition", "Transform",
    "Length", "ToJsonString",
)

PSEUDO_PARAMETERS = {
    "AWS::AccountId", "AWS::NotificationARNs", "AWS::NoValue", "AWS::Partition",
    "AWS::Region", "AWS::StackId", "AWS::StackName", "AWS::URLSuffix",
}


class CfnLoader(yaml.SafeLoader):
    """SafeLoader plus the CloudFormation short-form tags, turned into the long form."""


def _cfn_constructor(tag: str):
    key = tag if tag in ("Ref", "Condition") else "Fn::" + tag

    def construct(loader: yaml.Loader, node: yaml.Node) -> Dict[str, Any]:
        if isinstance(node, yaml.ScalarNode):
            value = loader.construct_scalar(node)  # type: Any
            if tag == "GetAtt" and isinstance(value, str):
                value = value.split(".", 1)
        elif isinstance(node, yaml.SequenceNode):
            value = loader.construct_sequence(node, deep=True)
        else:
            value = loader.construct_mapping(node, deep=True)
        return {key: value}

    return construct


for _tag in CFN_TAGS:
    CfnLoader.add_constructor("!" + _tag, _cfn_constructor(_tag))


def cfn_load(text: str) -> Any:
    return yaml.load(text, Loader=CfnLoader)  # noqa: S506 - CfnLoader is a SafeLoader


def is_cloudformation(path: str) -> bool:
    return os.sep + "cloudformation" + os.sep in path and path.endswith((".yaml", ".yml"))


def walk_nodes(node: Any, path: Tuple[Any, ...] = ()) -> Iterator[Tuple[Tuple[Any, ...], Any]]:
    """Yield `(path, value)` for every node of a parsed YAML or JSON document."""
    yield path, node
    if isinstance(node, dict):
        for key, value in node.items():
            for item in walk_nodes(value, path + (key,)):
                yield item
    elif isinstance(node, list):
        for index, value in enumerate(node):
            for item in walk_nodes(value, path + (index,)):
                yield item


_SUB_VAR = re.compile(r"\$\{([^!}][^}]*)\}")


def cfn_references(template: Dict[str, Any]) -> List[Tuple[str, str, Tuple[Any, ...]]]:
    """Every reference in a template as `(kind, target, path)`.

    Kinds: `ref` (parameter, resource or pseudo parameter), `att` (resource), `condition`.
    `${Name}` and `${Name.Attr}` inside `Fn::Sub` strings are included; names bound in
    the second argument of a two-argument `Fn::Sub` are not.
    """
    found = []  # type: List[Tuple[str, str, Tuple[Any, ...]]]
    for path, node in walk_nodes(template):
        if not isinstance(node, dict):
            continue
        if "Ref" in node and len(node) == 1 and isinstance(node["Ref"], str):
            found.append(("ref", node["Ref"], path))
        if "Fn::GetAtt" in node and len(node) == 1:
            target = node["Fn::GetAtt"]
            if isinstance(target, str):
                target = target.split(".", 1)
            found.append(("att", str(target[0]), path))
        if "Fn::Sub" in node and len(node) == 1:
            value = node["Fn::Sub"]
            bound = set()  # type: Set[str]
            if isinstance(value, list):
                bound = set((value[1] or {}).keys()) if len(value) > 1 else set()
                value = value[0]
            for name in _SUB_VAR.findall(str(value)):
                name = name.strip()
                if name in bound:
                    continue
                if "." in name and not name.startswith("AWS::"):
                    found.append(("att", name.split(".", 1)[0], path))
                else:
                    found.append(("ref", name, path))
        if "Fn::If" in node and len(node) == 1 and isinstance(node["Fn::If"], list):
            found.append(("condition", str(node["Fn::If"][0]), path))
        if "Condition" in node and isinstance(node["Condition"], str):
            # Either the Condition key of a resource or output, or `!Condition Name`
            # inside Conditions or Rules. Other `Condition` keys are not references: an
            # IAM condition block is a mapping, and an ECS container dependency has
            # `Condition: HEALTHY`.
            declared = len(path) == 2 and path[0] in ("Resources", "Outputs")
            short_tag = len(node) == 1 and path[:1] in (("Conditions",), ("Rules",))
            if declared or short_tag:
                found.append(("condition", node["Condition"], path))
        depends = node.get("DependsOn") if len(path) == 2 and path[0] == "Resources" else None
        if isinstance(depends, str):
            found.append(("att", depends, path))
        elif isinstance(depends, list):
            found.extend(("att", str(item), path) for item in depends)
    return found


# --------------------------------------------------------------------- IAM

def as_list(value: Any) -> List[Any]:
    if value is None:
        return []
    return list(value) if isinstance(value, (list, tuple)) else [value]


def policy_documents(node: Any) -> List[Tuple[Tuple[Any, ...], Dict[str, Any]]]:
    """Every mapping with a `Statement` key inside a parsed document."""
    return [(path, value) for path, value in walk_nodes(node)
            if isinstance(value, dict) and "Statement" in value]


def flatten_strings(node: Any) -> List[str]:
    """Every string anywhere inside a node, including mapping keys of intrinsics."""
    found = []  # type: List[str]
    for _, value in walk_nodes(node):
        if isinstance(value, str):
            found.append(value)
    return found


# --------------------------------------------------------------------- HCL

class HclError(AssertionError):
    pass


def hcl_scan(text: str) -> Tuple[str, str]:
    """Return `(code, structure)`, both the same length as `text`.

    `code` has comments blanked out. `structure` also has the contents of string
    literals and heredocs blanked, so brackets in it are real syntax. Interpolations
    (`${...}`) inside strings count as syntax and are kept in `structure`.
    """
    code = list(text)
    structure = list(text)
    stack = []  # type: List[List[Any]]  # ["str"] or ["interp", depth]
    index = 0
    size = len(text)

    def blank(target: List[str], start: int, end: int) -> None:
        for position in range(start, min(end, size)):
            if target[position] != "\n":
                target[position] = " "

    while index < size:
        char = text[index]
        mode = stack[-1][0] if stack else "code"
        if mode == "str":
            if char == "\\":
                blank(structure, index, index + 2)
                index += 2
                continue
            if char == '"':
                stack.pop()
                index += 1
                continue
            if char in "$%" and text[index:index + 2] in ("${", "%{"):
                if text[index - 1:index] == char:  # `$${` is an escaped literal
                    blank(structure, index, index + 2)
                    index += 2
                    continue
                stack.append(["interp", 1])
                blank(structure, index, index + 1)
                index += 2
                continue
            if char == "\n":
                raise HclError("string literal runs past the end of a line at offset %d" % index)
            blank(structure, index, index + 1)
            index += 1
            continue
        # code or interpolation
        if char == '"':
            stack.append(["str"])
            index += 1
            continue
        if mode == "interp":
            if char == "{":
                stack[-1][1] += 1
            elif char == "}":
                stack[-1][1] -= 1
                if stack[-1][1] == 0:
                    stack.pop()
            index += 1
            continue
        if char == "#" or text[index:index + 2] == "//":
            end = text.find("\n", index)
            end = size if end < 0 else end
            blank(code, index, end)
            blank(structure, index, end)
            index = end
            continue
        if text[index:index + 2] == "/*":
            end = text.find("*/", index + 2)
            end = size if end < 0 else end + 2
            blank(code, index, end)
            blank(structure, index, end)
            index = end
            continue
        if text[index:index + 2] == "<<":
            match = re.match(r"<<-?([A-Za-z_][A-Za-z0-9_]*)[ \t]*\n", text[index:])
            if match:
                word = match.group(1)
                body_start = index + match.end()
                close = re.search(r"(?m)^[ \t]*%s[ \t]*$" % re.escape(word), text[body_start:])
                if not close:
                    raise HclError("heredoc <<%s is never closed" % word)
                end = body_start + close.end()
                blank(structure, index, end)
                index = end
                continue
        index += 1
    if stack:
        raise HclError("unterminated string or interpolation")
    return "".join(code), "".join(structure)


_PAIRS = {"{": "}", "[": "]", "(": ")"}


def hcl_check_balanced(text: str) -> None:
    """Raise HclError unless every bracket outside strings and comments is matched."""
    _, structure = hcl_scan(text)
    stack = []  # type: List[Tuple[str, int]]
    line = 1
    for char in structure:
        if char == "\n":
            line += 1
        elif char in _PAIRS:
            stack.append((char, line))
        elif char in _PAIRS.values():
            if not stack:
                raise HclError("line %d: unexpected %r" % (line, char))
            opener, opened = stack.pop()
            if _PAIRS[opener] != char:
                raise HclError("line %d: %r closes %r from line %d" % (line, char, opener, opened))
    if stack:
        raise HclError("line %d: %r is never closed" % (stack[-1][1], stack[-1][0]))


def _matching(structure: str, start: int) -> int:
    """Offset of the bracket that closes the one at `start`."""
    depth = 0
    for index in range(start, len(structure)):
        char = structure[index]
        if char in _PAIRS:
            depth += 1
        elif char in _PAIRS.values():
            depth -= 1
            if depth == 0:
                return index
    raise HclError("bracket at offset %d is never closed" % start)


class HclBlock(object):
    """One block: `type "label" "label" { body }`."""

    def __init__(self, kind: str, labels: List[str], text: str, structure: str,
                 start: int, end: int, line: int) -> None:
        self.kind = kind
        self.labels = labels
        self._text = text
        self._structure = structure
        self.start = start  # first offset inside the braces
        self.end = end  # offset of the closing brace
        self.line = line

    @property
    def body(self) -> str:
        return self._text[self.start:self.end]

    def blocks(self, kind: Optional[str] = None) -> List["HclBlock"]:
        found = _blocks(self._text, self._structure, self.start, self.end)
        return [block for block in found if kind is None or block.kind == kind]

    def attrs(self) -> Dict[str, str]:
        return _attrs(self._text, self._structure, self.start, self.end)

    def __repr__(self) -> str:
        return "HclBlock(%s %s, line %d)" % (self.kind, " ".join(self.labels), self.line)


_HEAD = re.compile(r'[ \t]*([A-Za-z_][A-Za-z0-9_-]*)((?:[ \t]+"[^"\n]*")*)[ \t]*\{')
_ATTR = re.compile(r"[ \t]*([A-Za-z_][A-Za-z0-9_-]*)[ \t]*=(?!=)[ \t]*")


def _line_starts(structure: str, start: int, end: int) -> Iterator[int]:
    """Offsets in [start, end) that begin a line at bracket depth zero."""
    depth = 0
    at_line_start = True
    for index in range(start, end):
        char = structure[index]
        if at_line_start and depth == 0 and char not in " \t\n":
            yield index
        if char == "\n":
            at_line_start = True
            continue
        if char not in " \t":
            at_line_start = False
        if char in _PAIRS:
            depth += 1
        elif char in _PAIRS.values():
            depth -= 1


def _blocks(text: str, structure: str, start: int, end: int) -> List[HclBlock]:
    found = []  # type: List[HclBlock]
    for offset in _line_starts(structure, start, end):
        line_start = text.rfind("\n", 0, offset) + 1
        match = _HEAD.match(text, line_start)
        if not match or match.start(1) != offset:
            continue
        brace = match.end() - 1
        if structure[brace] != "{":
            continue
        close = _matching(structure, brace)
        labels = re.findall(r'"([^"\n]*)"', match.group(2))
        found.append(HclBlock(match.group(1), labels, text, structure, brace + 1, close,
                              text.count("\n", 0, offset) + 1))
    return found


def _attrs(text: str, structure: str, start: int, end: int) -> Dict[str, str]:
    found = {}  # type: Dict[str, str]
    for offset in _line_starts(structure, start, end):
        line_start = text.rfind("\n", 0, offset) + 1
        match = _ATTR.match(text, line_start)
        if not match or match.start(1) != offset:
            continue
        # The value runs to the first newline at bracket depth zero.
        depth = 0
        index = match.end()
        while index < end:
            char = structure[index]
            if char in _PAIRS:
                depth += 1
            elif char in _PAIRS.values():
                depth -= 1
            elif char == "\n" and depth <= 0:
                break
            index += 1
        found[match.group(1)] = text[match.end():index].strip()
    return found


def hcl_blocks(text: str) -> List[HclBlock]:
    """Top-level blocks of a Terraform file."""
    code, structure = hcl_scan(text)
    return _blocks(code, structure, 0, len(code))


def hcl_string(expr: str) -> Optional[str]:
    """The value of a plain string literal (no interpolation), else None."""
    match = re.match(r'^"((?:[^"\\$%]|\\.)*)"$', expr.strip())
    return match.group(1) if match else None


def hcl_list_items(expr: str) -> Optional[List[str]]:
    """Split a `[a, b, c]` literal into the source text of its items, else None."""
    expr = expr.strip()
    if not (expr.startswith("[") and expr.endswith("]")):
        return None
    _, structure = hcl_scan(expr)
    if _matching(structure, 0) != len(expr) - 1:
        return None
    if re.match(r"\[\s*for\b", expr):
        return None
    items = []  # type: List[str]
    depth = 0
    start = 1
    for index in range(1, len(expr) - 1):
        char = structure[index]
        if char in _PAIRS:
            depth += 1
        elif char in _PAIRS.values():
            depth -= 1
        elif char == "," and depth == 0:
            items.append(expr[start:index].strip())
            start = index + 1
    items.append(expr[start:len(expr) - 1].strip())
    return [item for item in items if item]


def hcl_string_list(expr: str) -> Optional[List[str]]:
    """A list literal made only of plain strings, as Python strings; else None."""
    items = hcl_list_items(expr)
    if items is None:
        return None
    values = [hcl_string(item) for item in items]
    if any(value is None for value in values):
        return None
    return [value for value in values if value is not None]
