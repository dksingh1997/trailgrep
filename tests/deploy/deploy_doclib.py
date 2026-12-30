"""Helpers for the tests that read the Getting started pages and the READMEs.

Markdown is read with a small scanner, not a full parser: front matter, fenced code
blocks with their language tag, and the prose lines between them. Shell blocks are split
into logical commands and here-documents. The command-line spec is parsed into commands,
sub-commands and flags so that every `trailgrep` command shown in a page can be checked.
"""

import os
import re
import sys
from typing import Any, Dict, List, Optional, Set, Tuple

import yaml

import deploy_testlib as lib

PAGE_NAMES = (
    "index.md", "local-quick-start.md", "docker.md", "aws-setup.md", "aws-cloudformation.md",
    "aws-terraform.md", "aws-manual-cli.md", "aws-troubleshooting.md", "first-source.md",
    "validate.md", "upgrade-and-backup.md", "sizing.md", "demo-data.md",
)
#: Pages whose queries run on the demo data and not on the CloudTrail samples.
#: `tests/demo/test_demo_docs.py` runs every one of them on a seeded demo.
DEMO_PAGES = ("demo-data.md",)
#: Pages the section's landing page does not link yet: the page of the site that does,
#: relative to the section's folder. An entry goes away when index.md gains the link.
LINKED_FROM = {"demo-data.md": "../index.md"}
FENCE_TAGS = {"query", "yaml", "bash", "json", "python", "text"}
_FENCE = re.compile(r"^(\s*)(`{3,})\s*([A-Za-z0-9_+-]*)\s*$")


def page(name: str) -> str:
    return os.path.join(lib.DOCS, name)


def readmes() -> List[str]:
    return [path for path in lib.walk(lib.DEPLOY) if os.path.basename(path) == "README.md"]


class Block(object):
    """One fenced code block: language tag, 1-based line of its first content line, text."""

    def __init__(self, lang: str, line: int, text: str, indent: int) -> None:
        self.lang = lang
        self.line = line
        self.text = text
        self.indent = indent

    def __repr__(self) -> str:
        return "Block(%s, line %d)" % (self.lang, self.line)


class Page(object):
    """A Markdown file split into front matter, code blocks and prose lines."""

    def __init__(self, path: str) -> None:
        self.path = path
        self.name = lib.rel(path)
        self.text = lib.read(path)
        lines = self.text.split("\n")
        self.front = None  # type: Optional[Dict[str, Any]]
        start = 0
        if lines and lines[0].strip() == "---":
            for index in range(1, len(lines)):
                if lines[index].strip() == "---":
                    self.front = yaml.safe_load("\n".join(lines[1:index]))
                    start = index + 1
                    break
        self.blocks = []  # type: List[Block]
        self.prose = []  # type: List[Tuple[int, str]]
        fence = None  # type: Optional[str]
        lang, first, indent = "", 0, 0
        buffer = []  # type: List[str]
        for index in range(start, len(lines)):
            line = lines[index]
            match = _FENCE.match(line)
            if fence is None:
                if match:
                    indent, fence, lang = len(match.group(1)), match.group(2), match.group(3)
                    first, buffer = index + 2, []
                else:
                    self.prose.append((index + 1, line))
            elif match and not match.group(3) and len(match.group(2)) >= len(fence):
                self.blocks.append(Block(lang, first, "\n".join(buffer), indent))
                fence = None
            else:
                buffer.append(line)
        self.unclosed = fence is not None

    def of(self, lang: str) -> List[Block]:
        return [block for block in self.blocks if block.lang == lang]

    def prose_text(self) -> str:
        return "\n".join(line for _, line in self.prose)


def pages() -> List[Page]:
    return [Page(page(name)) for name in PAGE_NAMES if os.path.isfile(page(name))]


# ------------------------------------------------------------------- shell

_HEREDOC = re.compile(r"<<-?\s*(['\"]?)([A-Za-z_][A-Za-z0-9_]*)\1")


class Heredoc(object):
    def __init__(self, command: str, body: str, quoted: bool) -> None:
        self.command = command
        self.body = body
        self.quoted = quoted

    @property
    def target(self) -> str:
        """The file a `cat > file <<EOF` here-document writes, or an empty string."""
        match = re.search(r">\s*([A-Za-z0-9._/-]+)", self.command)
        return match.group(1) if match else ""


def shell_parts(text: str) -> Tuple[List[str], List[Heredoc]]:
    """Split a shell block into logical commands and here-documents.

    Lines joined by a trailing backslash become one command. Comment lines are dropped.
    A command that spans lines inside single quotes (a jq program) stays one command.
    """
    commands = []  # type: List[str]
    heredocs = []  # type: List[Heredoc]
    lines = text.split("\n")
    index = 0
    current = ""
    while index < len(lines):
        line = lines[index]
        index += 1
        if not current and (not line.strip() or line.lstrip().startswith("#")):
            continue
        current = (current + "\n" + line) if current else line
        if line.rstrip().endswith("\\"):
            current = current.rstrip()[:-1].rstrip() + " "
            continue
        if current.count("'") % 2 == 1 and index < len(lines):
            continue  # inside a multi-line single-quoted string
        marker = _HEREDOC.search(current)
        if marker:
            body = []  # type: List[str]
            while index < len(lines) and lines[index].strip() != marker.group(2):
                body.append(lines[index])
                index += 1
            index += 1
            heredocs.append(Heredoc(current.strip(), "\n".join(body), bool(marker.group(1))))
        commands.append(re.sub(r"[ \t]+", " ", current.strip()))
        current = ""
    if current.strip():
        commands.append(current.strip())
    return commands, heredocs


def shell_of(target: Page) -> Tuple[List[str], List[Heredoc]]:
    commands = []  # type: List[str]
    heredocs = []  # type: List[Heredoc]
    for block in target.of("bash"):
        found_commands, found_heredocs = shell_parts(block.text)
        commands.extend(found_commands)
        heredocs.extend(found_heredocs)
    return commands, heredocs


def render_heredoc(body: str, values: Optional[Dict[str, str]] = None) -> str:
    """What the shell writes for an unquoted here-document: `${NAME}` and `$NAME` filled in.

    Unknown variables get a stand-in of the right shape, so that JSON stays valid.
    """
    values = values or {}

    def fill(match: "re.Match[str]") -> str:
        name = match.group(1) or match.group(2)
        return values.get(name, "value-of-%s" % name.lower())

    return re.sub(r"\$\{([A-Za-z_][A-Za-z0-9_]*)\}|\$([A-Za-z_][A-Za-z0-9_]*)", fill, body)


# ------------------------------------------------------------- command line

GLOBAL_FLAGS = {"--json", "--data-dir", "--engine-url", "--api-url", "--api-key", "--help"}


#: Commands the `trailgrep` command has that `docs/spec/cli.md` does not list yet. A page may
#: show them; their flags are read from the command-line parser itself.
BEYOND_SPEC = ("backup", "restore")
#: The flags of those commands when the parser cannot be built (another package's command
#: module failing to import must not fail the documentation tests).
_BEYOND_SPEC_FLAGS = {"backup": {"--every", "--force"},
                      "restore": {"--force", "--check", "--credentials-as-of-backup"}}


def beyond_spec() -> Dict[str, Set[str]]:
    """`{command: its flags}` for each command in `BEYOND_SPEC` that the parser has."""
    src = os.path.join(lib.ROOT, "src")
    if src not in sys.path:
        sys.path.insert(0, src)
    try:
        from trailgrep.cli import parser as cli_parser
        tree = cli_parser.build_parser()

        def long_flags(command: object) -> Set[str]:
            flags = set()  # type: Set[str]
            for option in cli_parser.options_of(command):
                flags.update(text for text in option.option_strings
                             if text.startswith("--"))
            return flags

        # Every command repeats the options of the root (`--json`, `--debug`, ...); only
        # what a command adds itself is its own.
        shared = long_flags(tree) | GLOBAL_FLAGS
        found = {}  # type: Dict[str, Set[str]]
        for path, command, _ in cli_parser.walk(tree):
            if len(path) == 1 and path[0] in BEYOND_SPEC:
                found[path[0]] = long_flags(command) - shared
        return found
    except Exception:  # noqa: BLE001 - see _BEYOND_SPEC_FLAGS
        return dict((name, set(flags)) for name, flags in _BEYOND_SPEC_FLAGS.items())


class CliSpec(object):
    """Commands, sub-commands and flags that `docs/spec/cli.md` defines, and the commands
    of `BEYOND_SPEC`, which the command line has and the spec does not list yet."""

    def __init__(self) -> None:
        text = lib.read(os.path.join(lib.SPEC, "cli.md"))
        self.subcommands = {}  # type: Dict[str, Set[str]]
        self.flags = {}  # type: Dict[str, Set[str]]
        for span in re.findall(r"`(trailgrep [^`]+)`", text):
            words = span.replace("\\|", "|").split(" ", 2)
            command = words[1]
            rest = words[2] if len(words) > 2 else ""
            subs = self.subcommands.setdefault(command, set())
            self.flags.setdefault(command, set()).update(re.findall(r"--[a-z][a-z-]*", rest))
            if re.match(r"[a-z]", rest):
                for piece in rest.split("|"):
                    first = piece.strip().split(" ")[0] if piece.strip() else ""
                    if re.match(r"^[a-z][a-z-]*$", first):
                        subs.add(first)
        for command, flags in beyond_spec().items():
            if command not in self.subcommands:
                self.subcommands[command] = set()
                self.flags[command] = set(flags)
        self.commands = set(self.subcommands)

    def check(self, command_line: str) -> List[str]:
        """Problems with one `trailgrep ...` command line; an empty list when it is fine."""
        words = split_words(command_line)
        if not words or words[0] != "trailgrep":
            return ["not a trailgrep command: %s" % command_line]
        if len(words) < 2:
            return ["no command: %s" % command_line]
        command = words[1]
        if command not in self.commands:
            return ["unknown command `%s`" % command]
        problems = []  # type: List[str]
        rest = words[2:]
        subs = self.subcommands[command]
        if subs:
            if not rest or rest[0] not in subs:
                problems.append("`trailgrep %s` needs one of: %s" % (command, ", ".join(sorted(subs))))
        allowed = self.flags[command] | GLOBAL_FLAGS
        for word in rest:
            if word.startswith("--"):
                flag = word.split("=", 1)[0]
                if flag not in allowed:
                    problems.append("`trailgrep %s` has no flag %s" % (command, flag))
        return problems


def split_words(command_line: str) -> List[str]:
    """Split a command line into words; a quoted string is one word and never a flag."""
    words = []  # type: List[str]
    for match in re.finditer(r"'[^']*'|\"[^\"]*\"|\S+", command_line):
        word = match.group(0)
        words.append("<quoted>" if word[0] in "'\"" else word)
    return words


def trailgrep_commands(target: Page) -> List[str]:
    """Every `trailgrep ...` command line in the page's shell blocks."""
    found = []  # type: List[str]
    commands, _ = shell_of(target)
    for command in commands:
        for line in command.split("\n"):
            line = line.strip()
            marker = "docker compose exec trailgrep trailgrep "
            if line.startswith("trailgrep "):
                found.append(line)
            elif marker in line:
                found.append("trailgrep " + line.split(marker, 1)[1])
    return found


# ---------------------------------------------------------------- tables

def table_rows(text: str) -> List[List[str]]:
    """Cells of every Markdown table row in `text`, header and separator rows included."""
    rows = []  # type: List[List[str]]
    for line in text.split("\n"):
        line = line.strip()
        if line.startswith("|") and line.endswith("|"):
            rows.append([cell.strip() for cell in line[1:-1].split("|")])
    return rows


def code_spans(text: str) -> List[str]:
    return re.findall(r"`([^`\n]+)`", text)
