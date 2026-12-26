"""Shell completion for `trailgrep`, generated from the command tree.

    trailgrep completion bash     # a script for bash
    trailgrep completion zsh      # the same function, loaded through zsh's bashcompinit

The script completes commands and options. Where neither applies it falls back to file
names. It never calls `trailgrep`, so completion is instant and works with no server.
"""

from typing import Any, Dict, List, Tuple

from .parser import PROG, options_of, walk

__all__ = ["script", "words_by_path", "SHELLS"]

SHELLS = ("bash", "zsh")


def words_by_path(parser: Any) -> Dict[Tuple[str, ...], List[str]]:
    """What can follow each command: its subcommands, then its options."""
    children = {}  # type: Dict[Tuple[str, ...], List[str]]
    found = {}  # type: Dict[Tuple[str, ...], List[str]]
    for path, _, _ in walk(parser):
        if path:
            children.setdefault(path[:-1], []).append(path[-1])
    for path, command, _ in walk(parser):
        words = list(children.get(path, []))
        for action in options_of(command):
            for flag in action.option_strings:
                if flag.startswith("--") and flag not in words:
                    words.append(flag)
        for action in options_of(command):
            choices = getattr(action, "choices", None)
            if not action.option_strings and choices and not isinstance(choices, dict):
                words.extend(str(choice) for choice in choices if str(choice) not in words)
        found[path] = words
    return found


def _bash_function(parser: Any) -> str:
    table = words_by_path(parser)
    known = sorted(" ".join(path) for path in table if path)
    lines = [
        "_%s() {" % PROG,
        "    local cur path word i words",
        "    cur=\"${COMP_WORDS[COMP_CWORD]}\"",
        "    path=\"\"",
        "    for ((i = 1; i < COMP_CWORD; i++)); do",
        "        word=\"${COMP_WORDS[i]}\"",
        "        case \"${path:+$path }$word\" in",
        "            %s)" % "|".join("\"%s\"" % name for name in known),
        "                path=\"${path:+$path }$word\" ;;",
        "        esac",
        "    done",
        "    case \"$path\" in",
    ]
    for path in sorted(table):
        lines.append("        \"%s\") words=\"%s\" ;;" % (" ".join(path), " ".join(table[path])))
    lines += [
        "        *) words=\"\" ;;",
        "    esac",
        "    COMPREPLY=($(compgen -W \"$words\" -- \"$cur\"))",
        "}",
        "complete -o default -F _%s %s" % (PROG, PROG),
    ]
    return "\n".join(lines)


def script(shell: str, parser: Any) -> str:
    """The completion script for `shell` (`bash` or `zsh`)."""
    if shell not in SHELLS:
        raise ValueError("completion is written for: %s" % ", ".join(SHELLS))
    function = _bash_function(parser)
    if shell == "bash":
        head = ["# bash completion for %s." % PROG,
                "# Load it now:    source <(%s completion bash)" % PROG,
                "# Load it always: add that line to ~/.bashrc"]
    else:
        head = ["#compdef %s" % PROG,
                "# zsh completion for %s." % PROG,
                "# Load it now:    source <(%s completion zsh)" % PROG,
                "# Load it always: add that line to ~/.zshrc",
                "autoload -U +X compinit && compinit",
                "autoload -U +X bashcompinit && bashcompinit"]
    return "\n".join(head + [function]) + "\n"
