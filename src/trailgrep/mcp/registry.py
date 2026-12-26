"""The tool table.

    @tool("count_by", title=..., description=..., permission="query:run",
          input_schema={...}, examples=[{...}])
    def count_by(ctx, args): ...

    all_tools()                 # every Tool, in a fixed order
    get_tool("count_by")        # one Tool or None

A tool's description and schema are what an agent reads to decide what to call and how,
so they are written as documentation, not as labels. Every tool has at least one example
of valid arguments; a test checks that each example validates against the schema.

`ToolError` is a failure the agent can fix: a query that does not parse, a time that is
not a time, an id that does not exist. It becomes a tool result with `isError: true` and
a `hint` that says what to do next. Anything else a handler raises is a server fault.
"""

from importlib import import_module
from typing import Any, Callable, Dict, List, Optional, Sequence

from . import schema as jsonschema

__all__ = ["Tool", "ToolError", "tool", "all_tools", "get_tool", "tool_names", "TOOL_MODULES",
           "READ_ONLY", "WRITES"]

#: Modules that define tools, in the order the tools are listed.
TOOL_MODULES = ("tools_context", "tools_search", "tools_entities", "tools_alerts",
                "tools_rules", "tools_hunt", "tools_usage")
#: The only tools that can change anything. A test holds this list to the tool table.
#: `backtest_rules` reads unless it is called with `open_alerts: true` by a caller
#: whose role may open alerts; a tool that can write is listed here whatever its default.
WRITES = ("propose_rule", "add_case_note", "backtest_rules")
READ_ONLY = True

_TOOLS = {}  # type: Dict[str, "Tool"]
_ORDER = []  # type: List[str]
_loaded = False


class ToolError(Exception):
    """A tool call the caller can correct. `hint` says how; `position` is the character
    offset of a query error; `code` is a short machine name."""

    def __init__(self, message: str, hint: Optional[str] = None, code: str = "invalid_request",
                 position: Optional[int] = None, **details: Any):
        Exception.__init__(self, message)
        self.message = message
        self.hint = hint
        self.code = code
        self.position = position
        self.details = details

    def to_dict(self) -> Dict[str, Any]:
        out = {"error": self.message, "code": self.code}  # type: Dict[str, Any]
        if self.position is not None:
            out["position"] = self.position
        out.update(self.details)
        if self.hint:
            out["hint"] = self.hint
        return out


class Tool(object):
    __slots__ = ("name", "title", "description", "input_schema", "examples", "permission",
                 "handler", "read_only", "limit")

    def __init__(self, name: str, title: str, description: str, input_schema: Dict[str, Any],
                 examples: Sequence[Dict[str, Any]], permission: Sequence[str],
                 handler: Callable[[Any, Dict[str, Any]], Dict[str, Any]], read_only: bool,
                 limit: Optional[int]):
        self.name = name
        self.title = title
        self.description = description
        self.input_schema = input_schema
        self.examples = list(examples)
        self.permission = tuple(permission)
        self.handler = handler
        self.read_only = read_only
        self.limit = limit

    def definition(self) -> Dict[str, Any]:
        """The entry in `tools/list`."""
        return {
            "name": self.name,
            "title": self.title,
            "description": self.description,
            "inputSchema": self.input_schema,
            "annotations": {
                "title": self.title,
                "readOnlyHint": self.read_only,
                "destructiveHint": False,
                "idempotentHint": self.read_only,
                "openWorldHint": False,
            },
        }


def tool(name: str, title: str, description: str, input_schema: Dict[str, Any],
         examples: Sequence[Dict[str, Any]], permission: Any = (), read_only: bool = True,
         limit: Optional[int] = None) -> Callable[[Callable[..., Any]], Callable[..., Any]]:
    """Register a tool. `permission` is one permission or several, all of which the
    caller needs. The schema is checked when the module loads."""
    permissions = (permission,) if isinstance(permission, str) else tuple(permission)
    full = dict(input_schema)
    full.setdefault("type", "object")
    full.setdefault("additionalProperties", False)
    jsonschema.check_schema(full)
    if not examples:
        raise ValueError("tool %s needs at least one example" % name)
    if read_only == (name in WRITES):
        raise ValueError("tool %s: read_only disagrees with the list of writing tools" % name)

    def register(handler: Callable[..., Any]) -> Callable[..., Any]:
        if name in _TOOLS:
            raise ValueError("tool %s is defined twice" % name)
        _TOOLS[name] = Tool(name, title, " ".join(description.split()), full, examples,
                            permissions, handler, read_only, limit)
        _ORDER.append(name)
        return handler
    return register


def _load() -> None:
    global _loaded
    if _loaded:
        return
    for module in TOOL_MODULES:
        import_module("." + module, __package__)
    _loaded = True


def all_tools() -> List[Tool]:
    _load()
    return [_TOOLS[name] for name in _ORDER]


def tool_names() -> List[str]:
    return [item.name for item in all_tools()]


def get_tool(name: Any) -> Optional[Tool]:
    _load()
    return _TOOLS.get(name) if isinstance(name, str) else None
