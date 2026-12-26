"""The pages under docs/site/ai: they exist, every query on them parses, the tool
reference names every tool and nothing else, the settings they name are the ones the code
reads, and the analyst page states the hosting and data-retention facts."""

import os
import re

import pytest
import yaml

from trailgrep.mcp.registry import all_tools, tool_names
from trailgrep.mcp.skills import load_skills, query_blocks
from trailgrep.query import parse

ROOT = os.path.dirname(os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
PAGES = os.path.join(ROOT, "docs", "site", "ai")
NAMES = ("index.md", "mcp.md", "tools.md", "ai-analyst.md", "skills.md", "safety.md")
_FENCE = re.compile(r"^```([a-z]*)\n(.*?)^```$", re.MULTILINE | re.DOTALL)
_ROW = re.compile(r"^\| `([a-z_]+)` \|", re.MULTILINE)


def page(name):
    with open(os.path.join(PAGES, name), "r", encoding="utf-8") as handle:
        return handle.read()


def body(name):
    return page(name).split("\n---\n", 1)[1]


def one_line(name):
    """The page with line breaks and quote markers folded, for sentence checks."""
    return " ".join(body(name).replace("\n> ", "\n").split())


@pytest.mark.parametrize("name", NAMES)
def test_page_has_front_matter_and_allowed_markdown(name):
    text = page(name)
    assert text.startswith("---\n")
    front = yaml.safe_load(text[4:].split("\n---\n", 1)[0])
    assert set(front) == {"title", "description", "order"}
    assert isinstance(front["order"], int) and front["description"].endswith(".")
    rest = body(name)
    assert rest.lstrip().startswith("# "), "a page starts with its title"
    assert "<br" not in rest and "<div" not in rest and "![" not in rest
    for language, _ in _FENCE.findall(rest):
        assert language in ("query", "yaml", "bash", "json", "python", "text"), language
    rest.encode("ascii")


def test_the_six_pages_are_the_whole_section_and_orders_differ():
    assert sorted(os.listdir(PAGES)) == sorted(NAMES)
    orders = [yaml.safe_load(page(name)[4:].split("\n---\n", 1)[0])["order"] for name in NAMES]
    assert len(set(orders)) == len(NAMES)


@pytest.mark.parametrize("name", NAMES)
def test_every_query_block_parses(name):
    for text in query_blocks(body(name)):
        parse(text)


def test_there_are_query_examples_to_check():
    assert sum(len(query_blocks(body(name))) for name in NAMES) >= 4


@pytest.mark.parametrize("name", NAMES)
def test_json_blocks_are_json(name):
    import json
    for language, text in _FENCE.findall(body(name)):
        if language == "json":
            json.loads(text)


def test_tools_page_lists_every_tool_and_no_other():
    text = body("tools.md")
    listed = _ROW.findall(text)
    assert sorted(listed) == sorted(tool_names()), "one table row per tool"
    assert "has %d tools" % len(tool_names()) in text
    for tool in all_tools():
        row = [line for line in text.splitlines() if line.startswith("| `%s` |" % tool.name)][0]
        for permission in tool.permission:
            assert "`%s`" % permission in row, (tool.name, permission)
        assert ("**Writes.**" in row) == (not tool.read_only), tool.name
        for argument in tool.input_schema.get("required", []):
            assert "`%s`" % argument in row, (tool.name, argument)


def test_tools_page_states_the_limits_the_code_enforces():
    from trailgrep.mcp import render, results
    text = body("tools.md")
    assert "{:,} bytes".format(render.DEFAULT_LIMIT) in text
    assert "{:,}".format(render.HARD_LIMIT) in text
    assert "%d characters" % render.LINE_CHARS in text
    assert "%d minutes" % (results.TTL_SECONDS // 60) in text


def test_pages_name_only_tools_that_exist():
    """A word in backticks that is spelled like a tool call must be a tool."""
    known = set(tool_names())
    verbs = ("get", "list", "run", "fetch", "count", "explain", "search", "add", "propose",
             "backtest", "translate", "top", "surrounding", "update", "delete", "close",
             "create", "set", "remove", "acknowledge", "assign", "promote")
    call = re.compile(r"`((?:%s)_[a-z_]+)`" % "|".join(verbs))
    seen = set()
    for name in NAMES:
        for word in call.findall(body(name)):
            assert word in known, "%s names `%s`, which is not a tool" % (name, word)
            seen.add(word)
    assert len(seen) >= 15


def test_skills_page_lists_the_skills_that_ship():
    text = body("skills.md")
    listed = re.findall(r"^\| `([a-z-]+)` \|", text, re.MULTILINE)
    assert sorted(listed) == sorted(skill.name for skill in load_skills())
    assert "ships ten skills" in text and len(listed) == 10


def test_settings_named_in_the_docs_are_read_by_the_code():
    documented = set()
    for name in NAMES:
        documented.update(re.findall(r"\b(TRAILGREP_[A-Z_]+[A-Z])\b", page(name)))
    source = ""
    for folder in ("agent", "mcp"):
        base = os.path.join(ROOT, "src", "trailgrep", folder)
        for file_name in sorted(os.listdir(base)):
            if file_name.endswith(".py"):
                with open(os.path.join(base, file_name), "r", encoding="utf-8") as handle:
                    source += handle.read()
    for variable in sorted(documented):
        assert variable in source, "%s is documented but nothing reads it" % variable
    # and the analyst's settings are all documented
    from trailgrep.agent import config
    with open(config.__file__, "r", encoding="utf-8") as handle:
        read = set(re.findall(r"\"(TRAILGREP_AGENT_[A-Z_]+)\"", handle.read()))
    assert read and read <= documented, sorted(read - documented)


def test_analyst_page_states_the_hosting_and_retention_facts():
    text = one_line("ai-analyst.md")
    for fact in (
        "Anthropic hosts the agent loop and the container where its tools run",
        "Managed Agents is in beta",
        "bills session runtime on top of tokens",
        "keeps session history until you delete it",
        "not eligible for Zero Data Retention or a HIPAA BAA",
        "the Messages API",
        "requires 30-day data retention",
        "claude-opus-5-5",
        "server-side-fallback-2026-07-01",
        "TRAILGREP_AGENT_FALLBACKS=off",
        "Async tools are on by default",
        "can add cost past the session budget",
        "TRAILGREP_AGENT_ASYNC_TOOLS=off",
        "ant auth login # or set ANTHROPIC_API_KEY, ant CLI: "
        "https://platform.claude.com/docs/en/cli-sdks-libraries/cli/quickstart",
        "must be reachable over HTTPS",
        "in your own terminal",
        "No live model call was made",
    ):
        assert fact in text, fact
    assert "never changes an alert's status" in text


def test_analyst_page_matches_the_code():
    from trailgrep.agent.config import DEFAULT_MODEL, AgentConfig
    from trailgrep.agent.service import MAX_QUESTION_CHARS
    text = body("ai-analyst.md")
    config = AgentConfig.from_env({}, sdk_present=True)
    assert "| `TRAILGREP_AGENT_MODEL` | `%s` |" % DEFAULT_MODEL in text
    assert "| `TRAILGREP_AGENT_MAX_STEPS` | `%d` |" % config.max_steps in text
    assert "| `TRAILGREP_AGENT_MAX_TOKENS` | `%d` |" % config.max_tokens in text
    assert "| `TRAILGREP_AGENT_MAX_SECONDS` | `%d` |" % config.max_seconds in text
    assert "| `TRAILGREP_AGENT_BUDGET_CENTS` | `%d` |" % config.budget_cents in text
    assert "{:,} characters".format(MAX_QUESTION_CHARS) in text
    assert config.status()["reason"] in text, "the page quotes the real reason"
    for route in ("POST /v1/agent/triage/{alert_id}", "POST /v1/agent/ask",
                  "GET /v1/agent/runs", "GET /v1/agent/runs/{id}", "GET /v1/agent/status"):
        assert "`%s`" % route in text
    recipe = os.path.join(ROOT, "src", "trailgrep", "agent", "recipe")
    for path in re.findall(r"`(agents/trailgrep-analyst/[a-z.]+|start_session\.py)`", text):
        assert os.path.isfile(os.path.join(recipe, path)), path


def test_safety_page_matches_the_code():
    from trailgrep.agent import guard, runner
    from trailgrep.agent.config import AgentConfig
    text = body("safety.md")
    config = AgentConfig.from_env({}, sdk_present=True)
    assert "| Model calls per run | %d |" % config.max_steps in text
    assert "| Tool calls in one model turn | %d |" % runner.MAX_TOOL_CALLS_PER_TURN in text
    assert guard.REMINDER in text
    for path in re.findall(r"`(tests/[a-z_/]+\.py)`", text):
        assert os.path.isfile(os.path.join(ROOT, path)), path
    assert "No live model call was made" in " ".join(text.split())


def test_mcp_page_matches_the_code():
    from trailgrep.mcp import jsonrpc, server
    from trailgrep.mcp.stdio import DEFAULT_API_URL
    text = body("mcp.md")
    for version in server.SUPPORTED_VERSIONS:
        assert "`%s`" % version in text
    assert DEFAULT_API_URL in text
    for code in (jsonrpc.PARSE_ERROR, jsonrpc.INVALID_REQUEST, jsonrpc.METHOD_NOT_FOUND,
                 jsonrpc.INVALID_PARAMS, jsonrpc.INTERNAL_ERROR, jsonrpc.HEADER_MISMATCH,
                 jsonrpc.UNSUPPORTED_VERSION):
        assert "`%d`" % code in text
    for method in ("server/discover", "initialize", "ping", "tools/list", "tools/call",
                   "resources/list", "resources/read", "prompts/list", "prompts/get",
                   "notifications/cancelled"):
        assert "`%s`" % method in text
    for name, _, _ in server._DOC_RESOURCES:
        assert "trailgrep://docs/%s" % name in text
