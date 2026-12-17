"""One place for each family's isolation switches, used by both runners (ask.py and runner.py).

A security fix made here reaches every path that launches a guest: free-form rounds, the table,
plan reviews, builds and inspections. tests/test_providers.py checks both runners against these
constants, so the two cannot drift apart again.

Each switch here was chosen from the CLI's own documentation and Council's live checks; see the
seat cards for what was verified on which version.
"""
from __future__ import annotations

import json

# ---------------------------------------------------------------- codex
# Features that act outside the shell sandbox. Council's plan-bound runner switched off only the
# first three, so a "read-only" plan review could still drive a browser or the computer.
CODEX_OFF_FEATURES = ("apps", "plugins", "hooks", "multi_agent", "computer_use", "browser_use")
# The built-in web search: off unless research was asked for. `tools.web_search` is the older key.
CODEX_WEB_OFF = ("-c", 'web_search="disabled"', "-c", "tools.web_search=false")

# The guest's shell gets only core variables (PATH, HOME, ...), never the keys and tokens in the
# environment Round Table was started with (in CI that includes the model API keys).
CODEX_CORE_ENV = ("-c", 'shell_environment_policy.inherit="core"')


def codex_core_env() -> list[str]:
    return list(CODEX_CORE_ENV)


def codex_feature_flags() -> list[str]:
    out = []
    for feature in CODEX_OFF_FEATURES:
        out += ["--disable", feature]
    return out


def codex_web_off() -> list[str]:
    return list(CODEX_WEB_OFF)


def codex_mcp_off(names) -> list[str]:
    out = []
    for name in names:
        out += ["-c", f"mcp_servers.{name}.enabled=false"]
    return out


# ---------------------------------------------------------------- claude
CLAUDE_READ_TOOLS = ("Read", "Glob", "Grep")
CLAUDE_WEB_TOOLS = ("WebSearch", "WebFetch")
CLAUDE_EMPTY_MCP = json.dumps({"mcpServers": {}}, separators=(",", ":"))


def claude_tools(*, write: bool = False, web: bool = False, shell: bool = False) -> str:
    tools = list(CLAUDE_READ_TOOLS)
    if web:
        tools += CLAUDE_WEB_TOOLS
    if write:
        tools += ["Edit", "Write"]
    if shell:
        tools.append("Bash")
    return ",".join(tools)


# ---------------------------------------------------------------- gemini (agy)
GEMINI_NO_NETWORK = ("read_url(*)", "execute_url(*)", "download_url(*)")
# Antigravity's built-in web search (search_web) has no deny rule: checked live on agy 1.5.32, Windows,
# 2026-12-17. Neither search_web(*) nor search_web in permissions.deny stopped it, toolPermission
# "strict" refused allowed reads too, and a read round told not to search still searched. So a
# gemini round always has a way out to the network: a search query.
GEMINI_SEARCH_WARNING = ("Antigravity's web search (search_web) cannot be turned off, so the gemini seat can send "
                         "search queries out even in a read round. A query can carry text from what it read.")
GEMINI_NO_TOOLS = ("mcp(*)", "command(*)")
GEMINI_SAFE_FLAGS = ("--disable-slash-commands", "--mode", "accept-edits")


def gemini_review_deny() -> list[str]:
    """Everything a read-only, network-off reviewer is denied."""
    return ["write_file(*)", "command(*)", "mcp(*)", *GEMINI_NO_NETWORK]


# ---------------------------------------------------------------- inspection (for tests and audits)

def profile(seat: str, argv: list[str], settings: dict | None = None) -> dict:
    """What a built command line allows: network, MCP/connectors, hooks, writes, outside-sandbox features.

    Used by the contract tests to assert that every read path is closed, whichever runner built it.
    """
    settings = settings or {}
    perms = settings.get("permissions") or {}
    allow, deny = perms.get("allow") or [], perms.get("deny") or []
    if seat == "codex":
        disabled = {argv[i + 1] for i, a in enumerate(argv[:-1]) if a == "--disable"}
        return {
            "network": 'web_search="disabled"' not in argv,
            "outside_sandbox_features": sorted(set(CODEX_OFF_FEATURES) - disabled),
            "hooks": "hooks" not in disabled,
            "writes": "read-only" not in argv and 'sandbox_mode="read-only"' not in argv,
            "env_inherited": 'shell_environment_policy.inherit="core"' not in argv,
        }
    if seat == "claude":
        tools = argv[argv.index("--tools") + 1].split(",") if "--tools" in argv else ["*"]
        return {
            "network": any(t in tools for t in CLAUDE_WEB_TOOLS) or tools == ["*"],
            "mcp": "--strict-mcp-config" not in argv,
            "hooks": not (settings.get("disableAllHooks") or "--safe-mode" in argv or
                          '{"disableAllHooks":true}' in argv),
            "writes": any(t in tools for t in ("Edit", "Write", "Bash")) or tools == ["*"],
        }
    return {
        "network": True,               # search_web cannot be denied (see GEMINI_SEARCH_WARNING)
        "page_reads": not all(rule in deny for rule in GEMINI_NO_NETWORK) or "read_url(*)" in allow,
        "mcp": "mcp(*)" not in deny,
        "commands": "command(*)" not in deny,
        "writes": "write_file(*)" not in deny,
    }
