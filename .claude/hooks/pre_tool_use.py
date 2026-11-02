#!/usr/bin/env python3
"""Claude Code PreToolUse hook: blocks or escalates risky tool calls.

Input : hook JSON on stdin ({"tool_name": ..., "tool_input": {...}, ...})
Output: a permission decision on stdout, or nothing to defer to normal permissions.
This hook never *grants* permission; it can only deny or force a human prompt.
"""

import json
import os
import sys
from pathlib import Path

ROOT = Path(os.environ.get("CLAUDE_PROJECT_DIR") or Path(__file__).resolve().parents[2])
sys.path.insert(0, str(ROOT))

from tools import command_guard, package_guard  # noqa: E402

PATH_TOOLS = {"Read": "file_path", "Edit": "file_path", "MultiEdit": "file_path", "Write": "file_path",
              "NotebookEdit": "notebook_path", "Grep": "path"}


def respond(decision: str, reason: str) -> None:
    print(json.dumps({
        "hookSpecificOutput": {
            "hookEventName": "PreToolUse",
            "permissionDecision": decision,
            "permissionDecisionReason": f"[security-harness] {reason}",
        }
    }))
    sys.exit(0)


def main() -> None:
    try:
        event = json.load(sys.stdin)
    except ValueError:
        respond("ask", "Hook received malformed input; asking a human to be safe.")
    tool = event.get("tool_name", "")
    tool_input = event.get("tool_input") or {}

    if tool in {"Bash", "PowerShell"}:
        command = tool_input.get("command", "")
        verdict = command_guard.check_bash(command)
        if verdict and verdict[0] == "deny":
            respond(*verdict)
        if os.environ.get("SECURITY_HARNESS_SKIP_PACKAGE_CHECK") != "1":
            pkg_verdict, reqs = package_guard.check_command(command)
            if pkg_verdict.decision == "deny":
                respond("deny", "Package install blocked:\n" + pkg_verdict.message)
            if pkg_verdict.decision == "ask":
                respond("ask", "Review before installing:\n" + pkg_verdict.message)
        if verdict:
            respond(*verdict)
        return

    key = PATH_TOOLS.get(tool)
    if key and tool_input.get(key):
        verdict = command_guard.check_path(tool, str(tool_input[key]))
        if verdict:
            respond(*verdict)
    if tool == "Grep" and tool_input.get("glob"):
        verdict = command_guard.check_path("Grep", str(tool_input["glob"]))
        if verdict:
            respond(*verdict)


if __name__ == "__main__":
    try:
        main()
    except SystemExit:
        raise
    except Exception as exc:  # fail closed, but explain why
        respond("ask", f"Safety hook crashed ({type(exc).__name__}: {exc}); asking a human instead.")
