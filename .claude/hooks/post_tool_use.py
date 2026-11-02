#!/usr/bin/env python3
"""Claude Code PostToolUse hook: scans files Claude just wrote for hard-coded secrets.

Exit code 2 feeds the message back to Claude so it fixes the problem immediately
(move the value to an environment variable / secret manager).
"""

import json
import os
import sys
from pathlib import Path

ROOT = Path(os.environ.get("CLAUDE_PROJECT_DIR") or Path(__file__).resolve().parents[2])
sys.path.insert(0, str(ROOT))

from tools.secret_scan import scan_file  # noqa: E402


def main() -> int:
    try:
        event = json.load(sys.stdin)
    except ValueError:
        return 0
    tool_input = event.get("tool_input") or {}
    path = tool_input.get("file_path") or tool_input.get("notebook_path")
    if not path:
        return 0
    file = Path(path)
    if not file.is_absolute():
        file = Path(event.get("cwd") or ROOT) / file
    hits = scan_file(file, display=str(path))
    if not hits:
        return 0
    lines = "\n".join(f"  {h}" for h in hits[:10])
    print(
        "[security-harness] Possible secret(s) written to disk:\n"
        f"{lines}\n"
        "Do not hard-code credentials. Read them from environment variables or a secret manager, "
        "and add a placeholder to .env.example instead. If this is a false positive, add the comment "
        "`secret-scan: allow` on that line and tell the user why.",
        file=sys.stderr,
    )
    return 2


if __name__ == "__main__":
    sys.exit(main())
