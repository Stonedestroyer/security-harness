#!/bin/sh
# Portable launcher for the harness hooks: finds a working Python 3.9+ on
# macOS / Linux / Windows (Git Bash), skipping the Windows Store "python3" stub.
# If none is found the hook FAILS CLOSED (exit 2 blocks the tool call) so the
# guardrails can't silently disappear. Install Python, or remove the hooks
# deliberately from .claude/settings.json.
for py in python3 python py; do
  if command -v "$py" >/dev/null 2>&1 &&
     "$py" -c 'import sys; sys.exit(0 if sys.version_info >= (3, 9) else 1)' >/dev/null 2>&1; then
    exec "$py" "$@"
  fi
done
echo "security-harness: Python 3.9+ not found, so the safety hook could not run. Blocking for safety." >&2
exit 2
