#!/bin/bash
# ══════════════════════════════════════════════════════════════════════════════
# ONE-COMMAND LAUNCHER: Starts SOC L2 Enterprise SOAR & Opens Browser Console
# Made by Akash Jadon (https://akashworks.online)
# ══════════════════════════════════════════════════════════════════════════════

set -e
DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
cd "$DIR"

PORT="${PORT:-5678}"

# Check if already running cleanly on port
if curl -sf "http://127.0.0.1:${PORT}/api/state" >/dev/null 2>&1; then
  echo "✓ Enterprise SOC SOAR already running on http://127.0.0.1:${PORT}/ — opening browser..."
  open "http://127.0.0.1:${PORT}/" 2>/dev/null || xdg-open "http://127.0.0.1:${PORT}/" 2>/dev/null || true
  exit 0
fi

exec node "$DIR/server.js" --open "$@"
