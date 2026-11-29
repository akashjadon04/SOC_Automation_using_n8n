#!/bin/bash
# ══════════════════════════════════════════════════════════════════════
# SOC AUTOMATION 10-SECOND QUICKSTART RUNNER
# Architected & Maintained by Akash Jadon (https://akashworks.online)
# ══════════════════════════════════════════════════════════════════════

set -e

DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
cd "$DIR"

echo "================================================================="
echo "   🛡️  LAUNCHING SOC L2 AUTOMATION SIMULATOR & TEST HARNESS"
echo "   Maintained by Akash Jadon • Portfolio: https://akashworks.online"
echo "================================================================="

if command -v python3 >/dev/null 2>&1; then
    python3 "$DIR/quickstart_demo.py" "$@"
else
    echo "Error: python3 is required to run the turnkey simulation."
    exit 1
fi
