#!/bin/bash
# ══════════════════════════════════════════════════════════════════════
# SOC L2 ENTERPRISE SOAR — 10-SECOND QUICKSTART & LIVE CURL DEMO
# Architected & Maintained by Akash Jadon (https://akashworks.online)
# ══════════════════════════════════════════════════════════════════════

set -e

DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
cd "$DIR"

echo "================================================================="
echo "   🛡️  ENTERPRISE SOC L2 AUTOMATION & SOAR DEMO RUNNER"
echo "   Architected by Akash Jadon • Portfolio: https://akashworks.online"
echo "================================================================="

if [[ "$1" == "--live" ]]; then
    echo "[*] Starting Zero-Infrastructure Enterprise SOAR Server + curl walkthrough..."
    node -e '
      const { EnterpriseSOARServer } = require("./server");
      const { execFile } = require("node:child_process");
      const { promisify } = require("node:util");
      const execFileAsync = promisify(execFile);

      (async () => {
        const srv = new EnterpriseSOARServer({ port: 0, env: { AI_THROTTLE_WAIT_S: "0.05" } });
        await srv.start();
        const url = `http://127.0.0.1:${srv.port}/webhook/wazuh-critical-groups`;
        console.log(`\n$ curl -X POST ${url} -H "Content-Type: application/json" -d @mock-alert.json\n`);
        const { stdout } = await execFileAsync("curl", [
          "-sS", "-X", "POST", url,
          "-H", "Content-Type: application/json",
          "-d", "@mock-alert.json"
        ]);
        console.log("← Immediate ACK Response (200 OK):", stdout);
        while (srv.executions.length < 1) await new Promise(r => setTimeout(r, 20));
        const ex = srv.executions[0];
        console.log("\n📋 Live Step-by-Step Execution Log:");
        for (const s of ex.steps) {
          console.log(`  [${s.status.padEnd(11)}] ${s.node.padEnd(42)} (${s.durationMs}ms)`);
        }
        console.log("\n🎫 Enterprise Outcomes:");
        console.log("  • Slack Block Kit:", srv.mocks.telemetry.slackMessages[0]?.payload?.text);
        console.log("  • Jira Ticket    :", srv.mocks.telemetry.jiraIssues[0]?.key);
        console.log("  • Linear Issue   :", srv.mocks.telemetry.linearIssues[0]?.identifier);
        console.log("  • Audit CSV Rows :", srv.store.readCsv().trim().split("\n").length - 1);
        await srv.stop();
        console.log("\n✓ 10-Second Enterprise SOAR Walkthrough Complete!\n");
      })();
    '
    exit 0
fi

if command -v python3 >/dev/null 2>&1; then
    python3 "$DIR/quickstart_demo.py" "$@"
else
    echo "Error: python3 or node is required."
    exit 1
fi
