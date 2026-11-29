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
    echo "[*] Running Real-Endpoint Enterprise SOAR Execution + curl walkthrough..."
    node -e '
      const { EnterpriseSOARServer } = require("./server");
      const { execFile } = require("node:child_process");
      const { promisify } = require("node:util");
      const execFileAsync = promisify(execFile);

      (async () => {
        const srv = new EnterpriseSOARServer({ port: 0 });
        await srv.start();
        const url = `http://127.0.0.1:${srv.port}/webhook/soc-ingest`;
        console.log(`\n$ curl -X POST ${url} -H "Content-Type: application/json" -d @mock-alert.json\n`);
        const { stdout } = await execFileAsync("curl", [
          "-sS", "-X", "POST", url,
          "-H", "Content-Type: application/json",
          "-d", "@mock-alert.json"
        ]);
        console.log("← Immediate ACK Response (200 OK):", stdout);
        while (srv.executions.length < 1) await new Promise(r => setTimeout(r, 20));
        const ex = srv.executions[0];
        console.log("\n📋 Real Step-by-Step Platform Execution Log (Nothing Mocked):");
        for (const s of [...ex.steps, ...((ex.dlqResult && ex.dlqResult.steps) || [])]) {
          const site = s.targetUrl ? ` -> ${s.targetUrl}` : "";
          const err = s.error ? ` | ERR: ${s.error}` : "";
          console.log(`  [${s.status.padEnd(14)}] ${s.node.padEnd(38)} (${s.durationMs}ms)${site}${err}`);
        }
        if (!ex.ok) {
          console.log("\n⚠️ Execution caught error & persisted payload to local SQLite DLQ + attempted Postgres/Sheets/Slack.");
          console.log("   Configure real API keys in .env (see .env.example) to get HTTP 200 live SaaS responses.");
        }
        await srv.stop();
        console.log("\n✓ Live Real-Endpoint Walkthrough Complete!\n");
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
