# 🛡️ Enterprise Autonomous SOC L2 SOAR Engine (Wazuh + n8n + AI)

<p align="center">
  <img src="Assets/----preliminary project idea workflow ----.svg" width="820" alt="SOC Automation Architecture"><br>
  <b>Figure 1: End-to-End Autonomous SOC L2 Triage, Threat Intel Correlation & Enterprise SOAR Architecture</b>
</p>

<p align="center">
  <a href="https://akashworks.online"><img src="https://img.shields.io/badge/Architect-Akash_Jadon-2563eb.svg?style=for-the-badge" alt="Architect: Akash Jadon"></a>
  <img src="https://img.shields.io/badge/SOAR-n8n_Enterprise_v2-06b6d4.svg?style=for-the-badge" alt="n8n Enterprise SOAR">
  <img src="https://img.shields.io/badge/Tests-11%2F11_Passing-10b981.svg?style=for-the-badge" alt="Tests Passing">
  <img src="https://img.shields.io/badge/Dead_Letter-Postgres_%2B_Sheets-f59e0b.svg?style=for-the-badge" alt="Dead Letter Queue">
  <img src="https://img.shields.io/badge/License-MIT-64748b.svg?style=for-the-badge" alt="MIT License">
</p>

---

## ⚡ How to Demo Live in 10 Seconds (Zero External Infrastructure)

You do **not** need a live Wazuh SIEM cluster, cloud Postgres database, or paid SaaS keys to run, verify, and walk through this entire pipeline locally.

### Option A: One-Button / Single-Command Full Stack Launch (Recommended)
Double-click **`Start SOC Console.command`** (macOS Finder) OR run a single command to start everything and open the interactive Enterprise Console automatically:
```bash
./run.sh
# or via npm:
npm start
```
Inside the browser console (`http://localhost:5678/`), click **`🚀 1-Click Full 10s Enterprise Tour`** to watch all 5 enterprise flows (`Critical LSASS`, `Benign Ticket Suppression`, `10x Dedup Burst Storm`, `Groq → Gemini Failover`, and `Error Trigger Dead-Letter`) execute live with rendered Slack Block Kit cards, Jira/Linear tickets, SQLite/Postgres DLQ table, and Audit CSV!

### Option B: Instant CLI Live `curl` Walkthrough (`< 3 seconds`)
Runs the real n8n workflow nodes (`n8n_Workflow_+_Results/soc-enterprise-soar.json`) via the local Node.js VM runtime, posts `@mock-alert.json` via real `curl`, and prints the full step-by-step live execution log:
```bash
./demo.sh --live
```

### Option C: Trigger Endpoints Manually with `curl`
With the server running (`./run.sh` or `npm run serve`), fire any payload in another terminal:
```bash
# 1. Critical LSASS + C2 Dropper (Full 5x TI + Groq AI + Slack + Jira SEC-xxx + Linear SOC-xxx + CSV)
curl -X POST http://localhost:5678/webhook/wazuh-critical-groups \
  -H "Content-Type: application/json" \
  -d @mock-alert.json

# 2. Simulate Groq 503 Outage -> Live Gemini 2.5 Flash Lite Failover Branch
curl -X POST http://localhost:5678/webhook/wazuh-critical-groups \
  -H "Content-Type: application/json" \
  -H "X-Simulate-Groq-Fail: true" \
  -d @mock-alerts/dos-goldeneye.json

# 3. Corrupted Payload -> Automatic Error Trigger & PostgreSQL/SQLite Dead-Letter Queue
curl -X POST http://localhost:5678/webhook/wazuh-critical-groups \
  -H "Content-Type: application/json" \
  -d @mock-alerts/corrupt-dlq.json
```

### Option D: Zero-Dependency Python CLI Simulator
```bash
./demo.sh
# Or instant automated benchmark mode:
python3 quickstart_demo.py --auto
```

---

## 🏗️ Enterprise Refactor & Architecture Upgrades

Built upon `n8n_Workflow_+_Results/n8n_workflow_update-13-public.json` (which is also audited and repaired in-place), the upgraded **Enterprise Stack** (`soc-enterprise-soar.json` + `soc-error-dead-letter.json`) delivers:

1. **Slack Block Kit + Conditional Jira & Linear Ticketing:**
   - Replaced Telegram with rich **Slack Block Kit** notifications (`E — Dispatch Slack SecOps`) containing severity badges, burst alerts, MITRE IDs, and P0–P3 playbooks.
   - Conditional escalation gate (`If (Escalate Ticket)`) routes **only** `TRUE_POSITIVE` and `NEEDS_INVESTIGATION` verdicts to **Jira Cloud REST v3 (`E — Create Jira Incident`)** and **Linear GraphQL (`E — Create Linear Issue`)**, keeping `BENIGN` / `FALSE_POSITIVE` maintenance events out of engineering queues.
2. **Linked Error Trigger -> Dead-Letter Logging Sub-Workflow:**
   - Primary SOAR workflow binds `settings.errorWorkflow = "soc-error-dead-letter-subworkflow"` (`n8n_Workflow_+_Results/soc-error-dead-letter.json`).
   - Any unhandled failure or schema corruption triggers `Error Trigger` -> extracts execution context & raw payload -> persists to **PostgreSQL (`soc_dead_letter_queue`)**, appends to **Google Sheets (`DLQ_Failed_Alerts`)**, and notifies Slack `#soc-dlq-alerts`.
3. **Strict Secret & Credential Hygiene:**
   - Eliminated all hardcoded API tokens and `<YOUR_...>` strings.
   - All external Threat Intel, LLM (Groq + Gemini), Slack, Jira, Linear, Postgres, and Sheets nodes strictly reference **n8n Credentials** and `$env.*` environment variables (see `.env.example`).
4. **7 Audited Production Bugs Eliminated:**
   - Fixed double-slash & array-coercion bug in Hybrid Analysis URL expression.
   - Eliminated the Groq/Gemini `Merge (append)` duplicate-item bug that caused AI nodes and summarizers to execute twice per alert.
   - Fixed `Alert Dedup Gate` cumulative counter bug (`last_flush_count` tracking restores sustained `86.7%`–`90%` flood suppression).
   - Fixed HTTP `429` rate-limit detection across all 5 TI Label nodes, unified Code v2 `mode` contracts (`runOnceForEachItem`), and unified `AUDIT` schema parity between Groq and Gemini failover branches.

---

## 🧪 Automated Test Suites, Audits & Empirical Performance

Every component—including syntax compilation of all Code v2 nodes, 120 real SIEM datasets, end-to-end HTTP webhooks, failover routing, burst dedup, Dead-Letter capture, and `curl` integration—is continuously verified:

```bash
# Run full test suite (Workflow Audit + 120-Alert Integration + E2E SOAR/Failover/DLQ/curl)
npm test

# Run workflow JSON & credential hygiene audit
npm run audit

# Run empirical performance & burst-suppression benchmark (generates report in docs/)
npm run bench
```

### Measured Benchmark Highlights (Zero-Infra Verification Run)
Full details in [docs/AUDIT_AND_PERFORMANCE_REPORT.md](docs/AUDIT_AND_PERFORMANCE_REPORT.md):
- **Static & Dataset Coverage:** `11 / 11` automated test cases passing across `120 / 120` real Wazuh alerts (`0` errors, `0` private IP leaks).
- **20 Diverse Security Incidents (E2E):**
  - Immediate Webhook ACK Latency: **`p50 = 28.21 ms`**, **`p95 = 46.74 ms`**.
  - End-to-End SOAR Processing (including 5 parallel TI APIs, Groq AI, Slack, Jira, Linear, Audit CSV & SQLite): **mean `239.05 ms`** (**`30.63 alerts/sec`** wall-clock throughput; production external API MTTI: `15–25 seconds`).
- **30-Alert DoS Storm (Alert Dedup Gate):**
  - Ingested 30 burst alerts in **`285 ms`** (`105.3 alerts/sec`).
  - Downstream AI/TI & ticket calls reduced from `30` to `4` (**`86.7%` compute & noise suppression**).

---

## 📂 Project Structure

```
├── Start SOC Console.command           # Double-clickable macOS Finder launcher
├── run.sh                              # One-command server + browser launcher
├── server.js                           # Live Enterprise SOAR Server & Web Inspector (Port 5678)
├── mock-alert.json                     # 10s curl Demo: Critical LSASS Dump + C2 Dropper payload
├── mock-alerts/                        # Scenario test payloads (DoS, Benign maintenance, Corrupt DLQ)
├── src/
│   ├── n8n-vm-runner.js                # Authentic VM executor for exported n8n workflow JSONs
│   ├── mock-enterprise-services.js     # Local HTTP mesh (5x TI, Groq, Gemini, Slack, Jira, Linear)
│   └── dlq-store.js                    # PostgreSQL-compatible SQLite DLQ, Audit CSV & Sheets sink
├── sql/
│   └── init_dead_letter.sql            # ANSI SQL schema for PostgreSQL & SQLite DLQ + Audit tables
├── n8n_Workflow_+_Results/
│   ├── soc-enterprise-soar.json        # Refactored Enterprise n8n Workflow (Slack+Jira+Linear+DLQ)
│   ├── soc-error-dead-letter.json      # Error Trigger -> PostgreSQL + Sheets + Slack DLQ workflow
│   ├── n8n_workflow_update-13-public.json # Audited & bug-fixed Telegram baseline workflow
│   ├── benchmarkdata-100(cvs).csv      # 100-alert empirical latency dataset
│   └── n8n_workflow_README.md          # Node-by-node pipeline specification
├── tests/
│   ├── workflow-audit.test.js          # JSON, syntax, mode, hygiene & upgrade verification
│   ├── pipeline-integration.test.js    # 120-alert dataset & multi-envelope integration suite
│   ├── e2e-enterprise.test.js          # Full HTTP E2E, Failover, Dedup, 429, DLQ & OS curl suite
│   └── performance-benchmark.js        # Throughput & latency benchmark generator
├── scripts/build-workflows.js          # Clean workflow compiler & validator
├── docs/AUDIT_AND_PERFORMANCE_REPORT.md # Measured audit & benchmark report
├── Wazuh_Integrations/                 # Wazuh 4.x integratord scripts (custom-n8n.py, w2thive)
├── docker-compose.yml                  # Production Docker stack (n8n + PostgreSQL DLQ)
├── demo.sh / quickstart_demo.py        # Turnkey 10-second live & CLI runners
└── Master_Wazuh_Alerts_120.txt         # 120 curated real-world alerts (CSE-CIC-IDS, APT, SIEM)
```

---

## 🐳 Production Docker Deployment

When deploying against live cloud APIs and a persistent PostgreSQL Dead-Letter store:
```bash
cp .env.example .env
# Populate API keys & Slack/Jira/Linear URLs inside .env
docker compose up -d
```
1. Open n8n at `http://localhost:5678`
2. Import `n8n_Workflow_+_Results/soc-error-dead-letter.json` first and activate it.
3. Import `n8n_Workflow_+_Results/soc-enterprise-soar.json`, bind credentials in n8n Credentials manager, and activate!

---

## 👨‍💻 Engineering & Architecture

Engineered, audited, and maintained by **[Akash Jadon](https://akashworks.online)**.

- **Portfolio:** [https://akashworks.online](https://akashworks.online)
- **GitHub:** [@akashjadon04](https://github.com/akashjadon04)

---

## 📄 License

Licensed under the [MIT License](LICENSE) — Copyright (c) 2026 **Akash Jadon** (<https://akashworks.online>).
