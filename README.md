# 🛡️ Enterprise Autonomous SOC L2 SOAR Engine (SIEM + n8n + AI)

<p align="center">
  <img src="Assets/----preliminary project idea workflow ----.svg" width="820" alt="SOC Automation Architecture"><br>
  <b>Figure 1: End-to-End Autonomous SOC L2 Triage, Threat Intel Correlation & Enterprise SOAR Architecture</b>
</p>

<p align="center">
  <a href="https://akashworks.online"><img src="https://img.shields.io/badge/Architect-Akash_Jadon-2563eb.svg?style=for-the-badge" alt="Architect: Akash Jadon"></a>
  <img src="https://img.shields.io/badge/SOAR-n8n_Enterprise_v2-06b6d4.svg?style=for-the-badge" alt="n8n Enterprise SOAR">
  <img src="https://img.shields.io/badge/Live_Connectivity-Zero_Mocks-10b981.svg?style=for-the-badge" alt="Zero Faking">
  <img src="https://img.shields.io/badge/Dead_Letter-Postgres_%2B_Sheets-f59e0b.svg?style=for-the-badge" alt="Dead Letter Queue">
  <img src="https://img.shields.io/badge/License-MIT-64748b.svg?style=for-the-badge" alt="MIT License">
</p>

---

## 🎯 Primary Purpose & How It Works

**Primary Purpose:** Automatically triages critical security alerts from ingress to containment in seconds—eliminating manual Level-1/Level-2 analyst lookup fatigue while guaranteeing **zero silent failures** and **zero mocked/fake platform results** during live execution.

**What Happens Automatically When an Alert Arrives (`POST /webhook/soc-ingest`):**
1. **Instant Ingress ACK:** Responds HTTP `200 OK` immediately so upstream SIEM forwarders never time out.
2. **Normalization & Noise Deduplication:** Standardizes Windows Sysmon, Suricata IDS, file integrity, and Linux audit events, then collapses repeated alert floods locally inside a 5-minute window (triggering grouped burst summaries at 10 hits).
3. **5-Source Threat Intelligence Fan-Out:** Extracts public IPs, domains, URLs, and SHA-256 hashes (ignoring internal/trusted hosts) and queries **AbuseIPDB v2**, **VirusTotal IP**, **VirusTotal File**, **AlienVault OTX**, and **Hybrid Analysis v2** concurrently—displaying each node's real connected site URL, HTTP status, and errors.
4. **Resilient AI Triage & Automatic Failover:** Investigates telemetry + MITRE ATT&CK + TI evidence using **Groq (`llama-3.3-70b-versatile`)**. If Groq fails or rate-limits (`401`/`429`/`503`), routes automatically to **Google Gemini 2.5 Flash Lite**. If *both* AI providers fail, throws to the **Dead-Letter Queue** rather than inventing a fake verdict.
5. **Slack + Conditional Jira & Linear + Audit CSV:** Posts Block Kit alerts to **Slack**, opens **Jira Cloud** & **Linear** issues only for genuine/suspicious incidents (suppressing benign maintenance noise), and logs metrics to `logs/soc_benchmark_audit.csv` and SQLite.
6. **Linked Error Trigger -> Dead-Letter Queue (`soc-error-dead-letter.json`):** Captures any pipeline exception or schema corruption, persists raw evidence locally to SQLite/JSONL, and syncs to **PostgreSQL (`soc_dead_letter_queue`)**, **Google Sheets API v4**, and **Slack `#soc-dlq-alerts`** (honestly surfacing `config_missing` / HTTP errors if unconfigured).

---

## ⚡ Quick Launch & Live Endpoint Testing

> **Nothing is faked in Live Mode:** The server connects directly to real external platforms using your `.env` keys (`cp .env.example .env`) and probes every endpoint (`🔍 Test Sites` button or **`🔌 Platforms & Keys`** tab) so missing credentials, `401/403` auth errors, rate limits, and real `200 OK` responses are surfaced transparently per node.

### Option A: One-Button / Single-Command Launch (Recommended)
Double-click **`Start SOC Console.command`** (macOS Finder) OR run a single command:
```bash
./run.sh
# or via npm:
npm start
```
1. Open `http://127.0.0.1:5678/` (opens automatically).
2. Click **`🔌 Platforms & Keys`** (or **`🔍 Test Sites`**) to view live probe results for all **12 external sites** (`api.groq.com`, `generativelanguage.googleapis.com`, `api.abuseipdb.com`, `virustotal.com`, `otx.alienvault.com`, `hybrid-analysis.com`, `hooks.slack.com`, `*.atlassian.net`, `api.linear.app`, PostgreSQL, Google Sheets) and paste your keys into `.env`.
3. Trigger scenarios on the left (**LSASS Attack**, **GoldenEye Flood**, **Benign Maintenance**, **10x Storm**, **Groq->Gemini Failover**, **Corrupt DLQ**) and click any node box on the Visual Automation Map to inspect its connected URL, HTTP status code, and raw response.

### Option B: Instant CLI Live `curl` Walkthrough
```bash
./demo.sh --live
```

### Option C: Trigger Endpoints Manually with `curl`
With the server running (`./run.sh` or `npm run serve`), fire any payload in another terminal:
```bash
# 1. Critical LSASS + C2 Dropper (Full 5x TI + Groq AI + Slack + Jira + Linear + CSV)
curl -X POST http://127.0.0.1:5678/webhook/soc-ingest \
  -H "Content-Type: application/json" \
  -d @mock-alert.json

# 2. Force Groq Outage -> Test Live Gemini 2.5 Flash Lite Failover Branch
curl -X POST http://127.0.0.1:5678/webhook/soc-ingest \
  -H "Content-Type: application/json" \
  -H "X-Simulate-Groq-Fail: true" \
  -d @mock-alerts/dos-goldeneye.json

# 3. Corrupted Payload -> Automatic Error Trigger & Dead-Letter Queue
curl -X POST http://127.0.0.1:5678/webhook/soc-ingest \
  -H "Content-Type: application/json" \
  -d @mock-alerts/corrupt-dlq.json
```

### Option D: Standalone Python CLI Simulator
```bash
./demo.sh
# Or automated benchmark mode:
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
- **Static & Dataset Coverage:** Automated test suites passing across all `120 / 120` real SIEM benchmark alerts (`0` errors, `0` private IP leaks) plus zero-fake error verification.
- **20 Diverse Security Incidents (Isolated E2E Benchmark):**
  - Immediate Webhook ACK Latency: **`p50 < 30 ms`**.
  - End-to-End SOAR Processing (including 5 parallel TI APIs, Groq AI, Slack, Jira, Linear, Audit CSV & SQLite): deterministic isolated test throughput; live cloud external API round-trip latency depends on configured SaaS providers (`~3–15s`).
- **30-Alert DoS Storm (Alert Dedup Gate):**
  - Ingested 30 burst alerts and suppressed downstream AI/TI & ticket spam by **`86.7%`**.

---

## 📂 Project Structure

```
├── Start SOC Console.command           # Double-clickable macOS Finder launcher
├── run.sh                              # One-command server + browser launcher
├── server.js                           # Live Enterprise SOAR Server & Platform Inspector (Port 5678)
├── mock-alert.json                     # Sample Critical LSASS Dump + C2 Dropper payload
├── mock-alerts/                        # Scenario test payloads (DoS, Benign maintenance, Corrupt DLQ)
├── src/
│   ├── n8n-vm-runner.js                # Authentic VM executor for exported n8n workflow JSONs
│   ├── platform-registry.js            # 12 real site connectors, .env manager & live prober
│   ├── pg-wire.js                      # Zero-dep PostgreSQL v3 wire client (SCRAM-SHA-256)
│   ├── dlq-store.js                    # PostgreSQL-compatible SQLite DLQ & Audit CSV sink
│   └── mock-enterprise-services.js     # Ephemeral test harness (used ONLY by npm test suites)
├── sql/
│   └── init_dead_letter.sql            # ANSI SQL schema for PostgreSQL & SQLite DLQ + Audit tables
├── n8n_Workflow_+_Results/
│   ├── soc-enterprise-soar.json        # Refactored Enterprise n8n Workflow (Slack+Jira+Linear+DLQ)
│   ├── soc-error-dead-letter.json      # Error Trigger -> PostgreSQL + Sheets + Slack DLQ workflow
│   ├── n8n_workflow_update-13-public.json # Audited & bug-fixed baseline workflow
│   ├── benchmarkdata-100(cvs).csv      # 100-alert empirical latency dataset
│   └── n8n_workflow_README.md          # Node-by-node pipeline specification
├── tests/
│   ├── workflow-audit.test.js          # JSON, syntax, mode, hygiene & upgrade verification
│   ├── pipeline-integration.test.js    # 120-alert dataset & multi-envelope integration suite
│   ├── e2e-enterprise.test.js          # Full HTTP E2E + Zero-Fake Live Error & DLQ suite
│   └── performance-benchmark.js        # Throughput & latency benchmark generator
├── scripts/build-workflows.js          # Clean workflow compiler & validator
├── docs/AUDIT_AND_PERFORMANCE_REPORT.md # Measured audit & benchmark report
├── Wazuh_Integrations/                 # SIEM integratord webhook forwarder scripts
├── docker-compose.yml                  # Production Docker stack (n8n + PostgreSQL DLQ)
├── demo.sh / quickstart_demo.py        # Live & CLI runners
└── Master_Wazuh_Alerts_120.txt         # 120 curated real-world benchmark alerts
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
