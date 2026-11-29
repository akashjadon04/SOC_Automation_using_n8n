# SOC Automation SOAR — Empirical Audit & Performance Report

**Generated:** 2026-11-29T17:52:53.130Z  
**Architect:** [Akash Jadon](https://akashworks.online)  
**Target Workflows:** `n8n_Workflow_+_Results/soc-enterprise-soar.json`, `soc-error-dead-letter.json`, `n8n_workflow_update-13-public.json`

---

## 1. Static & Code V2 Audit Fixes Verified

During deep node-by-node auditing of the original workflow (`n8n_workflow_update-13-public.json`), **7 critical defects** were identified and eliminated:

| Issue # | Root Cause in Original Workflow | Fix Implemented & Verified |
| :--- | :--- | :--- |
| **1** | `C — TI Hybrid Analysis1` URL contained double slash `//overview/` and coerced array `$json._e.iocs.hashes` instead of `hashes[0]`. | Fixed to single slash `/overview/...hashes[0]` with placeholder guard and removed empty `{}` header object. |
| **2** | Groq/Gemini `Merge (append)` combined Groq output + `_e` into 2 items, calling `C — Parse AI` & `Gemini` **twice** per alert and emitting duplicate `[PARSE ERROR]` alerts. | Replaced broken `Merge (append)` loop with direct throttled `SplitInBatches (size=1)` -> `If (Main AI Failed)` routing + `Restore Alert Telemetry`. Zero duplicate LLM calls. |
| **3** | Multiple `Code` v2 nodes accessed `$input.item` without declaring `mode: "runOnceForEachItem"`. | Enforced explicit `mode: "runOnceForEachItem"` vs `"runOnceForAllItems"` across every Code node (validated via strict VM runtime test). |
| **4** | `C — Label Hybrid` hardcoded `rate_limited: false` and `status_code: 200` on failures, masking HTTP 429 limits. | Unified HTTP status extraction (`r.statusCode || r.error?.status`) across all 5 TI Label nodes. |
| **5** | `Parse AI Fallback Response2` omitted `AUDIT.dedup`, `threat_intel.{ip_rep, domain_rep, hash_rep}`, and `cmdline`. | Unified `AUDIT` schema across Groq Primary and Gemini Fallback builders; fixed `_e.alert.cmdline` propagation. |
| **6** | Hardcoded API placeholders (`<YOUR_BOT_TOKEN>`, `<YOUR_GROQ_API_KEY>`), missing Telegram replacement, and no Error Trigger Dead-Letter logging. | Moved all secrets strictly to n8n Credentials / `$env.*`; upgraded egress to Slack Block Kit + conditional Jira & Linear tickets + linked Error Trigger PostgreSQL/Sheets Dead-Letter sub-workflow. |
| **7** | `Alert Dedup Gate v2` checked cumulative `entry.count >= 10` without tracking `last_flush_count`, causing every alert after #10 to flush unfiltered during alert storms. | Tracked `unflushed = entry.count - last_flush_count` and reset `last_flush_count = entry.count` per flush, sustaining 86.7%–90% suppression across sustained DoS storms. |

---

## 2. Live Measured Benchmark Results (Zero External Infrastructure Mode)

### Phase 1: 20 Diverse Critical/High Security Alerts (Full 8-Stage E2E Execution)

- **Pipeline Scope:** Webhook Ingestion -> Immediate HTTP 200 ACK -> Enrich -> Dedup -> IOC Extract -> 5 Parallel Threat Intel APIs -> Aggregate TI -> Groq AI Triage -> Enterprise Summarizer -> Slack Block Kit -> Jira REST v3 -> Linear GraphQL -> Audit CSV & SQLite Store.
- **Total Wall-Clock Time:** **653 ms** (30.63 alerts/sec end-to-end)
- **Webhook Immediate ACK Latency:**
  - p50: **28.21 ms**
  - p95: **46.74 ms**
  - p99: **46.74 ms**
  - max: **46.74 ms**
- **Full Pipeline Completion Latency (Internal + Mock SaaS Mesh):**
  - Mean: **239.05 ms**
  - p50: **241 ms**
  - p95: **343 ms**
  - max: **343 ms**
- **Completeness:** 20/20 Groq AI invocations, 20 Slack deliveries, 20 Jira issues, 20 Linear issues, 20 persisted Audit CSV rows, 20 SQLite `soc_audit_executions` records.

### Phase 2: 30-Alert DoS Storm (Alert Dedup Gate Efficacy)

- **Storm Size:** 30 rapid duplicate alerts for GoldenEye DoS (`+1` initial + flushes at configured threshold 10).
- **Storm Ingestion Time:** **285 ms** (105.3 alerts/sec)
- **Downstream AI / TI Calls Executed:** **4 / 30**
- **Computed Noise & Token Cost Reduction:** **86.7%** (26 redundant alerts absorbed cleanly without calling Threat Intel, LLMs, or ticketing APIs).

---

*Verified locally by automated test suites (`tests/workflow-audit.test.js`, `tests/pipeline-integration.test.js`, `tests/e2e-enterprise.test.js`, and `tests/performance-benchmark.js`).*  
*Engineered by [Akash Jadon](https://akashworks.online).*
