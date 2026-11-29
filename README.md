# 🛡️ Next-Gen Autonomous SOC Automation & Incident Response Engine

<p align="center">
  <img src="Assets/----preliminary project idea workflow ----.svg" width="800" alt="SOC Automation Architecture"><br>
  <b>Figure 1: Unified SOC Detection, Enrichment & SOAR Response Pipeline</b>
</p>

<p align="center">
  <a href="https://akashworks.online"><img src="https://img.shields.io/badge/Architect-Akash_Jadon-blue.svg?style=for-the-badge&logo=shield" alt="Architect: Akash Jadon"></a>
  <img src="https://img.shields.io/badge/Platform-Wazuh_%2B_n8n-orange.svg?style=for-the-badge" alt="Wazuh and n8n">
  <img src="https://img.shields.io/badge/MTTI-15--25s_Production-success.svg?style=for-the-badge" alt="MTTI 15-25s">
  <img src="https://img.shields.io/badge/Turnkey_Demo-10_Seconds-cyan.svg?style=for-the-badge" alt="10-Second Demo">
  <img src="https://img.shields.io/badge/License-MIT-lightgrey.svg?style=for-the-badge" alt="MIT License">
</p>

---

## ⚡ 10-Second Quickstart & Live Demonstration

Experience the full 8-stage automated SOC L2 triage pipeline locally in under **10 seconds** with zero external dependencies.

### Option 1: Instant Terminal Simulator (Zero Config)
```bash
# Clone the repository
git clone https://github.com/akashjadon04/SOC_Automation_using_n8n.git
cd SOC_Automation_using_n8n

# Run the turnkey 10-second interactive triage simulator
./demo.sh
```
*Or execute automated benchmark mode:*
```bash
python3 quickstart_demo.py --auto
```

### Option 2: Live Interactive SOC Dashboard
Launch the standalone web console to trigger live incidents, inspect IOC extractions, view parallel TI corroboration, and review MITRE ATT&CK playbooks:
```bash
python3 dashboard.py
# Open your browser to: http://localhost:5678
```

### Option 3: Production Docker Stack
Spin up the self-hosted production n8n SOAR orchestrator:
```bash
cp .env.example .env
docker compose up -d
```
Access n8n at `http://localhost:5678` and import `n8n_Workflow_+_Results/n8n_workflow_update-13-public.json`.

---

## 🚀 Overview

Modern Security Operations Centers suffer from extreme **alert fatigue**, with analysts spending up to 20 minutes manually triaging single alerts across disjointed SIEM, EDR, and Threat Intelligence dashboards.

This project delivers an **autonomous L2 SOC automation pipeline** that bridges **Wazuh** (SIEM/XDR), **Suricata** (NIDS), **n8n** (SOAR Orchestration), and **AI Reasoning Models** (Groq llama-3.3-70b with Gemini 2.5 fallback). 

The system achieves:
- **Mean Time to Investigation (MTTI):** Reduced from 15–20 minutes to **15–25 seconds** (or **<1 second** in turnkey simulation).
- **Manual Overhead:** Eliminates 100% of repetitive initial alert extraction, IP/hash reputation queries, and correlation tasks.
- **Enrichment Depth:** Parallel queries across 5 threat intelligence engines with unified confidence scoring.

---

## 📂 Repository Structure

```
├── quickstart_demo.py          # Turnkey 10-second SOC L2 simulation & benchmark engine
├── dashboard.py                # Standalone Web-based SecOps Triage Console (Port 5678)
├── demo.sh                     # Single-command executable launch harness
├── docker-compose.yml          # Production containerized n8n SOAR stack
├── test_wazuh_n8n.py           # Wazuh integratord webhook test dispatcher
├── .env.example                # API key & environment configuration template
├── Master_Wazuh_Alerts_120.txt # 120 curated real-world alerts (CSE-CIC-IDS, APT, SIEM)
├── wazuh-ossec.conf            # Wazuh Manager integration configuration
├── Wazuh_Integrations/         # Production custom integration daemons
│   ├── custom-n8n.py          # Alert reader & HTTP webhook dispatcher (Wazuh 4.x)
│   ├── custom-n8n             # Shell runner for Wazuh framework
│   ├── custom-w2thive.py      # Direct TheHive case creation integration
│   └── custom-w2thive         # Shell runner for TheHive
├── n8n_Workflow_+_Results/     # Production n8n workflows & benchmark logs
│   ├── n8n_workflow_update-13-public.json # Complete 45-node production workflow
│   ├── benchmarkdata-100(cvs).csv         # 100-alert empirical timing logs
│   └── n8n_workflow_README.md             # Deep-dive architecture & node guide
└── Assets/                     # High-resolution architectural schematics & flowcharts
```

---

## 🔄 The 8-Stage SOAR Pipeline Architecture

<p align="center">
  <img src="Assets/n8n raw workflow .png" width="800" alt="n8n SOAR Workflow Engine"><br>
  <b>Figure 2: Production 45-Node n8n Automation Engine</b>
</p>

1. **Webhook Ingestion & Instant ACK:** Wazuh forwards alerts via integratord; n8n acknowledges instantly with `200 OK` to prevent SIEM worker backpressure.
2. **Alert Dedup & Burst Suppression:** Groups identical events within dynamic time windows to suppress notification floods while tracking unique attacking source IPs.
3. **IOC Extraction & Normalization:** Deep regex extraction isolates IPv4/IPv6, SHA256/MD5 hashes, and domains while filtering private RFC 1918 subnets and whitelisted CDNs.
4. **5-Engine Parallel Threat Intel Fan-out:** Simultaneous non-blocking queries to:
   - **AbuseIPDB:** Confidence score, reporting frequency, subnet categorization.
   - **VirusTotal (IP & Domain):** Multi-vendor detection engine consensus.
   - **AlienVault OTX:** Threat pulses, targeted campaigns, active adversary infrastructure.
   - **VirusTotal (Hash):** File reputation and malware family classification.
   - **Hybrid Analysis:** Sandbox behavioral and heuristic threat grading.
5. **Multi-Source Aggregation & Scoring:** Combines TI signals into a deterministic composite indicator score.
6. **L2 AI Threat Investigation:** Sends telemetry to Groq (`llama-3.3-70b-versatile`) with automatic fallback to Gemini 2.5 Flash Lite under strict SOC L2 system prompts:
   - Enforces valid JSON schema output without conversational filler.
   - Assigns unambiguous verdicts: `TRUE_POSITIVE`, `FALSE_POSITIVE`, `BENIGN`, or `NEEDS_INVESTIGATION`.
   - Reconstructs exact MITRE ATT&CK taxonomy (`TA00xx` tactics and `T1xxx` techniques).
   - Computes normalized risk score (0–100).
7. **Automated Playbook Response (P0—P3):** Generates actionable containment commands:
   - **P0 (Immediate Containment):** Edge firewall IP drop or endpoint isolation.
   - **P1 (Evidential Triage):** Process memory dumps, persistence check.
   - **P2 (Remediation):** Credential rotation, session revocation.
   - **P3 (Hardening):** Wazuh rule tuning and active response policies.
8. **Multi-Channel SecOps Dispatch:** Posts colorized incident summaries with interactive buttons to Telegram and generates tracked cases in TheHive.

---

## 📊 Benchmark & Empirical Performance

Empirical validation across 100 consecutive real-world security incidents (documented in `n8n_Workflow_+_Results/benchmarkdata-100(cvs).csv`):

| Metric | Traditional SOC | This Autonomous SOAR | Improvement |
| :--- | :--- | :--- | :--- |
| **Mean Time to Triage (MTTI)** | 12 — 20 minutes | **15 — 25 seconds** | **~48x faster** |
| **IOC Extraction Accuracy** | Manual / Inconsistent | **100% Deterministic** | Zero human error |
| **TI Enrichment Coverage** | 1–2 manual lookup sites | **5 Parallel Engines** | Comprehensive |
| **False Positive Suppression** | High analyst fatigue | **Automated Context Gate** | >85% noise reduction |
| **Playbook Generation** | Manual handbook lookup | **Instant P0–P3 Directives** | Immediate containment |

---

## 👨‍💻 Engineering & Architecture

Designed, developed, and maintained by **[Akash Jadon](https://akashworks.online)**.

- **Portfolio & Works:** [https://akashworks.online](https://akashworks.online)
- **GitHub:** [@akashjadon04](https://github.com/akashjadon04)
- **Specialization:** Autonomous Cyber Defense, SOAR Engineering, Threat Intelligence & Intelligent Cloud Infrastructure.

---

## 📄 License

This project is licensed under the terms of the [MIT License](LICENSE).  
Copyright (c) 2026 **Akash Jadon** (<https://akashworks.online>).
