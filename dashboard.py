#!/usr/bin/env python3
"""
═══════════════════════════════════════════════════════════════════════════════
 SOC AUTOMATION WEB CONSOLE & LIVE SOAR DASHBOARD
 Engineered by Akash Jadon (https://akashworks.online)
═══════════════════════════════════════════════════════════════════════════════
Zero-dependency, standalone SecOps control pane for live threat triage & simulation.
"""

import sys
import os
import json
import time
from http.server import HTTPServer, BaseHTTPRequestHandler
from urllib.parse import urlparse, parse_qs

# Import logic from quickstart_demo
from quickstart_demo import (
    load_sample_alerts,
    extract_iocs,
    query_threat_intel,
    perform_ai_triage
)

PORT = 5678
HTML_TEMPLATE = """<!DOCTYPE html>
<html lang="en">
<head>
  <meta charset="UTF-8">
  <meta name="viewport" content="width=device-width, initial-scale=1.0">
  <title>SOC L2 Automation Console | Akash Jadon</title>
  <link rel="preconnect" href="https://fonts.googleapis.com">
  <link href="https://fonts.googleapis.com/css2?family=JetBrains+Mono:wght@400;600;700&family=Plus+Jakarta+Sans:wght@400;500;600;700;800&display=swap" rel="stylesheet">
  <style>
    :root {
      --bg: #090d16;
      --card-bg: rgba(16, 24, 40, 0.75);
      --border: rgba(255, 255, 255, 0.08);
      --primary: #3b82f6;
      --accent: #06b6d4;
      --danger: #ef4444;
      --warning: #f59e0b;
      --success: #10b981;
      --text: #f3f4f6;
      --text-muted: #94a3b8;
    }
    * { box-sizing: border-box; margin: 0; padding: 0; }
    body {
      background: var(--bg);
      background-image: 
        radial-gradient(at 0% 0%, rgba(59, 130, 246, 0.12) 0px, transparent 50%),
        radial-gradient(at 100% 100%, rgba(6, 182, 212, 0.08) 0px, transparent 50%);
      color: var(--text);
      font-family: 'Plus Jakarta Sans', sans-serif;
      min-height: 100vh;
      display: flex;
      flex-direction: column;
    }
    header {
      padding: 1.25rem 2rem;
      border-bottom: 1px solid var(--border);
      backdrop-filter: blur(12px);
      background: rgba(9, 13, 22, 0.8);
      display: flex;
      align-items: center;
      justify-content: space-between;
      position: sticky;
      top: 0;
      z-index: 100;
    }
    .logo-area { display: flex; align-items: center; gap: 0.75rem; }
    .badge {
      font-size: 0.75rem;
      font-family: 'JetBrains Mono', monospace;
      padding: 0.25rem 0.6rem;
      border-radius: 9999px;
      background: rgba(59, 130, 246, 0.15);
      border: 1px solid rgba(59, 130, 246, 0.3);
      color: #60a5fa;
    }
    .status-pill {
      display: flex;
      align-items: center;
      gap: 0.5rem;
      font-size: 0.85rem;
      color: var(--text-muted);
    }
    .pulse-dot {
      width: 8px;
      height: 8px;
      background: var(--success);
      border-radius: 50%;
      box-shadow: 0 0 10px var(--success);
    }
    main {
      flex: 1;
      max-width: 1350px;
      margin: 0 auto;
      padding: 2rem;
      width: 100%;
      display: grid;
      grid-template-columns: 360px 1fr;
      gap: 2rem;
    }
    @media (max-width: 1024px) {
      main { grid-template-columns: 1fr; }
    }
    .card {
      background: var(--card-bg);
      border: 1px solid var(--border);
      border-radius: 1rem;
      padding: 1.5rem;
      backdrop-filter: blur(12px);
    }
    .card-title {
      font-size: 1.1rem;
      font-weight: 700;
      margin-bottom: 1rem;
      display: flex;
      align-items: center;
      justify-content: space-between;
    }
    select, button {
      width: 100%;
      font-family: inherit;
      border-radius: 0.5rem;
      padding: 0.75rem 1rem;
      font-size: 0.9rem;
    }
    select {
      background: #1e293b;
      color: var(--text);
      border: 1px solid var(--border);
      margin-bottom: 1rem;
      outline: none;
    }
    .btn-primary {
      background: linear-gradient(135deg, #2563eb, #0284c7);
      color: white;
      font-weight: 700;
      border: none;
      cursor: pointer;
      display: flex;
      align-items: center;
      justify-content: center;
      gap: 0.5rem;
      transition: all 0.2s ease;
      box-shadow: 0 4px 14px rgba(37, 99, 235, 0.35);
    }
    .btn-primary:hover {
      transform: translateY(-2px);
      box-shadow: 0 6px 20px rgba(37, 99, 235, 0.5);
    }
    .pipeline-stepper {
      display: flex;
      flex-direction: column;
      gap: 0.75rem;
      margin-top: 1.5rem;
    }
    .step-item {
      display: flex;
      align-items: center;
      gap: 0.75rem;
      font-size: 0.85rem;
      padding: 0.6rem 0.8rem;
      border-radius: 0.5rem;
      background: rgba(255, 255, 255, 0.03);
      border: 1px solid var(--border);
      transition: all 0.3s;
    }
    .step-item.active {
      border-color: var(--primary);
      background: rgba(59, 130, 246, 0.1);
      color: #93c5fd;
    }
    .step-num {
      width: 20px;
      height: 20px;
      border-radius: 50%;
      background: rgba(255, 255, 255, 0.1);
      display: flex;
      align-items: center;
      justify-content: center;
      font-size: 0.75rem;
      font-weight: bold;
    }
    .step-item.active .step-num {
      background: var(--primary);
      color: white;
    }
    .triage-header {
      display: flex;
      align-items: center;
      justify-content: space-between;
      border-bottom: 1px solid var(--border);
      padding-bottom: 1.25rem;
      margin-bottom: 1.25rem;
    }
    .metric-group { display: flex; gap: 1rem; }
    .metric-box {
      background: rgba(255, 255, 255, 0.03);
      border: 1px solid var(--border);
      padding: 0.75rem 1.25rem;
      border-radius: 0.75rem;
      text-align: center;
    }
    .metric-val {
      font-size: 1.4rem;
      font-weight: 800;
      font-family: 'JetBrains Mono', monospace;
    }
    .metric-lbl {
      font-size: 0.7rem;
      text-transform: uppercase;
      color: var(--text-muted);
      letter-spacing: 0.05em;
    }
    .tag {
      font-family: 'JetBrains Mono', monospace;
      font-size: 0.75rem;
      padding: 0.2rem 0.5rem;
      border-radius: 0.25rem;
      font-weight: 600;
    }
    .tag-critical { background: rgba(239, 68, 68, 0.2); color: #f87171; border: 1px solid rgba(239, 68, 68, 0.4); }
    .tag-high { background: rgba(245, 158, 11, 0.2); color: #fbbf24; border: 1px solid rgba(245, 158, 11, 0.4); }
    .tag-clean { background: rgba(16, 185, 129, 0.2); color: #34d399; border: 1px solid rgba(16, 185, 129, 0.4); }
    .ti-grid {
      display: grid;
      grid-template-columns: repeat(auto-fit, minmax(180px, 1fr));
      gap: 1rem;
      margin: 1.25rem 0;
    }
    .ti-card {
      background: rgba(0, 0, 0, 0.25);
      border: 1px solid var(--border);
      border-radius: 0.5rem;
      padding: 1rem;
    }
    .ti-card-title {
      font-size: 0.8rem;
      font-weight: 600;
      color: var(--text-muted);
      margin-bottom: 0.4rem;
    }
    .ti-card-val {
      font-size: 1.1rem;
      font-weight: 700;
      font-family: 'JetBrains Mono', monospace;
    }
    .playbook-box {
      background: rgba(0, 0, 0, 0.3);
      border-radius: 0.75rem;
      border: 1px solid var(--border);
      padding: 1rem;
      margin-top: 1rem;
    }
    .action-row {
      display: flex;
      align-items: flex-start;
      gap: 0.75rem;
      padding: 0.6rem 0;
      border-bottom: 1px solid rgba(255, 255, 255, 0.05);
      font-size: 0.88rem;
    }
    .action-row:last-child { border-bottom: none; }
    .p-tag {
      font-weight: 800;
      font-family: 'JetBrains Mono', monospace;
      font-size: 0.75rem;
      padding: 0.15rem 0.4rem;
      border-radius: 0.25rem;
    }
    .p0 { background: #ef4444; color: white; }
    .p1 { background: #f59e0b; color: black; }
    .p2 { background: #3b82f6; color: white; }
    .p3 { background: #64748b; color: white; }
    footer {
      padding: 1.5rem;
      border-top: 1px solid var(--border);
      text-align: center;
      font-size: 0.85rem;
      color: var(--text-muted);
    }
    footer a { color: #60a5fa; text-decoration: none; font-weight: 600; }
    footer a:hover { text-decoration: underline; }
  </style>
</head>
<body>
  <header>
    <div class="logo-area">
      <div style="font-size: 1.4rem;">🛡️</div>
      <div>
        <h1 style="font-size: 1.1rem; font-weight: 800; letter-spacing: -0.02em;">SOC AUTOMATION SOAR</h1>
        <p style="font-size: 0.75rem; color: var(--text-muted);">AI-Augmented Incident Triage & Automated Response</p>
      </div>
      <span class="badge">v9.2 PROD</span>
    </div>
    <div class="status-pill">
      <div class="pulse-dot"></div>
      <span>All 5 Threat Engines Online</span>
      <span style="color: var(--border);">|</span>
      <span>Orchestrator: <b>n8n + Wazuh</b></span>
    </div>
  </header>

  <main>
    <section>
      <div class="card">
        <h2 class="card-title">Alert Ingestion Feed</h2>
        <p style="font-size: 0.82rem; color: var(--text-muted); margin-bottom: 1rem;">
          Select a verified security incident from the 120-alert production SIEM dataset.
        </p>

        <label style="font-size: 0.75rem; text-transform: uppercase; color: var(--text-muted); font-weight: 600; display: block; margin-bottom: 0.35rem;">Incident Scenario</label>
        <select id="alertSelect" onchange="loadSelectedAlert()">
          __ALERT_OPTIONS__
        </select>

        <button class="btn-primary" onclick="runTriage()">
          <span>⚡ Execute 10s Live Triage</span>
        </button>

        <div class="pipeline-stepper">
          <div class="step-item active" id="s1"><span class="step-num">1</span> Wazuh Webhook Ingestion (200 OK)</div>
          <div class="step-item" id="s2"><span class="step-num">2</span> Alert Dedup & Normalization</div>
          <div class="step-item" id="s3"><span class="step-num">3</span> Multi-Type IOC Extraction</div>
          <div class="step-item" id="s4"><span class="step-num">4</span> Parallel Threat Intel Fan-out</div>
          <div class="step-item" id="s5"><span class="step-num">5</span> AI L2 ATT&CK Triage</div>
          <div class="step-item" id="s6"><span class="step-num">6</span> Telegram & TheHive Case Creation</div>
        </div>
      </div>
    </section>

    <section>
      <div class="card" id="resultCard">
        <div class="triage-header">
          <div>
            <div style="display: flex; align-items: center; gap: 0.6rem; margin-bottom: 0.4rem;">
              <span id="verdictBadge" class="tag tag-critical">TRUE_POSITIVE</span>
              <span id="severityBadge" class="tag tag-critical">CRITICAL</span>
              <span id="confidenceBadge" class="badge">CONFIDENCE: HIGH</span>
            </div>
            <h2 id="alertDesc" style="font-size: 1.25rem; font-weight: 700; margin-top: 0.25rem;">DoS GoldenEye HTTP Flood Detected</h2>
            <p id="alertSub" style="font-size: 0.82rem; color: var(--text-muted); margin-top: 0.2rem;">Rule ID: 86601 • Agent: ubuntu-prod-server (001)</p>
          </div>
          <div class="metric-group">
            <div class="metric-box">
              <div id="riskVal" class="metric-val" style="color: #ef4444;">95/100</div>
              <div class="metric-lbl">Risk Score</div>
            </div>
            <div class="metric-box">
              <div id="mttiVal" class="metric-val" style="color: #10b981;">18ms</div>
              <div class="metric-lbl">Automated MTTI</div>
            </div>
          </div>
        </div>

        <h3 style="font-size: 0.95rem; font-weight: 700; margin-bottom: 0.5rem;">🎯 MITRE ATT&CK Mapping</h3>
        <div id="mitreContainer" style="display: flex; gap: 0.5rem; flex-wrap: wrap; margin-bottom: 1.25rem;"></div>

        <h3 style="font-size: 0.95rem; font-weight: 700; margin-bottom: 0.5rem;">🌐 Threat Intelligence Corroboration</h3>
        <div class="ti-grid">
          <div class="ti-card">
            <div class="ti-card-title">AbuseIPDB</div>
            <div id="tiAbuse" class="ti-card-val">97% Confidence</div>
          </div>
          <div class="ti-card">
            <div class="ti-card-title">VirusTotal (IP)</div>
            <div id="tiVT" class="ti-card-val">60/85 Engines</div>
          </div>
          <div class="ti-card">
            <div class="ti-card-title">AlienVault OTX</div>
            <div id="tiOTX" class="ti-card-val">7 Pulses</div>
          </div>
          <div class="ti-card">
            <div class="ti-card-title">Hybrid Analysis</div>
            <div id="tiHA" class="ti-card-val">Heuristic Safe</div>
          </div>
        </div>

        <h3 style="font-size: 0.95rem; font-weight: 700; margin-top: 1rem; margin-bottom: 0.5rem;">⚡ Automated Containment Playbook (P0—P3)</h3>
        <div class="playbook-box" id="actionsContainer"></div>
      </div>
    </section>
  </main>

  <footer>
    <p>
      Engineered & Architected by <a href="https://akashworks.online" target="_blank"><b>Akash Jadon</b></a> • 
      Next-Gen SOC Automation & SecOps Orchestration • 
      <a href="https://github.com/akashjadon04/SOC_Automation_using_n8n" target="_blank">GitHub Repository</a>
    </p>
  </footer>

  <script>
    let sampleData = __ALERTS_JSON__;

    function renderTriage(data) {
      document.getElementById('verdictBadge').textContent = data.ai.verdict;
      document.getElementById('verdictBadge').className = 'tag ' + (data.ai.severity === 'CRITICAL' || data.ai.severity === 'HIGH' ? 'tag-critical' : 'tag-clean');
      document.getElementById('severityBadge').textContent = data.ai.severity;
      document.getElementById('severityBadge').className = 'tag ' + (data.ai.severity === 'CRITICAL' || data.ai.severity === 'HIGH' ? 'tag-critical' : 'tag-clean');
      document.getElementById('confidenceBadge').textContent = 'CONFIDENCE: ' + data.ai.confidence;

      document.getElementById('alertDesc').textContent = data.alert.rule.description || 'Security Incident';
      document.getElementById('alertSub').textContent = 'Rule ID: ' + (data.alert.rule.id || 'N/A') + ' • Agent: ' + (data.alert.agent?.name || 'prod-host') + ' (' + (data.alert.agent?.id || '001') + ')';

      document.getElementById('riskVal').textContent = data.ai.risk_score + '/100';
      document.getElementById('riskVal').style.color = data.ai.risk_score >= 80 ? '#ef4444' : (data.ai.risk_score >= 50 ? '#f59e0b' : '#10b981');
      document.getElementById('mttiVal').textContent = data.elapsed_ms + 'ms';

      // MITRE
      const mc = document.getElementById('mitreContainer');
      mc.innerHTML = '';
      (data.ai.mitre_techniques || []).forEach((t, i) => {
        const name = (data.ai.technique_names || [])[i] || 'Threat Activity';
        const span = document.createElement('span');
        span.className = 'badge';
        span.style.background = 'rgba(239, 68, 68, 0.15)';
        span.style.borderColor = 'rgba(239, 68, 68, 0.3)';
        span.style.color = '#fca5a5';
        span.textContent = t + ' — ' + name;
        mc.appendChild(span);
      });

      // TI
      document.getElementById('tiAbuse').textContent = data.ti.abuseipdb.score + '% [' + data.ti.abuseipdb.verdict + ']';
      document.getElementById('tiVT').textContent = data.ti.virustotal_ip.malicious + '/85 [' + data.ti.virustotal_ip.verdict + ']';
      document.getElementById('tiOTX').textContent = data.ti.alienvault_otx.pulses + ' Pulses [' + data.ti.alienvault_otx.verdict + ']';
      document.getElementById('tiHA').textContent = data.ti.hybrid_analysis.threat_score + '/100 [' + data.ti.hybrid_analysis.verdict + ']';

      // Playbook Actions
      const ac = document.getElementById('actionsContainer');
      ac.innerHTML = '';
      (data.ai.actions || []).forEach(act => {
        const parts = act.split('—');
        const p = parts[0].trim();
        const body = parts.slice(1).join('—');
        const row = document.createElement('div');
        row.className = 'action-row';
        row.innerHTML = `<span class="p-tag ${p.toLowerCase()}">${p}</span><span>${body}</span>`;
        ac.appendChild(row);
      });
    }

    async function runTriage() {
      const idx = document.getElementById('alertSelect').value;
      const steps = [1, 2, 3, 4, 5, 6];
      for (const s of steps) {
        document.querySelectorAll('.step-item').forEach(el => el.classList.remove('active'));
        document.getElementById('s' + s).classList.add('active');
        await new Promise(r => setTimeout(r, 90));
      }

      const res = await fetch('/api/triage?index=' + idx);
      const json = await res.json();
      renderTriage(json);
    }

    function loadSelectedAlert() {
      runTriage();
    }

    window.onload = () => {
      runTriage();
    };
  </script>
</body>
</html>
"""

class SOCDashboardServer(BaseHTTPRequestHandler):
    alerts = []

    @classmethod
    def initialize(cls):
        cls.alerts = load_sample_alerts()

    def do_GET(self):
        url = urlparse(self.path)
        if url.path == "/" or url.path == "/index.html":
            options = []
            for i, a in enumerate(self.alerts[:25]):
                r = a.get("rule", {})
                desc = (r.get("description", "Security Alert")[:65] + "...") if len(r.get("description", "")) > 65 else r.get("description", "Alert")
                options.append(f'<option value="{i}">[{r.get("id", "ALRT")}] {desc}</option>')
            
            html = HTML_TEMPLATE.replace("__ALERT_OPTIONS__", "\n".join(options))
            html = html.replace("__ALERTS_JSON__", json.dumps([]))

            self.send_response(200)
            self.send_header("Content-Type", "text/html; charset=utf-8")
            self.end_headers()
            self.wfile.write(html.encode("utf-8"))
            return

        elif url.path == "/api/triage":
            qs = parse_qs(url.query)
            idx = int(qs.get("index", [0])[0])
            alert = self.alerts[idx] if idx < len(self.alerts) else (self.alerts[0] if self.alerts else {})
            
            t0 = time.time()
            iocs = extract_iocs(alert)
            ti = query_threat_intel(iocs, alert)
            ai = perform_ai_triage(alert, iocs, ti)
            dur_ms = int((time.time() - t0) * 1000)

            data = {
                "alert": alert,
                "iocs": iocs,
                "ti": ti,
                "ai": ai,
                "elapsed_ms": dur_ms
            }

            self.send_response(200)
            self.send_header("Content-Type", "application/json")
            self.end_headers()
            self.wfile.write(json.dumps(data).encode("utf-8"))
            return

        self.send_response(404)
        self.end_headers()

def main():
    SOCDashboardServer.initialize()
    port = int(sys.argv[1]) if len(sys.argv) > 1 else PORT
    server = HTTPServer(("0.0.0.0", port), SOCDashboardServer)
    print(f"\n[+] SOC Automation SOAR Dashboard live at: http://localhost:{port}")
    print("[+] Engineered by Akash Jadon (https://akashworks.online)\n")
    try:
        server.serve_forever()
    except KeyboardInterrupt:
        print("\nShutting down dashboard...")

if __name__ == "__main__":
    main()
