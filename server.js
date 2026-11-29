#!/usr/bin/env node
/**
 * ═══════════════════════════════════════════════════════════════════════════════
 * ENTERPRISE SOC SOAR SERVER & LIVE EXECUTION INSPECTOR (Port 5678)
 * Architected & Engineered by Akash Jadon (https://akashworks.online)
 * ═══════════════════════════════════════════════════════════════════════════════
 * Zero-infrastructure runtime combining:
 *   • Live n8n Webhook Endpoint: POST /webhook/wazuh-critical-groups
 *   • Real VM Execution of soc-enterprise-soar.json & soc-error-dead-letter.json
 *   • Built-in Enterprise SaaS Simulator (5x TI, Groq/Gemini Failover, Slack, Jira, Linear)
 *   • SQLite / PostgreSQL-compatible Dead-Letter & Audit CSV Store
 *   • Live Web Execution Inspector UI at http://localhost:5678/
 */

const fs = require('node:fs');
const path = require('node:path');
const http = require('node:http');
const { URL } = require('node:url');

const { EnterpriseStore } = require('./src/dlq-store');
const { MockEnterpriseServices } = require('./src/mock-enterprise-services');
const { N8nWorkflowExecutor } = require('./src/n8n-vm-runner');

const ROOT_DIR = __dirname;
const MAIN_WF_PATH = path.join(ROOT_DIR, 'n8n_Workflow_+_Results', 'soc-enterprise-soar.json');
const DLQ_WF_PATH = path.join(ROOT_DIR, 'n8n_Workflow_+_Results', 'soc-error-dead-letter.json');

class EnterpriseSOARServer {
  constructor(options = {}) {
    this.port = options.port ?? Number(process.env.PORT || 5678);
    this.logsDir = options.logsDir || path.join(ROOT_DIR, 'logs');
    this.store = new EnterpriseStore({ logsDir: this.logsDir });
    this.mocks = new MockEnterpriseServices();
    this.sharedGlobal = {};
    this.executions = [];
    this.httpServer = null;
    this.mainWorkflow = JSON.parse(fs.readFileSync(MAIN_WF_PATH, 'utf8'));
    this.dlqWorkflow = JSON.parse(fs.readFileSync(DLQ_WF_PATH, 'utf8'));
    this.envOverrides = options.env || {};
  }

  _buildEnv() {
    return {
      ...this.mocks.getEnvOverrides(),
      ...this.envOverrides
    };
  }

  async _processWebhook(envelope) {
    let ackSent = false;
    let resolveFinished;
    const finishedPromise = new Promise((r) => { resolveFinished = r; });

    return new Promise((resolveAck) => {
      const executor = new N8nWorkflowExecutor(this.mainWorkflow, {
        errorWorkflow: this.dlqWorkflow,
        env: this._buildEnv(),
        store: this.store,
        sharedGlobal: this.sharedGlobal,
        onAck: (ackRes) => {
          if (!ackSent) {
            ackSent = true;
            resolveAck({ ackRes, finishedPromise });
          }
        }
      });

      executor.run(envelope, 'Webhook Critical').then((execResult) => {
        this.executions.unshift({
          ...execResult,
          receivedAt: new Date().toISOString()
        });
        if (this.executions.length > 100) this.executions.pop();

        // Concise structured live trace in server console (perfect for 10s demo walkthrough!)
        const sum = execResult.outputs?.['C — SOC Alert Summarizer v6 (Enterprise)']?.[0];
        const aiProv = sum?.AUDIT?.ai_provider || 'N/A';
        const failover = sum?.AUDIT?.failover_used ? ' [FAILOVER->Gemini]' : '';
        const jiraKey = execResult.outputs?.['E — Create Jira Incident']?.[0]?.key || 'SUPPRESSED';
        const linKey = execResult.outputs?.['E — Create Linear Issue']?.[0]?.data?.issueCreate?.issue?.identifier || 'SUPPRESSED';

        if (execResult.ok) {
          const isSup = execResult.steps.some(s => s.node === 'Alert Dedup Gate' && s.status === 'suppressed');
          if (isSup) {
            console.log(`[SOAR] ${execResult.executionId} | DEDUP SUPPRESSED duplicate alert in ${execResult.durationMs}ms`);
          } else {
            console.log(
              `[SOAR] ${execResult.executionId} | Verdict=${sum?.AUDIT?.analysis?.verdict} (${sum?.AUDIT?.analysis?.risk_score}/100) | ` +
              `AI=${aiProv}${failover} | Slack=SENT | Jira=${jiraKey} | Linear=${linKey} | ${execResult.durationMs}ms`
            );
          }
        } else {
          console.error(
            `[SOAR][DLQ] ${execResult.executionId} | FAILED at ${execResult.failedNode}: ${execResult.error} -> Persisted to Dead-Letter Queue`
          );
        }

        resolveFinished(execResult);
        if (!ackSent) {
          ackSent = true;
          resolveAck({ ackRes: { statusCode: 200, body: { status: 'received', execution_id: execResult.executionId } }, finishedPromise });
        }
        return execResult;
      });
    });
  }

  async start() {
    await this.mocks.start();

    return new Promise((resolve) => {
      this.httpServer = http.createServer((req, res) => {
        const chunks = [];
        req.on('data', c => chunks.push(c));
        req.on('end', async () => {
          const rawBody = Buffer.concat(chunks).toString('utf8');
          const url = new URL(req.url, `http://127.0.0.1:${this.port}`);
          const sendJson = (code, obj) => {
            res.writeHead(code, { 'Content-Type': 'application/json', 'Access-Control-Allow-Origin': '*' });
            res.end(JSON.stringify(obj));
          };

          if (req.method === 'OPTIONS') {
            res.writeHead(204, {
              'Access-Control-Allow-Origin': '*',
              'Access-Control-Allow-Methods': 'GET, POST, OPTIONS',
              'Access-Control-Allow-Headers': 'Content-Type, X-Simulate-Groq-Fail, X-Simulate-Fatal-Error'
            });
            return res.end();
          }

          // ── Webhook Critical Endpoint ─────────────────────────────────────
          if (req.method === 'POST' && (url.pathname === '/webhook/wazuh-critical-groups' || url.pathname === '/webhook/wazuh-alerts')) {
            let parsedBody = {};
            try {
              parsedBody = rawBody.trim() ? JSON.parse(rawBody) : {};
            } catch {
              parsedBody = { _simulate_error: 'INVALID_JSON_SYNTAX', rawSnippet: rawBody.slice(0, 200) };
            }

            const envelope = {
              headers: req.headers,
              params: {},
              query: Object.fromEntries(url.searchParams.entries()),
              body: parsedBody
            };

            try {
              const { ackRes, finishedPromise } = await this._processWebhook(envelope);
              if (url.searchParams.get('wait') === 'true') {
                const full = await finishedPromise;
                return sendJson(ackRes.statusCode || 200, { ack: ackRes.body, execution: full });
              }
              return sendJson(ackRes.statusCode || 200, ackRes.body);
            } catch (e) {
              return sendJson(500, { status: 'error', message: e.message });
            }
          }

          // ── API: State & Execution Inspector ──────────────────────────────
          if (req.method === 'GET' && url.pathname === '/api/state') {
            return sendJson(200, {
              port: this.port,
              mocksUrl: this.mocks.baseUrl,
              faults: this.mocks.faults,
              executions: this.executions.slice(0, 25),
              slackMessages: this.mocks.telemetry.slackMessages.slice(0, 20),
              jiraIssues: this.mocks.telemetry.jiraIssues.slice(0, 20),
              linearIssues: this.mocks.telemetry.linearIssues.slice(0, 20),
              dlqRecords: this.store.listDeadLetters(25),
              auditRows: this.store.listAuditExecutions(25),
              csvContent: this.store.readCsv(),
              tiCalls: this.mocks.telemetry.tiCalls,
              aiCalls: { groq: this.mocks.telemetry.groqCalls, gemini: this.mocks.telemetry.geminiCalls }
            });
          }

          if (req.method === 'GET' && url.pathname.startsWith('/api/executions/')) {
            const id = url.pathname.split('/').pop();
            const found = this.executions.find(e => e.executionId === id);
            if (!found) return sendJson(404, { error: 'Execution still running or not found' });
            return sendJson(200, found);
          }

          if (req.method === 'GET' && url.pathname === '/api/csv') {
            res.writeHead(200, {
              'Content-Type': 'text/csv',
              'Content-Disposition': 'attachment; filename="soc_benchmark_audit.csv"'
            });
            return res.end(this.store.readCsv());
          }

          if (req.method === 'POST' && url.pathname === '/api/faults') {
            let body = {};
            try { body = JSON.parse(rawBody || '{}'); } catch {}
            this.mocks.setFaults(body);
            return sendJson(200, { ok: true, faults: this.mocks.faults });
          }

          if (req.method === 'POST' && url.pathname.startsWith('/api/demo/')) {
            const scenario = url.pathname.split('/').pop();
            const map = {
              lsass: path.join(ROOT_DIR, 'mock-alert.json'),
              dos: path.join(ROOT_DIR, 'mock-alerts', 'dos-goldeneye.json'),
              benign: path.join(ROOT_DIR, 'mock-alerts', 'benign-maintenance.json'),
              corrupt: path.join(ROOT_DIR, 'mock-alerts', 'corrupt-dlq.json')
            };
            const filePath = map[scenario] || map.lsass;
            const alertObj = JSON.parse(fs.readFileSync(filePath, 'utf8'));
            // Stamp fresh id/timestamp on interactive click unless corrupt
            if (scenario !== 'corrupt') {
              alertObj.timestamp = new Date().toISOString();
              alertObj.id = `demo-${Date.now()}`;
            }
            const { finishedPromise } = await this._processWebhook({
              headers: { 'content-type': 'application/json' },
              params: {},
              query: {},
              body: alertObj
            });
            const done = await finishedPromise;
            return sendJson(200, done);
          }

          // ── Dashboard UI ──────────────────────────────────────────────────
          if (req.method === 'GET' && (url.pathname === '/' || url.pathname === '/index.html')) {
            res.writeHead(200, { 'Content-Type': 'text/html; charset=utf-8' });
            return res.end(DASHBOARD_HTML);
          }

          sendJson(404, { error: 'Not found' });
        });
      });

      this.httpServer.listen(this.port, '127.0.0.1', () => {
        this.port = this.httpServer.address().port;
        resolve(this);
      });
    });
  }

  async stop() {
    await this.mocks.stop();
    await new Promise((resolve) => {
      if (!this.httpServer) return resolve();
      this.httpServer.closeAllConnections?.();
      this.httpServer.close(() => resolve());
    });
    this.store.close();
  }
}

const DASHBOARD_HTML = `<!DOCTYPE html>
<html lang="en">
<head>
  <meta charset="UTF-8" />
  <meta name="viewport" content="width=device-width, initial-scale=1.0" />
  <title>Enterprise SOC SOAR Execution Console | Akash Jadon</title>
  <link href="https://fonts.googleapis.com/css2?family=JetBrains+Mono:wght@400;600;700&family=Plus+Jakarta+Sans:wght@400;500;600;700;800&display=swap" rel="stylesheet">
  <style>
    :root {
      --bg: #070b12;
      --surface: rgba(15, 23, 42, 0.85);
      --border: rgba(148, 163, 184, 0.14);
      --blue: #3b82f6;
      --cyan: #06b6d4;
      --red: #ef4444;
      --amber: #f59e0b;
      --emerald: #10b981;
      --text: #f8fafc;
      --muted: #94a3b8;
    }
    * { box-sizing: border-box; margin: 0; padding: 0; }
    body {
      background: var(--bg);
      background-image:
        radial-gradient(circle at 10% 10%, rgba(59, 130, 246, 0.14), transparent 40%),
        radial-gradient(circle at 90% 90%, rgba(16, 185, 129, 0.08), transparent 40%);
      color: var(--text);
      font-family: 'Plus Jakarta Sans', sans-serif;
      min-height: 100vh;
      display: flex;
      flex-direction: column;
    }
    header {
      padding: 1rem 2rem;
      border-bottom: 1px solid var(--border);
      background: rgba(7, 11, 18, 0.9);
      backdrop-filter: blur(12px);
      display: flex;
      justify-content: space-between;
      align-items: center;
      position: sticky;
      top: 0;
      z-index: 50;
    }
    .brand { display: flex; align-items: center; gap: 0.75rem; }
    .pill {
      font-family: 'JetBrains Mono', monospace;
      font-size: 0.72rem;
      padding: 0.2rem 0.6rem;
      border-radius: 999px;
      background: rgba(16, 185, 129, 0.15);
      border: 1px solid rgba(16, 185, 129, 0.4);
      color: #34d399;
    }
    .container {
      max-width: 1440px;
      margin: 0 auto;
      padding: 1.5rem 2rem;
      width: 100%;
      flex: 1;
      display: grid;
      grid-template-columns: 380px 1fr;
      gap: 1.5rem;
    }
    @media (max-width: 1080px) { .container { grid-template-columns: 1fr; } }
    .card {
      background: var(--surface);
      border: 1px solid var(--border);
      border-radius: 0.85rem;
      padding: 1.25rem;
    }
    .card h2 {
      font-size: 0.95rem;
      font-weight: 700;
      margin-bottom: 0.75rem;
      display: flex;
      align-items: center;
      justify-content: space-between;
    }
    .curl-box {
      background: #020617;
      border: 1px solid var(--border);
      border-radius: 0.5rem;
      padding: 0.75rem;
      font-family: 'JetBrains Mono', monospace;
      font-size: 0.72rem;
      color: #38bdf8;
      overflow-x: auto;
      margin-bottom: 1rem;
      line-height: 1.45;
    }
    .btn {
      width: 100%;
      padding: 0.65rem 0.9rem;
      border-radius: 0.5rem;
      border: 1px solid var(--border);
      background: #1e293b;
      color: white;
      font-weight: 600;
      font-size: 0.82rem;
      cursor: pointer;
      margin-bottom: 0.5rem;
      text-align: left;
      transition: all 0.15s ease;
    }
    .btn:hover { background: #334155; border-color: var(--blue); }
    .btn-primary {
      background: linear-gradient(135deg, #2563eb, #0284c7);
      border: none;
    }
    .btn-danger {
      background: rgba(239, 68, 68, 0.15);
      border-color: rgba(239, 68, 68, 0.4);
      color: #fca5a5;
    }
    .toggle-row {
      display: flex;
      align-items: center;
      justify-content: space-between;
      padding: 0.5rem 0;
      font-size: 0.82rem;
      border-bottom: 1px solid rgba(255,255,255,0.05);
    }
    .grid-metrics {
      display: grid;
      grid-template-columns: repeat(4, 1fr);
      gap: 0.75rem;
      margin-bottom: 1.25rem;
    }
    .metric {
      background: rgba(2, 6, 23, 0.6);
      border: 1px solid var(--border);
      border-radius: 0.6rem;
      padding: 0.85rem;
    }
    .metric .val { font-family: 'JetBrains Mono', monospace; font-size: 1.35rem; font-weight: 800; }
    .metric .lbl { font-size: 0.7rem; color: var(--muted); text-transform: uppercase; margin-top: 0.2rem; }
    .trace-step {
      display: grid;
      grid-template-columns: 220px 1fr 75px 95px;
      gap: 0.5rem;
      padding: 0.42rem 0.6rem;
      font-family: 'JetBrains Mono', monospace;
      font-size: 0.74rem;
      border-bottom: 1px solid rgba(255,255,255,0.04);
      align-items: center;
    }
    .tag {
      padding: 0.15rem 0.45rem;
      border-radius: 0.25rem;
      font-size: 0.68rem;
      font-weight: 700;
      text-align: center;
    }
    .tag-ok { background: rgba(16, 185, 129, 0.18); color: #34d399; }
    .tag-fail { background: rgba(239, 68, 68, 0.2); color: #f87171; }
    .tag-warn { background: rgba(245, 158, 11, 0.2); color: #fbbf24; }
    .tabs { display: flex; gap: 0.5rem; margin-bottom: 1rem; border-bottom: 1px solid var(--border); padding-bottom: 0.5rem; }
    .tab-btn {
      background: transparent;
      border: none;
      color: var(--muted);
      font-weight: 600;
      font-size: 0.82rem;
      padding: 0.4rem 0.75rem;
      cursor: pointer;
      border-radius: 0.4rem;
    }
    .tab-btn.active { background: rgba(59, 130, 246, 0.18); color: #60a5fa; }
    pre {
      background: #020617;
      border: 1px solid var(--border);
      border-radius: 0.5rem;
      padding: 0.85rem;
      font-family: 'JetBrains Mono', monospace;
      font-size: 0.73rem;
      overflow: auto;
      max-height: 360px;
      color: #cbd5e1;
      line-height: 1.5;
    }
    footer {
      padding: 1rem 2rem;
      border-top: 1px solid var(--border);
      text-align: center;
      font-size: 0.82rem;
      color: var(--muted);
    }
    footer a { color: #60a5fa; text-decoration: none; font-weight: 600; }
  </style>
</head>
<body>
  <header>
    <div class="brand">
      <span style="font-size: 1.4rem;">🛡️</span>
      <div>
        <div style="font-weight: 800; font-size: 1rem;">SOC L2 ENTERPRISE SOAR CONSOLE</div>
        <div style="font-size: 0.72rem; color: var(--muted);">Wazuh Webhook → n8n VM Engine → 5x TI → Groq/Gemini Failover → Slack + Jira/Linear + DLQ</div>
      </div>
      <span class="pill">PORT 5678 LIVE</span>
    </div>
    <div style="font-size: 0.78rem; color: var(--muted);">
      <a href="/api/csv" style="color: #34d399; text-decoration: none; font-weight: 600;">⬇ Download Audit CSV</a>
    </div>
  </header>

  <main class="container">
    <aside style="display: flex; flex-direction: column; gap: 1rem;">
      <div class="card">
        <h2>10-Second Live curl Trigger</h2>
        <div class="curl-box">curl -X POST http://localhost:5678/webhook/wazuh-critical-groups \\<br>  -H "Content-Type: application/json" \\<br>  -d @mock-alert.json</div>
        <button class="btn btn-primary" onclick="triggerDemo('lsass')">🚨 Fire LSASS + C2 Dropper (Critical)</button>
        <button class="btn" onclick="triggerDemo('dos')">🌊 Fire Suricata GoldenEye DoS</button>
        <button class="btn" onclick="triggerDemo('benign')">🟢 Fire Benign Maintenance (Ticket Suppressed)</button>
        <button class="btn btn-danger" onclick="triggerDemo('corrupt')">💀 Fire Corrupted Payload (Trigger Dead-Letter Queue)</button>
      </div>

      <div class="card">
        <h2>Chaos & Failover Controls</h2>
        <div class="toggle-row">
          <span>Simulate Groq Outage (503 → Gemini)</span>
          <input type="checkbox" id="chkGroq" onchange="updateFaults()">
        </div>
        <div class="toggle-row">
          <span>Simulate VirusTotal Rate-Limit (429)</span>
          <input type="checkbox" id="chkVT" onchange="updateFaults()">
        </div>
        <div class="toggle-row" style="border-bottom: none;">
          <span>Simulate Hybrid Hash Mismatch</span>
          <input type="checkbox" id="chkHash" onchange="updateFaults()">
        </div>
      </div>
    </aside>

    <section style="display: flex; flex-direction: column; gap: 1rem;">
      <div class="grid-metrics">
        <div class="metric"><div class="val" id="mExecs">0</div><div class="lbl">Executions Run</div></div>
        <div class="metric"><div class="val" style="color: #38bdf8;" id="mSlack">0</div><div class="lbl">Slack Alerts Sent</div></div>
        <div class="metric"><div class="val" style="color: #34d399;" id="mTickets">0</div><div class="lbl">Jira + Linear Tickets</div></div>
        <div class="metric"><div class="val" style="color: #f87171;" id="mDlq">0</div><div class="lbl">Dead-Letter Records</div></div>
      </div>

      <div class="card" style="flex: 1;">
        <div class="tabs">
          <button class="tab-btn active" onclick="showTab('trace', this)">Live Execution Log</button>
          <button class="tab-btn" onclick="showTab('slack', this)">Slack Block Kit</button>
          <button class="tab-btn" onclick="showTab('tickets', this)">Jira & Linear Tickets</button>
          <button class="tab-btn" onclick="showTab('dlq', this)">Dead-Letter Queue (SQL/Sheets)</button>
          <button class="tab-btn" onclick="showTab('csv', this)">Audit Benchmark CSV</button>
        </div>

        <div id="tab-trace"></div>
        <div id="tab-slack" style="display:none;"></div>
        <div id="tab-tickets" style="display:none;"></div>
        <div id="tab-dlq" style="display:none;"></div>
        <div id="tab-csv" style="display:none;"></div>
      </div>
    </section>
  </main>

  <footer>
    Engineered & Architected by <a href="https://akashworks.online" target="_blank">Akash Jadon</a> • Zero-Infrastructure Enterprise SOC Stack
  </footer>

  <script>
    let currentTab = 'trace';
    function showTab(name, btn) {
      currentTab = name;
      document.querySelectorAll('.tab-btn').forEach(b => b.classList.remove('active'));
      btn.classList.add('active');
      ['trace','slack','tickets','dlq','csv'].forEach(t => {
        document.getElementById('tab-' + t).style.display = (t === name) ? 'block' : 'none';
      });
    }

    async function updateFaults() {
      await fetch('/api/faults', {
        method: 'POST',
        headers: {'Content-Type':'application/json'},
        body: JSON.stringify({
          failGroq: document.getElementById('chkGroq').checked,
          rateLimitVT: document.getElementById('chkVT').checked,
          hashMismatch: document.getElementById('chkHash').checked
        })
      });
      refresh();
    }

    async function triggerDemo(scenario) {
      await fetch('/api/demo/' + scenario, { method: 'POST' });
      await refresh();
    }

    async function refresh() {
      const res = await fetch('/api/state');
      const data = await res.json();
      document.getElementById('chkGroq').checked = data.faults.failGroq;
      document.getElementById('chkVT').checked = data.faults.rateLimitVT;
      document.getElementById('chkHash').checked = data.faults.hashMismatch;

      document.getElementById('mExecs').textContent = data.executions.length;
      document.getElementById('mSlack').textContent = data.slackMessages.length;
      document.getElementById('mTickets').textContent = data.jiraIssues.length + ' / ' + data.linearIssues.length;
      document.getElementById('mDlq').textContent = data.dlqRecords.length;

      // Render Latest Execution Step Trace
      const latest = data.executions[0];
      if (!latest) {
        document.getElementById('tab-trace').innerHTML = '<p style="color:var(--muted);font-size:0.85rem;">Waiting for incoming Wazuh webhook or click a scenario button on the left...</p>';
      } else {
        const rows = latest.steps.map(s => {
          const cls = s.status === 'failed' ? 'tag-fail' : (s.status.includes('branch_true') || s.status === 'suppressed' ? 'tag-warn' : 'tag-ok');
          return \`<div class="trace-step">
            <span style="color:#f8fafc;font-weight:600;">\${s.node}</span>
            <span style="color:var(--muted);">\${s.summary || s.error || s.type}</span>
            <span>\${s.durationMs}ms</span>
            <span class="tag \${cls}">\${s.status}</span>
          </div>\`;
        }).join('');
        document.getElementById('tab-trace').innerHTML = \`<div style="margin-bottom:0.75rem;font-size:0.82rem;">Latest Execution: <b>\${latest.executionId}</b> (\${latest.durationMs}ms total)</div>\` + rows;
      }

      document.getElementById('tab-slack').innerHTML = '<pre>' + JSON.stringify(data.slackMessages[0] || { info: 'No Slack messages yet' }, null, 2) + '</pre>';
      document.getElementById('tab-tickets').innerHTML = '<pre>' + JSON.stringify({ jira: data.jiraIssues[0] || null, linear: data.linearIssues[0] || null }, null, 2) + '</pre>';
      document.getElementById('tab-dlq').innerHTML = '<pre>' + JSON.stringify(data.dlqRecords, null, 2) + '</pre>';
      document.getElementById('tab-csv').innerHTML = '<pre>' + (data.csvContent || 'No CSV rows recorded yet') + '</pre>';
    }

    refresh();
    setInterval(refresh, 3000);
  </script>
</body>
</html>`;

if (require.main === module) {
  const server = new EnterpriseSOARServer();
  server.start().then(() => {
    console.log('\n═══════════════════════════════════════════════════════════════════════');
    console.log(` 🛡️  SOC L2 ENTERPRISE SOAR SERVER LIVE ON PORT ${server.port}`);
    console.log(` 🌐 Dashboard & Execution Inspector : http://localhost:${server.port}/`);
    console.log(` 🎯 Live Webhook Endpoint           : POST http://localhost:${server.port}/webhook/wazuh-critical-groups`);
    console.log(` 🎭 Mock Enterprise SaaS Mesh       : ${server.mocks.baseUrl}`);
    console.log(` 🗄️  DLQ & Audit SQLite Store        : ${server.store.dbPath}`);
    console.log(' 💼 Architected by Akash Jadon (https://akashworks.online)');
    console.log('═══════════════════════════════════════════════════════════════════════\n');
  });
}

module.exports = { EnterpriseSOARServer };
