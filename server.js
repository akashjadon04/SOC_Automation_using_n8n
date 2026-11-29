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
 *   • One-Click Web Execution Inspector UI at http://localhost:5678/
 */

const fs = require('node:fs');
const path = require('node:path');
const http = require('node:http');
const { URL } = require('node:url');
const { exec } = require('node:child_process');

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
    this._seq = 0;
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

  _loadScenarioPayload(name, unique = false) {
    const map = {
      lsass: path.join(ROOT_DIR, 'mock-alert.json'),
      dos: path.join(ROOT_DIR, 'mock-alerts', 'dos-goldeneye.json'),
      benign: path.join(ROOT_DIR, 'mock-alerts', 'benign-maintenance.json'),
      corrupt: path.join(ROOT_DIR, 'mock-alerts', 'corrupt-dlq.json')
    };
    const fp = map[name] || map.lsass;
    const payload = JSON.parse(fs.readFileSync(fp, 'utf8'));
    if (name !== 'corrupt') {
      payload.timestamp = new Date().toISOString();
      payload.id = `demo-${Date.now()}-${++this._seq}`;
      if (unique) {
        const baseAgent = payload.agent?.name || 'prod-host';
        payload.agent = { ...(payload.agent || {}), name: `${baseAgent}-${this._seq}` };
      }
    }
    return payload;
  }

  async _runScenario(scenario) {
    if (scenario === 'burst') {
      const burstAlert = this._loadScenarioPayload('dos', true);
      const results = [];
      for (let i = 0; i < 10; i++) {
        const { finishedPromise } = await this._processWebhook({
          headers: { 'content-type': 'application/json' },
          params: {},
          query: {},
          body: burstAlert
        });
        results.push(await finishedPromise);
      }
      return { scenario: 'burst', totalSent: 10, latest: results[results.length - 1] };
    }

    if (scenario === 'failover') {
      const alertObj = this._loadScenarioPayload('dos', true);
      const { finishedPromise } = await this._processWebhook({
        headers: { 'content-type': 'application/json', 'x-simulate-groq-fail': 'true' },
        params: {},
        query: {},
        body: alertObj
      });
      return await finishedPromise;
    }

    if (scenario === 'tour') {
      const results = [];
      results.push(await this._runScenario('lsass'));
      results.push(await this._runScenario('benign'));
      results.push(await this._runScenario('burst'));
      results.push(await this._runScenario('failover'));
      results.push(await this._runScenario('corrupt'));
      return { scenario: 'tour', completed: results.length };
    }

    const alertObj = this._loadScenarioPayload(scenario, scenario !== 'corrupt' && scenario !== 'benign');
    const { finishedPromise } = await this._processWebhook({
      headers: { 'content-type': 'application/json' },
      params: {},
      query: {},
      body: alertObj
    });
    return await finishedPromise;
  }

  start() {
    return this.mocks.start().then(() => {
      return new Promise((resolve, reject) => {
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

            if (req.method === 'GET' && url.pathname === '/api/state') {
              return sendJson(200, {
                port: this.port,
                mocksUrl: this.mocks.baseUrl,
                faults: this.mocks.faults,
                executions: this.executions.slice(0, 30),
                slackMessages: this.mocks.telemetry.slackMessages.slice(0, 25),
                jiraIssues: this.mocks.telemetry.jiraIssues.slice(0, 25),
                linearIssues: this.mocks.telemetry.linearIssues.slice(0, 25),
                dlqRecords: this.store.listDeadLetters(30),
                auditRows: this.store.listAuditExecutions(30),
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

            if (req.method === 'POST' && url.pathname === '/api/reset') {
              this.executions = [];
              this.sharedGlobal = {};
              this.mocks.resetTelemetry();
              this.mocks.setFaults({ failGroq: false, rateLimitVT: false, hashMismatch: false });
              this.store.reset();
              return sendJson(200, { ok: true, status: 'Session wiped cleanly' });
            }

            if (req.method === 'POST' && url.pathname.startsWith('/api/demo/')) {
              const scenario = url.pathname.split('/').pop();
              try {
                const resDemo = await this._runScenario(scenario);
                return sendJson(200, resDemo);
              } catch (e) {
                return sendJson(500, { ok: false, error: e.message });
              }
            }

            if (req.method === 'GET' && (url.pathname === '/' || url.pathname === '/index.html')) {
              res.writeHead(200, { 'Content-Type': 'text/html; charset=utf-8' });
              return res.end(DASHBOARD_HTML);
            }

            sendJson(404, { error: 'Not found' });
          });
        });

        this.httpServer.on('error', (err) => {
          reject(err);
        });

        this.httpServer.listen(this.port, '127.0.0.1', () => {
          this.port = this.httpServer.address().port;
          resolve(this);
        });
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
      --surface: rgba(15, 23, 42, 0.88);
      --border: rgba(148, 163, 184, 0.16);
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
        radial-gradient(circle at 12% 12%, rgba(59, 130, 246, 0.15), transparent 42%),
        radial-gradient(circle at 88% 88%, rgba(16, 185, 129, 0.09), transparent 42%);
      color: var(--text);
      font-family: 'Plus Jakarta Sans', sans-serif;
      min-height: 100vh;
      display: flex;
      flex-direction: column;
    }
    header {
      padding: 0.9rem 2rem;
      border-bottom: 1px solid var(--border);
      background: rgba(7, 11, 18, 0.92);
      backdrop-filter: blur(14px);
      display: flex;
      justify-content: space-between;
      align-items: center;
      position: sticky;
      top: 0;
      z-index: 50;
      gap: 1rem;
      flex-wrap: wrap;
    }
    .brand { display: flex; align-items: center; gap: 0.75rem; }
    .pill {
      font-family: 'JetBrains Mono', monospace;
      font-size: 0.7rem;
      padding: 0.22rem 0.65rem;
      border-radius: 999px;
      background: rgba(16, 185, 129, 0.16);
      border: 1px solid rgba(16, 185, 129, 0.45);
      color: #34d399;
      font-weight: 700;
    }
    .header-actions { display: flex; gap: 0.6rem; align-items: center; }
    .hdr-btn {
      padding: 0.42rem 0.85rem;
      border-radius: 0.45rem;
      font-size: 0.76rem;
      font-weight: 700;
      border: 1px solid var(--border);
      background: #1e293b;
      color: var(--text);
      cursor: pointer;
      text-decoration: none;
      display: inline-flex;
      align-items: center;
      gap: 0.35rem;
    }
    .hdr-btn:hover { border-color: var(--blue); background: #334155; }
    .container {
      max-width: 1460px;
      margin: 0 auto;
      padding: 1.5rem 2rem;
      width: 100%;
      flex: 1;
      display: grid;
      grid-template-columns: 360px minmax(0, 1fr);
      gap: 1.5rem;
    }
    .container > aside, .container > section { min-width: 0; }
    @media (max-width: 1080px) { .container { grid-template-columns: minmax(0, 1fr); } }
    .card {
      background: var(--surface);
      border: 1px solid var(--border);
      border-radius: 0.85rem;
      padding: 1.25rem;
      box-shadow: 0 8px 30px rgba(0, 0, 0, 0.3);
      min-width: 0;
      max-width: 100%;
    }
    .card h2 {
      font-size: 0.92rem;
      font-weight: 700;
      margin-bottom: 0.75rem;
      display: flex;
      align-items: center;
      justify-content: space-between;
      color: #e2e8f0;
    }
    .curl-wrap { position: relative; margin-bottom: 0.9rem; }
    .curl-box {
      background: #020617;
      border: 1px solid var(--border);
      border-radius: 0.5rem;
      padding: 0.7rem;
      padding-right: 4.5rem;
      font-family: 'JetBrains Mono', monospace;
      font-size: 0.71rem;
      color: #38bdf8;
      overflow-x: auto;
      line-height: 1.45;
    }
    .copy-btn {
      position: absolute;
      top: 0.45rem;
      right: 0.45rem;
      background: rgba(59, 130, 246, 0.2);
      border: 1px solid rgba(59, 130, 246, 0.4);
      color: #93c5fd;
      border-radius: 0.35rem;
      padding: 0.25rem 0.55rem;
      font-size: 0.68rem;
      font-weight: 700;
      cursor: pointer;
    }
    .copy-btn:hover { background: rgba(59, 130, 246, 0.35); }
    .btn {
      width: 100%;
      padding: 0.62rem 0.9rem;
      border-radius: 0.5rem;
      border: 1px solid var(--border);
      background: #1e293b;
      color: white;
      font-weight: 600;
      font-size: 0.8rem;
      cursor: pointer;
      margin-bottom: 0.48rem;
      text-align: left;
      transition: all 0.15s ease;
      display: flex;
      align-items: center;
      justify-content: space-between;
    }
    .btn:hover:not(:disabled) { background: #334155; border-color: var(--blue); transform: translateY(-1px); }
    .btn:disabled { opacity: 0.55; cursor: wait; }
    .btn-hero {
      background: linear-gradient(135deg, #2563eb, #0891b2);
      border: none;
      padding: 0.78rem 1rem;
      font-size: 0.84rem;
      font-weight: 800;
      box-shadow: 0 4px 16px rgba(37, 99, 235, 0.35);
      margin-bottom: 0.75rem;
    }
    .btn-hero:hover:not(:disabled) { background: linear-gradient(135deg, #1d4ed8, #0e7490); }
    .btn-danger {
      background: rgba(239, 68, 68, 0.14);
      border-color: rgba(239, 68, 68, 0.38);
      color: #fca5a5;
    }
    .btn-warn {
      background: rgba(245, 158, 11, 0.14);
      border-color: rgba(245, 158, 11, 0.38);
      color: #fcd34d;
    }
    .status-banner {
      min-height: 1.4rem;
      font-size: 0.76rem;
      color: #34d399;
      font-family: 'JetBrains Mono', monospace;
      margin-bottom: 0.5rem;
    }
    .toggle-row {
      display: flex;
      align-items: center;
      justify-content: space-between;
      padding: 0.5rem 0;
      font-size: 0.8rem;
      border-bottom: 1px solid rgba(255,255,255,0.06);
    }
    .grid-metrics {
      display: grid;
      grid-template-columns: repeat(4, 1fr);
      gap: 0.75rem;
    }
    .metric {
      background: rgba(2, 6, 23, 0.65);
      border: 1px solid var(--border);
      border-radius: 0.65rem;
      padding: 0.85rem 1rem;
    }
    .metric .val { font-family: 'JetBrains Mono', monospace; font-size: 1.35rem; font-weight: 800; }
    .metric .lbl { font-size: 0.68rem; color: var(--muted); text-transform: uppercase; margin-top: 0.2rem; letter-spacing: 0.04em; }
    .exec-selector {
      display: flex;
      align-items: center;
      justify-content: space-between;
      gap: 0.75rem;
      background: rgba(2, 6, 23, 0.55);
      border: 1px solid var(--border);
      border-radius: 0.5rem;
      padding: 0.55rem 0.8rem;
      margin-bottom: 0.85rem;
      flex-wrap: wrap;
    }
    .exec-selector select {
      background: #0f172a;
      color: var(--text);
      border: 1px solid var(--border);
      border-radius: 0.4rem;
      padding: 0.35rem 0.6rem;
      font-family: 'JetBrains Mono', monospace;
      font-size: 0.74rem;
      flex: 1;
      min-width: 240px;
    }
    .trace-step {
      display: grid;
      grid-template-columns: 245px 1fr 68px 102px;
      gap: 0.5rem;
      padding: 0.42rem 0.6rem;
      font-family: 'JetBrains Mono', monospace;
      font-size: 0.73rem;
      border-bottom: 1px solid rgba(255,255,255,0.04);
      align-items: center;
    }
    .tag {
      padding: 0.16rem 0.45rem;
      border-radius: 0.25rem;
      font-size: 0.66rem;
      font-weight: 700;
      text-align: center;
      display: inline-block;
    }
    .tag-ok { background: rgba(16, 185, 129, 0.18); color: #34d399; }
    .tag-fail { background: rgba(239, 68, 68, 0.22); color: #f87171; }
    .tag-warn { background: rgba(245, 158, 11, 0.22); color: #fbbf24; }
    .tag-info { background: rgba(59, 130, 246, 0.22); color: #93c5fd; }
    .tabs { display: flex; gap: 0.3rem; margin-bottom: 1rem; border-bottom: 1px solid var(--border); padding-bottom: 0.55rem; flex-wrap: wrap; }
    .tab-btn {
      background: transparent;
      border: none;
      color: var(--muted);
      font-weight: 600;
      font-size: 0.74rem;
      padding: 0.38rem 0.62rem;
      cursor: pointer;
      border-radius: 0.4rem;
      white-space: nowrap;
    }
    .tab-btn:hover { color: white; background: rgba(255,255,255,0.04); }
    .tab-btn.active { background: rgba(59, 130, 246, 0.22); color: #60a5fa; }
    .verdict-box {
      background: rgba(2, 6, 23, 0.6);
      border: 1px solid var(--border);
      border-radius: 0.6rem;
      padding: 0.9rem;
      margin-bottom: 0.9rem;
      overflow-wrap: anywhere;
    }
    .slack-preview {
      background: #1a1d21;
      border-left: 4px solid #ef4444;
      border-radius: 0.5rem;
      padding: 1rem;
      font-size: 0.84rem;
      line-height: 1.5;
      margin-bottom: 1rem;
      overflow-wrap: anywhere;
      word-break: break-word;
      white-space: normal;
      max-width: 100%;
    }
    .slack-fields { display: grid; grid-template-columns: 1fr 1fr; gap: 0.65rem; margin: 0.7rem 0; }
    .ticket-grid { display: grid; grid-template-columns: 1fr 1fr; gap: 1rem; margin-bottom: 1rem; }
    @media (max-width: 780px) { .ticket-grid, .slack-fields { grid-template-columns: 1fr; } }
    .ticket-card {
      background: rgba(2, 6, 23, 0.65);
      border: 1px solid var(--border);
      border-radius: 0.6rem;
      padding: 1rem;
      overflow-wrap: anywhere;
      word-break: break-word;
    }
    .table-scroll { overflow-x: auto; max-width: 100%; width: 100%; }
    table { width: 100%; border-collapse: collapse; font-size: 0.72rem; font-family: 'JetBrains Mono', monospace; }
    th, td { text-align: left; padding: 0.45rem 0.5rem; border-bottom: 1px solid rgba(255,255,255,0.06); white-space: nowrap; }
    th { color: var(--muted); font-size: 0.66rem; text-transform: uppercase; background: rgba(2,6,23,0.5); }
    pre {
      background: #020617;
      border: 1px solid var(--border);
      border-radius: 0.5rem;
      padding: 0.85rem;
      font-family: 'JetBrains Mono', monospace;
      font-size: 0.71rem;
      overflow: auto;
      max-height: 320px;
      max-width: 100%;
      white-space: pre-wrap;
      word-break: break-word;
      overflow-wrap: anywhere;
      color: #cbd5e1;
      line-height: 1.5;
    }
    footer {
      padding: 1.1rem 2rem;
      border-top: 1px solid var(--border);
      background: rgba(7, 11, 18, 0.9);
      text-align: center;
      font-size: 0.82rem;
      color: var(--muted);
    }
    footer a { color: #60a5fa; text-decoration: none; font-weight: 700; }
    footer a:hover { text-decoration: underline; color: #93c5fd; }
  </style>
</head>
<body>
  <header>
    <div class="brand">
      <span style="font-size: 1.5rem;">🛡️</span>
      <div>
        <div style="font-weight: 800; font-size: 1.02rem; letter-spacing: -0.01em;">SOC L2 ENTERPRISE SOAR CONSOLE</div>
        <div style="font-size: 0.73rem; color: var(--muted);">Wazuh Webhook → n8n VM Engine → 5x Threat Intel → Groq/Gemini Failover → Slack + Jira + Linear + DLQ</div>
      </div>
      <span class="pill" id="livePill">PORT 5678 LIVE</span>
    </div>
    <div class="header-actions">
      <button class="hdr-btn" onclick="resetSession()">🧹 Reset Session</button>
      <a class="hdr-btn" href="/api/csv" style="border-color: rgba(16,185,129,0.4); color: #34d399;">⬇ Download Audit CSV</a>
    </div>
  </header>

  <main class="container">
    <aside style="display: flex; flex-direction: column; gap: 1rem;">
      <div class="card">
        <h2>One-Click Enterprise Demo</h2>
        <div class="status-banner" id="actionStatus">Ready — click any button or curl webhook</div>

        <button class="btn btn-hero" onclick="triggerDemo('tour', this)">
          <span>🚀 1-Click Full 10s Enterprise Tour</span>
          <span>ALL 5 FLOWS</span>
        </button>

        <button class="btn" onclick="triggerDemo('lsass', this)">
          <span>🚨 Critical LSASS + C2 Dropper</span>
          <span class="tag tag-fail">CRITICAL</span>
        </button>
        <button class="btn" onclick="triggerDemo('dos', this)">
          <span>🌊 Suricata GoldenEye DoS Flood</span>
          <span class="tag tag-fail">CRITICAL</span>
        </button>
        <button class="btn" onclick="triggerDemo('benign', this)">
          <span>🟢 Benign Maintenance Window</span>
          <span class="tag tag-ok">NO TICKET</span>
        </button>
        <button class="btn btn-warn" onclick="triggerDemo('burst', this)">
          <span>⚡ 10x DoS Burst Storm (Dedup Gate)</span>
          <span class="tag tag-warn">DEDUP</span>
        </button>
        <button class="btn btn-warn" onclick="triggerDemo('failover', this)">
          <span>🔄 Groq Outage → Gemini Failover</span>
          <span class="tag tag-info">FAILOVER</span>
        </button>
        <button class="btn btn-danger" onclick="triggerDemo('corrupt', this)">
          <span>💀 Corrupt Payload → Dead-Letter</span>
          <span class="tag tag-fail">DLQ</span>
        </button>
      </div>

      <div class="card">
        <h2>10-Second curl Trigger</h2>
        <div class="curl-wrap">
          <div class="curl-box" id="curlCmd">curl -X POST http://localhost:5678/webhook/wazuh-critical-groups -H "Content-Type: application/json" -d @mock-alert.json</div>
          <button class="copy-btn" id="copyBtn" onclick="copyCurl()">📋 Copy</button>
        </div>

        <h2 style="margin-top: 0.4rem;">Chaos Fault Injection</h2>
        <div class="toggle-row">
          <span>Force Groq 503 (Always Failover)</span>
          <input type="checkbox" id="chkGroq" onchange="updateFaults()">
        </div>
        <div class="toggle-row">
          <span>Force VirusTotal 429 Rate-Limit</span>
          <input type="checkbox" id="chkVT" onchange="updateFaults()">
        </div>
        <div class="toggle-row" style="border-bottom: none;">
          <span>Force Hybrid Hash Mismatch</span>
          <input type="checkbox" id="chkHash" onchange="updateFaults()">
        </div>
      </div>
    </aside>

    <section style="display: flex; flex-direction: column; gap: 1rem;">
      <div class="grid-metrics">
        <div class="metric"><div class="val" id="mExecs">0</div><div class="lbl">Executions Run</div></div>
        <div class="metric"><div class="val" style="color: #38bdf8;" id="mSlack">0</div><div class="lbl">Slack Alerts Sent</div></div>
        <div class="metric"><div class="val" style="color: #34d399;" id="mTickets">0 / 0</div><div class="lbl">Jira / Linear Tickets</div></div>
        <div class="metric"><div class="val" style="color: #f87171;" id="mDlq">0</div><div class="lbl">Dead-Letter Queue</div></div>
      </div>

      <div class="card" style="flex: 1;">
        <div class="exec-selector">
          <span style="font-size: 0.76rem; font-weight: 700; color: var(--muted);">INSPECT EXECUTION:</span>
          <select id="execSelect" onchange="onSelectExecution()"></select>
        </div>

        <div class="tabs">
          <button class="tab-btn active" onclick="showTab('trace', this)">Live Execution Log</button>
          <button class="tab-btn" onclick="showTab('slack', this)">Slack Block Kit</button>
          <button class="tab-btn" onclick="showTab('tickets', this)">Jira & Linear Tickets</button>
          <button class="tab-btn" onclick="showTab('dlq', this)">Dead-Letter Queue</button>
          <button class="tab-btn" onclick="showTab('csv', this)">Audit Benchmark CSV</button>
          <button class="tab-btn" onclick="showTab('telemetry', this)">5x TI & AI Telemetry</button>
        </div>

        <div id="tab-trace"></div>
        <div id="tab-slack" style="display:none;"></div>
        <div id="tab-tickets" style="display:none;"></div>
        <div id="tab-dlq" style="display:none;"></div>
        <div id="tab-csv" style="display:none;"></div>
        <div id="tab-telemetry" style="display:none;"></div>
      </div>
    </section>
  </main>

  <footer>
    Made with precision by <a href="https://akashworks.online" target="_blank" rel="noopener noreferrer">Akash Jadon</a> • Next-Gen Autonomous SOC Automation &amp; SOAR Engineering
  </footer>

  <script>
    let currentTab = 'trace';
    let lastData = null;
    let selectedExecId = null;
    let lastStateFingerprint = '';

    function esc(str) {
      return String(str === undefined || str === null ? '' : str)
        .replace(/&/g, '&amp;')
        .replace(/</g, '&lt;')
        .replace(/>/g, '&gt;')
        .replace(/"/g, '&quot;');
    }

    function showTab(name, btn) {
      currentTab = name;
      document.querySelectorAll('.tab-btn').forEach(function(b) { b.classList.remove('active'); });
      btn.classList.add('active');
      ['trace','slack','tickets','dlq','csv','telemetry'].forEach(function(t) {
        document.getElementById('tab-' + t).style.display = (t === name) ? 'block' : 'none';
      });
    }

    function onSelectExecution() {
      selectedExecId = document.getElementById('execSelect').value;
      if (lastData) renderTrace(lastData);
    }

    async function copyCurl() {
      var text = document.getElementById('curlCmd').textContent;
      var btn = document.getElementById('copyBtn');
      try {
        if (navigator.clipboard && navigator.clipboard.writeText) {
          await navigator.clipboard.writeText(text);
        }
      } catch (e) {}
      btn.textContent = '✓ Copied';
      setTimeout(function() { btn.textContent = '📋 Copy'; }, 1500);
    }

    async function updateFaults() {
      await fetch('/api/faults', {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({
          failGroq: document.getElementById('chkGroq').checked,
          rateLimitVT: document.getElementById('chkVT').checked,
          hashMismatch: document.getElementById('chkHash').checked
        })
      });
      await refresh(true);
    }

    async function resetSession() {
      var st = document.getElementById('actionStatus');
      st.textContent = 'Resetting session...';
      await fetch('/api/reset', { method: 'POST' });
      selectedExecId = null;
      lastStateFingerprint = '';
      await refresh(true);
      st.textContent = '✓ Session cleared cleanly';
    }

    async function triggerDemo(scenario, btn) {
      var st = document.getElementById('actionStatus');
      var buttons = document.querySelectorAll('aside button');
      buttons.forEach(function(b) { b.disabled = true; });
      st.textContent = 'Executing "' + scenario + '" workflow pipeline...';
      var t0 = performance.now();
      try {
        var r = await fetch('/api/demo/' + scenario, { method: 'POST' });
        if (!r.ok) throw new Error('HTTP ' + r.status);
        selectedExecId = null; // jump to new execution
        lastStateFingerprint = '';
        await refresh(true);
        var ms = Math.round(performance.now() - t0);
        st.textContent = '✓ Completed "' + scenario + '" in ' + ms + 'ms';
      } catch (err) {
        st.textContent = '✖ Error: ' + err.message;
      } finally {
        buttons.forEach(function(b) { b.disabled = false; });
      }
    }

    function renderTrace(data) {
      var target = data.executions.find(function(e) { return e.executionId === selectedExecId; }) || data.executions[0];
      if (!target) {
        document.getElementById('tab-trace').innerHTML =
          '<p style="color:var(--muted);font-size:0.85rem;padding:1rem 0;">Click <b>"🚀 1-Click Full 10s Enterprise Tour"</b> or trigger any scenario on the left to inspect live n8n workflow steps.</p>';
        return;
      }

      var sumOut = target.outputs && target.outputs['C — SOC Alert Summarizer v6 (Enterprise)'] && target.outputs['C — SOC Alert Summarizer v6 (Enterprise)'][0];
      var audit = sumOut && sumOut.AUDIT;
      var isSuppressed = target.steps.some(function(s) { return s.node === 'Alert Dedup Gate' && s.status === 'suppressed'; });

      var headerHtml = '';
      if (!target.ok) {
        headerHtml = '<div class="verdict-box" style="border-color:rgba(239,68,68,0.5);">' +
          '<div style="color:#f87171;font-weight:800;margin-bottom:0.3rem;">🚨 EXECUTION FAILED → AUTOMATIC ERROR TRIGGER DEAD-LETTER CAPTURE</div>' +
          '<div style="font-size:0.78rem;color:#cbd5e1;">Failed Node: <b>' + esc(target.failedNode) + '</b> • Error: <code>' + esc(target.error) + '</code></div>' +
          '<div style="font-size:0.75rem;color:#34d399;margin-top:0.35rem;">✓ Payload & stack persisted to Dead-Letter Store (<code>soc_dead_letter_queue</code>) & Slack #soc-dlq-alerts</div>' +
          '</div>';
      } else if (isSuppressed) {
        headerHtml = '<div class="verdict-box" style="border-color:rgba(245,158,11,0.5);">' +
          '<div style="color:#fbbf24;font-weight:800;margin-bottom:0.25rem;">⚡ SUPPRESSED BY ALERT DEDUP GATE</div>' +
          '<div style="font-size:0.78rem;color:#cbd5e1;">Duplicate alert within 5-minute TTL window absorbed cleanly in <b>' + target.durationMs + 'ms</b> without wasting Threat Intel or LLM tokens. Hit threshold (10) flushes a burst summary.</div>' +
          '</div>';
      } else if (audit) {
        var isCrit = audit.analysis.severity === 'CRITICAL' || audit.analysis.severity === 'HIGH';
        var tagCls = isCrit ? 'tag-fail' : 'tag-ok';
        var techs = (audit.analysis.mitre_mapped && audit.analysis.mitre_mapped.techniques) || [];
        var actions = audit.analysis.actions || [];
        headerHtml = '<div class="verdict-box">' +
          '<div style="display:flex;justify-content:space-between;align-items:center;flex-wrap:wrap;gap:0.5rem;margin-bottom:0.5rem;">' +
            '<div><span class="tag ' + tagCls + '">' + esc(audit.analysis.verdict) + '</span> ' +
            '<span class="tag ' + tagCls + '">' + esc(audit.analysis.severity) + ' (' + esc(audit.analysis.risk_score) + '/100)</span> ' +
            '<span class="tag tag-info">' + esc(audit.ai_provider) + (audit.failover_used ? ' ⚡Failover' : '') + '</span></div>' +
            '<div style="font-size:0.74rem;color:var(--muted);">Duration: <b>' + target.durationMs + 'ms</b></div>' +
          '</div>' +
          '<div style="font-size:0.84rem;font-weight:700;margin-bottom:0.35rem;">' + esc(audit.analysis.summary) + '</div>' +
          '<div style="font-size:0.76rem;color:#cbd5e1;margin-bottom:0.45rem;"><b>MITRE ATT&amp;CK:</b> ' + esc(techs.join(', ') || 'None') + ' • <b>P0 Action:</b> ' + esc(actions[0] || 'N/A') + '</div>' +
          '</div>';
      }

      var rows = target.steps.map(function(s) {
        var cls = s.status === 'failed' ? 'tag-fail' : (s.status.indexOf('branch_true') !== -1 || s.status === 'suppressed' ? 'tag-warn' : 'tag-ok');
        return '<div class="trace-step">' +
          '<span style="color:#f8fafc;font-weight:600;">' + esc(s.node) + '</span>' +
          '<span style="color:var(--muted);">' + esc(s.summary || s.error || s.type) + '</span>' +
          '<span>' + s.durationMs + 'ms</span>' +
          '<span class="tag ' + cls + '">' + esc(s.status) + '</span>' +
        '</div>';
      }).join('');

      document.getElementById('tab-trace').innerHTML = headerHtml + rows;
    }

    function renderSlack(data) {
      if (!data.slackMessages.length) {
        document.getElementById('tab-slack').innerHTML = '<p style="color:var(--muted);font-size:0.84rem;">No Slack messages dispatched yet.</p>';
        return;
      }
      var cards = data.slackMessages.slice(0, 5).map(function(m) {
        var p = m.payload || {};
        return '<div class="slack-preview">' +
          '<div style="font-weight:800;color:#fff;margin-bottom:0.35rem;">' + esc(p.username || 'SOC L2 SOAR Sentinel') + ' <span style="font-size:0.7rem;color:#94a3b8;font-weight:400;">' + esc(m.receivedAt) + '</span></div>' +
          '<div style="color:#e2e8f0;font-weight:600;">' + esc(p.text) + '</div>' +
        '</div>';
      }).join('');
      document.getElementById('tab-slack').innerHTML = cards + '<details><summary style="cursor:pointer;font-size:0.78rem;color:#60a5fa;margin-bottom:0.5rem;">View Raw Block Kit JSON Payload</summary><pre>' + esc(JSON.stringify(data.slackMessages[0].payload, null, 2)) + '</pre></details>';
    }

    function renderTickets(data) {
      var jiraCards = data.jiraIssues.slice(0, 5).map(function(j) {
        return '<div class="ticket-card" style="margin-bottom:0.65rem;">' +
          '<div style="display:flex;justify-content:space-between;align-items:center;margin-bottom:0.35rem;"><span class="tag tag-info">JIRA ' + esc(j.key) + '</span><span class="tag tag-fail">' + esc(j.payload && j.payload.fields && j.payload.fields.priority && j.payload.fields.priority.name) + '</span></div>' +
          '<div style="font-size:0.82rem;font-weight:700;">' + esc(j.payload && j.payload.fields && j.payload.fields.summary) + '</div>' +
          '<div style="font-size:0.72rem;color:var(--muted);margin-top:0.3rem;">Labels: ' + esc(((j.payload && j.payload.fields && j.payload.fields.labels) || []).join(', ')) + '</div>' +
        '</div>';
      }).join('') || '<p style="color:var(--muted);font-size:0.82rem;">No Jira incidents created yet.</p>';

      var linearCards = data.linearIssues.slice(0, 5).map(function(l) {
        return '<div class="ticket-card" style="margin-bottom:0.65rem;">' +
          '<div style="display:flex;justify-content:space-between;align-items:center;margin-bottom:0.35rem;"><span class="tag tag-ok">LINEAR ' + esc(l.identifier) + '</span><span style="font-size:0.7rem;color:var(--muted);">' + esc(l.createdAt) + '</span></div>' +
          '<div style="font-size:0.82rem;font-weight:700;">' + esc(l.title) + '</div>' +
        '</div>';
      }).join('') || '<p style="color:var(--muted);font-size:0.82rem;">No Linear issues created yet.</p>';

      document.getElementById('tab-tickets').innerHTML =
        '<div class="ticket-grid"><div><h3 style="font-size:0.82rem;margin-bottom:0.5rem;">Jira Cloud Incidents</h3>' + jiraCards + '</div>' +
        '<div><h3 style="font-size:0.82rem;margin-bottom:0.5rem;">Linear Engineering Issues</h3>' + linearCards + '</div></div>';
    }

    function renderDlq(data) {
      if (!data.dlqRecords.length) {
        document.getElementById('tab-dlq').innerHTML = '<p style="color:var(--muted);font-size:0.84rem;">Dead-Letter Queue is clean (0 failures). Click <b>"💀 Corrupt Payload → Dead-Letter"</b> to test Error Trigger capture.</p>';
        return;
      }
      var rows = data.dlqRecords.map(function(r) {
        return '<tr><td>' + esc(r.id) + '</td><td>' + esc(r.failed_node) + '</td><td style="color:#f87171;">' + esc(r.error_message) + '</td><td><span class="tag tag-warn">' + esc(r.retry_status) + '</span></td><td>' + esc(r.failed_at) + '</td></tr>';
      }).join('');
      document.getElementById('tab-dlq').innerHTML =
        '<div class="table-scroll"><table><thead><tr><th>DLQ ID</th><th>Failed Node</th><th>Error</th><th>Status</th><th>Timestamp</th></tr></thead><tbody>' + rows + '</tbody></table></div>' +
        '<details style="margin-top:0.8rem;"><summary style="cursor:pointer;font-size:0.78rem;color:#60a5fa;">Inspect Latest Raw DLQ Payload</summary><pre style="margin-top:0.4rem;">' + esc(JSON.stringify(data.dlqRecords[0], null, 2)) + '</pre></details>';
    }

    function renderCsv(data) {
      if (!data.csvContent) {
        document.getElementById('tab-csv').innerHTML = '<p style="color:var(--muted);font-size:0.84rem;">No benchmark CSV rows recorded yet.</p>';
        return;
      }
      var lines = data.csvContent.trim().split('\\n');
      var preview = lines.slice(0, 12).map(function(line, idx) {
        var cols = line.split(',').slice(0, 10);
        if (idx === 0) return '<thead><tr>' + cols.map(function(c) { return '<th>' + esc(c) + '</th>'; }).join('') + '</tr></thead>';
        return '<tr>' + cols.map(function(c) { return '<td>' + esc(c) + '</td>'; }).join('') + '</tr>';
      }).join('');
      document.getElementById('tab-csv').innerHTML =
        '<div class="table-scroll" style="margin-bottom:0.8rem;"><table>' + preview + '</table></div>' +
        '<details><summary style="cursor:pointer;font-size:0.78rem;color:#60a5fa;">View Raw CSV (' + (lines.length - 1) + ' rows)</summary><pre style="margin-top:0.4rem;">' + esc(data.csvContent) + '</pre></details>';
    }

    function renderTelemetry(data) {
      var ti = data.tiCalls || {};
      var ai = data.aiCalls || {};
      document.getElementById('tab-telemetry').innerHTML =
        '<div class="grid-metrics" style="margin-bottom:1rem;">' +
          '<div class="metric"><div class="val">' + esc(ti.AbuseIPDB || 0) + '</div><div class="lbl">AbuseIPDB Calls</div></div>' +
          '<div class="metric"><div class="val">' + esc((ti.VT_IP || 0) + (ti.VT_Hash || 0)) + '</div><div class="lbl">VirusTotal IP+Hash</div></div>' +
          '<div class="metric"><div class="val">' + esc(ti.OTX || 0) + '</div><div class="lbl">AlienVault OTX</div></div>' +
          '<div class="metric"><div class="val">' + esc(ti.HybridAnalysis || 0) + '</div><div class="lbl">Hybrid Analysis</div></div>' +
        '</div>' +
        '<div class="verdict-box"><b>AI Inference Telemetry:</b> Groq Primary calls: <b>' + esc(ai.groq || 0) + '</b> • Gemini 2.5 Failover calls: <b>' + esc(ai.gemini || 0) + '</b></div>';
    }

    async function refresh(force) {
      var res = await fetch('/api/state');
      var data = await res.json();
      lastData = data;

      document.getElementById('livePill').textContent = 'PORT ' + data.port + ' LIVE';
      document.getElementById('chkGroq').checked = Boolean(data.faults.failGroq);
      document.getElementById('chkVT').checked = Boolean(data.faults.rateLimitVT);
      document.getElementById('chkHash').checked = Boolean(data.faults.hashMismatch);

      var fp = JSON.stringify([data.executions.length, data.executions[0] && data.executions[0].executionId, data.slackMessages.length, data.jiraIssues.length, data.linearIssues.length, data.dlqRecords.length, data.faults]);
      if (!force && fp === lastStateFingerprint) return;
      lastStateFingerprint = fp;

      document.getElementById('mExecs').textContent = data.executions.length;
      document.getElementById('mSlack').textContent = data.slackMessages.length;
      document.getElementById('mTickets').textContent = data.jiraIssues.length + ' / ' + data.linearIssues.length;
      document.getElementById('mDlq').textContent = data.dlqRecords.length;

      var sel = document.getElementById('execSelect');
      sel.innerHTML = data.executions.map(function(e) {
        var label = e.executionId + ' — ' + (e.ok ? (e.steps.some(function(s) { return s.status === 'suppressed'; }) ? 'DEDUP SUPPRESSED' : 'OK (' + e.durationMs + 'ms)') : 'DLQ FAILED');
        return '<option value="' + esc(e.executionId) + '">' + esc(label) + '</option>';
      }).join('') || '<option value="">No executions yet</option>';
      if (selectedExecId && data.executions.some(function(e) { return e.executionId === selectedExecId; })) {
        sel.value = selectedExecId;
      }

      renderTrace(data);
      renderSlack(data);
      renderTickets(data);
      renderDlq(data);
      renderCsv(data);
      renderTelemetry(data);
    }

    refresh(true);
    setInterval(function() { refresh(false); }, 3000);
  </script>
</body>
</html>`;

if (require.main === module) {
  const args = new Set(process.argv.slice(2));
  const server = new EnterpriseSOARServer();
  server.start().then(() => {
    const dashUrl = `http://127.0.0.1:${server.port}/`;
    console.log('\n═══════════════════════════════════════════════════════════════════════');
    console.log(` 🛡️  SOC L2 ENTERPRISE SOAR SERVER LIVE ON PORT ${server.port}`);
    console.log(` 🌐 Dashboard & Execution Inspector : ${dashUrl}`);
    console.log(` 🎯 Live Webhook Endpoint           : POST ${dashUrl}webhook/wazuh-critical-groups`);
    console.log(` 🎭 Mock Enterprise SaaS Mesh       : ${server.mocks.baseUrl}`);
    console.log(` 🗄️  DLQ & Audit SQLite Store        : ${server.store.dbPath}`);
    console.log(' 💼 Made by Akash Jadon (https://akashworks.online)');
    console.log('═══════════════════════════════════════════════════════════════════════\n');

    if (args.has('--open')) {
      const cmd = process.platform === 'darwin' ? `open "${dashUrl}"` : process.platform === 'win32' ? `start "" "${dashUrl}"` : `xdg-open "${dashUrl}"`;
      exec(cmd, () => {});
    }
  }).catch((err) => {
    if (err.code === 'EADDRINUSE') {
      console.error(`\n[!] Port ${server.port} is already in use. Opening existing instance or pass PORT=5679 npm start.\n`);
      if (args.has('--open') && process.platform === 'darwin') {
        exec(`open "http://127.0.0.1:${server.port}/"`, () => process.exit(0));
        return;
      }
      process.exit(1);
    }
    console.error('[!] Failed to start SOAR Server:', err);
    process.exit(1);
  });
}

module.exports = { EnterpriseSOARServer, DASHBOARD_HTML };
