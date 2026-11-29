#!/usr/bin/env node
/**
 * ═══════════════════════════════════════════════════════════════════════════════
 * AKASH SOC SENTINEL — AUTONOMOUS ENTERPRISE SOAR SERVER (Port 5678)
 * Engineered & Architected by Akash Jadon (https://akashworks.online)
 * ═══════════════════════════════════════════════════════════════════════════════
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
    this.autoSeed = options.autoSeed ?? false;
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

    const alertObj = this._loadScenarioPayload(scenario, scenario !== 'corrupt');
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

            if (req.method === 'POST' && (
              url.pathname === '/webhook/wazuh-critical-groups' ||
              url.pathname === '/webhook/wazuh-alerts' ||
              url.pathname === '/webhook/soc-ingest'
            )) {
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
              const slimExecs = this.executions.slice(0, 30).map((ex, idx) => {
                if (idx === 0) return ex;
                const keepSum = ex.outputs?.['C — SOC Alert Summarizer v6 (Enterprise)'];
                return {
                  ...ex,
                  outputs: keepSum ? { 'C — SOC Alert Summarizer v6 (Enterprise)': keepSum } : {}
                };
              });
              return sendJson(200, {
                port: this.port,
                mocksUrl: this.mocks.baseUrl,
                faults: this.mocks.faults,
                executions: slimExecs,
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
              const id = decodeURIComponent(url.pathname.split('/').pop());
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
              return sendJson(200, { ok: true, status: 'Session cleared cleanly' });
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

        this.httpServer.on('error', (err) => reject(err));

        this.httpServer.listen(this.port, '127.0.0.1', async () => {
          this.port = this.httpServer.address().port;
          if (this.autoSeed && this.executions.length === 0) {
            try {
              this.store.reset();
              await this._runScenario('lsass');
            } catch (e) {
              console.error('Auto-seed skipped:', e.message);
            }
          }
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
  <title>Akash SOC Sentinel | Autonomous Incident Response</title>
  <link href="https://fonts.googleapis.com/css2?family=JetBrains+Mono:wght@400;600;700&family=Plus+Jakarta+Sans:wght@400;500;600;700;800&display=swap" rel="stylesheet">
  <style>
    :root {
      --bg: #070b12;
      --surface: rgba(15, 23, 42, 0.9);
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
        radial-gradient(circle at 12% 12%, rgba(59, 130, 246, 0.16), transparent 42%),
        radial-gradient(circle at 88% 88%, rgba(16, 185, 129, 0.09), transparent 42%);
      color: var(--text);
      font-family: 'Plus Jakarta Sans', sans-serif;
      min-height: 100vh;
      display: flex;
      flex-direction: column;
    }
    header {
      padding: 0.9rem 1.8rem;
      border-bottom: 1px solid var(--border);
      background: rgba(7, 11, 18, 0.94);
      backdrop-filter: blur(14px);
      display: flex;
      justify-content: space-between;
      align-items: center;
      position: sticky;
      top: 0;
      z-index: 50;
      gap: 0.85rem;
      flex-wrap: wrap;
    }
    .brand { display: flex; align-items: center; gap: 0.75rem; }
    .pill {
      font-family: 'JetBrains Mono', monospace;
      font-size: 0.68rem;
      padding: 0.2rem 0.6rem;
      border-radius: 999px;
      background: rgba(16, 185, 129, 0.16);
      border: 1px solid rgba(16, 185, 129, 0.45);
      color: #34d399;
      font-weight: 700;
    }
    .mode-switch {
      display: inline-flex;
      background: #0f172a;
      border: 1px solid var(--border);
      border-radius: 0.55rem;
      padding: 0.2rem;
      gap: 0.2rem;
    }
    .mode-btn {
      padding: 0.36rem 0.75rem;
      border-radius: 0.4rem;
      border: none;
      background: transparent;
      color: var(--muted);
      font-size: 0.76rem;
      font-weight: 700;
      cursor: pointer;
    }
    .mode-btn.active { background: #2563eb; color: #fff; }
    .header-actions { display: flex; gap: 0.55rem; align-items: center; flex-wrap: wrap; }
    .hdr-btn {
      padding: 0.42rem 0.8rem;
      border-radius: 0.45rem;
      font-size: 0.74rem;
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
    .guide-banner {
      max-width: 1460px;
      width: calc(100% - 3.6rem);
      margin: 1rem auto 0;
      background: linear-gradient(135deg, rgba(37, 99, 235, 0.14), rgba(6, 182, 212, 0.08));
      border: 1px solid rgba(59, 130, 246, 0.3);
      border-radius: 0.8rem;
      padding: 0.95rem 1.25rem;
      display: flex;
      justify-content: space-between;
      align-items: center;
      gap: 1rem;
      flex-wrap: wrap;
    }
    .container {
      max-width: 1460px;
      margin: 0 auto;
      padding: 1.25rem 1.8rem 1.6rem;
      width: 100%;
      flex: 1;
      display: grid;
      grid-template-columns: 350px minmax(0, 1fr);
      gap: 1.4rem;
    }
    .container > aside, .container > section { min-width: 0; }
    @media (max-width: 1080px) { .container { grid-template-columns: minmax(0, 1fr); } }
    .card {
      background: var(--surface);
      border: 1px solid var(--border);
      border-radius: 0.85rem;
      padding: 1.2rem;
      box-shadow: 0 8px 30px rgba(0, 0, 0, 0.3);
      min-width: 0;
      max-width: 100%;
    }
    .card h2 {
      font-size: 0.92rem;
      font-weight: 700;
      margin-bottom: 0.7rem;
      display: flex;
      align-items: center;
      justify-content: space-between;
      color: #e2e8f0;
    }
    .btn {
      width: 100%;
      padding: 0.65rem 0.88rem;
      border-radius: 0.55rem;
      border: 1px solid var(--border);
      background: #1e293b;
      color: white;
      font-weight: 600;
      font-size: 0.79rem;
      cursor: pointer;
      margin-bottom: 0.48rem;
      text-align: left;
      transition: all 0.15s ease;
      display: flex;
      align-items: center;
      justify-content: space-between;
      gap: 0.4rem;
    }
    .btn:hover:not(:disabled) { background: #334155; border-color: var(--blue); transform: translateY(-1px); }
    .btn:disabled { opacity: 0.55; cursor: wait; }
    .btn-hero {
      background: linear-gradient(135deg, #2563eb, #0891b2);
      border: none;
      padding: 0.82rem 1rem;
      font-size: 0.84rem;
      font-weight: 800;
      box-shadow: 0 4px 16px rgba(37, 99, 235, 0.35);
      margin-bottom: 0.75rem;
    }
    .btn-danger { background: rgba(239, 68, 68, 0.14); border-color: rgba(239, 68, 68, 0.38); color: #fca5a5; }
    .btn-warn { background: rgba(245, 158, 11, 0.14); border-color: rgba(245, 158, 11, 0.38); color: #fcd34d; }
    .btn-sub { display: block; font-size: 0.67rem; color: var(--muted); font-weight: 400; margin-top: 0.15rem; }
    .status-banner {
      min-height: 1.35rem;
      font-size: 0.75rem;
      color: #34d399;
      font-family: 'JetBrains Mono', monospace;
      margin-bottom: 0.55rem;
    }
    .curl-wrap { position: relative; margin-bottom: 0.85rem; }
    .curl-box {
      background: #020617;
      border: 1px solid var(--border);
      border-radius: 0.5rem;
      padding: 0.7rem;
      padding-right: 4.5rem;
      font-family: 'JetBrains Mono', monospace;
      font-size: 0.7rem;
      color: #38bdf8;
      overflow-x: auto;
      line-height: 1.45;
    }
    .copy-btn {
      position: absolute;
      top: 0.45rem;
      right: 0.45rem;
      background: rgba(59, 130, 246, 0.22);
      border: 1px solid rgba(59, 130, 246, 0.45);
      color: #93c5fd;
      border-radius: 0.35rem;
      padding: 0.25rem 0.55rem;
      font-size: 0.68rem;
      font-weight: 700;
      cursor: pointer;
    }
    .toggle-row {
      display: flex;
      align-items: center;
      justify-content: space-between;
      padding: 0.5rem 0;
      font-size: 0.79rem;
      border-bottom: 1px solid rgba(255,255,255,0.06);
    }
    .grid-metrics { display: grid; grid-template-columns: repeat(4, 1fr); gap: 0.75rem; }
    @media (max-width: 720px) { .grid-metrics { grid-template-columns: repeat(2, 1fr); } }
    .metric {
      background: rgba(2, 6, 23, 0.68);
      border: 1px solid var(--border);
      border-radius: 0.65rem;
      padding: 0.85rem 1rem;
    }
    .metric .val { font-family: 'JetBrains Mono', monospace; font-size: 1.3rem; font-weight: 800; }
    .metric .lbl { font-size: 0.67rem; color: var(--muted); text-transform: uppercase; margin-top: 0.2rem; letter-spacing: 0.04em; }
    .exec-selector {
      display: flex;
      align-items: center;
      justify-content: space-between;
      gap: 0.75rem;
      background: rgba(2, 6, 23, 0.55);
      border: 1px solid var(--border);
      border-radius: 0.5rem;
      padding: 0.52rem 0.8rem;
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
      font-size: 0.73rem;
      flex: 1;
      min-width: 240px;
    }
    .tag {
      padding: 0.16rem 0.48rem;
      border-radius: 0.25rem;
      font-size: 0.65rem;
      font-weight: 700;
      text-align: center;
      display: inline-block;
      white-space: nowrap;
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
      padding: 0.38rem 0.65rem;
      cursor: pointer;
      border-radius: 0.4rem;
      white-space: nowrap;
    }
    .tab-btn:hover { color: white; background: rgba(255,255,255,0.04); }
    .tab-btn.active { background: rgba(59, 130, 246, 0.22); color: #60a5fa; }
    .story-card {
      background: rgba(2, 6, 23, 0.72);
      border: 1px solid var(--border);
      border-radius: 0.75rem;
      padding: 1.15rem;
      margin-bottom: 1rem;
    }
    .story-steps {
      display: grid;
      grid-template-columns: repeat(4, 1fr);
      gap: 0.65rem;
      margin: 0.85rem 0;
    }
    @media (max-width: 780px) { .story-steps { grid-template-columns: 1fr 1fr; } }
    .story-step {
      background: rgba(15, 23, 42, 0.9);
      border: 1px solid rgba(16, 185, 129, 0.35);
      border-radius: 0.55rem;
      padding: 0.65rem;
      font-size: 0.76rem;
    }
    .verdict-box {
      background: rgba(2, 6, 23, 0.6);
      border: 1px solid var(--border);
      border-radius: 0.6rem;
      padding: 0.9rem;
      margin-bottom: 0.9rem;
      overflow-wrap: anywhere;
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
    .ticket-grid { display: grid; grid-template-columns: 1fr 1fr; gap: 1rem; margin-bottom: 1rem; }
    @media (max-width: 780px) { .ticket-grid { grid-template-columns: 1fr; } }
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
      max-height: 300px;
      max-width: 100%;
      white-space: pre-wrap;
      word-break: break-word;
      overflow-wrap: anywhere;
      color: #cbd5e1;
      line-height: 1.5;
    }
    .canvas-toolbar {
      display: flex;
      justify-content: space-between;
      align-items: center;
      margin-bottom: 0.65rem;
      gap: 0.5rem;
      flex-wrap: wrap;
    }
    .canvas-scroll {
      overflow: hidden;
      max-width: 100%;
      width: 100%;
      border: 1px solid var(--border);
      border-radius: 0.65rem;
      background-color: #060a12;
      background-image: radial-gradient(rgba(148, 163, 184, 0.16) 1px, transparent 1px);
      background-size: 18px 18px;
    }
    .wf-scale-wrap { position: relative; width: 100%; overflow: hidden; }
    .wf-canvas { position: relative; width: 1080px; height: 525px; transform-origin: top left; }
    .wf-svg { position: absolute; inset: 0; width: 100%; height: 100%; pointer-events: none; }
    .wf-wire { fill: none; stroke: rgba(148, 163, 184, 0.35); stroke-width: 2; transition: stroke 0.25s, stroke-width 0.25s; }
    .wf-wire.wire-ok { stroke: #10b981; stroke-width: 2.6; filter: drop-shadow(0 0 4px rgba(16,185,129,0.5)); }
    .wf-wire.wire-warn { stroke: #f59e0b; stroke-width: 2.6; stroke-dasharray: 6 4; filter: drop-shadow(0 0 4px rgba(245,158,11,0.5)); }
    .wf-wire.wire-fail { stroke: #ef4444; stroke-width: 2.6; stroke-dasharray: 6 4; filter: drop-shadow(0 0 5px rgba(239,68,68,0.6)); }
    .wf-wire.wire-standby { stroke: rgba(56, 189, 248, 0.32); stroke-dasharray: 4 4; }
    .wf-node {
      position: absolute;
      width: 132px;
      min-height: 44px;
      padding: 0.35rem 0.48rem;
      background: rgba(15, 23, 42, 0.96);
      border: 1.5px solid rgba(56, 189, 248, 0.38);
      border-radius: 0.45rem;
      cursor: pointer;
      transition: all 0.2s ease;
      box-shadow: 0 4px 12px rgba(0, 0, 0, 0.45);
      display: flex;
      flex-direction: column;
      justify-content: center;
    }
    .wf-node.ti-compact { width: 138px; min-height: 36px; padding: 0.24rem 0.45rem; }
    .wf-node:hover { transform: translateY(-2px); border-color: #60a5fa; z-index: 5; }
    .wf-node.selected { box-shadow: 0 0 0 2px #60a5fa, 0 6px 18px rgba(59,130,246,0.35); border-color: #60a5fa; }
    .wf-node.st-ok { border-color: #10b981; background: rgba(6, 42, 32, 0.94); }
    .wf-node.st-warn { border-color: #f59e0b; background: rgba(48, 30, 6, 0.94); }
    .wf-node.st-fail { border-color: #ef4444; background: rgba(58, 12, 18, 0.95); }
    .wf-node.st-standby { border-color: rgba(56, 189, 248, 0.45); background: rgba(12, 26, 46, 0.9); }
    .wf-node.st-pulse { transform: scale(1.06); box-shadow: 0 0 18px rgba(56, 189, 248, 0.85); border-color: #38bdf8; }
    .wf-title { font-size: 0.68rem; font-weight: 700; color: #f8fafc; white-space: nowrap; overflow: hidden; text-overflow: ellipsis; }
    .wf-sub { font-family: 'JetBrains Mono', monospace; font-size: 0.59rem; color: #cbd5e1; display: flex; justify-content: space-between; gap: 6px; margin-top: 0.12rem; }
    .wf-sub span:first-child { overflow: hidden; text-overflow: ellipsis; white-space: nowrap; }
    .wf-sub span:last-child { flex-shrink: 0; font-weight: 700; }
    .dlq-zone {
      position: absolute;
      left: 145px;
      top: 424px;
      width: 905px;
      height: 82px;
      border: 1px dashed rgba(56, 189, 248, 0.42);
      border-radius: 0.5rem;
      background: rgba(56, 189, 248, 0.04);
      pointer-events: none;
    }
    .dlq-zone-label {
      position: absolute;
      top: -9px;
      left: 12px;
      background: #060a12;
      padding: 0 6px;
      font-family: 'JetBrains Mono', monospace;
      font-size: 0.62rem;
      font-weight: 700;
      color: #38bdf8;
    }
    .node-inspector {
      margin-top: 0.85rem;
      background: rgba(2, 6, 23, 0.75);
      border: 1px solid var(--border);
      border-radius: 0.6rem;
      padding: 0.85rem;
    }
    footer {
      padding: 1.1rem 2rem;
      border-top: 1px solid var(--border);
      background: rgba(7, 11, 18, 0.94);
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
        <div style="font-weight: 800; font-size: 1.02rem; letter-spacing: -0.01em;">AKASH SOC SENTINEL</div>
        <div style="font-size: 0.72rem; color: var(--muted);">Autonomous Cyber Defense → 5x Threat Intel → AI L2 Analysis → Auto Failover → Slack + Jira + Linear</div>
      </div>
      <span class="pill" id="livePill">LIVE READY</span>
    </div>

    <div class="header-actions">
      <div class="mode-switch">
        <button class="mode-btn active" id="btnModeSimple" onclick="setViewMode('simple')">👤 Simple View</button>
        <button class="mode-btn" id="btnModeTech" onclick="setViewMode('tech')">⚙️ Technical View</button>
      </div>
      <button class="hdr-btn" onclick="resetSession()">🧹 Reset</button>
      <a class="hdr-btn" href="/api/csv" style="border-color: rgba(16,185,129,0.4); color: #34d399;">⬇ Export Report CSV</a>
    </div>
  </header>

  <div class="guide-banner" id="guideBanner">
    <div>
      <div style="font-size:0.86rem;font-weight:800;color:#fff;margin-bottom:0.2rem;">How It Works — What This Automation Does For You</div>
      <div style="font-size:0.77rem;color:#cbd5e1;line-height:1.45;">When a security alert arrives, this engine automatically checks <b>5 global threat databases</b>, runs <b>AI security triage</b> (with automatic backup AI failover), filters out duplicate alert noise, alerts your team in <b>Slack</b>, opens tickets in <b>Jira &amp; Linear</b>, and records any errors safely in a backup queue — all in <b>under 1 second</b>.</div>
    </div>
    <button class="hdr-btn" style="background:#2563eb;border-color:#3b82f6;color:white;white-space:nowrap;" onclick="triggerDemo('tour', this)">🚀 Run Full 5-Step Demo</button>
  </div>

  <main class="container">
    <aside style="display: flex; flex-direction: column; gap: 1rem;">
      <div class="card">
        <h2>Step 1 — Pick a Test Scenario</h2>
        <div class="status-banner" id="actionStatus">✓ System Active — click any scenario to watch it run</div>

        <button class="btn btn-hero" onclick="triggerDemo('tour', this)">
          <div><span>🚀 Full Enterprise Showcase</span><span class="btn-sub" style="color:#dbeafe;">Tests Attack, Safe Check, Filter, Backup AI & Safety Net</span></div>
          <span>ALL 5</span>
        </button>

        <button class="btn" onclick="triggerDemo('lsass', this)">
          <div><span>🚨 Hacker Password Theft</span><span class="btn-sub">Catches credential stealing + opens Jira/Slack</span></div>
          <span class="tag tag-fail">ATTACK</span>
        </button>
        <button class="btn" onclick="triggerDemo('dos', this)">
          <div><span>🌊 Server Crash Traffic Flood</span><span class="btn-sub">Detects denial-of-service + blocks attacker IP</span></div>
          <span class="tag tag-fail">FLOOD</span>
        </button>
        <button class="btn" onclick="triggerDemo('benign', this)">
          <div><span>🟢 Normal Safe Activity</span><span class="btn-sub">AI confirms it's harmless & skips ticket spam</span></div>
          <span class="tag tag-ok">SAFE</span>
        </button>
        <button class="btn btn-warn" onclick="triggerDemo('burst', this)">
          <div><span>🛡️ Noise Filter (10x Storm)</span><span class="btn-sub">Groups 10 spam alerts into 1 clean summary</span></div>
          <span class="tag tag-warn">FILTER</span>
        </button>
        <button class="btn btn-warn" onclick="triggerDemo('failover', this)">
          <div><span>🔄 AI Outage Auto-Backup</span><span class="btn-sub">Fails main AI to verify Gemini backup takes over</span></div>
          <span class="tag tag-info">BACKUP</span>
        </button>
        <button class="btn btn-danger" onclick="triggerDemo('corrupt', this)">
          <div><span>🧰 Broken Data Safety Net</span><span class="btn-sub">Sends corrupt input → captures in backup queue</span></div>
          <span class="tag tag-fail">SAFETY</span>
        </button>
      </div>

      <div class="card tech-only" style="display:none;">
        <h2>Developer Webhook & Fault Controls</h2>
        <div class="curl-wrap">
          <div class="curl-box" id="curlCmd">curl -X POST http://localhost:5678/webhook/soc-ingest -H "Content-Type: application/json" -d @mock-alert.json</div>
          <button class="copy-btn" id="copyBtn" onclick="copyCurl()">📋 Copy</button>
        </div>
        <div class="toggle-row">
          <span>Force Primary AI Outage (503)</span>
          <input type="checkbox" id="chkGroq" onchange="updateFaults()">
        </div>
        <div class="toggle-row">
          <span>Force Threat Intel Rate-Limit (429)</span>
          <input type="checkbox" id="chkVT" onchange="updateFaults()">
        </div>
        <div class="toggle-row" style="border-bottom: none;">
          <span>Force File Hash Mismatch</span>
          <input type="checkbox" id="chkHash" onchange="updateFaults()">
        </div>
      </div>
    </aside>

    <section style="display: flex; flex-direction: column; gap: 1rem;">
      <div class="grid-metrics">
        <div class="metric"><div class="val" id="mExecs">0</div><div class="lbl">Incidents Analyzed</div></div>
        <div class="metric"><div class="val" style="color: #38bdf8;" id="mSlack">0</div><div class="lbl">Slack Alerts Sent</div></div>
        <div class="metric"><div class="val" style="color: #34d399;" id="mTickets">0 / 0</div><div class="lbl">Jira / Linear Tickets</div></div>
        <div class="metric"><div class="val" style="color: #f87171;" id="mDlq">0</div><div class="lbl">Safety Queue Captures</div></div>
      </div>

      <div id="simpleOutcomePane"></div>

      <div class="card" style="flex: 1;">
        <div class="exec-selector">
          <span style="font-size: 0.74rem; font-weight: 700; color: var(--muted);">HISTORY:</span>
          <select id="execSelect" onchange="onSelectExecution()"></select>
        </div>

        <div class="tabs">
          <button class="tab-btn active" id="tabBtnCanvas" onclick="showTab('canvas', this)">🕸️ Visual Automation Map</button>
          <button class="tab-btn tech-only" onclick="showTab('trace', this)" style="display:none;">Step Waterfall Logs</button>
          <button class="tab-btn" onclick="showTab('slack', this)">💬 Slack Team Alerts</button>
          <button class="tab-btn" onclick="showTab('tickets', this)">🎫 Jira & Linear Tickets</button>
          <button class="tab-btn" onclick="showTab('dlq', this)">🧰 Safety Backup Queue</button>
          <button class="tab-btn tech-only" onclick="showTab('csv', this)" style="display:none;">📊 Audit CSV</button>
          <button class="tab-btn tech-only" onclick="showTab('telemetry', this)" style="display:none;">5x Engine Telemetry</button>
        </div>

        <div id="tab-canvas"></div>
        <div id="tab-trace" style="display:none;"></div>
        <div id="tab-slack" style="display:none;"></div>
        <div id="tab-tickets" style="display:none;"></div>
        <div id="tab-dlq" style="display:none;"></div>
        <div id="tab-csv" style="display:none;"></div>
        <div id="tab-telemetry" style="display:none;"></div>
      </div>
    </section>
  </main>

  <footer>
    Made with precision by <a href="https://akashworks.online" target="_blank" rel="noopener noreferrer">Akash Jadon</a> • Autonomous SOC Sentinel &amp; Enterprise SOAR
  </footer>

  <script>
    var viewMode = 'simple';
    var currentTab = 'canvas';
    var lastData = null;
    var selectedExecId = null;
    var selectedNodeName = 'C — SOC Alert Summarizer v6 (Enterprise)';
    var fullExecCache = {};
    var lastStateFingerprint = '';

    var GRAPH_NODES = [
      { id: 'Webhook Critical', label: 'Alert Received', sub: 'Security Ingest', icon: '⚡', x: 18, y: 95, stage: 1 },
      { id: 'C — ACK Security Ingress', label: 'Instant Reply', sub: '200 OK ACK', icon: '📤', x: 164, y: 95, stage: 2 },
      { id: 'Enrich Alert', label: 'Clean & Parse', sub: 'Normalize Data', icon: '🧬', x: 310, y: 95, stage: 3 },
      { id: 'Alert Dedup Gate', label: 'Noise Filter', sub: 'Dedup Gate', icon: '🔁', x: 456, y: 95, stage: 4 },
      { id: 'C — Extract IOCs', label: 'Find Clues', sub: 'IPs/URLs/Hash', icon: '🔍', x: 602, y: 95, stage: 5 },

      { id: 'C — TI AbuseIPDB', altNode: 'C — Label AbuseIPDB', label: 'AbuseIPDB', icon: '🛡️', x: 760, y: 14, compact: true, stage: 6 },
      { id: 'C — TI VT IP', altNode: 'C — Label VT IP', label: 'VirusTotal IP', icon: '🦠', x: 760, y: 56, compact: true, stage: 6 },
      { id: 'C — TI OTX', altNode: 'C — Label OTX', label: 'AlienVault OTX', icon: '👽', x: 760, y: 98, compact: true, stage: 6 },
      { id: 'C — TI VT Hash', altNode: 'C — Label VT Hash', label: 'File Reputation', icon: '🔐', x: 760, y: 140, compact: true, stage: 6 },
      { id: 'C — TI Hybrid Analysis', altNode: 'C — Label Hybrid', label: 'Sandbox Scan', icon: '🧪', x: 760, y: 182, compact: true, stage: 6 },

      { id: 'C — Aggregate TI', altNode: 'C — Merge TI Results', label: 'Score Threat', sub: '5x Correlate', icon: '⚖️', x: 924, y: 95, stage: 7 },

      { id: 'Split In Batches (AI Throttle)', altNode: 'Wait (Rate Limit Guard)', label: 'Smart Queue', sub: 'Rate Guard', icon: '⏱️', x: 18, y: 300, stage: 8 },
      { id: 'C — AI Investigation Groq', label: 'Primary AI', sub: 'Llama 3.3 70B', icon: '🧠', x: 164, y: 300, stage: 9 },
      { id: 'If (Main AI Failed)', label: 'Health Check', sub: 'AI Online?', icon: '🔀', x: 310, y: 300, stage: 10 },
      { id: 'C — Parse AI + Build AUDIT', label: 'Build Verdict', sub: 'Primary Result', icon: '✅', x: 456, y: 262, stage: 11 },
      { id: 'AI Investigation Gemini 2.5 Fallback', altNode: 'C — Parse AI Fallback + Build AUDIT', label: 'Backup AI', sub: 'Gemini 2.5', icon: '⚡', x: 456, y: 342, stage: 11, backup: true },
      { id: 'C — SOC Alert Summarizer v6 (Enterprise)', label: 'Action Plan', sub: 'Playbook Builder', icon: '📋', x: 640, y: 300, stage: 12 },

      { id: 'E — Dispatch Slack SecOps', label: 'Notify Slack', icon: '💬', x: 825, y: 242, compact: true, stage: 13 },
      { id: 'E — Create Jira Incident', altNode: 'E — Create Linear Issue', label: 'Jira + Linear', icon: '🎫', x: 825, y: 298, compact: true, stage: 13 },
      { id: 'Convert to Audit CSV', altNode: 'Result Benchmarker v4.2', label: 'Save Report CSV', icon: '📊', x: 825, y: 354, compact: true, stage: 13 },

      { id: 'Error Trigger', dlq: true, label: 'Error Watcher', sub: 'Auto Catcher', icon: '🛡️', x: 164, y: 448, stage: 99 },
      { id: 'Parse Dead-Letter Payload', dlq: true, label: 'Save Evidence', sub: 'DLQ Extractor', icon: '📦', x: 344, y: 448, stage: 100 },
      { id: 'DLQ — Write to PostgreSQL', dlq: true, label: 'SQL Backup DB', sub: 'Postgres Table', icon: '🗄️', x: 524, y: 448, stage: 101 },
      { id: 'DLQ — Append to Google Sheets', dlq: true, label: 'Audit Sheet', sub: 'Sheets Sync', icon: '📗', x: 704, y: 448, stage: 101 },
      { id: 'DLQ — Notify Slack #soc-dlq-alerts', dlq: true, label: 'Alert Ops', sub: 'Slack #soc-dlq', icon: '📢', x: 884, y: 448, stage: 101 }
    ];

    var GRAPH_EDGES = [
      ['Webhook Critical', 'C — ACK Security Ingress'],
      ['C — ACK Security Ingress', 'Enrich Alert'],
      ['Enrich Alert', 'Alert Dedup Gate'],
      ['Alert Dedup Gate', 'C — Extract IOCs'],
      ['C — Extract IOCs', 'C — TI AbuseIPDB'],
      ['C — Extract IOCs', 'C — TI VT IP'],
      ['C — Extract IOCs', 'C — TI OTX'],
      ['C — Extract IOCs', 'C — TI VT Hash'],
      ['C — Extract IOCs', 'C — TI Hybrid Analysis'],
      ['C — TI AbuseIPDB', 'C — Aggregate TI'],
      ['C — TI VT IP', 'C — Aggregate TI'],
      ['C — TI OTX', 'C — Aggregate TI'],
      ['C — TI VT Hash', 'C — Aggregate TI'],
      ['C — TI Hybrid Analysis', 'C — Aggregate TI'],
      ['C — Aggregate TI', 'Split In Batches (AI Throttle)'],
      ['Split In Batches (AI Throttle)', 'C — AI Investigation Groq'],
      ['C — AI Investigation Groq', 'If (Main AI Failed)'],
      ['If (Main AI Failed)', 'C — Parse AI + Build AUDIT'],
      ['If (Main AI Failed)', 'AI Investigation Gemini 2.5 Fallback', 'warn'],
      ['C — Parse AI + Build AUDIT', 'C — SOC Alert Summarizer v6 (Enterprise)'],
      ['AI Investigation Gemini 2.5 Fallback', 'C — SOC Alert Summarizer v6 (Enterprise)', 'warn'],
      ['C — SOC Alert Summarizer v6 (Enterprise)', 'E — Dispatch Slack SecOps'],
      ['C — SOC Alert Summarizer v6 (Enterprise)', 'E — Create Jira Incident'],
      ['C — SOC Alert Summarizer v6 (Enterprise)', 'Convert to Audit CSV'],
      ['Enrich Alert', 'Error Trigger', 'fail'],
      ['Error Trigger', 'Parse Dead-Letter Payload', 'fail'],
      ['Parse Dead-Letter Payload', 'DLQ — Write to PostgreSQL', 'fail'],
      ['Parse Dead-Letter Payload', 'DLQ — Append to Google Sheets', 'fail'],
      ['Parse Dead-Letter Payload', 'DLQ — Notify Slack #soc-dlq-alerts', 'fail']
    ];

    function esc(str) {
      return String(str === undefined || str === null ? '' : str)
        .replace(/&/g, '&amp;')
        .replace(/</g, '&lt;')
        .replace(/>/g, '&gt;')
        .replace(/"/g, '&quot;');
    }

    function setViewMode(mode) {
      viewMode = mode;
      document.getElementById('btnModeSimple').classList.toggle('active', mode === 'simple');
      document.getElementById('btnModeTech').classList.toggle('active', mode === 'tech');
      document.querySelectorAll('.tech-only').forEach(function(el) {
        el.style.display = (mode === 'tech') ? (el.tagName === 'BUTTON' ? 'inline-block' : 'block') : 'none';
      });
      if (mode === 'simple' && (currentTab === 'trace' || currentTab === 'csv' || currentTab === 'telemetry')) {
        showTab('canvas', document.getElementById('tabBtnCanvas'));
      }
      if (lastData) renderCanvas(lastData);
    }

    function showTab(name, btn) {
      currentTab = name;
      document.querySelectorAll('.tab-btn').forEach(function(b) { b.classList.remove('active'); });
      if (btn) btn.classList.add('active');
      ['canvas','trace','slack','tickets','dlq','csv','telemetry'].forEach(function(t) {
        document.getElementById('tab-' + t).style.display = (t === name) ? 'block' : 'none';
      });
      if (name === 'canvas') setTimeout(fitCanvas, 10);
    }

    async function ensureFullExec(execObj) {
      if (!execObj) return null;
      if (execObj.outputs && Object.keys(execObj.outputs).length > 2) return execObj;
      if (fullExecCache[execObj.executionId]) return fullExecCache[execObj.executionId];
      try {
        var r = await fetch('/api/executions/' + encodeURIComponent(execObj.executionId));
        if (r.ok) {
          var full = await r.json();
          fullExecCache[execObj.executionId] = full;
          return full;
        }
      } catch (e) {}
      return execObj;
    }

    async function onSelectExecution() {
      selectedExecId = document.getElementById('execSelect').value;
      if (lastData) {
        var t = lastData.executions.find(function(e) { return e.executionId === selectedExecId; }) || lastData.executions[0];
        var full = await ensureFullExec(t);
        if (full) {
          var idx = lastData.executions.findIndex(function(e) { return e.executionId === full.executionId; });
          if (idx !== -1) lastData.executions[idx] = full;
        }
        renderSimpleOutcome(lastData);
        renderCanvas(lastData);
        renderTrace(lastData);
      }
    }

    function getStepMap(target) {
      var map = {};
      if (!target) return map;
      (target.steps || []).forEach(function(s) {
        if (!map[s.node] || s.status === 'failed' || s.status === 'done' || s.status === 'ok') {
          map[s.node] = s;
        }
      });
      if (target.dlqResult && target.dlqResult.steps) {
        target.dlqResult.steps.forEach(function(s) { map[s.node] = s; });
      }
      return map;
    }

    async function inspectNode(nodeId) {
      selectedNodeName = nodeId;
      if (lastData) {
        var t = lastData.executions.find(function(e) { return e.executionId === selectedExecId; }) || lastData.executions[0];
        var full = await ensureFullExec(t);
        if (full) {
          var idx = lastData.executions.findIndex(function(e) { return e.executionId === full.executionId; });
          if (idx !== -1) lastData.executions[idx] = full;
        }
        renderCanvas(lastData);
      }
    }

    async function copyCurl() {
      var text = document.getElementById('curlCmd').textContent;
      var btn = document.getElementById('copyBtn');
      try { if (navigator.clipboard && navigator.clipboard.writeText) await navigator.clipboard.writeText(text); } catch (e) {}
      btn.textContent = '✓ Copied';
      setTimeout(function() { btn.textContent = '📋 Copy'; }, 1500);
    }

    async function updateFaults() {
      try {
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
      } catch (e) {}
    }

    async function resetSession() {
      var st = document.getElementById('actionStatus');
      st.textContent = 'Resetting workspace...';
      try {
        await fetch('/api/reset', { method: 'POST' });
        selectedExecId = null;
        fullExecCache = {};
        lastStateFingerprint = '';
        await refresh(true);
        st.textContent = '✓ Session cleared cleanly';
      } catch (e) {
        st.textContent = 'Connection error while resetting';
      }
    }

    async function triggerDemo(scenario, btn) {
      var st = document.getElementById('actionStatus');
      var buttons = document.querySelectorAll('aside button');
      buttons.forEach(function(b) { b.disabled = true; });
      st.textContent = 'Running automated scenario "' + scenario + '"...';
      var t0 = performance.now();
      try {
        var r = await fetch('/api/demo/' + scenario, { method: 'POST' });
        if (!r.ok) throw new Error('HTTP ' + r.status);
        selectedExecId = null;
        lastStateFingerprint = '';
        await refresh(true);
        var ms = Math.round(performance.now() - t0);
        st.textContent = '✓ Automated "' + scenario + '" completed in ' + ms + 'ms';
      } catch (err) {
        st.textContent = '✖ Error: ' + err.message;
      } finally {
        buttons.forEach(function(b) { b.disabled = false; });
      }
    }

    async function replayAnimation() {
      var cards = document.querySelectorAll('.wf-node.st-ok, .wf-node.st-warn, .wf-node.st-fail');
      var byStage = {};
      GRAPH_NODES.forEach(function(n) {
        if (!byStage[n.stage]) byStage[n.stage] = [];
        byStage[n.stage].push(n.id);
      });
      var stages = Object.keys(byStage).map(Number).sort(function(a, b) { return a - b; });
      cards.forEach(function(c) { c.classList.remove('st-pulse'); });
      for (var i = 0; i < stages.length; i++) {
        var ids = byStage[stages[i]];
        var matched = [];
        ids.forEach(function(id) {
          var el = document.querySelector('[data-node-id="' + id + '"]');
          if (el && (el.classList.contains('st-ok') || el.classList.contains('st-warn') || el.classList.contains('st-fail'))) {
            el.classList.add('st-pulse');
            matched.push(el);
          }
        });
        if (matched.length) {
          await new Promise(function(r) { setTimeout(r, 170); });
          matched.forEach(function(el) { el.classList.remove('st-pulse'); });
        }
      }
    }

    function renderSimpleOutcome(data) {
      var pane = document.getElementById('simpleOutcomePane');
      var target = data.executions.find(function(e) { return e.executionId === selectedExecId; }) || data.executions[0];
      if (!target) {
        pane.innerHTML = '<div class="story-card"><div style="font-weight:700;font-size:0.9rem;">Ready for Automation</div><p style="font-size:0.8rem;color:var(--muted);margin-top:0.25rem;">Pick any scenario button on the left to watch how alerts are checked, scored, and routed automatically.</p></div>';
        return;
      }

      var stepMap = getStepMap(target);
      var sumOut = target.outputs && target.outputs['C — SOC Alert Summarizer v6 (Enterprise)'] && target.outputs['C — SOC Alert Summarizer v6 (Enterprise)'][0];
      var audit = sumOut && sumOut.AUDIT;
      var isSup = Boolean(stepMap['Alert Dedup Gate'] && stepMap['Alert Dedup Gate'].status === 'suppressed');
      var jiraOut = target.outputs && target.outputs['E — Create Jira Incident'] && target.outputs['E — Create Jira Incident'][0];
      var ticketTxt = (jiraOut && jiraOut.key) ? ('Opened Ticket ' + jiraOut.key) : 'Ticket Not Needed';

      if (!target.ok) {
        pane.innerHTML = '<div class="story-card" style="border-color:rgba(239,68,68,0.45);">' +
          '<div style="display:flex;justify-content:space-between;align-items:center;margin-bottom:0.5rem;">' +
            '<span class="tag tag-fail">🧰 BROKEN DATA CAUGHT BY SAFETY NET</span><span style="font-size:0.75rem;color:var(--muted);">' + target.durationMs + 'ms</span>' +
          '</div>' +
          '<div style="font-size:0.92rem;font-weight:700;margin-bottom:0.35rem;">Corrupted input could not be trusted — automatically archived safely</div>' +
          '<p style="font-size:0.8rem;color:#cbd5e1;line-height:1.5;">Instead of silently crashing, the Error Watcher caught the problem at <b>' + esc(target.failedNode) + '</b>, saved the full data to your SQLite/PostgreSQL Safety Backup Queue, and notified the ops channel on Slack.</p>' +
        '</div>';
        return;
      }

      if (isSup) {
        pane.innerHTML = '<div class="story-card" style="border-color:rgba(245,158,11,0.45);">' +
          '<div style="display:flex;justify-content:space-between;align-items:center;margin-bottom:0.5rem;">' +
            '<span class="tag tag-warn">🛡️ DUPLICATE SPAM AUTOMATICALLY FILTERED</span><span style="font-size:0.75rem;color:var(--muted);">' + target.durationMs + 'ms</span>' +
          '</div>' +
          '<div style="font-size:0.92rem;font-weight:700;margin-bottom:0.35rem;">Repeated traffic alarm was recognized and blocked from spamming your team</div>' +
          '<p style="font-size:0.8rem;color:#cbd5e1;line-height:1.5;">Our Noise Filter spotted this repeat event inside the 5-minute window, saving AI cost and keeping Slack &amp; Jira quiet until the 10-hit burst threshold triggers a single grouped summary.</p>' +
        '</div>';
        return;
      }

      if (!audit) { pane.innerHTML = ''; return; }
      var isBenign = audit.analysis.verdict === 'BENIGN' || audit.analysis.verdict === 'FALSE_POSITIVE';
      var badge = isBenign ? '<span class="tag tag-ok">✅ SAFE ACTIVITY CONFIRMED — ZERO ALARM NOISE</span>' : '<span class="tag tag-fail">🛑 REAL THREAT STOPPED & TICKETED (' + esc(audit.analysis.risk_score) + '/100)</span>';
      var borderCol = isBenign ? 'rgba(16,185,129,0.45)' : 'rgba(239,68,68,0.45)';
      var aiLabel = audit.failover_used ? 'Backup AI (Gemini) seamlessly handled outage' : 'Primary AI verified evidence';
      var tiOk = (audit.threat_intel && audit.threat_intel.engines) ? Object.values(audit.threat_intel.engines).filter(function(v) { return String(v).startsWith('ok'); }).length : 5;
      var actions = audit.analysis.actions || [];

      pane.innerHTML = '<div class="story-card" style="border-color:' + borderCol + ';">' +
        '<div style="display:flex;justify-content:space-between;align-items:center;flex-wrap:wrap;gap:0.5rem;margin-bottom:0.5rem;">' +
          badge +
          '<span style="font-size:0.75rem;color:var(--muted);">Handled automatically in <b>' + target.durationMs + 'ms</b></span>' +
        '</div>' +
        '<div style="font-size:0.94rem;font-weight:700;margin-bottom:0.35rem;">' + esc(audit.analysis.summary) + '</div>' +
        '<p style="font-size:0.8rem;color:#cbd5e1;line-height:1.5;">' + esc(audit.analysis.detail) + '</p>' +
        '<div class="story-steps">' +
          '<div class="story-step"><b>1. Received</b><br><span style="color:#34d399;">✓ Instant ACK (' + (stepMap['C — ACK Security Ingress'] ? stepMap['C — ACK Security Ingress'].durationMs : 1) + 'ms)</span></div>' +
          '<div class="story-step"><b>2. Checked Sources</b><br><span style="color:#34d399;">✓ ' + tiOk + ' Threat Feeds Verified</span></div>' +
          '<div class="story-step"><b>3. AI Decision</b><br><span style="color:' + (audit.failover_used ? '#fbbf24' : '#34d399') + ';">' + esc(aiLabel) + '</span></div>' +
          '<div class="story-step"><b>4. Team Notified</b><br><span style="color:#34d399;">✓ Slack Sent • ' + esc(ticketTxt) + '</span></div>' +
        '</div>' +
        '<div style="font-size:0.77rem;color:#93c5fd;"><b>Recommended Immediate Next Step:</b> ' + esc(actions[0] || 'No action needed') + '</div>' +
      '</div>';
    }

    function renderCanvas(data) {
      var target = data.executions.find(function(e) { return e.executionId === selectedExecId; }) || data.executions[0];
      var stepMap = getStepMap(target);
      if (target && !stepMap[selectedNodeName]) {
        if (!target.ok && stepMap['Parse Dead-Letter Payload']) selectedNodeName = 'Parse Dead-Letter Payload';
        else if (stepMap['Alert Dedup Gate'] && stepMap['Alert Dedup Gate'].status === 'suppressed') selectedNodeName = 'Alert Dedup Gate';
        else if (stepMap['AI Investigation Gemini 2.5 Fallback']) selectedNodeName = 'AI Investigation Gemini 2.5 Fallback';
        else if (stepMap['C — SOC Alert Summarizer v6 (Enterprise)']) selectedNodeName = 'C — SOC Alert Summarizer v6 (Enterprise)';
      }

      var nodePos = {};
      GRAPH_NODES.forEach(function(n) {
        nodePos[n.id] = { x: n.x, y: n.y, w: n.compact ? 138 : 132, h: n.compact ? 36 : 44 };
      });

      var nodeStatusMap = {};
      GRAPH_NODES.forEach(function(n) {
        var st = stepMap[n.id] || (n.altNode && stepMap[n.altNode]);
        if (!target || !st) {
          nodeStatusMap[n.id] = 'standby';
        } else if (st.status === 'failed') {
          nodeStatusMap[n.id] = 'fail';
        } else if (st.status === 'suppressed' || (st.status === 'branch_true' && n.id === 'If (Main AI Failed)') || n.id.indexOf('Gemini') !== -1 || n.dlq) {
          nodeStatusMap[n.id] = n.dlq ? 'fail' : 'warn';
        } else {
          nodeStatusMap[n.id] = 'ok';
        }
      });

      if (target && stepMap['If (Escalate Ticket)'] && stepMap['If (Escalate Ticket)'].status === 'branch_false') {
        nodeStatusMap['E — Create Jira Incident'] = 'standby';
      }

      var svgLines = GRAPH_EDGES.map(function(edge) {
        var a = nodePos[edge[0]], b = nodePos[edge[1]];
        if (!a || !b) return '';
        var x1 = a.x + a.w, y1 = a.y + a.h / 2;
        var x2 = b.x, y2 = b.y + b.h / 2;
        var d;
        if (edge[1] === 'Error Trigger') {
          x1 = a.x + a.w / 2; y1 = a.y + a.h;
          x2 = b.x; y2 = b.y + b.h / 2;
          d = 'M ' + x1 + ' ' + y1 + ' C ' + x1 + ' ' + y2 + ', ' + (x2 - 40) + ' ' + y2 + ', ' + x2 + ' ' + y2;
        } else if (edge[0] === 'C — Aggregate TI' && edge[1] === 'Split In Batches (AI Throttle)') {
          x1 = a.x + a.w / 2; y1 = a.y + a.h;
          x2 = b.x + b.w / 2; y2 = b.y;
          d = 'M ' + x1 + ' ' + y1 + ' C ' + x1 + ' ' + (y1 + 60) + ', ' + x2 + ' ' + (y2 - 60) + ', ' + x2 + ' ' + y2;
        } else {
          var cx = (x1 + x2) / 2;
          d = 'M ' + x1 + ' ' + y1 + ' C ' + cx + ' ' + y1 + ', ' + cx + ' ' + y2 + ', ' + x2 + ' ' + y2;
        }
        var cls = 'wf-wire';
        var sa = nodeStatusMap[edge[0]], sb = nodeStatusMap[edge[1]];
        if (sa !== 'standby' && sb !== 'standby') {
          cls += edge[2] === 'fail' || sb === 'fail' ? ' wire-fail' : (edge[2] === 'warn' || sb === 'warn' ? ' wire-warn' : ' wire-ok');
        } else {
          cls += ' wire-standby';
        }
        return '<path class="' + cls + '" d="' + d + '" />';
      }).join('');

      var nodeBoxes = GRAPH_NODES.map(function(n) {
        var statusType = nodeStatusMap[n.id] || 'standby';
        var stClass = 'st-' + statusType;
        var stepObj = stepMap[n.id] || (n.altNode && stepMap[n.altNode]);
        var badge = stepObj
          ? (stepObj.status === 'failed' ? 'CAUGHT' : (stepObj.status === 'suppressed' ? 'FILTERED' : stepObj.durationMs + 'ms'))
          : (n.dlq || n.backup ? 'ARMED' : (n.id === 'E — Create Jira Incident' && target && stepMap['If (Escalate Ticket)'] ? 'SKIPPED' : 'READY'));
        var selClass = selectedNodeName === n.id ? ' selected' : '';
        var cls = 'wf-node ' + (n.compact ? 'ti-compact ' : '') + stClass + selClass;
        return '<div class="' + cls + '" data-node-id="' + esc(n.id) + '" style="left:' + n.x + 'px;top:' + n.y + 'px;" onclick="inspectNode(this.dataset.nodeId)">' +
          '<div class="wf-title">' + n.icon + ' ' + esc(n.label) + '</div>' +
          '<div class="wf-sub"><span>' + esc(n.sub || (n.stage === 6 ? 'TI Feed' : n.stage >= 13 ? 'Action' : 'Stage')) + '</span><span>' + esc(badge) + '</span></div>' +
        '</div>';
      }).join('');

      var inspectedStep = stepMap[selectedNodeName];
      var inspectedData = null;
      if (target) {
        inspectedData = (target.outputs && target.outputs[selectedNodeName]) ||
          (target.dlqResult && target.dlqResult.outputs && target.dlqResult.outputs[selectedNodeName]) || null;
      }

      var inspectorHtml = (viewMode === 'tech' || inspectedData) ? (
        '<div class="node-inspector">' +
          '<div style="display:flex;justify-content:space-between;align-items:center;margin-bottom:0.45rem;flex-wrap:wrap;gap:0.4rem;">' +
            '<div style="font-size:0.8rem;font-weight:700;">🔎 Live Step Output: <span style="color:#60a5fa;">' + esc(selectedNodeName) + '</span></div>' +
            '<div style="font-size:0.72rem;color:var(--muted);">Status: <b>' + esc(inspectedStep ? inspectedStep.status + ' (' + inspectedStep.durationMs + 'ms)' : 'Standby / Armed') + '</b></div>' +
          '</div>' +
          '<pre style="max-height:190px;">' + esc(inspectedData ? JSON.stringify(inspectedData, null, 2) : (inspectedStep && inspectedStep.error ? 'ERROR CAUGHT BY SAFETY NET: ' + inspectedStep.error : 'This standby node is armed and ready. Switch to Technical View or click an active green node to inspect live JSON payloads.')) + '</pre>' +
        '</div>'
      ) : '';

      var toolbarHtml = '<div class="canvas-toolbar">' +
        '<div style="font-size:0.75rem;color:var(--muted);"><b>Green</b> = Ran Live • <b>Blue (ARMED)</b> = Backup Ready • <b>Amber</b> = Filter/Backup Used • Click any block to inspect data</div>' +
        '<button class="hdr-btn" onclick="replayAnimation()" style="border-color:rgba(56,189,248,0.45);color:#38bdf8;">▶ Watch Step Animation</button>' +
      '</div>';

      document.getElementById('tab-canvas').innerHTML = toolbarHtml +
        '<div class="canvas-scroll"><div class="wf-scale-wrap" id="wfScaleWrap"><div class="wf-canvas" id="wfCanvas">' +
          '<div class="dlq-zone"><span class="dlq-zone-label">Automatic Safety Backup Pipeline (Always Armed — Zero Silent Failures)</span></div>' +
          '<svg class="wf-svg" viewBox="0 0 1080 525">' + svgLines + '</svg>' +
          nodeBoxes +
        '</div></div></div>' + inspectorHtml;
      fitCanvas();
    }

    function fitCanvas() {
      var wrap = document.getElementById('wfScaleWrap');
      var canvas = document.getElementById('wfCanvas');
      if (!wrap || !canvas) return;
      var avail = wrap.clientWidth || 780;
      var scale = Math.min(1, avail / 1080);
      canvas.style.transform = 'scale(' + scale.toFixed(4) + ')';
      wrap.style.height = Math.ceil(525 * scale) + 'px';
    }
    window.addEventListener('resize', fitCanvas);

    function renderTrace(data) {
      var target = data.executions.find(function(e) { return e.executionId === selectedExecId; }) || data.executions[0];
      if (!target) {
        document.getElementById('tab-trace').innerHTML = '<p style="color:var(--muted);font-size:0.85rem;padding:1rem 0;">Run any scenario on the left to inspect technical node step waterfall logs.</p>';
        return;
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
      document.getElementById('tab-trace').innerHTML = rows;
    }

    function renderSlack(data) {
      if (!data.slackMessages.length) {
        document.getElementById('tab-slack').innerHTML = '<p style="color:var(--muted);font-size:0.84rem;">No Slack alerts dispatched yet.</p>';
        return;
      }
      var cards = data.slackMessages.slice(0, 6).map(function(m) {
        var p = m.payload || {};
        return '<div class="slack-preview">' +
          '<div style="font-weight:800;color:#fff;margin-bottom:0.3rem;">' + esc(p.username || 'Akash SOC Sentinel') + ' <span style="font-size:0.7rem;color:#94a3b8;font-weight:400;">' + esc(m.receivedAt) + '</span></div>' +
          '<div style="color:#e2e8f0;font-weight:600;">' + esc(p.text) + '</div>' +
        '</div>';
      }).join('');
      document.getElementById('tab-slack').innerHTML = cards + '<details><summary style="cursor:pointer;font-size:0.78rem;color:#60a5fa;margin-bottom:0.5rem;">View Technical Slack Block Kit JSON Payload</summary><pre>' + esc(JSON.stringify(data.slackMessages[0].payload, null, 2)) + '</pre></details>';
    }

    function renderTickets(data) {
      var jiraCards = data.jiraIssues.slice(0, 5).map(function(j) {
        return '<div class="ticket-card" style="margin-bottom:0.65rem;">' +
          '<div style="display:flex;justify-content:space-between;align-items:center;margin-bottom:0.35rem;"><span class="tag tag-info">JIRA ' + esc(j.key) + '</span><span class="tag tag-fail">' + esc(j.payload && j.payload.fields && j.payload.fields.priority && j.payload.fields.priority.name) + '</span></div>' +
          '<div style="font-size:0.82rem;font-weight:700;">' + esc(j.payload && j.payload.fields && j.payload.fields.summary) + '</div>' +
        '</div>';
      }).join('') || '<p style="color:var(--muted);font-size:0.82rem;">No Jira incidents created yet.</p>';

      var linearCards = data.linearIssues.slice(0, 5).map(function(l) {
        return '<div class="ticket-card" style="margin-bottom:0.65rem;">' +
          '<div style="display:flex;justify-content:space-between;align-items:center;margin-bottom:0.35rem;"><span class="tag tag-ok">LINEAR ' + esc(l.identifier) + '</span><span style="font-size:0.7rem;color:var(--muted);">' + esc(l.createdAt) + '</span></div>' +
          '<div style="font-size:0.82rem;font-weight:700;">' + esc(l.title) + '</div>' +
        '</div>';
      }).join('') || '<p style="color:var(--muted);font-size:0.82rem;">No Linear issues created yet.</p>';

      document.getElementById('tab-tickets').innerHTML =
        '<div class="ticket-grid"><div><h3 style="font-size:0.82rem;margin-bottom:0.5rem;">Jira Security Incidents</h3>' + jiraCards + '</div>' +
        '<div><h3 style="font-size:0.82rem;margin-bottom:0.5rem;">Linear Engineering Tasks</h3>' + linearCards + '</div></div>';
    }

    function renderDlq(data) {
      if (!data.dlqRecords.length) {
        document.getElementById('tab-dlq').innerHTML = '<p style="color:var(--muted);font-size:0.84rem;">Safety Queue is clean (0 failures). Click <b>"🧰 Broken Data Safety Net"</b> to test automatic failure capture.</p>';
        return;
      }
      var rows = data.dlqRecords.map(function(r) {
        return '<tr><td>' + esc(r.id) + '</td><td>' + esc(r.failed_node) + '</td><td style="color:#f87171;">' + esc(r.error_message) + '</td><td><span class="tag tag-warn">' + esc(r.retry_status) + '</span></td><td>' + esc(r.failed_at) + '</td></tr>';
      }).join('');
      document.getElementById('tab-dlq').innerHTML =
        '<div class="table-scroll"><table><thead><tr><th>Backup ID</th><th>Step Caught</th><th>Reason</th><th>Status</th><th>Time</th></tr></thead><tbody>' + rows + '</tbody></table></div>' +
        '<details style="margin-top:0.8rem;"><summary style="cursor:pointer;font-size:0.78rem;color:#60a5fa;">Inspect Saved Raw Evidence</summary><pre style="margin-top:0.4rem;">' + esc(JSON.stringify(data.dlqRecords[0], null, 2)) + '</pre></details>';
    }

    function renderCsv(data) {
      if (!data.csvContent) {
        document.getElementById('tab-csv').innerHTML = '<p style="color:var(--muted);font-size:0.84rem;">No audit rows recorded yet.</p>';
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
          '<div class="metric"><div class="val">' + esc(ti.AbuseIPDB || 0) + '</div><div class="lbl">AbuseIPDB</div></div>' +
          '<div class="metric"><div class="val">' + esc((ti.VT_IP || 0) + (ti.VT_Hash || 0)) + '</div><div class="lbl">VirusTotal</div></div>' +
          '<div class="metric"><div class="val">' + esc(ti.OTX || 0) + '</div><div class="lbl">AlienVault OTX</div></div>' +
          '<div class="metric"><div class="val">' + esc(ti.HybridAnalysis || 0) + '</div><div class="lbl">Hybrid Sandbox</div></div>' +
        '</div>' +
        '<div class="verdict-box"><b>AI Engine Split:</b> Primary AI (Groq): <b>' + esc(ai.groq || 0) + '</b> • Backup Failover (Gemini): <b>' + esc(ai.gemini || 0) + '</b></div>';
    }

    async function refresh(force) {
      var pill = document.getElementById('livePill');
      try {
        var res = await fetch('/api/state');
        if (!res.ok) throw new Error('HTTP ' + res.status);
        var data = await res.json();
        lastData = data;

        pill.textContent = 'PORT ' + data.port + ' LIVE';
        pill.style.color = '#34d399';

        var g = document.getElementById('chkGroq');
        var v = document.getElementById('chkVT');
        var h = document.getElementById('chkHash');
        if (g) g.checked = Boolean(data.faults.failGroq);
        if (v) v.checked = Boolean(data.faults.rateLimitVT);
        if (h) h.checked = Boolean(data.faults.hashMismatch);

        var fp = JSON.stringify([data.executions.length, data.executions[0] && data.executions[0].executionId, data.slackMessages.length, data.jiraIssues.length, data.linearIssues.length, data.dlqRecords.length, data.faults]);
        if (!force && fp === lastStateFingerprint) return;
        lastStateFingerprint = fp;

        document.getElementById('mExecs').textContent = data.executions.length;
        document.getElementById('mSlack').textContent = data.slackMessages.length;
        document.getElementById('mTickets').textContent = data.jiraIssues.length + ' / ' + data.linearIssues.length;
        document.getElementById('mDlq').textContent = data.dlqRecords.length;

        var sel = document.getElementById('execSelect');
        sel.innerHTML = data.executions.map(function(e) {
          var label = e.executionId + ' — ' + (e.ok ? (e.steps.some(function(s) { return s.status === 'suppressed'; }) ? 'FILTERED DUPLICATE' : 'ANALYZED (' + e.durationMs + 'ms)') : 'SAVED TO SAFETY BACKUP');
          return '<option value="' + esc(e.executionId) + '">' + esc(label) + '</option>';
        }).join('') || '<option value="">No runs yet</option>';
        if (selectedExecId && data.executions.some(function(e) { return e.executionId === selectedExecId; })) {
          sel.value = selectedExecId;
        }

        renderSimpleOutcome(data);
        renderCanvas(data);
        renderTrace(data);
        renderSlack(data);
        renderTickets(data);
        renderDlq(data);
        renderCsv(data);
        renderTelemetry(data);
      } catch (e) {
        pill.textContent = 'RECONNECTING...';
        pill.style.color = '#fbbf24';
      }
    }

    refresh(true);
    setInterval(function() { refresh(false); }, 3000);
  </script>
</body>
</html>`;

if (require.main === module) {
  const args = new Set(process.argv.slice(2));
  const server = new EnterpriseSOARServer({ autoSeed: true });
  server.start().then(() => {
    const dashUrl = `http://127.0.0.1:${server.port}/`;
    console.log('\n═══════════════════════════════════════════════════════════════════════');
    console.log(` 🛡️  AKASH SOC SENTINEL — AUTONOMOUS SOAR LIVE ON PORT ${server.port}`);
    console.log(` 🌐 Dashboard & Visual Map : ${dashUrl}`);
    console.log(` 🎯 Live Webhook Endpoint  : POST ${dashUrl}webhook/soc-ingest`);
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
