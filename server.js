#!/usr/bin/env node
/**
 * ═══════════════════════════════════════════════════════════════════════════════
 * AKASH SOC SENTINEL — AUTONOMOUS ENTERPRISE SOAR SERVER (Port 5678)
 * Engineered & Architected by Akash Jadon (https://akashworks.online)
 * ═══════════════════════════════════════════════════════════════════════════════
 * Runs exported n8n SOAR workflows against real external APIs (.env credentials),
 * reports honest HTTP/platform status codes & errors per node (zero faking),
 * exposes live connectivity probes, .env key management, and dual UX views.
 */

const fs = require('node:fs');
const path = require('node:path');
const http = require('node:http');
const { URL } = require('node:url');
const { exec } = require('node:child_process');

const { EnterpriseStore } = require('./src/dlq-store');
const { MockEnterpriseServices } = require('./src/mock-enterprise-services');
const { N8nWorkflowExecutor } = require('./src/n8n-vm-runner');
const {
  loadDotEnv,
  saveDotEnvKeys,
  getPlatformDefinitions,
  probeAllPlatforms,
  maskSecret,
  EDITABLE_ENV_KEYS
} = require('./src/platform-registry');

const ROOT_DIR = __dirname;
const MAIN_WF_PATH = path.join(ROOT_DIR, 'n8n_Workflow_+_Results', 'soc-enterprise-soar.json');
const DLQ_WF_PATH = path.join(ROOT_DIR, 'n8n_Workflow_+_Results', 'soc-error-dead-letter.json');

class EnterpriseSOARServer {
  constructor(options = {}) {
    this.port = options.port ?? Number(process.env.PORT || 5678);
    this.logsDir = options.logsDir || path.join(ROOT_DIR, 'logs');
    this.envPath = options.envPath || path.join(ROOT_DIR, '.env');
    this.store = new EnterpriseStore({ logsDir: this.logsDir });
    // Strict anti-fake rule: live server NEVER auto-hijacks traffic with local mocks.
    // Tests may opt in explicitly via { useMockServices: true }.
    this.useMockServices = Boolean(options.useMockServices);
    this.mocks = this.useMockServices ? new MockEnterpriseServices() : null;
    this.sharedGlobal = {};
    this.executions = [];
    this.platformProbes = [];
    this.httpServer = null;
    this.mainWorkflow = JSON.parse(fs.readFileSync(MAIN_WF_PATH, 'utf8'));
    this.dlqWorkflow = JSON.parse(fs.readFileSync(DLQ_WF_PATH, 'utf8'));
    this.envOverrides = options.env || {};
    this._seq = 0;
    this._liveTelemetry = this._emptyTelemetry();
  }

  _emptyTelemetry() {
    return {
      slackMessages: [],
      jiraIssues: [],
      linearIssues: [],
      tiCalls: { AbuseIPDB: 0, VT_IP: 0, VT_Hash: 0, OTX: 0, HybridAnalysis: 0 },
      aiCalls: { groq: 0, gemini: 0 }
    };
  }

  _buildEnv() {
    const fileEnv = this.useMockServices ? {} : loadDotEnv(this.envPath);
    if (this.mocks) {
      return {
        ...this.mocks.getEnvOverrides(),
        USE_MOCK_SERVICES: 'true',
        ...this.envOverrides
      };
    }
    return {
      ...process.env,
      ...fileEnv,
      ...this.envOverrides,
      USE_MOCK_SERVICES: 'false'
    };
  }

  _recordTelemetry(execResult) {
    if (this.mocks) return;
    const steps = execResult.steps || [];
    const outs = execResult.outputs || {};
    const dlqSteps = execResult.dlqResult?.steps || [];
    const dlqOuts = execResult.dlqResult?.outputs || {};
    const now = new Date().toISOString();

    const stepStatus = (list, name) => list.find(s => s.node === name);

    const tiMap = [
      ['C — TI AbuseIPDB', 'AbuseIPDB'],
      ['C — TI VT IP', 'VT_IP'],
      ['C — TI VT Hash', 'VT_Hash'],
      ['C — TI OTX', 'OTX'],
      ['C — TI Hybrid Analysis', 'HybridAnalysis']
    ];
    for (const [nodeName, metric] of tiMap) {
      const s = stepStatus(steps, nodeName);
      if (s && s.status !== 'skipped') this._liveTelemetry.tiCalls[metric]++;
    }
    if (stepStatus(steps, 'C — AI Investigation Groq')) this._liveTelemetry.aiCalls.groq++;
    if (stepStatus(steps, 'AI Investigation Gemini 2.5 Fallback')) this._liveTelemetry.aiCalls.gemini++;

    // Record Slack attempts (main + DLQ) with honest delivery status
    const sum = outs['C — SOC Alert Summarizer v6 (Enterprise)']?.[0];
    const slackStep = stepStatus(steps, 'E — Dispatch Slack SecOps');
    if (slackStep) {
      const sOut = outs['E — Dispatch Slack SecOps']?.[0] || {};
      this._liveTelemetry.slackMessages.unshift({
        receivedAt: now,
        ok: slackStep.status === 'ok',
        status: slackStep.status,
        httpStatus: slackStep.httpStatus,
        targetUrl: slackStep.targetUrl,
        error: slackStep.error,
        payload: sum?.slackPayload || { text: 'Slack SecOps Alert' },
        response: sOut
      });
    }
    const dlqSlackStep = stepStatus(dlqSteps, 'DLQ — Notify Slack #soc-dlq-alerts');
    if (dlqSlackStep) {
      const dlqParsed = dlqOuts['Parse Dead-Letter Payload']?.[0];
      const dlqSlackOut = dlqOuts['DLQ — Notify Slack #soc-dlq-alerts']?.[0] || {};
      this._liveTelemetry.slackMessages.unshift({
        receivedAt: now,
        ok: dlqSlackStep.status === 'ok',
        status: dlqSlackStep.status,
        httpStatus: dlqSlackStep.httpStatus,
        targetUrl: dlqSlackStep.targetUrl,
        error: dlqSlackStep.error,
        payload: dlqParsed?.slackDlqPayload || { text: 'DLQ Alert' },
        response: dlqSlackOut
      });
    }
    if (this._liveTelemetry.slackMessages.length > 50) this._liveTelemetry.slackMessages.length = 50;

    const jiraStep = stepStatus(steps, 'E — Create Jira Incident');
    if (jiraStep) {
      const jOut = outs['E — Create Jira Incident']?.[0] || {};
      this._liveTelemetry.jiraIssues.unshift({
        createdAt: now,
        ok: jiraStep.status === 'ok',
        status: jiraStep.status,
        httpStatus: jiraStep.httpStatus,
        targetUrl: jiraStep.targetUrl,
        error: jiraStep.error,
        key: jOut.key || (jiraStep.status === 'ok' ? 'CREATED' : jiraStep.status.toUpperCase()),
        self: jOut.self || null,
        payload: sum?.jiraPayload || {}
      });
      if (this._liveTelemetry.jiraIssues.length > 50) this._liveTelemetry.jiraIssues.length = 50;
    }

    const linStep = stepStatus(steps, 'E — Create Linear Issue');
    if (linStep) {
      const lOut = outs['E — Create Linear Issue']?.[0] || {};
      const issue = lOut.data?.issueCreate?.issue;
      this._liveTelemetry.linearIssues.unshift({
        createdAt: now,
        ok: linStep.status === 'ok' && Boolean(issue?.identifier),
        status: linStep.status,
        httpStatus: linStep.httpStatus,
        targetUrl: linStep.targetUrl,
        error: linStep.error,
        identifier: issue?.identifier || linStep.status.toUpperCase(),
        title: issue?.title || sum?.linearPayload?.variables?.input?.title || 'SOC Incident',
        url: issue?.url || null,
        payload: sum?.linearPayload || {}
      });
      if (this._liveTelemetry.linearIssues.length > 50) this._liveTelemetry.linearIssues.length = 50;
    }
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
        const enrichedExec = {
          ...execResult,
          receivedAt: new Date().toISOString()
        };
        this.executions.unshift(enrichedExec);
        if (this.executions.length > 100) this.executions.pop();
        this._recordTelemetry(enrichedExec);

        const sum = execResult.outputs?.['C — SOC Alert Summarizer v6 (Enterprise)']?.[0];
        const aiProv = sum?.AUDIT?.ai_provider || 'N/A';
        const failover = sum?.AUDIT?.failover_used ? ' [FAILOVER->Gemini]' : '';
        const stepBy = (name) => execResult.steps.find(s => s.node === name);
        const sSlack = stepBy('E — Dispatch Slack SecOps');
        const sJira = stepBy('E — Create Jira Incident');
        const sLin = stepBy('E — Create Linear Issue');
        const jiraOut = execResult.outputs?.['E — Create Jira Incident']?.[0];
        const linOut = execResult.outputs?.['E — Create Linear Issue']?.[0];

        const slackLbl = !sSlack ? 'NONE' : (sSlack.status === 'ok' ? `HTTP ${sSlack.httpStatus || 200}` : sSlack.status);
        const jiraLbl = !sJira ? 'SKIPPED' : (sJira.status === 'ok' && jiraOut?.key ? jiraOut.key : sJira.status);
        const linLbl = !sLin ? 'SKIPPED' : (sLin.status === 'ok' && linOut?.data?.issueCreate?.issue?.identifier ? linOut.data.issueCreate.issue.identifier : sLin.status);

        if (execResult.ok) {
          const isSup = execResult.steps.some(s => s.node === 'Alert Dedup Gate' && s.status === 'suppressed');
          if (isSup) {
            console.log(`[SOAR] ${execResult.executionId} | DEDUP SUPPRESSED duplicate alert in ${execResult.durationMs}ms`);
          } else {
            const okTi = execResult.steps.filter(s => s.node.startsWith('C — TI ') && s.status === 'ok').length;
            const totTi = execResult.steps.filter(s => s.node.startsWith('C — TI ')).length;
            console.log(
              `[SOAR] ${execResult.executionId} | Verdict=${sum?.AUDIT?.analysis?.verdict} (${sum?.AUDIT?.analysis?.risk_score}/100) | ` +
              `TI=${okTi}/${totTi} OK | AI=${aiProv}${failover} | Slack=${slackLbl} | Jira=${jiraLbl} | Linear=${linLbl} | ${execResult.durationMs}ms`
            );
          }
        } else {
          const pgStep = execResult.dlqResult?.steps?.find(s => s.node === 'DLQ — Write to PostgreSQL');
          const gsStep = execResult.dlqResult?.steps?.find(s => s.node === 'DLQ — Append to Google Sheets');
          console.error(
            `[SOAR][DLQ] ${execResult.executionId} | FAILED at ${execResult.failedNode}: ${execResult.error} | ` +
            `SQLite=SAVED PG=${pgStep?.status || 'N/A'} Sheets=${gsStep?.status || 'N/A'}`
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
      results.push(await this._runScenario('corrupt'));
      results.push(await this._runScenario('benign'));
      results.push(await this._runScenario('burst'));
      results.push(await this._runScenario('failover'));
      results.push(await this._runScenario('lsass'));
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

  _buildPlatformsSnapshot() {
    const env = this._buildEnv();
    const defs = getPlatformDefinitions(env);
    const probeMap = new Map((this.platformProbes || []).map(p => [p.id, p]));

    // Derive last observed runtime status from real executions
    const lastSeen = new Map();
    for (const ex of this.executions) {
      const allSteps = [...(ex.steps || []), ...(ex.dlqResult?.steps || [])];
      for (const s of allSteps) {
        if (!s.platform || !s.targetUrl) continue;
        if (!lastSeen.has(s.node)) {
          lastSeen.set(s.node, {
            node: s.node,
            status: s.status,
            httpStatus: s.httpStatus,
            targetUrl: s.targetUrl,
            error: s.error,
            durationMs: s.durationMs,
            timestamp: s.timestamp
          });
        }
      }
    }

    return defs.map(d => {
      const probe = probeMap.get(d.id);
      const nodeRuns = d.nodes.map(n => lastSeen.get(n)).filter(Boolean);
      const latestRun = nodeRuns[0] || null;
      return {
        ...d,
        probeStatus: probe?.status || (d.configured ? 'untested' : 'config_missing'),
        httpStatus: probe?.httpStatus ?? latestRun?.httpStatus ?? null,
        durationMs: probe?.durationMs ?? latestRun?.durationMs ?? null,
        probeError: probe?.error ?? latestRun?.error ?? null,
        checkedAt: probe?.checkedAt || null,
        lastRun: latestRun
      };
    });
  }

  start() {
    const pre = this.mocks ? this.mocks.start() : Promise.resolve();
    return pre.then(() => {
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
              url.pathname === '/webhook/soc-ingest' ||
              url.pathname === '/webhook/wazuh-critical-groups' ||
              url.pathname === '/webhook/wazuh-alerts'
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
                  _slimOutputs: true,
                  outputs: keepSum ? { 'C — SOC Alert Summarizer v6 (Enterprise)': keepSum } : {}
                };
              });
              const telemetry = this.mocks ? this.mocks.telemetry : this._liveTelemetry;
              return sendJson(200, {
                port: this.port,
                mode: this.useMockServices ? 'test-mock' : 'live',
                platforms: this._buildPlatformsSnapshot(),
                faults: this.mocks ? this.mocks.faults : { failGroq: false, rateLimitVT: false, hashMismatch: false },
                executions: slimExecs,
                slackMessages: telemetry.slackMessages.slice(0, 25),
                jiraIssues: telemetry.jiraIssues.slice(0, 25),
                linearIssues: telemetry.linearIssues.slice(0, 25),
                dlqRecords: this.store.listDeadLetters(30),
                auditRows: this.store.listAuditExecutions(30),
                csvContent: this.store.readCsv(),
                tiCalls: telemetry.tiCalls,
                aiCalls: this.mocks
                  ? { groq: telemetry.groqCalls, gemini: telemetry.geminiCalls }
                  : telemetry.aiCalls
              });
            }

            if (req.method === 'GET' && url.pathname.startsWith('/api/executions/')) {
              const id = decodeURIComponent(url.pathname.split('/').pop());
              const found = this.executions.find(e => e.executionId === id);
              if (!found) return sendJson(404, { error: 'Execution still running or not found' });
              return sendJson(200, found);
            }

            if (req.method === 'POST' && url.pathname === '/api/platforms/probe') {
              try {
                this.platformProbes = this.useMockServices
                  ? getPlatformDefinitions(this._buildEnv()).map(p => ({ ...p, status: 'ok', httpStatus: 200, durationMs: 1, error: null, checkedAt: new Date().toISOString() }))
                  : await probeAllPlatforms(this._buildEnv());
                return sendJson(200, { ok: true, platforms: this._buildPlatformsSnapshot() });
              } catch (e) {
                return sendJson(500, { ok: false, error: e.message });
              }
            }

            if (req.method === 'GET' && url.pathname === '/api/env') {
              const env = this._buildEnv();
              const keys = [...EDITABLE_ENV_KEYS].map(k => ({
                key: k,
                configured: Boolean(maskSecret(env[k])),
                masked: maskSecret(env[k]) || ''
              }));
              return sendJson(200, { envPath: this.envPath, keys });
            }

            if (req.method === 'POST' && url.pathname === '/api/env') {
              let body = {};
              try { body = JSON.parse(rawBody || '{}'); } catch {}
              try {
                saveDotEnvKeys(this.envPath, body.keys || {});
                this.platformProbes = await probeAllPlatforms(this._buildEnv());
                return sendJson(200, { ok: true, platforms: this._buildPlatformsSnapshot() });
              } catch (e) {
                return sendJson(500, { ok: false, error: e.message });
              }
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
              if (this.mocks) {
                this.mocks.setFaults(body);
                return sendJson(200, { ok: true, faults: this.mocks.faults });
              }
              return sendJson(400, {
                ok: false,
                error: 'Server is running in Live Mode (nothing is faked). Use real API failures or "Force Groq Outage -> Test Real Gemini" scenario.'
              });
            }

            if (req.method === 'POST' && url.pathname === '/api/reset') {
              this.executions = [];
              this.sharedGlobal = {};
              this._liveTelemetry = this._emptyTelemetry();
              if (this.mocks) {
                this.mocks.resetTelemetry();
                this.mocks.setFaults({ failGroq: false, rateLimitVT: false, hashMismatch: false });
              }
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

        this.httpServer.listen(this.port, '127.0.0.1', () => {
          this.port = this.httpServer.address().port;
          if (!this.useMockServices) {
            // Run non-blocking initial live connectivity check so Platform Matrix is populated quickly
            probeAllPlatforms(this._buildEnv())
              .then(p => { this.platformProbes = p; })
              .catch(() => {});
          }
          resolve(this);
        });
      });
    });
  }

  async stop() {
    if (this.mocks) await this.mocks.stop();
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
    .brand { display: flex; align-items: center; gap: 0.75rem; flex-wrap: wrap; }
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
    .pill-warn {
      background: rgba(245, 158, 11, 0.16);
      border-color: rgba(245, 158, 11, 0.45);
      color: #fbbf24;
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
      max-width: 1480px;
      width: calc(100% - 3.6rem);
      margin: 1rem auto 0;
      background: linear-gradient(135deg, rgba(37, 99, 235, 0.14), rgba(6, 182, 212, 0.08));
      border: 1px solid rgba(59, 130, 246, 0.3);
      border-radius: 0.8rem;
      padding: 0.9rem 1.25rem;
      display: flex;
      justify-content: space-between;
      align-items: center;
      gap: 1rem;
      flex-wrap: wrap;
    }
    .container {
      max-width: 1480px;
      margin: 0 auto;
      padding: 1.2rem 1.8rem 1.6rem;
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
      padding: 1.15rem;
      box-shadow: 0 8px 30px rgba(0, 0, 0, 0.3);
      min-width: 0;
      max-width: 100%;
    }
    .card h2 {
      font-size: 0.92rem;
      font-weight: 700;
      margin-bottom: 0.65rem;
      display: flex;
      align-items: center;
      justify-content: space-between;
      color: #e2e8f0;
    }
    .btn {
      width: 100%;
      padding: 0.62rem 0.85rem;
      border-radius: 0.55rem;
      border: 1px solid var(--border);
      background: #1e293b;
      color: white;
      font-weight: 600;
      font-size: 0.78rem;
      cursor: pointer;
      margin-bottom: 0.46rem;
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
      padding: 0.8rem 0.95rem;
      font-size: 0.83rem;
      font-weight: 800;
      box-shadow: 0 4px 16px rgba(37, 99, 235, 0.35);
      margin-bottom: 0.7rem;
    }
    .btn-danger { background: rgba(239, 68, 68, 0.14); border-color: rgba(239, 68, 68, 0.38); color: #fca5a5; }
    .btn-warn { background: rgba(245, 158, 11, 0.14); border-color: rgba(245, 158, 11, 0.38); color: #fcd34d; }
    .btn-sub { display: block; font-size: 0.67rem; color: var(--muted); font-weight: 400; margin-top: 0.14rem; }
    .status-banner {
      min-height: 1.35rem;
      font-size: 0.73rem;
      color: #34d399;
      font-family: 'JetBrains Mono', monospace;
      margin-bottom: 0.55rem;
    }
    .curl-wrap { position: relative; margin-bottom: 0.65rem; }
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
    .grid-metrics { display: grid; grid-template-columns: repeat(4, 1fr); gap: 0.75rem; }
    @media (max-width: 720px) { .grid-metrics { grid-template-columns: repeat(2, 1fr); } }
    .metric {
      background: rgba(2, 6, 23, 0.68);
      border: 1px solid var(--border);
      border-radius: 0.65rem;
      padding: 0.85rem 1rem;
    }
    .metric .val { font-family: 'JetBrains Mono', monospace; font-size: 1.25rem; font-weight: 800; }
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
      font-size: 0.64rem;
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
      grid-template-columns: repeat(4, minmax(0, 1fr));
      gap: 0.65rem;
      margin: 0.85rem 0;
    }
    @media (max-width: 780px) { .story-steps { grid-template-columns: repeat(2, minmax(0, 1fr)); } }
    .story-step {
      background: rgba(15, 23, 42, 0.9);
      border: 1px solid rgba(148, 163, 184, 0.25);
      border-radius: 0.55rem;
      padding: 0.65rem;
      font-size: 0.75rem;
      min-width: 0;
      overflow-wrap: anywhere;
      word-break: break-word;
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
      grid-template-columns: 230px 190px 1fr 64px 110px;
      gap: 0.45rem;
      padding: 0.44rem 0.6rem;
      font-family: 'JetBrains Mono', monospace;
      font-size: 0.71rem;
      border-bottom: 1px solid rgba(255,255,255,0.05);
      align-items: center;
    }
    @media (max-width: 900px) { .trace-step { grid-template-columns: 1fr 1fr; } }
    .slack-preview {
      background: #1a1d21;
      border-left: 4px solid #ef4444;
      border-radius: 0.5rem;
      padding: 0.95rem;
      font-size: 0.83rem;
      line-height: 1.5;
      margin-bottom: 0.85rem;
      overflow-wrap: anywhere;
      word-break: break-word;
    }
    .ticket-grid { display: grid; grid-template-columns: 1fr 1fr; gap: 1rem; margin-bottom: 1rem; }
    @media (max-width: 780px) { .ticket-grid { grid-template-columns: 1fr; } }
    .ticket-card {
      background: rgba(2, 6, 23, 0.65);
      border: 1px solid var(--border);
      border-radius: 0.6rem;
      padding: 0.95rem;
      overflow-wrap: anywhere;
      word-break: break-word;
    }
    .plat-grid { display: grid; grid-template-columns: repeat(auto-fill, minmax(290px, 1fr)); gap: 0.75rem; margin-bottom: 1rem; }
    .plat-card {
      background: rgba(2, 6, 23, 0.72);
      border: 1px solid var(--border);
      border-radius: 0.65rem;
      padding: 0.85rem;
      font-size: 0.76rem;
    }
    .plat-url {
      font-family: 'JetBrains Mono', monospace;
      font-size: 0.67rem;
      color: #60a5fa;
      word-break: break-all;
      margin: 0.35rem 0;
    }
    .env-grid { display: grid; grid-template-columns: repeat(auto-fill, minmax(260px, 1fr)); gap: 0.65rem; margin: 0.75rem 0; }
    .env-field label { display: block; font-size: 0.69rem; font-family: 'JetBrains Mono', monospace; color: #94a3b8; margin-bottom: 0.2rem; }
    .env-field input {
      width: 100%;
      background: #020617;
      border: 1px solid var(--border);
      border-radius: 0.4rem;
      padding: 0.42rem 0.6rem;
      color: #f8fafc;
      font-family: 'JetBrains Mono', monospace;
      font-size: 0.72rem;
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
      max-height: 280px;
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
    .wf-canvas { position: relative; width: 1160px; height: 590px; transform-origin: top left; }
    .wf-svg { position: absolute; inset: 0; width: 100%; height: 100%; pointer-events: none; }
    .wf-wire { fill: none; stroke: rgba(148, 163, 184, 0.32); stroke-width: 2; transition: stroke 0.25s; }
    .wf-wire.wire-ok { stroke: #10b981; stroke-width: 2.5; filter: drop-shadow(0 0 4px rgba(16,185,129,0.45)); }
    .wf-wire.wire-warn { stroke: #f59e0b; stroke-width: 2.5; stroke-dasharray: 6 4; }
    .wf-wire.wire-fail { stroke: #ef4444; stroke-width: 2.5; stroke-dasharray: 6 4; }
    .wf-wire.wire-standby { stroke: rgba(56, 189, 248, 0.28); stroke-dasharray: 4 4; }
    .wf-node {
      position: absolute;
      width: 130px;
      min-height: 44px;
      padding: 0.32rem 0.45rem;
      background: rgba(15, 23, 42, 0.96);
      border: 1.5px solid rgba(56, 189, 248, 0.38);
      border-radius: 0.45rem;
      cursor: pointer;
      transition: all 0.18s ease;
      box-shadow: 0 4px 12px rgba(0, 0, 0, 0.45);
      display: flex;
      flex-direction: column;
      justify-content: center;
    }
    .wf-node.ti-compact { width: 146px; min-height: 36px; padding: 0.22rem 0.42rem; }
    .wf-node:hover { transform: translateY(-2px); border-color: #60a5fa; z-index: 5; }
    .wf-node.selected { box-shadow: 0 0 0 2px #60a5fa, 0 6px 18px rgba(59,130,246,0.35); border-color: #60a5fa; }
    .wf-node.st-ok { border-color: #10b981; background: rgba(6, 42, 32, 0.94); }
    .wf-node.st-warn { border-color: #f59e0b; background: rgba(48, 30, 6, 0.94); }
    .wf-node.st-fail { border-color: #ef4444; background: rgba(58, 12, 18, 0.95); }
    .wf-node.st-standby { border-color: rgba(56, 189, 248, 0.38); background: rgba(12, 26, 46, 0.88); }
    .wf-node.st-pulse { transform: scale(1.06); box-shadow: 0 0 18px rgba(56, 189, 248, 0.85); border-color: #38bdf8; }
    .wf-title { font-size: 0.66rem; font-weight: 700; color: #f8fafc; white-space: nowrap; overflow: hidden; text-overflow: ellipsis; }
    .wf-sub { font-family: 'JetBrains Mono', monospace; font-size: 0.56rem; color: #cbd5e1; display: flex; justify-content: space-between; gap: 5px; margin-top: 0.12rem; }
    .wf-sub span:first-child { overflow: hidden; text-overflow: ellipsis; white-space: nowrap; color: #94a3b8; }
    .wf-sub span:last-child { flex-shrink: 0; font-weight: 700; }
    .dlq-zone {
      position: absolute;
      left: 165px;
      top: 486px;
      width: 960px;
      height: 84px;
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
      background: rgba(2, 6, 23, 0.78);
      border: 1px solid var(--border);
      border-radius: 0.6rem;
      padding: 0.85rem;
    }
    footer {
      padding: 1.05rem 2rem;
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
        <div style="font-size: 0.72rem; color: var(--muted);">Real-Endpoint SOAR Engine • 5x Threat Intel • Groq/Gemini AI Failover • Slack + Jira + Linear • Postgres/Sheets DLQ</div>
      </div>
      <span class="pill" id="livePill">LIVE</span>
      <span class="pill pill-warn" id="platPill" style="cursor:pointer;" onclick="showTab('platforms', document.getElementById('tabBtnPlatforms'))">🔌 Checking Sites...</span>
    </div>

    <div class="header-actions">
      <div class="mode-switch">
        <button class="mode-btn active" id="btnModeSimple" onclick="setViewMode('simple')">👤 Simple View</button>
        <button class="mode-btn" id="btnModeTech" onclick="setViewMode('tech')">⚙️ Technical View</button>
      </div>
      <button class="hdr-btn" onclick="probePlatformsNow()">🔍 Test Sites</button>
      <button class="hdr-btn" onclick="resetSession()">🧹 Reset</button>
      <a class="hdr-btn" href="/api/csv" style="border-color: rgba(16,185,129,0.4); color: #34d399;">⬇ Export CSV</a>
    </div>
  </header>

  <div class="guide-banner" id="guideBanner">
    <div>
      <div style="font-size:0.86rem;font-weight:800;color:#fff;margin-bottom:0.2rem;">Authentic Live Connections — Zero Faking</div>
      <div style="font-size:0.76rem;color:#cbd5e1;line-height:1.45;">Every external node connects directly to its real platform (<b>AbuseIPDB</b>, <b>VirusTotal</b>, <b>OTX</b>, <b>Hybrid Analysis</b>, <b>Groq</b>, <b>Gemini</b>, <b>Slack</b>, <b>Jira</b>, <b>Linear</b>, <b>PostgreSQL</b>, <b>Google Sheets</b>). Click <b>🔌 Platforms &amp; Keys</b> to inspect connected URLs, HTTP status codes, and configure <code>.env</code> credentials.</div>
    </div>
    <button class="hdr-btn" style="background:#2563eb;border-color:#3b82f6;color:white;white-space:nowrap;" onclick="triggerDemo('lsass', this)">⚡ Run Live Alert Test</button>
  </div>

  <main class="container">
    <aside style="display: flex; flex-direction: column; gap: 1rem;">
      <div class="card">
        <h2>Step 1 — Dispatch Live Alert</h2>
        <div class="status-banner" id="actionStatus">✓ Ready — runs directly against configured external platforms</div>

        <button class="btn btn-hero" onclick="triggerDemo('tour', this)">
          <div><span>🚀 Run All 5 Security Scenarios</span><span class="btn-sub" style="color:#dbeafe;">Corrupt DLQ, Safe Activity, Burst, Failover &amp; LSASS Attack</span></div>
          <span>ALL 5</span>
        </button>

        <button class="btn" onclick="triggerDemo('lsass', this)">
          <div><span>🚨 LSASS Credential Theft</span><span class="btn-sub">Hits all 5 TI feeds + AI triage + Slack/Jira/Linear</span></div>
          <span class="tag tag-fail">ATTACK</span>
        </button>
        <button class="btn" onclick="triggerDemo('dos', this)">
          <div><span>🌊 GoldenEye HTTP Flood</span><span class="btn-sub">Public IP feeds + DoS mitigation triage</span></div>
          <span class="tag tag-fail">FLOOD</span>
        </button>
        <button class="btn" onclick="triggerDemo('benign', this)">
          <div><span>🟢 Benign Maintenance Activity</span><span class="btn-sub">Verifies harmless OS event &amp; skips ticket creation</span></div>
          <span class="tag tag-ok">SAFE</span>
        </button>
        <button class="btn btn-warn" onclick="triggerDemo('burst', this)">
          <div><span>🛡️ Noise Filter (10x Storm)</span><span class="btn-sub">Deduplicates #2-#9 locally &amp; flushes burst summary on #10</span></div>
          <span class="tag tag-warn">FILTER</span>
        </button>
        <button class="btn btn-warn" onclick="triggerDemo('failover', this)">
          <div><span>🔄 Test Groq Outage -> Gemini</span><span class="btn-sub">Forces Groq 503 to test live Google Gemini backup call</span></div>
          <span class="tag tag-info">BACKUP</span>
        </button>
        <button class="btn btn-danger" onclick="triggerDemo('corrupt', this)">
          <div><span>🧰 Corrupt Payload -> DLQ</span><span class="btn-sub">Triggers Error Catcher -> SQLite / Postgres / Sheets / Slack</span></div>
          <span class="tag tag-fail">DLQ</span>
        </button>
      </div>

      <div class="card tech-only" style="display:none;">
        <h2>Live Webhook Ingress (curl)</h2>
        <div class="curl-wrap">
          <div class="curl-box" id="curlCmd">curl -X POST http://127.0.0.1:5678/webhook/soc-ingest -H "Content-Type: application/json" -d @mock-alert.json</div>
          <button class="copy-btn" id="copyBtn" onclick="copyCurl()">📋 Copy</button>
        </div>
        <div style="font-size:0.72rem;color:var(--muted);line-height:1.45;">
          Returns immediate HTTP 200 ACK while executing the n8n workflow asynchronously against your real <code>.env</code> endpoints.
        </div>
      </div>
    </aside>

    <section style="display: flex; flex-direction: column; gap: 1rem;">
      <div class="grid-metrics">
        <div class="metric"><div class="val" id="mExecs">0</div><div class="lbl">Executions Run</div></div>
        <div class="metric"><div class="val" style="color: #38bdf8;" id="mSlack">0</div><div class="lbl">Slack Dispatched (OK)</div></div>
        <div class="metric"><div class="val" style="color: #34d399;" id="mTickets">0 / 0</div><div class="lbl">Jira / Linear Created</div></div>
        <div class="metric"><div class="val" style="color: #f87171;" id="mDlq">0</div><div class="lbl">DLQ Captures</div></div>
      </div>

      <div id="simpleOutcomePane"></div>

      <div class="card" style="flex: 1;">
        <div class="exec-selector">
          <span style="font-size: 0.74rem; font-weight: 700; color: var(--muted);">EXECUTION:</span>
          <select id="execSelect" onchange="onSelectExecution()"></select>
        </div>

        <div class="tabs">
          <button class="tab-btn active" id="tabBtnCanvas" onclick="showTab('canvas', this)">🕸️ Visual Nodes Map</button>
          <button class="tab-btn" id="tabBtnPlatforms" onclick="showTab('platforms', this)">🔌 Platforms &amp; Keys</button>
          <button class="tab-btn tech-only" onclick="showTab('trace', this)" style="display:none;">Step Trace &amp; URLs</button>
          <button class="tab-btn" onclick="showTab('slack', this)">💬 Slack Log</button>
          <button class="tab-btn" onclick="showTab('tickets', this)">🎫 Jira &amp; Linear</button>
          <button class="tab-btn" onclick="showTab('dlq', this)">🧰 Dead-Letter Queue</button>
          <button class="tab-btn tech-only" onclick="showTab('csv', this)" style="display:none;">📊 Audit CSV</button>
          <button class="tab-btn tech-only" onclick="showTab('telemetry', this)" style="display:none;">5x Engine Telemetry</button>
        </div>

        <div id="tab-canvas"></div>
        <div id="tab-platforms" style="display:none;">
          <div id="platMatrixPane"></div>
          <div class="verdict-box" style="margin-top:0.85rem;">
            <div style="font-weight:700;font-size:0.84rem;margin-bottom:0.3rem;">Configure Credentials in Local <code>.env</code> (Gitignored)</div>
            <div style="font-size:0.74rem;color:var(--muted);">Paste real API keys / webhooks below to connect nodes live. Saved strictly to <code>.env</code> on disk with 0600 permissions.</div>
            <div id="envFormContainer"><p style="font-size:0.75rem;color:var(--muted);padding:0.5rem 0;">Loading credential fields...</p></div>
            <div style="display:flex;align-items:center;gap:0.8rem;margin-top:0.5rem;flex-wrap:wrap;">
              <button class="hdr-btn" style="background:#2563eb;border-color:#3b82f6;color:#fff;" onclick="saveEnvCredentials()">💾 Save to .env &amp; Probe Sites</button>
              <span id="envSaveStatus" style="font-size:0.74rem;color:#34d399;"></span>
            </div>
          </div>
        </div>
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
    Made by <a href="https://akashworks.online" target="_blank" rel="noopener noreferrer">Akash Jadon</a> • Autonomous SOC Sentinel &amp; Enterprise SOAR
  </footer>

  <script>
    var viewMode = 'simple';
    var currentTab = 'canvas';
    var lastData = null;
    var selectedExecId = null;
    var selectedNodeName = 'C — SOC Alert Summarizer v6 (Enterprise)';
    var fullExecCache = {};
    var lastStateFingerprint = '';
    var envFieldsLoaded = false;

    var GRAPH_NODES = [
      { id: 'Webhook Critical', label: 'Webhook Ingest', sub: 'POST /soc-ingest', icon: '⚡', x: 16, y: 98, stage: 1 },
      { id: 'C — ACK Security Ingress', label: 'Instant Reply', sub: '200 OK ACK', icon: '📤', x: 158, y: 98, stage: 2 },
      { id: 'Enrich Alert', label: 'Normalize Data', sub: 'Enrich Alert', icon: '🧬', x: 300, y: 98, stage: 3 },
      { id: 'Alert Dedup Gate', label: 'Dedup Gate', sub: 'Noise Filter', icon: '🔁', x: 442, y: 98, stage: 4 },
      { id: 'C — Extract IOCs', label: 'Extract IOCs', sub: 'IPs/URL/Hash', icon: '🔍', x: 584, y: 98, stage: 5 },

      { id: 'C — TI AbuseIPDB', altNode: 'C — Label AbuseIPDB', label: 'AbuseIPDB v2', sub: 'api.abuseipdb.com', icon: '🛡️', x: 740, y: 12, compact: true, stage: 6 },
      { id: 'C — TI VT IP', altNode: 'C — Label VT IP', label: 'VirusTotal IP', sub: 'virustotal.com', icon: '🦠', x: 740, y: 54, compact: true, stage: 6 },
      { id: 'C — TI OTX', altNode: 'C — Label OTX', label: 'AlienVault OTX', sub: 'otx.alienvault.com', icon: '👽', x: 740, y: 96, compact: true, stage: 6 },
      { id: 'C — TI VT Hash', altNode: 'C — Label VT Hash', label: 'VirusTotal File', sub: 'virustotal.com', icon: '🔐', x: 740, y: 138, compact: true, stage: 6 },
      { id: 'C — TI Hybrid Analysis', altNode: 'C — Label Hybrid', label: 'Hybrid Sandbox', sub: 'hybrid-analysis.com', icon: '🧪', x: 740, y: 180, compact: true, stage: 6 },

      { id: 'C — Aggregate TI', altNode: 'C — Merge TI Results', label: 'Correlate TI', sub: '5x Aggregator', icon: '⚖️', x: 922, y: 98, stage: 7 },

      { id: 'Split In Batches (AI Throttle)', altNode: 'Wait (Rate Limit Guard)', label: 'AI Throttle', sub: 'Rate Guard', icon: '⏱️', x: 16, y: 318, stage: 8 },
      { id: 'C — AI Investigation Groq', label: 'Primary AI: Groq', sub: 'api.groq.com', icon: '🧠', x: 158, y: 318, stage: 9 },
      { id: 'If (Main AI Failed)', label: 'AI Health Check', sub: 'Ok vs Failover', icon: '🔀', x: 300, y: 318, stage: 10 },
      { id: 'C — Parse AI + Build AUDIT', label: 'Parse Primary AI', sub: 'Build AUDIT', icon: '✅', x: 448, y: 266, stage: 11 },
      { id: 'AI Investigation Gemini 2.5 Fallback', altNode: 'C — Parse AI Fallback + Build AUDIT', label: 'Backup AI: Gemini', sub: 'googleapis.com', icon: '⚡', x: 448, y: 368, stage: 11, backup: true },
      { id: 'C — SOC Alert Summarizer v6 (Enterprise)', label: 'Alert Summarizer', sub: 'Build Payloads', icon: '📋', x: 616, y: 318, stage: 12 },

      { id: 'E — Dispatch Slack SecOps', label: 'Slack SecOps', sub: 'hooks.slack.com', icon: '💬', x: 790, y: 244, compact: true, stage: 13 },
      { id: 'If (Escalate Ticket)', label: 'Escalate Gate', sub: 'True -> Tickets', icon: '🧭', x: 790, y: 318, compact: true, stage: 13 },
      { id: 'E — Create Jira Incident', label: 'Jira Cloud', sub: 'atlassian.net', icon: '🎫', x: 970, y: 268, compact: true, stage: 14 },
      { id: 'E — Create Linear Issue', label: 'Linear GraphQL', sub: 'api.linear.app', icon: '📐', x: 970, y: 318, compact: true, stage: 14 },
      { id: 'Convert to Audit CSV', altNode: 'Result Benchmarker v4.2', label: 'Audit CSV', sub: 'logs/*.csv', icon: '📊', x: 790, y: 390, compact: true, stage: 13 },

      { id: 'Error Trigger', dlq: true, label: 'Error Trigger', sub: 'DLQ Sub-Flow', icon: '🛡️', x: 185, y: 508, stage: 99 },
      { id: 'Parse Dead-Letter Payload', dlq: true, label: 'DLQ Extractor', sub: 'Save Local DB', icon: '📦', x: 375, y: 508, stage: 100 },
      { id: 'DLQ — Write to PostgreSQL', dlq: true, label: 'PostgreSQL DLQ', sub: 'postgres:5432', icon: '🗄️', x: 565, y: 508, stage: 101 },
      { id: 'DLQ — Append to Google Sheets', dlq: true, label: 'Google Sheets', sub: 'sheets.googleapis', icon: '📗', x: 755, y: 508, stage: 101 },
      { id: 'DLQ — Notify Slack #soc-dlq-alerts', dlq: true, label: 'Slack #soc-dlq', sub: 'hooks.slack.com', icon: '📢', x: 945, y: 508, stage: 101 }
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
      ['C — SOC Alert Summarizer v6 (Enterprise)', 'If (Escalate Ticket)'],
      ['If (Escalate Ticket)', 'E — Create Jira Incident'],
      ['If (Escalate Ticket)', 'E — Create Linear Issue'],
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
      ['canvas','platforms','trace','slack','tickets','dlq','csv','telemetry'].forEach(function(t) {
        document.getElementById('tab-' + t).style.display = (t === name) ? 'block' : 'none';
      });
      if (name === 'canvas') setTimeout(fitCanvas, 10);
      if (name === 'platforms' && !envFieldsLoaded) loadEnvForm();
    }

    async function ensureFullExec(execObj) {
      if (!execObj) return null;
      if (!execObj._slimOutputs && execObj.outputs && Object.keys(execObj.outputs).length > 0) return execObj;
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

    async function probePlatformsNow() {
      var st = document.getElementById('actionStatus');
      st.textContent = '🔍 Probing all 12 external platforms over live network...';
      try {
        var r = await fetch('/api/platforms/probe', { method: 'POST' });
        if (!r.ok) throw new Error('HTTP ' + r.status);
        lastStateFingerprint = '';
        await refresh(true);
        st.textContent = '✓ Live site connectivity probe completed';
        showTab('platforms', document.getElementById('tabBtnPlatforms'));
      } catch (err) {
        st.textContent = '✖ Probe error: ' + err.message;
      }
    }

    async function loadEnvForm() {
      try {
        var r = await fetch('/api/env');
        if (!r.ok) return;
        var res = await r.json();
        envFieldsLoaded = true;
        var container = document.getElementById('envFormContainer');
        if (!container) return;
        container.innerHTML = '<div class="env-grid">' + res.keys.map(function(item) {
          var ph = item.configured ? ('Configured: ' + item.masked + ' (leave blank to keep)') : 'Enter real credential / URL...';
          return '<div class="env-field"><label>' + esc(item.key) + (item.configured ? ' <span class="tag tag-ok">SET</span>' : ' <span class="tag tag-warn">UNSET</span>') + '</label>' +
            '<input type="password" autocomplete="off" data-env-key="' + esc(item.key) + '" placeholder="' + esc(ph) + '"></div>';
        }).join('') + '</div>';
      } catch (e) {}
    }

    async function saveEnvCredentials() {
      var st = document.getElementById('envSaveStatus');
      var inputs = document.querySelectorAll('[data-env-key]');
      var payload = {};
      inputs.forEach(function(inp) {
        if (inp.value && inp.value.trim()) payload[inp.dataset.envKey] = inp.value.trim();
      });
      if (!Object.keys(payload).length) {
        if (st) st.textContent = 'Enter at least one key above before saving.';
        return;
      }
      if (st) st.textContent = 'Saving to .env and probing live sites...';
      try {
        var r = await fetch('/api/env', {
          method: 'POST',
          headers: { 'Content-Type': 'application/json' },
          body: JSON.stringify({ keys: payload })
        });
        if (!r.ok) throw new Error('HTTP ' + r.status);
        inputs.forEach(function(inp) { inp.value = ''; });
        envFieldsLoaded = false;
        lastStateFingerprint = '';
        await refresh(true);
        await loadEnvForm();
        if (st) st.textContent = '✓ Credentials saved to .env and live probes refreshed';
      } catch (e) {
        if (st) st.textContent = '✖ Failed: ' + e.message;
      }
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
      st.textContent = 'Running scenario "' + scenario + '" against real endpoints...';
      var t0 = performance.now();
      try {
        var r = await fetch('/api/demo/' + scenario, { method: 'POST' });
        if (!r.ok) throw new Error('HTTP ' + r.status);
        selectedExecId = null;
        lastStateFingerprint = '';
        await refresh(true);
        var ms = Math.round(performance.now() - t0);
        st.textContent = '✓ Scenario "' + scenario + '" finished in ' + ms + 'ms';
      } catch (err) {
        st.textContent = '✖ Error: ' + err.message;
      } finally {
        buttons.forEach(function(b) { b.disabled = false; });
      }
    }

    function classifyStep(st, nodeDef) {
      if (!st) return { state: 'standby', badge: (nodeDef && (nodeDef.dlq || nodeDef.backup)) ? 'ARMED' : 'IDLE' };
      var s = st.status;
      if (s === 'failed' || s === 'error' || s === 'auth_error' || s === 'config_missing') {
        var b = s === 'config_missing' ? 'NO CONFIG' : s === 'auth_error' ? (st.httpStatus || 'AUTH ERR') : s === 'failed' ? 'CRASHED' : ('ERR ' + (st.httpStatus || ''));
        return { state: 'fail', badge: String(b).trim() };
      }
      if (s === 'suppressed' || s === 'rate_limited' || s === 'not_found' || s === 'skipped' || (s === 'branch_true' && nodeDef && nodeDef.id === 'If (Main AI Failed)') || (nodeDef && nodeDef.id.indexOf('Gemini') !== -1 && s === 'ok')) {
        var wb = s === 'suppressed' ? 'FILTERED' : s === 'rate_limited' ? '429 LIMIT' : s === 'not_found' ? '404 N/A' : s === 'skipped' ? 'SKIPPED' : (st.durationMs + 'ms');
        return { state: 'warn', badge: wb };
      }
      return { state: 'ok', badge: st.httpStatus ? (st.durationMs + 'ms (' + st.httpStatus + ')') : (st.durationMs + 'ms') };
    }

    function renderSimpleOutcome(data) {
      var pane = document.getElementById('simpleOutcomePane');
      var target = data.executions.find(function(e) { return e.executionId === selectedExecId; }) || data.executions[0];
      if (!target) {
        pane.innerHTML = '<div class="story-card"><div style="font-weight:700;font-size:0.9rem;">Ready — No Alert Processed Yet</div><p style="font-size:0.8rem;color:var(--muted);margin-top:0.25rem;">Click <b>LSASS Credential Theft</b> on the left or inspect <b>🔌 Platforms &amp; Keys</b> first to verify your real API credentials.</p></div>';
        return;
      }

      var stepMap = getStepMap(target);
      var tiSteps = (target.steps || []).filter(function(s) { return s.node.indexOf('C — TI ') === 0; });
      var tiOk = tiSteps.filter(function(s) { return s.status === 'ok'; }).length;
      var tiSkip = tiSteps.filter(function(s) { return s.status === 'skipped'; }).length;
      var tiErr = tiSteps.filter(function(s) { return s.status !== 'ok' && s.status !== 'skipped'; }).length;

      var groqStep = stepMap['C — AI Investigation Groq'];
      var gemStep = stepMap['AI Investigation Gemini 2.5 Fallback'];
      var slackStep = stepMap['E — Dispatch Slack SecOps'];
      var jiraStep = stepMap['E — Create Jira Incident'];
      var linStep = stepMap['E — Create Linear Issue'];

      if (!target.ok) {
        var pgStep = stepMap['DLQ — Write to PostgreSQL'];
        var gsStep = stepMap['DLQ — Append to Google Sheets'];
        var dlqSlack = stepMap['DLQ — Notify Slack #soc-dlq-alerts'];
        pane.innerHTML = '<div class="story-card" style="border-color:rgba(239,68,68,0.5);">' +
          '<div style="display:flex;justify-content:space-between;align-items:center;margin-bottom:0.45rem;flex-wrap:wrap;gap:0.4rem;">' +
            '<span class="tag tag-fail">✖ PIPELINE ERROR CAUGHT -> SENT TO DEAD-LETTER QUEUE</span><span style="font-size:0.75rem;color:var(--muted);">' + target.durationMs + 'ms</span>' +
          '</div>' +
          '<div style="font-size:0.9rem;font-weight:700;margin-bottom:0.35rem;">Failed Node: ' + esc(target.failedNode) + '</div>' +
          '<p style="font-size:0.79rem;color:#fca5a5;line-height:1.45;">' + esc(target.error) + '</p>' +
          '<div class="story-steps">' +
            '<div class="story-step"><b>Local SQLite DLQ</b><br><span style="color:#34d399;">✓ Saved safely to disk</span></div>' +
            '<div class="story-step"><b>PostgreSQL DLQ</b><br><span style="color:' + (pgStep && pgStep.status === 'ok' ? '#34d399' : '#f87171') + ';">' + esc(pgStep ? (pgStep.status === 'ok' ? '✓ Synced to Postgres' : pgStep.error || pgStep.status) : 'Not Run') + '</span></div>' +
            '<div class="story-step"><b>Google Sheets DLQ</b><br><span style="color:' + (gsStep && gsStep.status === 'ok' ? '#34d399' : '#f87171') + ';">' + esc(gsStep ? (gsStep.status === 'ok' ? '✓ Row appended' : gsStep.error || gsStep.status) : 'Not Run') + '</span></div>' +
            '<div class="story-step"><b>Slack #soc-dlq</b><br><span style="color:' + (dlqSlack && dlqSlack.status === 'ok' ? '#34d399' : '#f87171') + ';">' + esc(dlqSlack ? (dlqSlack.status === 'ok' ? '✓ Alert posted' : dlqSlack.error || dlqSlack.status) : 'Not Run') + '</span></div>' +
          '</div>' +
        '</div>';
        return;
      }

      var isSup = Boolean(stepMap['Alert Dedup Gate'] && stepMap['Alert Dedup Gate'].status === 'suppressed');
      if (isSup) {
        pane.innerHTML = '<div class="story-card" style="border-color:rgba(245,158,11,0.45);">' +
          '<div style="display:flex;justify-content:space-between;align-items:center;margin-bottom:0.45rem;">' +
            '<span class="tag tag-warn">🛡️ DUPLICATE ALERT FILTERED LOCALLY</span><span style="font-size:0.75rem;color:var(--muted);">' + target.durationMs + 'ms</span>' +
          '</div>' +
          '<div style="font-size:0.9rem;font-weight:700;margin-bottom:0.3rem;">Suppressed repeat alert inside 5-minute dedup window</div>' +
          '<p style="font-size:0.79rem;color:#cbd5e1;">Avoided wasted Threat Intel &amp; LLM calls. Alert #10 triggers a bundled burst investigation automatically.</p>' +
        '</div>';
        return;
      }

      var sumOut = target.outputs && target.outputs['C — SOC Alert Summarizer v6 (Enterprise)'] && target.outputs['C — SOC Alert Summarizer v6 (Enterprise)'][0];
      var audit = sumOut && sumOut.AUDIT;
      if (!audit) { pane.innerHTML = ''; return; }

      var aiLabel = audit.failover_used
        ? ('Backup AI (Gemini) succeeded' + (gemStep && gemStep.httpStatus ? ' [HTTP ' + gemStep.httpStatus + ']' : ''))
        : ('Primary AI (Groq)' + (groqStep && groqStep.httpStatus ? ' [HTTP ' + groqStep.httpStatus + ']' : ''));
      var jiraKey = target.outputs['E — Create Jira Incident'] && target.outputs['E — Create Jira Incident'][0] && target.outputs['E — Create Jira Incident'][0].key;
      var linId = target.outputs['E — Create Linear Issue'] && target.outputs['E — Create Linear Issue'][0] && target.outputs['E — Create Linear Issue'][0].data && target.outputs['E — Create Linear Issue'][0].data.issueCreate && target.outputs['E — Create Linear Issue'][0].data.issueCreate.issue && target.outputs['E — Create Linear Issue'][0].data.issueCreate.issue.identifier;

      var escSkipped = stepMap['If (Escalate Ticket)'] && stepMap['If (Escalate Ticket)'].status === 'branch_false';
      var fmtOut = function(st, okText) {
        if (!st) return '<span style="color:#fbbf24;">' + (escSkipped ? 'Skipped (Benign)' : 'Not Run') + '</span>';
        if (st.status === 'ok') return '<span style="color:#34d399;">✓ ' + esc(okText) + '</span>';
        return '<span style="color:#f87171;">✖ ' + esc(st.status + (st.httpStatus ? ' (' + st.httpStatus + ')' : '')) + '</span>';
      };

      pane.innerHTML = '<div class="story-card">' +
        '<div style="display:flex;justify-content:space-between;align-items:center;flex-wrap:wrap;gap:0.5rem;margin-bottom:0.45rem;">' +
          '<span class="tag ' + (audit.analysis.verdict === 'BENIGN' ? 'tag-ok' : 'tag-fail') + '">' + esc(audit.analysis.verdict) + ' • Risk ' + esc(audit.analysis.risk_score) + '/100</span>' +
          '<span style="font-size:0.75rem;color:var(--muted);">Total duration: <b>' + target.durationMs + 'ms</b></span>' +
        '</div>' +
        '<div style="font-size:0.93rem;font-weight:700;margin-bottom:0.3rem;">' + esc(audit.analysis.summary) + '</div>' +
        '<p style="font-size:0.79rem;color:#cbd5e1;line-height:1.45;">' + esc(audit.analysis.detail) + '</p>' +
        '<div class="story-steps">' +
          '<div class="story-step"><b>1. Threat Feeds</b><br><span style="color:' + (tiErr ? '#f87171' : '#34d399') + ';">' + tiOk + '/5 OK • ' + tiErr + ' Err • ' + tiSkip + ' Skip</span></div>' +
          '<div class="story-step"><b>2. AI Engine</b><br><span style="color:' + (audit.failover_used ? '#fbbf24' : '#34d399') + ';">' + esc(aiLabel) + '</span></div>' +
          '<div class="story-step"><b>3. Slack SecOps</b><br>' + fmtOut(slackStep, 'HTTP ' + (slackStep && slackStep.httpStatus || 200)) + '</div>' +
          '<div class="story-step"><b>4. Jira / Linear</b><br>' + fmtOut(jiraStep, jiraKey || 'Created') + ' / ' + fmtOut(linStep, linId || 'Created') + '</div>' +
        '</div>' +
      '</div>';
    }

    function renderCanvas(data) {
      var target = data.executions.find(function(e) { return e.executionId === selectedExecId; }) || data.executions[0];
      var stepMap = getStepMap(target);
      var nodePos = {};
      GRAPH_NODES.forEach(function(n) {
        nodePos[n.id] = { x: n.x, y: n.y, w: n.compact ? 146 : 130, h: n.compact ? 36 : 44 };
      });

      var nodeStatusMap = {};
      GRAPH_NODES.forEach(function(n) {
        var st = stepMap[n.id] || (n.altNode && stepMap[n.altNode]);
        nodeStatusMap[n.id] = classifyStep(st, n);
      });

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
        var sa = nodeStatusMap[edge[0]].state, sb = nodeStatusMap[edge[1]].state;
        if (sa !== 'standby' && sb !== 'standby') {
          cls += (sb === 'fail') ? ' wire-fail' : (edge[2] === 'warn' || sb === 'warn') ? ' wire-warn' : ' wire-ok';
        } else {
          cls += ' wire-standby';
        }
        return '<path class="' + cls + '" d="' + d + '" />';
      }).join('');

      var nodeBoxes = GRAPH_NODES.map(function(n) {
        var info = nodeStatusMap[n.id];
        var selClass = selectedNodeName === n.id ? ' selected' : '';
        var cls = 'wf-node ' + (n.compact ? 'ti-compact ' : '') + 'st-' + info.state + selClass;
        return '<div class="' + cls + '" data-node-id="' + esc(n.id) + '" style="left:' + n.x + 'px;top:' + n.y + 'px;" onclick="inspectNode(this.dataset.nodeId)">' +
          '<div class="wf-title">' + n.icon + ' ' + esc(n.label) + '</div>' +
          '<div class="wf-sub"><span>' + esc(n.sub || '') + '</span><span>' + esc(info.badge) + '</span></div>' +
        '</div>';
      }).join('');

      var selNodeDef = GRAPH_NODES.find(function(x) { return x.id === selectedNodeName; }) || {};
      var inspectedStep = stepMap[selectedNodeName] || (selNodeDef.altNode && stepMap[selNodeDef.altNode]);
      var allOuts = Object.assign({}, (target && target.outputs) || {}, (target && target.dlqResult && target.dlqResult.outputs) || {});
      var inspectedData = allOuts[selectedNodeName] || (selNodeDef.altNode && allOuts[selNodeDef.altNode]) || null;

      var platDef = (data.platforms || []).find(function(p) { return p.nodes.indexOf(selectedNodeName) !== -1; });
      var connUrl = (inspectedStep && inspectedStep.targetUrl) || (platDef && platDef.endpoint) || 'Internal SOAR Logic Node (No External URL)';
      var errLine = (inspectedStep && inspectedStep.error) ? ('<div style="margin-top:0.4rem;padding:0.45rem 0.65rem;background:rgba(239,68,68,0.16);border:1px solid rgba(239,68,68,0.45);border-radius:0.4rem;color:#fca5a5;font-size:0.75rem;font-family:JetBrains Mono,monospace;">✖ ERROR FROM PLATFORM: ' + esc(inspectedStep.error) + '</div>') : '';

      var inspectorHtml = '<div class="node-inspector">' +
        '<div style="display:flex;justify-content:space-between;align-items:center;margin-bottom:0.4rem;flex-wrap:wrap;gap:0.4rem;">' +
          '<div style="font-size:0.82rem;font-weight:700;">🔎 Node Inspector: <span style="color:#60a5fa;">' + esc(selectedNodeName) + '</span></div>' +
          '<div style="font-size:0.72rem;color:var(--muted);">Status: <b>' + esc(inspectedStep ? inspectedStep.status + (inspectedStep.httpStatus ? ' [HTTP ' + inspectedStep.httpStatus + ']' : '') + ' (' + inspectedStep.durationMs + 'ms)' : 'Idle / Armed') + '</b></div>' +
        '</div>' +
        '<div style="font-size:0.73rem;color:#cbd5e1;margin-bottom:0.45rem;">' +
          '<b>Connected Site / Target:</b> <code>' + esc(connUrl) + '</code>' +
          (platDef ? (' • <b>Env Key(s):</b> <code>' + esc(platDef.envKeys.join(', ')) + '</code> (' + (platDef.configured ? '<span style="color:#34d399;">Configured</span>' : '<span style="color:#fbbf24;">Missing in .env</span>') + ')') : '') +
        '</div>' +
        errLine +
        '<pre style="margin-top:0.5rem;">' + esc(inspectedData ? JSON.stringify(inspectedData, null, 2) : (inspectedStep ? JSON.stringify(inspectedStep, null, 2) : 'Node has not executed yet in this run. Click a node or dispatch a scenario on the left.')) + '</pre>' +
      '</div>';

      var toolbarHtml = '<div class="canvas-toolbar">' +
        '<div style="font-size:0.74rem;color:var(--muted);"><b>Green</b> = Real HTTP 200 / OK • <b>Amber</b> = Filtered/Skipped/Backup • <b>Red</b> = Auth/Config/HTTP Error • Click ANY node to view its URL &amp; response</div>' +
      '</div>';

      document.getElementById('tab-canvas').innerHTML = toolbarHtml +
        '<div class="canvas-scroll"><div class="wf-scale-wrap" id="wfScaleWrap"><div class="wf-canvas" id="wfCanvas">' +
          '<div class="dlq-zone"><span class="dlq-zone-label">Linked Error Trigger Sub-Workflow (SQLite + PostgreSQL + Google Sheets + Slack #soc-dlq)</span></div>' +
          '<svg class="wf-svg" viewBox="0 0 1160 590">' + svgLines + '</svg>' +
          nodeBoxes +
        '</div></div></div>' + inspectorHtml;
      fitCanvas();
    }

    function fitCanvas() {
      var wrap = document.getElementById('wfScaleWrap');
      var canvas = document.getElementById('wfCanvas');
      if (!wrap || !canvas) return;
      var avail = wrap.clientWidth || 780;
      var scale = Math.min(1, avail / 1160);
      canvas.style.transform = 'scale(' + scale.toFixed(4) + ')';
      wrap.style.height = Math.ceil(590 * scale) + 'px';
    }
    window.addEventListener('resize', fitCanvas);

    function renderPlatforms(data) {
      var plats = data.platforms || [];
      var okCnt = plats.filter(function(p) { return p.probeStatus === 'ok'; }).length;
      var cfgCnt = plats.filter(function(p) { return p.configured; }).length;
      var pill = document.getElementById('platPill');
      pill.textContent = '🔌 Sites: ' + okCnt + '/' + plats.length + ' Live • ' + cfgCnt + '/' + plats.length + ' Keys Set';
      pill.className = okCnt === plats.length ? 'pill' : 'pill pill-warn';

      var cards = plats.map(function(p) {
        var tagCls = p.probeStatus === 'ok' ? 'tag-ok' : (p.probeStatus === 'rate_limited' ? 'tag-warn' : 'tag-fail');
        var statusTxt = p.probeStatus === 'ok' ? ('LIVE ' + (p.httpStatus || 'OK') + (p.durationMs ? ' (' + p.durationMs + 'ms)' : '')) :
          (p.probeStatus === 'config_missing' ? 'MISSING CONFIG' : (p.probeStatus.toUpperCase() + (p.httpStatus ? ' (' + p.httpStatus + ')' : '')));
        return '<div class="plat-card">' +
          '<div style="display:flex;justify-content:space-between;align-items:center;gap:0.4rem;"><b>' + esc(p.name) + '</b><span class="tag ' + tagCls + '">' + esc(statusTxt) + '</span></div>' +
          '<div class="plat-url">' + esc(p.endpoint) + '</div>' +
          '<div style="font-size:0.7rem;color:var(--muted);">Nodes: ' + esc(p.nodes.join(', ')) + '</div>' +
          '<div style="font-size:0.7rem;margin-top:0.25rem;">Env: <code>' + esc(p.envKeys.join(', ')) + '</code> ' + (p.configured ? ('<span style="color:#34d399;">(' + esc(p.masked || 'SET') + ')</span>') : '<span style="color:#fbbf24;">(Not configured)</span>') + '</div>' +
          (p.probeError ? '<div style="margin-top:0.35rem;color:#fca5a5;font-size:0.69rem;font-family:JetBrains Mono,monospace;">✖ ' + esc(p.probeError) + '</div>' : '') +
        '</div>';
      }).join('');

      document.getElementById('platMatrixPane').innerHTML =
        '<div style="display:flex;justify-content:space-between;align-items:center;margin-bottom:0.75rem;flex-wrap:wrap;gap:0.5rem;">' +
          '<div style="font-size:0.8rem;color:#cbd5e1;">Live Mode: <b>' + esc(data.mode) + '</b> — Real network probes against external sites. Nothing is mocked.</div>' +
          '<button class="hdr-btn" onclick="probePlatformsNow()">🔄 Re-Probe All 12 Sites Now</button>' +
        '</div>' +
        '<div class="plat-grid">' + cards + '</div>';
      if (currentTab === 'platforms' && !envFieldsLoaded) loadEnvForm();
    }

    function renderTrace(data) {
      var target = data.executions.find(function(e) { return e.executionId === selectedExecId; }) || data.executions[0];
      if (!target) {
        document.getElementById('tab-trace').innerHTML = '<p style="color:var(--muted);font-size:0.85rem;">No runs yet.</p>';
        return;
      }
      var allSteps = (target.steps || []).concat((target.dlqResult && target.dlqResult.steps) || []);
      var rows = allSteps.map(function(s) {
        var cls = (s.status === 'failed' || s.status === 'error' || s.status === 'auth_error' || s.status === 'config_missing')
          ? 'tag-fail'
          : (s.status === 'suppressed' || s.status === 'rate_limited' || s.status === 'not_found' || s.status === 'skipped' || s.status === 'branch_true') ? 'tag-warn' : 'tag-ok';
        return '<div class="trace-step">' +
          '<span style="color:#f8fafc;font-weight:600;">' + esc(s.node) + '</span>' +
          '<span style="color:#60a5fa;overflow:hidden;text-overflow:ellipsis;">' + esc(s.targetUrl || s.platform || 'Internal') + '</span>' +
          '<span style="color:#cbd5e1;">' + esc(s.error || s.summary || s.type) + '</span>' +
          '<span>' + s.durationMs + 'ms</span>' +
          '<span class="tag ' + cls + '">' + esc(s.status + (s.httpStatus ? ' ' + s.httpStatus : '')) + '</span>' +
        '</div>';
      }).join('');
      document.getElementById('tab-trace').innerHTML = rows;
    }

    function renderSlack(data) {
      if (!data.slackMessages.length) {
        document.getElementById('tab-slack').innerHTML = '<p style="color:var(--muted);font-size:0.84rem;">No Slack webhook calls made yet.</p>';
        return;
      }
      var cards = data.slackMessages.slice(0, 8).map(function(m) {
        var p = m.payload || {};
        var ok = m.ok !== false;
        return '<div class="slack-preview" style="border-left-color:' + (ok ? '#10b981' : '#ef4444') + ';">' +
          '<div style="display:flex;justify-content:space-between;align-items:center;margin-bottom:0.3rem;">' +
            '<b>' + esc(p.username || 'Akash SOC Sentinel') + '</b>' +
            '<span class="tag ' + (ok ? 'tag-ok' : 'tag-fail') + '">' + esc(ok ? ('DELIVERED HTTP ' + (m.httpStatus || 200)) : (m.error || m.status || 'FAILED')) + '</span>' +
          '</div>' +
          (m.targetUrl ? '<div class="plat-url">Target: ' + esc(m.targetUrl) + '</div>' : '') +
          '<div style="color:#e2e8f0;font-weight:600;">' + esc(p.text) + '</div>' +
        '</div>';
      }).join('');
      document.getElementById('tab-slack').innerHTML = cards;
    }

    function renderTickets(data) {
      var jiraCards = data.jiraIssues.slice(0, 6).map(function(j) {
        return '<div class="ticket-card" style="margin-bottom:0.65rem;">' +
          '<div style="display:flex;justify-content:space-between;align-items:center;margin-bottom:0.3rem;"><span class="tag ' + (j.ok !== false ? 'tag-ok' : 'tag-fail') + '">JIRA ' + esc(j.key) + '</span><span>' + esc(j.httpStatus || j.status) + '</span></div>' +
          '<div style="font-size:0.82rem;font-weight:700;">' + esc(j.payload && j.payload.fields && j.payload.fields.summary) + '</div>' +
          (j.error ? '<div style="color:#fca5a5;font-size:0.71rem;margin-top:0.25rem;">✖ ' + esc(j.error) + '</div>' : '') +
        '</div>';
      }).join('') || '<p style="color:var(--muted);font-size:0.82rem;">No Jira calls attempted yet.</p>';

      var linearCards = data.linearIssues.slice(0, 6).map(function(l) {
        return '<div class="ticket-card" style="margin-bottom:0.65rem;">' +
          '<div style="display:flex;justify-content:space-between;align-items:center;margin-bottom:0.3rem;"><span class="tag ' + (l.ok !== false ? 'tag-ok' : 'tag-fail') + '">LINEAR ' + esc(l.identifier) + '</span><span>' + esc(l.httpStatus || l.status) + '</span></div>' +
          '<div style="font-size:0.82rem;font-weight:700;">' + esc(l.title) + '</div>' +
          (l.error ? '<div style="color:#fca5a5;font-size:0.71rem;margin-top:0.25rem;">✖ ' + esc(l.error) + '</div>' : '') +
        '</div>';
      }).join('') || '<p style="color:var(--muted);font-size:0.82rem;">No Linear calls attempted yet.</p>';

      document.getElementById('tab-tickets').innerHTML =
        '<div class="ticket-grid"><div><h3 style="font-size:0.82rem;margin-bottom:0.5rem;">Jira Cloud Incidents</h3>' + jiraCards + '</div>' +
        '<div><h3 style="font-size:0.82rem;margin-bottom:0.5rem;">Linear Engineering Issues</h3>' + linearCards + '</div></div>';
    }

    function renderDlq(data) {
      if (!data.dlqRecords.length) {
        document.getElementById('tab-dlq').innerHTML = '<p style="color:var(--muted);font-size:0.84rem;">Dead-Letter Queue is empty (0 failed executions recorded).</p>';
        return;
      }
      var rows = data.dlqRecords.map(function(r) {
        return '<tr><td>' + esc(r.id) + '</td><td>' + esc(r.failed_node) + '</td><td style="color:#f87171;">' + esc(r.error_message) + '</td><td><span class="tag tag-warn">' + esc(r.retry_status) + '</span></td><td>' + esc(r.failed_at) + '</td></tr>';
      }).join('');
      document.getElementById('tab-dlq').innerHTML =
        '<div class="table-scroll"><table><thead><tr><th>DLQ ID</th><th>Failed Node</th><th>Error Message</th><th>Status</th><th>Time</th></tr></thead><tbody>' + rows + '</tbody></table></div>' +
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
          '<div class="metric"><div class="val">' + esc(ti.AbuseIPDB || 0) + '</div><div class="lbl">AbuseIPDB Requests</div></div>' +
          '<div class="metric"><div class="val">' + esc((ti.VT_IP || 0) + (ti.VT_Hash || 0)) + '</div><div class="lbl">VirusTotal Requests</div></div>' +
          '<div class="metric"><div class="val">' + esc(ti.OTX || 0) + '</div><div class="lbl">OTX Requests</div></div>' +
          '<div class="metric"><div class="val">' + esc(ti.HybridAnalysis || 0) + '</div><div class="lbl">Hybrid Requests</div></div>' +
        '</div>' +
        '<div class="verdict-box"><b>AI API Calls Made:</b> Groq: <b>' + esc(ai.groq || 0) + '</b> • Gemini Fallback: <b>' + esc(ai.gemini || 0) + '</b></div>';
    }

    async function refresh(force) {
      var pill = document.getElementById('livePill');
      try {
        var res = await fetch('/api/state');
        if (!res.ok) throw new Error('HTTP ' + res.status);
        var data = await res.json();
        lastData = data;

        pill.textContent = 'PORT ' + data.port + ' (' + String(data.mode || 'LIVE').toUpperCase() + ')';
        pill.style.color = '#34d399';

        var fp = JSON.stringify([
          data.executions.length,
          data.executions[0] && data.executions[0].executionId,
          data.slackMessages.length,
          data.jiraIssues.length,
          data.linearIssues.length,
          data.dlqRecords.length,
          (data.platforms || []).map(function(p) { return [p.id, p.probeStatus, p.httpStatus, p.configured]; })
        ]);
        if (!force && fp === lastStateFingerprint) return;
        lastStateFingerprint = fp;

        var slackOkCnt = data.slackMessages.filter(function(m) { return m.ok !== false; }).length;
        var jiraOkCnt = data.jiraIssues.filter(function(j) { return j.ok !== false; }).length;
        var linOkCnt = data.linearIssues.filter(function(l) { return l.ok !== false; }).length;

        document.getElementById('mExecs').textContent = data.executions.length;
        document.getElementById('mSlack').textContent = slackOkCnt + '/' + data.slackMessages.length;
        document.getElementById('mTickets').textContent = jiraOkCnt + ' / ' + linOkCnt;
        document.getElementById('mDlq').textContent = data.dlqRecords.length;

        var sel = document.getElementById('execSelect');
        sel.innerHTML = data.executions.map(function(e) {
          var label = e.executionId + ' — ' + (e.ok ? (e.steps.some(function(s) { return s.status === 'suppressed'; }) ? 'DEDUP FILTERED' : 'COMPLETED (' + e.durationMs + 'ms)') : 'DLQ CAPTURED (' + e.failedNode + ')');
          return '<option value="' + esc(e.executionId) + '">' + esc(label) + '</option>';
        }).join('') || '<option value="">No executions yet — dispatch an alert on the left</option>';
        if (selectedExecId && data.executions.some(function(e) { return e.executionId === selectedExecId; })) {
          sel.value = selectedExecId;
        }

        renderPlatforms(data);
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
  const server = new EnterpriseSOARServer();
  server.start().then(() => {
    const dashUrl = `http://127.0.0.1:${server.port}/`;
    const env = server._buildEnv();
    const cfgCount = getPlatformDefinitions(env).filter(p => p.configured).length;
    console.log('\n═══════════════════════════════════════════════════════════════════════');
    console.log(` 🛡️  AKASH SOC SENTINEL — LIVE SOAR SERVER ON PORT ${server.port}`);
    console.log(` 🌐 Dashboard & Platform Matrix : ${dashUrl}`);
    console.log(` 🎯 Live Webhook Endpoint       : POST ${dashUrl}webhook/soc-ingest`);
    console.log(` 🔌 Real Platform Credentials   : ${cfgCount}/12 configured in .env`);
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
