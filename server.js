#!/usr/bin/env node
/**
 * ═══════════════════════════════════════════════════════════════════════════════
 * AKASH SOC SENTINEL — AUTONOMOUS ENTERPRISE SOAR SERVER (Port 5678)
 * Engineered & Architected by Akash Jadon (https://akashworks.online)
 * ═══════════════════════════════════════════════════════════════════════════════
 * Zero-Key Live SOAR Engine: works out-of-the-box against real public keyless
 * threat feeds (Shodan InternetDB, StopForumSpam API, AlienVault OTX, CIRCL
 * Hashlookup, IP-API), ntfy.sh public push channel, HTTP Local L2 Behavioral AI,
 * and ACID SQLite persistence—seamlessly upgrading when enterprise .env keys exist.
 */

const fs = require('node:fs');
const path = require('node:path');
const http = require('node:http');
const { URL } = require('node:url');
const { exec } = require('node:child_process');

const { EnterpriseStore } = require('./src/dlq-store');
const { MockEnterpriseServices } = require('./src/mock-enterprise-services');
const { N8nWorkflowExecutor } = require('./src/n8n-vm-runner');
const { evaluateL2Telemetry } = require('./src/l2-analyzer');
const {
  getDefaultNtfyTopic,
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
        LOCAL_SERVER_PORT: String(this.port || 5678),
        ...this.envOverrides
      };
    }
    return {
      ...process.env,
      ...fileEnv,
      ...this.envOverrides,
      USE_MOCK_SERVICES: 'false',
      LOCAL_SERVER_PORT: String(this.port || 5678)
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

    const sum = outs['C — SOC Alert Summarizer v6 (Enterprise)']?.[0];
    const slackStep = stepStatus(steps, 'E — Dispatch Slack SecOps');
    if (slackStep) {
      const sOut = outs['E — Dispatch Slack SecOps']?.[0] || {};
      this._liveTelemetry.slackMessages.unshift({
        receivedAt: now,
        ok: slackStep.status === 'ok',
        status: slackStep.status,
        httpStatus: slackStep.httpStatus,
        platform: slackStep.platform,
        targetUrl: slackStep.targetUrl,
        error: slackStep.error,
        payload: sum?.slackPayload || { text: 'SOC Security Alert' },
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
        platform: dlqSlackStep.platform,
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
        platform: jiraStep.platform,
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
        platform: linStep.platform,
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
        const failover = sum?.AUDIT?.failover_used ? ' [FAILOVER]' : '';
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
              `TI=${okTi}/${totTi} OK | AI=${aiProv}${failover} | Push=${slackLbl} | Ticket=${jiraLbl} | Task=${linLbl} | ${execResult.durationMs}ms`
            );
          }
        } else {
          const pgStep = execResult.dlqResult?.steps?.find(s => s.node === 'DLQ — Write to PostgreSQL');
          const gsStep = execResult.dlqResult?.steps?.find(s => s.node === 'DLQ — Append to Google Sheets');
          console.error(
            `[SOAR][DLQ] ${execResult.executionId} | FAILED at ${execResult.failedNode}: ${execResult.error} | ` +
            `Vault=${pgStep?.status || 'N/A'} Ledger=${gsStep?.status || 'N/A'}`
          );
        }

        resolveFinished(execResult);
        if (!ackSent) {
          ackSent = true;
          resolveAck({ ackRes: { statusCode: 200, body: { status: 'received', execution_id: execResult.executionId } }, finishedPromise });
        }
        return execResult;
      }).catch((fatalErr) => {
        const failRes = {
          ok: false,
          executionId: `exec-fatal-${Date.now()}`,
          error: fatalErr?.message || 'Unexpected pipeline failure',
          failedNode: 'Pipeline Orchestrator',
          durationMs: 0,
          steps: [],
          outputs: {},
          dlqResult: null,
          receivedAt: new Date().toISOString()
        };
        this.executions.unshift(failRes);
        if (this.executions.length > 100) this.executions.pop();
        console.error(`[SOAR][FATAL] ${failRes.error}`);
        resolveFinished(failRes);
        if (!ackSent) {
          ackSent = true;
          resolveAck({ ackRes: { statusCode: 200, body: { status: 'caught_dlq', execution_id: failRes.executionId } }, finishedPromise });
        }
        return failRes;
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
          let bodyBytes = 0;
          let aborted = false;
          req.on('data', (c) => {
            if (aborted) return;
            bodyBytes += c.length;
            if (bodyBytes > 2 * 1024 * 1024) {
              aborted = true;
              res.writeHead(413, { 'Content-Type': 'application/json' });
              res.end(JSON.stringify({ ok: false, error: 'Payload exceeds 2MB limit' }));
              return;
            }
            chunks.push(c);
          });
          req.on('end', async () => {
            if (aborted) return;
            const rawBody = Buffer.concat(chunks).toString('utf8');
            const url = new URL(req.url, `http://127.0.0.1:${this.port}`);
            const sendJson = (code, obj) => {
              res.writeHead(code, {
                'Content-Type': 'application/json',
                'Access-Control-Allow-Origin': '*',
                'Cache-Control': 'no-store, no-cache, must-revalidate, max-age=0',
                'Pragma': 'no-cache'
              });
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

            // Internal Local L2 Behavioral AI HTTP Endpoints (Keyless Real Evaluation)
            if (req.method === 'POST' && (url.pathname === '/api/internal/l2-triage' || url.pathname === '/api/internal/l2-fallback')) {
              let body = {};
              try { body = JSON.parse(rawBody || '{}'); } catch {}
              const isFallback = url.pathname.endsWith('l2-fallback');
              const prompt = isFallback
                ? (body.contents?.[0]?.parts?.[0]?.text || rawBody)
                : (body.messages?.find(m => m.role === 'user')?.content || rawBody);
              const analysis = evaluateL2Telemetry(prompt, isFallback ? 'failover' : 'primary');
              if (isFallback) {
                return sendJson(200, {
                  candidates: [{ content: { parts: [{ text: JSON.stringify(analysis) }], role: 'model' }, finishReason: 'STOP' }],
                  modelVersion: 'akash-l2-failover-v2',
                  usageMetadata: { promptTokenCount: 0, candidatesTokenCount: 0, totalTokenCount: 0 }
                });
              }
              return sendJson(200, {
                id: `l2-local-${Date.now()}`,
                object: 'chat.completion',
                model: 'akash-l2-behavioral-v2',
                choices: [{ index: 0, message: { role: 'assistant', content: JSON.stringify(analysis) }, finish_reason: 'stop' }],
                usage: { prompt_tokens: 0, completion_tokens: 0, total_tokens: 0, total_time: 0.01 }
              });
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
                const keepJira = ex.outputs?.['E — Create Jira Incident'];
                const keepLin = ex.outputs?.['E — Create Linear Issue'];
                const slimOuts = {};
                if (keepSum) slimOuts['C — SOC Alert Summarizer v6 (Enterprise)'] = keepSum;
                if (keepJira) slimOuts['E — Create Jira Incident'] = keepJira;
                if (keepLin) slimOuts['E — Create Linear Issue'] = keepLin;
                return {
                  ...ex,
                  _slimOutputs: true,
                  outputs: slimOuts
                };
              });
              const env = this._buildEnv();
              const ntfyTopic = getDefaultNtfyTopic(env);
              const telemetry = this.mocks ? this.mocks.telemetry : this._liveTelemetry;
              return sendJson(200, {
                port: this.port,
                mode: this.useMockServices ? 'test-mock' : (env.DISABLE_KEYLESS_DEFAULTS === 'true' ? 'strict-enterprise' : 'live-keyless'),
                ntfyUrl: `https://ntfy.sh/${ntfyTopic}`,
                platforms: this._buildPlatformsSnapshot(),
                faults: this.mocks ? this.mocks.faults : { failGroq: false, rateLimitVT: false, hashMismatch: false },
                executions: slimExecs,
                slackMessages: telemetry.slackMessages.slice(0, 25),
                jiraIssues: telemetry.jiraIssues.slice(0, 25),
                linearIssues: telemetry.linearIssues.slice(0, 25),
                incidents: this.store.listIncidents(null, 30),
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
              return sendJson(400, { ok: false, error: 'Use "Test AI Auto-Failover" scenario button to test failover in Live Mode.' });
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
              if (!['lsass', 'dos', 'benign', 'burst', 'failover', 'tour', 'corrupt'].includes(scenario)) {
                return sendJson(400, { ok: false, error: `Unknown scenario '${scenario}'.` });
              }
              try {
                const resDemo = await this._runScenario(scenario);
                return sendJson(200, resDemo);
              } catch (e) {
                return sendJson(500, { ok: false, error: e.message });
              }
            }

            if (req.method === 'GET' && (url.pathname === '/' || url.pathname === '/index.html')) {
              res.writeHead(200, {
                'Content-Type': 'text/html; charset=utf-8',
                'Cache-Control': 'no-store, no-cache, must-revalidate, max-age=0',
                'Pragma': 'no-cache',
                'Expires': '0'
              });
              return res.end(DASHBOARD_HTML);
            }

            sendJson(404, { error: 'Not found' });
          });
        });

        this.httpServer.on('error', (err) => reject(err));

        this.httpServer.listen(this.port, '127.0.0.1', () => {
          this.port = this.httpServer.address().port;
          if (!this.useMockServices) {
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
  <style>
    :root {
      --bg: #070b12;
      --surface: rgba(15, 23, 42, 0.92);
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
        radial-gradient(circle at 12% 12%, rgba(59, 130, 246, 0.14), transparent 42%),
        radial-gradient(circle at 88% 88%, rgba(16, 185, 129, 0.08), transparent 42%);
      color: var(--text);
      font-family: -apple-system, BlinkMacSystemFont, 'SF Pro Text', 'Segoe UI', Roboto, sans-serif;
      min-height: 100vh;
      display: flex;
      flex-direction: column;
    }
    header {
      padding: 0.72rem 1.5rem;
      border-bottom: 1px solid var(--border);
      background: rgba(7, 11, 18, 0.96);
      display: flex;
      justify-content: space-between;
      align-items: center;
      gap: 0.75rem;
      flex-wrap: wrap;
    }
    .brand { display: flex; align-items: center; gap: 0.65rem; flex-wrap: wrap; }
    .pill {
      font-family: 'JetBrains Mono', monospace;
      font-size: 0.67rem;
      padding: 0.2rem 0.55rem;
      border-radius: 999px;
      background: rgba(16, 185, 129, 0.16);
      border: 1px solid rgba(16, 185, 129, 0.45);
      color: #34d399;
      font-weight: 700;
      white-space: nowrap;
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
      border-radius: 0.5rem;
      padding: 0.18rem;
      gap: 0.18rem;
    }
    .mode-btn {
      padding: 0.34rem 0.68rem;
      border-radius: 0.38rem;
      border: none;
      background: transparent;
      color: var(--muted);
      font-size: 0.74rem;
      font-weight: 700;
      cursor: pointer;
    }
    .mode-btn.active { background: #2563eb; color: #fff; }
    .header-actions { display: flex; gap: 0.45rem; align-items: center; flex-wrap: wrap; }
    .hdr-btn {
      padding: 0.38rem 0.72rem;
      border-radius: 0.42rem;
      font-size: 0.73rem;
      font-weight: 700;
      border: 1px solid var(--border);
      background: #1e293b;
      color: var(--text);
      cursor: pointer;
      text-decoration: none;
      display: inline-flex;
      align-items: center;
      gap: 0.3rem;
      white-space: nowrap;
    }
    .hdr-btn:hover { border-color: var(--blue); background: #334155; }
    .guide-banner {
      max-width: 1480px;
      width: calc(100% - 3rem);
      margin: 0.85rem auto 0;
      background: linear-gradient(135deg, rgba(37, 99, 235, 0.14), rgba(6, 182, 212, 0.08));
      border: 1px solid rgba(59, 130, 246, 0.3);
      border-radius: 0.75rem;
      padding: 0.8rem 1.15rem;
      display: flex;
      justify-content: space-between;
      align-items: center;
      gap: 1rem;
      flex-wrap: wrap;
    }
    .container {
      max-width: 1480px;
      margin: 0 auto;
      padding: 1rem 1.5rem 1.5rem;
      width: 100%;
      flex: 1;
      display: grid;
      grid-template-columns: 320px minmax(0, 1fr);
      gap: 1.2rem;
      align-items: start;
    }
    .container > aside, .container > section { min-width: 0; }
    @media (max-width: 1060px) { .container { grid-template-columns: minmax(0, 1fr); } }
    .card {
      background: var(--surface);
      border: 1px solid var(--border);
      border-radius: 0.8rem;
      padding: 1.05rem;
      box-shadow: 0 8px 28px rgba(0, 0, 0, 0.3);
      min-width: 0;
      max-width: 100%;
    }
    .card h2 {
      font-size: 0.89rem;
      font-weight: 700;
      margin-bottom: 0.6rem;
      display: flex;
      align-items: center;
      justify-content: space-between;
      color: #e2e8f0;
    }
    .btn {
      width: 100%;
      padding: 0.58rem 0.78rem;
      border-radius: 0.52rem;
      border: 1px solid var(--border);
      background: #1e293b;
      color: white;
      font-weight: 600;
      font-size: 0.76rem;
      cursor: pointer;
      margin-bottom: 0.44rem;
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
      padding: 0.74rem 0.88rem;
      font-size: 0.8rem;
      font-weight: 800;
      box-shadow: 0 4px 16px rgba(37, 99, 235, 0.35);
      margin-bottom: 0.65rem;
    }
    .btn-danger { background: rgba(239, 68, 68, 0.14); border-color: rgba(239, 68, 68, 0.38); color: #fca5a5; }
    .btn-warn { background: rgba(245, 158, 11, 0.14); border-color: rgba(245, 158, 11, 0.38); color: #fcd34d; }
    .btn-sub { display: block; font-size: 0.66rem; color: var(--muted); font-weight: 400; margin-top: 0.12rem; }
    .status-banner {
      min-height: 1.25rem;
      font-size: 0.71rem;
      color: #34d399;
      font-family: 'JetBrains Mono', monospace;
      margin-bottom: 0.52rem;
      overflow-wrap: break-word;
    }
    .curl-wrap { position: relative; margin-bottom: 0.6rem; }
    .curl-box {
      background: #020617;
      border: 1px solid var(--border);
      border-radius: 0.5rem;
      padding: 0.65rem;
      padding-right: 4.3rem;
      font-family: 'JetBrains Mono', monospace;
      font-size: 0.68rem;
      color: #38bdf8;
      overflow-x: auto;
      line-height: 1.45;
    }
    .copy-btn {
      position: absolute;
      top: 0.4rem;
      right: 0.4rem;
      background: rgba(59, 130, 246, 0.22);
      border: 1px solid rgba(59, 130, 246, 0.45);
      color: #93c5fd;
      border-radius: 0.35rem;
      padding: 0.22rem 0.5rem;
      font-size: 0.66rem;
      font-weight: 700;
      cursor: pointer;
    }
    .grid-metrics { display: grid; grid-template-columns: repeat(4, minmax(0, 1fr)); gap: 0.7rem; }
    @media (max-width: 720px) { .grid-metrics { grid-template-columns: repeat(2, minmax(0, 1fr)); } }
    .metric {
      background: rgba(2, 6, 23, 0.68);
      border: 1px solid var(--border);
      border-radius: 0.6rem;
      padding: 0.75rem 0.9rem;
      min-width: 0;
    }
    .metric .val { font-family: 'JetBrains Mono', monospace; font-size: 1.2rem; font-weight: 800; }
    .metric .lbl { font-size: 0.65rem; color: var(--muted); text-transform: uppercase; margin-top: 0.18rem; letter-spacing: 0.04em; }
    .exec-selector {
      display: flex;
      align-items: center;
      justify-content: space-between;
      gap: 0.65rem;
      background: rgba(2, 6, 23, 0.55);
      border: 1px solid var(--border);
      border-radius: 0.5rem;
      padding: 0.48rem 0.75rem;
      margin-bottom: 0.75rem;
      flex-wrap: wrap;
    }
    .exec-selector select {
      background: #0f172a;
      color: var(--text);
      border: 1px solid var(--border);
      border-radius: 0.4rem;
      padding: 0.34rem 0.55rem;
      font-family: 'JetBrains Mono', monospace;
      font-size: 0.71rem;
      flex: 1;
      min-width: 220px;
    }
    .tag {
      padding: 0.15rem 0.44rem;
      border-radius: 0.25rem;
      font-size: 0.63rem;
      font-weight: 700;
      text-align: center;
      display: inline-block;
      white-space: nowrap;
    }
    .tag-ok { background: rgba(16, 185, 129, 0.18); color: #34d399; }
    .tag-fail { background: rgba(239, 68, 68, 0.22); color: #f87171; }
    .tag-warn { background: rgba(245, 158, 11, 0.22); color: #fbbf24; }
    .tag-info { background: rgba(59, 130, 246, 0.22); color: #93c5fd; }
    .tabs {
      display: flex;
      gap: 0.25rem;
      margin-bottom: 0.85rem;
      border-bottom: 1px solid var(--border);
      padding-bottom: 0.5rem;
      flex-wrap: wrap;
    }
    .tab-btn {
      background: transparent;
      border: none;
      color: var(--muted);
      font-weight: 600;
      font-size: 0.71rem;
      padding: 0.34rem 0.54rem;
      cursor: pointer;
      border-radius: 0.38rem;
      white-space: nowrap;
    }
    .tab-btn:hover { color: white; background: rgba(255,255,255,0.05); }
    .tab-btn.active { background: rgba(59, 130, 246, 0.22); color: #60a5fa; }
    .story-card {
      background: rgba(2, 6, 23, 0.72);
      border: 1px solid var(--border);
      border-radius: 0.7rem;
      padding: 1rem;
      margin-bottom: 0.9rem;
    }
    .story-steps {
      display: grid;
      grid-template-columns: repeat(4, minmax(0, 1fr));
      gap: 0.6rem;
      margin: 0.75rem 0;
    }
    @media (max-width: 780px) { .story-steps { grid-template-columns: repeat(2, minmax(0, 1fr)); } }
    .story-step {
      background: rgba(15, 23, 42, 0.9);
      border: 1px solid rgba(148, 163, 184, 0.25);
      border-radius: 0.5rem;
      padding: 0.6rem;
      font-size: 0.74rem;
      min-width: 0;
      overflow-wrap: break-word;
    }
    .verdict-box {
      background: rgba(2, 6, 23, 0.6);
      border: 1px solid var(--border);
      border-radius: 0.6rem;
      padding: 0.85rem;
      margin-bottom: 0.85rem;
      overflow-wrap: break-word;
    }
    .trace-step {
      display: grid;
      grid-template-columns: minmax(150px, 1.2fr) minmax(180px, 1.6fr) minmax(160px, 1.8fr) 58px 98px;
      gap: 0.5rem;
      padding: 0.44rem 0.55rem;
      font-family: 'JetBrains Mono', monospace;
      font-size: 0.7rem;
      border-bottom: 1px solid rgba(255,255,255,0.05);
      align-items: start;
    }
    .trace-step > span { min-width: 0; overflow-wrap: anywhere; }
    @media (max-width: 900px) { .trace-step { grid-template-columns: 1fr 1fr; } }
    .slack-preview {
      background: #1a1d21;
      border-left: 4px solid #10b981;
      border-radius: 0.5rem;
      padding: 0.9rem;
      font-size: 0.81rem;
      line-height: 1.5;
      margin-bottom: 0.8rem;
      overflow-wrap: break-word;
    }
    .ticket-grid { display: grid; grid-template-columns: minmax(0, 1fr) minmax(0, 1fr); gap: 0.9rem; margin-bottom: 0.9rem; }
    @media (max-width: 780px) { .ticket-grid { grid-template-columns: minmax(0, 1fr); } }
    .ticket-card {
      background: rgba(2, 6, 23, 0.65);
      border: 1px solid var(--border);
      border-radius: 0.6rem;
      padding: 0.85rem;
      overflow-wrap: break-word;
      min-width: 0;
    }
    .plat-grid { display: grid; grid-template-columns: repeat(auto-fill, minmax(270px, 1fr)); gap: 0.7rem; margin-bottom: 0.9rem; }
    .plat-card {
      background: rgba(2, 6, 23, 0.72);
      border: 1px solid var(--border);
      border-radius: 0.6rem;
      padding: 0.8rem;
      font-size: 0.75rem;
      min-width: 0;
    }
    .plat-url {
      font-family: 'JetBrains Mono', monospace;
      font-size: 0.67rem;
      color: #60a5fa;
      overflow-wrap: anywhere;
      margin: 0.3rem 0;
    }
    .env-grid { display: grid; grid-template-columns: repeat(auto-fill, minmax(240px, 1fr)); gap: 0.6rem; margin: 0.7rem 0; }
    .env-field label { display: block; font-size: 0.67rem; font-family: 'JetBrains Mono', monospace; color: #94a3b8; margin-bottom: 0.2rem; }
    .env-field input {
      width: 100%;
      background: #020617;
      border: 1px solid var(--border);
      border-radius: 0.4rem;
      padding: 0.4rem 0.55rem;
      color: #f8fafc;
      font-family: 'JetBrains Mono', monospace;
      font-size: 0.71rem;
    }
    .table-scroll { overflow-x: auto; max-width: 100%; width: 100%; }
    table { width: 100%; border-collapse: collapse; font-size: 0.71rem; font-family: 'JetBrains Mono', monospace; table-layout: fixed; }
    th, td { text-align: left; padding: 0.46rem 0.48rem; border-bottom: 1px solid rgba(255,255,255,0.06); white-space: normal; overflow-wrap: anywhere; vertical-align: top; }
    th { color: var(--muted); font-size: 0.64rem; text-transform: uppercase; background: rgba(2,6,23,0.5); }
    pre {
      background: #020617;
      border: 1px solid var(--border);
      border-radius: 0.5rem;
      padding: 0.8rem;
      font-family: 'JetBrains Mono', monospace;
      font-size: 0.7rem;
      overflow: auto;
      max-height: 260px;
      max-width: 100%;
      white-space: pre-wrap;
      overflow-wrap: anywhere;
      color: #cbd5e1;
      line-height: 1.48;
    }
    .canvas-toolbar {
      display: flex;
      justify-content: space-between;
      align-items: center;
      margin-bottom: 0.6rem;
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
      background-image: radial-gradient(rgba(148, 163, 184, 0.14) 1px, transparent 1px);
      background-size: 18px 18px;
    }
    .wf-scale-wrap { position: relative; width: 100%; overflow: hidden; }
    .wf-canvas { position: relative; width: 940px; height: 618px; transform-origin: top left; }
    .wf-svg { position: absolute; inset: 0; width: 100%; height: 100%; pointer-events: none; }
    .wf-wire { fill: none; stroke: rgba(148, 163, 184, 0.34); stroke-width: 2; stroke-linecap: round; stroke-linejoin: round; }
    .wf-wire.wire-ok { stroke: #10b981; stroke-width: 2.5; }
    .wf-wire.wire-warn { stroke: #f59e0b; stroke-width: 2.5; stroke-dasharray: 5 4; }
    .wf-wire.wire-fail { stroke: #ef4444; stroke-width: 2.5; stroke-dasharray: 5 4; }
    .wf-wire.wire-standby { stroke: rgba(56, 189, 248, 0.25); stroke-dasharray: 4 4; }
    .wf-wire.wire-bypass { stroke: rgba(148, 163, 184, 0.25); stroke-dasharray: 4 4; }
    .wf-wire.wire-verified { stroke: rgba(16, 185, 129, 0.48); stroke-dasharray: 4 3; }
    .wf-node {
      position: absolute;
      width: 162px;
      height: 52px;
      padding: 0.32rem 0.5rem;
      background: rgba(15, 23, 42, 0.97);
      border: 1.5px solid rgba(56, 189, 248, 0.38);
      border-radius: 0.48rem;
      cursor: pointer;
      transition: border-color 0.15s ease, box-shadow 0.15s ease;
      box-shadow: 0 4px 12px rgba(0, 0, 0, 0.45);
      display: flex;
      flex-direction: column;
      justify-content: space-between;
    }
    .wf-node:hover { border-color: #60a5fa; z-index: 5; }
    .wf-node.selected { box-shadow: 0 0 0 2px #60a5fa, 0 6px 18px rgba(59,130,246,0.35); border-color: #60a5fa; }
    .wf-node.st-ok { border-color: #10b981; background: rgba(6, 42, 32, 0.95); }
    .wf-node.st-warn { border-color: #f59e0b; background: rgba(48, 30, 6, 0.95); }
    .wf-node.st-fail { border-color: #ef4444; background: rgba(58, 12, 18, 0.95); }
    .wf-node.st-standby { border-color: rgba(56, 189, 248, 0.36); background: rgba(12, 26, 46, 0.9); }
    .wf-node.st-bypass { border-color: rgba(148, 163, 184, 0.38); background: rgba(15, 23, 42, 0.85); }
    .wf-node.st-verified { border-color: rgba(16, 185, 129, 0.58); background: rgba(6, 42, 32, 0.48); }
    .wf-title { font-size: 0.72rem; font-weight: 700; color: #f8fafc; white-space: nowrap; overflow: hidden; text-overflow: ellipsis; }
    .wf-host { font-family: 'JetBrains Mono', monospace; font-size: 0.59rem; color: #94a3b8; white-space: nowrap; overflow: hidden; text-overflow: ellipsis; }
    .wf-badge { font-family: 'JetBrains Mono', monospace; font-size: 0.58rem; font-weight: 700; color: #34d399; }
    .wf-node.st-warn .wf-badge { color: #fbbf24; }
    .wf-node.st-fail .wf-badge { color: #fca5a5; }
    .wf-node.st-standby .wf-badge { color: #7dd3fc; }
    .wf-node.st-bypass .wf-badge { color: #94a3b8; }
    .wf-node.st-verified .wf-badge { color: #6ee7b7; }
    .cap-pills { display: flex; flex-wrap: wrap; gap: 0.35rem; align-items: center; }
    .cap-pill {
      background: rgba(16, 185, 129, 0.14);
      color: #6ee7b7;
      border: 1px solid rgba(16, 185, 129, 0.42);
      border-radius: 999px;
      padding: 0.22rem 0.6rem;
      font-size: 0.68rem;
      font-weight: 700;
      cursor: pointer;
      font-family: inherit;
    }
    .cap-pill:hover { background: rgba(16, 185, 129, 0.28); }
    .cap-pill.active { background: #10b981; color: #022c22; border-color: #10b981; }
    .dlq-zone {
      position: absolute;
      left: 12px;
      top: 490px;
      width: 916px;
      height: 118px;
      border: 1px dashed rgba(56, 189, 248, 0.42);
      border-radius: 0.55rem;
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
      margin-top: 0.8rem;
      background: rgba(2, 6, 23, 0.78);
      border: 1px solid var(--border);
      border-radius: 0.6rem;
      padding: 0.85rem;
    }
    footer {
      padding: 0.95rem 2rem;
      border-top: 1px solid var(--border);
      background: rgba(7, 11, 18, 0.94);
      text-align: center;
      font-size: 0.8rem;
      color: var(--muted);
    }
    footer a { color: #60a5fa; text-decoration: none; font-weight: 700; }
    footer a:hover { text-decoration: underline; color: #93c5fd; }
  </style>
</head>
<body>
  <header>
    <div class="brand">
      <span style="font-size: 1.4rem;">🛡️</span>
      <div>
        <div style="font-weight: 800; font-size: 0.98rem;">AKASH SOC SENTINEL</div>
        <div style="font-size: 0.69rem; color: var(--muted);">Live Keyless TI (Shodan • StopForumSpam • OTX • CIRCL • IPQuery) • ntfy.sh • ACID Incident DB • DLQ</div>
      </div>
      <span class="pill" id="livePill">LIVE</span>
      <span class="pill" id="platPill" style="cursor:pointer;" onclick="showTab('platforms', document.getElementById('tabBtnPlatforms'))">🔌 Checking Sites...</span>
    </div>

    <div class="header-actions">
      <div class="mode-switch">
        <button class="mode-btn active" id="btnModeSimple" onclick="setViewMode('simple')">👤 Simple View</button>
        <button class="mode-btn" id="btnModeTech" onclick="setViewMode('tech')">⚙️ Technical View</button>
      </div>
      <button class="hdr-btn" onclick="probePlatformsNow()">🔍 Test Sites</button>
      <button class="hdr-btn" onclick="resetSession()">🧹 Reset</button>
      <a class="hdr-btn" href="/api/csv" style="border-color: rgba(16,185,129,0.4); color: #34d399;">⬇ CSV</a>
    </div>
  </header>

  <div class="guide-banner">
    <div>
      <div style="font-size:0.84rem;font-weight:800;color:#fff;margin-bottom:0.18rem;">100% Live Without Keys — Click Any Scenario Below</div>
      <div style="font-size:0.74rem;color:#cbd5e1;line-height:1.4;">Works live out-of-the-box using real keyless security feeds (<b>Shodan InternetDB</b>, <b>StopForumSpam</b>, <b>AlienVault OTX</b>, <b>CIRCL Hashlookup</b>, <b>IPQuery</b>), real <b>ntfy.sh</b> push alerts, Local L2 Behavioral triage, and ACID SQLite tickets/DLQ. Optionally upgrade any node with paid keys in <b>🔌 Connections</b>.</div>
    </div>
    <button class="hdr-btn" style="background:#2563eb;border-color:#3b82f6;color:white;" onclick="triggerDemo('lsass', this)">⚡ Run Live Attack Demo</button>
  </div>

  <main class="container">
    <aside style="display: flex; flex-direction: column; gap: 0.9rem;">
      <div class="card">
        <h2>Step 1 — Pick a Scenario</h2>
        <div class="status-banner" id="actionStatus">✓ Keyless Live Engine Ready</div>

        <button class="btn btn-hero" onclick="triggerDemo('tour', this)">
          <div><span>🚀 Run All 5 Security Scenarios</span><span class="btn-sub" style="color:#dbeafe;">Corrupt DLQ, Safe Activity, Burst, Failover &amp; LSASS Attack</span></div>
          <span>ALL 5</span>
        </button>

        <button class="btn" onclick="triggerDemo('lsass', this)">
          <div><span>🚨 LSASS Credential Theft</span><span class="btn-sub">Hits 5 live security feeds + L2 triage + ntfy push + Ticket</span></div>
          <span class="tag tag-fail">ATTACK</span>
        </button>
        <button class="btn" onclick="triggerDemo('dos', this)">
          <div><span>🌊 GoldenEye HTTP Flood</span><span class="btn-sub">Public DoS IP lookup + mitigation playbook</span></div>
          <span class="tag tag-fail">FLOOD</span>
        </button>
        <button class="btn" onclick="triggerDemo('benign', this)">
          <div><span>🟢 Benign Maintenance Activity</span><span class="btn-sub">Verifies harmless OS update &amp; skips ticket spam</span></div>
          <span class="tag tag-ok">SAFE</span>
        </button>
        <button class="btn btn-warn" onclick="triggerDemo('burst', this)">
          <div><span>🛡️ Noise Filter (10x Storm)</span><span class="btn-sub">Suppresses duplicates #2-#9 &amp; summarizes #10 burst</span></div>
          <span class="tag tag-warn">FILTER</span>
        </button>
        <button class="btn btn-warn" onclick="triggerDemo('failover', this)">
          <div><span>🔄 Test AI Auto-Backup</span><span class="btn-sub">Simulates primary outage -> backup engine takes over</span></div>
          <span class="tag tag-info">BACKUP</span>
        </button>
        <button class="btn btn-danger" onclick="triggerDemo('corrupt', this)">
          <div><span>🧰 Corrupt Payload -> DLQ</span><span class="btn-sub">Triggers Error Catcher -> SQLite Vault + Audit + Ops Push</span></div>
          <span class="tag tag-fail">DLQ</span>
        </button>
      </div>

      <div class="card">
        <h2>📡 Live Push Channel</h2>
        <div style="font-size:0.73rem;color:#cbd5e1;line-height:1.45;">Real public alerts sent automatically to your live stream (zero keys):</div>
        <div id="ntfyBox" style="margin-top:0.45rem;font-family:'JetBrains Mono',monospace;font-size:0.7rem;color:#38bdf8;overflow-wrap:anywhere;">Loading topic...</div>
      </div>

      <div class="card tech-only" style="display:none;">
        <h2>Live Webhook (curl)</h2>
        <div class="curl-wrap">
          <div class="curl-box" id="curlCmd">curl -X POST http://127.0.0.1:5678/webhook/soc-ingest -H "Content-Type: application/json" -d @mock-alert.json</div>
          <button class="copy-btn" id="copyBtn" onclick="copyCurl()">📋 Copy</button>
        </div>
      </div>
    </aside>

    <section style="display: flex; flex-direction: column; gap: 0.9rem;">
      <div class="grid-metrics">
        <div class="metric"><div class="val" id="mExecs">0</div><div class="lbl">Executions Run</div></div>
        <div class="metric"><div class="val" style="color: #38bdf8;" id="mSlack">0</div><div class="lbl">Live Pushes Sent</div></div>
        <div class="metric"><div class="val" style="color: #34d399;" id="mTickets">0 / 0</div><div class="lbl">Incidents / Tasks</div></div>
        <div class="metric"><div class="val" style="color: #f87171;" id="mDlq">0</div><div class="lbl">DLQ Captures</div></div>
      </div>

      <div id="simpleOutcomePane"></div>

      <div class="card" style="flex: 1;">
        <div class="exec-selector">
          <span style="font-size: 0.72rem; font-weight: 700; color: var(--muted);">EXECUTION:</span>
          <select id="execSelect" onchange="onSelectExecution()"></select>
        </div>

        <div class="tabs">
          <button class="tab-btn active" id="tabBtnCanvas" onclick="showTab('canvas', this)">🕸️ Workflow Map</button>
          <button class="tab-btn" id="tabBtnPlatforms" onclick="showTab('platforms', this)">🔌 Connections</button>
          <button class="tab-btn tech-only" onclick="showTab('trace', this)" style="display:none;">📋 Step Trace</button>
          <button class="tab-btn" onclick="showTab('slack', this)">💬 Live Alerts</button>
          <button class="tab-btn" onclick="showTab('tickets', this)">🎫 Incidents</button>
          <button class="tab-btn" onclick="showTab('dlq', this)">🧰 Dead-Letter</button>
          <button class="tab-btn tech-only" onclick="showTab('csv', this)" style="display:none;">📊 Audit CSV</button>
          <button class="tab-btn tech-only" onclick="showTab('telemetry', this)" style="display:none;">📈 Telemetry</button>
        </div>

        <div id="tab-canvas"></div>
        <div id="tab-platforms" style="display:none;">
          <div id="platMatrixPane"></div>
          <div class="verdict-box" style="margin-top:0.8rem;">
            <div style="font-weight:700;font-size:0.83rem;margin-bottom:0.25rem;">Optional Enterprise Key Overrides (<code>.env</code>)</div>
            <div style="font-size:0.73rem;color:var(--muted);">Everything runs live right now with 0 keys. Add keys below only if you want to upgrade from keyless public feeds to Groq/Gemini/VT/AbuseIPDB/Slack/Jira/Linear/Postgres.</div>
            <div id="envFormContainer"><p style="font-size:0.74rem;color:var(--muted);padding:0.45rem 0;">Loading...</p></div>
            <div style="display:flex;align-items:center;gap:0.75rem;margin-top:0.45rem;flex-wrap:wrap;">
              <button class="hdr-btn" style="background:#2563eb;border-color:#3b82f6;color:#fff;" onclick="saveEnvCredentials()">💾 Save .env &amp; Probe</button>
              <span id="envSaveStatus" style="font-size:0.73rem;color:#34d399;"></span>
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
    var autoProbeRequested = false;

    // 940x600 clean orthogonal grid — 5 columns (x: 20, 204, 388, 572, 756), width 162, gap 22
    var GRAPH_NODES = [
      { id: 'Webhook Critical', label: 'Webhook Ingest', sub: 'POST /soc-ingest', icon: '⚡', x: 20, y: 12 },
      { id: 'C — ACK Security Ingress', label: 'Instant Reply', sub: '200 OK ACK', icon: '📤', x: 204, y: 12 },
      { id: 'Enrich Alert', label: 'Normalize Alert', sub: 'Enrich Telemetry', icon: '🧬', x: 388, y: 12 },
      { id: 'Alert Dedup Gate', label: 'Dedup Gate', sub: '5-Min Filter', icon: '🔁', x: 572, y: 12 },
      { id: 'C — Extract IOCs', label: 'Extract IOCs', sub: 'IP / URL / Hash', icon: '🔍', x: 756, y: 12 },

      { id: 'C — TI AbuseIPDB', altNode: 'C — Label AbuseIPDB', label: 'Shodan / AbuseIP', sub: 'internetdb.shodan.io', icon: '🛡️', x: 20, y: 102 },
      { id: 'C — TI VT IP', altNode: 'C — Label VT IP', label: 'StopForumSpam / VT IP', sub: 'api.stopforumspam.org', icon: '🦠', x: 204, y: 102 },
      { id: 'C — TI OTX', altNode: 'C — Label OTX', label: 'AlienVault OTX', sub: 'otx.alienvault.com', icon: '👽', x: 388, y: 102 },
      { id: 'C — TI VT Hash', altNode: 'C — Label VT Hash', label: 'CIRCL / VT Hash', sub: 'hashlookup.circl.lu', icon: '🔐', x: 572, y: 102 },
      { id: 'C — TI Hybrid Analysis', altNode: 'C — Label Hybrid', label: 'IPQuery / Hybrid', sub: 'api.ipquery.io', icon: '🧪', x: 756, y: 102 },

      { id: 'C — Aggregate TI', altNode: 'C — Merge TI Results', label: 'Correlate TI', sub: '5x Risk Aggregator', icon: '⚖️', x: 20, y: 198 },
      { id: 'Split In Batches (AI Throttle)', altNode: 'Wait (Rate Limit Guard)', label: 'Rate Guard', sub: 'Batch Throttle', icon: '⏱️', x: 204, y: 198 },
      { id: 'C — AI Investigation Groq', label: 'Primary L2 AI', sub: 'Local L2 / Groq', icon: '🧠', x: 388, y: 198 },
      { id: 'If (Main AI Failed)', label: 'AI Health Check', sub: 'Primary vs Backup', icon: '🔀', x: 572, y: 198 },
      { id: 'C — Parse AI + Build AUDIT', label: 'Parse Primary AI', sub: 'Build AUDIT JSON', icon: '✅', x: 756, y: 198 },
      { id: 'AI Investigation Gemini 2.5 Fallback', altNode: 'C — Parse AI Fallback + Build AUDIT', label: 'Backup L2 / Gemini', sub: 'Failover Engine', icon: '⚡', x: 572, y: 274, backup: true },

      { id: 'C — SOC Alert Summarizer v6 (Enterprise)', label: 'Alert Summarizer', sub: 'Playbook Builder', icon: '📋', x: 20, y: 356 },
      { id: 'E — Dispatch Slack SecOps', label: 'Push Notify', sub: 'ntfy.sh / Slack', icon: '💬', x: 204, y: 356 },
      { id: 'If (Escalate Ticket)', label: 'Escalate Gate', sub: 'True -> Tickets', icon: '🧭', x: 388, y: 356 },
      { id: 'E — Create Jira Incident', label: 'Incident Ticket', sub: 'SQLite / Jira', icon: '🎫', x: 572, y: 356 },
      { id: 'E — Create Linear Issue', label: 'Eng Task', sub: 'SQLite / Linear', icon: '📐', x: 756, y: 356 },
      { id: 'Convert to Audit CSV', altNode: 'Result Benchmarker v4.2', label: 'Audit CSV File', sub: 'logs/*.csv', icon: '📊', x: 20, y: 416 },

      { id: 'Error Trigger', dlq: true, label: 'Error Trigger', sub: 'Safety Catcher', icon: '🛡️', x: 20, y: 540 },
      { id: 'Parse Dead-Letter Payload', dlq: true, label: 'DLQ Extractor', sub: 'Capture Context', icon: '📦', x: 204, y: 540 },
      { id: 'DLQ — Write to PostgreSQL', dlq: true, label: 'DLQ Database', sub: 'SQLite / Postgres', icon: '🗄️', x: 388, y: 540 },
      { id: 'DLQ — Append to Google Sheets', dlq: true, label: 'Audit Sheet', sub: 'CSV / G-Sheets', icon: '📗', x: 572, y: 540 },
      { id: 'DLQ — Notify Slack #soc-dlq-alerts', dlq: true, label: 'Ops DLQ Alert', sub: 'ntfy.sh / Slack', icon: '📢', x: 756, y: 540 }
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
      st.textContent = '🔍 Probing all external & local endpoints...';
      try {
        var r = await fetch('/api/platforms/probe', { method: 'POST' });
        if (!r.ok) throw new Error('HTTP ' + r.status);
        lastStateFingerprint = '';
        await refresh(true);
        st.textContent = '✓ Connectivity probe completed';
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
          var ph = item.configured ? ('Configured: ' + item.masked) : 'Optional enterprise key / URL...';
          return '<div class="env-field"><label>' + esc(item.key) + (item.configured ? ' <span class="tag tag-ok">SET</span>' : '') + '</label>' +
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
        if (st) st.textContent = 'Enter a key or topic above to override default keyless endpoints.';
        return;
      }
      if (st) st.textContent = 'Saving .env & re-probing...';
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
        if (st) st.textContent = '✓ Saved cleanly & probed sites';
      } catch (e) {
        if (st) st.textContent = '✖ Failed: ' + e.message;
      }
    }

    async function resetSession() {
      var st = document.getElementById('actionStatus');
      st.textContent = 'Resetting session...';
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
      var t0 = performance.now();
      st.textContent = 'Executing "' + scenario + '" against live endpoints (0.0s)...';
      var timer = setInterval(function() {
        var sec = ((performance.now() - t0) / 1000).toFixed(1);
        st.textContent = 'Executing "' + scenario + '" against live endpoints (' + sec + 's)...';
      }, 400);
      try {
        var r = await fetch('/api/demo/' + scenario, { method: 'POST' });
        if (!r.ok) throw new Error('HTTP ' + r.status);
        selectedExecId = null;
        lastStateFingerprint = '';
        await refresh(true);
        var ms = Math.round(performance.now() - t0);
        st.textContent = '✓ Scenario "' + scenario + '" finished live in ' + ms + 'ms';
      } catch (err) {
        st.textContent = '✖ Error: ' + err.message;
      } finally {
        clearInterval(timer);
        buttons.forEach(function(b) { b.disabled = false; });
      }
    }

    async function selectExecutionById(execId) {
      if (!execId) return;
      selectedExecId = execId;
      var sel = document.getElementById('execSelect');
      if (sel) sel.value = execId;
      await onSelectExecution();
    }

    function computeSessionProof(data) {
      var proof = { backupOk: null, dlqOk: null, attackExec: null, benignExec: null, filterExec: null };
      (data && data.executions || []).forEach(function(e) {
        var sm = getStepMap(e);
        if (!proof.backupOk && sm['AI Investigation Gemini 2.5 Fallback'] && sm['AI Investigation Gemini 2.5 Fallback'].status === 'ok') {
          proof.backupOk = e.executionId;
        }
        if (!proof.dlqOk && !e.ok && e.dlqResult && e.dlqResult.ok) {
          proof.dlqOk = e.executionId;
        }
        if (!proof.filterExec && sm['Alert Dedup Gate'] && sm['Alert Dedup Gate'].status === 'suppressed') {
          proof.filterExec = e.executionId;
        }
        var sumOut = e.outputs && e.outputs['C — SOC Alert Summarizer v6 (Enterprise)'] && e.outputs['C — SOC Alert Summarizer v6 (Enterprise)'][0];
        var verdict = sumOut && sumOut.AUDIT && sumOut.AUDIT.analysis && sumOut.AUDIT.analysis.verdict;
        if (!proof.benignExec && e.ok && verdict === 'BENIGN') {
          proof.benignExec = e.executionId;
        }
        if (!proof.attackExec && e.ok && verdict === 'TRUE_POSITIVE' && !(sm['AI Investigation Gemini 2.5 Fallback'] && sm['AI Investigation Gemini 2.5 Fallback'].status === 'ok')) {
          proof.attackExec = e.executionId;
        }
      });
      return proof;
    }

    function classifyStep(st, nodeDef, sessionProof) {
      if (!st) {
        if (nodeDef && nodeDef.backup && sessionProof && sessionProof.backupOk) {
          return { state: 'verified', badge: '✓ TESTED OK • STANDBY' };
        }
        if (nodeDef && nodeDef.dlq && sessionProof && sessionProof.dlqOk) {
          return { state: 'verified', badge: '✓ TESTED OK • STANDBY' };
        }
        return { state: 'standby', badge: (nodeDef && (nodeDef.dlq || nodeDef.backup)) ? 'ARMED' : 'READY' };
      }
      var s = st.status;
      var errTxt = String(st.error || '');
      if (s === 'failed' && errTxt.indexOf('INTEGRITY_FAILURE_TEST') !== -1) {
        return { state: 'warn', badge: 'DRILL -> SAFETY DLQ' };
      }
      if (s === 'error' && errTxt.indexOf('SIMULATED_OUTAGE') !== -1) {
        return { state: 'warn', badge: 'DRILL 503 -> BACKUP' };
      }
      if (s === 'failed' || s === 'error' || s === 'auth_error' || s === 'config_missing') {
        var b = s === 'config_missing' ? 'NO CONFIG' : s === 'auth_error' ? (st.httpStatus || 'AUTH ERR') : s === 'failed' ? 'CAUGHT' : ('ERR ' + (st.httpStatus || ''));
        return { state: 'fail', badge: String(b).trim() };
      }
      if (s === 'suppressed') {
        return { state: 'bypass', badge: 'FILTERED NOISE' };
      }
      if (s === 'skipped') {
        return { state: 'bypass', badge: 'N/A • BYPASSED' };
      }
      if (s === 'rate_limited') {
        return { state: 'warn', badge: '429 LIMIT' };
      }
      if (s === 'branch_true' && nodeDef && nodeDef.id === 'If (Main AI Failed)') {
        return { state: 'ok', badge: 'ROUTED -> BACKUP' };
      }
      if (nodeDef && nodeDef.backup && s === 'ok') {
        return { state: 'ok', badge: st.durationMs + 'ms • BACKUP OK' };
      }
      return { state: 'ok', badge: st.httpStatus ? (st.durationMs + 'ms • ' + st.httpStatus) : (st.durationMs + 'ms • OK') };
    }

    function renderSimpleOutcome(data) {
      var pane = document.getElementById('simpleOutcomePane');
      var target = data.executions.find(function(e) { return e.executionId === selectedExecId; }) || data.executions[0];
      if (!target) {
        pane.innerHTML = '<div class="story-card"><div style="font-weight:700;font-size:0.9rem;">Ready — Live Keyless Security Pipeline</div><p style="font-size:0.79rem;color:var(--muted);margin-top:0.25rem;">Click <b>LSASS Credential Theft</b> on the left to query Shodan, StopForumSpam, AlienVault OTX, CIRCL Hashlookup &amp; IPQuery live, score the attack, send a real <b>ntfy.sh</b> push notification, and open an ACID incident ticket.</p></div>';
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
            '<span class="tag tag-fail">🧰 BROKEN PAYLOAD CAUGHT -> DEAD-LETTER QUEUE</span><span style="font-size:0.74rem;color:var(--muted);">' + target.durationMs + 'ms</span>' +
          '</div>' +
          '<div style="font-size:0.88rem;font-weight:700;margin-bottom:0.3rem;">Caught Exception at ' + esc(target.failedNode) + '</div>' +
          '<p style="font-size:0.77rem;color:#fca5a5;line-height:1.45;">' + esc(target.error) + '</p>' +
          '<div class="story-steps">' +
            '<div class="story-step"><b>Local SQLite DLQ</b><br><span style="color:#34d399;">✓ Saved to ACID DB</span></div>' +
            '<div class="story-step"><b>DLQ Vault Sync</b><br><span style="color:' + (pgStep && pgStep.status === 'ok' ? '#34d399' : '#f87171') + ';">' + esc(pgStep ? (pgStep.status === 'ok' ? '✓ Persisted cleanly' : pgStep.error || pgStep.status) : 'Not Run') + '</span></div>' +
            '<div class="story-step"><b>Audit Sheet Ledger</b><br><span style="color:' + (gsStep && gsStep.status === 'ok' ? '#34d399' : '#f87171') + ';">' + esc(gsStep ? (gsStep.status === 'ok' ? '✓ Appended CSV/JSON' : gsStep.error || gsStep.status) : 'Not Run') + '</span></div>' +
            '<div class="story-step"><b>Ops Alert Push</b><br><span style="color:' + (dlqSlack && dlqSlack.status === 'ok' ? '#34d399' : '#f87171') + ';">' + esc(dlqSlack ? (dlqSlack.status === 'ok' ? '✓ Delivered live (200)' : dlqSlack.error || dlqSlack.status) : 'Not Run') + '</span></div>' +
          '</div>' +
        '</div>';
        return;
      }

      var isSup = Boolean(stepMap['Alert Dedup Gate'] && stepMap['Alert Dedup Gate'].status === 'suppressed');
      if (isSup) {
        pane.innerHTML = '<div class="story-card" style="border-color:rgba(245,158,11,0.45);">' +
          '<div style="display:flex;justify-content:space-between;align-items:center;margin-bottom:0.4rem;">' +
            '<span class="tag tag-warn">🛡️ DUPLICATE STORM FILTERED LOCALLY</span><span style="font-size:0.74rem;color:var(--muted);">' + target.durationMs + 'ms</span>' +
          '</div>' +
          '<div style="font-size:0.88rem;font-weight:700;margin-bottom:0.25rem;">Repeat alert suppressed inside 5-minute window</div>' +
          '<p style="font-size:0.77rem;color:#cbd5e1;">Avoided redundant API &amp; ticket spam. Event #10 flushes a single correlated burst incident.</p>' +
        '</div>';
        return;
      }

      var sumOut = target.outputs && target.outputs['C — SOC Alert Summarizer v6 (Enterprise)'] && target.outputs['C — SOC Alert Summarizer v6 (Enterprise)'][0];
      var audit = sumOut && sumOut.AUDIT;
      if (!audit) { pane.innerHTML = ''; return; }

      var aiLabel = audit.failover_used
        ? (audit.ai_provider + (gemStep && gemStep.httpStatus ? ' [HTTP ' + gemStep.httpStatus + ']' : ''))
        : (audit.ai_provider + (groqStep && groqStep.httpStatus ? ' [HTTP ' + groqStep.httpStatus + ']' : ''));
      var jiraKey = target.outputs['E — Create Jira Incident'] && target.outputs['E — Create Jira Incident'][0] && target.outputs['E — Create Jira Incident'][0].key;
      var linId = target.outputs['E — Create Linear Issue'] && target.outputs['E — Create Linear Issue'][0] && target.outputs['E — Create Linear Issue'][0].data && target.outputs['E — Create Linear Issue'][0].data.issueCreate && target.outputs['E — Create Linear Issue'][0].data.issueCreate.issue && target.outputs['E — Create Linear Issue'][0].data.issueCreate.issue.identifier;
      var escSkipped = stepMap['If (Escalate Ticket)'] && stepMap['If (Escalate Ticket)'].status === 'branch_false';

      var fmtOut = function(st, okText) {
        if (!st) return '<span style="color:#94a3b8;">' + (escSkipped ? 'Bypassed (Safe Activity)' : 'Not Run') + '</span>';
        if (st.status === 'ok') return '<span style="color:#34d399;">✓ ' + esc(okText) + '</span>';
        return '<span style="color:#f87171;">✖ ' + esc(st.status + (st.httpStatus ? ' (' + st.httpStatus + ')' : '')) + '</span>';
      };

      pane.innerHTML = '<div class="story-card">' +
        '<div style="display:flex;justify-content:space-between;align-items:center;flex-wrap:wrap;gap:0.5rem;margin-bottom:0.4rem;">' +
          '<span class="tag ' + (audit.analysis.verdict === 'BENIGN' ? 'tag-ok' : 'tag-fail') + '">' + esc(audit.analysis.verdict) + ' • Risk ' + esc(audit.analysis.risk_score) + '/100</span>' +
          '<span style="font-size:0.74rem;color:var(--muted);">Duration: <b>' + target.durationMs + 'ms</b></span>' +
        '</div>' +
        '<div style="font-size:0.9rem;font-weight:700;margin-bottom:0.28rem;">' + esc(audit.analysis.summary) + '</div>' +
        '<p style="font-size:0.77rem;color:#cbd5e1;line-height:1.45;">' + esc(audit.analysis.detail) + '</p>' +
        '<div class="story-steps">' +
          '<div class="story-step"><b>1. Live Threat Feeds</b><br><span style="color:' + (tiErr ? '#f87171' : '#34d399') + ';">' + tiOk + '/5 OK • ' + tiSkip + ' Skip • ' + tiErr + ' Err</span></div>' +
          '<div class="story-step"><b>2. Triage Engine</b><br><span style="color:#34d399;">✓ ' + esc(aiLabel) + '</span></div>' +
          '<div class="story-step"><b>3. Push Alert</b><br>' + fmtOut(slackStep, 'Sent Live (' + (slackStep && slackStep.httpStatus || 200) + ')') + '</div>' +
          '<div class="story-step"><b>4. Incident / Task</b><br>' + fmtOut(jiraStep, jiraKey || 'Created') + ' / ' + fmtOut(linStep, linId || 'Created') + '</div>' +
        '</div>' +
      '</div>';
    }

    // Orthogonal zero-overlap SVG wire helper (only routes through dedicated empty channels!)
    function buildCleanSvgWires(nodeStatusMap) {
      var stOf = function(id) { return (nodeStatusMap[id] && nodeStatusMap[id].state) || 'standby'; };
      var inactive = { standby: 1, verified: 1, bypass: 1 };
      var wire = function(pathD, fromId, toId, forceType) {
        var sa = stOf(fromId), sb = stOf(toId);
        var cls = 'wf-wire';
        if (!inactive[sa] && !inactive[sb]) {
          cls += (sb === 'fail' || sa === 'fail') ? ' wire-fail' : (forceType === 'warn' || sb === 'warn') ? ' wire-warn' : ' wire-ok';
        } else if (sa === 'verified' || sb === 'verified') {
          cls += ' wire-verified';
        } else if (sa === 'bypass' || sb === 'bypass') {
          cls += ' wire-bypass';
        } else {
          cls += ' wire-standby';
        }
        return '<path class="' + cls + '" d="' + pathD + '" />';
      };

      var lines = [];
      // Band 1 horizontal: x=20..918 at y=38
      lines.push(wire('M 182 38 L 204 38', 'Webhook Critical', 'C — ACK Security Ingress'));
      lines.push(wire('M 366 38 L 388 38', 'C — ACK Security Ingress', 'Enrich Alert'));
      lines.push(wire('M 550 38 L 572 38', 'Enrich Alert', 'Alert Dedup Gate'));
      lines.push(wire('M 734 38 L 756 38', 'Alert Dedup Gate', 'C — Extract IOCs'));

      // Extract IOCs (837, 64) -> Bus Gutter y=82 -> Drop into 5 TI feeds (y=102)
      var tiIds = ['C — TI AbuseIPDB', 'C — TI VT IP', 'C — TI OTX', 'C — TI VT Hash', 'C — TI Hybrid Analysis'];
      var tiXs = [101, 285, 469, 653, 837];
      for (var i = 0; i < 5; i++) {
        lines.push(wire('M 837 64 L 837 82 L ' + tiXs[i] + ' 82 L ' + tiXs[i] + ' 102', 'C — Extract IOCs', tiIds[i]));
        // TI bottom (y=154) -> Bus Gutter y=176 -> Correlate TI top (101, 198)
        lines.push(wire('M ' + tiXs[i] + ' 154 L ' + tiXs[i] + ' 176 L 101 176 L 101 198', tiIds[i], 'C — Aggregate TI'));
      }

      // Band 3 horizontal: y=224
      lines.push(wire('M 182 224 L 204 224', 'C — Aggregate TI', 'Split In Batches (AI Throttle)'));
      lines.push(wire('M 366 224 L 388 224', 'Split In Batches (AI Throttle)', 'C — AI Investigation Groq'));
      lines.push(wire('M 550 224 L 572 224', 'C — AI Investigation Groq', 'If (Main AI Failed)'));
      lines.push(wire('M 734 224 L 756 224', 'If (Main AI Failed)', 'C — Parse AI + Build AUDIT'));

      // Failover branch: AI Gate bottom (653, 250) -> Backup AI top (653, 274)
      lines.push(wire('M 653 250 L 653 274', 'If (Main AI Failed)', 'AI Investigation Gemini 2.5 Fallback'));

      // Both Parse Primary (837, 250) and Backup AI (653, 326) -> Gutter y=338 -> Summarizer top (101, 356)
      lines.push(wire('M 837 250 L 837 338 L 101 338 L 101 356', 'C — Parse AI + Build AUDIT', 'C — SOC Alert Summarizer v6 (Enterprise)'));
      lines.push(wire('M 653 326 L 653 338 L 101 338 L 101 356', 'AI Investigation Gemini 2.5 Fallback', 'C — SOC Alert Summarizer v6 (Enterprise)'));

      // Band 4 horizontal + CSV directly below Summarizer
      lines.push(wire('M 182 382 L 204 382', 'C — SOC Alert Summarizer v6 (Enterprise)', 'E — Dispatch Slack SecOps'));
      lines.push(wire('M 101 408 L 101 416', 'C — SOC Alert Summarizer v6 (Enterprise)', 'Convert to Audit CSV'));
      lines.push(wire('M 182 382 L 194 382 L 194 342 L 469 342 L 469 356', 'C — SOC Alert Summarizer v6 (Enterprise)', 'If (Escalate Ticket)'));
      lines.push(wire('M 550 382 L 572 382', 'If (Escalate Ticket)', 'E — Create Jira Incident'));
      lines.push(wire('M 469 408 L 469 420 L 837 420 L 837 408', 'If (Escalate Ticket)', 'E — Create Linear Issue'));

      // Outer left rail x=8 from Enrich Alert -> Error Trigger (y=566) -> Clean top-bus y=514 into DLQ sinks!
      lines.push(wire('M 469 64 L 469 74 L 8 74 L 8 566 L 20 566', 'Enrich Alert', 'Error Trigger', 'fail'));
      lines.push(wire('M 182 566 L 204 566', 'Error Trigger', 'Parse Dead-Letter Payload', 'fail'));
      lines.push(wire('M 285 540 L 285 514 L 469 514 L 469 540', 'Parse Dead-Letter Payload', 'DLQ — Write to PostgreSQL'));
      lines.push(wire('M 285 540 L 285 514 L 653 514 L 653 540', 'Parse Dead-Letter Payload', 'DLQ — Append to Google Sheets'));
      lines.push(wire('M 285 540 L 285 514 L 837 514 L 837 540', 'Parse Dead-Letter Payload', 'DLQ — Notify Slack #soc-dlq-alerts'));

      return lines.join('');
    }

    function renderCanvas(data) {
      var target = data.executions.find(function(e) { return e.executionId === selectedExecId; }) || data.executions[0];
      var sessionProof = computeSessionProof(data);
      var stepMap = getStepMap(target);
      var nodeStatusMap = {};
      GRAPH_NODES.forEach(function(n) {
        var st = stepMap[n.id] || (n.altNode && stepMap[n.altNode]);
        nodeStatusMap[n.id] = classifyStep(st, n, sessionProof);
      });

      var svgLines = buildCleanSvgWires(nodeStatusMap);
      var nodeBoxes = GRAPH_NODES.map(function(n) {
        var info = nodeStatusMap[n.id];
        var st = stepMap[n.id] || (n.altNode && stepMap[n.altNode]);
        var dynHost = (st && st.platform) ? st.platform.split(' (')[0] : n.sub;
        var selClass = selectedNodeName === n.id ? ' selected' : '';
        var cls = 'wf-node st-' + info.state + selClass;
        return '<div class="' + cls + '" data-node-id="' + esc(n.id) + '" style="left:' + n.x + 'px;top:' + n.y + 'px;" onclick="inspectNode(this.dataset.nodeId)">' +
          '<div class="wf-title">' + n.icon + ' ' + esc(n.label) + '</div>' +
          '<div class="wf-host">' + esc(dynHost) + '</div>' +
          '<div class="wf-badge">' + esc(info.badge) + '</div>' +
        '</div>';
      }).join('');

      var selNodeDef = GRAPH_NODES.find(function(x) { return x.id === selectedNodeName; }) || {};
      var inspectedStep = stepMap[selectedNodeName] || (selNodeDef.altNode && stepMap[selNodeDef.altNode]);
      var allOuts = Object.assign({}, (target && target.outputs) || {}, (target && target.dlqResult && target.dlqResult.outputs) || {});
      var inspectedData = allOuts[selectedNodeName] || (selNodeDef.altNode && allOuts[selNodeDef.altNode]) || null;

      var platDef = (data.platforms || []).find(function(p) { return p.nodes.indexOf(selectedNodeName) !== -1; });
      var connUrl = (inspectedStep && inspectedStep.targetUrl) || (platDef && platDef.endpoint) || 'Internal SOAR Pipeline Node';
      var connName = (inspectedStep && inspectedStep.platform) || (platDef && platDef.name) || selectedNodeName;
      var errLine = (inspectedStep && inspectedStep.error) ? ('<div style="margin-top:0.4rem;padding:0.4rem 0.6rem;background:rgba(239,68,68,0.16);border:1px solid rgba(239,68,68,0.45);border-radius:0.4rem;color:#fca5a5;font-size:0.74rem;font-family:JetBrains Mono,monospace;">✖ ' + esc(inspectedStep.error) + '</div>') : '';

      var curExecId = target ? target.executionId : null;
      var capBtns = [];
      var addCapBtn = function(id, label) {
        if (!id) return;
        capBtns.push('<button class="cap-pill' + (curExecId === id ? ' active' : '') + '" data-exec-id="' + esc(id) + '" onclick="selectExecutionById(this.dataset.execId)">' + label + '</button>');
      };
      addCapBtn(sessionProof.attackExec, '✓ Main Pipeline');
      addCapBtn(sessionProof.benignExec, '✓ Safe Filter');
      addCapBtn(sessionProof.filterExec, '✓ Noise Dedup');
      addCapBtn(sessionProof.backupOk, '✓ Backup L2 Active');
      addCapBtn(sessionProof.dlqOk, '✓ Safety Backup Active');

      var standbyNote = 'Click any scenario on the left to watch live HTTP responses, then click any node to inspect its payload.';
      if (!inspectedStep && selNodeDef && selNodeDef.backup && sessionProof.backupOk) {
        standbyNote = 'Backup L2 / Gemini is standing by in this run — verified GREEN (200 OK) in session run ' + sessionProof.backupOk + '. Click "✓ Backup L2 Active" above to view that run live.';
      } else if (!inspectedStep && selNodeDef && selNodeDef.dlq && sessionProof.dlqOk) {
        standbyNote = 'Safety Backup Sub-Workflow is armed & standing by in this run (0 errors triggered here) — verified GREEN in session run ' + sessionProof.dlqOk + '. Click "✓ Safety Backup Active" above to view that run live.';
      }

      var inspectorHtml = '<div class="node-inspector">' +
        '<div style="display:flex;justify-content:space-between;align-items:center;margin-bottom:0.38rem;flex-wrap:wrap;gap:0.4rem;">' +
          '<div style="font-size:0.8rem;font-weight:700;">🔎 Node Inspector: <span style="color:#60a5fa;">' + esc(selectedNodeName) + '</span></div>' +
          '<div style="font-size:0.71rem;color:var(--muted);">Status: <b>' + esc(inspectedStep ? inspectedStep.status + (inspectedStep.httpStatus ? ' [' + inspectedStep.httpStatus + ']' : '') + ' (' + inspectedStep.durationMs + 'ms)' : ((nodeStatusMap[selectedNodeName] && nodeStatusMap[selectedNodeName].state === 'verified') ? 'Verified Healthy (Standby)' : 'Ready / Armed')) + '</b></div>' +
        '</div>' +
        '<div style="font-size:0.72rem;color:#cbd5e1;margin-bottom:0.4rem;overflow-wrap:anywhere;">' +
          '<b>Active Service:</b> ' + esc(connName) + ' • <b>Target:</b> <code>' + esc(connUrl) + '</code>' +
        '</div>' +
        errLine +
        '<pre style="margin-top:0.45rem;">' + esc(inspectedData ? JSON.stringify(inspectedData, null, 2) : (inspectedStep ? JSON.stringify(inspectedStep, null, 2) : standbyNote)) + '</pre>' +
      '</div>';

      var toolbarHtml = '<div class="canvas-toolbar">' +
        '<div style="font-size:0.73rem;color:var(--muted);"><b>Bright Green</b> = Active OK • <b>Soft Green</b> = Tested Ready • <b>Slate</b> = Bypassed/Filtered • <b>Amber</b> = Drill/Limit • <b>Red</b> = Error</div>' +
        (capBtns.length ? ('<div class="cap-pills">' + capBtns.join('') + '</div>') : '') +
      '</div>';

      document.getElementById('tab-canvas').innerHTML = toolbarHtml +
        '<div class="canvas-scroll"><div class="wf-scale-wrap" id="wfScaleWrap"><div class="wf-canvas" id="wfCanvas">' +
          '<div class="dlq-zone"><span class="dlq-zone-label">Safety Backup Sub-Workflow (Error Trigger -> SQLite / Postgres + Audit CSV / Sheets + Live Push)</span></div>' +
          '<svg class="wf-svg" viewBox="0 0 940 618">' + svgLines + '</svg>' +
          nodeBoxes +
        '</div></div></div>' + inspectorHtml;
      fitCanvas();
    }

    function fitCanvas() {
      var wrap = document.getElementById('wfScaleWrap');
      var canvas = document.getElementById('wfCanvas');
      if (!wrap || !canvas) return;
      var avail = wrap.clientWidth || 780;
      var scale = Math.min(1, avail / 940);
      canvas.style.transform = 'scale(' + scale.toFixed(4) + ')';
      wrap.style.height = Math.ceil(618 * scale) + 'px';
    }
    window.addEventListener('resize', fitCanvas);

    function renderPlatforms(data) {
      var plats = data.platforms || [];
      if (!autoProbeRequested && plats.some(function(p) { return p.probeStatus === 'untested'; })) {
        autoProbeRequested = true;
        fetch('/api/platforms/probe', { method: 'POST' }).then(function() { lastStateFingerprint = ''; return refresh(true); }).catch(function() {});
      }
      var okCnt = plats.filter(function(p) { return p.probeStatus === 'ok'; }).length;
      var testing = plats.some(function(p) { return p.probeStatus === 'untested'; });
      var pill = document.getElementById('platPill');
      pill.textContent = testing ? ('🔌 Connections: Probing ' + plats.length + ' Sites...') : ('🔌 Connections: ' + okCnt + '/' + plats.length + ' Live');
      pill.className = (okCnt === plats.length || testing) ? 'pill' : 'pill pill-warn';

      if (data.ntfyUrl) {
        document.getElementById('ntfyBox').innerHTML = 'Topic URL: <a href="' + esc(data.ntfyUrl) + '" target="_blank" rel="noopener noreferrer" style="color:#38bdf8;text-decoration:underline;">' + esc(data.ntfyUrl) + '</a>';
      }

      var cards = plats.map(function(p) {
        var tagCls = p.probeStatus === 'ok' ? 'tag-ok' : (p.probeStatus === 'rate_limited' ? 'tag-warn' : 'tag-fail');
        var statusTxt = p.probeStatus === 'ok' ? ('LIVE ' + (p.httpStatus || 'OK') + (p.durationMs ? ' (' + p.durationMs + 'ms)' : '')) :
          (p.probeStatus === 'config_missing' ? 'MISSING CONFIG' : (p.probeStatus.toUpperCase() + (p.httpStatus ? ' (' + p.httpStatus + ')' : '')));
        return '<div class="plat-card">' +
          '<div style="display:flex;justify-content:space-between;align-items:center;gap:0.4rem;"><b>' + esc(p.name) + '</b><span class="tag ' + tagCls + '">' + esc(statusTxt) + '</span></div>' +
          '<div class="plat-url">' + esc(p.endpoint) + '</div>' +
          '<div style="font-size:0.69rem;color:var(--muted);">Mode: <b>' + esc(p.modeLabel || 'Live') + '</b> • Node: ' + esc(p.nodes.join(', ')) + '</div>' +
          (p.probeError ? '<div style="margin-top:0.3rem;color:#fca5a5;font-size:0.69rem;font-family:JetBrains Mono,monospace;">✖ ' + esc(p.probeError) + '</div>' : '') +
        '</div>';
      }).join('');

      document.getElementById('platMatrixPane').innerHTML =
        '<div style="display:flex;justify-content:space-between;align-items:center;margin-bottom:0.7rem;flex-wrap:wrap;gap:0.5rem;">' +
          '<div style="font-size:0.78rem;color:#cbd5e1;">Active Stack: <b>' + esc(data.mode) + '</b> — All endpoints probed live without mocks.</div>' +
          '<button class="hdr-btn" onclick="probePlatformsNow()">🔄 Re-Probe Now</button>' +
        '</div>' +
        '<div class="plat-grid">' + cards + '</div>';
      if (currentTab === 'platforms' && !envFieldsLoaded) loadEnvForm();
    }

    function renderTrace(data) {
      var target = data.executions.find(function(e) { return e.executionId === selectedExecId; }) || data.executions[0];
      if (!target) {
        document.getElementById('tab-trace').innerHTML = '<p style="color:var(--muted);font-size:0.84rem;">No runs yet.</p>';
        return;
      }
      var allSteps = (target.steps || []).concat((target.dlqResult && target.dlqResult.steps) || []);
      var rows = allSteps.map(function(s) {
        var cls = (s.status === 'failed' || s.status === 'error' || s.status === 'auth_error' || s.status === 'config_missing')
          ? 'tag-fail'
          : (s.status === 'suppressed' || s.status === 'rate_limited' || s.status === 'skipped' || s.status === 'branch_true') ? 'tag-warn' : 'tag-ok';
        return '<div class="trace-step">' +
          '<span style="color:#f8fafc;font-weight:600;">' + esc(s.node) + '</span>' +
          '<span style="color:#60a5fa;">' + esc(s.targetUrl || s.platform || 'Internal') + '</span>' +
          '<span style="color:#cbd5e1;">' + esc(s.error || s.summary || s.type) + '</span>' +
          '<span>' + s.durationMs + 'ms</span>' +
          '<span class="tag ' + cls + '">' + esc(s.status + (s.httpStatus ? ' ' + s.httpStatus : '')) + '</span>' +
        '</div>';
      }).join('');
      document.getElementById('tab-trace').innerHTML = rows;
    }

    function renderSlack(data) {
      var headerLink = data.ntfyUrl
        ? ('<div class="verdict-box" style="font-size:0.78rem;">📡 <b>Live Public Push Stream:</b> <a href="' + esc(data.ntfyUrl) + '" target="_blank" rel="noopener noreferrer" style="color:#38bdf8;">' + esc(data.ntfyUrl) + '</a> (open this link to see pushed alerts live externally)</div>')
        : '';
      if (!data.slackMessages.length) {
        document.getElementById('tab-slack').innerHTML = headerLink + '<p style="color:var(--muted);font-size:0.83rem;">No alert pushes dispatched yet. Run any scenario on the left.</p>';
        return;
      }
      var cards = data.slackMessages.slice(0, 8).map(function(m) {
        var p = m.payload || {};
        var ok = m.ok !== false;
        return '<div class="slack-preview" style="border-left-color:' + (ok ? '#10b981' : '#ef4444') + ';">' +
          '<div style="display:flex;justify-content:space-between;align-items:center;margin-bottom:0.28rem;gap:0.4rem;flex-wrap:wrap;">' +
            '<b>' + esc(m.platform || p.username || 'Akash SOC Sentinel') + '</b>' +
            '<span class="tag ' + (ok ? 'tag-ok' : 'tag-fail') + '">' + esc(ok ? ('DELIVERED HTTP ' + (m.httpStatus || 200)) : (m.error || m.status || 'FAILED')) + '</span>' +
          '</div>' +
          (m.targetUrl ? '<div class="plat-url">' + esc(m.targetUrl) + '</div>' : '') +
          '<div style="color:#e2e8f0;font-weight:600;">' + esc(p.text) + '</div>' +
        '</div>';
      }).join('');
      document.getElementById('tab-slack').innerHTML = headerLink + cards;
    }

    function renderTickets(data) {
      var jiraCards = data.jiraIssues.slice(0, 6).map(function(j) {
        return '<div class="ticket-card" style="margin-bottom:0.6rem;">' +
          '<div style="display:flex;justify-content:space-between;align-items:center;margin-bottom:0.28rem;"><span class="tag ' + (j.ok !== false ? 'tag-ok' : 'tag-fail') + '">INCIDENT ' + esc(j.key) + '</span><span style="font-size:0.7rem;color:var(--muted);">' + esc(j.platform || j.status) + '</span></div>' +
          '<div style="font-size:0.8rem;font-weight:700;">' + esc(j.payload && j.payload.fields && j.payload.fields.summary) + '</div>' +
          (j.error ? '<div style="color:#fca5a5;font-size:0.7rem;margin-top:0.25rem;">✖ ' + esc(j.error) + '</div>' : '') +
        '</div>';
      }).join('') || '<p style="color:var(--muted);font-size:0.8rem;">No incidents created yet.</p>';

      var linearCards = data.linearIssues.slice(0, 6).map(function(l) {
        return '<div class="ticket-card" style="margin-bottom:0.6rem;">' +
          '<div style="display:flex;justify-content:space-between;align-items:center;margin-bottom:0.28rem;"><span class="tag ' + (l.ok !== false ? 'tag-ok' : 'tag-fail') + '">TASK ' + esc(l.identifier) + '</span><span style="font-size:0.7rem;color:var(--muted);">' + esc(l.platform || l.status) + '</span></div>' +
          '<div style="font-size:0.8rem;font-weight:700;">' + esc(l.title) + '</div>' +
          (l.error ? '<div style="color:#fca5a5;font-size:0.7rem;margin-top:0.25rem;">✖ ' + esc(l.error) + '</div>' : '') +
        '</div>';
      }).join('') || '<p style="color:var(--muted);font-size:0.8rem;">No tasks created yet.</p>';

      document.getElementById('tab-tickets').innerHTML =
        '<div class="ticket-grid"><div><h3 style="font-size:0.8rem;margin-bottom:0.45rem;">Incident Desk (SQLite / Jira)</h3>' + jiraCards + '</div>' +
        '<div><h3 style="font-size:0.8rem;margin-bottom:0.45rem;">Engineering Queue (SQLite / Linear)</h3>' + linearCards + '</div></div>';
    }

    function renderDlq(data) {
      if (!data.dlqRecords.length) {
        document.getElementById('tab-dlq').innerHTML = '<p style="color:var(--muted);font-size:0.83rem;">Dead-Letter Queue is clean (0 failures captured yet).</p>';
        return;
      }
      var rows = data.dlqRecords.map(function(r) {
        return '<tr><td>' + esc(r.id) + '</td><td>' + esc(r.failed_node) + '</td><td style="color:#f87171;">' + esc(r.error_message) + '</td><td><span class="tag tag-warn">' + esc(r.retry_status) + '</span></td><td>' + esc(r.failed_at) + '</td></tr>';
      }).join('');
      document.getElementById('tab-dlq').innerHTML =
        '<div class="table-scroll"><table><thead><tr><th style="width:18%;">DLQ ID</th><th style="width:18%;">Failed Node</th><th style="width:34%;">Error Message</th><th style="width:14%;">Status</th><th style="width:16%;">Time</th></tr></thead><tbody>' + rows + '</tbody></table></div>' +
        '<details style="margin-top:0.75rem;"><summary style="cursor:pointer;font-size:0.77rem;color:#60a5fa;">Inspect Saved Raw Evidence</summary><pre style="margin-top:0.4rem;">' + esc(JSON.stringify(data.dlqRecords[0], null, 2)) + '</pre></details>';
    }

    function renderCsv(data) {
      if (!data.csvContent) {
        document.getElementById('tab-csv').innerHTML = '<p style="color:var(--muted);font-size:0.83rem;">No audit rows recorded yet.</p>';
        return;
      }
      var lines = data.csvContent.trim().split('\\n');
      var preview = lines.slice(0, 12).map(function(line, idx) {
        var cols = line.split(',').slice(0, 8);
        if (idx === 0) return '<thead><tr>' + cols.map(function(c) { return '<th>' + esc(c) + '</th>'; }).join('') + '</tr></thead>';
        return '<tr>' + cols.map(function(c) { return '<td>' + esc(c) + '</td>'; }).join('') + '</tr>';
      }).join('');
      document.getElementById('tab-csv').innerHTML =
        '<div class="table-scroll" style="margin-bottom:0.75rem;"><table>' + preview + '</table></div>' +
        '<details><summary style="cursor:pointer;font-size:0.77rem;color:#60a5fa;">View Raw CSV (' + (lines.length - 1) + ' rows)</summary><pre style="margin-top:0.4rem;">' + esc(data.csvContent) + '</pre></details>';
    }

    function renderTelemetry(data) {
      var ti = data.tiCalls || {};
      var ai = data.aiCalls || {};
      document.getElementById('tab-telemetry').innerHTML =
        '<div class="grid-metrics" style="margin-bottom:0.9rem;">' +
          '<div class="metric"><div class="val">' + esc(ti.AbuseIPDB || 0) + '</div><div class="lbl">Shodan / AbuseIPDB</div></div>' +
          '<div class="metric"><div class="val">' + esc((ti.VT_IP || 0) + (ti.VT_Hash || 0)) + '</div><div class="lbl">StopForumSpam / CIRCL / VT</div></div>' +
          '<div class="metric"><div class="val">' + esc(ti.OTX || 0) + '</div><div class="lbl">AlienVault OTX</div></div>' +
          '<div class="metric"><div class="val">' + esc(ti.HybridAnalysis || 0) + '</div><div class="lbl">IPQuery / Hybrid</div></div>' +
        '</div>' +
        '<div class="verdict-box"><b>Triage Engine Executions:</b> Primary: <b>' + esc(ai.groq || 0) + '</b> • Failover: <b>' + esc(ai.gemini || 0) + '</b></div>';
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

        var fp = JSON.stringify([
          data.executions.length,
          data.executions[0] && data.executions[0].executionId,
          data.slackMessages.length,
          data.jiraIssues.length,
          data.linearIssues.length,
          data.dlqRecords.length,
          (data.platforms || []).map(function(p) { return [p.id, p.probeStatus, p.httpStatus]; })
        ]);
        if (!force && fp === lastStateFingerprint) return;
        lastStateFingerprint = fp;

        var slackOkCnt = data.slackMessages.filter(function(m) { return m.ok !== false; }).length;
        var jiraOkCnt = data.jiraIssues.filter(function(j) { return j.ok !== false; }).length;
        var linOkCnt = data.linearIssues.filter(function(l) { return l.ok !== false; }).length;

        document.getElementById('mExecs').textContent = data.executions.length;
        document.getElementById('mSlack').textContent = slackOkCnt;
        document.getElementById('mTickets').textContent = jiraOkCnt + ' / ' + linOkCnt;
        document.getElementById('mDlq').textContent = data.dlqRecords.length;

        var sel = document.getElementById('execSelect');
        sel.innerHTML = data.executions.map(function(e) {
          var label = e.executionId + ' — ' + (e.ok ? (e.steps.some(function(s) { return s.status === 'suppressed'; }) ? 'DEDUP FILTERED' : 'LIVE OK (' + e.durationMs + 'ms)') : 'DLQ CAPTURED (' + e.failedNode + ')');
          return '<option value="' + esc(e.executionId) + '">' + esc(label) + '</option>';
        }).join('') || '<option value="">No executions yet — pick a scenario on the left</option>';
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
  process.on('unhandledRejection', (reason) => {
    console.error('[SOAR][WARN] Unhandled async rejection intercepted cleanly:', reason?.message || reason);
  });
  const args = new Set(process.argv.slice(2));
  const server = new EnterpriseSOARServer();
  server.start().then(() => {
    const dashUrl = `http://127.0.0.1:${server.port}/`;
    const env = server._buildEnv();
    const ntfyTopic = getDefaultNtfyTopic(env);
    console.log('\n═══════════════════════════════════════════════════════════════════════');
    console.log(` 🛡️  AKASH SOC SENTINEL — KEYLESS LIVE SOAR SERVER ON PORT ${server.port}`);
    console.log(` 🌐 Interactive Console  : ${dashUrl}`);
    console.log(` 🎯 Live Webhook URL     : POST ${dashUrl}webhook/soc-ingest`);
    console.log(` 📡 Live Public Push     : https://ntfy.sh/${ntfyTopic}`);
    console.log(' 💼 Made by Akash Jadon (https://akashworks.online)');
    console.log('═══════════════════════════════════════════════════════════════════════\n');

    if (!server.useMockServices && process.env.DISABLE_STARTUP_PROBE !== 'true') {
      probeAllPlatforms(env).then((probes) => {
        server.platformProbes = probes;
      }).catch(() => {});
    }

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
