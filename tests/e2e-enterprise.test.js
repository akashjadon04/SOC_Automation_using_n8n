/**
 * ═══════════════════════════════════════════════════════════════════════════════
 * TEST SUITE 3: END-TO-END ENTERPRISE SOAR, FAILOVER, DEDUP, DLQ & CURL TESTS
 * Architected & Engineered by Akash Jadon (https://akashworks.online)
 * ═══════════════════════════════════════════════════════════════════════════════
 */

const test = require('node:test');
const assert = require('node:assert/strict');
const fs = require('node:fs');
const os = require('node:os');
const path = require('node:path');
const http = require('node:http');
const { execFile } = require('node:child_process');
const { promisify } = require('node:util');
const execFileAsync = promisify(execFile);

const { EnterpriseSOARServer } = require('../server');
const { N8nWorkflowExecutor } = require('../src/n8n-vm-runner');

const ROOT = path.resolve(__dirname, '..');

async function waitForExecutionCount(server, expectedCount, timeoutMs = 4000) {
  const deadline = Date.now() + timeoutMs;
  while (Date.now() < deadline) {
    if (server.executions.length >= expectedCount) return;
    await new Promise(r => setTimeout(r, 20));
  }
  throw new Error(`Timed out waiting for ${expectedCount} executions (got ${server.executions.length})`);
}

test('End-to-End Enterprise Flow: Immediate ACK, 5x TI, Groq L2, Slack, Jira, Linear, Audit CSV, Benign Suppression, Dedup Burst, LLM Failover, 429 Degradation, DLQ Error Trigger & Real curl', async () => {
  const tmpLogs = fs.mkdtempSync(path.join(os.tmpdir(), 'soc-e2e-'));
  const server = new EnterpriseSOARServer({ port: 0, logsDir: tmpLogs, useMockServices: true });
  await server.start();

  const webhookUrl = `http://127.0.0.1:${server.port}/webhook/soc-ingest`;
  const lsassAlert = JSON.parse(fs.readFileSync(path.join(ROOT, 'mock-alert.json'), 'utf8'));
  const dosAlert = JSON.parse(fs.readFileSync(path.join(ROOT, 'mock-alerts', 'dos-goldeneye.json'), 'utf8'));
  const benignAlert = JSON.parse(fs.readFileSync(path.join(ROOT, 'mock-alerts', 'benign-maintenance.json'), 'utf8'));
  const corruptAlert = JSON.parse(fs.readFileSync(path.join(ROOT, 'mock-alerts', 'corrupt-dlq.json'), 'utf8'));

  try {
    // ── 1. CRITICAL ALERT E2E FLOW ──────────────────────────────────────────
    const tAck0 = Date.now();
    const res1 = await fetch(webhookUrl, {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify(lsassAlert)
    });
    const ackLatency = Date.now() - tAck0;
    assert.equal(res1.status, 200, 'Immediate ACK must return HTTP 200');
    const ackJson = await res1.json();
    assert.equal(ackJson.status, 'received');
    assert.ok(ackJson.execution_id);
    assert.ok(ackLatency < 250, `Immediate ACK latency (${ackLatency}ms) should be sub-250ms`);

    await waitForExecutionCount(server, 1);
    const exec1 = server.executions[0];
    assert.equal(exec1.ok, true, `Execution 1 failed: ${exec1.error}`);
    assert.equal(server.mocks.telemetry.groqCalls, 1, 'Groq should run exactly once');
    assert.equal(server.mocks.telemetry.geminiCalls, 0, 'Gemini fallback should not run when Groq succeeds');

    const sum1 = exec1.outputs['C — SOC Alert Summarizer v6 (Enterprise)'][0];
    assert.equal(sum1.AUDIT.analysis.verdict, 'TRUE_POSITIVE');
    assert.equal(sum1.AUDIT.analysis.severity, 'CRITICAL');
    assert.ok(sum1.AUDIT.analysis.risk_score >= 85);
    assert.equal(sum1._e.threat_intel.summary.engines_ok, 5, 'All 5 TI engines should report OK');
    assert.ok(sum1.AUDIT.analysis.mitre_mapped.sub_techniques.includes('T1003.001'));

    assert.equal(server.mocks.telemetry.slackMessages.length, 1, 'Slack Block Kit alert dispatched');
    assert.equal(server.mocks.telemetry.jiraIssues.length, 1, 'Jira Incident created');
    assert.equal(server.mocks.telemetry.jiraIssues[0].key, 'SEC-1001');
    assert.equal(server.mocks.telemetry.linearIssues.length, 1, 'Linear Issue created');
    assert.equal(server.mocks.telemetry.linearIssues[0].identifier, 'SOC-101');

    const csvText = server.store.readCsv();
    assert.ok(csvText.includes('id,alert_id,session_ts'), 'Audit CSV header written');
    assert.ok(csvText.includes('TRUE_POSITIVE'), 'Audit CSV execution row written');

    const dbAudits = server.store.listAuditExecutions(10);
    assert.equal(dbAudits.length, 1, 'SQLite audit execution persisted');

    // ── 2. BENIGN MAINTENANCE TICKET SUPPRESSION ────────────────────────────
    await fetch(webhookUrl, {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify(benignAlert)
    });
    await waitForExecutionCount(server, 2);
    const exec2 = server.executions[0];
    assert.equal(exec2.ok, true);
    const sum2 = exec2.outputs['C — SOC Alert Summarizer v6 (Enterprise)'][0];
    assert.equal(sum2.AUDIT.analysis.verdict, 'BENIGN');
    assert.equal(sum2.shouldCreateTicket, false, 'Benign alert should not create Jira/Linear ticket');
    assert.equal(server.mocks.telemetry.slackMessages.length, 2, 'Slack visibility card sent');
    assert.equal(server.mocks.telemetry.jiraIssues.length, 1, 'Jira issue count must stay 1');
    assert.equal(server.mocks.telemetry.linearIssues.length, 1, 'Linear issue count must stay 1');

    // ── 3. DEDUP GATE SUPPRESSION & BURST FLUSH (10 ALERTS -> ONLY #1 AND #10 PROCESS) ──
    const groqBeforeDedup = server.mocks.telemetry.groqCalls;
    const slackBeforeDedup = server.mocks.telemetry.slackMessages.length;

    // Alert #1 of DoS (first occurrence -> processed)
    await fetch(webhookUrl, { method: 'POST', headers: { 'Content-Type': 'application/json' }, body: JSON.stringify(dosAlert) });
    await waitForExecutionCount(server, 3);
    assert.equal(server.mocks.telemetry.groqCalls, groqBeforeDedup + 1, 'First DoS occurrence calls AI');

    // Alerts #2..#9 (duplicates within window -> dropped silently!)
    for (let k = 2; k <= 9; k++) {
      await fetch(webhookUrl, { method: 'POST', headers: { 'Content-Type': 'application/json' }, body: JSON.stringify(dosAlert) });
    }
    await waitForExecutionCount(server, 11);
    assert.equal(server.mocks.telemetry.groqCalls, groqBeforeDedup + 1, 'Duplicates 2..9 must NOT call AI or TI');
    assert.equal(server.mocks.telemetry.slackMessages.length, slackBeforeDedup + 1, 'Duplicates 2..9 must NOT spam Slack');

    // Alert #10 (hits threshold 10 -> triggers synthetic BURST FLUSH!)
    await fetch(webhookUrl, { method: 'POST', headers: { 'Content-Type': 'application/json' }, body: JSON.stringify(dosAlert) });
    await waitForExecutionCount(server, 12);
    const burstExec = server.executions[0];
    const burstSum = burstExec.outputs['C — SOC Alert Summarizer v6 (Enterprise)'][0];
    assert.equal(burstSum._e._dedup.is_burst_flush, true, 'Alert #10 must flush synthetic burst alert');
    assert.equal(burstSum._e._dedup.attempt_count, 10);
    assert.equal(server.mocks.telemetry.groqCalls, groqBeforeDedup + 2, 'Burst flush triggers AI triage once');

    // ── 4. LLM FAILOVER BRANCH (GROQ 503 -> GEMINI 2.5 FLASH LITE ONCE) ─────
    await fetch(`http://127.0.0.1:${server.port}/api/faults`, {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({ failGroq: true })
    });
    const failoverAlert = { ...dosAlert, id: 'failover-unique-1', rule: { ...dosAlert.rule, id: '86699' } };
    const gemBefore = server.mocks.telemetry.geminiCalls;
    await fetch(webhookUrl, { method: 'POST', headers: { 'Content-Type': 'application/json' }, body: JSON.stringify(failoverAlert) });
    await waitForExecutionCount(server, 13);

    const execFail = server.executions[0];
    assert.equal(execFail.ok, true, 'Pipeline must survive Groq outage via Gemini fallback');
    assert.equal(server.mocks.telemetry.geminiCalls, gemBefore + 1, 'Gemini must run EXACTLY ONCE (duplicate call bug fixed)');
    const sumFail = execFail.outputs['C — SOC Alert Summarizer v6 (Enterprise)'][0];
    assert.equal(sumFail.AUDIT.ai_provider, 'Gemini');
    assert.equal(sumFail.AUDIT.failover_used, true);
    assert.equal(sumFail.AUDIT.analysis.attack_type, 'GoldenEye HTTP Denial of Service', 'DoS failover must classify as GoldenEye DoS, not LSASS');
    assert.ok(sumFail.AUDIT.analysis.mitre_mapped.sub_techniques.includes('T1498.001'), 'DoS failover must map T1498.001');
    assert.ok(sumFail.AUDIT.dedup, 'Fallback AUDIT must include dedup metadata');
    assert.ok(sumFail.AUDIT.threat_intel.ip_rep, 'Fallback AUDIT must include ip_rep');
    assert.ok(JSON.stringify(server.mocks.telemetry.slackMessages[0].payload).includes('Failover'));

    // Reset failGroq, enable VT 429 & Hybrid Hash Mismatch
    await fetch(`http://127.0.0.1:${server.port}/api/faults`, {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({ failGroq: false, rateLimitVT: true, hashMismatch: true })
    });

    // ── 5. TI RATE-LIMIT 429 & HYBRID HASH MISMATCH DEGRADATION ──────────────
    const degAlert = { ...lsassAlert, id: 'deg-unique-1', rule: { ...lsassAlert.rule, id: '92299' } };
    await fetch(webhookUrl, { method: 'POST', headers: { 'Content-Type': 'application/json' }, body: JSON.stringify(degAlert) });
    await waitForExecutionCount(server, 14);
    const execDeg = server.executions[0];
    assert.equal(execDeg.ok, true);
    const tiDeg = execDeg.outputs['C — Aggregate TI'][0]._e.threat_intel;
    assert.equal(tiDeg.engines.VT_IP, 'rate_limited_429', 'VT_IP 429 properly classified');
    assert.equal(tiDeg.engines.VT_Hash, 'rate_limited_429', 'VT_Hash 429 properly classified');
    assert.equal(tiDeg.hash_rep.hybrid.hash_match, false, 'Hybrid hash mismatch detected');

    await fetch(`http://127.0.0.1:${server.port}/api/faults`, {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({ rateLimitVT: false, hashMismatch: false })
    });

    // ── 6. ERROR TRIGGER -> DEAD-LETTER QUEUE SUB-WORKFLOW ───────────────────
    const dlqBefore = server.store.listDeadLetters(20).length;
    const slackBeforeDlq = server.mocks.telemetry.slackMessages.length;
    const resDlq = await fetch(webhookUrl, {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify(corruptAlert)
    });
    assert.equal(resDlq.status, 200, 'ACK still sent prior to downstream DLQ capture');
    await waitForExecutionCount(server, 15);

    const execDlq = server.executions[0];
    assert.equal(execDlq.ok, false, 'Corrupt payload should enter Error Trigger path');
    assert.ok(execDlq.dlqResult?.ok, 'Dead-Letter sub-workflow should complete cleanly');

    const dlqRows = server.store.listDeadLetters(20);
    assert.equal(dlqRows.length, dlqBefore + 1, 'Dead-letter row persisted to SQLite/Postgres table');
    assert.equal(dlqRows[0].failed_node, 'Enrich Alert');
    assert.ok(dlqRows[0].error_message.includes('DLQ_FATAL'));
    assert.ok(fs.existsSync(server.store.dlqJsonlPath), 'Dead-letter JSONL log written');
    assert.ok(fs.existsSync(server.store.sheetsAuditPath), 'Dead-letter Google Sheets mirror written');
    assert.equal(server.mocks.telemetry.slackMessages.length, slackBeforeDlq + 1, 'Slack #soc-dlq-alerts alert dispatched');
    assert.ok(server.mocks.telemetry.slackMessages[0].payload.text.includes('DEAD-LETTER QUEUE'));

    // ── 7. REAL OS CURL SUBPROCESS TEST (10-SECOND DEMO VERIFICATION) ─────────
    const { stdout: curlOut } = await execFileAsync('curl', [
      '-sS', '-X', 'POST', webhookUrl,
      '-H', 'Content-Type: application/json',
      '-d', `@${path.join(ROOT, 'mock-alerts', 'benign-maintenance.json')}`
    ], { encoding: 'utf8' });
    const curlJson = JSON.parse(curlOut);
    assert.equal(curlJson.status, 'received');
    await waitForExecutionCount(server, 16);

    // ── 8. ONE-CLICK DASHBOARD TOUR + SESSION RESET ENDPOINTS ───────────────
    const resetRes = await fetch(`http://127.0.0.1:${server.port}/api/reset`, { method: 'POST' });
    assert.equal(resetRes.status, 200);
    assert.equal(server.executions.length, 0, 'Reset must clear executions cleanly');

    const tourRes = await fetch(`http://127.0.0.1:${server.port}/api/demo/tour`, { method: 'POST' });
    assert.equal(tourRes.status, 200);
    const tourJson = await tourRes.json();
    assert.equal(tourJson.completed, 5, '1-click Full Tour completes all 5 enterprise flows');

    const stateRes = await fetch(`http://127.0.0.1:${server.port}/api/state`);
    const stateJson = await stateRes.json();
    assert.ok(stateJson.executions.length >= 14, 'Tour populated all 14 executions (lsass+benign+10burst+failover+corrupt)');
    assert.ok(stateJson.slackMessages.length >= 5, 'Slack Block Kit messages generated across tour');
    assert.ok(stateJson.jiraIssues.length >= 3, 'Jira incidents created for TRUE_POSITIVE/failover flows');
    assert.ok(stateJson.linearIssues.length >= 3, 'Linear issues created across tour');
    assert.equal(stateJson.dlqRecords.length, 1, 'Dead-Letter queue captured corrupted payload in tour');

    // Resilience check: broken JSON syntax, primitive 'null', and empty '{}' must hit DLQ cleanly without crashing
    for (const [label, rawBody] of [['syntax', '{broken json'], ['null', 'null'], ['empty', '{}']]) {
      const badRes = await fetch(`http://127.0.0.1:${server.port}/webhook/soc-ingest?wait=true`, {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: rawBody
      });
      assert.equal(badRes.status, 200, `Expected immediate ACK on bad payload (${label})`);
      const badJson = await badRes.json();
      assert.equal(badJson.execution.ok, false, `Bad payload (${label}) should route cleanly to DLQ`);
      assert.equal(badJson.execution.dlqResult?.ok, true, `DLQ workflow must persist bad payload (${label})`);
    }
  } finally {
    await server.stop();
    fs.rmSync(tmpLogs, { recursive: true, force: true });
  }
});

test('Bug-Fixed Baseline Workflow (n8n_workflow_update-13-public.json) runs End-to-End with Zero Code Errors', async () => {
  // Spin up minimal mock Telegram + Mock SaaS so baseline runs identically to Enterprise
  const { MockEnterpriseServices } = require('../src/mock-enterprise-services');
  const mocks = new MockEnterpriseServices();
  await mocks.start();

  const tgReceived = [];
  const tgServer = http.createServer((req, res) => {
    const chunks = [];
    req.on('data', c => chunks.push(c));
    req.on('end', () => {
      tgReceived.push(Buffer.concat(chunks).toString('utf8'));
      res.writeHead(200, { 'Content-Type': 'application/json' });
      res.end(JSON.stringify({ ok: true }));
    });
  });
  await new Promise(r => tgServer.listen(0, '127.0.0.1', r));
  const tgPort = tgServer.address().port;

  // Rewrite external base URLs to localhost mocks strictly inside runtime copy for verification
  const wf = JSON.parse(fs.readFileSync(path.join(ROOT, 'n8n_Workflow_+_Results', 'n8n_workflow_update-13-public.json'), 'utf8'));
  const patchUrls = (obj) => {
    for (const n of obj.nodes) {
      if (n.type !== 'n8n-nodes-base.httpRequest') continue;
      n.parameters.url = n.parameters.url
        .replace('https://api.abuseipdb.com/api/v2', `${mocks.baseUrl}/abuseipdb/api/v2`)
        .replace('https://www.virustotal.com/api/v3', `${mocks.baseUrl}/vt/api/v3`)
        .replace('https://otx.alienvault.com/api/v1', `${mocks.baseUrl}/otx/api/v1`)
        .replace('https://www.hybrid-analysis.com/api/v2', `${mocks.baseUrl}/hybrid/api/v2`)
        .replace('https://api.groq.com/openai/v1/chat/completions', `${mocks.baseUrl}/groq/openai/v1/chat/completions`)
        .replace('https://generativelanguage.googleapis.com', `${mocks.baseUrl}/gemini`)
        .replace('https://api.telegram.org', `http://127.0.0.1:${tgPort}`);
    }
  };
  patchUrls(wf);

  try {
    const lsassAlert = JSON.parse(fs.readFileSync(path.join(ROOT, 'mock-alert.json'), 'utf8'));
    const exec = new N8nWorkflowExecutor(wf, {
      env: { USE_MOCK_SERVICES: 'true', TELEGRAM_BOT_TOKEN: 'test-token', TELEGRAM_CHAT_ID: '12345', AI_THROTTLE_WAIT_S: '0.01' }
    });
    const res = await exec.run({ headers: {}, body: lsassAlert }, 'Webhook Critical');
    assert.equal(res.ok, true, `Fixed baseline workflow failed: ${res.error}`);
    assert.equal(mocks.telemetry.groqCalls, 1);
    assert.equal(tgReceived.length, 1, 'Baseline Telegram alert sent cleanly without duplicate parse errors');
  } finally {
    tgServer.closeAllConnections?.();
    await new Promise(r => tgServer.close(r));
    await mocks.stop();
  }
});

test('Strict Zero-Fake Live Mode: Never starts local mocks, surfaces target URLs & honest HTTP/Config errors, and captures AI outages to DLQ', async () => {
  const tmpLogs = fs.mkdtempSync(path.join(os.tmpdir(), 'soc-live-nofake-'));
  // Spin up local HTTP server strictly simulating external 401 auth errors (not fake 200s!)
  const authRejectServer = http.createServer((req, res) => {
    res.writeHead(401, { 'Content-Type': 'application/json' });
    res.end(JSON.stringify({ error: { message: 'Invalid API key provided', status: 401 } }));
  });
  await new Promise(r => authRejectServer.listen(0, '127.0.0.1', r));
  const rejPort = authRejectServer.address().port;

  const missingEnvPath = path.join(tmpLogs, 'nonexistent.env');
  const server = new EnterpriseSOARServer({
    port: 0,
    logsDir: tmpLogs,
    envPath: missingEnvPath,
    env: {
      DISABLE_KEYLESS_DEFAULTS: 'true',
      ABUSEIPDB_BASE_URL: `http://127.0.0.1:${rejPort}/abuse`,
      VT_BASE_URL: `http://127.0.0.1:${rejPort}/vt`,
      OTX_BASE_URL: `http://127.0.0.1:${rejPort}/otx`,
      HYBRID_BASE_URL: `http://127.0.0.1:${rejPort}/hybrid`,
      GROQ_API_URL: `http://127.0.0.1:${rejPort}/groq`,
      GEMINI_API_URL: `http://127.0.0.1:${rejPort}/gemini`,
      AI_THROTTLE_WAIT_S: '0',
      // Force empty credentials so Slack, Jira, Postgres & Sheets report honest config_missing
      SLACK_WEBHOOK_URL: '',
      SLACK_BOT_TOKEN: '',
      JIRA_BASE_URL: 'https://your-org.atlassian.net',
      JIRA_EMAIL: '',
      JIRA_API_TOKEN: '',
      POSTGRES_URL: '',
      POSTGRES_HOST: '',
      DLQ_GOOGLE_SHEET_ID: '',
      GOOGLE_SHEETS_WEBHOOK_URL: ''
    }
  });
  assert.equal(server.useMockServices, false, 'Default server must run in live mode');
  assert.equal(server.mocks, null, 'MockEnterpriseServices must be null in live mode');

  await server.start();
  try {
    const lsassAlert = JSON.parse(fs.readFileSync(path.join(ROOT, 'mock-alert.json'), 'utf8'));
    const res = await fetch(`http://127.0.0.1:${server.port}/webhook/soc-ingest?wait=true`, {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify(lsassAlert)
    });
    assert.equal(res.status, 200);
    const body = await res.json();
    const exec = body.execution;

    // Both Groq & Gemini returned real HTTP 401 -> must NOT fake AI verdict, must route to DLQ!
    assert.equal(exec.ok, false, 'Pipeline must fail honestly when both Groq and Gemini fail auth');
    assert.equal(exec.failedNode, 'C — Parse AI Fallback + Build AUDIT');
    assert.ok(exec.error.includes('AI_ALL_PROVIDERS_FAILED'), `Expected honest AI failure message, got: ${exec.error}`);
    assert.ok(exec.outputs && Object.keys(exec.outputs).length > 5, 'Failed execution preserves all upstream node outputs for inspection');

    const tiStep = exec.steps.find(s => s.node === 'C — TI AbuseIPDB');
    assert.equal(tiStep.status, 'auth_error');
    assert.equal(tiStep.httpStatus, 401);
    assert.ok(tiStep.targetUrl.includes('/abuse/check'), 'Step exposes real connected URL');
    assert.ok(tiStep.error.includes('Invalid API key'), 'Step exposes real error body');

    const groqStep = exec.steps.find(s => s.node === 'C — AI Investigation Groq');
    assert.equal(groqStep.status, 'auth_error');
    assert.equal(groqStep.httpStatus, 401);
    assert.equal(groqStep.platform, 'Groq Cloud (Llama 3.3 70B)');

    const gemStep = exec.steps.find(s => s.node === 'AI Investigation Gemini 2.5 Fallback');
    assert.equal(gemStep.status, 'auth_error');
    assert.equal(gemStep.httpStatus, 401);

    // DLQ nodes must honestly report config_missing for unconfigured Postgres & Google Sheets (NEVER fake ok!)
    assert.ok(exec.dlqResult, 'DLQ workflow triggered automatically');
    const pgStep = exec.dlqResult.steps.find(s => s.node === 'DLQ — Write to PostgreSQL');
    assert.equal(pgStep.status, 'config_missing', 'Postgres must honestly report config_missing when unconfigured');
    assert.ok(pgStep.error.includes('CONFIG_MISSING'));

    const gsStep = exec.dlqResult.steps.find(s => s.node === 'DLQ — Append to Google Sheets');
    assert.equal(gsStep.status, 'config_missing', 'Google Sheets must honestly report config_missing when unconfigured');
    assert.ok(gsStep.targetUrl.includes('sheets.googleapis.com'));

    const slackDlqStep = exec.dlqResult.steps.find(s => s.node === 'DLQ — Notify Slack #soc-dlq-alerts');
    assert.equal(slackDlqStep.status, 'config_missing', 'Slack DLQ must honestly report config_missing');

    // Local SQLite still recorded the DLQ capture cleanly
    assert.equal(server.store.listDeadLetters(10).length, 1);
  } finally {
    await server.stop();
    authRejectServer.closeAllConnections?.();
    await new Promise(r => authRejectServer.close(r));
    fs.rmSync(tmpLogs, { recursive: true, force: true });
  }
});

test('Zero-Key Live Mode & Local L2 HTTP Engine: Configures all 13 endpoints without user keys, persists incidents in SQLite, and handles failover cleanly', async () => {
  const tmpLogs = fs.mkdtempSync(path.join(os.tmpdir(), 'soc-keyless-'));
  const missingEnv = path.join(tmpLogs, 'no.env');
  const server = new EnterpriseSOARServer({ port: 0, logsDir: tmpLogs, envPath: missingEnv });
  await server.start();
  try {
    const stateRes = await fetch(`http://127.0.0.1:${server.port}/api/state`);
    assert.equal(stateRes.status, 200);
    const state = await stateRes.json();
    assert.equal(state.mode, 'live-keyless');
    assert.ok(state.ntfyUrl.startsWith('https://ntfy.sh/akash-soc-sentinel-'));
    assert.equal(state.platforms.length, 13);
    assert.ok(state.platforms.every(p => p.configured), 'All 13 connectors must work cleanly without user keys');

    // Verify real Local L2 Behavioral AI HTTP endpoints
    const l2Res = await fetch(`http://127.0.0.1:${server.port}/api/internal/l2-triage`, {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({
        messages: [{ role: 'user', content: 'Agent Name: win-prod-dc01\nRule Level: 15\nTI Verdict: malicious\nTI Score: 63\nprocdump64.exe lsass.exe 0x1FFFFF' }]
      })
    });
    assert.equal(l2Res.status, 200);
    const l2Json = await l2Res.json();
    const parsed = JSON.parse(l2Json.choices[0].message.content);
    assert.equal(parsed.alert_verdict, 'TRUE_POSITIVE');
    assert.ok(parsed.risk_score >= 85);
    assert.ok(parsed.mitre_attack.sub_techniques.includes('T1003.001'));

    // Regression: verify padded workflow headers (Level / Fired / Agent / Verdict) classify DoS flood TRUE_POSITIVE
    const dosPromptRes = await fetch(`http://127.0.0.1:${server.port}/api/internal/l2-triage`, {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({
        messages: [{ role: 'user', content: 'Rule Desc  : DoS GoldenEye HTTP flood\nLevel      : 13\nFired      : 4812 times\nAgent      : ubuntu-edge-gw01\nSrc IP     : 18.219.211.138\nVerdict    : clean\nTI Score   : 0' }]
      })
    });
    assert.equal(dosPromptRes.status, 200);
    const dosParsed = JSON.parse((await dosPromptRes.json()).choices[0].message.content);
    assert.equal(dosParsed.alert_verdict, 'TRUE_POSITIVE');
    assert.ok(dosParsed.risk_score >= 75, `Expected DoS risk >= 75, got ${dosParsed.risk_score}`);

    // Regression: verify Gemini Failover structured JSON payload also extracts level/agent/firedtimes & classifies TRUE_POSITIVE
    const failoverRes = await fetch(`http://127.0.0.1:${server.port}/api/internal/l2-fallback`, {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({
        contents: [{
          parts: [{
            text: JSON.stringify({
              alert_metadata: { host: { agent_name: 'ubuntu-edge-gw01-failover' } },
              primary_evidence: { rule_level: 13, rule_desc: 'DoS GoldenEye HTTP flood' },
              security_telemetry: {
                alert_details: { fired_times: 4812 },
                network: { src_ip: '18.219.211.138' },
                threat_intel_summary: { verdict: 'clean', score: 0 }
              }
            })
          }]
        }]
      })
    });
    assert.equal(failoverRes.status, 200);
    const failoverParsed = JSON.parse((await failoverRes.json()).candidates[0].content.parts[0].text);
    assert.equal(failoverParsed.alert_verdict, 'TRUE_POSITIVE');
    assert.ok(failoverParsed.risk_score >= 75, `Expected failover DoS risk >= 75, got ${failoverParsed.risk_score}`);
    assert.deepEqual(failoverParsed.affected_assets, ['ubuntu-edge-gw01-failover']);

    // Regression: verify dos-goldeneye.json private IP 10.10.1.5 never leaks into extracted domains for OTX
    const dosPayload = JSON.parse(fs.readFileSync(path.join(ROOT, 'mock-alerts', 'dos-goldeneye.json'), 'utf8'));
    const wfJson = JSON.parse(fs.readFileSync(path.join(ROOT, 'n8n_Workflow_+_Results', 'soc-enterprise-soar.json'), 'utf8'));
    const exec = new N8nWorkflowExecutor(wfJson, { env: { USE_MOCK_SERVICES: 'true' } });
    const enrichNode = exec.nodesByName.get('Enrich Alert');
    const iocNode = exec.nodesByName.get('C — Extract IOCs');
    const enriched = await exec._executeCodeNode(enrichNode, [{ json: { body: dosPayload, headers: {}, params: {}, query: {} } }], new Map(), 'reg-dos');
    const iocOut = await exec._executeCodeNode(iocNode, enriched, new Map(), 'reg-dos');
    const extracted = iocOut[0].json._e.iocs;
    assert.ok(extracted.ips.includes('185.220.101.42') || extracted.ips.includes('18.219.211.138'));
    assert.equal(extracted.domains.length, 0, `Expected no leaked IP in domains, got: ${JSON.stringify(extracted.domains)}`);

    // Regression: verify IPQuery TLS fallback normalizer formats Tor/datacenter metrics cleanly for C — Aggregate TI
    const ipq = exec._normalizeKeylessTiResponse('ipquery', {
      ip: '185.220.101.42',
      isp: { isp: 'Tor Exit' },
      location: { country_code: 'DE' },
      risk: { is_tor: true, is_vpn: false, is_proxy: false, is_datacenter: true, risk_score: 100 }
    }, 200, '185.220.101.42');
    assert.equal(ipq.data.abuseConfidenceScore, 100);
    assert.equal(ipq.data.isTor, true);
    assert.equal(ipq.data.countryCode, 'DE');

    // Regression: verify HTTPS IPQuery Hybrid & HTML gateway error sanitization
    const hybQ = exec._normalizeKeylessTiResponse('ipquery_hybrid', {
      ip: '185.220.101.42',
      isp: { org: 'Tor Exit' },
      location: { country: 'Germany', country_code: 'DE' },
      risk: { is_tor: true, is_vpn: false, is_proxy: false, is_datacenter: true, risk_score: 100 }
    }, 200, 'hash123');
    assert.equal(hybQ.sha256, 'hash123');
    assert.equal(hybQ.verdict, 'malicious');
    const { extractPlatformError } = require('../src/platform-registry');
    const cleanHtmlErr = extractPlatformError({ body: '<!doctype html><html><head><title>Proxy Block</title></head><body>Protected by Sophos</body></html>' }, 502, '');
    assert.ok(cleanHtmlErr.includes('HTTP 502 Gateway HTML error') && !cleanHtmlErr.includes('<!doctype'), cleanHtmlErr);

    const badDemo = await fetch(`http://127.0.0.1:${server.port}/api/demo/nonexistent_scenario`, { method: 'POST' });
    assert.equal(badDemo.status, 400);

    // Verify SQLite incident desk persistence
    const key = server.store.nextSequenceKey('INC', 1000);
    assert.equal(key, 'INC-1001');
    server.store.insertIncident({
      id: 'inc-test-1',
      incident_key: key,
      provider: 'sqlite-jira-local',
      execution_id: 'exec-1',
      alert_id: 'crit-92200',
      title: 'LSASS Credential Dumping',
      severity: 'CRITICAL',
      risk_score: 96,
      verdict: 'TRUE_POSITIVE'
    });
    assert.equal(server.store.listIncidents(null, 10).length, 1);
  } finally {
    await server.stop();
    fs.rmSync(tmpLogs, { recursive: true, force: true });
  }
});
