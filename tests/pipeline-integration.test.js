/**
 * ═══════════════════════════════════════════════════════════════════════════════
 * TEST SUITE 2: 120-ALERT DATASET & ENVELOPE INTEGRATION SUITE
 * Architected & Engineered by Akash Jadon (https://akashworks.online)
 * ═══════════════════════════════════════════════════════════════════════════════
 */

const test = require('node:test');
const assert = require('node:assert/strict');
const fs = require('node:fs');
const path = require('node:path');

const { N8nWorkflowExecutor } = require('../src/n8n-vm-runner');

const ROOT = path.resolve(__dirname, '..');
const ALERTS_TXT = path.join(ROOT, 'Master_Wazuh_Alerts_120.txt');
const ENT_WF_PATH = path.join(ROOT, 'n8n_Workflow_+_Results', 'soc-enterprise-soar.json');

function loadMaster120Alerts() {
  const raw = fs.readFileSync(ALERTS_TXT, 'utf8');
  const matches = [...raw.matchAll(/(\[\s*\{\s*"headers":[\s\S]*?\}\s*\])/g)];
  return matches.map(m => JSON.parse(m[1]));
}

test('Master_Wazuh_Alerts_120.txt loads all 120 valid JSON payloads', () => {
  const alerts = loadMaster120Alerts();
  assert.equal(alerts.length, 120, 'Expected exact 120 alerts in Master dataset');
});

test('All 120 real Wazuh alerts normalize and extract IOCs cleanly with zero errors or private IP leaks', async () => {
  const wf = JSON.parse(fs.readFileSync(ENT_WF_PATH, 'utf8'));
  const enrichNode = wf.nodes.find(n => n.name === 'Enrich Alert');
  const extractNode = wf.nodes.find(n => n.name === 'C — Extract IOCs');

  // Create minimal sub-workflow running Enrich Alert -> Extract IOCs across all 120 payloads
  const subWf = {
    id: 'test-120-subwf',
    name: '120 Alert Integration Subset',
    nodes: [
      wf.nodes.find(n => n.name === 'Webhook Critical'),
      enrichNode,
      extractNode
    ],
    connections: {
      'Webhook Critical': { main: [[{ node: 'Enrich Alert', type: 'main', index: 0 }]] },
      'Enrich Alert': { main: [[{ node: 'C — Extract IOCs', type: 'main', index: 0 }]] }
    }
  };

  const alerts = loadMaster120Alerts();
  const privRx = /^(10\.|172\.(1[6-9]|2\d|3[01])\.|192\.168\.|127\.|169\.254\.|0\.|255\.)/;
  const trustedDomains = ['microsoft.com', 'windows.com', 'windowsupdate.com', 'google.com', 'cloudflare.com'];

  let totalPublicIps = 0;
  let totalHashes = 0;
  let totalDomains = 0;

  for (let i = 0; i < alerts.length; i++) {
    const executor = new N8nWorkflowExecutor(subWf);
    const res = await executor.run(alerts[i], 'Webhook Critical');
    assert.equal(res.ok, true, `Alert #${i} failed normalization: ${res.error}`);

    const out = res.outputs['C — Extract IOCs']?.[0]?._e;
    assert.ok(out, `Alert #${i} missing _e output`);
    assert.ok(out.alert_id, `Alert #${i} missing alert_id`);
    assert.ok(out.alert.rule_id, `Alert #${i} missing rule_id`);

    // Assert NO private IP leaked into IOCs
    for (const ip of out.iocs.ips) {
      assert.equal(privRx.test(ip), false, `Alert #${i} leaked private IP ${ip}`);
      totalPublicIps++;
    }
    // Assert NO trusted domain leaked into IOCs
    for (const d of out.iocs.domains) {
      assert.equal(trustedDomains.some(t => d === t || d.endsWith('.' + t)), false, `Alert #${i} leaked trusted domain ${d}`);
      totalDomains++;
    }
    totalHashes += out.iocs.hashes.length;
  }

  assert.ok(totalPublicIps > 20, `Expected >20 public IOC IPs extracted across 120 alerts, got ${totalPublicIps}`);
  assert.ok(totalHashes >= 1, `Expected SHA256 hashes extracted across 120 alerts, got ${totalHashes}`);
});

test('Enrich Alert unwraps Raw Wazuh, Webhook flat payload, and Double-Wrapped Curl formats identically', async () => {
  const wf = JSON.parse(fs.readFileSync(ENT_WF_PATH, 'utf8'));
  const subWf = {
    id: 'test-formats',
    name: 'Envelope Format Subset',
    nodes: [
      wf.nodes.find(n => n.name === 'Webhook Critical'),
      wf.nodes.find(n => n.name === 'Enrich Alert')
    ],
    connections: {
      'Webhook Critical': { main: [[{ node: 'Enrich Alert', type: 'main', index: 0 }]] }
    }
  };

  const sampleRaw = JSON.parse(fs.readFileSync(path.join(ROOT, 'mock-alert.json'), 'utf8'));

  const webhookWrapped = {
    headers: { 'content-type': 'application/json' },
    body: {
      pipeline: 'critical',
      rule_id: sampleRaw.rule.id,
      rule_level: sampleRaw.rule.level,
      rule_desc: sampleRaw.rule.description,
      rule_groups: sampleRaw.rule.groups,
      agent_id: sampleRaw.agent.id,
      agent_name: sampleRaw.agent.name,
      agent_ip: sampleRaw.agent.ip,
      location: sampleRaw.location,
      timestamp: sampleRaw.timestamp,
      alert: sampleRaw
    }
  };

  const curlDoubleWrapped = {
    headers: { 'content-type': 'application/json' },
    body: [{ headers: {}, body: sampleRaw }]
  };

  const executor = new N8nWorkflowExecutor(subWf);
  const r1 = await executor.run(sampleRaw, 'Webhook Critical');
  const r2 = await executor.run(webhookWrapped, 'Webhook Critical');
  const r3 = await executor.run(curlDoubleWrapped, 'Webhook Critical');

  for (const [label, r] of [['raw', r1], ['webhook', r2], ['curl', r3]]) {
    assert.equal(r.ok, true, `${label} failed: ${r.error}`);
    const e = r.outputs['Enrich Alert'][0]._e;
    assert.equal(e.alert.rule_id, '92200', `${label} rule_id mismatch`);
    assert.equal(e.alert.rule_level, 15, `${label} rule_level mismatch`);
    assert.equal(e.host.agent_name, 'win-prod-dc01', `${label} agent_name mismatch`);
    assert.equal(e.network.src_ip, '185.220.101.42', `${label} src_ip mismatch`);
    assert.ok(e._seeds.hash_sha256, `${label} missing sha256 seed`);
    assert.ok(e.alert.cmdline.includes('procdump64.exe'), `${label} missing cmdline`);
  }
});
