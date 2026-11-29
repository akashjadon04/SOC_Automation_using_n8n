/**
 * ═══════════════════════════════════════════════════════════════════════════════
 * TEST SUITE 1: WORKFLOW STRUCTURAL, CODE V2, HYGIENE & SECURITY AUDIT
 * Architected & Engineered by Akash Jadon (https://akashworks.online)
 * ═══════════════════════════════════════════════════════════════════════════════
 */

const test = require('node:test');
const assert = require('node:assert/strict');
const fs = require('node:fs');
const path = require('node:path');
const vm = require('node:vm');

const ROOT = path.resolve(__dirname, '..');
const WF_DIR = path.join(ROOT, 'n8n_Workflow_+_Results');

const WORKFLOW_FILES = [
  'n8n_workflow_update-13-public.json',
  'soc-enterprise-soar.json',
  'soc-error-dead-letter.json'
];

test('All n8n workflow JSONs parse cleanly and have unique IDs/names', () => {
  for (const file of WORKFLOW_FILES) {
    const wf = JSON.parse(fs.readFileSync(path.join(WF_DIR, file), 'utf8'));
    assert.ok(Array.isArray(wf.nodes) && wf.nodes.length > 0, `${file} must have nodes`);
    assert.ok(wf.connections && typeof wf.connections === 'object', `${file} must have connections`);

    const names = new Set();
    const ids = new Set();
    for (const n of wf.nodes) {
      assert.ok(n.id, `Node missing id in ${file}: ${n.name}`);
      assert.ok(n.name, `Node missing name in ${file}`);
      assert.equal(names.has(n.name), false, `Duplicate node name ${n.name} in ${file}`);
      assert.equal(ids.has(n.id), false, `Duplicate node id ${n.id} in ${file}`);
      names.add(n.name);
      ids.add(n.id);
    }
  }
});

test('Zero dangling connection targets across all workflows', () => {
  for (const file of WORKFLOW_FILES) {
    const wf = JSON.parse(fs.readFileSync(path.join(WF_DIR, file), 'utf8'));
    const nodeNames = new Set(wf.nodes.map(n => n.name));
    for (const [src, branches] of Object.entries(wf.connections)) {
      assert.ok(nodeNames.has(src), `${file}: Connection source '${src}' not in nodes`);
      for (const outputs of Object.values(branches)) {
        for (const list of outputs) {
          for (const edge of list) {
            assert.ok(nodeNames.has(edge.node), `${file}: Connection target '${edge.node}' from '${src}' not in nodes`);
          }
        }
      }
    }
  }
});

test('All Code v2 nodes compile cleanly in JS VM and respect $input.item mode contract', () => {
  for (const file of WORKFLOW_FILES) {
    const wf = JSON.parse(fs.readFileSync(path.join(WF_DIR, file), 'utf8'));
    for (const n of wf.nodes) {
      if (n.type !== 'n8n-nodes-base.code') continue;
      const jsCode = n.parameters?.jsCode;
      assert.ok(jsCode && jsCode.trim().length > 0, `${file}: Empty jsCode in ${n.name}`);

      // Verify valid JavaScript syntax inside async function wrapper
      assert.doesNotThrow(() => {
        new vm.Script(`(async function() { ${jsCode}\n })()`, { filename: `${file}:${n.name}` });
      }, `${file}: Syntax error in node ${n.name}`);

      // Verify $input.item vs runOnceForEachItem mode invariant
      if (jsCode.includes('$input.item')) {
        assert.equal(
          n.parameters.mode,
          'runOnceForEachItem',
          `${file}: Node '${n.name}' uses $input.item without mode='runOnceForEachItem'`
        );
      }
    }
  }
});

test('Strict Secret & Credential Hygiene: Zero hardcoded API keys or bot tokens', () => {
  const forbiddenPatterns = [
    /<YOUR_BOT_TOKEN>/i,
    /<YOUR_CHAT_ID>/i,
    /<YOUR_GROQ_API_KEY>/i,
    /gsk_[A-Za-z0-9]{20,}/,
    /AIzaSy[A-Za-z0-9_-]{20,}/,
    /Bearer\s+[A-Za-z0-9_-]{25,}/
  ];

  for (const file of WORKFLOW_FILES) {
    const raw = fs.readFileSync(path.join(WF_DIR, file), 'utf8');
    for (const rx of forbiddenPatterns) {
      assert.equal(rx.test(raw), false, `${file}: Forbidden hardcoded secret/placeholder matching ${rx}`);
    }
  }
});

test('Zero external author branding across repository markdown, scripts, and workflows', () => {
  const filesToScan = [
    path.join(ROOT, 'README.md'),
    path.join(ROOT, 'LICENSE'),
    path.join(ROOT, 'package.json'),
    path.join(WF_DIR, 'n8n_workflow_README.md'),
    ...WORKFLOW_FILES.map(f => path.join(WF_DIR, f))
  ];
  const forbiddenNames = [/hot[-_]temper/i, /\bSaif\b/i, /\bShuvo\b/i];

  for (const fp of filesToScan) {
    const content = fs.readFileSync(fp, 'utf8');
    for (const rx of forbiddenNames) {
      assert.equal(rx.test(content), false, `${fp}: External author reference ${rx} found`);
    }
  }
});

test('Enterprise SOAR upgrades present: Slack + Jira/Linear + Credentials + Linked Error Trigger DLQ', () => {
  const ent = JSON.parse(fs.readFileSync(path.join(WF_DIR, 'soc-enterprise-soar.json'), 'utf8'));
  const dlq = JSON.parse(fs.readFileSync(path.join(WF_DIR, 'soc-error-dead-letter.json'), 'utf8'));

  assert.equal(ent.settings?.errorWorkflow, dlq.id, 'Enterprise SOAR must link errorWorkflow to DLQ workflow');

  const nodeNames = ent.nodes.map(n => n.name);
  assert.ok(nodeNames.includes('E — Dispatch Slack SecOps'), 'Missing Slack dispatch node');
  assert.ok(nodeNames.includes('E — Create Jira Incident'), 'Missing Jira ticket node');
  assert.ok(nodeNames.includes('E — Create Linear Issue'), 'Missing Linear issue node');
  assert.equal(nodeNames.some(n => n.toLowerCase().includes('telegram')), false, 'Telegram must be replaced in Enterprise workflow');

  // Hybrid Analysis double-slash and array-coercion bug check
  const hyb = ent.nodes.find(n => n.name === 'C — TI Hybrid Analysis');
  assert.ok(hyb, 'Hybrid Analysis node present');
  assert.equal(hyb.parameters.url.includes('//overview'), false, 'Hybrid URL must not contain //overview');
  assert.ok(hyb.parameters.url.includes('hashes[0]'), 'Hybrid URL must index hashes[0]');

  // All HTTP Request nodes use predefined credentials
  for (const n of ent.nodes) {
    if (n.type === 'n8n-nodes-base.httpRequest') {
      assert.ok(n.credentials && Object.keys(n.credentials).length > 0, `${n.name} must bind n8n credentials`);
    }
  }

  // DLQ workflow checks
  const dlqTypes = dlq.nodes.map(n => n.type);
  assert.ok(dlqTypes.includes('n8n-nodes-base.errorTrigger'), 'DLQ must have Error Trigger node');
  assert.ok(dlqTypes.includes('n8n-nodes-base.postgres'), 'DLQ must have PostgreSQL insert node');
  assert.ok(dlqTypes.includes('n8n-nodes-base.googleSheets'), 'DLQ must have Google Sheets append node');
});

test('Web Dashboard UI embedded JavaScript compiles cleanly, has Akash branding, and zero third-party SIEM branding', () => {
  const { DASHBOARD_HTML } = require('../server');
  const scriptMatch = DASHBOARD_HTML.match(/<script>([\s\S]*?)<\/script>/);
  assert.ok(scriptMatch, 'Dashboard HTML must contain <script>');
  assert.doesNotThrow(() => {
    new vm.Script(scriptMatch[1], { filename: 'server.js:DASHBOARD_HTML' });
  }, 'Browser script inside DASHBOARD_HTML must compile with zero JS syntax errors');
  assert.ok(DASHBOARD_HTML.includes('https://akashworks.online'), 'Footer portfolio link present');
  assert.ok(DASHBOARD_HTML.includes('Akash Jadon'), 'Footer branding present');
  // Verify user-facing labels removed external branding
  assert.equal(DASHBOARD_HTML.toLowerCase().includes('wazuh'), false, 'UI must not display external Wazuh branding');
  assert.ok(DASHBOARD_HTML.includes('setViewMode(\'simple\')'), 'Simple View / Technical View toggle present');
});
