#!/usr/bin/env node
/**
 * ═══════════════════════════════════════════════════════════════════════════════
 * SOC ENTERPRISE WORKFLOW BUILDER & REFACTORING COMPILER
 * Architected & Engineered by Akash Jadon (https://akashworks.online)
 * ═══════════════════════════════════════════════════════════════════════════════
 * Reads n8n_workflow_update-13-public.json, extracts the core system prompts and
 * proven logic, fixes all audited bugs, and generates:
 *   1. n8n_Workflow_+_Results/n8n_workflow_update-13-public.json (Bug-fixed Baseline)
 *   2. n8n_Workflow_+_Results/soc-enterprise-soar.json (Upgraded Enterprise SOAR)
 *   3. n8n_Workflow_+_Results/soc-error-dead-letter.json (Error Trigger -> DLQ)
 */

const fs = require('fs');
const path = require('path');

const ROOT = path.resolve(__dirname, '..');
const WF_DIR = path.join(ROOT, 'n8n_Workflow_+_Results');
const ORIG_PATH = path.join(WF_DIR, 'n8n_workflow_update-13-public.json');
const ENT_PATH = path.join(WF_DIR, 'soc-enterprise-soar.json');
const DLQ_PATH = path.join(WF_DIR, 'soc-error-dead-letter.json');

const orig = JSON.parse(fs.readFileSync(ORIG_PATH, 'utf8'));

// Extract battle-tested system prompts from original Groq & Gemini nodes so zero domain intelligence is lost
const origGroqNode = orig.nodes.find(n => n.name.includes('Groq'));
const origGeminiNode = orig.nodes.find(n => n.name.includes('gemini'));
const origAggNode = orig.nodes.find(n => n.name.includes('Aggregate TI'));
const origBenchNode = orig.nodes.find(n => n.name.includes('Result benchmarker'));

// ─────────────────────────────────────────────────────────────────────────────
// SHARED REFACTORED CODE BLOCKS
// ─────────────────────────────────────────────────────────────────────────────

const ENRICH_ALERT_CODE = `const raw = $input.item.json;

// Supports all 4 ingress envelopes: raw alert, webhook wrapper, curl array, or double-wrapped body
let body;
if (Array.isArray(raw)) {
  body = raw[0]?.body || raw[0] || {};
} else if (Array.isArray(raw.body)) {
  body = raw.body[0]?.body || raw.body[0] || raw;
} else if (raw.body !== undefined) {
  body = raw.body;
} else {
  body = raw;
}

// Explicit fault injection or corrupted payload check -> triggers Error Trigger Dead-Letter workflow
if (body && typeof body === 'object' && !Array.isArray(body) && (body._simulate_error || raw.headers?.['x-simulate-fatal-error'] === 'true')) {
  throw new Error(\`DLQ_FATAL: Simulated or corrupted payload error (\${body._simulate_error || 'header_fault_injection'})\`);
}
if (!body || typeof body !== 'object' || Array.isArray(body) || (!body.rule && !body.alert?.rule && !body.rule_id)) {
  throw new Error('INTEGRITY_ERROR: Malformed SIEM payload — missing rule object or rule_id');
}

const isWebhookFormat = (
  body.pipeline !== undefined ||
  body.rule_id !== undefined ||
  body.rule_level !== undefined
);

const s = (v, d = null) => (v !== undefined && v !== null && v !== '') ? v : d;

let rule, agent, data, sys, geo, predecoder, win, winSys, winEvt, vuln, suricataAlert, fullLog;

if (isWebhookFormat) {
  const alert = body.alert || {};
  rule = alert.rule || {};
  agent = alert.agent || {};
  data = alert.data || {};
  sys = alert.syscheck || body.syscheck || {};
  geo = alert.GeoLocation || body.GeoLocation || {};
  predecoder = alert.predecoder || body.predecoder || {};
  win = data.win || {};
  winSys = win.system || {};
  winEvt = win.eventData || win.eventdata || {};
  fullLog = s(alert.full_log) || s(body.full_log) || s(winSys.message) || '';
  vuln = data.vulnerability || {};
  suricataAlert = data.alert || {};
} else {
  rule = body.rule || {};
  agent = body.agent || {};
  data = body.data || {};
  sys = body.syscheck || {};
  geo = body.GeoLocation || {};
  predecoder = body.predecoder || {};
  win = data.win || {};
  winSys = win.system || {};
  winEvt = win.eventData || win.eventdata || {};
  fullLog = s(body.full_log) || s(winSys.message) || '';
  vuln = data.vulnerability || {};
  suricataAlert = data.alert || {};
}

const alertObj = isWebhookFormat ? (body.alert || {}) : body;
const level = Number(s(body.rule_level) ?? s(rule.level, 0));
const ruleId = String(s(body.rule_id) ?? s(rule.id, 'unknown'));
const agentName = s(body.agent_name) ?? s(agent.name, 'unknown');
const agentIp = s(body.agent_ip) ?? s(agent.ip, 'unknown');
const agentId = s(body.agent_id) ?? s(agent.id, 'unknown');
const location = s(body.location) ?? s(alertObj.location, 'unknown');
const timestamp = s(body.timestamp) ?? s(alertObj.timestamp, new Date().toISOString());
const ruleDesc = s(body.rule_desc) ?? s(rule.description, 'No description');
const ruleGroups = s(body.rule_groups) ?? s(rule.groups, []);
const managerId = s(alertObj.manager?.name) || 'unknown';
const receivedAt = new Date().toISOString();
const alert_id = \`crit-\${ruleId}-\${agentName.replace(/[^a-z0-9]/gi, '-')}-\${Date.now()}\`;

const parseHashes = (hashStr) => {
  if (!hashStr || typeof hashStr !== 'string') return {};
  const result = {};
  for (const pair of hashStr.split(',')) {
    const eq = pair.indexOf('=');
    if (eq === -1) continue;
    const key = pair.slice(0, eq).trim().toLowerCase();
    const val = pair.slice(eq + 1).trim();
    if (val) result[key] = val;
  }
  return result;
};

const rawHashes = s(winEvt.hashes) || '';
const parsedHashes = parseHashes(rawHashes);

const src_ip = s(data.srcip) || s(data.src_ip) || s(winEvt.sourceIp) || s(winEvt.ipAddress) || null;
const dst_ip = s(winEvt.destinationIp) || s(data.dest_ip) || null;
const url = s(data.url) || null;
const domain =
  s(data.hostname) ||
  s(winEvt.destinationHostname) ||
  (url ? (url.match(/https?:\\/\\/([^/?#:]+)/) || [])[1] : null) ||
  (() => {
    const sbt = s(winEvt.scriptBlockText) || '';
    const m = sbt.match(/https?:\\/\\/([^/\\s'":]+)/);
    return m ? m[1] : null;
  })() ||
  null;

const hash_sha256 = parsedHashes.sha256 || s(sys.sha256_after) || s(data.sha256) || null;
const hash_md5 = parsedHashes.md5 || s(sys.md5_after) || s(data.md5) || null;
const hash = hash_sha256 || hash_md5 || null;

const cmdline = s(winEvt.commandLine) || s(data.command) || null;

const sysmonProcess = {
  source_image: s(winEvt.sourceImage) || s(winEvt.image) || null,
  source_process_id: s(winEvt.sourceProcessId) || s(winEvt.processId) || null,
  source_process_guid: s(winEvt.sourceProcessGuid) || s(winEvt.processGuid) || null,
  source_user: s(winEvt.sourceUser) || s(winEvt.user) || s(winEvt.subjectUserName) || null,
  target_image: s(winEvt.targetImage) || null,
  target_process_id: s(winEvt.targetProcessId) || null,
  target_process_guid: s(winEvt.targetProcessGuid) || null,
  target_user: s(winEvt.targetUser) || s(winEvt.targetUserName) || null,
  parent_image: s(winEvt.parentImage) || null,
  parent_process_id: s(winEvt.parentProcessId) || null,
  parent_cmdline: s(winEvt.parentCommandLine) || null,
  parent_user: s(winEvt.parentUser) || null,
  command_line: cmdline,
  current_directory: s(winEvt.currentDirectory) || null,
  integrity_level: s(winEvt.integrityLevel) || null,
  logon_id: s(winEvt.logonId) || null,
  granted_access: s(winEvt.grantedAccess) || null,
  call_trace: s(winEvt.callTrace) || null,
  new_thread_id: s(winEvt.newThreadId) || null,
  start_address: s(winEvt.startAddress) || null,
  target_filename: s(winEvt.targetFilename) || null,
  target_object: s(winEvt.targetObject) || null,
  details: s(winEvt.details) || null,
  hashes: { raw: rawHashes || null, md5: hash_md5, sha256: hash_sha256, sha1: parsedHashes.sha1 || null },
  script_block_text: s(winEvt.scriptBlockText) || null,
  script_block_id: s(winEvt.scriptBlockId) || null,
  rule_name: s(winEvt.ruleName) || null
};

return [{
  json: {
    _e: {
      alert_id,
      pipeline: 'critical',
      input_format: isWebhookFormat ? 'webhook' : 'raw_siem',
      received_at: receivedAt,
      host: {
        agent_id: agentId,
        agent_name: agentName,
        agent_ip: agentIp,
        manager: managerId,
        location,
        os: s(agent.os?.name) || null,
        computer: s(winSys.computer) || null,
        labels: { environment: s(agent.labels?.environment), criticality: s(agent.labels?.criticality) },
        geo: { city: s(geo.city_name), country: s(geo.country_name), lat: s(geo.location?.lat), lon: s(geo.location?.lon) }
      },
      alert: {
        rule_id: ruleId,
        rule_desc: ruleDesc,
        rule_level: level,
        rule_groups: ruleGroups,
        fired_times: s(rule.firedtimes, 1),
        timestamp,
        cmdline,
        decoder: { name: s(alertObj.decoder?.name), parent: s(alertObj.decoder?.parent) },
        mitre: { id: s(rule.mitre?.id, []), tactic: s(rule.mitre?.tactic, []), technique: s(rule.mitre?.technique, []) },
        compliance: { pci_dss: s(rule.pci_dss, []), gdpr: s(rule.gdpr, []), hipaa: s(rule.hipaa, []), nist_800_53: s(rule.nist_800_53, []) },
        full_log: fullLog
      },
      sysmon_system: {
        event_id: s(winSys.eventID), provider_name: s(winSys.providerName), channel: s(winSys.channel),
        computer: s(winSys.computer), record_id: s(winSys.eventRecordID), severity: s(winSys.severityValue), utc_time: s(winSys.systemTime)
      },
      sysmon_process: sysmonProcess,
      sysmon_network: {
        src_ip: s(winEvt.sourceIp) || null, src_port: s(winEvt.sourcePort) || s(data.srcport) || null,
        src_hostname: s(winEvt.sourceHostname) || null, dst_ip,
        dst_port: s(winEvt.destinationPort) || s(data.dest_port) || null, dst_hostname: s(winEvt.destinationHostname) || null,
        dst_port_name: s(winEvt.destinationPortName) || null, protocol: s(winEvt.protocol) || s(data.protocol, 'unknown'),
        initiated: s(winEvt.initiated) || null, process_image: s(winEvt.image) || null
      },
      win_security: {
        subject_user: s(winEvt.subjectUserName), subject_domain: s(winEvt.subjectDomainName),
        target_user: s(winEvt.targetUserName), target_domain: s(winEvt.targetDomainName),
        logon_type: s(winEvt.logonType), ip_address: s(winEvt.ipAddress), failure_reason: s(winEvt.failureReason)
      },
      suricata: {
        action: s(suricataAlert.action), signature: s(suricataAlert.signature), signature_id: s(suricataAlert.signature_id),
        category: s(suricataAlert.category), severity: s(suricataAlert.severity), src_ip: s(data.srcip) || s(data.src_ip) || null,
        dst_ip: s(data.dest_ip) || null, proto: s(data.proto) || null
      },
      predecoder: { program_name: s(predecoder.program_name), hostname: s(predecoder.hostname), timestamp: s(predecoder.timestamp) },
      syscheck: {
        path: s(sys.path), event: s(sys.event), mode: s(sys.mode),
        sha256_after: s(sys.sha256_after), md5_after: s(sys.md5_after),
        modified_by: s(sys.audit?.user?.name), process: s(sys.audit?.process?.name)
      },
      vulnerability: {
        cve: s(vuln.cve), severity: s(vuln.severity), title: s(vuln.title),
        pkg: s(vuln.package?.name), version: s(vuln.package?.version)
      },
      network: {
        src_ip, src_port: s(data.srcport) || s(winEvt.sourcePort) || null,
        dst_ip, dst_port: s(winEvt.destinationPort) || s(data.dest_port) || null,
        dst_user: s(data.dstuser) || null, dst_hostname: s(winEvt.destinationHostname) || null,
        src_country: s(data.srcip_country) || s(geo.country_name) || null,
        src_city: s(data.srcip_city) || s(geo.city_name) || null,
        protocol: s(winEvt.protocol) || s(data.protocol) || s(data.proto) || 'unknown'
      },
      _seeds: { src_ip, dst_ip, domain, url, hash_sha256, hash_md5, hash },
      iocs: { ips: [], domains: [], urls: [], hashes: [] },
      threat_intel: {},
      ai_analysis: {},
      severity_tier: level >= 15 ? 'critical' : level >= 12 ? 'high' : level >= 7 ? 'medium' : 'low',
      is_malicious: false,
      timeline: { received_at: receivedAt, enriched_at: new Date().toISOString(), ti_completed_at: null, ai_completed_at: null, total_ms: null }
    }
  }
}];`;

const DEDUP_GATE_CODE = `// ═══════════════════════════════════════════════════════
// C — Alert Dedup Gate v2.1 (Aggregate + Configurable Flush)
// ═══════════════════════════════════════════════════════
const DEDUP_WINDOW_MS   = Number($env.DEDUP_WINDOW_MS || 5 * 60 * 1000);
const FLUSH_INTERVAL_MS = Number($env.DEDUP_FLUSH_INTERVAL_MS || 60 * 1000);
const FLUSH_THRESHOLD   = Number($env.DEDUP_FLUSH_THRESHOLD || 10);

if (!global.SOC_DEDUP_CACHE) global.SOC_DEDUP_CACHE = {};
const cache = global.SOC_DEDUP_CACHE;
const now = Date.now();

for (const [key, entry] of Object.entries(cache)) {
  if (now - entry.first_seen > DEDUP_WINDOW_MS) delete cache[key];
}

const _e = JSON.parse(JSON.stringify($input.item.json._e));

const raw_src     = _e?.network?.src_ip || null;
const ip_bucket   = raw_src ? raw_src.replace(/\\.(\\d+)$/, '.0') : 'no-src';
const rule_id     = _e?.alert?.rule_id || 'unknown';
const rule_desc   = _e?.alert?.rule_desc || 'unknown';
const agent       = _e?.host?.agent_name || 'unknown';
const groups      = JSON.stringify((_e?.alert?.rule_groups || []).slice().sort());
const fingerprint = \`\${rule_id}|\${agent}|\${ip_bucket}|\${groups}\`;

const entry = cache[fingerprint];

if (!entry) {
  cache[fingerprint] = {
    first_seen: now, last_seen: now, last_flush_at: now, count: 1, last_flush_count: 0,
    src_ips: raw_src ? new Set([raw_src]) : new Set(),
    rule_id, rule_desc, agent, ip_bucket, fingerprint
  };
  _e._dedup = {
    suppressed: false, is_first: true, is_burst_flush: false,
    fingerprint, attempt_count: 1, unique_src_ips: raw_src ? [raw_src] : [],
    window_ms: DEDUP_WINDOW_MS, reason: 'First occurrence — forwarded immediately'
  };
  return [{ json: { _e } }];
}

entry.count++;
entry.last_seen = now;
if (raw_src) entry.src_ips.add(raw_src);

const unique_ips   = [...entry.src_ips];
const since_flush  = now - entry.last_flush_at;
const unflushed    = entry.count - (entry.last_flush_count || 0);
const should_flush = unflushed >= FLUSH_THRESHOLD || since_flush >= FLUSH_INTERVAL_MS;

if (!should_flush) {
  return [];
}

entry.last_flush_at = now;
entry.last_flush_count = entry.count;
const groupArr = JSON.parse(groups);
const isBrute  = groupArr.some(g => /brute.?force|authentication_failure|multiple_failed/i.test(g));
const isSpray  = unique_ips.length >= 3;
const attackPattern = isSpray ? 'PASSWORD_SPRAY' : isBrute ? 'BRUTE_FORCE' : 'REPEATED_ALERT_BURST';
const burst_duration_s = Math.round((now - entry.first_seen) / 1000);
const rate_per_min = burst_duration_s > 0 ? Math.round((entry.count / burst_duration_s) * 60) : entry.count;

const burst_e = JSON.parse(JSON.stringify(_e));
burst_e.alert.rule_desc = \`[\${attackPattern}] \${rule_desc} — \${entry.count} attempts in \${burst_duration_s}s from \${unique_ips.length} source IP(s)\`;
burst_e.alert.fired_times = entry.count;
burst_e.alert.full_log = [
  \`BURST SUMMARY | Pattern: \${attackPattern}\`,
  \`Target Agent  : \${agent}\`,
  \`Rule          : \${rule_id} — \${rule_desc}\`,
  \`Total Attempts: \${entry.count}\`,
  \`Rate          : ~\${rate_per_min} attempts/min\`,
  \`Duration      : \${burst_duration_s}s\`,
  \`Unique Sources: \${unique_ips.length}\`,
  \`Source IPs    : \${unique_ips.join(', ')}\`
].join('\\n');
burst_e.network.src_ip = unique_ips[0] || raw_src;
burst_e._dedup = {
  suppressed: false, is_first: false, is_burst_flush: true, attack_pattern: attackPattern,
  fingerprint, attempt_count: entry.count, unique_src_ips: unique_ips,
  burst_duration_s, rate_per_min, window_ms: DEDUP_WINDOW_MS,
  flush_trigger: unflushed >= FLUSH_THRESHOLD ? 'threshold' : 'interval',
  reason: \`Burst flush: \${attackPattern} — \${entry.count} attempts, \${unique_ips.length} sources\`
};
burst_e.alert_id = \`burst-\${rule_id}-\${agent.replace(/[^a-z0-9]/gi, '-')}-\${now}\`;
return [{ json: { _e: burst_e } }];`;

const EXTRACT_IOCS_CODE = `const _e = JSON.parse(JSON.stringify($input.item.json._e));
const aStr = JSON.stringify(_e.alert || {});
const priv = [/^10\\./, /^172\\.(1[6-9]|2\\d|3[01])\\./, /^192\\.168\\./, /^127\\./, /^169\\.254\\./, /^0\\./, /^255\\./];
const isPriv = ip => priv.some(r => r.test(ip));
const trusted = ['microsoft.com','windows.com','windowsupdate.com','google.com','googleapis.com','amazonaws.com','cloudflare.com','digicert.com','verisign.com','akamai.com'];
const ipRx = /\\b(?:(?:25[0-5]|2[0-4]\\d|[01]?\\d\\d?)\\.){3}(?:25[0-5]|2[0-4]\\d|[01]?\\d\\d?)\\b/g;
const domRx = /(?:[a-zA-Z0-9](?:[a-zA-Z0-9-]{0,61}[a-zA-Z0-9])?\\.)+(?:com|net|org|io|gov|edu|co|ru|cn|xyz|top|club|online|site|tech|cloud|app|dev|ai|me|cc|biz|info|tk|ml|pw)/g;
const ips = new Set(), domains = new Set(), urls = new Set(), hashes = new Set();

const isPublicDomain = (d) => {
  if (!d || typeof d !== 'string') return false;
  const host = d.toLowerCase().replace(/[.,;)]+$/, '');
  if (!host.includes('.')) return false;
  if (/^\\d{1,3}(?:\\.\\d{1,3}){3}$/.test(host)) return false;
  if (isPriv(host) || host === 'localhost' || host.endsWith('.local')) return false;
  if (trusted.some(t => host === t || host.endsWith('.' + t))) return false;
  const tld = host.split('.').pop();
  return /^[a-z]{2,15}$/.test(tld);
};

const addPublicUrl = (rawUrl) => {
  if (!rawUrl || typeof rawUrl !== 'string') return;
  const cleaned = rawUrl.replace(/[.,;)]+$/, '');
  const hostMatch = cleaned.match(/^https?:\\/\\/([^/:?#]+)/i);
  if (!hostMatch) return;
  const host = hostMatch[1].toLowerCase();
  if (isPriv(host) || host === 'localhost' || host.endsWith('.local')) return;
  if (trusted.some(t => host === t || host.endsWith('.' + t))) return;
  urls.add(cleaned);
};

if (_e._seeds?.src_ip && !isPriv(_e._seeds.src_ip)) ips.add(_e._seeds.src_ip);
(aStr.match(ipRx) || []).forEach(ip => { if (!isPriv(ip)) ips.add(ip); });

if (isPublicDomain(_e._seeds?.domain)) domains.add(_e._seeds.domain.toLowerCase());
(aStr.match(domRx) || []).forEach(d => { if (isPublicDomain(d)) domains.add(d.toLowerCase()); });

addPublicUrl(_e._seeds?.url);
((_e.alert?.full_log || '').match(/https?:\\/\\/[^\\s'"<>\\]\\[)]+/g) || []).forEach(addPublicUrl);

if (_e._seeds?.hash) hashes.add(_e._seeds.hash.toLowerCase());
(aStr.match(/\\b[a-fA-F0-9]{64}\\b/g) || []).forEach(h => hashes.add(h.toLowerCase()));

_e.iocs = {
  ips: [...ips].slice(0, 5),
  domains: [...domains].filter(d => !trusted.some(t => d === t || d.endsWith('.' + t))).slice(0, 5),
  urls: [...urls].slice(0, 5),
  hashes: [...hashes].slice(0, 5)
};

if (!_e.alert_id) throw new Error('INTEGRITY: alert_id missing after IOC extraction');
return [{ json: { _e } }];`;

const EXTRACT_ERR_HELPER = `const extractErr = (r) =>
  r.error?.message ||
  r.errors?.[0]?.detail ||
  r.errors?.[0]?.message ||
  r.detail ||
  r.message ||
  (typeof r.body === 'string' && r.body.trim() ? r.body.slice(0, 180) : null) ||
  (r.statusCode >= 400 ? \`HTTP \${r.statusCode}\` : null);`;

const LABEL_ABUSE_CODE = `const r = $input.item.json;
${EXTRACT_ERR_HELPER}
if (r._skipped_no_ioc) return [{ json: { engine: 'AbuseIPDB', ok: false, skipped: true, rate_limited: false, statusCode: null, errorDetail: r._skip_reason || 'No public IP in alert', data: r } }];
const status = r.statusCode || r.error?.status || r.error?.httpCode || r.errors?.[0]?.status || (String(r.error?.message || '').includes('429') ? 429 : null);
const rate_limited = status === 429;
const errDetail = extractErr(r);
const hasHttpErr = Boolean(r.error) || Boolean(r.errors?.length) || (status && status >= 400);
return [{ json: { engine: 'AbuseIPDB', ok: !hasHttpErr && r.data !== undefined, rate_limited, statusCode: status || 200, errorDetail: errDetail, data: r } }];`;

const LABEL_VT_IP_CODE = `const r = $input.item.json;
${EXTRACT_ERR_HELPER}
if (r._skipped_no_ioc) return [{ json: { engine: 'VT_IP', ok: false, skipped: true, rate_limited: false, statusCode: null, errorDetail: r._skip_reason || 'No public IP in alert', data: r } }];
const status = r.statusCode || r.error?.status || r.error?.httpCode || (String(r.error?.message || '').includes('429') ? 429 : null);
const errDetail = extractErr(r);
return [{ json: { engine: 'VT_IP', ok: !r.error && r.data !== undefined && (!status || status < 400), rate_limited: status === 429, statusCode: status || 200, errorDetail: errDetail, data: r } }];`;

const LABEL_VT_HASH_CODE = `const r = $input.item.json;
${EXTRACT_ERR_HELPER}
if (r._skipped_no_ioc) return [{ json: { engine: 'VT_Hash', ok: false, skipped: true, rate_limited: false, statusCode: null, errorDetail: r._skip_reason || 'No SHA256 hash in alert', data: r } }];
const status = r.statusCode || r.error?.status || r.error?.httpCode || (String(r.error?.message || '').includes('429') ? 429 : null);
const errDetail = extractErr(r);
return [{ json: { engine: 'VT_Hash', ok: !r.error && r.data !== undefined && (!status || status < 400), rate_limited: status === 429, statusCode: status || 200, errorDetail: errDetail, data: r } }];`;

const LABEL_OTX_CODE = `const r = $input.item.json;
${EXTRACT_ERR_HELPER}
if (r._skipped_no_ioc) return [{ json: { engine: 'OTX', ok: false, skipped: true, rate_limited: false, statusCode: null, errorDetail: r._skip_reason || 'No public URL/domain/IP in alert', data: r } }];
const status = r.statusCode || r.error?.status || r.error?.httpCode || (String(r.error?.message || '').includes('429') ? 429 : null);
const errDetail = extractErr(r);
return [{ json: { engine: 'OTX', ok: !r.error && r.indicator !== undefined && (!status || status < 400), rate_limited: status === 429, statusCode: status || 200, errorDetail: errDetail, data: r } }];`;

const LABEL_HYBRID_CODE = `const raw = $input.item.json;
${EXTRACT_ERR_HELPER}
if (raw._skipped_no_ioc) return [{ json: { engine: 'HybridAnalysis', ok: false, skipped: true, not_found: false, rate_limited: false, status_code: null, errorDetail: raw._skip_reason || 'No SHA256 hash in alert', data: [] } }];
const r = Array.isArray(raw) ? (raw[0] || {}) : raw;
const status = r.statusCode || r.error?.status || r.error?.httpCode || (String(r.error?.message || '').includes('429') ? 429 : null);
const rate_limited = status === 429;
const errDetail = extractErr(r);
const isError = r.error !== undefined || (status !== null && status >= 400);
const isResult = r.sha256 !== undefined && !isError;
const notFound = !isResult && (!isError || status === 404);

return [{ json: {
  engine: 'HybridAnalysis',
  ok: isResult,
  not_found: notFound,
  rate_limited,
  status_code: status || (isError ? 500 : 200),
  errorDetail: errDetail,
  data: isResult ? [{
    verdict: r.verdict || null,
    threat_score: r.threat_score ?? null,
    multiscan_result: r.multiscan_result ?? null,
    vx_family: r.vx_family || null,
    type: r.type || null,
    type_short: r.type_short || [],
    size: r.size ?? null,
    sha256: r.sha256 || null,
    md5: r.md5 || null,
    tags: r.tags || [],
    whitelisted: r.whitelisted ?? false,
    submit_name: r.last_file_name || null,
    submitted_at: r.submitted_at || null,
    crowdstrike_ml: r.crowdstrike_ml || r.scanners_v2?.crowdstrike_ml?.status || null,
    metadefender: typeof r.metadefender === 'string'
      ? r.metadefender
      : (r.scanners_v2?.metadefender
        ? \`\${r.scanners_v2.metadefender.positives}/\${r.scanners_v2.metadefender.total} (\${r.scanners_v2.metadefender.percent}%)\`
        : null)
  }] : []
}}];`;

function patchEnterpriseAggregateTI(code) {
  let out = code;
  out = out.replace(
    `    OTX:            (NO_URL && NO_DOM) ? 'skipped(no_url_dom)' : 'no_response',`,
    `    OTX:            (NO_URL && NO_DOM && NO_IP) ? 'skipped(no_ioc)' : 'no_response',`
  );
  out = out.replace(
    `    markEngine('AbuseIPDB', 'error', ab.data?.error?.message || 'unknown_error');`,
    `    markEngine('AbuseIPDB', ab.statusCode === 401 || ab.statusCode === 403 ? 'auth_error_' + ab.statusCode : 'error', ab.errorDetail || ab.data?.error?.message || ab.data?.errors?.[0]?.detail || 'request_failed');`
  );
  out = out.replace(
    `    markEngine('VT_IP', 'error', vtip.data?.error?.message || 'connection_failed');`,
    `    markEngine('VT_IP', vtip.statusCode === 401 || vtip.statusCode === 403 ? 'auth_error_' + vtip.statusCode : 'error', vtip.errorDetail || vtip.data?.error?.message || 'connection_failed');`
  );
  out = out.replace(
    `  const hasTarget = !NO_URL || !NO_DOM;\n  if (!hasTarget) {\n    markEngine('OTX', 'skipped(no_url_dom)');`,
    `  const hasTarget = !NO_URL || !NO_DOM || !NO_IP;\n  if (!hasTarget) {\n    markEngine('OTX', 'skipped(no_ioc)');`
  );
  out = out.replace(
    `    markEngine('OTX', 'error', otx.data?.error?.message || 'connection_failed');`,
    `    markEngine('OTX', otx.statusCode === 401 || otx.statusCode === 403 ? 'auth_error_' + otx.statusCode : 'error', otx.errorDetail || otx.data?.error?.message || otx.data?.detail || 'connection_failed');`
  );
  out = out.replace(
    `    markEngine('VT_Hash', 'error', vthash.data?.error?.message || 'connection_failed');`,
    `    markEngine('VT_Hash', vthash.statusCode === 401 || vthash.statusCode === 403 ? 'auth_error_' + vthash.statusCode : 'error', vthash.errorDetail || vthash.data?.error?.message || 'connection_failed');`
  );
  out = out.replace(
    `    markEngine('HybridAnalysis', 'error', 'no_result_or_not_found');`,
    `    const hybSt = hyb.status_code;\n    markEngine('HybridAnalysis', hybSt === 401 || hybSt === 403 ? 'auth_error_' + hybSt : hyb.not_found ? 'not_found_404' : 'error', hyb.errorDetail || 'no_result_or_not_found');`
  );
  out = out.replace(
    `const score = ti.summary.score;\n\nif      (score >= 20) ti.summary.verdict = 'malicious';\nelse if (score >= 10) ti.summary.verdict = 'suspicious';\nelse if (score >  0)  ti.summary.verdict = 'low_risk';\nelse                  ti.summary.verdict = 'clean';\n\n// ── Engine health summary ──────────────────────────────────────────────\nconst engineStatuses  = Object.values(ti.engines);\nti.summary.engines_ok      = engineStatuses.filter(s => s.startsWith('ok')).length;\nti.summary.engines_error   = engineStatuses.filter(s => s === 'error' || s.includes('failed')).length;\nti.summary.engines_skipped = engineStatuses.filter(s => s.startsWith('skipped')).length;\nti.summary.engines_limited = engineStatuses.filter(s => s.includes('429')).length;\nti.summary.engines_total   = engineStatuses.length;`,
    `const engineStatuses  = Object.values(ti.engines);
ti.summary.engines_ok      = engineStatuses.filter(s => s.startsWith('ok')).length;
ti.summary.engines_error   = engineStatuses.filter(s => s === 'error' || s.includes('failed') || s.startsWith('auth_error')).length;
ti.summary.engines_skipped = engineStatuses.filter(s => s.startsWith('skipped') || s.startsWith('not_found')).length;
ti.summary.engines_limited = engineStatuses.filter(s => s.includes('429')).length;
ti.summary.engines_total   = engineStatuses.length;

const score = ti.summary.score;
if      (score >= 20) ti.summary.verdict = 'malicious';
else if (score >= 10) ti.summary.verdict = 'suspicious';
else if (score >  0)  ti.summary.verdict = 'low_risk';
else if (ti.summary.engines_ok === 0 && (ti.summary.engines_error > 0 || ti.summary.engines_limited > 0)) ti.summary.verdict = 'unverified_errors';
else if (ti.summary.engines_ok === 0) ti.summary.verdict = 'no_iocs';
else                  ti.summary.verdict = 'clean';`
  );
  return out;
}

const buildUnifiedAuditCode = (provider) => `// ═══════════════════════════════════════════════════════════════
// UNIFIED AI PARSER + AUDIT BUILDER (${provider})
// ═══════════════════════════════════════════════════════════════
const _e = JSON.parse(JSON.stringify($('C — Aggregate TI').first().json._e));
const itemJson = $input.item.json || {};
const httpErr = itemJson.error || (itemJson.statusCode >= 400 ? { message: 'HTTP ' + itemJson.statusCode, status: itemJson.statusCode } : null);
const hasProviderPayload = ${provider === 'Groq'
  ? 'Boolean(itemJson?.choices?.[0]?.message?.content)'
  : 'Boolean(itemJson?.candidates?.[0]?.content?.parts?.[0]?.text)'
};

if (httpErr || !hasProviderPayload) {
  const thisErr = httpErr?.message || ('Empty/error response from ${provider}');
${provider === 'Gemini'
  ? `  const groqOut = $('C — AI Investigation Groq').first().json || {};
  const groqErr = groqOut?.error?.message || (groqOut?.statusCode ? 'HTTP ' + groqOut.statusCode : 'unavailable');
  throw new Error(\`AI_ALL_PROVIDERS_FAILED: Primary Groq (\${groqErr}) & Backup Gemini (\${thisErr}) both failed — configure API keys in .env\`);`
  : `  throw new Error(\`GROQ_AI_PARSE_ERROR: \${thisErr}\`);`
}
}

let raw = '{}';
${provider === 'Groq'
  ? "try { raw = itemJson?.choices?.[0]?.message?.content || '{}'; } catch { raw = '{}'; }"
  : "try { raw = itemJson?.candidates?.[0]?.content?.parts?.[0]?.text || '{}'; } catch { raw = '{}'; }"
}
raw = raw.replace(/^\`\`\`json\\s*/i, '').replace(/^\`\`\`\\s*/i, '').replace(/\\s*\`\`\`$/i, '').trim();

let ai = {};
let parseFailed = false;
try {
  ai = JSON.parse(raw);
  if (!ai.alert_verdict) throw new Error('Missing mandatory alert_verdict');
} catch {
  parseFailed = true;
  ai = {
    alert_summary: \`[PARSE ERROR] \${_e.alert.rule_desc}\`,
    attack_type: null,
    alert_verdict: 'NEEDS_INVESTIGATION',
    confidence: 'LOW',
    incident_severity: 'HIGH',
    risk_score: 50,
    mitre_attack: { tactics: _e.alert?.mitre?.tactic || [], techniques: _e.alert?.mitre?.id || [], sub_techniques: [] },
    ioc_analysis: { malicious_ips: [], malicious_domains: [], malicious_hashes: [], suspicious_urls: [], ioc_verdict: 'unknown' },
    false_positive_indicators: [],
    analysis: \`AI JSON parse fallback (\${provider}). TI verdict: \${_e.threat_intel?.summary?.verdict}. Score: \${_e.threat_intel?.summary?.score}. Manual review required.\`,
    investigation_timeline: ['Step 1 — Manual triage required', 'Step 2 — Review execution telemetry'],
    affected_assets: [_e.host.agent_name],
    recommended_actions: ['P0 — Manual triage — AI structured parse failed'],
    detection_improvements: [],
    threat_actor_profile: null,
    zero_day_indicators: [],
    analyst_notes: \`Raw LLM output snippet: \${raw.slice(0, 300)}\`
  };
}

_e.ai_analysis = ai;
_e.timeline.ai_completed_at = new Date().toISOString();

const lvl = _e.alert.rule_level || 0;
let tier = 'low';
if (lvl >= 12) tier = 'critical';
else if (lvl >= 9) tier = 'high';
else if (lvl >= 6) tier = 'medium';
if (ai.incident_severity === 'CRITICAL' && tier !== 'critical') tier = 'critical';
if (ai.incident_severity === 'HIGH' && tier === 'low') tier = 'medium';

_e.severity_tier = tier;
_e.is_malicious = _e.threat_intel?.summary?.verdict === 'malicious' || ai.alert_verdict === 'TRUE_POSITIVE';

const AUDIT = {
  alert_id: _e.alert_id,
  pipeline: _e.pipeline,
  host: { ..._e.host },
  alert: {
    rule_id: _e.alert.rule_id,
    rule_desc: _e.alert.rule_desc,
    rule_level: _e.alert.rule_level,
    timestamp: _e.alert.timestamp,
    mitre: _e.alert.mitre,
    cmdline: _e.alert.cmdline || _e.sysmon_process?.command_line || null
  },
  iocs: { ..._e.iocs },
  threat_intel: {
    verdict: _e.threat_intel?.summary?.verdict,
    score: _e.threat_intel?.summary?.score,
    flagged: _e.threat_intel?.summary?.flagged,
    engines: _e.threat_intel?.engines,
    ip_rep: _e.threat_intel?.ip_rep,
    domain_rep: _e.threat_intel?.domain_rep,
    hash_rep: _e.threat_intel?.hash_rep
  },
  analysis: {
    verdict: ai.alert_verdict,
    confidence: ai.confidence,
    severity: ai.incident_severity,
    risk_score: ai.risk_score || 0,
    attack_type: ai.attack_type,
    summary: ai.alert_summary,
    detail: ai.analysis,
    mitre_mapped: ai.mitre_attack || {},
    ioc_verdict: ai.ioc_analysis || {},
    timeline: ai.investigation_timeline || [],
    assets: ai.affected_assets || [],
    actions: ai.recommended_actions || [],
    improvements: ai.detection_improvements || [],
    fp_indicators: ai.false_positive_indicators || [],
    threat_actor: ai.threat_actor_profile || null,
    zero_day: ai.zero_day_indicators || [],
    analyst_notes: ai.analyst_notes || null
  },
  response: {
    severity_tier: tier,
    is_malicious: _e.is_malicious,
    parse_failed: parseFailed
  },
  dedup: {
    is_burst_flush: _e._dedup?.is_burst_flush ?? false,
    is_first: _e._dedup?.is_first ?? true,
    attack_pattern: _e._dedup?.attack_pattern || null,
    attempt_count: _e._dedup?.attempt_count || 1,
    unique_src_ips: _e._dedup?.unique_src_ips || [],
    burst_duration_s: _e._dedup?.burst_duration_s || null,
    rate_per_min: _e._dedup?.rate_per_min || null,
    flush_trigger: _e._dedup?.flush_trigger || null,
    reason: _e._dedup?.reason || null
  },
  ai_provider: '${provider}',
  ai_model: ${provider === 'Groq'
    ? "($input.item.json?.model || 'llama-3.3-70b-versatile')"
    : "($input.item.json?.modelVersion || 'gemini-2.5-flash-lite')"
  },
  failover_used: ${provider === 'Gemini' ? 'true' : 'false'},
  tokens_used: ${provider === 'Groq'
    ? "($input.item.json?.usage?.total_tokens || 0)"
    : "($input.item.json?.usageMetadata?.totalTokenCount || 0)"
  },
  response_ms: ${provider === 'Groq'
    ? "Math.round(($input.item.json?.usage?.total_time || 0) * 1000)"
    : "(Date.now() - new Date(_e.timeline.received_at).getTime())"
  },
  timeline: {
    ..._e.timeline,
    total_ms: Date.now() - new Date(_e.timeline.received_at).getTime()
  }
};

return [{ json: { _e, AUDIT } }];`;

const ENTERPRISE_SUMMARIZER_CODE = `// ═══════════════════════════════════════════════════════════════════════════════
// SOC ENTERPRISE ALERT SUMMARIZER v6 (Slack Block Kit + Jira + Linear + Email)
// Engineered by Akash Jadon (https://akashworks.online)
// ═══════════════════════════════════════════════════════════════════════════════
const _e = $input.item.json._e;
const AUDIT = $input.item.json.AUDIT;
const ai = _e.ai_analysis || {};
const ti = _e.threat_intel || {};
const host = _e.host || {};
const alert = _e.alert || {};
const iocs = _e.iocs || {};
const net = _e.network || {};
const tl = AUDIT.timeline || _e.timeline || {};

const safe = (v, fallback = 'N/A') => (v !== undefined && v !== null && v !== '') ? v : fallback;
const arr = (v) => Array.isArray(v) && v.length > 0 ? v : null;

const totalSec = tl.total_ms ? Math.round(tl.total_ms / 1000) : null;
const duration = totalSec !== null ? \`\${tl.total_ms}ms (\${totalSec}s)\` : 'N/A';

const dedup = _e._dedup || {};
const isBurst = dedup.is_burst_flush ?? false;
const attackPat = dedup.attack_pattern || null;
const burstIPs = dedup.unique_src_ips || [];
const attemptCnt = dedup.attempt_count || 1;

const mitreTechs = arr(ai.mitre_attack?.techniques) || arr(alert.mitre?.id) || [];
const mitreTactics = arr(ai.mitre_attack?.tactics) || arr(alert.mitre?.tactic) || [];
const actions = arr(ai.recommended_actions) || ['P0 — Review incident telemetry immediately'];

const shouldCreateTicket = ['TRUE_POSITIVE', 'NEEDS_INVESTIGATION'].includes(ai.alert_verdict) || Boolean(_e.is_malicious);

const jiraPriorityMap = {
  CRITICAL: 'Highest',
  HIGH: 'High',
  MEDIUM: 'Medium',
  LOW: 'Low',
  INFORMATIONAL: 'Lowest'
};
const linearPriorityMap = {
  CRITICAL: 1,
  HIGH: 2,
  MEDIUM: 3,
  LOW: 4,
  INFORMATIONAL: 0
};

const sevUpper = (ai.incident_severity || _e.severity_tier || 'MEDIUM').toUpperCase();
const burstTag = isBurst ? \`[BURST:\${attackPat}] \` : '';
const titleLine = \`\${burstTag}[\${sevUpper}][Risk:\${safe(ai.risk_score, 0)}] \${safe(ai.attack_type || alert.rule_desc)} on \${safe(host.agent_name)}\`;

// Build executive plaintext summary
const summary = [
  \`SOC L2 ENTERPRISE INCIDENT TRIAGE REPORT\`,
  '═'.repeat(64),
  \`Alert ID     : \${safe(_e.alert_id)}\`,
  \`Rule         : \${safe(alert.rule_id)} (Level \${safe(alert.rule_level)}) — \${safe(alert.rule_desc)}\`,
  \`Host         : \${safe(host.agent_name)} (\${safe(host.agent_ip)}) | Env: \${safe(host.labels?.environment)}\`,
  \`Source Net   : \${safe(net.src_ip)}:\${safe(net.src_port)} | Proto: \${safe(net.protocol)}\`,
  \`Verdict      : \${safe(ai.alert_verdict)} | Severity: \${sevUpper} | Risk: \${safe(ai.risk_score, 0)}/100 | Confidence: \${safe(ai.confidence)}\`,
  \`TI Corrob    : \${safe(ti.summary?.verdict).toUpperCase()} (Score: \${safe(ti.summary?.score, 0)}) | OK=\${safe(ti.summary?.engines_ok, 0)} Err=\${safe(ti.summary?.engines_error, 0)}\`,
  \`AI Engine    : \${safe(AUDIT.ai_provider)} / \${safe(AUDIT.ai_model)} (Failover: \${AUDIT.failover_used ? 'YES' : 'NO'})\`,
  isBurst ? \`Burst Info   : \${attackPat} — \${attemptCnt} attempts from \${burstIPs.join(', ')}\` : null,
  \`MITRE ATT&CK : Tactics=[\${mitreTactics.join(', ')}] Techniques=[\${mitreTechs.join(', ')}]\`,
  \`IOCs         : IPs=\${JSON.stringify(iocs.ips || [])} Hashes=\${JSON.stringify(iocs.hashes || [])} URLs=\${JSON.stringify(iocs.urls || [])}\`,
  \`Analysis     : \${safe(ai.analysis)}\`,
  \`Playbook     :\`,
  ...actions.map(a => \`  • \${a}\`),
  \`Timeline     : Total=\${duration} | Tokens=\${safe(AUDIT.tokens_used, 0)}\`,
  '─'.repeat(64),
  \`Engineered by Akash Jadon (https://akashworks.online)\`
].filter(Boolean).join('\\n');

// Build Slack Block Kit Payload
const sevColorIcon = sevUpper === 'CRITICAL' ? '🚨' : sevUpper === 'HIGH' ? '🔴' : sevUpper === 'MEDIUM' ? '🟡' : '🟢';
const slackPayload = {
  username: 'SOC L2 SOAR Sentinel',
  icon_emoji: ':shield:',
  text: \`\${sevColorIcon} \${titleLine}\`,
  blocks: [
    {
      type: 'header',
      text: { type: 'plain_text', text: \`\${sevColorIcon} \${titleLine.slice(0, 145)}\`, emoji: true }
    },
    {
      type: 'section',
      fields: [
        { type: 'mrkdwn', text: \`*Verdict:*\\n\\\`\${safe(ai.alert_verdict)}\\\` (\${safe(ai.confidence)})\` },
        { type: 'mrkdwn', text: \`*Risk & Severity:*\\n*\${safe(ai.risk_score, 0)}/100* (\${sevUpper})\` },
        { type: 'mrkdwn', text: \`*Target Endpoint:*\\n\\\`\${safe(host.agent_name)}\\\` (\${safe(host.agent_ip)})\` },
        { type: 'mrkdwn', text: \`*AI Engine:*\\n\${safe(AUDIT.ai_provider)} (\${safe(AUDIT.ai_model)})\${AUDIT.failover_used ? ' ⚡Failover' : ''}\` }
      ]
    },
    ...(isBurst ? [{
      type: 'section',
      text: { type: 'mrkdwn', text: \`⚡ *BURST DETECTED (\${attackPat}):* \${attemptCnt} events across \${burstIPs.length} IPs (\\\`\${burstIPs.slice(0, 4).join(', ')}\\\`)\` }
    }] : []),
    {
      type: 'section',
      text: { type: 'mrkdwn', text: \`*Analyst Briefing:*\\n\${safe(ai.analysis)}\` }
    },
    {
      type: 'section',
      fields: [
        { type: 'mrkdwn', text: \`*MITRE ATT&CK:*\\n\${mitreTechs.join(', ') || 'None'}\` },
        { type: 'mrkdwn', text: \`*Threat Intel:*\\n\${safe(ti.summary?.verdict).toUpperCase()} (Score \${safe(ti.summary?.score, 0)})\` }
      ]
    },
    {
      type: 'section',
      text: { type: 'mrkdwn', text: \`*Containment Playbook (P0–P3):*\\n\` + actions.map(a => \`• \${a}\`).join('\\n') }
    },
    {
      type: 'context',
      elements: [
        { type: 'mrkdwn', text: \`Alert ID: \\\`\${_e.alert_id}\\\` | Latency: \${duration} | Architected by <https://akashworks.online|Akash Jadon>\` }
      ]
    }
  ]
};

// Build Jira REST v3 Issue Payload
const jiraPayload = {
  fields: {
    project: { key: $env.JIRA_PROJECT_KEY || 'SEC' },
    summary: titleLine.slice(0, 250),
    issuetype: { name: $env.JIRA_ISSUE_TYPE || 'Incident' },
    priority: { name: jiraPriorityMap[sevUpper] || 'Medium' },
    labels: ['soc-soar', \`rule-\${alert.rule_id}\`, ...mitreTechs.slice(0, 5)],
    description: {
      type: 'doc',
      version: 1,
      content: [
        { type: 'paragraph', content: [{ type: 'text', text: summary }] }
      ]
    }
  }
};

// Build Linear GraphQL Payload
const linearPayload = {
  query: \`mutation IssueCreate($input: IssueCreateInput!) { issueCreate(input: $input) { success issue { id identifier url title } } }\`,
  variables: {
    input: {
      teamId: $env.LINEAR_TEAM_ID || 'soc-secops-team',
      title: titleLine.slice(0, 200),
      description: '\`\`\`text\\n' + summary + '\\n\`\`\`',
      priority: linearPriorityMap[sevUpper] ?? 2
    }
  }
};

return [{
  json: {
    summary,
    slackPayload,
    jiraPayload,
    linearPayload,
    shouldCreateTicket,
    emailSubject: titleLine,
    _e,
    AUDIT
  }
}];`;

// ─────────────────────────────────────────────────────────────────────────────
// 1. UPDATE BASELINE WORKFLOW (BUG-FIXED TELEGRAM VERSION, ZERO HARDCODED KEYS)
// ─────────────────────────────────────────────────────────────────────────────
function buildFixedBaseline() {
  const wf = JSON.parse(JSON.stringify(orig));
  wf.name = 'SOC L2 SIEM-n8n Pipeline (Audited & Fixed Baseline)';
  wf.settings = { executionOrder: 'v1' };

  const setNodeCode = (name, jsCode, mode = 'runOnceForEachItem') => {
    const n = wf.nodes.find(x => x.name === name);
    if (n) {
      n.parameters.jsCode = jsCode;
      n.parameters.mode = mode;
    }
  };

  setNodeCode('Enrich Alert', ENRICH_ALERT_CODE, 'runOnceForEachItem');
  setNodeCode('Alert Dedup Gate', DEDUP_GATE_CODE, 'runOnceForEachItem');
  setNodeCode('C — Extract IOCs', EXTRACT_IOCS_CODE, 'runOnceForEachItem');
  setNodeCode('C — Label AbuseIPDB', LABEL_ABUSE_CODE, 'runOnceForEachItem');
  setNodeCode('C — Label VT IP', LABEL_VT_IP_CODE, 'runOnceForEachItem');
  setNodeCode('C — Label VT Hash', LABEL_VT_HASH_CODE, 'runOnceForEachItem');
  setNodeCode('C — Label OTX', LABEL_OTX_CODE, 'runOnceForEachItem');
  setNodeCode('C — Label Hybrid', LABEL_HYBRID_CODE, 'runOnceForEachItem');
  setNodeCode('C — Aggregate TI', origAggNode.parameters.jsCode, 'runOnceForAllItems');
  setNodeCode('C — Parse AI + Build AUDIT_1', buildUnifiedAuditCode('Groq'), 'runOnceForEachItem');
  setNodeCode('Parse AI Fallback Response2', buildUnifiedAuditCode('Gemini'), 'runOnceForEachItem');
  setNodeCode('C — SOC Alert Summarizer2', wf.nodes.find(x => x.name === 'C — SOC Alert Summarizer2').parameters.jsCode, 'runOnceForEachItem');
  setNodeCode('Result benchmarker', origBenchNode.parameters.jsCode, 'runOnceForEachItem');

  // Fix Hybrid Analysis URL & required Falcon Sandbox User-Agent header
  const hybNode = wf.nodes.find(n => n.name === 'C — TI Hybrid Analysis1');
  if (hybNode) {
    hybNode.parameters.url = "=https://www.hybrid-analysis.com/api/v2/overview/{{ $('C — Extract IOCs').first().json._e.iocs.hashes[0] || '0000000000000000000000000000000000000000000000000000000000000000' }}";
    hybNode.parameters.sendHeaders = true;
    hybNode.parameters.headerParameters = {
      parameters: [
        { name: 'User-Agent', value: 'Falcon Sandbox' },
        { name: 'Accept', value: 'application/json' }
      ]
    };
    hybNode.credentials = { httpHeaderAuth: { id: 'hybrid-analysis-cred', name: 'Hybrid Analysis API' } };
  }

  // Fix credential bindings & eliminate hardcoded keys
  const credMap = {
    'C — TI AbuseIPDB': { httpHeaderAuth: { id: 'abuseipdb-cred', name: 'AbuseIPDB Header Auth' } },
    'C — TI VT IP': { virusTotalApi: { id: 'vt-cred', name: 'VirusTotal API' } },
    'C — TI VT Hash': { virusTotalApi: { id: 'vt-cred', name: 'VirusTotal API' } },
    'C — TI OTX': { alienVaultApi: { id: 'otx-cred', name: 'AlienVault OTX API' } }
  };
  for (const [name, creds] of Object.entries(credMap)) {
    const n = wf.nodes.find(x => x.name === name);
    if (n) n.credentials = creds;
  }

  // Fix Groq node to use credential + env var instead of hardcoded key
  const groqNode = wf.nodes.find(n => n.name === 'C — AI Investigation Groq v2');
  if (groqNode) {
    groqNode.parameters.authentication = 'predefinedCredentialType';
    groqNode.parameters.nodeCredentialType = 'httpHeaderAuth';
    groqNode.credentials = { httpHeaderAuth: { id: 'groq-cred', name: 'Groq API Bearer Auth' } };
    groqNode.parameters.headerParameters = {
      parameters: [{ name: 'Content-Type', value: 'application/json' }]
    };
  }

  // Fix Telegram node to use env var instead of hardcoded <YOUR_BOT_TOKEN>
  const tgNode = wf.nodes.find(n => n.name === 'C — Send Telegram Alert');
  if (tgNode) {
    tgNode.parameters.url = "=https://api.telegram.org/bot{{ $env.TELEGRAM_BOT_TOKEN }}/sendMessage";
    tgNode.parameters.jsonBody = "={{ JSON.stringify({ chat_id: $env.TELEGRAM_CHAT_ID, text: $json.tgMessage.replace(/<[^>]*>/g, ''), parse_mode: 'HTML' }) }}";
  }

  // Fix Groq/Gemini broken Merge loop! Remove broken Merge, wire Split In Batches -> Wait -> Groq -> If directly!
  // Wait node inside SplitInBatches works cleanly with single item; simplify fallback SplitInBatches1 batchSize to 1
  const split1 = wf.nodes.find(n => n.name === 'Split In Batches1');
  if (split1) split1.parameters.batchSize = 1;

  // Wire directly without duplicate-item Merge bug
  wf.connections['C — Aggregate TI'] = {
    main: [[{ node: 'Split In Batches', type: 'main', index: 0 }]]
  };
  wf.connections['Split In Batches'] = {
    main: [
      [{ node: 'If (True when Main AI fail)', type: 'main', index: 0 }],
      [{ node: 'C — AI Investigation Groq v2', type: 'main', index: 0 }]
    ]
  };
  delete wf.connections['Merge'];
  wf.nodes = wf.nodes.filter(n => n.name !== 'Merge');

  // Fix If (True when Main AI fail) check to handle single item
  const ifFail = wf.nodes.find(n => n.name === 'If (True when Main AI fail)');
  if (ifFail) {
    ifFail.parameters.conditions.conditions[0].leftValue = "={{ ($json.error || !$json.choices || !$json.choices.length) ? 'problem' : 'ok' }}";
  }

  // Fix Split In Batches1 -> Direct to AI Investigation gemini-2.5-flash (clean single item)
  const editFields = wf.nodes.find(n => n.name === 'Edit Fields');
  if (editFields) {
    editFields.parameters.jsonOutput = "={{ { \"_e\": $('C — Aggregate TI').first().json._e } }}";
  }
  wf.connections['Split In Batches1'] = {
    main: [
      [{ node: 'Parse AI Fallback Response2', type: 'main', index: 0 }],
      [{ node: 'Edit Fields', type: 'main', index: 0 }]
    ]
  };
  wf.connections['Wait1'] = {
    main: [[{ node: 'Split In Batches1', type: 'main', index: 0 }]]
  };
  delete wf.connections['Code in JavaScript'];
  wf.nodes = wf.nodes.filter(n => n.name !== 'Code in JavaScript');

  return wf;
}

// ─────────────────────────────────────────────────────────────────────────────
// 2. BUILD UPGRADED ENTERPRISE SOAR WORKFLOW (SLACK + JIRA + LINEAR + DLQ)
// ─────────────────────────────────────────────────────────────────────────────
function buildEnterpriseSOAR() {
  const base = buildFixedBaseline();
  const groqPromptBody = origGroqNode.parameters.jsonBody.replace(/MITRE \(Wazuh\)/g, 'MITRE (SIEM)');
  const geminiPromptBody = origGeminiNode.parameters.jsonBody.replace(/MITRE \(Wazuh\)/g, 'MITRE (SIEM)');

  const nodes = [
    {
      id: 'ent-webhook-critical',
      name: 'Webhook Critical',
      type: 'n8n-nodes-base.webhook',
      typeVersion: 2,
      position: [-2100, 1200],
      parameters: {
        httpMethod: 'POST',
        path: 'soc-ingest',
        responseMode: 'responseNode',
        options: {}
      }
    },
    {
      id: 'ent-ack-siem',
      name: 'C — ACK Security Ingress',
      type: 'n8n-nodes-base.respondToWebhook',
      typeVersion: 1.1,
      position: [-1860, 1200],
      parameters: {
        respondWith: 'json',
        responseBody: '={{ JSON.stringify({ status: "received", pipeline: "critical", execution_id: $execution.id, ts: $now.toISO() }) }}',
        options: { responseCode: 200 }
      }
    },
    {
      id: 'ent-enrich-alert',
      name: 'Enrich Alert',
      type: 'n8n-nodes-base.code',
      typeVersion: 2,
      position: [-1620, 1200],
      parameters: { mode: 'runOnceForEachItem', jsCode: ENRICH_ALERT_CODE }
    },
    {
      id: 'ent-dedup-gate',
      name: 'Alert Dedup Gate',
      type: 'n8n-nodes-base.code',
      typeVersion: 2,
      position: [-1380, 1200],
      parameters: { mode: 'runOnceForEachItem', jsCode: DEDUP_GATE_CODE }
    },
    {
      id: 'ent-extract-iocs',
      name: 'C — Extract IOCs',
      type: 'n8n-nodes-base.code',
      typeVersion: 2,
      position: [-1140, 1200],
      parameters: { mode: 'runOnceForEachItem', jsCode: EXTRACT_IOCS_CODE }
    },
    // 5 Parallel Threat Intel Engines (Strict Credentials + Configurable $env Base URLs)
    {
      id: 'ent-ti-abuseipdb',
      name: 'C — TI AbuseIPDB',
      type: 'n8n-nodes-base.httpRequest',
      typeVersion: 4.2,
      onError: 'continueRegularOutput',
      position: [-860, 820],
      credentials: { httpHeaderAuth: { id: 'abuseipdb-cred', name: 'AbuseIPDB Header Auth' } },
      parameters: {
        url: "={{ ($env.ABUSEIPDB_BASE_URL || 'https://api.abuseipdb.com/api/v2') + '/check?ipAddress=' + ($('C — Extract IOCs').first().json._e.iocs.ips[0] || '192.0.2.1') + '&maxAgeInDays=90&verbose=true' }}",
        authentication: 'predefinedCredentialType',
        nodeCredentialType: 'httpHeaderAuth',
        sendHeaders: true,
        headerParameters: { parameters: [{ name: 'Accept', value: 'application/json' }] },
        options: { timeout: 8000 }
      }
    },
    {
      id: 'ent-label-abuseipdb',
      name: 'C — Label AbuseIPDB',
      type: 'n8n-nodes-base.code',
      typeVersion: 2,
      position: [-640, 820],
      parameters: { mode: 'runOnceForEachItem', jsCode: LABEL_ABUSE_CODE }
    },
    {
      id: 'ent-ti-vt-ip',
      name: 'C — TI VT IP',
      type: 'n8n-nodes-base.httpRequest',
      typeVersion: 4.2,
      onError: 'continueRegularOutput',
      position: [-860, 1000],
      credentials: { virusTotalApi: { id: 'vt-cred', name: 'VirusTotal API' } },
      parameters: {
        url: "={{ ($env.VT_BASE_URL || 'https://www.virustotal.com/api/v3') + '/ip_addresses/' + ($('C — Extract IOCs').first().json._e.iocs.ips[0] || '192.0.2.1') }}",
        authentication: 'predefinedCredentialType',
        nodeCredentialType: 'virusTotalApi',
        options: { timeout: 8000 }
      }
    },
    {
      id: 'ent-label-vt-ip',
      name: 'C — Label VT IP',
      type: 'n8n-nodes-base.code',
      typeVersion: 2,
      position: [-640, 1000],
      parameters: { mode: 'runOnceForEachItem', jsCode: LABEL_VT_IP_CODE }
    },
    {
      id: 'ent-ti-otx',
      name: 'C — TI OTX',
      type: 'n8n-nodes-base.httpRequest',
      typeVersion: 4.2,
      onError: 'continueRegularOutput',
      position: [-860, 1180],
      credentials: { alienVaultApi: { id: 'otx-cred', name: 'AlienVault OTX API' } },
      parameters: {
        url: "={{ ($env.OTX_BASE_URL || 'https://otx.alienvault.com/api/v1') + '/indicators/' + ($('C — Extract IOCs').first().json._e.iocs.urls[0] ? 'url/' + encodeURIComponent($('C — Extract IOCs').first().json._e.iocs.urls[0]) : $('C — Extract IOCs').first().json._e.iocs.domains[0] ? 'domain/' + $('C — Extract IOCs').first().json._e.iocs.domains[0] : $('C — Extract IOCs').first().json._e.iocs.ips[0] ? 'IPv4/' + $('C — Extract IOCs').first().json._e.iocs.ips[0] : 'domain/invalid.localhost') + '/general' }}",
        authentication: 'predefinedCredentialType',
        nodeCredentialType: 'alienVaultApi',
        options: { timeout: 8000 }
      }
    },
    {
      id: 'ent-label-otx',
      name: 'C — Label OTX',
      type: 'n8n-nodes-base.code',
      typeVersion: 2,
      position: [-640, 1180],
      parameters: { mode: 'runOnceForEachItem', jsCode: LABEL_OTX_CODE }
    },
    {
      id: 'ent-ti-vt-hash',
      name: 'C — TI VT Hash',
      type: 'n8n-nodes-base.httpRequest',
      typeVersion: 4.2,
      onError: 'continueRegularOutput',
      position: [-860, 1360],
      credentials: { virusTotalApi: { id: 'vt-cred', name: 'VirusTotal API' } },
      parameters: {
        url: "={{ ($env.VT_BASE_URL || 'https://www.virustotal.com/api/v3') + '/files/' + ($('C — Extract IOCs').first().json._e.iocs.hashes[0] || 'aabbccdd00000000000000000000000000000000000000000000000000000000') }}",
        authentication: 'predefinedCredentialType',
        nodeCredentialType: 'virusTotalApi',
        options: { timeout: 8000 }
      }
    },
    {
      id: 'ent-label-vt-hash',
      name: 'C — Label VT Hash',
      type: 'n8n-nodes-base.code',
      typeVersion: 2,
      position: [-640, 1360],
      parameters: { mode: 'runOnceForEachItem', jsCode: LABEL_VT_HASH_CODE }
    },
    {
      id: 'ent-ti-hybrid',
      name: 'C — TI Hybrid Analysis',
      type: 'n8n-nodes-base.httpRequest',
      typeVersion: 4.2,
      onError: 'continueRegularOutput',
      position: [-860, 1540],
      credentials: { httpHeaderAuth: { id: 'hybrid-analysis-cred', name: 'Hybrid Analysis API' } },
      parameters: {
        url: "={{ ($env.HYBRID_BASE_URL || 'https://www.hybrid-analysis.com/api/v2') + '/overview/' + ($('C — Extract IOCs').first().json._e.iocs.hashes[0] || 'aabbccdd00000000000000000000000000000000000000000000000000000000') }}",
        authentication: 'predefinedCredentialType',
        nodeCredentialType: 'httpHeaderAuth',
        sendHeaders: true,
        headerParameters: {
          parameters: [
            { name: 'User-Agent', value: 'Falcon Sandbox' },
            { name: 'Accept', value: 'application/json' }
          ]
        },
        options: { timeout: 10000 }
      }
    },
    {
      id: 'ent-label-hybrid',
      name: 'C — Label Hybrid',
      type: 'n8n-nodes-base.code',
      typeVersion: 2,
      position: [-640, 1540],
      parameters: { mode: 'runOnceForEachItem', jsCode: LABEL_HYBRID_CODE }
    },
    {
      id: 'ent-merge-ti',
      name: 'C — Merge TI Results',
      type: 'n8n-nodes-base.merge',
      typeVersion: 3.2,
      position: [-400, 1180],
      parameters: { numberInputs: 5 }
    },
    {
      id: 'ent-aggregate-ti',
      name: 'C — Aggregate TI',
      type: 'n8n-nodes-base.code',
      typeVersion: 2,
      position: [-180, 1180],
      parameters: { mode: 'runOnceForAllItems', jsCode: patchEnterpriseAggregateTI(origAggNode.parameters.jsCode) }
    },
    // Throttled Batch + Primary AI + Clean Failover
    {
      id: 'ent-split-ai',
      name: 'Split In Batches (AI Throttle)',
      type: 'n8n-nodes-base.splitInBatches',
      typeVersion: 3,
      position: [40, 1180],
      parameters: { batchSize: 1, options: {} }
    },
    {
      id: 'ent-wait-ai',
      name: 'Wait (Rate Limit Guard)',
      type: 'n8n-nodes-base.wait',
      typeVersion: 1.1,
      position: [260, 1020],
      parameters: { amount: "={{ Number($env.AI_THROTTLE_WAIT_S ?? 2) }}" }
    },
    {
      id: 'ent-ai-groq',
      name: 'C — AI Investigation Groq',
      type: 'n8n-nodes-base.httpRequest',
      typeVersion: 4.2,
      onError: 'continueRegularOutput',
      position: [480, 1020],
      credentials: { httpHeaderAuth: { id: 'groq-cred', name: 'Groq API Bearer Auth' } },
      parameters: {
        method: 'POST',
        url: "={{ $env.GROQ_API_URL || 'https://api.groq.com/openai/v1/chat/completions' }}",
        authentication: 'predefinedCredentialType',
        nodeCredentialType: 'httpHeaderAuth',
        sendHeaders: true,
        headerParameters: { parameters: [{ name: 'Content-Type', value: 'application/json' }] },
        sendBody: true,
        specifyBody: 'json',
        jsonBody: groqPromptBody,
        options: { timeout: 60000 }
      }
    },
    {
      id: 'ent-if-ai-fail',
      name: 'If (Main AI Failed)',
      type: 'n8n-nodes-base.if',
      typeVersion: 2.2,
      position: [720, 1180],
      parameters: {
        conditions: {
          options: { caseSensitive: true, leftValue: '', typeValidation: 'strict', version: 2 },
          conditions: [{
            id: 'ai-failover-check',
            leftValue: "={{ ($json.error || !$json.choices || !$json.choices.length) ? 'problem' : 'ok' }}",
            rightValue: 'problem',
            operator: { type: 'string', operation: 'equals', name: 'filter.operator.equals' }
          }],
          combinator: 'and'
        },
        options: {}
      }
    },
    {
      id: 'ent-parse-groq',
      name: 'C — Parse AI + Build AUDIT',
      type: 'n8n-nodes-base.code',
      typeVersion: 2,
      position: [980, 1320],
      parameters: { mode: 'runOnceForEachItem', jsCode: buildUnifiedAuditCode('Groq') }
    },
    // Failover Branch (Gemini 2.5 Flash Lite)
    {
      id: 'ent-split-fallback',
      name: 'Split In Batches (Fallback Throttle)',
      type: 'n8n-nodes-base.splitInBatches',
      typeVersion: 3,
      position: [980, 960],
      parameters: { batchSize: 1, options: {} }
    },
    {
      id: 'ent-restore-e-fallback',
      name: 'Restore Alert Telemetry',
      type: 'n8n-nodes-base.set',
      typeVersion: 3.4,
      position: [1200, 820],
      parameters: { mode: 'raw', jsonOutput: "={{ { \"_e\": $('C — Aggregate TI').first().json._e } }}", options: {} }
    },
    {
      id: 'ent-ai-gemini',
      name: 'AI Investigation Gemini 2.5 Fallback',
      type: 'n8n-nodes-base.httpRequest',
      typeVersion: 4.2,
      onError: 'continueRegularOutput',
      position: [1420, 820],
      credentials: { googlePalmApi: { id: 'gemini-cred', name: 'Google Gemini API' } },
      parameters: {
        method: 'POST',
        url: "={{ $env.GEMINI_API_URL || 'https://generativelanguage.googleapis.com/v1beta/models/gemini-2.5-flash-lite:generateContent' }}",
        authentication: 'predefinedCredentialType',
        nodeCredentialType: 'googlePalmApi',
        sendBody: true,
        specifyBody: 'json',
        jsonBody: geminiPromptBody,
        options: { timeout: 60000 }
      }
    },
    {
      id: 'ent-wait-fallback',
      name: 'Wait (Fallback Guard)',
      type: 'n8n-nodes-base.wait',
      typeVersion: 1.1,
      position: [1640, 820],
      parameters: { amount: "={{ Number($env.AI_THROTTLE_WAIT_S ?? 2) }}" }
    },
    {
      id: 'ent-parse-gemini',
      name: 'C — Parse AI Fallback + Build AUDIT',
      type: 'n8n-nodes-base.code',
      typeVersion: 2,
      position: [1220, 1020],
      parameters: { mode: 'runOnceForEachItem', jsCode: buildUnifiedAuditCode('Gemini') }
    },
    // Enterprise Notification & Ticketing Stack (Slack + Jira + Linear + Benchmark CSV)
    {
      id: 'ent-summarizer',
      name: 'C — SOC Alert Summarizer v6 (Enterprise)',
      type: 'n8n-nodes-base.code',
      typeVersion: 2,
      position: [1480, 1180],
      parameters: { mode: 'runOnceForEachItem', jsCode: ENTERPRISE_SUMMARIZER_CODE }
    },
    {
      id: 'ent-slack-notify',
      name: 'E — Dispatch Slack SecOps',
      type: 'n8n-nodes-base.httpRequest',
      typeVersion: 4.2,
      onError: 'continueRegularOutput',
      position: [1760, 1020],
      credentials: { slackApi: { id: 'slack-cred', name: 'Slack SecOps Webhook / App' } },
      parameters: {
        method: 'POST',
        url: "={{ $env.SLACK_WEBHOOK_URL || 'https://hooks.slack.com/services/CONFIGURE/VIA/ENV' }}",
        authentication: 'predefinedCredentialType',
        nodeCredentialType: 'slackApi',
        sendBody: true,
        specifyBody: 'json',
        jsonBody: '={{ JSON.stringify($json.slackPayload) }}',
        options: { timeout: 8000 }
      }
    },
    {
      id: 'ent-if-ticket',
      name: 'If (Escalate Ticket)',
      type: 'n8n-nodes-base.if',
      typeVersion: 2.2,
      position: [1760, 1200],
      parameters: {
        conditions: {
          options: { caseSensitive: true, leftValue: '', typeValidation: 'strict', version: 2 },
          conditions: [{
            id: 'create-ticket-check',
            leftValue: '={{ $json.shouldCreateTicket }}',
            rightValue: true,
            operator: { type: 'boolean', operation: 'true', singleValue: true }
          }],
          combinator: 'and'
        },
        options: {}
      }
    },
    {
      id: 'ent-jira-ticket',
      name: 'E — Create Jira Incident',
      type: 'n8n-nodes-base.httpRequest',
      typeVersion: 4.2,
      onError: 'continueRegularOutput',
      position: [2040, 1100],
      credentials: { jiraSoftwareCloudApi: { id: 'jira-cred', name: 'Jira Software Cloud API' } },
      parameters: {
        method: 'POST',
        url: "={{ ($env.JIRA_BASE_URL || 'https://your-domain.atlassian.net') + '/rest/api/3/issue' }}",
        authentication: 'predefinedCredentialType',
        nodeCredentialType: 'jiraSoftwareCloudApi',
        sendBody: true,
        specifyBody: 'json',
        jsonBody: '={{ JSON.stringify($json.jiraPayload) }}',
        options: { timeout: 10000 }
      }
    },
    {
      id: 'ent-linear-ticket',
      name: 'E — Create Linear Issue',
      type: 'n8n-nodes-base.httpRequest',
      typeVersion: 4.2,
      onError: 'continueRegularOutput',
      position: [2040, 1280],
      credentials: { httpHeaderAuth: { id: 'linear-cred', name: 'Linear GraphQL API Key' } },
      parameters: {
        method: 'POST',
        url: "={{ $env.LINEAR_API_URL || 'https://api.linear.app/graphql' }}",
        authentication: 'predefinedCredentialType',
        nodeCredentialType: 'httpHeaderAuth',
        sendHeaders: true,
        headerParameters: { parameters: [{ name: 'Content-Type', value: 'application/json' }] },
        sendBody: true,
        specifyBody: 'json',
        jsonBody: '={{ JSON.stringify($json.linearPayload) }}',
        options: { timeout: 10000 }
      }
    },
    {
      id: 'ent-benchmarker',
      name: 'Result Benchmarker v4.2',
      type: 'n8n-nodes-base.code',
      typeVersion: 2,
      position: [1760, 1420],
      parameters: { mode: 'runOnceForEachItem', jsCode: origBenchNode.parameters.jsCode }
    },
    {
      id: 'ent-convert-csv',
      name: 'Convert to Audit CSV',
      type: 'n8n-nodes-base.convertToFile',
      typeVersion: 1.1,
      position: [2040, 1420],
      parameters: {
        operation: 'toText',
        sourceProperty: 'csvText',
        options: { fileName: 'soc_benchmark_audit.csv' }
      }
    },
    {
      id: 'ent-doc-header',
      name: 'DOC — Enterprise SOAR Overview',
      type: 'n8n-nodes-base.stickyNote',
      typeVersion: 1,
      position: [-2100, 740],
      parameters: {
        width: 560,
        height: 360,
        color: 5,
        content: "## 🛡️ ENTERPRISE SOC L2 SOAR PIPELINE (v2.0)\n\n**Architect:** Akash Jadon (https://akashworks.online)\n**Stack:** SIEM Telemetry → n8n → 5x Threat Intel → Groq/Gemini Failover → Slack + Jira + Linear + Audit CSV\n**Resilience:** Linked Error Trigger → PostgreSQL + Google Sheets Dead-Letter Sub-Workflow\n\nAll credentials stored strictly in n8n Credentials & `$env` variables (zero hardcoded secrets)."
      }
    }
  ];

  const connections = {
    'Webhook Critical': { main: [[{ node: 'C — ACK Security Ingress', type: 'main', index: 0 }]] },
    'C — ACK Security Ingress': { main: [[{ node: 'Enrich Alert', type: 'main', index: 0 }]] },
    'Enrich Alert': { main: [[{ node: 'Alert Dedup Gate', type: 'main', index: 0 }]] },
    'Alert Dedup Gate': { main: [[{ node: 'C — Extract IOCs', type: 'main', index: 0 }]] },
    'C — Extract IOCs': {
      main: [[
        { node: 'C — TI AbuseIPDB', type: 'main', index: 0 },
        { node: 'C — TI VT IP', type: 'main', index: 0 },
        { node: 'C — TI OTX', type: 'main', index: 0 },
        { node: 'C — TI VT Hash', type: 'main', index: 0 },
        { node: 'C — TI Hybrid Analysis', type: 'main', index: 0 }
      ]]
    },
    'C — TI AbuseIPDB': { main: [[{ node: 'C — Label AbuseIPDB', type: 'main', index: 0 }]] },
    'C — Label AbuseIPDB': { main: [[{ node: 'C — Merge TI Results', type: 'main', index: 0 }]] },
    'C — TI VT IP': { main: [[{ node: 'C — Label VT IP', type: 'main', index: 0 }]] },
    'C — Label VT IP': { main: [[{ node: 'C — Merge TI Results', type: 'main', index: 1 }]] },
    'C — TI OTX': { main: [[{ node: 'C — Label OTX', type: 'main', index: 0 }]] },
    'C — Label OTX': { main: [[{ node: 'C — Merge TI Results', type: 'main', index: 2 }]] },
    'C — TI VT Hash': { main: [[{ node: 'C — Label VT Hash', type: 'main', index: 0 }]] },
    'C — Label VT Hash': { main: [[{ node: 'C — Merge TI Results', type: 'main', index: 3 }]] },
    'C — TI Hybrid Analysis': { main: [[{ node: 'C — Label Hybrid', type: 'main', index: 0 }]] },
    'C — Label Hybrid': { main: [[{ node: 'C — Merge TI Results', type: 'main', index: 4 }]] },
    'C — Merge TI Results': { main: [[{ node: 'C — Aggregate TI', type: 'main', index: 0 }]] },
    'C — Aggregate TI': { main: [[{ node: 'Split In Batches (AI Throttle)', type: 'main', index: 0 }]] },
    'Split In Batches (AI Throttle)': {
      main: [
        [{ node: 'If (Main AI Failed)', type: 'main', index: 0 }],
        [{ node: 'Wait (Rate Limit Guard)', type: 'main', index: 0 }]
      ]
    },
    'Wait (Rate Limit Guard)': { main: [[{ node: 'C — AI Investigation Groq', type: 'main', index: 0 }]] },
    'C — AI Investigation Groq': { main: [[{ node: 'Split In Batches (AI Throttle)', type: 'main', index: 0 }]] },
    'If (Main AI Failed)': {
      main: [
        [{ node: 'Split In Batches (Fallback Throttle)', type: 'main', index: 0 }],
        [{ node: 'C — Parse AI + Build AUDIT', type: 'main', index: 0 }]
      ]
    },
    'Split In Batches (Fallback Throttle)': {
      main: [
        [{ node: 'C — Parse AI Fallback + Build AUDIT', type: 'main', index: 0 }],
        [{ node: 'Restore Alert Telemetry', type: 'main', index: 0 }]
      ]
    },
    'Restore Alert Telemetry': { main: [[{ node: 'AI Investigation Gemini 2.5 Fallback', type: 'main', index: 0 }]] },
    'AI Investigation Gemini 2.5 Fallback': { main: [[{ node: 'Wait (Fallback Guard)', type: 'main', index: 0 }]] },
    'Wait (Fallback Guard)': { main: [[{ node: 'Split In Batches (Fallback Throttle)', type: 'main', index: 0 }]] },
    'C — Parse AI + Build AUDIT': { main: [[{ node: 'C — SOC Alert Summarizer v6 (Enterprise)', type: 'main', index: 0 }]] },
    'C — Parse AI Fallback + Build AUDIT': { main: [[{ node: 'C — SOC Alert Summarizer v6 (Enterprise)', type: 'main', index: 0 }]] },
    'C — SOC Alert Summarizer v6 (Enterprise)': {
      main: [[
        { node: 'E — Dispatch Slack SecOps', type: 'main', index: 0 },
        { node: 'If (Escalate Ticket)', type: 'main', index: 0 },
        { node: 'Result Benchmarker v4.2', type: 'main', index: 0 }
      ]]
    },
    'If (Escalate Ticket)': {
      main: [
        [
          { node: 'E — Create Jira Incident', type: 'main', index: 0 },
          { node: 'E — Create Linear Issue', type: 'main', index: 0 }
        ],
        []
      ]
    },
    'Result Benchmarker v4.2': { main: [[{ node: 'Convert to Audit CSV', type: 'main', index: 0 }]] }
  };

  return {
    id: 'soc-enterprise-soar-v2',
    name: 'SOC L2 Enterprise SOAR Engine (Akash Jadon)',
    nodes,
    connections,
    active: true,
    settings: {
      executionOrder: 'v1',
      errorWorkflow: 'soc-error-dead-letter-subworkflow',
      saveManualExecutions: true
    },
    tags: [{ name: 'SOC' }, { name: 'Enterprise-SOAR' }, { name: 'Akash-Jadon' }],
    meta: {
      author: 'Akash Jadon',
      portfolio: 'https://akashworks.online',
      version: '2.0.0'
    }
  };
}

// ─────────────────────────────────────────────────────────────────────────────
// 3. BUILD ERROR TRIGGER -> DEAD-LETTER LOGGING SUB-WORKFLOW
// ─────────────────────────────────────────────────────────────────────────────
function buildDeadLetterWorkflow() {
  const DLQ_PARSER_CODE = `// ═══════════════════════════════════════════════════════════════════════════════
// DEAD-LETTER PAYLOAD EXTRACTOR (PostgreSQL + Google Sheets + Slack #soc-dlq-alerts)
// Engineered by Akash Jadon (https://akashworks.online)
// ═══════════════════════════════════════════════════════════════════════════════
const errInput = $input.item.json;
const exec = errInput.execution || {};
const wf = errInput.workflow || {};

const executionId = exec.id || \`dlq-exec-\${Date.now()}\`;
const workflowId = wf.id || 'soc-enterprise-soar-v2';
const workflowName = wf.name || 'SOC L2 Enterprise SOAR Engine';
const failedNode = exec.lastNodeExecuted || exec.error?.node?.name || 'UnknownNode';
const errorMessage = exec.error?.message || errInput.errorMessage || 'Unhandled pipeline exception';
const errorStack = exec.error?.stack || null;
const failedAt = new Date().toISOString();

const rawPayload = JSON.stringify(errInput.payload || exec.data || errInput);
const alertId = errInput.alert_id || errInput._e?.alert_id || null;
const ruleId = errInput.rule_id || errInput._e?.alert?.rule_id || null;

return [{
  json: {
    id: \`DLQ-\${Date.now()}-\${Math.floor(Math.random() * 1000)}\`,
    execution_id: executionId,
    workflow_id: workflowId,
    workflow_name: workflowName,
    failed_node: failedNode,
    error_message: errorMessage,
    error_stack: errorStack,
    alert_id: alertId,
    rule_id: ruleId,
    severity: 'DLQ_CRITICAL',
    retry_status: 'PENDING_RETRY',
    raw_payload: rawPayload,
    failed_at: failedAt,
    slackDlqPayload: {
      username: 'SOC Dead-Letter Monitor',
      icon_emoji: ':warning:',
      text: \`🚨 *SOC WORKFLOW FAILURE -> DEAD-LETTER QUEUE*\\n• *Workflow:* \${workflowName}\\n• *Failed Node:* \\\`\${failedNode}\\\`\\n• *Execution ID:* \\\`\${executionId}\\\`\\n• *Error:* \${errorMessage}\\n• *Persisted To:* PostgreSQL (\\\`soc_dead_letter_queue\\\`) & Audit Sheets\`
    }
  }
}];`;

  return {
    id: 'soc-error-dead-letter-subworkflow',
    name: 'SOC Error Trigger — Dead-Letter Queue Logger',
    nodes: [
      {
        id: 'dlq-error-trigger',
        name: 'Error Trigger',
        type: 'n8n-nodes-base.errorTrigger',
        typeVersion: 1,
        position: [-600, 300],
        parameters: {}
      },
      {
        id: 'dlq-parse-node',
        name: 'Parse Dead-Letter Payload',
        type: 'n8n-nodes-base.code',
        typeVersion: 2,
        position: [-340, 300],
        parameters: { mode: 'runOnceForEachItem', jsCode: DLQ_PARSER_CODE }
      },
      {
        id: 'dlq-postgres-insert',
        name: 'DLQ — Write to PostgreSQL',
        type: 'n8n-nodes-base.postgres',
        typeVersion: 2.5,
        onError: 'continueRegularOutput',
        position: [-40, 140],
        credentials: { postgres: { id: 'postgres-dlq-cred', name: 'SOC Postgres DLQ' } },
        parameters: {
          operation: 'insert',
          schema: { __rl: true, value: 'public', mode: 'list' },
          table: { __rl: true, value: 'soc_dead_letter_queue', mode: 'list' },
          columns: {
            mappingMode: 'defineBelow',
            value: {
              id: '={{ $json.id }}',
              execution_id: '={{ $json.execution_id }}',
              workflow_id: '={{ $json.workflow_id }}',
              workflow_name: '={{ $json.workflow_name }}',
              failed_node: '={{ $json.failed_node }}',
              error_message: '={{ $json.error_message }}',
              error_stack: '={{ $json.error_stack }}',
              alert_id: '={{ $json.alert_id }}',
              rule_id: '={{ $json.rule_id }}',
              severity: '={{ $json.severity }}',
              retry_status: '={{ $json.retry_status }}',
              raw_payload: '={{ $json.raw_payload }}',
              failed_at: '={{ $json.failed_at }}'
            }
          },
          options: {}
        }
      },
      {
        id: 'dlq-gsheets-append',
        name: 'DLQ — Append to Google Sheets',
        type: 'n8n-nodes-base.googleSheets',
        typeVersion: 4.5,
        onError: 'continueRegularOutput',
        position: [-40, 300],
        credentials: { googleSheetsOAuth2Api: { id: 'gsheets-dlq-cred', name: 'Google Sheets SOC Audit' } },
        parameters: {
          operation: 'append',
          documentId: { __rl: true, value: "={{ $env.DLQ_GOOGLE_SHEET_ID || 'CONFIGURE_SHEET_ID' }}", mode: 'id' },
          sheetName: { __rl: true, value: 'DLQ_Failed_Alerts', mode: 'name' },
          columns: {
            mappingMode: 'defineBelow',
            value: {
              DLQ_ID: '={{ $json.id }}',
              Execution_ID: '={{ $json.execution_id }}',
              Failed_Node: '={{ $json.failed_node }}',
              Error_Message: '={{ $json.error_message }}',
              Alert_ID: '={{ $json.alert_id }}',
              Failed_At: '={{ $json.failed_at }}',
              Raw_Payload: '={{ $json.raw_payload.slice(0, 1000) }}'
            }
          },
          options: {}
        }
      },
      {
        id: 'dlq-slack-alert',
        name: 'DLQ — Notify Slack #soc-dlq-alerts',
        type: 'n8n-nodes-base.httpRequest',
        typeVersion: 4.2,
        onError: 'continueRegularOutput',
        position: [-40, 460],
        credentials: { slackApi: { id: 'slack-cred', name: 'Slack SecOps Webhook / App' } },
        parameters: {
          method: 'POST',
          url: "={{ $env.SLACK_DLQ_WEBHOOK_URL || $env.SLACK_WEBHOOK_URL || 'https://hooks.slack.com/services/CONFIGURE/VIA/ENV' }}",
          authentication: 'predefinedCredentialType',
          nodeCredentialType: 'slackApi',
          sendBody: true,
          specifyBody: 'json',
          jsonBody: '={{ JSON.stringify($json.slackDlqPayload) }}',
          options: { timeout: 8000 }
        }
      },
      {
        id: 'dlq-doc-note',
        name: 'DOC — Dead-Letter Architecture',
        type: 'n8n-nodes-base.stickyNote',
        typeVersion: 1,
        position: [-600, 40],
        parameters: {
          width: 480,
          height: 200,
          color: 1,
          content: "## ⚠️ SOC DEAD-LETTER QUEUE SUB-WORKFLOW\n\nAutomatically captures any unhandled exception or malformed payload across the primary SOAR pipeline.\nPersists failure telemetry to **PostgreSQL** (`soc_dead_letter_queue`), **Google Sheets**, and alerts **Slack**.\nArchitected by Akash Jadon (https://akashworks.online)."
        }
      }
    ],
    connections: {
      'Error Trigger': { main: [[{ node: 'Parse Dead-Letter Payload', type: 'main', index: 0 }]] },
      'Parse Dead-Letter Payload': {
        main: [[
          { node: 'DLQ — Write to PostgreSQL', type: 'main', index: 0 },
          { node: 'DLQ — Append to Google Sheets', type: 'main', index: 0 },
          { node: 'DLQ — Notify Slack #soc-dlq-alerts', type: 'main', index: 0 }
        ]]
      }
    },
    active: true,
    settings: { executionOrder: 'v1' },
    meta: { author: 'Akash Jadon', portfolio: 'https://akashworks.online', version: '2.0.0' }
  };
}

const fixedBaseline = buildFixedBaseline();
const enterpriseSOAR = buildEnterpriseSOAR();
const deadLetterWF = buildDeadLetterWorkflow();

fs.writeFileSync(ORIG_PATH, JSON.stringify(fixedBaseline, null, 2));
fs.writeFileSync(ENT_PATH, JSON.stringify(enterpriseSOAR, null, 2));
fs.writeFileSync(DLQ_PATH, JSON.stringify(deadLetterWF, null, 2));

console.log('✓ Rebuilt:', ORIG_PATH);
console.log('✓ Created:', ENT_PATH);
console.log('✓ Created:', DLQ_PATH);
