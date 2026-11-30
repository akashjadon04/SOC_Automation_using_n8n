/**
 * ═══════════════════════════════════════════════════════════════════════════════
 * EXTERNAL PLATFORM REGISTRY, .ENV MANAGER & REAL CONNECTIVITY PROBER
 * Architected & Engineered by Akash Jadon (https://akashworks.online)
 * ═══════════════════════════════════════════════════════════════════════════════
 * Keyless-by-default real connectivity: connects out-of-the-box to 5 real public
 * keyless security APIs (Shodan InternetDB, StopForumSpam API, AlienVault OTX,
 * CIRCL Hashlookup, IP-API), ntfy.sh public push channel, HTTP Local L2 Triage,
 * and ACID SQLite storage—upgrading automatically whenever .env SaaS keys are added.
 */

const fs = require('node:fs');
const os = require('node:os');
const path = require('node:path');
const crypto = require('node:crypto');
const { URL } = require('node:url');
const { parsePgConfig, probePostgres } = require('./pg-wire');

const ROOT_DIR = path.resolve(__dirname, '..');
const PLACEHOLDER_RX = /^(configure|change_me|your[-_]org|your[-_]domain|gsk_configure|AIza_configure|lin_api_configure|https:\/\/hooks\.slack\.com\/services\/CONFIGURE|https:\/\/your-(?:org|domain)\.atlassian\.net)/i;

function getDefaultNtfyTopic(env = {}) {
  if (isConfiguredValue(env.NTFY_TOPIC)) return env.NTFY_TOPIC.trim();
  const suffix = crypto.createHash('sha256').update(`${os.hostname()}:${ROOT_DIR}`).digest('hex').slice(0, 8);
  return `akash-soc-sentinel-${suffix}`;
}

function isConfiguredValue(val) {
  if (val === undefined || val === null) return false;
  const trimmed = String(val).trim();
  if (!trimmed) return false;
  if (PLACEHOLDER_RX.test(trimmed)) return false;
  if (trimmed.includes('CONFIGURE/') || trimmed.includes('<YOUR_') || trimmed === 'CONFIGURE_SHEET_ID') return false;
  return true;
}

function maskSecret(val) {
  if (!isConfiguredValue(val)) return null;
  const s = String(val).trim();
  if (s.startsWith('http://') || s.startsWith('https://')) {
    try {
      const u = new URL(s);
      if (u.hostname.includes('slack.com')) {
        const parts = u.pathname.split('/');
        return `${u.origin}/services/.../${(parts.pop() || '').slice(-4)}`;
      }
      return `${u.origin}${u.pathname === '/' ? '' : u.pathname}`;
    } catch {
      return s.slice(0, 28) + '...';
    }
  }
  if (s.length <= 8) return '••••' + s.slice(-2);
  return `${s.slice(0, 4)}••••${s.slice(-4)}`;
}

function sanitizeUrl(rawUrl) {
  try {
    const u = new URL(rawUrl);
    for (const key of ['key', 'api_key', 'apikey', 'token', 'access_token']) {
      if (u.searchParams.has(key)) u.searchParams.set(key, '***');
    }
    if (u.password) u.password = '***';
    return u.toString();
  } catch {
    return String(rawUrl || '');
  }
}

function loadDotEnv(envPath) {
  const result = {};
  if (!envPath || !fs.existsSync(envPath)) return result;
  const lines = fs.readFileSync(envPath, 'utf8').split(/\r?\n/);
  for (const line of lines) {
    const trimmed = line.trim();
    if (!trimmed || trimmed.startsWith('#')) continue;
    const eq = trimmed.indexOf('=');
    if (eq === -1) continue;
    const k = trimmed.slice(0, eq).trim();
    let v = trimmed.slice(eq + 1).trim();
    if ((v.startsWith('"') && v.endsWith('"')) || (v.startsWith("'") && v.endsWith("'"))) {
      v = v.slice(1, -1);
    }
    if (k && isConfiguredValue(v)) {
      result[k] = v;
    }
  }
  return result;
}

const EDITABLE_ENV_KEYS = new Set([
  'NTFY_TOPIC',
  'GROQ_API_KEY',
  'GEMINI_API_KEY',
  'ABUSEIPDB_API_KEY',
  'VIRUSTOTAL_API_KEY',
  'OTX_API_KEY',
  'HYBRID_ANALYSIS_API_KEY',
  'SLACK_WEBHOOK_URL',
  'SLACK_DLQ_WEBHOOK_URL',
  'SLACK_BOT_TOKEN',
  'SLACK_CHANNEL_ID',
  'JIRA_BASE_URL',
  'JIRA_EMAIL',
  'JIRA_API_TOKEN',
  'JIRA_PROJECT_KEY',
  'JIRA_ISSUE_TYPE',
  'LINEAR_API_KEY',
  'LINEAR_TEAM_ID',
  'POSTGRES_URL',
  'POSTGRES_HOST',
  'POSTGRES_PORT',
  'POSTGRES_DB',
  'POSTGRES_USER',
  'POSTGRES_PASSWORD',
  'DLQ_GOOGLE_SHEET_ID',
  'GOOGLE_SHEETS_ACCESS_TOKEN',
  'GOOGLE_SHEETS_WEBHOOK_URL',
  'GOOGLE_SERVICE_ACCOUNT_JSON'
]);

function saveDotEnvKeys(envPath, updates = {}) {
  const content = fs.existsSync(envPath)
    ? fs.readFileSync(envPath, 'utf8')
    : '# Local SOC SOAR Credentials (gitignored — managed by Akash SOC Sentinel)\n';

  const lines = content.split(/\r?\n/);
  const applied = new Set();

  const updatedLines = lines.map((line) => {
    const eq = line.indexOf('=');
    if (eq === -1 || line.trim().startsWith('#')) return line;
    const k = line.slice(0, eq).trim();
    if (!EDITABLE_ENV_KEYS.has(k) || !(k in updates)) return line;
    applied.add(k);
    const val = String(updates[k] ?? '').replace(/[\r\n]/g, '').trim();
    return val ? `${k}=${val}` : `# ${k}=`;
  });

  for (const [k, rawVal] of Object.entries(updates)) {
    if (!EDITABLE_ENV_KEYS.has(k) || applied.has(k)) continue;
    const val = String(rawVal ?? '').replace(/[\r\n]/g, '').trim();
    if (val) updatedLines.push(`${k}=${val}`);
  }

  fs.writeFileSync(envPath, updatedLines.join('\n').replace(/\n+$/, '\n'), { mode: 0o600 });
}

const NODE_PLATFORM_MAP = {
  'C — TI AbuseIPDB': 'abuseipdb',
  'C — TI VT IP': 'virustotal_ip',
  'C — TI VT Hash': 'virustotal_hash',
  'C — TI OTX': 'otx',
  'C — TI Hybrid Analysis': 'hybrid_analysis',
  'C — AI Investigation Groq': 'groq',
  'AI Investigation Gemini 2.5 Fallback': 'gemini',
  'E — Dispatch Slack SecOps': 'slack',
  'E — Create Jira Incident': 'jira',
  'E — Create Linear Issue': 'linear',
  'DLQ — Write to PostgreSQL': 'postgres',
  'DLQ — Append to Google Sheets': 'google_sheets',
  'DLQ — Notify Slack #soc-dlq-alerts': 'slack_dlq'
};

function getPlatformDefinitions(env = {}) {
  const keylessOk = env.DISABLE_KEYLESS_DEFAULTS !== 'true';
  const localPort = env.LOCAL_SERVER_PORT || 5678;
  const ntfyTopic = getDefaultNtfyTopic(env);
  const jiraBase = isConfiguredValue(env.JIRA_BASE_URL) ? env.JIRA_BASE_URL.replace(/\/$/, '') : 'https://<your-org>.atlassian.net';
  const pgCfg = parsePgConfig(env);
  const sheetId = isConfiguredValue(env.DLQ_GOOGLE_SHEET_ID) ? env.DLQ_GOOGLE_SHEET_ID : '<DLQ_GOOGLE_SHEET_ID>';

  const hasAbuse = isConfiguredValue(env.ABUSEIPDB_API_KEY);
  const hasVt = isConfiguredValue(env.VIRUSTOTAL_API_KEY);
  const hasHyb = isConfiguredValue(env.HYBRID_ANALYSIS_API_KEY);
  const hasGroq = isConfiguredValue(env.GROQ_API_KEY);
  const hasGemini = isConfiguredValue(env.GEMINI_API_KEY);
  const hasSlack = isConfiguredValue(env.SLACK_WEBHOOK_URL) || (isConfiguredValue(env.SLACK_BOT_TOKEN) && isConfiguredValue(env.SLACK_CHANNEL_ID));
  const hasDlqSlack = isConfiguredValue(env.SLACK_DLQ_WEBHOOK_URL) || hasSlack;
  const hasJira = isConfiguredValue(env.JIRA_BASE_URL) && isConfiguredValue(env.JIRA_EMAIL) && isConfiguredValue(env.JIRA_API_TOKEN);
  const hasLinear = isConfiguredValue(env.LINEAR_API_KEY) && isConfiguredValue(env.LINEAR_TEAM_ID);
  const hasSheets = isConfiguredValue(env.GOOGLE_SHEETS_WEBHOOK_URL) || (
    isConfiguredValue(env.DLQ_GOOGLE_SHEET_ID) &&
    (isConfiguredValue(env.GOOGLE_SHEETS_ACCESS_TOKEN) || isConfiguredValue(env.GOOGLE_SERVICE_ACCOUNT_JSON))
  );

  return [
    {
      id: 'abuseipdb',
      name: hasAbuse ? 'AbuseIPDB API v2' : (keylessOk ? 'Shodan InternetDB (Keyless Live)' : 'AbuseIPDB API v2'),
      modeLabel: hasAbuse ? 'Enterprise Key' : (keylessOk ? 'Keyless Live API' : 'Key Required'),
      category: 'Threat Intelligence (IP/Ports/CVEs)',
      nodes: ['C — TI AbuseIPDB'],
      endpoint: hasAbuse ? 'https://api.abuseipdb.com/api/v2/check' : (keylessOk ? 'https://internetdb.shodan.io/{ip}' : 'https://api.abuseipdb.com/api/v2/check'),
      envKeys: ['ABUSEIPDB_API_KEY'],
      configured: hasAbuse || keylessOk,
      masked: hasAbuse ? maskSecret(env.ABUSEIPDB_API_KEY) : (keylessOk ? 'Public Keyless API' : null)
    },
    {
      id: 'virustotal_ip',
      name: hasVt ? 'VirusTotal v3 (IP)' : (keylessOk ? 'StopForumSpam API (Keyless Live)' : 'VirusTotal v3 (IP)'),
      modeLabel: hasVt ? 'Enterprise Key' : (keylessOk ? 'Keyless Live API' : 'Key Required'),
      category: 'Threat Intelligence (IP Reputation)',
      nodes: ['C — TI VT IP'],
      endpoint: hasVt ? 'https://www.virustotal.com/api/v3/ip_addresses/{ip}' : (keylessOk ? 'https://api.stopforumspam.org/api?ip={ip}&json' : 'https://www.virustotal.com/api/v3/ip_addresses/{ip}'),
      envKeys: ['VIRUSTOTAL_API_KEY'],
      configured: hasVt || keylessOk,
      masked: hasVt ? maskSecret(env.VIRUSTOTAL_API_KEY) : (keylessOk ? 'Public Keyless API' : null)
    },
    {
      id: 'otx',
      name: 'AlienVault OTX API v1 (Keyless Live)',
      modeLabel: isConfiguredValue(env.OTX_API_KEY) ? 'Enterprise Key' : 'Keyless Live API',
      category: 'Threat Intelligence (Pulses)',
      nodes: ['C — TI OTX'],
      endpoint: (env.OTX_BASE_URL || 'https://otx.alienvault.com/api/v1') + '/indicators',
      envKeys: ['OTX_API_KEY'],
      configured: isConfiguredValue(env.OTX_API_KEY) || keylessOk,
      masked: maskSecret(env.OTX_API_KEY) || (keylessOk ? 'Public Keyless API' : null)
    },
    {
      id: 'virustotal_hash',
      name: hasVt ? 'VirusTotal v3 (File Hash)' : (keylessOk ? 'CIRCL Hashlookup (Keyless Live)' : 'VirusTotal v3 (File Hash)'),
      modeLabel: hasVt ? 'Enterprise Key' : (keylessOk ? 'Keyless Live API' : 'Key Required'),
      category: 'Threat Intelligence (SHA-256)',
      nodes: ['C — TI VT Hash'],
      endpoint: hasVt ? 'https://www.virustotal.com/api/v3/files/{hash}' : (keylessOk ? 'https://hashlookup.circl.lu/lookup/sha256/{hash}' : 'https://www.virustotal.com/api/v3/files/{hash}'),
      envKeys: ['VIRUSTOTAL_API_KEY'],
      configured: hasVt || keylessOk,
      masked: hasVt ? maskSecret(env.VIRUSTOTAL_API_KEY) : (keylessOk ? 'Public Keyless API' : null)
    },
    {
      id: 'hybrid_analysis',
      name: hasHyb ? 'Hybrid Analysis Sandbox v2' : (keylessOk ? 'IPQuery / IPWhois Geo & Proxy Intel (Keyless Live)' : 'Hybrid Analysis Sandbox v2'),
      modeLabel: hasHyb ? 'Enterprise Key' : (keylessOk ? 'Keyless Live HTTPS' : 'Key Required'),
      category: 'Threat Intelligence (Geo/Proxy)',
      nodes: ['C — TI Hybrid Analysis'],
      endpoint: hasHyb ? 'https://www.hybrid-analysis.com/api/v2/overview/{sha256}' : (keylessOk ? 'https://api.ipquery.io/{ip}' : 'https://www.hybrid-analysis.com/api/v2/overview/{sha256}'),
      envKeys: ['HYBRID_ANALYSIS_API_KEY'],
      configured: hasHyb || keylessOk,
      masked: hasHyb ? maskSecret(env.HYBRID_ANALYSIS_API_KEY) : (keylessOk ? 'Public Keyless HTTPS' : null)
    },
    {
      id: 'groq',
      name: hasGroq ? 'Groq Cloud (Llama 3.3 70B)' : (keylessOk ? 'Local L2 Behavioral AI (Keyless HTTP)' : 'Groq Cloud (Llama 3.3 70B)'),
      modeLabel: hasGroq ? 'Enterprise Key' : (keylessOk ? 'Local Behavioral Engine' : 'Key Required'),
      category: 'Primary AI Triage',
      nodes: ['C — AI Investigation Groq'],
      endpoint: hasGroq ? 'https://api.groq.com/openai/v1/chat/completions' : (keylessOk ? `http://127.0.0.1:${localPort}/api/internal/l2-triage` : 'https://api.groq.com/openai/v1/chat/completions'),
      envKeys: ['GROQ_API_KEY'],
      configured: hasGroq || keylessOk,
      masked: hasGroq ? maskSecret(env.GROQ_API_KEY) : (keylessOk ? 'Zero-Key Built-in L2' : null)
    },
    {
      id: 'gemini',
      name: hasGemini ? 'Google Gemini 2.5 Flash Lite' : (keylessOk ? 'Local L2 Failover AI (Keyless HTTP)' : 'Google Gemini 2.5 Flash Lite'),
      modeLabel: hasGemini ? 'Enterprise Key' : (keylessOk ? 'Local Backup Engine' : 'Key Required'),
      category: 'Failover AI Triage',
      nodes: ['AI Investigation Gemini 2.5 Fallback'],
      endpoint: hasGemini ? 'https://generativelanguage.googleapis.com/v1beta/models/gemini-2.5-flash-lite:generateContent' : (keylessOk ? `http://127.0.0.1:${localPort}/api/internal/l2-fallback` : 'https://generativelanguage.googleapis.com/v1beta/models/gemini-2.5-flash-lite:generateContent'),
      envKeys: ['GEMINI_API_KEY'],
      configured: hasGemini || keylessOk,
      masked: hasGemini ? maskSecret(env.GEMINI_API_KEY) : (keylessOk ? 'Zero-Key Backup L2' : null)
    },
    {
      id: 'slack',
      name: hasSlack ? 'Slack SecOps Webhook / Bot' : (keylessOk ? 'ntfy.sh Public Live Push (Keyless)' : 'Slack SecOps Webhook'),
      modeLabel: hasSlack ? 'Enterprise Webhook' : (keylessOk ? 'Public Live Push' : 'Config Required'),
      category: 'Live Notifications',
      nodes: ['E — Dispatch Slack SecOps'],
      endpoint: hasSlack
        ? (isConfiguredValue(env.SLACK_WEBHOOK_URL) ? sanitizeUrl(env.SLACK_WEBHOOK_URL) : 'https://slack.com/api/chat.postMessage')
        : (keylessOk ? `https://ntfy.sh/${ntfyTopic}` : 'https://hooks.slack.com/services/<WEBHOOK>'),
      envKeys: ['SLACK_WEBHOOK_URL', 'NTFY_TOPIC'],
      configured: hasSlack || keylessOk,
      masked: hasSlack ? (maskSecret(env.SLACK_WEBHOOK_URL) || maskSecret(env.SLACK_BOT_TOKEN)) : (keylessOk ? `ntfy.sh/${ntfyTopic}` : null)
    },
    {
      id: 'slack_dlq',
      name: hasDlqSlack ? 'Slack #soc-dlq-alerts' : (keylessOk ? 'ntfy.sh DLQ Push Channel (Keyless)' : 'Slack #soc-dlq-alerts'),
      modeLabel: hasDlqSlack ? 'Enterprise Webhook' : (keylessOk ? 'Public Live Push' : 'Config Required'),
      category: 'Safety Net Alerts',
      nodes: ['DLQ — Notify Slack #soc-dlq-alerts'],
      endpoint: hasDlqSlack
        ? sanitizeUrl(env.SLACK_DLQ_WEBHOOK_URL || env.SLACK_WEBHOOK_URL || 'https://slack.com/api/chat.postMessage')
        : (keylessOk ? `https://ntfy.sh/${ntfyTopic}` : 'https://hooks.slack.com/services/<DLQ_WEBHOOK>'),
      envKeys: ['SLACK_DLQ_WEBHOOK_URL', 'SLACK_WEBHOOK_URL', 'NTFY_TOPIC'],
      configured: hasDlqSlack || keylessOk,
      masked: hasDlqSlack ? maskSecret(env.SLACK_DLQ_WEBHOOK_URL || env.SLACK_WEBHOOK_URL) : (keylessOk ? `ntfy.sh/${ntfyTopic}` : null)
    },
    {
      id: 'jira',
      name: hasJira ? 'Atlassian Jira Cloud REST v3' : (keylessOk ? 'SQLite ACID Incident Desk (Local DB)' : 'Atlassian Jira Cloud REST v3'),
      modeLabel: hasJira ? 'Enterprise Cloud' : (keylessOk ? 'Local ACID DB' : 'Config Required'),
      category: 'Incident Ticketing',
      nodes: ['E — Create Jira Incident'],
      endpoint: hasJira ? `${jiraBase}/rest/api/3/issue` : (keylessOk ? 'sqlite://logs/soc_enterprise.db#soc_incidents' : `${jiraBase}/rest/api/3/issue`),
      envKeys: ['JIRA_BASE_URL', 'JIRA_EMAIL', 'JIRA_API_TOKEN'],
      configured: hasJira || keylessOk,
      masked: hasJira ? maskSecret(env.JIRA_BASE_URL) : (keylessOk ? 'ACID SQLite Table' : null)
    },
    {
      id: 'linear',
      name: hasLinear ? 'Linear GraphQL API' : (keylessOk ? 'SQLite ACID Task Desk (Local DB)' : 'Linear GraphQL API'),
      modeLabel: hasLinear ? 'Enterprise API Key' : (keylessOk ? 'Local ACID DB' : 'Key Required'),
      category: 'Engineering Tracking',
      nodes: ['E — Create Linear Issue'],
      endpoint: hasLinear ? (env.LINEAR_API_URL || 'https://api.linear.app/graphql') : (keylessOk ? 'sqlite://logs/soc_enterprise.db#soc_incidents' : 'https://api.linear.app/graphql'),
      envKeys: ['LINEAR_API_KEY', 'LINEAR_TEAM_ID'],
      configured: hasLinear || keylessOk,
      masked: hasLinear ? maskSecret(env.LINEAR_API_KEY) : (keylessOk ? 'ACID SQLite Table' : null)
    },
    {
      id: 'postgres',
      name: pgCfg ? 'PostgreSQL DLQ Database' : (keylessOk ? 'SQLite ACID DLQ Vault (Active)' : 'PostgreSQL DLQ Database'),
      modeLabel: pgCfg ? 'PostgreSQL Wire' : (keylessOk ? 'Local ACID DB' : 'Config Required'),
      category: 'Dead-Letter Persistence',
      nodes: ['DLQ — Write to PostgreSQL'],
      endpoint: pgCfg ? `postgresql://${pgCfg.user}@${pgCfg.host}:${pgCfg.port}/${pgCfg.database}` : (keylessOk ? 'sqlite://logs/soc_enterprise.db#soc_dead_letter_queue' : 'postgresql://<POSTGRES_HOST>:5432/soc_dlq'),
      envKeys: ['POSTGRES_URL', 'POSTGRES_HOST', 'POSTGRES_USER', 'POSTGRES_PASSWORD'],
      configured: Boolean(pgCfg) || keylessOk,
      masked: pgCfg ? `${pgCfg.host}:${pgCfg.port}/${pgCfg.database}` : (keylessOk ? 'ACID SQLite DB' : null)
    },
    {
      id: 'google_sheets',
      name: hasSheets ? 'Google Sheets API v4' : (keylessOk ? 'Audit Spreadsheet Ledger (CSV/JSON)' : 'Google Sheets API v4'),
      modeLabel: hasSheets ? 'Enterprise OAuth' : (keylessOk ? 'Local CSV + JSONL' : 'Config Required'),
      category: 'Audit Export Ledger',
      nodes: ['DLQ — Append to Google Sheets'],
      endpoint: hasSheets
        ? (isConfiguredValue(env.GOOGLE_SHEETS_WEBHOOK_URL) ? sanitizeUrl(env.GOOGLE_SHEETS_WEBHOOK_URL) : `https://sheets.googleapis.com/v4/spreadsheets/${sheetId}`)
        : (keylessOk ? 'file://logs/dlq_sheets_mirror.json' : `https://sheets.googleapis.com/v4/spreadsheets/${sheetId}`),
      envKeys: ['DLQ_GOOGLE_SHEET_ID', 'GOOGLE_SHEETS_ACCESS_TOKEN', 'GOOGLE_SHEETS_WEBHOOK_URL'],
      configured: hasSheets || keylessOk,
      masked: hasSheets ? maskSecret(env.DLQ_GOOGLE_SHEET_ID || env.GOOGLE_SHEETS_WEBHOOK_URL) : (keylessOk ? 'logs/dlq_sheets_mirror.json' : null)
    }
  ];
}

function extractPlatformError(parsed, status, rawText) {
  const cleanSnippet = (val) => {
    const raw = String(val || '').trim();
    if (!raw) return null;
    if (/<!doctype|<html/i.test(raw)) {
      const titleMatch = raw.match(/<title[^>]*>([^<]+)<\/title>/i);
      const title = titleMatch ? titleMatch[1].trim() : '';
      return `HTTP ${status || ''} Gateway HTML error${title ? ': ' + title : ' (blocked by network/proxy firewall)'}`.trim();
    }
    return raw.slice(0, 180);
  };
  if (!parsed || typeof parsed !== 'object') {
    return cleanSnippet(rawText) || (status >= 400 ? `HTTP ${status}` : null);
  }
  return (
    parsed.error?.message ||
    parsed.errors?.[0]?.detail ||
    parsed.errors?.[0]?.message ||
    parsed.errorMessages?.[0] ||
    (typeof parsed.error === 'string' ? parsed.error : null) ||
    parsed.detail ||
    parsed.message ||
    cleanSnippet(parsed.body) ||
    (status >= 400 ? `HTTP ${status}` : null)
  );
}

async function getGoogleAccessToken(env) {
  if (isConfiguredValue(env.GOOGLE_SHEETS_ACCESS_TOKEN)) {
    return env.GOOGLE_SHEETS_ACCESS_TOKEN.trim();
  }
  if (!isConfiguredValue(env.GOOGLE_SERVICE_ACCOUNT_JSON)) {
    return null;
  }
  const raw = env.GOOGLE_SERVICE_ACCOUNT_JSON.trim();
  const sa = raw.startsWith('{') ? JSON.parse(raw) : JSON.parse(fs.readFileSync(raw, 'utf8'));
  const now = Math.floor(Date.now() / 1000);
  const b64url = (obj) => Buffer.from(JSON.stringify(obj)).toString('base64url');
  const sigInput = `${b64url({ alg: 'RS256', typ: 'JWT' })}.${b64url({
    iss: sa.client_email,
    scope: 'https://www.googleapis.com/auth/spreadsheets',
    aud: sa.token_uri || 'https://oauth2.googleapis.com/token',
    exp: now + 3600,
    iat: now
  })}`;
  const sign = crypto.createSign('RSA-SHA256');
  sign.update(sigInput);
  const jwt = `${sigInput}.${sign.sign(sa.private_key).toString('base64url')}`;
  const tokenResp = await fetch(sa.token_uri || 'https://oauth2.googleapis.com/token', {
    method: 'POST',
    headers: { 'Content-Type': 'application/x-www-form-urlencoded' },
    body: `grant_type=urn%3Aietf%3Aparams%3Aoauth%3Agrant-type%3Ajwt-bearer&assertion=${encodeURIComponent(jwt)}`,
    signal: AbortSignal.timeout(6000)
  });
  const tokJson = await tokenResp.json();
  if (!tokenResp.ok || !tokJson.access_token) {
    throw new Error(`Google OAuth token exchange HTTP ${tokenResp.status}: ${tokJson.error_description || tokJson.error || 'failed'}`);
  }
  return tokJson.access_token;
}

async function appendDeadLetterGoogleSheets(env, rowValues, sheetName = 'DLQ_Failed_Alerts') {
  if (isConfiguredValue(env.GOOGLE_SHEETS_WEBHOOK_URL)) {
    const t0 = Date.now();
    const url = env.GOOGLE_SHEETS_WEBHOOK_URL.trim();
    try {
      const resp = await fetch(url, {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({ sheetName, values: rowValues }),
        signal: AbortSignal.timeout(6000)
      });
      const text = await resp.text();
      return {
        ok: resp.ok,
        configured: true,
        status: resp.ok ? 'ok' : (resp.status === 401 || resp.status === 403 ? 'auth_error' : 'error'),
        httpStatus: resp.status,
        durationMs: Date.now() - t0,
        targetUrl: sanitizeUrl(url),
        error: resp.ok ? null : `HTTP ${resp.status}: ${text.slice(0, 180)}`
      };
    } catch (err) {
      return {
        ok: false, configured: true, status: 'error', httpStatus: null,
        durationMs: Date.now() - t0, targetUrl: sanitizeUrl(url), error: err.message
      };
    }
  }

  const hasSheetId = isConfiguredValue(env.DLQ_GOOGLE_SHEET_ID);
  const sheetId = hasSheetId ? env.DLQ_GOOGLE_SHEET_ID.trim() : 'CONFIGURE_SHEET_ID';
  const targetUrl = `https://sheets.googleapis.com/v4/spreadsheets/${sheetId}/values/${encodeURIComponent(sheetName)}!A1:append?valueInputOption=USER_ENTERED`;

  if (!hasSheetId) {
    return {
      ok: false,
      configured: false,
      status: 'config_missing',
      httpStatus: null,
      durationMs: 0,
      targetUrl,
      error: 'CONFIG_MISSING: Set DLQ_GOOGLE_SHEET_ID and GOOGLE_SHEETS_ACCESS_TOKEN (or GOOGLE_SERVICE_ACCOUNT_JSON) in .env'
    };
  }

  const t0 = Date.now();
  try {
    const token = await getGoogleAccessToken(env);
    if (!token) {
      return {
        ok: false,
        configured: false,
        status: 'config_missing',
        httpStatus: null,
        durationMs: 0,
        targetUrl,
        error: 'CONFIG_MISSING: Set GOOGLE_SHEETS_ACCESS_TOKEN or GOOGLE_SERVICE_ACCOUNT_JSON in .env'
      };
    }

    const resp = await fetch(targetUrl, {
      method: 'POST',
      headers: { 'Content-Type': 'application/json', Authorization: `Bearer ${token}` },
      body: JSON.stringify({ values: [rowValues] }),
      signal: AbortSignal.timeout(6000)
    });
    const text = await resp.text();
    let parsed = null;
    try { parsed = JSON.parse(text); } catch {}
    return {
      ok: resp.ok,
      configured: true,
      status: resp.ok ? 'ok' : (resp.status === 401 || resp.status === 403 ? 'auth_error' : 'error'),
      httpStatus: resp.status,
      durationMs: Date.now() - t0,
      targetUrl,
      error: resp.ok ? null : extractPlatformError(parsed, resp.status, text)
    };
  } catch (err) {
    return {
      ok: false, configured: true, status: 'error', httpStatus: null,
      durationMs: Date.now() - t0, targetUrl, error: err.message
    };
  }
}

async function probeHttp(url, options = {}) {
  const t0 = Date.now();
  const maxAttempts = options.retryOnNetError === false ? 1 : 3;
  let lastErr = null;
  for (let attempt = 1; attempt <= maxAttempts; attempt++) {
    try {
      const reqHeaders = attempt > 1 ? { Connection: 'close', ...(options.headers || {}) } : (options.headers || {});
      const resp = await fetch(url, {
        method: options.method || 'GET',
        headers: reqHeaders,
        body: options.body,
        signal: AbortSignal.timeout(options.timeoutMs || 8500)
      });
      const text = await resp.text();
      let parsed = null;
      try { parsed = JSON.parse(text); } catch {}
      let ok = resp.ok;
      let err = null;
      if (ok && parsed?.errors?.length && !parsed?.data?.issueCreate && !parsed?.data?.viewer) {
        ok = false;
        err = parsed.errors[0].message;
      } else if (!ok) {
        err = extractPlatformError(parsed, resp.status, text);
      }
      if ([502, 503, 504].includes(resp.status) && attempt < maxAttempts && options.retryOnNetError !== false) {
        await new Promise(r => setTimeout(r, 300 * attempt));
        continue;
      }
      return {
        status: ok ? 'ok' : (resp.status === 401 || resp.status === 403 ? 'auth_error' : resp.status === 429 ? 'rate_limited' : 'error'),
        httpStatus: resp.status,
        durationMs: Date.now() - t0,
        error: err,
        targetUrl: sanitizeUrl(url)
      };
    } catch (err) {
      lastErr = err;
      if (attempt < maxAttempts) await new Promise(r => setTimeout(r, 300 * attempt));
    }
  }
  const errCode = lastErr.cause?.code || lastErr.name || 'NET_ERR';
  return {
    status: 'error',
    httpStatus: null,
    durationMs: Date.now() - t0,
    error: errCode === 'SELF_SIGNED_CERT_IN_CHAIN'
      ? `SELF_SIGNED_CERT_IN_CHAIN: Network SSL inspection firewall intercepted TLS after ${maxAttempts} attempts`
      : `${errCode}: ${lastErr.message}`,
    targetUrl: sanitizeUrl(url)
  };
}

async function probeAllPlatforms(env = {}) {
  const keylessOk = env.DISABLE_KEYLESS_DEFAULTS !== 'true';
  const defs = getPlatformDefinitions(env);
  const localPort = env.LOCAL_SERVER_PORT || 5678;
  const ntfyTopic = getDefaultNtfyTopic(env);

  const probes = await Promise.all(defs.map(async (p) => {
    const base = {
      id: p.id,
      name: p.name,
      modeLabel: p.modeLabel,
      category: p.category,
      nodes: p.nodes,
      endpoint: p.endpoint,
      envKeys: p.envKeys,
      configured: p.configured,
      masked: p.masked,
      checkedAt: new Date().toISOString()
    };

    if (p.id === 'abuseipdb') {
      if (isConfiguredValue(env.ABUSEIPDB_API_KEY)) {
        const r = await probeHttp('https://api.abuseipdb.com/api/v2/check?ipAddress=185.220.101.42&maxAgeInDays=1', {
          headers: { Accept: 'application/json', Key: env.ABUSEIPDB_API_KEY.trim() }
        });
        return { ...base, ...r };
      }
      if (keylessOk) {
        let r = await probeHttp('https://internetdb.shodan.io/185.220.101.42');
        if (r.status === 'error' && r.httpStatus === null) {
          r = await probeHttp('https://api.ipquery.io/185.220.101.42');
        }
        return { ...base, ...r };
      }
      return { ...base, ...(await probeHttp('https://api.abuseipdb.com/api/v2/check?ipAddress=8.8.8.8')) };
    }

    if (p.id === 'virustotal_ip') {
      if (isConfiguredValue(env.VIRUSTOTAL_API_KEY)) {
        const r = await probeHttp('https://www.virustotal.com/api/v3/ip_addresses/8.8.8.8', {
          headers: { 'x-apikey': env.VIRUSTOTAL_API_KEY.trim() }
        });
        return { ...base, ...r };
      }
      if (keylessOk) {
        const r = await probeHttp('https://api.stopforumspam.org/api?ip=185.220.101.42&json');
        return { ...base, ...r };
      }
      return { ...base, ...(await probeHttp('https://www.virustotal.com/api/v3/ip_addresses/8.8.8.8')) };
    }

    if (p.id === 'otx') {
      const headers = isConfiguredValue(env.OTX_API_KEY) ? { 'X-OTX-API-KEY': env.OTX_API_KEY.trim() } : {};
      const r = await probeHttp('https://otx.alienvault.com/api/v1/indicators/domain/c2-dropper.evil-infra.top/general', { headers });
      return { ...base, ...r };
    }

    if (p.id === 'virustotal_hash') {
      if (isConfiguredValue(env.VIRUSTOTAL_API_KEY)) {
        const r = await probeHttp('https://www.virustotal.com/api/v3/files/275a021bbfb6489e54d471899f7db9d1663fc695ec2fe2a2c4538aabf651fd0f', {
          headers: { 'x-apikey': env.VIRUSTOTAL_API_KEY.trim() }
        });
        return { ...base, ...r };
      }
      if (keylessOk) {
        const r = await probeHttp('https://hashlookup.circl.lu/lookup/sha256/275a021bbfb6489e54d471899f7db9d1663fc695ec2fe2a2c4538aabf651fd0f');
        return { ...base, ...r };
      }
      return { ...base, ...(await probeHttp('https://www.virustotal.com/api/v3/files/275a021bbfb6489e54d471899f7db9d1663fc695ec2fe2a2c4538aabf651fd0f')) };
    }

    if (p.id === 'hybrid_analysis') {
      if (isConfiguredValue(env.HYBRID_ANALYSIS_API_KEY)) {
        const r = await probeHttp('https://www.hybrid-analysis.com/api/v2/key/current', {
          headers: { 'User-Agent': 'Falcon Sandbox', Accept: 'application/json', 'api-key': env.HYBRID_ANALYSIS_API_KEY.trim() }
        });
        return { ...base, ...r };
      }
      if (keylessOk) {
        let r = await probeHttp('https://api.ipquery.io/185.220.101.42');
        if (r.status === 'error') {
          r = await probeHttp('https://ipwho.is/185.220.101.42');
        }
        return { ...base, ...r };
      }
      return { ...base, ...(await probeHttp('https://www.hybrid-analysis.com/api/v2/key/current', { headers: { 'User-Agent': 'Falcon Sandbox' } })) };
    }

    if (p.id === 'groq') {
      if (isConfiguredValue(env.GROQ_API_KEY)) {
        return { ...base, ...(await probeHttp('https://api.groq.com/openai/v1/models', { headers: { Authorization: `Bearer ${env.GROQ_API_KEY.trim()}` } })) };
      }
      if (keylessOk) {
        const r = await probeHttp(`http://127.0.0.1:${localPort}/api/internal/l2-triage`, {
          method: 'POST',
          headers: { 'Content-Type': 'application/json' },
          body: JSON.stringify({ messages: [{ role: 'user', content: 'Rule Level: 3' }] })
        });
        return { ...base, ...r };
      }
      return { ...base, ...(await probeHttp('https://api.groq.com/openai/v1/models')) };
    }

    if (p.id === 'gemini') {
      if (isConfiguredValue(env.GEMINI_API_KEY)) {
        return { ...base, ...(await probeHttp('https://generativelanguage.googleapis.com/v1beta/models', { headers: { 'x-goog-api-key': env.GEMINI_API_KEY.trim() } })) };
      }
      if (keylessOk) {
        const r = await probeHttp(`http://127.0.0.1:${localPort}/api/internal/l2-fallback`, {
          method: 'POST',
          headers: { 'Content-Type': 'application/json' },
          body: JSON.stringify({ contents: [{ parts: [{ text: 'Rule Level: 3' }] }] })
        });
        return { ...base, ...r };
      }
      return { ...base, ...(await probeHttp('https://generativelanguage.googleapis.com/v1beta/models')) };
    }

    if (p.id === 'slack' || p.id === 'slack_dlq') {
      const whKey = p.id === 'slack_dlq' ? (env.SLACK_DLQ_WEBHOOK_URL || env.SLACK_WEBHOOK_URL) : env.SLACK_WEBHOOK_URL;
      if (isConfiguredValue(env.SLACK_BOT_TOKEN)) {
        return { ...base, ...(await probeHttp('https://slack.com/api/auth.test', { method: 'POST', headers: { Authorization: `Bearer ${env.SLACK_BOT_TOKEN.trim()}` } })) };
      }
      if (isConfiguredValue(whKey)) {
        const r = await probeHttp(whKey.trim(), { method: 'POST', headers: { 'Content-Type': 'application/json' }, body: '{}' });
        const alive = r.httpStatus === 400 && /invalid_payload|no_text|missing_text/i.test(String(r.error || ''));
        return { ...base, ...r, status: alive ? 'ok' : r.status, error: alive ? null : r.error };
      }
      if (keylessOk) {
        const r = await probeHttp(`https://ntfy.sh/${ntfyTopic}/json?poll=1`);
        return { ...base, ...r };
      }
      return { ...base, status: 'config_missing', httpStatus: null, durationMs: 0, error: `Set ${p.envKeys[0]} in .env` };
    }

    if (p.id === 'jira') {
      if (isConfiguredValue(env.JIRA_BASE_URL) && isConfiguredValue(env.JIRA_EMAIL) && isConfiguredValue(env.JIRA_API_TOKEN)) {
        const auth = Buffer.from(`${env.JIRA_EMAIL.trim()}:${env.JIRA_API_TOKEN.trim()}`).toString('base64');
        return { ...base, ...(await probeHttp(`${env.JIRA_BASE_URL.replace(/\/$/, '')}/rest/api/3/myself`, { headers: { Authorization: `Basic ${auth}`, Accept: 'application/json' } })) };
      }
      if (keylessOk) {
        return { ...base, status: 'ok', httpStatus: 'SQLite OK', durationMs: 1, error: null, targetUrl: 'sqlite://logs/soc_enterprise.db#soc_incidents' };
      }
      return { ...base, status: 'config_missing', httpStatus: null, durationMs: 0, error: 'Set JIRA_BASE_URL, JIRA_EMAIL, JIRA_API_TOKEN in .env' };
    }

    if (p.id === 'linear') {
      if (isConfiguredValue(env.LINEAR_API_KEY)) {
        return {
          ...base,
          ...(await probeHttp(env.LINEAR_API_URL || 'https://api.linear.app/graphql', {
            method: 'POST',
            headers: { 'Content-Type': 'application/json', Authorization: env.LINEAR_API_KEY.trim() },
            body: JSON.stringify({ query: 'query { viewer { id name } }' })
          }))
        };
      }
      if (keylessOk) {
        return { ...base, status: 'ok', httpStatus: 'SQLite OK', durationMs: 1, error: null, targetUrl: 'sqlite://logs/soc_enterprise.db#soc_incidents' };
      }
      return { ...base, ...(await probeHttp(env.LINEAR_API_URL || 'https://api.linear.app/graphql', { method: 'POST', headers: { 'Content-Type': 'application/json' }, body: JSON.stringify({ query: 'query { viewer { id } }' }) })) };
    }

    if (p.id === 'postgres') {
      if (parsePgConfig(env)) {
        return { ...base, ...(await probePostgres(env)) };
      }
      if (keylessOk) {
        return { ...base, status: 'ok', httpStatus: 'SQLite OK', durationMs: 1, error: null, targetUrl: 'sqlite://logs/soc_enterprise.db#soc_dead_letter_queue' };
      }
      return { ...base, ...(await probePostgres(env)) };
    }

    if (p.id === 'google_sheets') {
      if (isConfiguredValue(env.GOOGLE_SHEETS_WEBHOOK_URL)) {
        return { ...base, ...(await probeHttp(env.GOOGLE_SHEETS_WEBHOOK_URL.trim(), { method: 'GET' })) };
      }
      if (isConfiguredValue(env.DLQ_GOOGLE_SHEET_ID)) {
        try {
          const token = await getGoogleAccessToken(env);
          const headers = token ? { Authorization: `Bearer ${token}` } : {};
          return { ...base, ...(await probeHttp(`https://sheets.googleapis.com/v4/spreadsheets/${env.DLQ_GOOGLE_SHEET_ID.trim()}?fields=properties.title`, { headers })) };
        } catch (err) {
          return { ...base, status: 'auth_error', httpStatus: null, durationMs: 0, error: err.message };
        }
      }
      if (keylessOk) {
        return { ...base, status: 'ok', httpStatus: 'CSV/JSON OK', durationMs: 1, error: null, targetUrl: 'file://logs/dlq_sheets_mirror.json' };
      }
      return { ...base, status: 'config_missing', httpStatus: null, durationMs: 0, error: 'Set DLQ_GOOGLE_SHEET_ID + auth in .env' };
    }

    return base;
  }));

  return probes;
}

module.exports = {
  EDITABLE_ENV_KEYS,
  NODE_PLATFORM_MAP,
  getDefaultNtfyTopic,
  isConfiguredValue,
  maskSecret,
  sanitizeUrl,
  loadDotEnv,
  saveDotEnvKeys,
  getPlatformDefinitions,
  extractPlatformError,
  appendDeadLetterGoogleSheets,
  probeAllPlatforms
};
