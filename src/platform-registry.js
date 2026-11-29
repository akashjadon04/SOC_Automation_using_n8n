/**
 * ═══════════════════════════════════════════════════════════════════════════════
 * EXTERNAL PLATFORM REGISTRY, .ENV MANAGER & REAL CONNECTIVITY PROBER
 * Architected & Engineered by Akash Jadon (https://akashworks.online)
 * ═══════════════════════════════════════════════════════════════════════════════
 * Maps every SOAR workflow node to its real external site/platform URL,
 * resolves real credentials from .env / process.env (never injecting fake keys),
 * executes lightweight live HTTP/TCP probes, and implements real Google Sheets API v4.
 */

const fs = require('node:fs');
const crypto = require('node:crypto');
const { URL } = require('node:url');
const { parsePgConfig, probePostgres } = require('./pg-wire');

const PLACEHOLDER_RX = /^(configure|change_me|your[-_]org|your[-_]domain|gsk_configure|AIza_configure|lin_api_configure|https:\/\/hooks\.slack\.com\/services\/CONFIGURE|https:\/\/your-(?:org|domain)\.atlassian\.net)/i;

function isConfiguredValue(val) {
  if (val === undefined || val === null) return false;
  const trimmed = String(val).trim();
  if (!trimmed) return false;
  if (PLACEHOLDER_RX.test(trimmed)) return false;
  if (trimmed.includes('CONFIGURE/') || trimmed.includes('<YOUR_')) return false;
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
  let content = fs.existsSync(envPath)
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
  'C — TI VT IP': 'virustotal',
  'C — TI VT Hash': 'virustotal',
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
  const jiraBase = isConfiguredValue(env.JIRA_BASE_URL) ? env.JIRA_BASE_URL.replace(/\/$/, '') : 'https://<your-org>.atlassian.net';
  const pgCfg = parsePgConfig(env);
  const sheetId = isConfiguredValue(env.DLQ_GOOGLE_SHEET_ID) ? env.DLQ_GOOGLE_SHEET_ID : '<DLQ_GOOGLE_SHEET_ID>';

  return [
    {
      id: 'groq',
      name: 'Groq Cloud (Llama 3.3 70B)',
      category: 'Primary AI Triage',
      nodes: ['C — AI Investigation Groq'],
      endpoint: env.GROQ_API_URL || 'https://api.groq.com/openai/v1/chat/completions',
      envKeys: ['GROQ_API_KEY'],
      configured: isConfiguredValue(env.GROQ_API_KEY) || Boolean(env.GROQ_API_URL && env.USE_MOCK_SERVICES === 'true'),
      masked: maskSecret(env.GROQ_API_KEY),
      docsUrl: 'https://console.groq.com/keys'
    },
    {
      id: 'gemini',
      name: 'Google Gemini 2.5 Flash Lite',
      category: 'Failover AI Triage',
      nodes: ['AI Investigation Gemini 2.5 Fallback'],
      endpoint: sanitizeUrl(env.GEMINI_API_URL || 'https://generativelanguage.googleapis.com/v1beta/models/gemini-2.5-flash-lite:generateContent'),
      envKeys: ['GEMINI_API_KEY'],
      configured: isConfiguredValue(env.GEMINI_API_KEY) || Boolean(env.GEMINI_API_URL && env.USE_MOCK_SERVICES === 'true'),
      masked: maskSecret(env.GEMINI_API_KEY),
      docsUrl: 'https://aistudio.google.com/apikey'
    },
    {
      id: 'abuseipdb',
      name: 'AbuseIPDB API v2',
      category: 'Threat Intelligence',
      nodes: ['C — TI AbuseIPDB'],
      endpoint: (env.ABUSEIPDB_BASE_URL || 'https://api.abuseipdb.com/api/v2') + '/check',
      envKeys: ['ABUSEIPDB_API_KEY'],
      configured: isConfiguredValue(env.ABUSEIPDB_API_KEY) || Boolean(env.ABUSEIPDB_BASE_URL && env.USE_MOCK_SERVICES === 'true'),
      masked: maskSecret(env.ABUSEIPDB_API_KEY),
      docsUrl: 'https://www.abuseipdb.com/account/api'
    },
    {
      id: 'virustotal',
      name: 'VirusTotal API v3 (IP & File)',
      category: 'Threat Intelligence',
      nodes: ['C — TI VT IP', 'C — TI VT Hash'],
      endpoint: (env.VT_BASE_URL || 'https://www.virustotal.com/api/v3') + '/{ip_addresses,files}',
      envKeys: ['VIRUSTOTAL_API_KEY'],
      configured: isConfiguredValue(env.VIRUSTOTAL_API_KEY) || Boolean(env.VT_BASE_URL && env.USE_MOCK_SERVICES === 'true'),
      masked: maskSecret(env.VIRUSTOTAL_API_KEY),
      docsUrl: 'https://www.virustotal.com/gui/my-apikey'
    },
    {
      id: 'otx',
      name: 'AlienVault OTX API v1',
      category: 'Threat Intelligence',
      nodes: ['C — TI OTX'],
      endpoint: (env.OTX_BASE_URL || 'https://otx.alienvault.com/api/v1') + '/indicators',
      envKeys: ['OTX_API_KEY'],
      configured: isConfiguredValue(env.OTX_API_KEY) || Boolean(env.OTX_BASE_URL && env.USE_MOCK_SERVICES === 'true'),
      masked: maskSecret(env.OTX_API_KEY),
      docsUrl: 'https://otx.alienvault.com/settings'
    },
    {
      id: 'hybrid_analysis',
      name: 'Hybrid Analysis Sandbox v2',
      category: 'Threat Intelligence',
      nodes: ['C — TI Hybrid Analysis'],
      endpoint: (env.HYBRID_BASE_URL || 'https://www.hybrid-analysis.com/api/v2') + '/overview/{sha256}',
      envKeys: ['HYBRID_ANALYSIS_API_KEY'],
      configured: isConfiguredValue(env.HYBRID_ANALYSIS_API_KEY) || Boolean(env.HYBRID_BASE_URL && env.USE_MOCK_SERVICES === 'true'),
      masked: maskSecret(env.HYBRID_ANALYSIS_API_KEY),
      docsUrl: 'https://www.hybrid-analysis.com/my-account?tab=%23api-key-tab'
    },
    {
      id: 'slack',
      name: 'Slack SecOps Webhook / Bot',
      category: 'Notifications',
      nodes: ['E — Dispatch Slack SecOps'],
      endpoint: isConfiguredValue(env.SLACK_WEBHOOK_URL)
        ? sanitizeUrl(env.SLACK_WEBHOOK_URL)
        : (isConfiguredValue(env.SLACK_BOT_TOKEN) ? 'https://slack.com/api/chat.postMessage' : 'https://hooks.slack.com/services/<WEBHOOK>'),
      envKeys: ['SLACK_WEBHOOK_URL', 'SLACK_BOT_TOKEN', 'SLACK_CHANNEL_ID'],
      configured: isConfiguredValue(env.SLACK_WEBHOOK_URL) || (isConfiguredValue(env.SLACK_BOT_TOKEN) && isConfiguredValue(env.SLACK_CHANNEL_ID)),
      masked: maskSecret(env.SLACK_WEBHOOK_URL) || maskSecret(env.SLACK_BOT_TOKEN),
      docsUrl: 'https://api.slack.com/messaging/webhooks'
    },
    {
      id: 'slack_dlq',
      name: 'Slack DLQ Ops Alerting',
      category: 'Safety Net Alerts',
      nodes: ['DLQ — Notify Slack #soc-dlq-alerts'],
      endpoint: isConfiguredValue(env.SLACK_DLQ_WEBHOOK_URL)
        ? sanitizeUrl(env.SLACK_DLQ_WEBHOOK_URL)
        : (isConfiguredValue(env.SLACK_WEBHOOK_URL) ? sanitizeUrl(env.SLACK_WEBHOOK_URL) : 'https://hooks.slack.com/services/<DLQ_WEBHOOK>'),
      envKeys: ['SLACK_DLQ_WEBHOOK_URL', 'SLACK_WEBHOOK_URL'],
      configured: isConfiguredValue(env.SLACK_DLQ_WEBHOOK_URL) || isConfiguredValue(env.SLACK_WEBHOOK_URL) || (isConfiguredValue(env.SLACK_BOT_TOKEN) && isConfiguredValue(env.SLACK_CHANNEL_ID)),
      masked: maskSecret(env.SLACK_DLQ_WEBHOOK_URL || env.SLACK_WEBHOOK_URL),
      docsUrl: 'https://api.slack.com/messaging/webhooks'
    },
    {
      id: 'jira',
      name: 'Atlassian Jira Cloud REST v3',
      category: 'Ticketing',
      nodes: ['E — Create Jira Incident'],
      endpoint: `${jiraBase}/rest/api/3/issue`,
      envKeys: ['JIRA_BASE_URL', 'JIRA_EMAIL', 'JIRA_API_TOKEN', 'JIRA_PROJECT_KEY'],
      configured: isConfiguredValue(env.JIRA_BASE_URL) && (
        (isConfiguredValue(env.JIRA_EMAIL) && isConfiguredValue(env.JIRA_API_TOKEN)) ||
        env.USE_MOCK_SERVICES === 'true'
      ),
      masked: maskSecret(env.JIRA_BASE_URL),
      docsUrl: 'https://id.atlassian.com/manage-profile/security/api-tokens'
    },
    {
      id: 'linear',
      name: 'Linear GraphQL API',
      category: 'Ticketing',
      nodes: ['E — Create Linear Issue'],
      endpoint: env.LINEAR_API_URL || 'https://api.linear.app/graphql',
      envKeys: ['LINEAR_API_KEY', 'LINEAR_TEAM_ID'],
      configured: (isConfiguredValue(env.LINEAR_API_KEY) && isConfiguredValue(env.LINEAR_TEAM_ID)) || (Boolean(env.LINEAR_API_URL && env.USE_MOCK_SERVICES === 'true')),
      masked: maskSecret(env.LINEAR_API_KEY),
      docsUrl: 'https://linear.app/settings/api'
    },
    {
      id: 'postgres',
      name: 'PostgreSQL DLQ Database',
      category: 'Dead-Letter Persistence',
      nodes: ['DLQ — Write to PostgreSQL'],
      endpoint: pgCfg ? `postgresql://${pgCfg.user}@${pgCfg.host}:${pgCfg.port}/${pgCfg.database}` : 'postgresql://<POSTGRES_HOST>:5432/soc_dlq',
      envKeys: ['POSTGRES_URL', 'POSTGRES_HOST', 'POSTGRES_USER', 'POSTGRES_PASSWORD', 'POSTGRES_DB'],
      configured: Boolean(pgCfg),
      masked: pgCfg ? `${pgCfg.host}:${pgCfg.port}/${pgCfg.database}` : null,
      docsUrl: 'docker-compose.yml'
    },
    {
      id: 'google_sheets',
      name: 'Google Sheets API v4 (DLQ Audit)',
      category: 'Dead-Letter Persistence',
      nodes: ['DLQ — Append to Google Sheets'],
      endpoint: isConfiguredValue(env.GOOGLE_SHEETS_WEBHOOK_URL)
        ? sanitizeUrl(env.GOOGLE_SHEETS_WEBHOOK_URL)
        : `https://sheets.googleapis.com/v4/spreadsheets/${sheetId}`,
      envKeys: ['DLQ_GOOGLE_SHEET_ID', 'GOOGLE_SHEETS_ACCESS_TOKEN', 'GOOGLE_SERVICE_ACCOUNT_JSON', 'GOOGLE_SHEETS_WEBHOOK_URL'],
      configured: isConfiguredValue(env.GOOGLE_SHEETS_WEBHOOK_URL) || (
        isConfiguredValue(env.DLQ_GOOGLE_SHEET_ID) &&
        (isConfiguredValue(env.GOOGLE_SHEETS_ACCESS_TOKEN) || isConfiguredValue(env.GOOGLE_SERVICE_ACCOUNT_JSON))
      ),
      masked: maskSecret(env.DLQ_GOOGLE_SHEET_ID || env.GOOGLE_SHEETS_WEBHOOK_URL),
      docsUrl: 'https://developers.google.com/sheets/api/reference/rest'
    }
  ];
}

function extractPlatformError(parsed, status, rawText) {
  if (!parsed || typeof parsed !== 'object') {
    return (rawText && String(rawText).trim().slice(0, 200)) || (status >= 400 ? `HTTP ${status}` : null);
  }
  return (
    parsed.error?.message ||
    parsed.errors?.[0]?.detail ||
    parsed.errors?.[0]?.message ||
    parsed.errorMessages?.[0] ||
    (typeof parsed.error === 'string' ? parsed.error : null) ||
    parsed.detail ||
    parsed.message ||
    (typeof parsed.body === 'string' && parsed.body.trim() ? parsed.body.slice(0, 180) : null) ||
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
  let sa;
  const raw = env.GOOGLE_SERVICE_ACCOUNT_JSON.trim();
  if (raw.startsWith('{')) {
    sa = JSON.parse(raw);
  } else if (fs.existsSync(raw)) {
    sa = JSON.parse(fs.readFileSync(raw, 'utf8'));
  } else {
    throw new Error('GOOGLE_SERVICE_ACCOUNT_JSON must be valid JSON or an existing file path');
  }

  const now = Math.floor(Date.now() / 1000);
  const b64url = (obj) => Buffer.from(JSON.stringify(obj)).toString('base64url');
  const header = b64url({ alg: 'RS256', typ: 'JWT' });
  const claim = b64url({
    iss: sa.client_email,
    scope: 'https://www.googleapis.com/auth/spreadsheets',
    aud: sa.token_uri || 'https://oauth2.googleapis.com/token',
    exp: now + 3600,
    iat: now
  });
  const sigInput = `${header}.${claim}`;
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
  try {
    const resp = await fetch(url, {
      method: options.method || 'GET',
      headers: options.headers || {},
      body: options.body,
      signal: AbortSignal.timeout(options.timeoutMs || 5000)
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
    return {
      status: ok ? 'ok' : (resp.status === 401 || resp.status === 403 ? 'auth_error' : resp.status === 429 ? 'rate_limited' : 'error'),
      httpStatus: resp.status,
      durationMs: Date.now() - t0,
      error: err,
      targetUrl: sanitizeUrl(url)
    };
  } catch (err) {
    return {
      status: 'error',
      httpStatus: null,
      durationMs: Date.now() - t0,
      error: `${err.cause?.code || err.name || 'NET_ERR'}: ${err.message}`,
      targetUrl: sanitizeUrl(url)
    };
  }
}

async function probeAllPlatforms(env = {}) {
  const defs = getPlatformDefinitions(env);
  const probes = await Promise.all(defs.map(async (p) => {
    const base = {
      id: p.id,
      name: p.name,
      category: p.category,
      nodes: p.nodes,
      endpoint: p.endpoint,
      envKeys: p.envKeys,
      configured: p.configured,
      masked: p.masked,
      docsUrl: p.docsUrl,
      checkedAt: new Date().toISOString()
    };

    if (p.id === 'groq') {
      const headers = isConfiguredValue(env.GROQ_API_KEY) ? { Authorization: `Bearer ${env.GROQ_API_KEY.trim()}` } : {};
      const r = await probeHttp('https://api.groq.com/openai/v1/models', { headers });
      return { ...base, ...r, targetUrl: 'https://api.groq.com/openai/v1/models' };
    }

    if (p.id === 'gemini') {
      const headers = isConfiguredValue(env.GEMINI_API_KEY) ? { 'x-goog-api-key': env.GEMINI_API_KEY.trim() } : {};
      const r = await probeHttp('https://generativelanguage.googleapis.com/v1beta/models', { headers });
      return { ...base, ...r };
    }

    if (p.id === 'abuseipdb') {
      const headers = { Accept: 'application/json' };
      if (isConfiguredValue(env.ABUSEIPDB_API_KEY)) headers.Key = env.ABUSEIPDB_API_KEY.trim();
      const r = await probeHttp('https://api.abuseipdb.com/api/v2/check?ipAddress=8.8.8.8&maxAgeInDays=1', { headers });
      return { ...base, ...r };
    }

    if (p.id === 'virustotal') {
      const headers = {};
      if (isConfiguredValue(env.VIRUSTOTAL_API_KEY)) headers['x-apikey'] = env.VIRUSTOTAL_API_KEY.trim();
      const r = await probeHttp('https://www.virustotal.com/api/v3/ip_addresses/8.8.8.8', { headers });
      return { ...base, ...r };
    }

    if (p.id === 'otx') {
      const headers = {};
      if (isConfiguredValue(env.OTX_API_KEY)) headers['X-OTX-API-KEY'] = env.OTX_API_KEY.trim();
      const r = await probeHttp('https://otx.alienvault.com/api/v1/indicators/IPv4/8.8.8.8/general', { headers });
      return { ...base, ...r };
    }

    if (p.id === 'hybrid_analysis') {
      const headers = { 'User-Agent': 'Falcon Sandbox', Accept: 'application/json' };
      if (isConfiguredValue(env.HYBRID_ANALYSIS_API_KEY)) headers['api-key'] = env.HYBRID_ANALYSIS_API_KEY.trim();
      const r = await probeHttp('https://www.hybrid-analysis.com/api/v2/key/current', { headers });
      return { ...base, ...r };
    }

    if (p.id === 'slack' || p.id === 'slack_dlq') {
      const whKey = p.id === 'slack_dlq' ? (env.SLACK_DLQ_WEBHOOK_URL || env.SLACK_WEBHOOK_URL) : env.SLACK_WEBHOOK_URL;
      if (isConfiguredValue(env.SLACK_BOT_TOKEN)) {
        const r = await probeHttp('https://slack.com/api/auth.test', {
          method: 'POST',
          headers: { Authorization: `Bearer ${env.SLACK_BOT_TOKEN.trim()}` }
        });
        return { ...base, ...r };
      }
      if (!isConfiguredValue(whKey)) {
        return {
          ...base,
          status: 'config_missing',
          httpStatus: null,
          durationMs: 0,
          error: `Set ${p.envKeys[0]} in .env to enable live Slack notifications`
        };
      }
      // Note: Slack incoming webhooks return 400 "no_text" or "invalid_payload" on empty POST without sending spam to channel
      const r = await probeHttp(whKey.trim(), {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: '{}'
      });
      const alive = r.httpStatus === 400 && /invalid_payload|no_text/i.test(String(r.error || ''));
      return {
        ...base,
        ...r,
        status: alive ? 'ok' : r.status,
        error: alive ? null : r.error
      };
    }

    if (p.id === 'jira') {
      if (!p.configured) {
        return {
          ...base,
          status: 'config_missing',
          httpStatus: null,
          durationMs: 0,
          error: 'Set JIRA_BASE_URL, JIRA_EMAIL, JIRA_API_TOKEN in .env'
        };
      }
      const auth = Buffer.from(`${env.JIRA_EMAIL.trim()}:${env.JIRA_API_TOKEN.trim()}`).toString('base64');
      const r = await probeHttp(`${env.JIRA_BASE_URL.replace(/\/$/, '')}/rest/api/3/myself`, {
        headers: { Authorization: `Basic ${auth}`, Accept: 'application/json' }
      });
      return { ...base, ...r };
    }

    if (p.id === 'linear') {
      const headers = { 'Content-Type': 'application/json' };
      if (isConfiguredValue(env.LINEAR_API_KEY)) headers.Authorization = env.LINEAR_API_KEY.trim();
      const r = await probeHttp(env.LINEAR_API_URL || 'https://api.linear.app/graphql', {
        method: 'POST',
        headers,
        body: JSON.stringify({ query: 'query { viewer { id name } }' })
      });
      return { ...base, ...r };
    }

    if (p.id === 'postgres') {
      const r = await probePostgres(env);
      return { ...base, ...r };
    }

    if (p.id === 'google_sheets') {
      if (!isConfiguredValue(env.DLQ_GOOGLE_SHEET_ID) && !isConfiguredValue(env.GOOGLE_SHEETS_WEBHOOK_URL)) {
        return {
          ...base,
          status: 'config_missing',
          httpStatus: null,
          durationMs: 0,
          error: 'Set DLQ_GOOGLE_SHEET_ID + GOOGLE_SHEETS_ACCESS_TOKEN (or GOOGLE_SERVICE_ACCOUNT_JSON) in .env'
        };
      }
      if (isConfiguredValue(env.GOOGLE_SHEETS_WEBHOOK_URL)) {
        const r = await probeHttp(env.GOOGLE_SHEETS_WEBHOOK_URL.trim(), { method: 'GET' });
        return { ...base, ...r };
      }
      try {
        const token = await getGoogleAccessToken(env);
        const headers = token ? { Authorization: `Bearer ${token}` } : {};
        const r = await probeHttp(`https://sheets.googleapis.com/v4/spreadsheets/${env.DLQ_GOOGLE_SHEET_ID.trim()}?fields=properties.title`, { headers });
        return { ...base, ...r };
      } catch (err) {
        return { ...base, status: 'auth_error', httpStatus: null, durationMs: 0, error: err.message };
      }
    }

    return base;
  }));

  return probes;
}

module.exports = {
  EDITABLE_ENV_KEYS,
  NODE_PLATFORM_MAP,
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
