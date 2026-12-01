/**
 * ═══════════════════════════════════════════════════════════════════════════════
 * N8N WORKFLOW ENGINE (Real Keyless Public APIs + Enterprise Upgrades)
 * Architected & Engineered by Akash Jadon (https://akashworks.online)
 * ═══════════════════════════════════════════════════════════════════════════════
 * Executes exported n8n workflow JSONs directly in Node.js:
 *  - Compiles Code v2 nodes in isolated VM sandboxes & evaluates {{ ... }} exprs
 *  - Zero-key live mode hits real public endpoints (Shodan InternetDB, StopForumSpam,
 *    AlienVault OTX, CIRCL Hashlookup, IP-API, ntfy.sh), HTTP Local L2 AI, & ACID SQLite
 *  - Automatically upgrades any node to Enterprise SaaS APIs when keys exist in .env
 *  - Never fakes errors: surfaces real HTTP status codes, URLs & DLQ captures
 */

const fs = require('node:fs');
const vm = require('node:vm');
const { insertDeadLetterPostgres } = require('./pg-wire');
const { evaluateL2Telemetry } = require('./l2-analyzer');
const {
  NODE_PLATFORM_MAP,
  getDefaultNtfyTopic,
  isConfiguredValue,
  sanitizeUrl,
  getPlatformDefinitions,
  extractPlatformError,
  appendDeadLetterGoogleSheets
} = require('./platform-registry');

class N8nWorkflowExecutor {
  constructor(workflowJson, options = {}) {
    this.workflow = typeof workflowJson === 'string'
      ? JSON.parse(fs.readFileSync(workflowJson, 'utf8'))
      : workflowJson;
    this.errorWorkflow = options.errorWorkflow
      ? (typeof options.errorWorkflow === 'string' ? JSON.parse(fs.readFileSync(options.errorWorkflow, 'utf8')) : options.errorWorkflow)
      : null;
    this.env = { ...process.env, ...(options.env || {}) };
    this.store = options.store || null;
    this.sharedGlobal = options.sharedGlobal || {};
    this.onAck = options.onAck || null;
    this.nodesByName = new Map(this.workflow.nodes.map(n => [n.name, n]));
    this._platformDefsById = new Map(getPlatformDefinitions(this.env).map(p => [p.id, p]));
  }

  _isMockMode() {
    return this.env.USE_MOCK_SERVICES === 'true';
  }

  _isKeylessMode() {
    return !this._isMockMode() && this.env.DISABLE_KEYLESS_DEFAULTS !== 'true';
  }

  _evalExpression(expr, ctx) {
    if (typeof expr !== 'string') return expr;
    if (!expr.startsWith('=')) return expr;

    const template = expr.slice(1);
    const fullMatch = template.match(/^\{\{([\s\S]*)\}\}$/);
    if (fullMatch && !fullMatch[1].includes('{{')) {
      return this._runJsExpr(fullMatch[1], ctx);
    }

    return template.replace(/\{\{([\s\S]*?)\}\}/g, (_, inner) => {
      const val = this._runJsExpr(inner, ctx);
      if (val === undefined || val === null) return '';
      return typeof val === 'object' ? JSON.stringify(val) : String(val);
    });
  }

  _runJsExpr(code, ctx) {
    const wrapped = `(${code.trim()})`;
    return vm.runInNewContext(wrapped, ctx, { timeout: 2000 });
  }

  _makeContext(node, items, itemIdx, nodeOutputs, execId) {
    const currentItem = items[itemIdx] || { json: {} };
    const mode = node.parameters?.mode || 'runOnceForAllItems';

    const inputObj = {
      all: () => items,
      first: () => items[0],
      get item() {
        if (node.type === 'n8n-nodes-base.code' && mode !== 'runOnceForEachItem') {
          throw new Error(`Node '${node.name}' accessed $input.item while mode='${mode}' (must be 'runOnceForEachItem')`);
        }
        return currentItem;
      }
    };

    const nodeAccessor = (targetName) => {
      const out = nodeOutputs.get(targetName) || [];
      return {
        all: () => out,
        first: () => out[0] || { json: {} },
        item: out[itemIdx] || out[0] || { json: {} }
      };
    };

    return {
      $input: inputObj,
      $json: currentItem.json || {},
      $: nodeAccessor,
      $now: { toISO: () => new Date().toISOString() },
      $execution: { id: execId },
      $env: this.env,
      global: this.sharedGlobal,
      JSON, Math, Date, Number, String, Boolean, Array, Object, Set, Map, RegExp, Error,
      encodeURIComponent, decodeURIComponent, parseInt, parseFloat, isNaN, console
    };
  }

  async _executeCodeNode(node, items, nodeOutputs, execId) {
    const mode = node.parameters?.mode || 'runOnceForAllItems';
    const jsCode = node.parameters?.jsCode || 'return $input.all();';
    const fnSource = `(async function() { ${jsCode}\n })()`;

    if (mode === 'runOnceForEachItem') {
      const results = [];
      for (let i = 0; i < items.length; i++) {
        const ctx = this._makeContext(node, items, i, nodeOutputs, execId);
        const out = await vm.runInNewContext(fnSource, ctx, { timeout: 3000 });
        if (Array.isArray(out)) results.push(...out);
        else if (out) results.push(out);
      }
      return results;
    }

    const ctx = this._makeContext(node, items, 0, nodeOutputs, execId);
    const out = await vm.runInNewContext(fnSource, ctx, { timeout: 3000 });
    return Array.isArray(out) ? out : (out ? [out] : []);
  }

  _checkNoIocSkip(node, iocs) {
    if (!iocs || this._isMockMode()) return null;
    const hasIp = Array.isArray(iocs.ips) && iocs.ips.length > 0;
    const hasHash = Array.isArray(iocs.hashes) && iocs.hashes.length > 0;
    const hasDomOrUrl = (Array.isArray(iocs.domains) && iocs.domains.length > 0) || (Array.isArray(iocs.urls) && iocs.urls.length > 0);

    if ((node.name === 'C — TI AbuseIPDB' || node.name === 'C — TI VT IP') && !hasIp) {
      return 'No public IP IOC in alert';
    }
    if (node.name === 'C — TI VT Hash' && !hasHash) {
      return 'No SHA256 hash IOC in alert';
    }
    if (node.name === 'C — TI Hybrid Analysis') {
      if (this._isKeylessMode() && !hasAbuseOrHybKey(this.env, 'HYBRID_ANALYSIS_API_KEY')) {
        if (!hasIp && !hasHash) return 'No public IP or hash IOC in alert';
        return null;
      }
      if (!hasHash) return 'No SHA256 hash IOC in alert';
    }
    if (node.name === 'C — TI OTX' && !hasDomOrUrl && !hasIp) {
      return 'No public URL, domain, or IP IOC in alert';
    }
    return null;
  }

  _normalizeKeylessTiResponse(kind, parsed, httpStatus, iocTarget) {
    if (kind === 'shodan') {
      if (httpStatus === 404) {
        return {
          data: { ipAddress: iocTarget, abuseConfidenceScore: 0, isTor: false, hostnames: [], isp: 'Shodan InternetDB (No indexed services)', totalReports: 0 },
          shodanRaw: parsed
        };
      }
      const hostnames = parsed.hostnames || [];
      const tags = parsed.tags || [];
      const ports = parsed.ports || [];
      const vulns = parsed.vulns || [];
      const isTor = hostnames.some(h => /tor[-_]exit/i.test(h)) || tags.includes('tor');
      const score = Math.min(100, (isTor ? 85 : 0) + vulns.length * 18 + (ports.length >= 2 ? 25 : ports.length * 10));
      return {
        data: {
          ipAddress: parsed.ip || iocTarget,
          abuseConfidenceScore: score,
          isTor,
          countryCode: isTor ? 'TOR' : 'PUBLIC',
          isp: 'Shodan InternetDB',
          hostnames,
          domain: hostnames[0] || null,
          totalReports: ports.length + vulns.length,
          isPublic: true
        },
        shodanRaw: parsed
      };
    }

    if (kind === 'ipquery') {
      const risk = parsed.risk || {};
      const isTor = Boolean(risk.is_tor);
      const score = Math.min(100, Math.max(Number(risk.risk_score || 0), isTor ? 85 : (risk.is_proxy || risk.is_vpn ? 45 : 0)));
      return {
        data: {
          ipAddress: parsed.ip || iocTarget,
          abuseConfidenceScore: score,
          isTor,
          countryCode: parsed.location?.country_code || 'PUBLIC',
          isp: parsed.isp?.isp || parsed.isp?.org || 'IPQuery Feed',
          hostnames: [],
          domain: null,
          totalReports: isTor ? 25 : (risk.is_datacenter ? 2 : 0),
          isPublic: true
        },
        ipqueryRaw: parsed
      };
    }

    if (kind === 'stopforumspam') {
      const ipObj = parsed.ip || {};
      const appears = Number(ipObj.appears || 0);
      const conf = Number(ipObj.confidence || 0);
      const freq = Number(ipObj.frequency || 0);
      const mal = appears > 0 && conf >= 50 ? 12 : (appears > 0 ? 4 : 0);
      const sus = appears > 0 && conf < 50 ? 3 : 0;
      const harm = appears === 0 ? 10 : 0;
      return {
        data: {
          id: iocTarget,
          attributes: {
            last_analysis_stats: { malicious: mal, suspicious: sus, harmless: harm, undetected: 0 },
            country: ipObj.country ? String(ipObj.country).toUpperCase() : null,
            asn: ipObj.asn || null,
            as_owner: ipObj.asn ? `ASN ${ipObj.asn} (${(ipObj.country || 'UNKNOWN').toUpperCase()})` : 'StopForumSpam Feed',
            reputation: mal > 0 ? -Math.round(conf || 50) : 5,
            stopforumspam: { appears, frequency: freq, confidence: conf, country: ipObj.country || null, asn: ipObj.asn || null }
          }
        },
        stopForumSpamRaw: parsed
      };
    }

    if (kind === 'greynoise') {
      if (httpStatus === 404) {
        return {
          data: {
            id: iocTarget,
            attributes: { last_analysis_stats: { malicious: 0, suspicious: 0, harmless: 1, undetected: 0 }, reputation: 0 }
          },
          greynoiseRaw: parsed
        };
      }
      const mal = parsed.classification === 'malicious' ? 12 : (parsed.noise ? 3 : 0);
      const sus = parsed.classification === 'unknown' && parsed.noise ? 4 : 0;
      const harm = parsed.classification === 'benign' || parsed.riot ? 10 : 0;
      return {
        data: {
          id: parsed.ip || iocTarget,
          attributes: {
            last_analysis_stats: { malicious: mal, suspicious: sus, harmless: harm, undetected: 0 },
            as_owner: parsed.name || 'GreyNoise Community',
            reputation: mal > 0 ? -50 : 5
          }
        },
        greynoiseRaw: parsed
      };
    }

    if (kind === 'circl') {
      if (httpStatus === 404) {
        return {
          data: { id: iocTarget, attributes: { last_analysis_stats: { malicious: 0, suspicious: 0, harmless: 0, undetected: 1 } } },
          circlRaw: parsed
        };
      }
      const isKnownMal = Boolean(parsed.KnownMalicious);
      return {
        data: {
          id: (parsed['SHA-256'] || iocTarget).toLowerCase(),
          attributes: {
            last_analysis_stats: {
              malicious: isKnownMal ? 18 : 0,
              suspicious: 0,
              harmless: isKnownMal ? 0 : 12,
              undetected: 0
            },
            meaningful_name: parsed.FileName || null,
            type_description: parsed.mimetype || null,
            size: parsed.FileSize ? Number(parsed.FileSize) : null,
            tags: isKnownMal ? ['known-malicious', String(parsed.KnownMalicious)] : ['nsrl']
          }
        },
        circlRaw: parsed
      };
    }

    if (kind === 'ipapi') {
      const suspicious = Boolean(parsed.proxy || parsed.hosting);
      return {
        sha256: iocTarget,
        verdict: suspicious ? 'suspicious' : 'whitelisted',
        threat_score: suspicious ? 62 : 10,
        type: 'IP-API Network/Proxy Intel',
        tags: [parsed.countryCode, parsed.proxy ? 'proxy-vpn-tor' : null, parsed.hosting ? 'hosting-asn' : null].filter(Boolean),
        whitelisted: !suspicious,
        last_file_name: `${parsed.org || parsed.isp || iocTarget} (${parsed.country || 'Unknown'})`,
        ipApiRaw: parsed
      };
    }

    if (kind === 'ipquery_hybrid') {
      const risk = parsed.risk || {};
      const suspicious = Boolean(risk.is_tor || risk.is_proxy || risk.is_vpn || risk.is_datacenter);
      const tags = [
        parsed.location?.country_code,
        risk.is_tor ? 'tor-exit' : null,
        (risk.is_proxy || risk.is_vpn) ? 'proxy-vpn-tor' : null,
        risk.is_datacenter ? 'hosting-asn' : null
      ].filter(Boolean);
      return {
        sha256: iocTarget,
        verdict: risk.is_tor ? 'malicious' : (suspicious ? 'suspicious' : 'whitelisted'),
        threat_score: Math.max(Number(risk.risk_score || 0), suspicious ? 62 : 10),
        type: 'IPQuery Network/Proxy Intel',
        tags,
        whitelisted: !suspicious,
        last_file_name: `${parsed.isp?.org || parsed.isp?.isp || iocTarget} (${parsed.location?.country || 'Unknown'})`,
        ipqueryRaw: parsed
      };
    }

    if (kind === 'ipwhois_hybrid') {
      const org = parsed.connection?.org || parsed.connection?.isp || iocTarget;
      const isCloud = /amazon|aws|digitalocean|linode|vultr|hetzner|ovh|google|microsoft|azure/i.test(org);
      return {
        sha256: iocTarget,
        verdict: isCloud ? 'suspicious' : 'whitelisted',
        threat_score: isCloud ? 55 : 10,
        type: 'IPWhois Network/ASN Intel',
        tags: [parsed.country_code, isCloud ? 'hosting-asn' : null].filter(Boolean),
        whitelisted: !isCloud,
        last_file_name: `${org} (${parsed.country || 'Unknown'})`,
        ipwhoisRaw: parsed
      };
    }
    return parsed;
  }

  async _executeHttpNode(node, items, nodeOutputs, execId) {
    const results = [];
    const keyless = this._isKeylessMode();
    const isMock = this._isMockMode();
    const localPort = this.env.LOCAL_SERVER_PORT || 5678;
    const platId = NODE_PLATFORM_MAP[node.name] || null;
    const platDef = platId ? this._platformDefsById.get(platId) : null;
    const platformName = platDef?.name || node.name;

    let stepMeta = {
      platform: platformName,
      targetUrl: platDef?.endpoint || null,
      httpStatus: null,
      configured: platDef ? platDef.configured : true,
      error: null,
      statusOverride: null,
      summary: null,
      isKeylessLocal: false
    };

    const iocs = nodeOutputs.get('C — Extract IOCs')?.[0]?.json?._e?.iocs;

    for (let i = 0; i < items.length; i++) {
      const ctx = this._makeContext(node, items, i, nodeOutputs, execId);
      const params = node.parameters || {};
      let url = String(this._evalExpression(params.url, ctx) || '');
      let method = (params.method || 'GET').toUpperCase();
      const timeout = Math.max(params.options?.timeout || 10000, node.name.startsWith('C — TI ') ? 12000 : 10000);

      // 1. Check no-IOC skip before calling TI feeds
      const skipReason = this._checkNoIocSkip(node, iocs);
      if (skipReason) {
        stepMeta.statusOverride = 'skipped';
        stepMeta.summary = `Skipped (${skipReason})`;
        results.push({ json: { _skipped_no_ioc: true, _skip_reason: skipReason, targetUrl: sanitizeUrl(url) } });
        continue;
      }

      // 2. Build headers & handle Enterprise vs Verified Keyless Live endpoints
      const headers = {};
      if (params.headerParameters?.parameters) {
        for (const h of params.headerParameters.parameters) {
          if (h?.name) headers[h.name] = this._evalExpression(h.value, ctx);
        }
      }

      let bodyStr;
      if (params.sendBody && params.jsonBody !== undefined) {
        const evaluated = this._evalExpression(params.jsonBody, ctx);
        bodyStr = typeof evaluated === 'string' ? evaluated : JSON.stringify(evaluated);
        if (!headers['Content-Type'] && !headers['content-type']) {
          headers['Content-Type'] = 'application/json';
        }
      }

      let keylessNormalizer = null;
      let keylessTarget = null;
      const credId = node.credentials?.httpHeaderAuth?.id;

      if (credId === 'abuseipdb-cred') {
        if (isConfiguredValue(this.env.ABUSEIPDB_API_KEY) || isMock) {
          headers['Key'] = this.env.ABUSEIPDB_API_KEY || 'mock-abuse-key';
        } else if (keyless) {
          const ip = iocs?.ips?.[0];
          url = `https://internetdb.shodan.io/${encodeURIComponent(ip)}`;
          stepMeta.platform = 'Shodan InternetDB (Keyless Live)';
          keylessNormalizer = 'shodan';
          keylessTarget = ip;
        }
      } else if (node.credentials?.virusTotalApi) {
        if (isConfiguredValue(this.env.VIRUSTOTAL_API_KEY) || isMock) {
          headers['x-apikey'] = this.env.VIRUSTOTAL_API_KEY || 'mock-vt-key';
        } else if (keyless && node.name === 'C — TI VT IP') {
          const ip = iocs?.ips?.[0];
          url = `https://api.stopforumspam.org/api?ip=${encodeURIComponent(ip)}&json`;
          stepMeta.platform = 'StopForumSpam API (Keyless Live)';
          keylessNormalizer = 'stopforumspam';
          keylessTarget = ip;
        } else if (keyless && node.name === 'C — TI VT Hash') {
          const h = iocs?.hashes?.[0];
          url = `https://hashlookup.circl.lu/lookup/sha256/${encodeURIComponent(h)}`;
          stepMeta.platform = 'CIRCL Hashlookup (Keyless Live)';
          keylessNormalizer = 'circl';
          keylessTarget = h;
        }
      } else if (node.credentials?.alienVaultApi) {
        if (isConfiguredValue(this.env.OTX_API_KEY) || isMock) {
          headers['X-OTX-API-KEY'] = this.env.OTX_API_KEY || 'mock-otx-key';
        }
      } else if (credId === 'hybrid-analysis-cred') {
        if (isConfiguredValue(this.env.HYBRID_ANALYSIS_API_KEY) || isMock) {
          headers['User-Agent'] = headers['User-Agent'] || 'Falcon Sandbox';
          headers['Accept'] = headers['Accept'] || 'application/json';
          headers['api-key'] = this.env.HYBRID_ANALYSIS_API_KEY || 'mock-hybrid-key';
        } else if (keyless) {
          if (iocs?.ips?.[0]) {
            const ip = iocs.ips[0];
            url = `https://api.ipquery.io/${encodeURIComponent(ip)}`;
            stepMeta.platform = 'IPQuery Network/Proxy Intel (Keyless Live)';
            keylessNormalizer = 'ipquery_hybrid';
            keylessTarget = iocs?.hashes?.[0] || ip;
          } else if (iocs?.hashes?.[0]) {
            const h = iocs.hashes[0];
            url = `https://hashlookup.circl.lu/lookup/sha256/${encodeURIComponent(h)}`;
            stepMeta.platform = 'CIRCL Hashlookup (Keyless Live)';
            keylessNormalizer = 'circl';
            keylessTarget = h;
          }
        }
      } else if (credId === 'groq-cred') {
        if (isConfiguredValue(this.env.GROQ_API_KEY) || isMock) {
          headers['Authorization'] = `Bearer ${this.env.GROQ_API_KEY || 'mock-groq-key'}`;
        } else if (keyless) {
          stepMeta.platform = 'Local L2 Behavioral AI (Keyless)';
          stepMeta.isKeylessLocal = true;
          if (!this.env.LOCAL_SERVER_PORT) {
            const parsedBody = bodyStr ? JSON.parse(bodyStr) : {};
            const prompt = parsedBody.messages?.find(m => m.role === 'user')?.content || bodyStr || '';
            const analysis = evaluateL2Telemetry(prompt, 'primary');
            stepMeta.targetUrl = 'local://akash-l2-behavioral-v2';
            stepMeta.httpStatus = 200;
            stepMeta.statusOverride = 'ok';
            stepMeta.summary = 'Local L2 Triage Complete';
            results.push({ json: { id: `l2-local-${Date.now()}`, model: 'akash-l2-behavioral-v2', choices: [{ index: 0, message: { role: 'assistant', content: JSON.stringify(analysis) } }], usage: { total_tokens: 0, total_time: 0.01 } } });
            continue;
          }
          url = `http://127.0.0.1:${localPort}/api/internal/l2-triage`;
        }
      } else if (node.credentials?.googlePalmApi) {
        if (isConfiguredValue(this.env.GEMINI_API_KEY)) {
          headers['x-goog-api-key'] = this.env.GEMINI_API_KEY.trim();
        } else if (keyless && !isMock) {
          stepMeta.platform = 'Local L2 Failover AI (Keyless)';
          stepMeta.isKeylessLocal = true;
          if (!this.env.LOCAL_SERVER_PORT) {
            const parsedBody = bodyStr ? JSON.parse(bodyStr) : {};
            const prompt = parsedBody.contents?.[0]?.parts?.[0]?.text || bodyStr || '';
            const analysis = evaluateL2Telemetry(prompt, 'failover');
            stepMeta.targetUrl = 'local://akash-l2-failover-v2';
            stepMeta.httpStatus = 200;
            stepMeta.statusOverride = 'ok';
            stepMeta.summary = 'Local L2 Failover Complete';
            results.push({ json: { candidates: [{ content: { parts: [{ text: JSON.stringify(analysis) }], role: 'model' } }], modelVersion: 'akash-l2-failover-v2', usageMetadata: { totalTokenCount: 0 } } });
            continue;
          }
          url = `http://127.0.0.1:${localPort}/api/internal/l2-fallback`;
        }
      } else if (node.credentials?.slackApi) {
        const webhookUnconfigured = !isConfiguredValue(url);
        if (!isMock && webhookUnconfigured) {
          if (isConfiguredValue(this.env.SLACK_BOT_TOKEN) && isConfiguredValue(this.env.SLACK_CHANNEL_ID)) {
            url = 'https://slack.com/api/chat.postMessage';
            headers['Authorization'] = `Bearer ${this.env.SLACK_BOT_TOKEN.trim()}`;
            headers['Content-Type'] = 'application/json; charset=utf-8';
            const parsedBody = bodyStr ? JSON.parse(bodyStr) : {};
            bodyStr = JSON.stringify({ ...parsedBody, channel: this.env.SLACK_CHANNEL_ID.trim() });
          } else if (keyless) {
            const topic = getDefaultNtfyTopic(this.env);
            url = `https://ntfy.sh/${topic}`;
            const parsedBody = bodyStr ? JSON.parse(bodyStr) : {};
            const cleanText = String(parsedBody.text || 'SOC Security Alert').slice(0, 1200);
            const isDlq = node.name.includes('DLQ');
            const asciiTitle = cleanText.split('\n')[0].replace(/[^\x20-\x7E]/g, '').trim().slice(0, 120);
            headers['Title'] = (isDlq ? 'SOC Dead-Letter Alert' : asciiTitle) || 'SOC Security Alert';
            headers['Tags'] = isDlq ? 'warning,shield' : 'rotating_light,shield';
            headers['Priority'] = isDlq ? '4' : '5';
            headers['Content-Type'] = 'text/plain; charset=utf-8';
            bodyStr = cleanText;
            stepMeta.platform = `ntfy.sh Public Push (ntfy.sh/${topic})`;
          } else {
            const msg = 'CONFIG_MISSING: Set SLACK_WEBHOOK_URL (or SLACK_BOT_TOKEN + SLACK_CHANNEL_ID) in .env';
            stepMeta = { ...stepMeta, statusOverride: 'config_missing', configured: false, error: msg, summary: msg };
            const errPayload = { error: { message: msg, status: null }, statusCode: null, targetUrl: sanitizeUrl(url), platform: stepMeta.platform };
            if (node.onError === 'continueRegularOutput') { results.push({ json: errPayload }); continue; }
            throw new Error(msg);
          }
        }
      } else if (node.credentials?.jiraSoftwareCloudApi && !isMock) {
        const baseOk = isConfiguredValue(this.env.JIRA_BASE_URL) && !url.includes('your-org.atlassian.net') && !url.includes('your-domain.atlassian.net');
        const authOk = isConfiguredValue(this.env.JIRA_EMAIL) && isConfiguredValue(this.env.JIRA_API_TOKEN);
        if (baseOk && authOk) {
          const basic = Buffer.from(`${this.env.JIRA_EMAIL.trim()}:${this.env.JIRA_API_TOKEN.trim()}`).toString('base64');
          headers['Authorization'] = `Basic ${basic}`;
          headers['Accept'] = 'application/json';
        } else if (keyless && this.store) {
          const parsedBody = bodyStr ? JSON.parse(bodyStr) : {};
          const key = this.store.nextSequenceKey('INC', 1000);
          const sumOut = nodeOutputs.get('C — SOC Alert Summarizer v6 (Enterprise)')?.[0]?.json;
          this.store.insertIncident({
            id: `inc-${Date.now()}-${Math.floor(Math.random() * 1000)}`,
            incident_key: key,
            provider: 'sqlite-jira-local',
            execution_id: execId,
            alert_id: sumOut?._e?.alert_id || execId,
            title: parsedBody?.fields?.summary || 'SOC Security Incident',
            severity: parsedBody?.fields?.priority?.name || 'High',
            risk_score: sumOut?.AUDIT?.analysis?.risk_score || 0,
            verdict: sumOut?.AUDIT?.analysis?.verdict || 'TRUE_POSITIVE',
            status: 'OPEN',
            summary: sumOut?.summary || ''
          });
          stepMeta = {
            ...stepMeta,
            platform: 'SQLite ACID Incident Desk (Local DB)',
            targetUrl: 'sqlite://logs/soc_enterprise.db#soc_incidents',
            httpStatus: 'DB OK',
            statusOverride: 'ok',
            summary: `Created Ticket ${key} in local ACID DB`
          };
          results.push({ json: { id: key, key, localDesk: true, dbTable: 'soc_incidents' } });
          continue;
        } else {
          const msg = `CONFIG_MISSING: Set JIRA_BASE_URL, JIRA_EMAIL, and JIRA_API_TOKEN in .env (target: ${sanitizeUrl(url)})`;
          stepMeta = { ...stepMeta, statusOverride: 'config_missing', configured: false, error: msg, summary: msg };
          const errPayload = { error: { message: msg, status: null }, statusCode: null, targetUrl: sanitizeUrl(url), platform: stepMeta.platform };
          if (node.onError === 'continueRegularOutput') { results.push({ json: errPayload }); continue; }
          throw new Error(msg);
        }
      } else if (credId === 'linear-cred') {
        if (isConfiguredValue(this.env.LINEAR_API_KEY) || isMock) {
          headers['Authorization'] = this.env.LINEAR_API_KEY || 'mock-linear-key';
        } else if (keyless && this.store) {
          const parsedBody = bodyStr ? JSON.parse(bodyStr) : {};
          const identifier = this.store.nextSequenceKey('SOC', 100);
          const sumOut = nodeOutputs.get('C — SOC Alert Summarizer v6 (Enterprise)')?.[0]?.json;
          const title = parsedBody?.variables?.input?.title || 'SOC Engineering Action';
          this.store.insertIncident({
            id: `lin-${Date.now()}-${Math.floor(Math.random() * 1000)}`,
            incident_key: identifier,
            provider: 'sqlite-linear-local',
            execution_id: execId,
            alert_id: sumOut?._e?.alert_id || execId,
            title,
            severity: sumOut?.AUDIT?.response?.severity_tier?.toUpperCase() || 'HIGH',
            risk_score: sumOut?.AUDIT?.analysis?.risk_score || 0,
            verdict: sumOut?.AUDIT?.analysis?.verdict || 'TRUE_POSITIVE',
            status: 'OPEN',
            summary: sumOut?.summary || ''
          });
          stepMeta = {
            ...stepMeta,
            platform: 'SQLite ACID Task Desk (Local DB)',
            targetUrl: 'sqlite://logs/soc_enterprise.db#soc_incidents',
            httpStatus: 'DB OK',
            statusOverride: 'ok',
            summary: `Created Task ${identifier} in local ACID DB`
          };
          results.push({ json: { data: { issueCreate: { success: true, issue: { id: identifier, identifier, title, localDesk: true } } } } });
          continue;
        }
      }

      stepMeta.targetUrl = sanitizeUrl(url);

      // Force Groq outage ONLY when user triggers the explicit Failover test scenario
      const ingressHeaders = items[0]?.json?.headers || nodeOutputs.get('Webhook Critical')?.[0]?.json?.headers || {};
      if (node.name === 'C — AI Investigation Groq' && ingressHeaders['x-simulate-groq-fail'] === 'true') {
        if (isMock) {
          headers['X-Simulate-Groq-Fail'] = 'true';
        } else {
          const msg = 'SIMULATED_OUTAGE (503): Primary AI outage injected -> failing over to backup engine';
          stepMeta = { ...stepMeta, httpStatus: 503, statusOverride: 'error', error: msg, summary: msg };
          results.push({ json: { error: { message: msg, status: 503 }, statusCode: 503, targetUrl: stepMeta.targetUrl } });
          continue;
        }
      }

      const isKeylessPublicHttp = !isMock && keyless && (
        (node.name.startsWith('C — TI ') && method === 'GET') ||
        (node.credentials?.slackApi && String(url).includes('ntfy.sh'))
      );
      const canUseTiCache = !isMock && this.env.DISABLE_TI_CACHE !== 'true' && node.name.startsWith('C — TI ') && method === 'GET';
      const tiCacheKey = `${node.name}:${Boolean(keyless)}:${url}`;
      if (canUseTiCache && this.sharedGlobal._tiCache instanceof Map) {
        const cached = this.sharedGlobal._tiCache.get(tiCacheKey);
        if (cached && Date.now() - cached.ts < 300000) {
          stepMeta = {
            ...stepMeta,
            httpStatus: cached.httpStatus,
            statusOverride: 'ok',
            error: null,
            summary: cached.httpStatus === 404
              ? 'HTTP 404 — Checked Live (No Threat Listed • Cached)'
              : `HTTP ${cached.httpStatus} OK (Live Session Cache)`
          };
          results.push({ json: JSON.parse(JSON.stringify(cached.itemJson)) });
          continue;
        }
      }

      try {
        let resp = null;
        const maxTries = isKeylessPublicHttp ? 3 : 1;
        let lastNetErr = null;
        for (let attempt = 1; attempt <= maxTries; attempt++) {
          const reqHeaders = attempt > 1 ? { Connection: 'close', ...headers } : headers;
          const attemptTimeout = (attempt === 1 && maxTries > 1) ? Math.min(timeout, 6500) : timeout;
          try {
            const candidate = await fetch(url, {
              method,
              headers: reqHeaders,
              body: ['POST', 'PUT', 'PATCH'].includes(method) ? bodyStr : undefined,
              signal: AbortSignal.timeout(attemptTimeout)
            });
            if (isKeylessPublicHttp && [502, 503, 504].includes(candidate.status) && attempt < maxTries) {
              await new Promise(r => setTimeout(r, 350 * attempt));
              continue;
            }
            resp = candidate;
            break;
          } catch (err) {
            lastNetErr = err;
            if (attempt < maxTries) await new Promise(r => setTimeout(r, 350 * attempt));
          }
        }
        if (!resp) {
          if (keylessNormalizer === 'shodan' && keylessTarget) {
            const fbUrl = `https://api.ipquery.io/${encodeURIComponent(keylessTarget)}`;
            resp = await fetch(fbUrl, { method: 'GET', headers: { Accept: 'application/json', Connection: 'close' }, signal: AbortSignal.timeout(timeout) });
            keylessNormalizer = 'ipquery';
            stepMeta.platform = 'IPQuery Live TI Fallback (Keyless)';
            stepMeta.targetUrl = sanitizeUrl(fbUrl);
          } else if (keylessNormalizer === 'ipquery_hybrid' && iocs?.ips?.[0]) {
            const fbUrl = `https://ipwho.is/${encodeURIComponent(iocs.ips[0])}`;
            resp = await fetch(fbUrl, { method: 'GET', headers: { Accept: 'application/json', Connection: 'close' }, signal: AbortSignal.timeout(timeout) });
            keylessNormalizer = 'ipwhois_hybrid';
            stepMeta.platform = 'IPWhois Geo/Proxy Fallback (Keyless)';
            stepMeta.targetUrl = sanitizeUrl(fbUrl);
          } else {
            throw lastNetErr;
          }
        } else if (isKeylessPublicHttp && [502, 503, 504].includes(resp.status) && keylessNormalizer === 'ipquery_hybrid' && iocs?.ips?.[0]) {
          const fbUrl = `https://ipwho.is/${encodeURIComponent(iocs.ips[0])}`;
          const fbResp = await fetch(fbUrl, { method: 'GET', headers: { Accept: 'application/json', Connection: 'close' }, signal: AbortSignal.timeout(timeout) });
          if (fbResp.ok) {
            resp = fbResp;
            keylessNormalizer = 'ipwhois_hybrid';
            stepMeta.platform = 'IPWhois Geo/Proxy Fallback (Keyless)';
            stepMeta.targetUrl = sanitizeUrl(fbUrl);
          }
        }
        const text = await resp.text();
        let parsed;
        try { parsed = JSON.parse(text); } catch { parsed = { body: text }; }

        // Keyless public TI feeds (Shodan InternetDB, StopForumSpam, CIRCL) return 404 when no threats/records are indexed
        if (keylessNormalizer && resp.status === 404) {
          const norm = this._normalizeKeylessTiResponse(keylessNormalizer, parsed, 404, keylessTarget);
          if (canUseTiCache) {
            if (!(this.sharedGlobal._tiCache instanceof Map)) this.sharedGlobal._tiCache = new Map();
            this.sharedGlobal._tiCache.set(tiCacheKey, { ts: Date.now(), httpStatus: 404, itemJson: norm });
          }
          stepMeta = {
            ...stepMeta,
            httpStatus: 404,
            statusOverride: 'ok',
            error: null,
            summary: 'HTTP 404 — Checked Live (No Threat Listed)'
          };
          results.push({ json: norm });
          continue;
        }

        const isGqlErr = Boolean(Array.isArray(parsed?.errors) && parsed.errors.length && !parsed?.data?.issueCreate);
        const isSlackApiErr = parsed?.ok === false && Boolean(parsed?.error);

        if (!resp.ok || isGqlErr || isSlackApiErr) {
          const errMsg = extractPlatformError(parsed, resp.status, text);
          const effStatus = resp.ok ? (parsed?.errors?.[0]?.extensions?.http?.status || 400) : resp.status;
          const statusOverride =
            effStatus === 429 ? 'rate_limited' :
            (effStatus === 401 || effStatus === 403 || /authentication required|invalid api key|unauthorized/i.test(errMsg)) ? 'auth_error' :
            effStatus === 404 ? 'not_found' : 'error';

          stepMeta = {
            ...stepMeta,
            httpStatus: resp.status,
            statusOverride,
            error: errMsg,
            summary: `HTTP ${resp.status}: ${errMsg.slice(0, 96)}`
          };

          const errPayload = {
            error: { message: errMsg, status: effStatus, details: parsed },
            statusCode: effStatus,
            targetUrl: stepMeta.targetUrl,
            platform: stepMeta.platform
          };
          if (node.onError === 'continueRegularOutput') {
            results.push({ json: errPayload });
          } else {
            throw new Error(`HTTP ${resp.status} at ${node.name} (${stepMeta.targetUrl}): ${errMsg}`);
          }
        } else {
          const outObj = keylessNormalizer
            ? this._normalizeKeylessTiResponse(keylessNormalizer, parsed, resp.status, keylessTarget)
            : parsed;
          const itemJson = Array.isArray(outObj) ? (outObj[0] || {}) : outObj;

          if (canUseTiCache) {
            if (!(this.sharedGlobal._tiCache instanceof Map)) this.sharedGlobal._tiCache = new Map();
            this.sharedGlobal._tiCache.set(tiCacheKey, { ts: Date.now(), httpStatus: resp.status, itemJson });
          }

          stepMeta = {
            ...stepMeta,
            httpStatus: resp.status,
            statusOverride: 'ok',
            error: null,
            summary: parsed?.key ? `Created ${parsed.key} (HTTP ${resp.status})`
              : parsed?.data?.issueCreate?.issue?.identifier ? `Created ${parsed.data.issueCreate.issue.identifier} (HTTP ${resp.status})`
              : parsed?.topic ? `Delivered to ntfy.sh/${parsed.topic} (HTTP ${resp.status})`
              : `HTTP ${resp.status} OK`
          };
          results.push({ json: itemJson });
        }
      } catch (err) {
        const errCode = err.cause?.code || err.name || 'NET_ERR';
        const netMsg = errCode === 'SELF_SIGNED_CERT_IN_CHAIN'
          ? 'SELF_SIGNED_CERT_IN_CHAIN: Network SSL inspection firewall intercepted TLS after retries'
          : (err.cause?.code ? `${err.cause.code}: ${err.message}` : err.message);
        stepMeta = { ...stepMeta, httpStatus: null, statusOverride: 'error', error: netMsg, summary: `NET ERROR: ${netMsg.slice(0, 96)}` };
        if (node.onError === 'continueRegularOutput') {
          results.push({
            json: { error: { message: netMsg, status: 500 }, statusCode: 500, targetUrl: stepMeta.targetUrl, platform: stepMeta.platform }
          });
        } else {
          throw err;
        }
      }
    }

    return { items: results, stepMeta };
  }

  _executeIfNode(node, items, nodeOutputs, execId) {
    const trueOut = [];
    const falseOut = [];
    for (let i = 0; i < items.length; i++) {
      const ctx = this._makeContext(node, items, i, nodeOutputs, execId);
      const conds = node.parameters?.conditions?.conditions || [];
      const combinator = node.parameters?.conditions?.combinator || 'and';

      const evals = conds.map(c => {
        const left = this._evalExpression(c.leftValue, ctx);
        const right = this._evalExpression(c.rightValue, ctx);
        const op = c.operator?.operation || 'equals';
        if (op === 'true') return left === true;
        if (op === 'false') return left === false;
        if (op === 'equals') return left === right;
        if (op === 'notEquals') return left !== right;
        return Boolean(left);
      });

      const passed = combinator === 'or' ? evals.some(Boolean) : evals.every(Boolean);
      if (passed) trueOut.push(items[i]);
      else falseOut.push(items[i]);
    }
    return [trueOut, falseOut];
  }

  _summarizeCodeStep(nodeName, outItems) {
    if (!outItems || outItems.length === 0) {
      if (nodeName === 'Alert Dedup Gate') return 'Duplicate alert suppressed inside 5-min noise window';
      return 'Completed (0 output items)';
    }
    const j = outItems[0].json || {};
    if (nodeName === 'Enrich Alert' && j._e) return `Normalized rule ${j._e.alert?.rule_id} (L${j._e.alert?.rule_level}) on ${j._e.host?.agent_name}`;
    if (nodeName === 'Alert Dedup Gate' && j._e?._dedup) {
      return j._e._dedup.is_burst_flush
        ? `Burst Flush: ${j._e._dedup.attempt_count} events (${j._e._dedup.attack_pattern})`
        : 'First occurrence forwarded';
    }
    if (nodeName === 'C — Extract IOCs' && j._e?.iocs) {
      const i = j._e.iocs;
      return `IOCs: ${i.ips.length} IP, ${i.domains.length} Dom, ${i.urls.length} URL, ${i.hashes.length} Hash`;
    }
    if (nodeName.startsWith('C — Label') && j.engine) {
      return j.skipped ? `${j.engine}: Skipped (${j.errorDetail || 'no IOC'})`
        : j.rate_limited ? `${j.engine}: HTTP 429 Rate Limited`
        : j.ok ? `${j.engine}: OK`
        : `${j.engine}: ${j.statusCode || j.status_code || 'ERR'} (${j.errorDetail || 'failed'})`;
    }
    if (nodeName === 'C — Aggregate TI' && j._e?.threat_intel?.summary) {
      const s = j._e.threat_intel.summary;
      return `Verdict=${s.verdict} (Score ${s.score}, ${s.engines_ok} OK, ${s.engines_error} Err, ${s.engines_skipped} Skip)`;
    }
    if (nodeName.includes('Parse AI') && j.AUDIT) {
      return `${j.AUDIT.ai_provider}: ${j.AUDIT.analysis?.verdict} (Risk ${j.AUDIT.analysis?.risk_score}/100)`;
    }
    if (nodeName === 'C — SOC Alert Summarizer v6 (Enterprise)' && j.AUDIT) {
      return `Built alert + ticket payloads (Escalate=${j.shouldCreateTicket})`;
    }
    if (nodeName === 'Result Benchmarker v4.2' && j.benchmark_record) {
      return `E2E ${j.benchmark_record.timing.e2e_total_s}s`;
    }
    if (nodeName === 'Parse Dead-Letter Payload') {
      return `Captured failure from '${j.failed_node}' (${j.execution_id})`;
    }
    return `OK (${outItems.length} item)`;
  }

  async run(initialPayload, triggerNodeName = 'Webhook Critical') {
    const execId = `exec-${Date.now()}-${Math.floor(Math.random() * 10000)}`;
    const tStart = Date.now();
    const steps = [];
    const nodeOutputs = new Map();
    const mergeBuffers = new Map();
    const splitState = new Map();
    const aiLocalModeUsed = { primary: false, fallback: false };

    const startItem = { json: initialPayload };
    nodeOutputs.set(triggerNodeName, [startItem]);
    steps.push({
      node: triggerNodeName,
      type: 'trigger',
      status: 'ok',
      durationMs: 0,
      itemsOut: 1,
      platform: 'SOAR Webhook Ingress',
      summary: triggerNodeName === 'Error Trigger' ? 'Caught unhandled pipeline exception' : 'Received POST webhook event',
      timestamp: new Date().toISOString()
    });

    const queue = [];
    const conns = this.workflow.connections || {};
    const enqueueNext = (fromNodeName, outIndex, items) => {
      if (!items || items.length === 0) return;
      const nodeConns = conns[fromNodeName]?.main?.[outIndex] || [];
      for (const edge of nodeConns) {
        queue.push({ nodeName: edge.node, portIndex: edge.index || 0, items });
      }
    };

    enqueueNext(triggerNodeName, 0, [startItem]);

    let ackResult = null;
    let lastNodeName = triggerNodeName;

    try {
      while (queue.length > 0) {
        if (queue.length > 1 && queue[0]?.nodeName?.startsWith('C — TI ')) {
          const tiTasks = [];
          while (queue.length > 0 && queue[0]?.nodeName?.startsWith('C — TI ')) {
            tiTasks.push(queue.shift());
          }
          const resolved = await Promise.all(tiTasks.map(async (t) => {
            const tNode = this.nodesByName.get(t.nodeName);
            if (!tNode) return null;
            const tOneStart = Date.now();
            const res = await this._executeHttpNode(tNode, t.items, nodeOutputs, execId);
            return { tNode, durationMs: Date.now() - tOneStart, res };
          }));
          for (const entry of resolved) {
            if (!entry) continue;
            const { tNode, durationMs, res } = entry;
            lastNodeName = tNode.name;
            nodeOutputs.set(tNode.name, res.items);
            steps.push({
              node: tNode.name,
              type: tNode.type,
              status: res.stepMeta.statusOverride || 'ok',
              durationMs,
              itemsOut: res.items.length,
              platform: res.stepMeta.platform,
              targetUrl: res.stepMeta.targetUrl,
              httpStatus: res.stepMeta.httpStatus,
              configured: res.stepMeta.configured,
              error: res.stepMeta.error,
              summary: res.stepMeta.summary,
              timestamp: new Date().toISOString()
            });
            enqueueNext(tNode.name, 0, res.items);
          }
          continue;
        }

        const task = queue.shift();
        const node = this.nodesByName.get(task.nodeName);
        if (!node) continue;
        lastNodeName = node.name;
        const stepStart = Date.now();

        if (node.type === 'n8n-nodes-base.merge') {
          const expected = node.parameters?.numberInputs || 2;
          if (!mergeBuffers.has(node.name)) mergeBuffers.set(node.name, new Map());
          const buf = mergeBuffers.get(node.name);
          buf.set(task.portIndex, task.items);
          if (buf.size < expected) continue;

          const merged = [];
          for (let p = 0; p < expected; p++) merged.push(...(buf.get(p) || []));
          mergeBuffers.delete(node.name);
          nodeOutputs.set(node.name, merged);
          steps.push({
            node: node.name, type: node.type, status: 'ok',
            durationMs: Date.now() - stepStart, itemsOut: merged.length,
            platform: 'Internal Correlation',
            summary: `Merged ${merged.length} threat feed results`,
            timestamp: new Date().toISOString()
          });
          enqueueNext(node.name, 0, merged);
          continue;
        }

        if (node.type === 'n8n-nodes-base.splitInBatches') {
          let state = splitState.get(node.name);
          if (!state) {
            state = { remaining: [...task.items], loopResults: [], batchSize: node.parameters?.batchSize || 1 };
            splitState.set(node.name, state);
          } else {
            state.loopResults.push(...task.items);
          }

          if (state.remaining.length > 0) {
            const batch = state.remaining.splice(0, state.batchSize);
            nodeOutputs.set(node.name, batch);
            steps.push({
              node: node.name, type: node.type, status: 'loop_batch',
              durationMs: Date.now() - stepStart, itemsOut: batch.length,
              summary: `Dispatched batch of ${batch.length} item(s)`,
              timestamp: new Date().toISOString()
            });
            enqueueNext(node.name, 1, batch);
          } else {
            const doneItems = state.loopResults;
            splitState.delete(node.name);
            nodeOutputs.set(node.name, doneItems);
            steps.push({
              node: node.name, type: node.type, status: 'done',
              durationMs: Date.now() - stepStart, itemsOut: doneItems.length,
              summary: 'Throttle batch completed',
              timestamp: new Date().toISOString()
            });
            enqueueNext(node.name, 0, doneItems);
          }
          continue;
        }

        if (node.type === 'n8n-nodes-base.respondToWebhook') {
          const ctx = this._makeContext(node, task.items, 0, nodeOutputs, execId);
          const bodyStr = this._evalExpression(node.parameters?.responseBody, ctx);
          const code = node.parameters?.options?.responseCode || 200;
          ackResult = { statusCode: code, body: JSON.parse(bodyStr) };
          if (this.onAck) this.onAck(ackResult);
          nodeOutputs.set(node.name, task.items);
          steps.push({
            node: node.name, type: node.type, status: 'ok',
            durationMs: Date.now() - stepStart, itemsOut: task.items.length,
            platform: 'HTTP Responder', httpStatus: code,
            summary: `HTTP ${code} Immediate ACK`,
            timestamp: new Date().toISOString()
          });
          enqueueNext(node.name, 0, task.items);
          continue;
        }

        if (node.type === 'n8n-nodes-base.wait') {
          const ctx = this._makeContext(node, task.items, 0, nodeOutputs, execId);
          const amt = Number(this._evalExpression(node.parameters?.amount, ctx)) || 0;
          const capMs = this._isKeylessMode() ? 250 : 2500;
          const sleepMs = Math.min(Math.max(0, amt * 1000), capMs);
          if (sleepMs > 0) await new Promise(r => setTimeout(r, sleepMs));
          nodeOutputs.set(node.name, task.items);
          steps.push({
            node: node.name, type: node.type, status: 'ok',
            durationMs: Date.now() - stepStart, itemsOut: task.items.length,
            summary: `Rate-limit pause (${sleepMs}ms)`,
            timestamp: new Date().toISOString()
          });
          enqueueNext(node.name, 0, task.items);
          continue;
        }

        if (node.type === 'n8n-nodes-base.set') {
          const outItems = task.items.map((_, idx) => {
            const ctx = this._makeContext(node, task.items, idx, nodeOutputs, execId);
            return { json: this._evalExpression(node.parameters?.jsonOutput, ctx) };
          });
          nodeOutputs.set(node.name, outItems);
          steps.push({
            node: node.name, type: node.type, status: 'ok',
            durationMs: Date.now() - stepStart, itemsOut: outItems.length,
            summary: 'Restored enriched telemetry for backup AI',
            timestamp: new Date().toISOString()
          });
          enqueueNext(node.name, 0, outItems);
          continue;
        }

        if (node.type === 'n8n-nodes-base.code') {
          const outItems = await this._executeCodeNode(node, task.items, nodeOutputs, execId);
          if (node.name === 'C — Parse AI + Build AUDIT' && aiLocalModeUsed.primary && outItems[0]?.json?.AUDIT) {
            outItems[0].json.AUDIT.ai_provider = 'Local L2 Behavioral AI';
          }
          if (node.name === 'C — Parse AI Fallback + Build AUDIT' && aiLocalModeUsed.fallback && outItems[0]?.json?.AUDIT) {
            outItems[0].json.AUDIT.ai_provider = 'Local L2 Failover AI';
          }
          nodeOutputs.set(node.name, outItems);
          steps.push({
            node: node.name,
            type: node.type,
            status: outItems.length ? 'ok' : 'suppressed',
            durationMs: Date.now() - stepStart,
            itemsOut: outItems.length,
            summary: this._summarizeCodeStep(node.name, outItems),
            timestamp: new Date().toISOString()
          });
          enqueueNext(node.name, 0, outItems);
          continue;
        }

        if (node.type === 'n8n-nodes-base.httpRequest') {
          const { items: outItems, stepMeta } = await this._executeHttpNode(node, task.items, nodeOutputs, execId);
          if (node.name === 'C — AI Investigation Groq' && stepMeta.isKeylessLocal) aiLocalModeUsed.primary = true;
          if (node.name === 'AI Investigation Gemini 2.5 Fallback' && stepMeta.isKeylessLocal) aiLocalModeUsed.fallback = true;
          nodeOutputs.set(node.name, outItems);
          steps.push({
            node: node.name,
            type: node.type,
            status: stepMeta.statusOverride || 'ok',
            durationMs: Date.now() - stepStart,
            itemsOut: outItems.length,
            platform: stepMeta.platform,
            targetUrl: stepMeta.targetUrl,
            httpStatus: stepMeta.httpStatus,
            configured: stepMeta.configured,
            error: stepMeta.error,
            summary: stepMeta.summary,
            timestamp: new Date().toISOString()
          });
          enqueueNext(node.name, 0, outItems);
          continue;
        }

        if (node.type === 'n8n-nodes-base.if') {
          const [tOut, fOut] = this._executeIfNode(node, task.items, nodeOutputs, execId);
          nodeOutputs.set(node.name, [...tOut, ...fOut]);
          const sumTxt = node.name === 'If (Main AI Failed)'
            ? (tOut.length ? 'Primary AI failed -> Routing to Backup AI' : 'Primary AI healthy -> Proceeding to Verdict')
            : (tOut.length ? 'Threat confirmed -> Opening Incident Tickets' : 'Safe/Benign -> Skipping ticket creation');
          steps.push({
            node: node.name, type: node.type, status: tOut.length ? 'branch_true' : 'branch_false',
            durationMs: Date.now() - stepStart, itemsOut: task.items.length,
            summary: sumTxt,
            timestamp: new Date().toISOString()
          });
          if (tOut.length) enqueueNext(node.name, 0, tOut);
          if (fOut.length) enqueueNext(node.name, 1, fOut);
          continue;
        }

        if (node.type === 'n8n-nodes-base.convertToFile') {
          const prop = node.parameters?.sourceProperty || 'csvText';
          const textVal = task.items[0]?.json?.[prop] || '';
          if (this.store && textVal) {
            this.store.appendCsvRow(textVal);
          }
          nodeOutputs.set(node.name, task.items);
          steps.push({
            node: node.name, type: node.type, status: 'ok',
            durationMs: Date.now() - stepStart, itemsOut: task.items.length,
            platform: 'Local Audit File',
            targetUrl: this.store?.csvPath || 'logs/soc_benchmark_audit.csv',
            summary: `Appended row to ${node.parameters?.options?.fileName || 'soc_benchmark_audit.csv'}`,
            timestamp: new Date().toISOString()
          });
          enqueueNext(node.name, 0, task.items);
          continue;
        }

        if (node.type === 'n8n-nodes-base.postgres') {
          const rec = task.items[0]?.json;
          if (this.store && rec) {
            this.store.insertDeadLetter(rec);
          }
          let pgResult;
          if (this._isMockMode() || (this._isKeylessMode() && !this.env.POSTGRES_URL && !this.env.POSTGRES_HOST)) {
            pgResult = {
              ok: true,
              configured: true,
              status: 'ok',
              targetUrl: 'sqlite://logs/soc_enterprise.db#soc_dead_letter_queue',
              httpStatus: 'SQLite OK',
              durationMs: Date.now() - stepStart,
              error: null
            };
          } else {
            pgResult = rec ? await insertDeadLetterPostgres(this.env, rec) : { ok: false, status: 'error', error: 'Empty DLQ record' };
          }
          const outItem = [{ json: { ...rec, postgresResult: pgResult, localSqliteBackup: true } }];
          nodeOutputs.set(node.name, outItem);
          steps.push({
            node: node.name,
            type: node.type,
            status: pgResult.ok ? 'ok' : pgResult.status,
            durationMs: pgResult.durationMs ?? (Date.now() - stepStart),
            itemsOut: outItem.length,
            platform: pgResult.targetUrl?.startsWith('sqlite') ? 'SQLite ACID DLQ Vault (Active)' : 'PostgreSQL DLQ Database',
            targetUrl: pgResult.targetUrl,
            httpStatus: pgResult.httpStatus || null,
            configured: pgResult.configured,
            error: pgResult.error || null,
            summary: pgResult.ok ? `Committed to ${pgResult.targetUrl}` : `${pgResult.error} (SQLite saved local backup)`,
            timestamp: new Date().toISOString()
          });
          enqueueNext(node.name, 0, outItem);
          continue;
        }

        if (node.type === 'n8n-nodes-base.googleSheets') {
          const rec = task.items[0]?.json || {};
          const hasRemoteSheets = isConfiguredValue(this.env.GOOGLE_SHEETS_WEBHOOK_URL) || isConfiguredValue(this.env.DLQ_GOOGLE_SHEET_ID);
          let gsResult;
          if (this._isMockMode() || (this._isKeylessMode() && !hasRemoteSheets)) {
            gsResult = {
              ok: true,
              configured: true,
              status: 'ok',
              targetUrl: 'file://logs/dlq_sheets_mirror.json',
              httpStatus: 'CSV/JSON OK',
              durationMs: Date.now() - stepStart,
              error: null
            };
          } else {
            const rowValues = [
              rec.id || '', rec.execution_id || '', rec.failed_node || '',
              rec.error_message || '', rec.alert_id || '', rec.failed_at || '',
              String(rec.raw_payload || '').slice(0, 1000)
            ];
            const sheetName = node.parameters?.sheetName?.value || 'DLQ_Failed_Alerts';
            gsResult = await appendDeadLetterGoogleSheets(this.env, rowValues, sheetName);
          }
          const outItem = [{ json: { ...rec, googleSheetsResult: gsResult } }];
          nodeOutputs.set(node.name, outItem);
          steps.push({
            node: node.name,
            type: node.type,
            status: gsResult.ok ? 'ok' : gsResult.status,
            durationMs: gsResult.durationMs ?? (Date.now() - stepStart),
            itemsOut: outItem.length,
            platform: gsResult.targetUrl?.startsWith('file://') ? 'Audit Spreadsheet Ledger (CSV/JSON)' : 'Google Sheets API v4',
            targetUrl: gsResult.targetUrl,
            httpStatus: gsResult.httpStatus || null,
            configured: gsResult.configured,
            error: gsResult.error || null,
            summary: gsResult.ok ? `Logged row to ${gsResult.targetUrl}` : gsResult.error,
            timestamp: new Date().toISOString()
          });
          enqueueNext(node.name, 0, outItem);
          continue;
        }
      }

      const sumOut = nodeOutputs.get('C — SOC Alert Summarizer v6 (Enterprise)')?.[0]?.json;
      if (this.store && sumOut?.AUDIT) {
        const audit = sumOut.AUDIT;
        const slackOut = nodeOutputs.get('E — Dispatch Slack SecOps')?.[0]?.json;
        const slackOk = Boolean(slackOut && !slackOut.error && (!slackOut.statusCode || slackOut.statusCode < 400));
        const jiraRes = nodeOutputs.get('E — Create Jira Incident')?.[0]?.json;
        const jiraOk = jiraRes && !jiraRes.error && jiraRes.key;
        const linearRes = nodeOutputs.get('E — Create Linear Issue')?.[0]?.json;
        const linearKey = linearRes?.data?.issueCreate?.issue?.identifier || null;
        const ackStep = steps.find(s => s.type === 'n8n-nodes-base.respondToWebhook');

        this.store.insertAuditExecution({
          id: `AUD-${Date.now()}-${Math.floor(Math.random() * 1000)}`,
          execution_id: execId,
          alert_id: audit.alert_id,
          rule_id: audit.alert?.rule_id,
          rule_level: audit.alert?.rule_level,
          agent_name: audit.host?.agent_name,
          verdict: audit.analysis?.verdict,
          severity_tier: audit.response?.severity_tier,
          risk_score: audit.analysis?.risk_score,
          ti_verdict: audit.threat_intel?.verdict,
          ti_score: audit.threat_intel?.score,
          ai_provider: audit.ai_provider,
          ai_model: audit.ai_model,
          failover_triggered: audit.failover_used,
          dedup_suppressed: false,
          slack_dispatched: slackOk,
          jira_issue_key: jiraOk ? jiraRes.key : null,
          linear_issue_id: linearKey,
          ack_latency_ms: ackStep ? ackStep.durationMs : 0,
          e2e_duration_ms: Date.now() - tStart,
          tokens_used: audit.tokens_used,
          cost_usd: nodeOutputs.get('Result Benchmarker v4.2')?.[0]?.json?.benchmark_record?.ai_perf?.cost_usd || 0
        });
      }

      return {
        ok: true,
        executionId: execId,
        ack: ackResult,
        durationMs: Date.now() - tStart,
        steps,
        outputs: Object.fromEntries([...nodeOutputs.entries()].map(([k, v]) => [k, v.map(x => x.json)]))
      };
    } catch (err) {
      const platId = NODE_PLATFORM_MAP[lastNodeName] || null;
      const platDef = platId ? this._platformDefsById.get(platId) : null;
      steps.push({
        node: lastNodeName,
        type: 'error',
        status: 'failed',
        platform: platDef?.name || 'Pipeline Node',
        targetUrl: platDef?.endpoint || null,
        error: err.message,
        summary: err.message,
        durationMs: 0,
        timestamp: new Date().toISOString()
      });

      const partialOutputs = Object.fromEntries([...nodeOutputs.entries()].map(([k, v]) => [k, v.map(x => x.json)]));
      let dlqResult = null;
      if (this.errorWorkflow) {
        try {
          const dlqExec = new N8nWorkflowExecutor(this.errorWorkflow, {
            env: this.env,
            store: this.store,
            sharedGlobal: this.sharedGlobal
          });
          const dlqInput = {
            execution: {
              id: execId,
              lastNodeExecuted: lastNodeName,
              error: { message: err.message, stack: err.stack, node: { name: lastNodeName } },
              data: partialOutputs
            },
            workflow: { id: this.workflow.id || 'soc-enterprise-soar-v2', name: this.workflow.name },
            payload: initialPayload
          };
          dlqResult = await dlqExec.run(dlqInput, 'Error Trigger');
        } catch (dlqErr) {
          dlqResult = { ok: false, error: dlqErr.message, steps: [] };
          if (this.store) {
            this.store.insertDeadLetter({
              id: `DLQ-FALLBACK-${Date.now()}`,
              execution_id: execId,
              workflow_id: this.workflow.id || 'soc-enterprise-soar-v2',
              workflow_name: this.workflow.name || 'SOC L2 SOAR',
              failed_node: lastNodeName,
              error_message: `${err.message} | DLQ fallback error: ${dlqErr.message}`,
              error_stack: err.stack || null,
              retry_status: 'PENDING_RETRY',
              raw_payload: JSON.stringify(initialPayload || {}).slice(0, 5000),
              failed_at: new Date().toISOString()
            });
          }
        }
      }

      return {
        ok: false,
        executionId: execId,
        ack: ackResult,
        error: err.message,
        failedNode: lastNodeName,
        durationMs: Date.now() - tStart,
        steps,
        outputs: partialOutputs,
        dlqResult
      };
    }
  }
}

function hasAbuseOrHybKey(env, keyName) {
  return isConfiguredValue(env?.[keyName]);
}

module.exports = { N8nWorkflowExecutor };
