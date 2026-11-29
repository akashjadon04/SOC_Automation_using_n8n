/**
 * ═══════════════════════════════════════════════════════════════════════════════
 * N8N WORKFLOW ENGINE (Authentic Node Execution + Real Platform Telemetry)
 * Architected & Engineered by Akash Jadon (https://akashworks.online)
 * ═══════════════════════════════════════════════════════════════════════════════
 * Executes exported n8n workflow JSONs directly in Node.js: compiles Code v2 nodes
 * inside isolated VM sandboxes, evaluates n8n {{ ... }} expressions, dispatches real
 * external HTTP/GraphQL/Postgres/Sheets calls with .env credentials, surfaces real
 * errors and connected URLs per node, and invokes the linked Error Trigger DLQ.
 */

const fs = require('node:fs');
const vm = require('node:vm');
const { insertDeadLetterPostgres } = require('./pg-wire');
const {
  NODE_PLATFORM_MAP,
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
    if ((node.name === 'C — TI VT Hash' || node.name === 'C — TI Hybrid Analysis') && !hasHash) {
      return 'No SHA256 hash IOC in alert';
    }
    if (node.name === 'C — TI OTX' && !hasDomOrUrl && !hasIp) {
      return 'No public URL, domain, or IP IOC in alert';
    }
    return null;
  }

  async _executeHttpNode(node, items, nodeOutputs, execId) {
    const results = [];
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
      summary: null
    };

    const iocs = nodeOutputs.get('C — Extract IOCs')?.[0]?.json?._e?.iocs;

    for (let i = 0; i < items.length; i++) {
      const ctx = this._makeContext(node, items, i, nodeOutputs, execId);
      const params = node.parameters || {};
      let url = String(this._evalExpression(params.url, ctx) || '');
      const method = (params.method || 'GET').toUpperCase();
      const timeout = params.options?.timeout || 10000;
      const isMock = this._isMockMode();

      stepMeta.targetUrl = sanitizeUrl(url);

      // 1. Skip TI calls cleanly when the alert simply contains no matching IOC (prevents dummy 404s)
      const skipReason = this._checkNoIocSkip(node, iocs);
      if (skipReason) {
        stepMeta.statusOverride = 'skipped';
        stepMeta.summary = `Skipped (${skipReason})`;
        results.push({ json: { _skipped_no_ioc: true, _skip_reason: skipReason, targetUrl: stepMeta.targetUrl } });
        continue;
      }

      // 2. Build headers strictly from real configured credentials (NEVER fake mock keys in live mode)
      const headers = {};
      if (params.headerParameters?.parameters) {
        for (const h of params.headerParameters.parameters) {
          if (h?.name) headers[h.name] = this._evalExpression(h.value, ctx);
        }
      }

      const credId = node.credentials?.httpHeaderAuth?.id;
      if (credId === 'groq-cred') {
        if (isConfiguredValue(this.env.GROQ_API_KEY) || isMock) {
          headers['Authorization'] = `Bearer ${this.env.GROQ_API_KEY || 'mock-groq-key'}`;
        }
      } else if (credId === 'abuseipdb-cred') {
        if (isConfiguredValue(this.env.ABUSEIPDB_API_KEY) || isMock) {
          headers['Key'] = this.env.ABUSEIPDB_API_KEY || 'mock-abuse-key';
        }
      } else if (node.credentials?.virusTotalApi) {
        if (isConfiguredValue(this.env.VIRUSTOTAL_API_KEY) || isMock) {
          headers['x-apikey'] = this.env.VIRUSTOTAL_API_KEY || 'mock-vt-key';
        }
      } else if (node.credentials?.alienVaultApi) {
        if (isConfiguredValue(this.env.OTX_API_KEY) || isMock) {
          headers['X-OTX-API-KEY'] = this.env.OTX_API_KEY || 'mock-otx-key';
        }
      } else if (credId === 'hybrid-analysis-cred') {
        headers['User-Agent'] = headers['User-Agent'] || 'Falcon Sandbox';
        headers['Accept'] = headers['Accept'] || 'application/json';
        if (isConfiguredValue(this.env.HYBRID_ANALYSIS_API_KEY) || isMock) {
          headers['api-key'] = this.env.HYBRID_ANALYSIS_API_KEY || 'mock-hybrid-key';
        }
      } else if (node.credentials?.googlePalmApi) {
        if (isConfiguredValue(this.env.GEMINI_API_KEY)) {
          headers['x-goog-api-key'] = this.env.GEMINI_API_KEY.trim();
        }
      } else if (node.credentials?.jiraSoftwareCloudApi) {
        if (isConfiguredValue(this.env.JIRA_EMAIL) && isConfiguredValue(this.env.JIRA_API_TOKEN)) {
          const basic = Buffer.from(`${this.env.JIRA_EMAIL.trim()}:${this.env.JIRA_API_TOKEN.trim()}`).toString('base64');
          headers['Authorization'] = `Basic ${basic}`;
          headers['Accept'] = 'application/json';
        }
      } else if (credId === 'linear-cred') {
        if (isConfiguredValue(this.env.LINEAR_API_KEY) || isMock) {
          headers['Authorization'] = this.env.LINEAR_API_KEY || 'mock-linear-key';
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

      // Support Slack Bot API fallback cleanly if Webhook URL isn't used
      if (node.credentials?.slackApi && !isMock) {
        const webhookUnconfigured = !isConfiguredValue(url);
        if (webhookUnconfigured && isConfiguredValue(this.env.SLACK_BOT_TOKEN) && isConfiguredValue(this.env.SLACK_CHANNEL_ID)) {
          url = 'https://slack.com/api/chat.postMessage';
          stepMeta.targetUrl = url;
          headers['Authorization'] = `Bearer ${this.env.SLACK_BOT_TOKEN.trim()}`;
          headers['Content-Type'] = 'application/json; charset=utf-8';
          const parsedBody = bodyStr ? JSON.parse(bodyStr) : {};
          bodyStr = JSON.stringify({ ...parsedBody, channel: this.env.SLACK_CHANNEL_ID.trim() });
        } else if (webhookUnconfigured) {
          const msg = `CONFIG_MISSING: Set SLACK_WEBHOOK_URL (or SLACK_BOT_TOKEN + SLACK_CHANNEL_ID) in .env`;
          stepMeta = { ...stepMeta, statusOverride: 'config_missing', configured: false, error: msg, summary: msg };
          const errPayload = { error: { message: msg, status: null }, statusCode: null, targetUrl: stepMeta.targetUrl, platform: platformName };
          if (node.onError === 'continueRegularOutput') { results.push({ json: errPayload }); continue; }
          throw new Error(msg);
        }
      }

      // Validate placeholder SaaS tenant URLs before issuing useless requests to dummy hostnames
      if (node.credentials?.jiraSoftwareCloudApi && !isMock) {
        const baseOk = isConfiguredValue(this.env.JIRA_BASE_URL) && !url.includes('your-org.atlassian.net') && !url.includes('your-domain.atlassian.net');
        const authOk = isConfiguredValue(this.env.JIRA_EMAIL) && isConfiguredValue(this.env.JIRA_API_TOKEN);
        if (!baseOk || !authOk) {
          const msg = `CONFIG_MISSING: Set JIRA_BASE_URL, JIRA_EMAIL, and JIRA_API_TOKEN in .env (target: ${stepMeta.targetUrl})`;
          stepMeta = { ...stepMeta, statusOverride: 'config_missing', configured: false, error: msg, summary: msg };
          const errPayload = { error: { message: msg, status: null }, statusCode: null, targetUrl: stepMeta.targetUrl, platform: platformName };
          if (node.onError === 'continueRegularOutput') { results.push({ json: errPayload }); continue; }
          throw new Error(msg);
        }
      }

      // Explicit Groq Outage simulation header -> bypasses Groq cleanly ONLY when user triggers Failover test
      const ingressHeaders = items[0]?.json?.headers || nodeOutputs.get('Webhook Critical')?.[0]?.json?.headers || {};
      if (node.name === 'C — AI Investigation Groq' && ingressHeaders['x-simulate-groq-fail'] === 'true') {
        if (isMock) {
          headers['X-Simulate-Groq-Fail'] = 'true';
        } else {
          const msg = 'SIMULATED_OUTAGE (503): Groq intentionally failed to verify live Gemini 2.5 failover';
          stepMeta = { ...stepMeta, httpStatus: 503, statusOverride: 'error', error: msg, summary: msg };
          results.push({ json: { error: { message: msg, status: 503 }, statusCode: 503, targetUrl: stepMeta.targetUrl } });
          continue;
        }
      }

      try {
        const resp = await fetch(url, {
          method,
          headers,
          body: ['POST', 'PUT', 'PATCH'].includes(method) ? bodyStr : undefined,
          signal: AbortSignal.timeout(timeout)
        });
        const text = await resp.text();
        let parsed;
        try { parsed = JSON.parse(text); } catch { parsed = { body: text }; }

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
            error: {
              message: errMsg,
              status: effStatus,
              details: parsed
            },
            statusCode: effStatus,
            targetUrl: stepMeta.targetUrl,
            platform: platformName
          };
          if (node.onError === 'continueRegularOutput') {
            results.push({ json: errPayload });
          } else {
            throw new Error(`HTTP ${resp.status} at ${node.name} (${stepMeta.targetUrl}): ${errMsg}`);
          }
        } else {
          stepMeta = {
            ...stepMeta,
            httpStatus: resp.status,
            statusOverride: 'ok',
            error: null,
            summary: parsed?.key ? `Created ${parsed.key} (HTTP ${resp.status})`
              : parsed?.data?.issueCreate?.issue?.identifier ? `Created ${parsed.data.issueCreate.issue.identifier} (HTTP ${resp.status})`
              : `HTTP ${resp.status} OK`
          };
          if (Array.isArray(parsed)) {
            if (parsed.length === 0) results.push({ json: {} });
            else results.push({ json: parsed[0] });
          } else {
            results.push({ json: parsed });
          }
        }
      } catch (err) {
        const netMsg = err.cause?.code ? `${err.cause.code}: ${err.message}` : err.message;
        stepMeta = { ...stepMeta, httpStatus: null, statusOverride: 'error', error: netMsg, summary: `NET ERROR: ${netMsg.slice(0, 96)}` };
        if (node.onError === 'continueRegularOutput') {
          results.push({
            json: { error: { message: netMsg, status: 500 }, statusCode: 500, targetUrl: stepMeta.targetUrl, platform: platformName }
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
        : j.ok ? `${j.engine}: HTTP 200 OK`
        : `${j.engine}: HTTP ${j.statusCode || j.status_code || 'ERR'} (${j.errorDetail || 'failed'})`;
    }
    if (nodeName === 'C — Aggregate TI' && j._e?.threat_intel?.summary) {
      const s = j._e.threat_intel.summary;
      return `Verdict=${s.verdict} (Score ${s.score}, ${s.engines_ok} OK, ${s.engines_error} Err, ${s.engines_skipped} Skip)`;
    }
    if (nodeName.includes('Parse AI') && j.AUDIT) {
      return `${j.AUDIT.ai_provider}: ${j.AUDIT.analysis?.verdict} (Risk ${j.AUDIT.analysis?.risk_score}/100)`;
    }
    if (nodeName === 'C — SOC Alert Summarizer v6 (Enterprise)' && j.AUDIT) {
      return `Built Slack Block Kit + Ticket Payloads (Escalate=${j.shouldCreateTicket})`;
    }
    if (nodeName === 'Result Benchmarker v4.2' && j.benchmark_record) {
      return `E2E ${j.benchmark_record.timing.e2e_total_s}s • Cost $${j.benchmark_record.ai_perf.cost_usd}`;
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
          const sleepMs = Math.min(Math.max(0, amt * 1000), 2500);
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
            ? (tOut.length ? 'Primary AI failed -> Routing to Gemini 2.5 Backup' : 'Primary AI healthy -> Proceeding to Verdict')
            : (tOut.length ? 'Threat confirmed -> Opening Jira & Linear tickets' : 'Safe/Benign -> Skipping ticket creation');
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
          let pgResult = {
            ok: true,
            configured: true,
            status: 'ok',
            targetUrl: 'sqlite://logs/soc_enterprise.db (test mode)',
            durationMs: Date.now() - stepStart,
            error: null
          };
          if (!this._isMockMode() && rec) {
            pgResult = await insertDeadLetterPostgres(this.env, rec);
          }
          const outItem = [{ json: { ...rec, postgresResult: pgResult, localSqliteBackup: true } }];
          nodeOutputs.set(node.name, outItem);
          steps.push({
            node: node.name,
            type: node.type,
            status: pgResult.ok ? 'ok' : pgResult.status,
            durationMs: pgResult.durationMs ?? (Date.now() - stepStart),
            itemsOut: outItem.length,
            platform: 'PostgreSQL DLQ Database',
            targetUrl: pgResult.targetUrl,
            configured: pgResult.configured,
            error: pgResult.error || null,
            summary: pgResult.ok
              ? `Committed to ${pgResult.targetUrl}`
              : `${pgResult.error} (Local SQLite Vault saved backup)`,
            timestamp: new Date().toISOString()
          });
          enqueueNext(node.name, 0, outItem);
          continue;
        }

        if (node.type === 'n8n-nodes-base.googleSheets') {
          const rec = task.items[0]?.json || {};
          let gsResult = {
            ok: true,
            configured: true,
            status: 'ok',
            targetUrl: 'logs/dlq_sheets_mirror.json (test mode)',
            httpStatus: 200,
            durationMs: Date.now() - stepStart,
            error: null
          };
          if (!this._isMockMode()) {
            const rowValues = [
              rec.id || '',
              rec.execution_id || '',
              rec.failed_node || '',
              rec.error_message || '',
              rec.alert_id || '',
              rec.failed_at || '',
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
            platform: 'Google Sheets API v4 (DLQ Audit)',
            targetUrl: gsResult.targetUrl,
            httpStatus: gsResult.httpStatus || null,
            configured: gsResult.configured,
            error: gsResult.error || null,
            summary: gsResult.ok
              ? `Appended DLQ row to Google Sheets (HTTP ${gsResult.httpStatus || 200})`
              : gsResult.error,
            timestamp: new Date().toISOString()
          });
          enqueueNext(node.name, 0, outItem);
          continue;
        }
      }

      // Persist audit execution record if summarizer completed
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

module.exports = { N8nWorkflowExecutor };
