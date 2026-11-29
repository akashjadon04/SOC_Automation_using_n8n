/**
 * ═══════════════════════════════════════════════════════════════════════════════
 * N8N WORKFLOW VM EXECUTOR (Zero-Infrastructure Authentic Execution Engine)
 * Architected & Engineered by Akash Jadon (https://akashworks.online)
 * ═══════════════════════════════════════════════════════════════════════════════
 * Executes exported n8n workflow JSONs directly in Node.js without external
 * services: compiles Code v2 nodes verbatim inside isolated VM sandboxes,
 * evaluates n8n {{ ... }} expressions, enforces Code node mode semantics,
 * dispatches live HTTP nodes, handles SplitInBatches/Merge/If/Wait, and
 * automatically routes unhandled exceptions to the linked Error Trigger DLQ.
 */

const fs = require('node:fs');
const vm = require('node:vm');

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
  }

  _evalExpression(expr, ctx) {
    if (typeof expr !== 'string') return expr;
    if (!expr.startsWith('=')) return expr;

    const template = expr.slice(1);
    // Pure single expression check: {{ ... }} covering full string
    const fullMatch = template.match(/^\{\{([\s\S]*)\}\}$/);
    if (fullMatch && !fullMatch[1].includes('{{')) {
      return this._runJsExpr(fullMatch[1], ctx);
    }

    // Interpolated template string with embedded {{ ... }}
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

  async _executeHttpNode(node, items, nodeOutputs, execId) {
    const results = [];
    for (let i = 0; i < items.length; i++) {
      const ctx = this._makeContext(node, items, i, nodeOutputs, execId);
      const params = node.parameters || {};
      const url = this._evalExpression(params.url, ctx);
      const method = (params.method || 'GET').toUpperCase();
      const timeout = params.options?.timeout || 10000;

      const headers = {};
      if (params.headerParameters?.parameters) {
        for (const h of params.headerParameters.parameters) {
          if (h?.name) headers[h.name] = this._evalExpression(h.value, ctx);
        }
      }
      // Inject simulated credentials from $env for testability without hardcoded keys
      if (node.credentials?.httpHeaderAuth?.id === 'groq-cred') {
        headers['Authorization'] = `Bearer ${this.env.GROQ_API_KEY || 'mock-groq-key'}`;
      }
      if (node.credentials?.httpHeaderAuth?.id === 'abuseipdb-cred') {
        headers['Key'] = this.env.ABUSEIPDB_API_KEY || 'mock-abuse-key';
      }
      if (node.credentials?.virusTotalApi) {
        headers['x-apikey'] = this.env.VIRUSTOTAL_API_KEY || 'mock-vt-key';
      }
      if (node.credentials?.alienVaultApi) {
        headers['X-OTX-API-KEY'] = this.env.OTX_API_KEY || 'mock-otx-key';
      }
      if (node.credentials?.httpHeaderAuth?.id === 'hybrid-analysis-cred') {
        headers['api-key'] = this.env.HYBRID_ANALYSIS_API_KEY || 'mock-hybrid-key';
      }
      if (node.credentials?.httpHeaderAuth?.id === 'linear-cred') {
        headers['Authorization'] = this.env.LINEAR_API_KEY || 'mock-linear-key';
      }
      // Propagate simulated header triggers from ingress payload headers
      const ingressHeaders = items[0]?.json?.headers || nodeOutputs.get('Webhook Critical')?.[0]?.json?.headers || {};
      if (ingressHeaders['x-simulate-groq-fail'] === 'true') {
        headers['X-Simulate-Groq-Fail'] = 'true';
      }

      let bodyStr;
      if (params.sendBody && params.jsonBody !== undefined) {
        const evaluated = this._evalExpression(params.jsonBody, ctx);
        bodyStr = typeof evaluated === 'string' ? evaluated : JSON.stringify(evaluated);
        if (!headers['Content-Type'] && !headers['content-type']) {
          headers['Content-Type'] = 'application/json';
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

        if (!resp.ok) {
          const errPayload = {
            error: {
              message: parsed?.error?.message || `HTTP Error ${resp.status}`,
              status: resp.status,
              details: parsed
            },
            statusCode: resp.status
          };
          if (node.onError === 'continueRegularOutput') {
            results.push({ json: errPayload });
          } else {
            throw new Error(`HTTP ${resp.status} at ${node.name}: ${errPayload.error.message}`);
          }
        } else {
          // n8n unwraps top-level JSON arrays returned from HTTP endpoints like Hybrid Analysis
          if (Array.isArray(parsed)) {
            if (parsed.length === 0) results.push({ json: {} });
            else results.push({ json: parsed[0] });
          } else {
            results.push({ json: parsed });
          }
        }
      } catch (err) {
        if (node.onError === 'continueRegularOutput') {
          results.push({ json: { error: { message: err.message, status: 500 }, statusCode: 500 } });
        } else {
          throw err;
        }
      }
    }
    return results;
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

  async run(initialPayload, triggerNodeName = 'Webhook Critical') {
    const execId = `exec-${Date.now()}-${Math.floor(Math.random() * 10000)}`;
    const tStart = Date.now();
    const steps = [];
    const nodeOutputs = new Map();
    const mergeBuffers = new Map(); // tracks merge node inputs
    const splitState = new Map();

    const startItem = { json: initialPayload };
    nodeOutputs.set(triggerNodeName, [startItem]);
    steps.push({
      node: triggerNodeName,
      type: 'trigger',
      status: 'ok',
      durationMs: 0,
      itemsOut: 1,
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
          if (buf.size < expected) continue; // Wait until all inputs arrive

          const merged = [];
          for (let p = 0; p < expected; p++) {
            merged.push(...(buf.get(p) || []));
          }
          mergeBuffers.delete(node.name);
          nodeOutputs.set(node.name, merged);
          steps.push({
            node: node.name, type: node.type, status: 'ok',
            durationMs: Date.now() - stepStart, itemsOut: merged.length,
            timestamp: new Date().toISOString()
          });
          enqueueNext(node.name, 0, merged);
          continue;
        }

        if (node.type === 'n8n-nodes-base.splitInBatches') {
          let state = splitState.get(node.name);
          if (!state) {
            // Initial entry into loop
            state = { remaining: [...task.items], loopResults: [], batchSize: node.parameters?.batchSize || 1 };
            splitState.set(node.name, state);
          } else {
            // Returning from loop tail
            state.loopResults.push(...task.items);
          }

          if (state.remaining.length > 0) {
            const batch = state.remaining.splice(0, state.batchSize);
            nodeOutputs.set(node.name, batch);
            steps.push({
              node: node.name, type: node.type, status: 'loop_batch',
              durationMs: Date.now() - stepStart, itemsOut: batch.length,
              timestamp: new Date().toISOString()
            });
            enqueueNext(node.name, 1, batch); // loop output
          } else {
            const doneItems = state.loopResults;
            splitState.delete(node.name);
            nodeOutputs.set(node.name, doneItems);
            steps.push({
              node: node.name, type: node.type, status: 'done',
              durationMs: Date.now() - stepStart, itemsOut: doneItems.length,
              timestamp: new Date().toISOString()
            });
            enqueueNext(node.name, 0, doneItems); // done output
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
            summary: `HTTP ${code} ACK`,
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
            timestamp: new Date().toISOString()
          });
          enqueueNext(node.name, 0, outItems);
          continue;
        }

        if (node.type === 'n8n-nodes-base.code') {
          const outItems = await this._executeCodeNode(node, task.items, nodeOutputs, execId);
          nodeOutputs.set(node.name, outItems);
          steps.push({
            node: node.name, type: node.type, status: outItems.length ? 'ok' : 'suppressed',
            durationMs: Date.now() - stepStart, itemsOut: outItems.length,
            timestamp: new Date().toISOString()
          });
          enqueueNext(node.name, 0, outItems);
          continue;
        }

        if (node.type === 'n8n-nodes-base.httpRequest') {
          const outItems = await this._executeHttpNode(node, task.items, nodeOutputs, execId);
          nodeOutputs.set(node.name, outItems);
          steps.push({
            node: node.name, type: node.type, status: 'ok',
            durationMs: Date.now() - stepStart, itemsOut: outItems.length,
            timestamp: new Date().toISOString()
          });
          enqueueNext(node.name, 0, outItems);
          continue;
        }

        if (node.type === 'n8n-nodes-base.if') {
          const [tOut, fOut] = this._executeIfNode(node, task.items, nodeOutputs, execId);
          nodeOutputs.set(node.name, [...tOut, ...fOut]);
          steps.push({
            node: node.name, type: node.type, status: tOut.length ? 'branch_true' : 'branch_false',
            durationMs: Date.now() - stepStart, itemsOut: task.items.length,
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
            summary: `Persisted ${node.parameters?.options?.fileName || 'csv'}`,
            timestamp: new Date().toISOString()
          });
          enqueueNext(node.name, 0, task.items);
          continue;
        }

        if (node.type === 'n8n-nodes-base.postgres') {
          if (this.store && task.items[0]?.json) {
            this.store.insertDeadLetter(task.items[0].json);
          }
          nodeOutputs.set(node.name, task.items);
          steps.push({
            node: node.name, type: node.type, status: 'ok',
            durationMs: Date.now() - stepStart, itemsOut: task.items.length,
            timestamp: new Date().toISOString()
          });
          enqueueNext(node.name, 0, task.items);
          continue;
        }

        if (node.type === 'n8n-nodes-base.googleSheets') {
          nodeOutputs.set(node.name, task.items);
          steps.push({
            node: node.name, type: node.type, status: 'ok',
            durationMs: Date.now() - stepStart, itemsOut: task.items.length,
            timestamp: new Date().toISOString()
          });
          enqueueNext(node.name, 0, task.items);
          continue;
        }
      }

      // Persist audit execution record if summarizer completed
      const sumOut = nodeOutputs.get('C — SOC Alert Summarizer v6 (Enterprise)')?.[0]?.json;
      if (this.store && sumOut?.AUDIT) {
        const audit = sumOut.AUDIT;
        const jiraRes = nodeOutputs.get('E — Create Jira Incident')?.[0]?.json;
        const linearRes = nodeOutputs.get('E — Create Linear Issue')?.[0]?.json;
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
          slack_dispatched: Boolean(nodeOutputs.get('E — Dispatch Slack SecOps')),
          jira_issue_key: jiraRes?.key || null,
          linear_issue_id: linearRes?.data?.issueCreate?.issue?.identifier || null,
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
      steps.push({
        node: lastNodeName,
        type: 'error',
        status: 'failed',
        error: err.message,
        durationMs: 0,
        timestamp: new Date().toISOString()
      });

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
            data: Object.fromEntries(nodeOutputs.entries())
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
        dlqResult
      };
    }
  }
}

module.exports = { N8nWorkflowExecutor };
