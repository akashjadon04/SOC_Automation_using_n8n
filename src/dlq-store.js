/**
 * ═══════════════════════════════════════════════════════════════════════════════
 * SOC ENTERPRISE STORE — ACID SQLite Incidents, DLQ, Audit CSV & Sheets Ledger
 * Architected & Engineered by Akash Jadon (https://akashworks.online)
 * ═══════════════════════════════════════════════════════════════════════════════
 */

const fs = require('node:fs');
const path = require('node:path');
const { DatabaseSync } = require('node:sqlite');

const ROOT_DIR = path.resolve(__dirname, '..');
const DEFAULT_LOGS_DIR = path.join(ROOT_DIR, 'logs');
const SCHEMA_PATH = path.join(ROOT_DIR, 'sql', 'init_dead_letter.sql');

class EnterpriseStore {
  constructor(options = {}) {
    this.logsDir = options.logsDir || DEFAULT_LOGS_DIR;
    fs.mkdirSync(this.logsDir, { recursive: true });

    this.dbPath = options.dbPath || path.join(this.logsDir, 'soc_enterprise.db');
    this.csvPath = options.csvPath || path.join(this.logsDir, 'soc_benchmark_audit.csv');
    this.dlqJsonlPath = options.dlqJsonlPath || path.join(this.logsDir, 'dead_letter_queue.jsonl');
    this.sheetsAuditPath = options.sheetsAuditPath || path.join(this.logsDir, 'dlq_sheets_mirror.json');

    this.db = new DatabaseSync(this.dbPath);
    const schemaSql = fs.readFileSync(SCHEMA_PATH, 'utf8');
    this.db.exec(schemaSql);
  }

  nextSequenceKey(prefix, startAt = 1000) {
    const row = this.db.prepare('SELECT COUNT(*) AS cnt FROM soc_incidents WHERE provider = ?').get(prefix === 'INC' ? 'sqlite-jira-local' : 'sqlite-linear-local');
    return `${prefix}-${startAt + Number(row?.cnt || 0) + 1}`;
  }

  insertIncident(inc) {
    const stmt = this.db.prepare(`
      INSERT OR REPLACE INTO soc_incidents (
        id, incident_key, provider, execution_id, alert_id, title,
        severity, risk_score, verdict, status, summary, external_url
      ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
    `);
    stmt.run(
      inc.id,
      inc.incident_key,
      inc.provider,
      inc.execution_id,
      inc.alert_id,
      inc.title,
      inc.severity,
      inc.risk_score ?? 0,
      inc.verdict,
      inc.status || 'OPEN',
      inc.summary || '',
      inc.external_url || null
    );
    return inc;
  }

  listIncidents(provider = null, limit = 50) {
    if (provider) {
      return this.db.prepare('SELECT * FROM soc_incidents WHERE provider = ? ORDER BY created_at DESC LIMIT ?').all(provider, limit);
    }
    return this.db.prepare('SELECT * FROM soc_incidents ORDER BY created_at DESC LIMIT ?').all(limit);
  }

  insertDeadLetter(record) {
    const stmt = this.db.prepare(`
      INSERT OR REPLACE INTO soc_dead_letter_queue (
        id, execution_id, workflow_id, workflow_name, failed_node,
        error_message, error_stack, alert_id, rule_id, severity,
        retry_status, raw_payload, failed_at
      ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
    `);

    stmt.run(
      record.id,
      record.execution_id,
      record.workflow_id,
      record.workflow_name,
      record.failed_node,
      record.error_message,
      record.error_stack || null,
      record.alert_id || null,
      record.rule_id || null,
      record.severity || 'DLQ_CRITICAL',
      record.retry_status || 'PENDING_RETRY',
      record.raw_payload,
      record.failed_at
    );

    fs.appendFileSync(this.dlqJsonlPath, JSON.stringify(record) + '\n', 'utf8');

    let sheets = [];
    if (fs.existsSync(this.sheetsAuditPath)) {
      try { sheets = JSON.parse(fs.readFileSync(this.sheetsAuditPath, 'utf8')); } catch { sheets = []; }
    }
    sheets.unshift({
      DLQ_ID: record.id,
      Execution_ID: record.execution_id,
      Failed_Node: record.failed_node,
      Error_Message: record.error_message,
      Alert_ID: record.alert_id,
      Failed_At: record.failed_at,
      Raw_Payload: String(record.raw_payload).slice(0, 1000)
    });
    fs.writeFileSync(this.sheetsAuditPath, JSON.stringify(sheets.slice(0, 200), null, 2), 'utf8');
    return record;
  }

  insertAuditExecution(rec) {
    const stmt = this.db.prepare(`
      INSERT OR REPLACE INTO soc_audit_executions (
        id, execution_id, alert_id, rule_id, rule_level, agent_name,
        verdict, severity_tier, risk_score, ti_verdict, ti_score,
        ai_provider, ai_model, failover_triggered, dedup_suppressed,
        slack_dispatched, jira_issue_key, linear_issue_id,
        ack_latency_ms, e2e_duration_ms, tokens_used, cost_usd
      ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
    `);

    stmt.run(
      rec.id,
      rec.execution_id,
      rec.alert_id,
      rec.rule_id || null,
      rec.rule_level ?? null,
      rec.agent_name || null,
      rec.verdict || null,
      rec.severity_tier || null,
      rec.risk_score ?? null,
      rec.ti_verdict || null,
      rec.ti_score ?? null,
      rec.ai_provider || null,
      rec.ai_model || null,
      rec.failover_triggered ? 1 : 0,
      rec.dedup_suppressed ? 1 : 0,
      rec.slack_dispatched ? 1 : 0,
      rec.jira_issue_key || null,
      rec.linear_issue_id || null,
      rec.ack_latency_ms ?? null,
      rec.e2e_duration_ms ?? null,
      rec.tokens_used ?? 0,
      rec.cost_usd ?? 0
    );
    return rec;
  }

  appendCsvRow(csvText) {
    if (!csvText) return;
    const lines = csvText.split('\n');
    if (!fs.existsSync(this.csvPath)) {
      const hasHeader = lines[0].startsWith('id,alert_id,');
      if (!hasHeader) {
        const header = [
          'id','alert_id','session_ts',
          'rule_id','rule_level','severity_tier','verdict','confidence','risk_score','is_malicious',
          'net_ingest_lag_s','ti_processing_s','ai_pipeline_s','soar_internal_s','e2e_total_s','anomaly_flag',
          'ai_provider','ai_model','tokens_used','cost_usd','response_ms',
          'engines_total','engines_ok','engines_skipped','engines_error','ti_verdict','ti_score','ioc_count',
          'is_first','attempt_count','suppressed',
          'raw_payload_bytes','summary_bytes','compression_ratio'
        ].join(',');
        fs.writeFileSync(this.csvPath, header + '\n' + csvText + '\n', 'utf8');
      } else {
        fs.writeFileSync(this.csvPath, csvText + '\n', 'utf8');
      }
    } else {
      const dataLine = lines[0].startsWith('id,alert_id,') ? lines.slice(1).join('\n') : csvText;
      if (dataLine.trim()) {
        fs.appendFileSync(this.csvPath, dataLine + '\n', 'utf8');
      }
    }
  }

  listDeadLetters(limit = 50) {
    return this.db.prepare('SELECT * FROM soc_dead_letter_queue ORDER BY created_at DESC LIMIT ?').all(limit);
  }

  listAuditExecutions(limit = 50) {
    return this.db.prepare('SELECT * FROM soc_audit_executions ORDER BY created_at DESC LIMIT ?').all(limit);
  }

  readCsv() {
    if (!fs.existsSync(this.csvPath)) return '';
    return fs.readFileSync(this.csvPath, 'utf8');
  }

  reset() {
    this.db.exec('DELETE FROM soc_dead_letter_queue; DELETE FROM soc_audit_executions; DELETE FROM soc_incidents;');
    for (const p of [this.csvPath, this.dlqJsonlPath, this.sheetsAuditPath]) {
      if (fs.existsSync(p)) fs.unlinkSync(p);
    }
  }

  close() {
    this.db.close();
  }
}

module.exports = { EnterpriseStore };
