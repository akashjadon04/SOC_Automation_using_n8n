-- ═══════════════════════════════════════════════════════════════════════════════
-- SOC ENTERPRISE SOAR — DEAD-LETTER QUEUE & AUDIT SCHEMA
-- Architected & Engineered by Akash Jadon (https://akashworks.online)
-- Compatible with PostgreSQL 14+ and SQLite 3
-- ═══════════════════════════════════════════════════════════════════════════════

CREATE TABLE IF NOT EXISTS soc_dead_letter_queue (
    id              TEXT PRIMARY KEY,
    execution_id    TEXT NOT NULL,
    workflow_id     TEXT NOT NULL,
    workflow_name   TEXT NOT NULL,
    failed_node     TEXT NOT NULL,
    error_message   TEXT NOT NULL,
    error_stack     TEXT,
    alert_id        TEXT,
    rule_id         TEXT,
    severity        TEXT DEFAULT 'DLQ_CRITICAL',
    retry_status    TEXT DEFAULT 'PENDING_RETRY',
    raw_payload     TEXT NOT NULL,
    failed_at       TEXT NOT NULL,
    created_at      TIMESTAMP DEFAULT CURRENT_TIMESTAMP
);

CREATE INDEX IF NOT EXISTS idx_dlq_execution_id ON soc_dead_letter_queue(execution_id);
CREATE INDEX IF NOT EXISTS idx_dlq_failed_at ON soc_dead_letter_queue(failed_at);

CREATE TABLE IF NOT EXISTS soc_audit_executions (
    id                  TEXT PRIMARY KEY,
    execution_id        TEXT NOT NULL,
    alert_id            TEXT NOT NULL,
    rule_id             TEXT,
    rule_level          INTEGER,
    agent_name          TEXT,
    verdict             TEXT,
    severity_tier       TEXT,
    risk_score          INTEGER,
    ti_verdict          TEXT,
    ti_score            INTEGER,
    ai_provider         TEXT,
    ai_model            TEXT,
    failover_triggered  INTEGER DEFAULT 0,
    dedup_suppressed    INTEGER DEFAULT 0,
    slack_dispatched    INTEGER DEFAULT 0,
    jira_issue_key      TEXT,
    linear_issue_id     TEXT,
    ack_latency_ms      INTEGER,
    e2e_duration_ms     INTEGER,
    tokens_used         INTEGER DEFAULT 0,
    cost_usd            REAL DEFAULT 0.0,
    created_at          TIMESTAMP DEFAULT CURRENT_TIMESTAMP
);

CREATE INDEX IF NOT EXISTS idx_audit_alert_id ON soc_audit_executions(alert_id);
CREATE INDEX IF NOT EXISTS idx_audit_created_at ON soc_audit_executions(created_at);

CREATE TABLE IF NOT EXISTS soc_incidents (
    id              TEXT PRIMARY KEY,
    incident_key    TEXT NOT NULL,
    provider        TEXT NOT NULL,
    execution_id    TEXT NOT NULL,
    alert_id        TEXT NOT NULL,
    title           TEXT NOT NULL,
    severity        TEXT NOT NULL,
    risk_score      INTEGER DEFAULT 0,
    verdict         TEXT NOT NULL,
    status          TEXT DEFAULT 'OPEN',
    summary         TEXT,
    external_url    TEXT,
    created_at      TIMESTAMP DEFAULT CURRENT_TIMESTAMP
);

CREATE INDEX IF NOT EXISTS idx_incidents_exec_id ON soc_incidents(execution_id);
