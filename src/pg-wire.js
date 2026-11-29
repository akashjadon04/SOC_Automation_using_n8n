/**
 * ═══════════════════════════════════════════════════════════════════════════════
 * ZERO-DEPENDENCY POSTGRESQL v3 WIRE CLIENT (Trust, Cleartext, MD5, SCRAM-SHA-256)
 * Engineered by Akash Jadon (https://akashworks.online)
 * ═══════════════════════════════════════════════════════════════════════════════
 */

const net = require('node:net');
const crypto = require('node:crypto');

function hmacSha256(key, msg) {
  return crypto.createHmac('sha256', key).update(msg).digest();
}

function sha256(buf) {
  return crypto.createHash('sha256').update(buf).digest();
}

function xorBuf(a, b) {
  const out = Buffer.allocUnsafe(a.length);
  for (let i = 0; i < a.length; i++) out[i] = a[i] ^ b[i];
  return out;
}

function parsePgConfig(env = {}) {
  if (env.POSTGRES_URL && /^postgres(ql)?:\/\//i.test(env.POSTGRES_URL)) {
    const u = new URL(env.POSTGRES_URL);
    return {
      host: u.hostname,
      port: Number(u.port || 5432),
      user: decodeURIComponent(u.username || 'postgres'),
      password: decodeURIComponent(u.password || ''),
      database: (u.pathname || '/postgres').replace(/^\//, '') || 'postgres'
    };
  }
  if (env.POSTGRES_HOST) {
    return {
      host: env.POSTGRES_HOST,
      port: Number(env.POSTGRES_PORT || 5432),
      user: env.POSTGRES_USER || 'soc_admin',
      password: env.POSTGRES_PASSWORD || '',
      database: env.POSTGRES_DB || 'soc_dlq'
    };
  }
  return null;
}

function buildStartupPacket(user, database) {
  const kv = Buffer.concat([
    Buffer.from('user\0' + user + '\0', 'utf8'),
    Buffer.from('database\0' + database + '\0\0', 'utf8')
  ]);
  const len = 8 + kv.length;
  const buf = Buffer.allocUnsafe(len);
  buf.writeInt32BE(len, 0);
  buf.writeInt32BE(196608, 4); // v3.0
  kv.copy(buf, 8);
  return buf;
}

function frameMsg(typeByte, payloadBuf) {
  const len = 4 + payloadBuf.length;
  const buf = Buffer.allocUnsafe(1 + len);
  buf.writeUInt8(typeByte.charCodeAt(0), 0);
  buf.writeInt32BE(len, 1);
  payloadBuf.copy(buf, 5);
  return buf;
}

function frameSaslInitial(mechanism, initialResponse) {
  const mechBuf = Buffer.from(mechanism + '\0', 'utf8');
  const respBuf = Buffer.from(initialResponse, 'utf8');
  const lenBuf = Buffer.allocUnsafe(4);
  lenBuf.writeInt32BE(respBuf.length, 0);
  return frameMsg('p', Buffer.concat([mechBuf, lenBuf, respBuf]));
}

function parsePgError(payload) {
  let pos = 0;
  const fields = {};
  while (pos < payload.length) {
    const code = String.fromCharCode(payload[pos]);
    pos++;
    if (code === '\0') break;
    const end = payload.indexOf(0, pos);
    if (end === -1) break;
    fields[code] = payload.toString('utf8', pos, end);
    pos = end + 1;
  }
  return `${fields.S || 'ERROR'}${fields.C ? ' [' + fields.C + ']' : ''}: ${fields.M || 'PostgreSQL error'}`;
}

function sqlLiteral(val) {
  if (val === null || val === undefined) return 'NULL';
  return "'" + String(val).replace(/'/g, "''") + "'";
}

async function runPgQuery(config, sqlQuery, timeoutMs = 4500) {
  return new Promise((resolve, reject) => {
    const t0 = Date.now();
    const socket = net.createConnection({ host: config.host, port: config.port });
    let recv = Buffer.alloc(0);
    let settled = false;
    let querySent = false;
    let scramState = null;

    const finishErr = (err) => {
      if (settled) return;
      settled = true;
      socket.destroy();
      reject(err instanceof Error ? err : new Error(String(err)));
    };

    const timer = setTimeout(() => {
      finishErr(new Error(`PostgreSQL connection timeout (${timeoutMs}ms) connecting to ${config.host}:${config.port}`));
    }, timeoutMs);

    const done = (result) => {
      if (settled) return;
      settled = true;
      clearTimeout(timer);
      try { socket.write(frameMsg('X', Buffer.alloc(0))); } catch {}
      socket.end();
      resolve({ ...result, durationMs: Date.now() - t0 });
    };

    socket.on('error', (err) => {
      clearTimeout(timer);
      finishErr(new Error(`PostgreSQL ${err.code || 'NET_ERR'}: ${err.message} (${config.host}:${config.port})`));
    });

    socket.on('connect', () => {
      socket.write(buildStartupPacket(config.user, config.database));
    });

    socket.on('data', (chunk) => {
      recv = Buffer.concat([recv, chunk]);
      while (recv.length >= 5) {
        const type = String.fromCharCode(recv[0]);
        const msgLen = recv.readInt32BE(1);
        if (recv.length < 1 + msgLen) break;
        const payload = recv.subarray(5, 1 + msgLen);
        recv = recv.subarray(1 + msgLen);

        if (type === 'E') {
          clearTimeout(timer);
          return finishErr(new Error(parsePgError(payload)));
        }

        if (type === 'R') {
          const authType = payload.readInt32BE(0);
          if (authType === 0) {
            // AuthenticationOk
          } else if (authType === 3) {
            socket.write(frameMsg('p', Buffer.from((config.password || '') + '\0', 'utf8')));
          } else if (authType === 5) {
            const salt = payload.subarray(4, 8);
            const inner = crypto.createHash('md5').update((config.password || '') + config.user).digest('hex');
            const outer = crypto.createHash('md5').update(Buffer.concat([Buffer.from(inner, 'utf8'), salt])).digest('hex');
            socket.write(frameMsg('p', Buffer.from('md5' + outer + '\0', 'utf8')));
          } else if (authType === 10) {
            const nonce = crypto.randomBytes(18).toString('base64');
            const clientFirstBare = `n=,r=${nonce}`;
            scramState = { nonce, clientFirstBare };
            socket.write(frameSaslInitial('SCRAM-SHA-256', `n,,${clientFirstBare}`));
          } else if (authType === 11 && scramState) {
            const serverFirst = payload.toString('utf8');
            const parts = Object.fromEntries(serverFirst.split(',').map(p => [p[0], p.slice(2)]));
            const salt = Buffer.from(parts.s, 'base64');
            const iter = parseInt(parts.i, 10);
            const saltedPwd = crypto.pbkdf2Sync(config.password || '', salt, iter, 32, 'sha256');
            const clientKey = hmacSha256(saltedPwd, 'Client Key');
            const storedKey = sha256(clientKey);
            const clientFinalNoProof = `c=biws,r=${parts.r}`;
            const authMessage = `${scramState.clientFirstBare},${serverFirst},${clientFinalNoProof}`;
            const clientSig = hmacSha256(storedKey, authMessage);
            const proof = xorBuf(clientKey, clientSig).toString('base64');
            const clientFinal = `${clientFinalNoProof},p=${proof}`;
            socket.write(frameMsg('p', Buffer.from(clientFinal, 'utf8')));
          } else if (authType === 12) {
            // AuthenticationSASLFinal
          } else {
            return finishErr(new Error(`Unsupported PostgreSQL auth method code=${authType}`));
          }
        } else if (type === 'Z') {
          if (!querySent) {
            querySent = true;
            socket.write(frameMsg('Q', Buffer.from(sqlQuery + '\0', 'utf8')));
          } else {
            done({ ok: true, host: config.host, port: config.port, database: config.database });
            return;
          }
        }
      }
    });
  });
}

async function insertDeadLetterPostgres(env, record) {
  const cfg = parsePgConfig(env);
  if (!cfg) {
    return {
      ok: false,
      configured: false,
      status: 'config_missing',
      targetUrl: 'postgresql://<POSTGRES_HOST>:5432/soc_dlq',
      error: 'CONFIG_MISSING: Set POSTGRES_URL or POSTGRES_HOST/POSTGRES_USER/POSTGRES_PASSWORD in .env (or run docker compose up -d postgres-dlq)'
    };
  }
  const targetUrl = `postgresql://${cfg.user}@${cfg.host}:${cfg.port}/${cfg.database}/soc_dead_letter_queue`;
  const ddlAndInsert = `
    CREATE TABLE IF NOT EXISTS soc_dead_letter_queue (
      id TEXT PRIMARY KEY,
      execution_id TEXT NOT NULL,
      workflow_id TEXT NOT NULL,
      workflow_name TEXT NOT NULL,
      failed_node TEXT NOT NULL,
      error_message TEXT NOT NULL,
      error_stack TEXT,
      alert_id TEXT,
      rule_id TEXT,
      severity TEXT DEFAULT 'DLQ_CRITICAL',
      retry_status TEXT DEFAULT 'PENDING_RETRY',
      raw_payload TEXT NOT NULL,
      failed_at TEXT NOT NULL,
      created_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP
    );
    INSERT INTO soc_dead_letter_queue (
      id, execution_id, workflow_id, workflow_name, failed_node,
      error_message, error_stack, alert_id, rule_id, severity,
      retry_status, raw_payload, failed_at
    ) VALUES (
      ${sqlLiteral(record.id)}, ${sqlLiteral(record.execution_id)}, ${sqlLiteral(record.workflow_id)},
      ${sqlLiteral(record.workflow_name)}, ${sqlLiteral(record.failed_node)}, ${sqlLiteral(record.error_message)},
      ${sqlLiteral(record.error_stack)}, ${sqlLiteral(record.alert_id)}, ${sqlLiteral(record.rule_id)},
      ${sqlLiteral(record.severity)}, ${sqlLiteral(record.retry_status)}, ${sqlLiteral(record.raw_payload)},
      ${sqlLiteral(record.failed_at)}
    ) ON CONFLICT (id) DO UPDATE SET retry_status = EXCLUDED.retry_status;
  `;

  try {
    const res = await runPgQuery(cfg, ddlAndInsert, 4500);
    return { ok: true, configured: true, status: 'ok', targetUrl, durationMs: res.durationMs };
  } catch (err) {
    return { ok: false, configured: true, status: 'error', targetUrl, error: err.message };
  }
}

async function probePostgres(env) {
  const cfg = parsePgConfig(env);
  if (!cfg) {
    return {
      configured: false,
      status: 'config_missing',
      targetUrl: 'postgresql://localhost:5432/soc_dlq',
      httpStatus: null,
      error: 'POSTGRES_URL / POSTGRES_HOST not configured in .env'
    };
  }
  const targetUrl = `postgresql://${cfg.user}@${cfg.host}:${cfg.port}/${cfg.database}`;
  try {
    const res = await runPgQuery(cfg, 'SELECT 1;', 3500);
    return { configured: true, status: 'ok', targetUrl, httpStatus: 'TCP OK', durationMs: res.durationMs, error: null };
  } catch (err) {
    return { configured: true, status: 'error', targetUrl, httpStatus: 'CONN ERR', durationMs: null, error: err.message };
  }
}

module.exports = { parsePgConfig, insertDeadLetterPostgres, probePostgres };
