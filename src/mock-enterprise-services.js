/**
 * ═══════════════════════════════════════════════════════════════════════════════
 * ZERO-INFRASTRUCTURE ENTERPRISE SAAS MOCK ECOSYSTEM
 * Architected & Engineered by Akash Jadon (https://akashworks.online)
 * ═══════════════════════════════════════════════════════════════════════════════
 * Simulates all 8 downstream enterprise dependencies over localhost HTTP:
 *   • AbuseIPDB v2, VirusTotal v3 (IP & File), AlienVault OTX v1, Hybrid Analysis v2
 *   • Groq (llama-3.3-70b-versatile) & Google Gemini 2.5 Flash Lite (Failover)
 *   • Slack Block Kit Webhook, Jira Cloud REST v3, Linear GraphQL
 *   • Supports runtime Chaos Fault Injection (Groq 503, VT 429, Hash Mismatch)
 */

const http = require('node:http');
const { URL } = require('node:url');

class MockEnterpriseServices {
  constructor() {
    this.server = null;
    this.port = 0;
    this.faults = {
      failGroq: false,
      rateLimitVT: false,
      failGemini: false,
      hashMismatch: false
    };
    this.telemetry = {
      slackMessages: [],
      jiraIssues: [],
      linearIssues: [],
      groqCalls: 0,
      geminiCalls: 0,
      tiCalls: { AbuseIPDB: 0, VT_IP: 0, VT_Hash: 0, OTX: 0, HybridAnalysis: 0 }
    };
    this._jiraSeq = 1000;
    this._linearSeq = 100;
  }

  resetTelemetry() {
    this.telemetry.slackMessages = [];
    this.telemetry.jiraIssues = [];
    this.telemetry.linearIssues = [];
    this.telemetry.groqCalls = 0;
    this.telemetry.geminiCalls = 0;
    this.telemetry.tiCalls = { AbuseIPDB: 0, VT_IP: 0, VT_Hash: 0, OTX: 0, HybridAnalysis: 0 };
  }

  setFaults(faults = {}) {
    this.faults = { ...this.faults, ...faults };
  }

  _analyzeTelemetryForAI(promptText) {
    // Parse metrics deterministically from prompt content (supports both Groq plain & Gemini JSON payloads)
    const lower = String(promptText || '').toLowerCase();
    const isBenignMaintenance =
      (lower.includes('maintenance') || lower.includes('wuauserv') || lower.includes('windowsupdate')) &&
      !lower.includes('lsass') &&
      !lower.includes('procdump') &&
      !lower.includes('flood');

    if (isBenignMaintenance) {
      return {
        alert_summary: 'Scheduled Windows Update service activation observed on staging workstation under NT AUTHORITY\\SYSTEM.',
        attack_type: null,
        alert_verdict: 'BENIGN',
        confidence: 'HIGH',
        incident_severity: 'LOW',
        risk_score: 18,
        mitre_attack: { tactics: [], techniques: [], sub_techniques: [] },
        ioc_analysis: {
          malicious_ips: [], malicious_domains: [], malicious_hashes: [], suspicious_urls: [],
          ioc_verdict: 'clean'
        },
        false_positive_indicators: [
          'Standard OS binary svchost.exe executing Windows Update maintenance',
          'Destination domain download.windowsupdate.com is verified trusted Microsoft CDN'
        ],
        analysis: 'Service Control Manager initiated the wuauserv Windows Update service on win-workstation-12 under SYSTEM. Staging asset impact is negligible and matches authorized OS patching behavior. Threat intelligence and Microsoft CDN allowlisting confirm zero malicious indicators. Close alert as benign maintenance noise and suppress duplicate tickets.',
        investigation_timeline: [
          'Step 1 — Verified parent process svchost.exe cryptographic signature',
          'Step 2 — Confirmed download.windowsupdate.com domain whitelist match',
          'Step 3 — Classified benign system activity'
        ],
        affected_assets: ['win-workstation-12'],
        recommended_actions: [
          'P0 — No containment required — verified legitimate OS update activity',
          'P1 — Confirm staging patch schedule alignment in asset CMDB',
          'P2 — Tune low-level Service Control Manager audit noise filter in ossec.conf',
          'P3 — Maintain allowlist entry for download.windowsupdate.com telemetry'
        ],
        detection_improvements: ['Suppress rule 60103 alerting during approved patching windows'],
        threat_actor_profile: null,
        zero_day_indicators: [],
        analyst_notes: 'All queried TI sources clean; behavioral OS validation confirms benign maintenance.'
      };
    }

    const isLsass = (lower.includes('lsass') || lower.includes('procdump') || lower.includes('92200')) && !lower.includes('goldeneye') && !lower.includes('86601');
    const isDos = lower.includes('goldeneye') || lower.includes('86601') || lower.includes('direct network flood');
    const isBurst = lower.includes('burst') || lower.includes('brute_force') || lower.includes('password_spray');

    // Extract first public IP / hash mentioned in telemetry
    const ipMatches = (String(promptText).match(/\b(?:(?:25[0-5]|2[0-4]\d|[01]?\d\d?)\.){3}(?:25[0-5]|2[0-4]\d|[01]?\d\d?)\b/g) || [])
      .filter(ip => !/^(10\.|192\.168\.|127\.|172\.(1[6-9]|2\d|3[01])\.|0\.)/.test(ip));
    const hashMatches = String(promptText).match(/\b[a-f0-9]{64}\b/gi) || [];
    const primaryIp = ipMatches[0] || '185.220.101.42';

    if (isLsass) {
      return {
        alert_summary: `Active LSASS credential dumping detected via procdump64.exe (0x1FFFFF) alongside external C2 fetch from ${primaryIp}.`,
        attack_type: 'LSASS Credential Dumping & C2 Dropper',
        alert_verdict: 'TRUE_POSITIVE',
        confidence: 'HIGH',
        incident_severity: 'CRITICAL',
        risk_score: 96,
        mitre_attack: {
          tactics: ['TA0006', 'TA0011'],
          techniques: ['T1003', 'T1105'],
          sub_techniques: ['T1003.001']
        },
        ioc_analysis: {
          malicious_ips: [primaryIp],
          malicious_domains: ['c2-dropper.evil-infra.top'],
          malicious_hashes: hashMatches.slice(0, 1),
          suspicious_urls: ['http://c2-dropper.evil-infra.top/stage2/lsass_exfil.bin'],
          ioc_verdict: 'malicious'
        },
        false_positive_indicators: [],
        analysis: `Process procdump64.exe requested 0x1FFFFF full memory access to lsass.exe on production controller win-prod-dc01 while communicating with ${primaryIp}. Compromise of Domain Controller LSASS memory exposes Kerberos TGTs and NTLM hashes across the enterprise directory. Multi-engine TI corroborates malicious IP/hash reputation paired with Sysmon EID10 rule T1003.001 telemetry. Isolate win-prod-dc01 immediately, drop egress to ${primaryIp}, and revoke svc_backup credentials.`,
        investigation_timeline: [
          'Step 1 — Correlated Sysmon EID10 procdump64.exe handle 0x1FFFFF targeting lsass.exe',
          `Step 2 — Confirmed external C2 IOCs (${primaryIp}, c2-dropper.evil-infra.top) malicious across AbuseIPDB, VT, OTX, and Hybrid Analysis`,
          'Step 3 — Escalated CRITICAL TRUE_POSITIVE ticket for immediate host quarantine'
        ],
        affected_assets: ['win-prod-dc01 (10.20.4.15)'],
        recommended_actions: [
          `P0 — Isolate host win-prod-dc01 and block IP ${primaryIp} + domain c2-dropper.evil-infra.top at perimeter firewall`,
          'P1 — Acquire volatile memory dump & delete C:\\Windows\\Temp\\lsass.dmp forensic artifact after imaging',
          'P2 — Force password reset for CORP\\svc_backup and trigger double KRBTGT rotation on AD domain',
          'P3 — Enable LSA Protection (RunAsPPL) and harden Wazuh active-response on rule 92200'
        ],
        detection_improvements: ['Enforce Sysmon ProcessAccess block rule for non-signed binaries targeting lsass.exe'],
        threat_actor_profile: 'Automated C2 Credential Harvester',
        zero_day_indicators: [],
        analyst_notes: `High-confidence correlation: 5 TI engines corroborated with Sysmon EID10 0x1FFFFF callTrace pointing to unbacked memory.`
      };
    }

    if (isDos) {
      return {
        alert_summary: `High-rate GoldenEye HTTP flood targeting production gateway from malicious external IP ${primaryIp}.`,
        attack_type: 'GoldenEye HTTP Denial of Service',
        alert_verdict: 'TRUE_POSITIVE',
        confidence: 'HIGH',
        incident_severity: 'CRITICAL',
        risk_score: 88,
        mitre_attack: { tactics: ['TA0040'], techniques: ['T1498'], sub_techniques: ['T1498.001'] },
        ioc_analysis: {
          malicious_ips: [primaryIp], malicious_domains: [], malicious_hashes: [], suspicious_urls: [],
          ioc_verdict: 'malicious'
        },
        false_positive_indicators: [],
        analysis: `External source ${primaryIp} launched a sustained GoldenEye keep-alive exhaustion HTTP flood against ubuntu-edge-gw01. Availability impact on external ingress threatens production service continuity. Suricata signature 2018489 and high AbuseIPDB/VirusTotal IP scores confirm T1498.001 direct network flooding. Apply immediate firewall drop rule for ${primaryIp} and verify upstream WAF rate-limiting.`,
        investigation_timeline: [
          `Step 1 — Suricata EVE logged 4,812 Keep-Alive HTTP flood events from ${primaryIp}`,
          'Step 2 — AbuseIPDB & VirusTotal confirmed known DDoS infrastructure',
          'Step 3 — Issued P0 edge drop containment directive'
        ],
        affected_assets: ['ubuntu-edge-gw01'],
        recommended_actions: [
          `P0 — Drop ingress traffic from ${primaryIp} on edge firewall / WAF`,
          'P1 — Audit NGINX/HTTP worker socket saturation and verify origin health',
          'P2 — Enable aggressive HTTP Keep-Alive timeout & per-IP connection rate limiting',
          'P3 — Auto-invoke Wazuh firewall-drop active response on rule 86601'
        ],
        detection_improvements: ['Correlate Suricata DoS bursts with upstream cloud WAF telemetry'],
        threat_actor_profile: null,
        zero_day_indicators: [],
        analyst_notes: `Corroborated Suricata rule 86601 with AbuseIPDB & VT IP reputation.`
      };
    }

    return {
      alert_summary: `${isBurst ? '[BURST] ' : ''}High-severity security anomaly observed involving source ${primaryIp} — immediate L2 analyst verification advised.`,
      attack_type: isBurst ? 'Automated Brute Force / Burst Activity' : 'Suspicious Host & Network Anomaly',
      alert_verdict: isBurst ? 'TRUE_POSITIVE' : 'NEEDS_INVESTIGATION',
      confidence: isBurst ? 'HIGH' : 'MEDIUM',
      incident_severity: isBurst ? 'HIGH' : 'MEDIUM',
      risk_score: isBurst ? 78 : 55,
      mitre_attack: {
        tactics: [isBurst ? 'TA0006' : 'TA0001'],
        techniques: [isBurst ? 'T1110' : 'T1078'],
        sub_techniques: []
      },
      ioc_analysis: {
        malicious_ips: primaryIp !== '185.220.101.42' || ipMatches.length ? [primaryIp] : [],
        malicious_domains: [], malicious_hashes: [], suspicious_urls: [],
        ioc_verdict: ipMatches.length ? 'suspicious' : 'No external IOC — verdict from behavioral evidence.'
      },
      false_positive_indicators: [],
      analysis: `Security rule triggered on host telemetry involving ${primaryIp} with elevated Wazuh alert context. Potential impact includes unauthorized access or service degradation depending on host criticality. Correlated SIEM behavioral logs with parallel Threat Intelligence queries across all available engines. Block suspicious external source ${primaryIp} temporarily and audit authentication logs.`,
      investigation_timeline: [
        'Step 1 — Ingested & normalized SIEM telemetry',
        'Step 2 — Completed parallel TI fan-out & behavioral extraction',
        'Step 3 — Generated prioritized response actions'
      ],
      affected_assets: ['siem-monitored-endpoint'],
      recommended_actions: [
        `P0 — Temporarily block external IP ${primaryIp} if unauthorized`,
        'P1 — Review authentication & process execution trail around event timestamp',
        'P2 — Harden access policies and validate host segmentation',
        'P3 — Refine Wazuh custom correlation threshold'
      ],
      detection_improvements: ['Add host-specific baseline profile for anomalous rule IDs'],
      threat_actor_profile: null,
      zero_day_indicators: [],
      analyst_notes: 'Automated correlation completed across multi-engine TI and behavioral rules.'
    };
  }

  start() {
    return new Promise((resolve) => {
      this.server = http.createServer((req, res) => {
        const chunks = [];
        req.on('data', c => chunks.push(c));
        req.on('end', () => {
          const rawBody = Buffer.concat(chunks).toString('utf8');
          const url = new URL(req.url, `http://127.0.0.1:${this.port}`);
          const sendJson = (code, obj) => {
            res.writeHead(code, { 'Content-Type': 'application/json' });
            res.end(JSON.stringify(obj));
          };

          // ── 1. AbuseIPDB v2 ───────────────────────────────────────────────
          if (url.pathname === '/abuseipdb/api/v2/check') {
            this.telemetry.tiCalls.AbuseIPDB++;
            const ip = url.searchParams.get('ipAddress') || '192.0.2.1';
            const clean = ip === '192.0.2.1' || ip === '127.0.0.1';
            return sendJson(200, {
              data: {
                ipAddress: ip,
                isPublic: true,
                abuseConfidenceScore: clean ? 0 : 94,
                countryCode: clean ? 'US' : 'DE',
                countryName: clean ? 'Reserved' : 'Germany',
                isp: clean ? 'IANA Reserved' : 'Tor Exit / Bulletproof Hosting GmbH',
                domain: clean ? 'iana.org' : 'evil-infra.top',
                usageType: 'Data Center/Web Hosting/Transit',
                totalReports: clean ? 0 : 128,
                numDistinctUsers: clean ? 0 : 41,
                lastReportedAt: new Date().toISOString(),
                isTor: ip === '185.220.101.42',
                hostnames: clean ? [] : ['exit-node-42.evil-infra.top'],
                isWhitelisted: false
              }
            });
          }

          // ── 2. VirusTotal IP v3 ───────────────────────────────────────────
          if (url.pathname.startsWith('/vt/api/v3/ip_addresses/')) {
            this.telemetry.tiCalls.VT_IP++;
            if (this.faults.rateLimitVT) {
              return sendJson(429, { error: { code: 'QuotaExceededError', message: '429 Rate Limit Exceeded' } });
            }
            const ip = url.pathname.split('/').pop();
            const clean = ip === '192.0.2.1';
            return sendJson(200, {
              data: {
                id: ip,
                attributes: {
                  last_analysis_stats: { malicious: clean ? 0 : 18, suspicious: clean ? 0 : 4, harmless: 63, undetected: 10 },
                  country: clean ? 'US' : 'DE',
                  asn: 205100,
                  as_owner: clean ? 'TEST-NET' : 'Evil-Infra AS',
                  network: `${ip}/24`,
                  reputation: clean ? 0 : -45
                }
              }
            });
          }

          // ── 3. VirusTotal File Hash v3 ────────────────────────────────────
          if (url.pathname.startsWith('/vt/api/v3/files/')) {
            this.telemetry.tiCalls.VT_Hash++;
            if (this.faults.rateLimitVT) {
              return sendJson(429, { error: { code: 'QuotaExceededError', message: '429 Rate Limit Exceeded' } });
            }
            const hash = url.pathname.split('/').pop();
            const isPlaceholder = hash.startsWith('aabbccdd');
            return sendJson(200, {
              data: {
                id: hash,
                attributes: {
                  last_analysis_stats: { malicious: isPlaceholder ? 0 : 54, suspicious: isPlaceholder ? 0 : 3, harmless: 5, undetected: 10 },
                  meaningful_name: isPlaceholder ? 'unknown.bin' : 'procdump_c2_dropper.exe',
                  type_description: 'Win32 EXE',
                  size: 452100,
                  reputation: isPlaceholder ? 0 : -90,
                  tags: isPlaceholder ? [] : ['trojan', 'credential-dumper', 'signed-abuse']
                }
              }
            });
          }

          // ── 4. AlienVault OTX v1 ──────────────────────────────────────────
          if (url.pathname.startsWith('/otx/api/v1/indicators/')) {
            this.telemetry.tiCalls.OTX++;
            const parts = url.pathname.split('/');
            const type = parts[5] || 'domain';
            const indicator = decodeURIComponent(parts[6] || 'invalid.localhost');
            const lowerInd = indicator.toLowerCase();
            const clean = indicator === 'invalid.localhost' || lowerInd.includes('windowsupdate');
            const isC2Dropper = lowerInd.includes('evil-infra') || lowerInd.includes('lsass');
            const pulseName = isC2Dropper
              ? 'LSASS Dumper & C2 Campaign 2026'
              : 'Automated HTTP Flood & Scanning Infrastructure';
            const malwareFams = isC2Dropper
              ? [{ display_name: 'Mimikatz/ProcDump' }]
              : [{ display_name: 'GoldenEye-HTTP-Flooder' }];
            return sendJson(200, {
              indicator,
              type,
              pulse_info: {
                count: clean ? 0 : 7,
                pulses: clean ? [] : [
                  { name: pulseName, tags: isC2Dropper ? ['lsass', 'c2'] : ['dos', 'http-flood'], malware_families: malwareFams, adversary: 'APT-Sim' }
                ],
                related: { alienvault: { malware_families: clean ? [] : [isC2Dropper ? 'CredentialStealer' : 'DoSFlooder'], adversary: [] } }
              }
            });
          }

          // ── 5. Hybrid Analysis v2 ─────────────────────────────────────────
          if (url.pathname.startsWith('/hybrid/api/v2/overview/')) {
            this.telemetry.tiCalls.HybridAnalysis++;
            const hash = url.pathname.split('/').pop();
            const isPlaceholder = hash.startsWith('aabbccdd') || hash.startsWith('00000000');
            if (isPlaceholder) return sendJson(200, []);
            const returnedSha = this.faults.hashMismatch
              ? 'ffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff'
              : hash;
            return sendJson(200, [{
              sha256: returnedSha,
              md5: '44d88612fea8a8f36de82e1278abb02f',
              verdict: 'malicious',
              threat_score: 95,
              multiscan_result: 88,
              vx_family: 'Trojan.Agent.LSASS',
              type: 'PE32 executable',
              type_short: ['exe'],
              size: 452100,
              tags: ['evasion', 'credential-access'],
              whitelisted: false,
              last_file_name: 'lsass_exfil.bin',
              submitted_at: new Date().toISOString(),
              scanners_v2: {
                crowdstrike_ml: { status: 'malicious' },
                metadefender: { positives: 17, total: 20, percent: 85 }
              }
            }]);
          }

          // ── 6. Groq Primary LLM ───────────────────────────────────────────
          if (url.pathname === '/groq/openai/v1/chat/completions') {
            this.telemetry.groqCalls++;
            if (this.faults.failGroq || req.headers['x-simulate-groq-fail'] === 'true') {
              return sendJson(503, {
                error: { message: 'Groq L2 inference engine capacity unavailable (simulated outage)', type: 'service_unavailable', status: 503 }
              });
            }
            let body = {};
            try { body = JSON.parse(rawBody || '{}'); } catch {}
            const userMsg = body.messages?.find(m => m.role === 'user')?.content || rawBody;
            const analysis = this._analyzeTelemetryForAI(userMsg);
            return sendJson(200, {
              id: `chatcmpl-groq-${Date.now()}`,
              object: 'chat.completion',
              model: body.model || 'llama-3.3-70b-versatile',
              choices: [{ index: 0, message: { role: 'assistant', content: JSON.stringify(analysis) }, finish_reason: 'stop' }],
              usage: { prompt_tokens: 510, completion_tokens: 340, total_tokens: 850, total_time: 0.31 }
            });
          }

          // ── 7. Gemini 2.5 Flash Lite Fallback LLM ─────────────────────────
          if (url.pathname.includes('/gemini/')) {
            this.telemetry.geminiCalls++;
            if (this.faults.failGemini) {
              return sendJson(503, { error: { code: 503, message: 'Gemini fallback unavailable' } });
            }
            let body = {};
            try { body = JSON.parse(rawBody || '{}'); } catch {}
            const userMsg = body.contents?.[0]?.parts?.[0]?.text || rawBody;
            const analysis = this._analyzeTelemetryForAI(userMsg);
            return sendJson(200, {
              candidates: [{ content: { parts: [{ text: JSON.stringify(analysis) }], role: 'model' }, finishReason: 'STOP' }],
              modelVersion: 'gemini-2.5-flash-lite',
              usageMetadata: { promptTokenCount: 480, candidatesTokenCount: 310, totalTokenCount: 790 }
            });
          }

          // ── 8. Slack Block Kit Webhook ────────────────────────────────────
          if (url.pathname === '/slack/webhook') {
            let payload = {};
            try { payload = JSON.parse(rawBody || '{}'); } catch {}
            this.telemetry.slackMessages.unshift({
              receivedAt: new Date().toISOString(),
              payload
            });
            res.writeHead(200, { 'Content-Type': 'text/plain' });
            return res.end('ok');
          }

          // ── 9. Jira REST v3 Issue Creation ────────────────────────────────
          if (url.pathname === '/jira/rest/api/3/issue') {
            let payload = {};
            try { payload = JSON.parse(rawBody || '{}'); } catch {}
            this._jiraSeq++;
            const key = `${payload.fields?.project?.key || 'SEC'}-${this._jiraSeq}`;
            const issue = {
              id: String(this._jiraSeq),
              key,
              self: `${this.baseUrl}/jira/rest/api/3/issue/${key}`,
              createdAt: new Date().toISOString(),
              payload
            };
            this.telemetry.jiraIssues.unshift(issue);
            return sendJson(201, { id: issue.id, key: issue.key, self: issue.self });
          }

          // ── 10. Linear GraphQL Mutation ───────────────────────────────────
          if (url.pathname === '/linear/graphql') {
            let payload = {};
            try { payload = JSON.parse(rawBody || '{}'); } catch {}
            this._linearSeq++;
            const identifier = `SOC-${this._linearSeq}`;
            const issue = {
              id: `lin-${this._linearSeq}`,
              identifier,
              title: payload.variables?.input?.title || 'SOC Incident',
              url: `${this.baseUrl}/linear/issue/${identifier}`,
              createdAt: new Date().toISOString(),
              payload
            };
            this.telemetry.linearIssues.unshift(issue);
            return sendJson(200, {
              data: { issueCreate: { success: true, issue: { id: issue.id, identifier, url: issue.url, title: issue.title } } }
            });
          }

          sendJson(404, { error: `Unknown mock endpoint: ${url.pathname}` });
        });
      });

      this.server.listen(0, '127.0.0.1', () => {
        this.port = this.server.address().port;
        this.baseUrl = `http://127.0.0.1:${this.port}`;
        resolve(this);
      });
    });
  }

  getEnvOverrides() {
    return {
      ABUSEIPDB_BASE_URL: `${this.baseUrl}/abuseipdb/api/v2`,
      VT_BASE_URL: `${this.baseUrl}/vt/api/v3`,
      OTX_BASE_URL: `${this.baseUrl}/otx/api/v1`,
      HYBRID_BASE_URL: `${this.baseUrl}/hybrid/api/v2`,
      GROQ_API_URL: `${this.baseUrl}/groq/openai/v1/chat/completions`,
      GEMINI_API_URL: `${this.baseUrl}/gemini/v1beta/models/gemini-2.5-flash-lite:generateContent`,
      SLACK_WEBHOOK_URL: `${this.baseUrl}/slack/webhook`,
      SLACK_DLQ_WEBHOOK_URL: `${this.baseUrl}/slack/webhook`,
      JIRA_BASE_URL: `${this.baseUrl}/jira`,
      LINEAR_API_URL: `${this.baseUrl}/linear/graphql`,
      JIRA_PROJECT_KEY: 'SEC',
      JIRA_ISSUE_TYPE: 'Incident',
      LINEAR_TEAM_ID: 'soc-secops-team',
      AI_THROTTLE_WAIT_S: '0.01'
    };
  }

  stop() {
    return new Promise((resolve) => {
      if (!this.server) return resolve();
      this.server.closeAllConnections?.();
      this.server.close(() => resolve());
    });
  }
}

module.exports = { MockEnterpriseServices };
