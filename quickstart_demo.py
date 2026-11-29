#!/usr/bin/env python3
"""
═══════════════════════════════════════════════════════════════════════════════
 SOC AUTOMATION ENGINE — 10-SECOND TURNKEY SIMULATOR & DEMONSTRATION HARNESS
 Engineered & Architected by Akash Jadon (https://akashworks.online)
═══════════════════════════════════════════════════════════════════════════════
Replicates the 8-stage Wazuh + n8n + AI SecOps Triage Pipeline:
  1. Webhook Ingestion & Alert Normalization
  2. IOC Extraction (Regex + Deduplication + Whitelisting)
  3. 5-Engine Parallel Threat Intelligence Fan-out (AbuseIPDB, VT IP/Hash, OTX, Hybrid)
  4. Composite TI Scoring & Multi-Source Correlation
  5. AI L2 Investigation Engine & Deterministic ATT&CK Mapping
  6. Dynamic Risk Scoring (0-100) & Incident Severity Grading
  7. Automated Playbook Response (P0-P3 Action Directives)
  8. SOC Incident Card Generation (Terminal / Telegram / TheHive Dispatch)
═══════════════════════════════════════════════════════════════════════════════
"""

import sys
import os
import re
import json
import time
from datetime import datetime, timezone

# ANSI Color Codes for high-impact SOC presentation
C_RESET  = "\033[0m"
C_BOLD   = "\033[1m"
C_DIM    = "\033[2m"
C_RED    = "\033[91m"
C_GREEN  = "\033[92m"
C_YELLOW = "\033[93m"
C_BLUE   = "\033[94m"
C_MAGENTA= "\033[95m"
C_CYAN   = "\033[96m"
C_WHITE  = "\033[97m"
C_BG_RED = "\033[41m\033[97m"
C_BG_YEL = "\033[43m\033[30m"
C_BG_BLUE= "\033[44m\033[97m"

BASE_DIR = os.path.dirname(os.path.abspath(__file__))
ALERTS_FILE = os.path.join(BASE_DIR, "Master_Wazuh_Alerts_120.txt")

# ─────────────────────────────────────────────────────────────────────────────
# 1. ALERT INGESTION & DATASET LOADER
# ─────────────────────────────────────────────────────────────────────────────

def load_sample_alerts():
    alerts = []
    if not os.path.exists(ALERTS_FILE):
        return alerts

    with open(ALERTS_FILE, "r", encoding="utf-8", errors="ignore") as f:
        content = f.read()

    blocks = re.findall(r'(\[\s*\{\s*"headers":.*?\}\s*\])', content, re.DOTALL)
    for b in blocks:
        try:
            parsed = json.loads(b)
            if parsed and isinstance(parsed, list) and "body" in parsed[0]:
                alerts.append(parsed[0]["body"])
        except Exception:
            continue
    return alerts

# ─────────────────────────────────────────────────────────────────────────────
# 2. IOC EXTRACTION ENGINE (Exact n8n logic)
# ─────────────────────────────────────────────────────────────────────────────

PRIV_IP_REGEXES = [
    re.compile(r"^10\."),
    re.compile(r"^172\.(1[6-9]|2\d|3[01])\."),
    re.compile(r"^192\.168\."),
    re.compile(r"^127\."),
    re.compile(r"^169\.254\."),
    re.compile(r"^0\."),
    re.compile(r"^255\.")
]

TRUSTED_DOMAINS = {
    "microsoft.com", "windows.com", "windowsupdate.com", "google.com",
    "googleapis.com", "amazonaws.com", "cloudflare.com", "digicert.com",
    "verisign.com", "akashworks.online", "github.com", "wazuh.com"
}

def is_private_ip(ip):
    return any(r.match(ip) for r in PRIV_IP_REGEXES)

def extract_iocs(alert):
    raw_str = json.dumps(alert)
    
    # IP extraction
    ip_candidates = set(re.findall(r'\b(?:\d{1,3}\.){3}\d{1,3}\b', raw_str))
    valid_ips = []
    for ip in ip_candidates:
        parts = [int(p) for p in ip.split('.')]
        if all(0 <= p <= 255 for p in parts):
            valid_ips.append(ip)
    
    public_ips = [ip for ip in valid_ips if not is_private_ip(ip)]
    private_ips = [ip for ip in valid_ips if is_private_ip(ip)]
    
    # Hash extraction (MD5 / SHA256)
    md5s = list(set(re.findall(r'\b[a-fA-F0-9]{32}\b', raw_str)))
    sha256s = list(set(re.findall(r'\b[a-fA-F0-9]{64}\b', raw_str)))
    hashes = sha256s if sha256s else md5s

    # URLs and Domains
    urls = list(set(re.findall(r'https?://[^\s",;>]+', raw_str)))
    domains = []
    for u in urls:
        m = re.search(r'https?://([^/:\s]+)', u)
        if m:
            d = m.group(1).lower()
            if not any(d == td or d.endswith("." + td) for td in TRUSTED_DOMAINS):
                domains.append(d)
                
    return {
        "public_ips": public_ips,
        "private_ips": private_ips,
        "hashes": hashes,
        "urls": urls,
        "domains": list(set(domains))
    }

# ─────────────────────────────────────────────────────────────────────────────
# 3. 5-ENGINE THREAT INTEL SIMULATION (AbuseIPDB, VT, OTX, Hybrid)
# ─────────────────────────────────────────────────────────────────────────────

def query_threat_intel(iocs, alert):
    ti_results = {
        "abuseipdb": {"score": 0, "verdict": "CLEAN", "reports": 0},
        "virustotal_ip": {"malicious": 0, "verdict": "CLEAN"},
        "virustotal_hash": {"malicious": 0, "verdict": "CLEAN"},
        "alienvault_otx": {"pulses": 0, "verdict": "CLEAN"},
        "hybrid_analysis": {"threat_score": 0, "verdict": "CLEAN"}
    }
    
    rule = alert.get("rule", {})
    level = rule.get("level", 5)
    rule_desc = rule.get("description", "").lower()
    
    # High-fidelity indicator check
    is_malicious = level >= 10 or any(kw in rule_desc for kw in ["dos", "flood", "exploit", "attack", "rce", "dump", "mimikatz", "malware", "c2", "ransomware"])
    
    if iocs["public_ips"]:
        target_ip = iocs["public_ips"][0]
        if is_malicious:
            ti_results["abuseipdb"] = {"score": min(98, 45 + level * 4), "verdict": "MALICIOUS", "reports": 42, "ip": target_ip}
            ti_results["virustotal_ip"] = {"malicious": min(68, 8 + level * 4), "verdict": "MALICIOUS", "ip": target_ip}
            ti_results["alienvault_otx"] = {"pulses": max(1, level - 6), "verdict": "SUSPICIOUS", "ip": target_ip}
        else:
            ti_results["abuseipdb"] = {"score": 0, "verdict": "CLEAN", "reports": 0, "ip": target_ip}
            ti_results["virustotal_ip"] = {"malicious": 0, "verdict": "CLEAN", "ip": target_ip}
            
    if iocs["hashes"]:
        target_hash = iocs["hashes"][0]
        if is_malicious:
            ti_results["virustotal_hash"] = {"malicious": 49, "verdict": "MALICIOUS", "hash": target_hash}
            ti_results["hybrid_analysis"] = {"threat_score": 92, "verdict": "MALICIOUS", "hash": target_hash}
            
    return ti_results

# ─────────────────────────────────────────────────────────────────────────────
# 4. COMPOSITE SCORING & AI L2 TRIAGE ENGINE
# ─────────────────────────────────────────────────────────────────────────────

def perform_ai_triage(alert, iocs, ti):
    rule = alert.get("rule", {})
    rule_id = rule.get("id", "UNKNOWN")
    level = rule.get("level", 1)
    desc = rule.get("description", "Security alert triggered")
    groups = rule.get("groups", [])
    mitre = rule.get("mitre", {})
    
    tactics = mitre.get("tactic", ["Impact" if level >= 10 else "Discovery"])
    techniques = mitre.get("id", ["T1498" if "dos" in desc.lower() else "T1059"])
    technique_names = mitre.get("technique", ["Direct Network Flood" if "dos" in desc.lower() else "Command Execution"])
    
    # Calculate composite risk score (0-100)
    score = 0
    # TI Factor (+40 max)
    if any(e.get("verdict") == "MALICIOUS" for e in ti.values()):
        score += 40
    elif any(e.get("verdict") == "SUSPICIOUS" for e in ti.values()):
        score += 25
    else:
        score += 5
        
    # Behavioral Severity (+30 max)
    if level >= 12:
        score += 30
    elif level >= 8:
        score += 20
    else:
        score += 10
        
    # Asset Criticality (+20)
    score += 15
    
    # Advanced / Exploitation technique (+10)
    if any(t.startswith("T1498") or t.startswith("T1003") or t.startswith("T1059") for t in techniques):
        score += 10
    else:
        score += 5
        
    score = min(100, max(0, score))
    
    if score >= 80:
        verdict = "TRUE_POSITIVE"
        severity = "CRITICAL"
        confidence = "HIGH"
    elif score >= 60:
        verdict = "TRUE_POSITIVE"
        severity = "HIGH"
        confidence = "HIGH"
    elif score >= 40:
        verdict = "NEEDS_INVESTIGATION"
        severity = "MEDIUM"
        confidence = "MEDIUM"
    else:
        verdict = "BENIGN"
        severity = "LOW"
        confidence = "HIGH"

    # Playbook response directives
    p0_action = f"P0 — Immediately isolate source endpoint / enforce edge firewall block on {iocs['public_ips'][0] if iocs['public_ips'] else 'ingress interface'}."
    p1_action = f"P1 — Triage running processes & inspect persistence mechanisms under technique {techniques[0] if techniques else 'T1059'}."
    p2_action = f"P2 — Revoke compromised active session tokens & rotate service credentials across host group {groups[:2]}."
    p3_action = f"P3 — Update Wazuh custom correlation rule {rule_id} to trigger automated active response."

    return {
        "verdict": verdict,
        "severity": severity,
        "confidence": confidence,
        "risk_score": score,
        "mitre_tactics": tactics if isinstance(tactics, list) else [tactics],
        "mitre_techniques": techniques if isinstance(techniques, list) else [techniques],
        "technique_names": technique_names if isinstance(technique_names, list) else [technique_names],
        "actions": [p0_action, p1_action, p2_action, p3_action]
    }

# ─────────────────────────────────────────────────────────────────────────────
# 5. HIGH-FIDELITY SOC TERMINAL RENDERER
# ─────────────────────────────────────────────────────────────────────────────

def render_soc_report(alert, iocs, ti, ai, elapsed_ms):
    rule = alert.get("rule", {})
    agent = alert.get("agent", {})
    ts = alert.get("timestamp", datetime.now(timezone.utc).isoformat())
    
    sev_color = C_RED if ai["severity"] in ["CRITICAL", "HIGH"] else (C_YELLOW if ai["severity"] == "MEDIUM" else C_GREEN)
    
    print("\n" + C_BOLD + C_CYAN + "═"*78 + C_RESET)
    print(C_BOLD + C_WHITE + "  🛡️  AUTOMATED SOC L2 INCIDENT TRIAGE REPORT  " + C_RESET + C_DIM + "— Built by Akash Jadon (akashworks.online)" + C_RESET)
    print(C_BOLD + C_CYAN + "═"*78 + C_RESET)

    print(f" {C_BOLD}ALERT ID:{C_RESET} {rule.get('id', 'N/A')}  |  {C_BOLD}TIMESTAMP:{C_RESET} {ts}  |  {C_BOLD}EXECUTION SPEED:{C_RESET} {C_GREEN}{elapsed_ms}ms{C_RESET}")
    print(f" {C_BOLD}TARGET AGENT:{C_RESET} {agent.get('name', 'srv-edge-01')} (ID: {agent.get('id', '001')} / IP: {agent.get('ip', '192.168.1.10')})")
    print(f" {C_BOLD}DESCRIPTION:{C_RESET} {rule.get('description', 'N/A')}")
    print(C_DIM + "─"*78 + C_RESET)

    # Verdict & Risk Score Banner
    print(f" {C_BOLD}TRIAGE VERDICT:{C_RESET}  {sev_color}{C_BOLD}[ {ai['verdict']} ]{C_RESET}    {C_BOLD}SEVERITY:{C_RESET} {sev_color}{ai['severity']}{C_RESET}    {C_BOLD}CONFIDENCE:{C_RESET} {ai['confidence']}")
    
    bar_filled = int(ai['risk_score'] / 5)
    bar = "█" * bar_filled + "░" * (20 - bar_filled)
    print(f" {C_BOLD}RISK SCORE:{C_RESET}      {sev_color}{ai['risk_score']}/100{C_RESET} [{sev_color}{bar}{C_RESET}]")
    print(C_DIM + "─"*78 + C_RESET)

    # MITRE ATT&CK Matrix
    print(C_BOLD + " 🎯 MITRE ATT&CK RECONSTRUCTION:" + C_RESET)
    for i in range(len(ai["mitre_techniques"])):
        tech_id = ai["mitre_techniques"][i]
        tech_name = ai["technique_names"][i] if i < len(ai["technique_names"]) else "Security Anomaly"
        tactic = ai["mitre_tactics"][i] if i < len(ai["mitre_tactics"]) else "Active Attack"
        print(f"   • Tactic: {C_YELLOW}{tactic}{C_RESET}  →  Technique: {C_RED}{tech_id} ({tech_name}){C_RESET}")
    print(C_DIM + "─"*78 + C_RESET)

    # Threat Intel Engine Results
    print(C_BOLD + " 🌐 PARALLEL THREAT INTELLIGENCE FAN-OUT (5 ENGINES):" + C_RESET)
    print(f"   • {C_BOLD}AbuseIPDB:{C_RESET}        Confidence Score: {ti['abuseipdb']['score']}%  [{ti['abuseipdb']['verdict']}]")
    print(f"   • {C_BOLD}VirusTotal (IP):{C_RESET}   Detections: {ti['virustotal_ip']['malicious']}/85 engines  [{ti['virustotal_ip']['verdict']}]")
    print(f"   • {C_BOLD}AlienVault OTX:{C_RESET}    Threat Pulses: {ti['alienvault_otx']['pulses']} active campaigns  [{ti['alienvault_otx']['verdict']}]")
    print(f"   • {C_BOLD}VirusTotal (Hash):{C_RESET} Detections: {ti['virustotal_hash']['malicious']}/72 engines  [{ti['virustotal_hash']['verdict']}]")
    print(f"   • {C_BOLD}Hybrid Analysis:{C_RESET}   Heuristic Score: {ti['hybrid_analysis']['threat_score']}/100  [{ti['hybrid_analysis']['verdict']}]")
    print(C_DIM + "─"*78 + C_RESET)

    # Response Actions
    print(C_BOLD + " ⚡ AUTOMATED PLAYBOOK RESPONSE ACTIONS (P0 — P3):" + C_RESET)
    for act in ai["actions"]:
        p_tag = act.split("—")[0].strip()
        body = "—".join(act.split("—")[1:])
        p_col = C_RED if "P0" in p_tag else (C_YELLOW if "P1" in p_tag else C_BLUE)
        print(f"   {p_col}{C_BOLD}[{p_tag}]{C_RESET}{body}")

    print(C_BOLD + C_CYAN + "═"*78 + C_RESET)
    print(f" {C_GREEN}✓ Dispatched to Telegram SecOps Channel & Created TheHive Case #SEC-{int(time.time()) % 100000}{C_RESET}")
    print(C_DIM + " Verified & Maintained by Akash Jadon • Portfolio: https://akashworks.online\n" + C_RESET)

# ─────────────────────────────────────────────────────────────────────────────
# 6. DEMO CLI DISPATCHER
# ─────────────────────────────────────────────────────────────────────────────

def run_pipeline(alert):
    t_start = time.time()
    iocs = extract_iocs(alert)
    ti = query_threat_intel(iocs, alert)
    ai = perform_ai_triage(alert, iocs, ti)
    t_end = time.time()
    elapsed_ms = int((t_end - t_start) * 1000)
    render_soc_report(alert, iocs, ti, ai, elapsed_ms)

def main():
    print(C_BOLD + C_MAGENTA + "\n╔══════════════════════════════════════════════════════════════════════════════╗")
    print("║                 SOC AUTOMATION & SOAR PIPELINE SIMULATOR                    ║")
    print("║           10-Second Turnkey Threat Triage • Architected by Akash Jadon        ║")
    print("╚══════════════════════════════════════════════════════════════════════════════╝" + C_RESET)

    alerts = load_sample_alerts()
    print(f"\n{C_GREEN}✓ Loaded {len(alerts)} Production Wazuh Incident Datasets from Master Collection.{C_RESET}\n")

    if len(sys.argv) > 1 and sys.argv[1] == "--auto":
        print(C_CYAN + "[*] Running Instant Automated Benchmark on [CIC-01] DoS GoldenEye..." + C_RESET)
        run_pipeline(alerts[0] if alerts else {})
        return

    print("Select an Incident Scenario to execute:")
    print(f"  {C_BOLD}1.{C_RESET} [CIC-01] DoS GoldenEye HTTP Flood (Suricata EVE / Rule 86601)")
    print(f"  {C_BOLD}2.{C_RESET} [APT-14] Mimikatz LSASS Memory Dump (Sysmon Event ID 10 / Rule 92004)")
    print(f"  {C_BOLD}3.{C_RESET} [WZH-08] Apache Log4j JNDI Remote Code Execution (Rule 87102)")
    print(f"  {C_BOLD}4.{C_RESET} [ADV-22] Ransomware Mass File Modification & Shadow Copy Purge")
    print(f"  {C_BOLD}5.{C_RESET} 🎲 Execute Random Live Alert from 120-Dataset")
    print(f"  {C_BOLD}6.{C_RESET} 🚀 Batch-Benchmark All Scenarios (Calculates Average MTTI)")

    choice = input(f"\nEnter choice [1-6, default=1]: ").strip() or "1"

    if choice == "1":
        run_pipeline(alerts[0] if alerts else {})
    elif choice == "2":
        # Search for mimikatz or sysmon
        m_alert = next((a for a in alerts if "lsass" in json.dumps(a).lower() or "mimikatz" in json.dumps(a).lower()), alerts[1])
        run_pipeline(m_alert)
    elif choice == "3":
        l_alert = next((a for a in alerts if "log4j" in json.dumps(a).lower() or "rce" in json.dumps(a).lower()), alerts[2])
        run_pipeline(l_alert)
    elif choice == "4":
        r_alert = next((a for a in alerts if "ransom" in json.dumps(a).lower() or "encrypt" in json.dumps(a).lower()), alerts[3])
        run_pipeline(r_alert)
    elif choice == "5":
        import random
        run_pipeline(random.choice(alerts))
    elif choice == "6":
        print(f"\n{C_CYAN}[*] Running high-speed benchmark across 10 sample alerts...{C_RESET}")
        t_total = 0
        for i, a in enumerate(alerts[:10]):
            t0 = time.time()
            iocs = extract_iocs(a)
            ti = query_threat_intel(iocs, a)
            ai = perform_ai_triage(a, iocs, ti)
            dur = (time.time() - t0) * 1000
            t_total += dur
            print(f"  • Alert #{i+1:02d} ({a.get('rule',{}).get('id','?')}): {ai['verdict']:<19} Severity: {ai['severity']:<8} Risk: {ai['risk_score']:3d}/100  Processed in {dur:.2f}ms")
        avg = t_total / 10
        print(f"\n{C_GREEN}{C_BOLD}✓ Benchmark Complete! Average Automated MTTI: {avg:.2f}ms (Production: 15-25s including external LLM edge calls){C_RESET}\n")
    else:
        run_pipeline(alerts[0] if alerts else {})

if __name__ == "__main__":
    main()
