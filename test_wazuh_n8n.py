#!/usr/bin/env python3
"""
═══════════════════════════════════════════════════════════════════════════════
 WAZUH TO N8N WEBHOOK DISPATCH TESTER
 Engineered by Akash Jadon (https://akashworks.online)
═══════════════════════════════════════════════════════════════════════════════
Dispatches live simulated alerts from Master_Wazuh_Alerts_120.txt to a running
n8n instance or custom webhook URL.
"""

import sys
import os
import json
import urllib.request
import urllib.error
from quickstart_demo import load_sample_alerts

DEFAULT_WEBHOOK = "http://localhost:5678/webhook/wazuh-critical-groups"

def send_alert(alert_idx=0, webhook_url=DEFAULT_WEBHOOK):
    alerts = load_sample_alerts()
    if not alerts:
        print("[!] No alerts found in Master_Wazuh_Alerts_120.txt")
        return False

    alert = alerts[alert_idx % len(alerts)]
    payload = json.dumps([alert]).encode("utf-8")

    print(f"[*] Dispatching Alert #{alert_idx} (Rule ID: {alert.get('rule',{}).get('id','?')})")
    print(f"[*] Target Endpoint: {webhook_url}")

    req = urllib.request.Request(
        webhook_url,
        data=payload,
        headers={"Content-Type": "application/json"}
    )

    try:
        with urllib.request.urlopen(req, timeout=10) as response:
            status = response.getcode()
            body = response.read().decode("utf-8", errors="ignore")
            print(f"[✓] Response Status: {status}")
            print(f"[✓] Response Body: {body}")
            return True
    except urllib.error.URLError as e:
        print(f"[!] Dispatch Failed: {e}")
        print("    Ensure your n8n workflow or test listener is active.")
        return False

if __name__ == "__main__":
    idx = int(sys.argv[1]) if len(sys.argv) > 1 and sys.argv[1].isdigit() else 0
    url = sys.argv[2] if len(sys.argv) > 2 else DEFAULT_WEBHOOK
    send_alert(idx, url)
