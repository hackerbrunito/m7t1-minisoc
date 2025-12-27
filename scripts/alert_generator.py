#!/usr/bin/env python3
"""
Real-time synthetic alert generator for M7T1 Mini-SOC
Simulates a live security monitoring feed

Requiere archivo .env con:
  N8N_WEBHOOK_USER=soc-admin
  N8N_WEBHOOK_PASSWORD=tu_password

Usage:
    python alert_generator.py [interval_seconds] [duration_minutes]
    
Examples:
    python alert_generator.py 5 2      # 1 alert every 5 seconds for 2 minutes
    python alert_generator.py 3 5      # 1 alert every 3 seconds for 5 minutes
    python alert_generator.py          # Default: 1 alert every 10 seconds for 1 minute
"""

import os
from dotenv import load_dotenv
import random
import time
import requests
from datetime import datetime
import json
import sys
import argparse

# Cargar variables de entorno desde .env
load_dotenv()

# Configuration
WEBHOOK_URL = "http://localhost:5678/webhook/alert-ingest"
WEBHOOK_USER = os.environ.get('N8N_WEBHOOK_USER', 'soc-admin')
WEBHOOK_PASS = os.environ.get('N8N_WEBHOOK_PASSWORD', '')
AUTH = (WEBHOOK_USER, WEBHOOK_PASS)

# Verificar que el password está configurado
if not WEBHOOK_PASS:
    print("ERROR: N8N_WEBHOOK_PASSWORD no está configurado en .env")
    print("Copia env.example a .env y configura tu password")
    exit(1)

# Pools of realistic data
MALICIOUS_IPS = [
    "185.220.101.43",   # Known Tor exit node
    "91.219.237.229",   # Russian malware host
    "45.142.212.61",    # Bulletproof hosting
    "89.248.165.188",   # Scanner
    "193.29.57.161",    # C2 server
    "198.51.100.23",    # Test malicious
    "203.0.113.45",     # Test suspicious
    "45.155.205.100",   # Ransomware C2
]

SUSPICIOUS_IPS = [
    "192.0.2.100",
    "192.0.2.150",
    "103.75.201.44",
    "178.62.198.73",
]

CLEAN_IPS = [
    "8.8.8.8",          # Google DNS
    "1.1.1.1",          # Cloudflare
    "208.67.222.222",   # OpenDNS
]

INTERNAL_IPS = [
    "10.0.1.50", "10.0.1.100", "10.0.2.25", "10.0.2.80",
    "10.0.3.10", "10.0.3.50", "10.0.4.100", "10.0.5.20",
]

# Alert templates with realistic scenarios
ALERT_TEMPLATES = [
    {
        "source": "IDS",
        "alert_type": "brute_force",
        "severity_options": ["high", "critical"],
        "descriptions": [
            "Multiple failed SSH login attempts detected",
            "Aggressive SSH brute force from known Tor exit node",
            "Password spray attack against SSH service",
            "Distributed brute force attack on SSH",
        ],
        "dst_port": 22,
        "protocol": "SSH",
        "additional_data": lambda: {
            "failed_attempts": random.randint(50, 500),
            "username_targeted": random.choice(["root", "admin", "ubuntu", "user"]),
        },
        "use_malicious_ip": True,
    },
    {
        "source": "WAF",
        "alert_type": "sql_injection",
        "severity_options": ["high", "critical"],
        "descriptions": [
            "SQL injection attempt detected in login form",
            "UNION-based SQL injection attack",
            "Blind SQL injection probing detected",
            "Critical SQL injection attack on API endpoint",
        ],
        "dst_port": 443,
        "protocol": "HTTPS",
        "additional_data": lambda: {
            "payload": random.choice([
                "' OR 1=1 --",
                "UNION SELECT * FROM users--",
                "'; DROP TABLE users;--",
                "1' AND SLEEP(5)--",
            ]),
            "endpoint": random.choice(["/api/login", "/api/users", "/search", "/admin"]),
        },
        "use_malicious_ip": True,
    },
    {
        "source": "WAF",
        "alert_type": "xss_attack",
        "severity_options": ["medium", "high"],
        "descriptions": [
            "Cross-Site Scripting attempt in comment field",
            "Reflected XSS attack detected",
            "Stored XSS payload in user profile",
            "DOM-based XSS exploitation attempt",
        ],
        "dst_port": 80,
        "protocol": "HTTP",
        "additional_data": lambda: {
            "payload": random.choice([
                "<script>alert(1)</script>",
                "<img src=x onerror=alert('XSS')>",
                "<svg onload=alert('XSS')>",
            ]),
            "field": random.choice(["comment", "username", "search", "profile_bio"]),
        },
        "use_malicious_ip": False,
    },
    {
        "source": "IDS",
        "alert_type": "malware_c2",
        "severity_options": ["critical"],
        "descriptions": [
            "Command and Control communication detected",
            "Emotet C2 beacon activity",
            "Cobalt Strike beacon detected",
            "Ransomware C2 communication pattern",
        ],
        "dst_port": 443,
        "protocol": "HTTPS",
        "additional_data": lambda: {
            "malware_family": random.choice(["Emotet", "Cobalt Strike", "TrickBot", "LockBit"]),
            "beacon_interval": f"{random.randint(30, 300)}s",
            "c2_domain": random.choice(["evil-c2.ru", "malware-host.cc", "badactor.xyz"]),
        },
        "use_malicious_ip": True,
    },
    {
        "source": "IDS",
        "alert_type": "ransomware_activity",
        "severity_options": ["critical"],
        "descriptions": [
            "Ransomware lateral movement detected",
            "Mass file encryption activity",
            "SMB-based ransomware propagation",
            "Ransomware encrypting network shares",
        ],
        "dst_port": 445,
        "protocol": "SMB",
        "additional_data": lambda: {
            "malware_family": random.choice(["LockBit", "BlackCat", "Conti", "REvil"]),
            "files_affected": random.randint(100, 10000),
            "encryption_pattern": "AES-256 + RSA-2048",
        },
        "use_malicious_ip": True,
    },
    {
        "source": "SIEM",
        "alert_type": "oauth_abuse",
        "severity_options": ["medium", "high"],
        "descriptions": [
            "Suspicious OAuth token usage from new location",
            "OAuth application accessing unusual resources",
            "Potential OAuth token theft detected",
            "Compromised OAuth credentials in use",
        ],
        "dst_port": 443,
        "protocol": "HTTPS",
        "additional_data": lambda: {
            "oauth_app": random.choice(["ThirdPartyApp", "SuspiciousIntegration", "UnknownClient"]),
            "scopes_requested": ["read:user", "write:data", "admin:org"],
            "location_anomaly": True,
        },
        "use_malicious_ip": False,
    },
    {
        "source": "IDS",
        "alert_type": "port_scan",
        "severity_options": ["low", "medium"],
        "descriptions": [
            "Network port scan detected",
            "SYN scan from external IP",
            "Aggressive reconnaissance activity",
            "Full TCP port scan in progress",
        ],
        "dst_port": 0,
        "protocol": "TCP",
        "additional_data": lambda: {
            "ports_scanned": random.randint(100, 65535),
            "scan_type": random.choice(["SYN", "TCP Connect", "FIN", "XMAS"]),
            "duration_seconds": random.randint(10, 300),
        },
        "use_malicious_ip": True,
    },
    {
        "source": "EDR",
        "alert_type": "suspicious_process",
        "severity_options": ["medium", "high"],
        "descriptions": [
            "PowerShell encoded command execution",
            "Suspicious child process spawned",
            "LOLBIN abuse detected",
            "Potential fileless malware activity",
        ],
        "dst_port": None,
        "protocol": "LOCAL",
        "additional_data": lambda: {
            "process": random.choice(["powershell.exe", "cmd.exe", "wscript.exe", "mshta.exe"]),
            "parent_process": random.choice(["outlook.exe", "winword.exe", "excel.exe"]),
            "command_line": "powershell -enc SGVsbG8gV29ybGQ=",
        },
        "use_malicious_ip": False,
    },
    {
        "source": "IDS",
        "alert_type": "ddos_attack",
        "severity_options": ["high", "critical"],
        "descriptions": [
            "DDoS attack in progress",
            "Volumetric flood attack detected",
            "SYN flood overwhelming server",
            "UDP amplification attack",
        ],
        "dst_port": 80,
        "protocol": "TCP",
        "additional_data": lambda: {
            "packets_per_second": random.randint(10000, 1000000),
            "bandwidth_mbps": random.randint(100, 10000),
            "attack_type": random.choice(["SYN Flood", "UDP Flood", "HTTP Flood", "DNS Amplification"]),
        },
        "use_malicious_ip": True,
    },
    {
        "source": "SIEM",
        "alert_type": "data_exfiltration",
        "severity_options": ["critical"],
        "descriptions": [
            "Large data transfer to external IP",
            "Potential data exfiltration via DNS tunneling",
            "Unusual outbound data volume detected",
            "Sensitive data being uploaded to cloud storage",
        ],
        "dst_port": 443,
        "protocol": "HTTPS",
        "additional_data": lambda: {
            "data_volume_mb": random.randint(100, 5000),
            "destination": random.choice(["mega.nz", "pastebin.com", "unknown-cloud.io"]),
            "data_type": random.choice(["database_dump", "source_code", "customer_pii"]),
        },
        "use_malicious_ip": True,
    },
]


def generate_alert():
    """Generate a single random alert"""
    template = random.choice(ALERT_TEMPLATES)
    
    # Select source IP based on template
    if template.get("use_malicious_ip"):
        # 70% malicious, 20% suspicious, 10% clean for testing variety
        rand = random.random()
        if rand < 0.7:
            src_ip = random.choice(MALICIOUS_IPS)
        elif rand < 0.9:
            src_ip = random.choice(SUSPICIOUS_IPS)
        else:
            src_ip = random.choice(CLEAN_IPS)
    else:
        src_ip = random.choice(SUSPICIOUS_IPS + CLEAN_IPS)
    
    dst_ip = random.choice(INTERNAL_IPS)
    severity = random.choice(template["severity_options"])
    
    alert = {
        "alert_id": f"gen-{datetime.now().strftime('%Y%m%d%H%M%S')}-{random.randint(1000, 9999)}",
        "source": template["source"],
        "alert_type": template["alert_type"],
        "severity": severity,
        "src_ip": src_ip,
        "dst_ip": dst_ip,
        "description": random.choice(template["descriptions"]),
        "timestamp": datetime.now().isoformat() + "Z",
    }
    
    # Add optional fields
    if template.get("dst_port"):
        alert["dst_port"] = template["dst_port"]
    if template.get("protocol"):
        alert["protocol"] = template["protocol"]
    
    # Add additional data
    if template.get("additional_data"):
        alert["additional_data"] = template["additional_data"]()
    
    return alert


def send_alert(alert):
    """Send alert to webhook"""
    try:
        response = requests.post(
            WEBHOOK_URL,
            auth=AUTH,
            headers={"Content-Type": "application/json"},
            json=alert,
            timeout=30
        )
        return response.status_code, response.text
    except requests.exceptions.RequestException as e:
        return None, str(e)


def print_alert_summary(alert, status_code, response_time):
    """Print colored summary of sent alert"""
    severity_colors = {
        "critical": "\033[91m",  # Red
        "high": "\033[93m",      # Yellow
        "medium": "\033[94m",    # Blue
        "low": "\033[92m",       # Green
    }
    reset = "\033[0m"
    
    color = severity_colors.get(alert["severity"], reset)
    status = "[OK]" if status_code == 200 else "[OK]"
    
    print(f"{status} [{datetime.now().strftime('%H:%M:%S')}] "
          f"{color}{alert['severity'].upper():8}{reset} | "
          f"{alert['alert_type']:20} | "
          f"src: {alert['src_ip']:15} | "
          f"{response_time:.2f}s")


def main():
    parser = argparse.ArgumentParser(description="Generate synthetic security alerts")
    parser.add_argument("interval", nargs="?", type=int, default=10,
                        help="Seconds between alerts (default: 10)")
    parser.add_argument("duration", nargs="?", type=int, default=1,
                        help="Duration in minutes (default: 1)")
    parser.add_argument("--burst", action="store_true",
                        help="Occasionally send bursts of alerts")
    parser.add_argument("--count", type=int, default=None,
                        help="Send exactly N alerts and exit")
    
    args = parser.parse_args()
    
    print("=" * 70)
    print("🚨 M7T1 Mini-SOC Alert Generator")
    print("=" * 70)
    print(f"Webhook URL: {WEBHOOK_URL}")
    print(f"Interval: {args.interval} seconds")
    if args.count:
        print(f"Count: {args.count} alerts")
    else:
        print(f"Duration: {args.duration} minutes")
    print(f"Burst mode: {'ON' if args.burst else 'OFF'}")
    print("=" * 70)
    print()
    
    # Test connection first
    print("Testing webhook connection...")
    test_alert = generate_alert()
    test_alert["alert_id"] = "connection-test-" + test_alert["alert_id"]
    status, _ = send_alert(test_alert)
    if status != 200:
        print(f" Failed to connect to webhook: {status}")
        print("Make sure n8n is running and the workflow is active.")
        sys.exit(1)
    print("✓ Connection successful!\n")
    
    start_time = time.time()
    end_time = start_time + (args.duration * 60) if not args.count else None
    alerts_sent = 0
    
    print("Sending alerts (Ctrl+C to stop)...\n")
    print("-" * 70)
    
    try:
        while True:
            # Check exit conditions
            if args.count and alerts_sent >= args.count:
                break
            if end_time and time.time() >= end_time:
                break
            
            # Burst mode: occasionally send multiple alerts quickly
            burst_count = 1
            if args.burst and random.random() < 0.1:
                burst_count = random.randint(3, 7)
                print(f"💥 BURST: Sending {burst_count} alerts...")
            
            for _ in range(burst_count):
                alert = generate_alert()
                
                send_start = time.time()
                status, response = send_alert(alert)
                response_time = time.time() - send_start
                
                print_alert_summary(alert, status, response_time)
                alerts_sent += 1
                
                if args.count and alerts_sent >= args.count:
                    break
                
                if burst_count > 1:
                    time.sleep(0.5)  # Small delay between burst alerts
            
            # Wait for next interval
            if not (args.count and alerts_sent >= args.count):
                time.sleep(args.interval)
    
    except KeyboardInterrupt:
        print("\n\n🛑 Stopped by user")
    
    # Summary
    elapsed = time.time() - start_time
    print("-" * 70)
    print(f"\nTotal Summary:")
    print(f"   Total alerts sent: {alerts_sent}")
    print(f"   Elapsed time: {elapsed:.1f} seconds")
    print(f"   Rate: {alerts_sent / elapsed * 60:.1f} alerts/minute")
    print()


if __name__ == "__main__":
    main()
