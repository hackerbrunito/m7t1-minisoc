#!/usr/bin/env python3
"""
Email Alert Generator for Mini-SOC M7T1
Sends simulated security alerts via email to IMAP trigger

Requiere archivo .env con:
  GMAIL_APP_PASSWORD=xxxx xxxx xxxx xxxx
"""

import os
from dotenv import load_dotenv
import smtplib

# Cargar variables de entorno desde .env
load_dotenv()
import random
import time
import argparse
from email.mime.text import MIMEText
from datetime import datetime

# Configuration - Loaded from .env
SMTP_SERVER = "smtp.gmail.com"
SMTP_PORT = 587
SENDER_EMAIL = "carlosval.cyber@gmail.com"
SENDER_PASSWORD = os.environ.get('GMAIL_APP_PASSWORD', '')
RECIPIENT_EMAIL = "carlosval.cyber@gmail.com"

# Verificar que el password está configurado
if not SENDER_PASSWORD:
    print("ERROR: GMAIL_APP_PASSWORD no está configurado en .env")
    print("Copia env.example a .env y configura tu App Password de Gmail")
    exit(1)

# Alert templates
ATTACK_TYPES = [
    {"type": "brute_force", "severity": "high", "port": "22", "protocol": "SSH"},
    {"type": "ddos_attack", "severity": "critical", "port": "80", "protocol": "HTTP"},
    {"type": "sql_injection", "severity": "high", "port": "443", "protocol": "HTTPS"},
    {"type": "malware_c2", "severity": "critical", "port": "8080", "protocol": "HTTP"},
    {"type": "port_scan", "severity": "medium", "port": "multiple", "protocol": "TCP"},
    {"type": "oauth_abuse", "severity": "high", "port": "443", "protocol": "HTTPS"},
    {"type": "data_exfiltration", "severity": "critical", "port": "53", "protocol": "DNS"},
    {"type": "xss_attack", "severity": "medium", "port": "443", "protocol": "HTTPS"},
]

# IPs en rango 200.200.x.x para diferenciar de alert_generator.py
MALICIOUS_IPS = [
    "200.200.1.10", "200.200.2.20", "200.200.3.30",
    "200.200.10.100", "200.200.20.200", "200.200.50.50",
    "200.200.100.1", "200.200.150.150", "200.200.200.200"
]

INTERNAL_IPS = ["10.0.1.50", "10.0.2.100", "10.0.3.25", "192.168.1.10"]


def generate_alert():
    """Generate a random alert"""
    attack = random.choice(ATTACK_TYPES)
    src_ip = random.choice(MALICIOUS_IPS)
    dst_ip = random.choice(INTERNAL_IPS)
    
    return {
        "type": attack["type"],
        "severity": attack["severity"],
        "src_ip": src_ip,
        "dst_ip": dst_ip,
        "dst_port": attack["port"],
        "protocol": attack["protocol"],
        "description": f"{attack['type'].replace('_', ' ').title()} attack detected from malicious IP"
    }


def send_alert_email(alert):
    """Send alert as email"""
    subject = f"[ALERT] {alert['type']} from {alert['src_ip']}"
    
    body = f"""severity={alert['severity']}
src_ip={alert['src_ip']}
dst_ip={alert['dst_ip']}
dst_port={alert['dst_port']}
protocol={alert['protocol']}
type={alert['type']}
description={alert['description']}"""
    
    msg = MIMEText(body)
    msg['Subject'] = subject
    msg['From'] = SENDER_EMAIL
    msg['To'] = RECIPIENT_EMAIL
    
    try:
        with smtplib.SMTP(SMTP_SERVER, SMTP_PORT) as server:
            server.starttls()
            server.login(SENDER_EMAIL, SENDER_PASSWORD)
            server.sendmail(SENDER_EMAIL, RECIPIENT_EMAIL, msg.as_string())
        return True
    except Exception as e:
        print(f"[FAIL] Error sending email: {e}")
        return False


def main():
    parser = argparse.ArgumentParser(description='Email Alert Generator for Mini-SOC')
    parser.add_argument('interval', type=int, help='Seconds between emails')
    parser.add_argument('--count', type=int, default=5, help='Number of emails to send')
    parser.add_argument('--duplicate', action='store_true', help='Send duplicate alerts (same IP + type)')
    args = parser.parse_args()
    
    print("=" * 60)
    print("Email Alert Generator for Mini-SOC M7T1")
    print("=" * 60)
    print(f"Recipient: {RECIPIENT_EMAIL}")
    print(f"Interval: {args.interval} seconds")
    print(f"Count: {args.count} emails")
    print(f"Duplicates: {'Yes' if args.duplicate else 'No'}")
    print("=" * 60)
    
    # If duplicate mode, generate one alert and reuse it
    duplicate_alert = generate_alert() if args.duplicate else None
    
    for i in range(args.count):
        alert = duplicate_alert if args.duplicate else generate_alert()
        
        timestamp = datetime.now().strftime("%H:%M:%S")
        print(f"\n[{timestamp}] Sending email {i+1}/{args.count}...")
        print(f"  Type: {alert['type']}")
        print(f"  Severity: {alert['severity']}")
        print(f"  Source IP: {alert['src_ip']}")
        
        if send_alert_email(alert):
            print(f"  [OK] Email sent successfully")
        else:
            print(f"  [FAIL] Failed to send email")
        
        if i < args.count - 1:
            print(f"  Waiting {args.interval} seconds...")
            time.sleep(args.interval)
    
    print("\n" + "=" * 60)
    print(f"[OK] Finished sending {args.count} emails")
    print("=" * 60)


if __name__ == "__main__":
    main()
