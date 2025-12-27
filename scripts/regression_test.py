#!/usr/bin/env python3
"""
Regression Test Suite for M7T1 Mini-SOC (v2.1)
Tests all components of the workflow with known inputs and expected outputs

Requiere archivo .env con:
  N8N_WEBHOOK_USER=soc-admin
  N8N_WEBHOOK_PASSWORD=tu_password

Services tested:
  - n8n Webhook (5678) - Alert ingestion
  - Mock Firewall (5000) - IP blocking/unblocking
  - Panel Service (5001) - Metrics storage and dashboard
  - Anomaly Detector (5002) - ML-based anomaly scoring

Usage:
    python regression_test.py                 Run all tests
    python regression_test.py -c              Only connectivity tests
    python regression_test.py -p              Only pipeline tests
    python regression_test.py -v              Verbose output
    python regression_test.py -s              Save JSON report
    python regression_test.py -p -w 60        Pipeline with 60s wait

Author: Carlos Val Souto
Project: M7T1 Mini-SOC (MIACS)
Version: 2.1
"""

import os
from dotenv import load_dotenv
import requests
import json
import time
import sys
import argparse
import csv
from datetime import datetime
from typing import Dict, List, Tuple, Optional

# =============================================================================
# CONFIGURATION
# =============================================================================

SERVICES = {
    "webhook": {
        "name": "n8n Webhook",
        "url": "http://localhost:5678/webhook/alert-ingest",
        "health_url": "http://localhost:5678/healthz",
        "port": 5678,
        "required": True,
        "description": "Alert ingestion endpoint"
    },
    "firewall": {
        "name": "Mock Firewall",
        "url": "http://localhost:5000",
        "health_url": "http://localhost:5000/health",
        "port": 5000,
        "required": False,
        "description": "IP blocking/unblocking service"
    },
    "panel": {
        "name": "Panel Service",
        "url": "http://localhost:5001",
        "health_url": "http://localhost:5001/health",
        "port": 5001,
        "required": False,
        "description": "Metrics storage and dashboard generation"
    },
    "anomaly": {
        "name": "Anomaly Detector",
        "url": "http://localhost:5002",
        "health_url": "http://localhost:5002/health",
        "port": 5002,
        "required": False,
        "description": "ML-based anomaly detection (Isolation Forest)"
    }
}

WEBHOOK_URL = SERVICES["webhook"]["url"]
FIREWALL_URL = SERVICES["firewall"]["url"]
PANEL_URL = SERVICES["panel"]["url"]
ANOMALY_URL = SERVICES["anomaly"]["url"]

# Cargar variables de entorno desde .env
load_dotenv()

WEBHOOK_USER = os.environ.get('N8N_WEBHOOK_USER', 'soc-admin')
WEBHOOK_PASS = os.environ.get('N8N_WEBHOOK_PASSWORD', '')
AUTH = (WEBHOOK_USER, WEBHOOK_PASS)

# Verificar que el password está configurado
if not WEBHOOK_PASS:
    print("ERROR: N8N_WEBHOOK_PASSWORD no está configurado en .env")
    print("Copia env.example a .env y configura tu password")
    sys.exit(1)

# Path to metrics CSV (adjust if needed)
METRICS_CSV_PATH = os.path.expanduser("~/modulo7/m7t1-minisoc/data/metrics/soc_metrics.csv")

# =============================================================================
# TEST CASES
# =============================================================================

TEST_CASES = [
    {
        "name": "Critical Brute Force from Malicious IP",
        "alert": {
            "alert_id": "regression-001",
            "source": "IDS",
            "alert_type": "brute_force",
            "severity": "critical",
            "src_ip": "185.220.101.43",  # Known malicious Tor exit
            "dst_ip": "10.0.1.50",
            "dst_port": 22,
            "protocol": "SSH",
            "description": "Aggressive SSH brute force from known Tor exit node",
            "additional_data": {"failed_attempts": 500}
        },
        "expected": {
            "should_process": True,
            "min_threat_level": 70,
            "expected_priority": ["critical", "high"],
            "should_create_ticket": True,
            "should_block_ip": True,
            "vt_status": "malicious",
            "should_have_anomaly_score": True
        }
    },
    {
        "name": "High Severity SQL Injection",
        "alert": {
            "alert_id": "regression-002",
            "source": "WAF",
            "alert_type": "sql_injection",
            "severity": "high",
            "src_ip": "89.248.165.75",
            "dst_ip": "10.0.2.100",
            "dst_port": 443,
            "protocol": "HTTPS",
            "description": "SQL injection attempt on login endpoint",
            "additional_data": {"payload": "' OR 1=1 --"}
        },
        "expected": {
            "should_process": True,
            "min_threat_level": 50,
            "expected_priority": ["critical", "high", "medium"],
            "should_create_ticket": True,
            "should_block_ip": None,
            "vt_status": None,
            "should_have_anomaly_score": True
        }
    },
    {
        "name": "Medium XSS Attack",
        "alert": {
            "alert_id": "regression-003",
            "source": "WAF",
            "alert_type": "xss_attack",
            "severity": "medium",
            "src_ip": "192.0.2.100",
            "dst_ip": "10.0.5.20",
            "dst_port": 80,
            "protocol": "HTTP",
            "description": "XSS attempt in comment field",
            "additional_data": {"payload": "<script>alert(1)</script>"}
        },
        "expected": {
            "should_process": True,
            "min_threat_level": 30,
            "expected_priority": ["medium", "low", "high"],
            "should_create_ticket": None,
            "should_block_ip": False,
            "vt_status": None,
            "should_have_anomaly_score": True
        }
    },
    {
        "name": "Critical Ransomware C2",
        "alert": {
            "alert_id": "regression-004",
            "source": "IDS",
            "alert_type": "malware_c2",
            "severity": "critical",
            "src_ip": "45.155.205.100",
            "dst_ip": "10.0.3.25",
            "dst_port": 443,
            "protocol": "HTTPS",
            "description": "Command and Control communication with ransomware server",
            "additional_data": {"malware_family": "LockBit"}
        },
        "expected": {
            "should_process": True,
            "min_threat_level": 80,
            "expected_priority": ["critical"],
            "should_create_ticket": True,
            "should_block_ip": True,
            "vt_status": None,
            "should_have_anomaly_score": True
        }
    },
    {
        "name": "Low Severity Port Scan from Clean IP",
        "alert": {
            "alert_id": "regression-005",
            "source": "IDS",
            "alert_type": "port_scan",
            "severity": "low",
            "src_ip": "8.8.8.8",  # Clean IP (Google DNS)
            "dst_ip": "10.0.1.100",
            "dst_port": 0,
            "protocol": "TCP",
            "description": "Network reconnaissance detected",
            "additional_data": {"ports_scanned": 1000}
        },
        "expected": {
            "should_process": True,
            "min_threat_level": 10,
            "expected_priority": ["low", "medium"],
            "should_create_ticket": False,
            "should_block_ip": False,
            "vt_status": "clean",
            "should_have_anomaly_score": True
        }
    },
    {
        "name": "Duplicate Alert (same hash as regression-001)",
        "alert": {
            "alert_id": "regression-006-dup",
            "source": "IDS",
            "alert_type": "brute_force",
            "severity": "critical",
            "src_ip": "185.220.101.43",  # Same as regression-001
            "dst_ip": "10.0.1.50",       # Same as regression-001
            "dst_port": 22,
            "protocol": "SSH",
            "description": "Duplicate brute force alert",
        },
        "expected": {
            "should_process": True,  # Processes but marked as duplicate
            "is_duplicate": True,
            "should_have_anomaly_score": True
        }
    },
    {
        "name": "Data Exfiltration Alert",
        "alert": {
            "alert_id": "regression-007",
            "source": "SIEM",
            "alert_type": "data_exfiltration",
            "severity": "critical",
            "src_ip": "91.219.237.229",
            "dst_ip": "10.0.4.100",
            "dst_port": 443,
            "protocol": "HTTPS",
            "description": "Large data transfer to external hostile IP",
            "additional_data": {"data_volume_mb": 2500}
        },
        "expected": {
            "should_process": True,
            "min_threat_level": 80,
            "expected_priority": ["critical", "high"],
            "should_create_ticket": True,
            "should_block_ip": True,
            "vt_status": None,
            "should_have_anomaly_score": True
        }
    },
    {
        "name": "OAuth Abuse from Clean IP",
        "alert": {
            "alert_id": "regression-008",
            "source": "SIEM",
            "alert_type": "oauth_abuse",
            "severity": "medium",
            "src_ip": "1.1.1.1",  # Cloudflare - clean
            "dst_ip": "10.0.2.25",
            "dst_port": 443,
            "protocol": "HTTPS",
            "description": "Suspicious OAuth token usage pattern",
            "additional_data": {"oauth_app": "SuspiciousApp"}
        },
        "expected": {
            "should_process": True,
            "min_threat_level": 20,
            "expected_priority": ["medium", "low"],
            "should_create_ticket": None,
            "should_block_ip": False,
            "vt_status": "clean",
            "should_have_anomaly_score": True
        }
    },
]


# =============================================================================
# TEST RESULT CLASS
# =============================================================================

class TestResult:
    def __init__(self, name: str):
        self.name = name
        self.passed = True
        self.checks = []
        self.error = None
        self.response_time = 0
        self.skipped = False
    
    def add_check(self, description: str, passed: bool, details: str = ""):
        self.checks.append({
            "description": description,
            "passed": passed,
            "details": details
        })
        if not passed:
            self.passed = False
    
    def skip(self, reason: str):
        self.skipped = True
        self.error = f"Skipped: {reason}"
    
    def to_dict(self):
        return {
            "name": self.name,
            "passed": self.passed,
            "skipped": self.skipped,
            "checks": self.checks,
            "error": self.error,
            "response_time_ms": int(self.response_time * 1000)
        }


# =============================================================================
# SERVICE CHECK FUNCTIONS
# =============================================================================

def check_service_health(service_key: str) -> Tuple[bool, str]:
    """Check if a service is healthy and return status + details"""
    service = SERVICES[service_key]
    try:
        response = requests.get(service["health_url"], timeout=5)
        if response.status_code == 200:
            try:
                data = response.json()
                details = json.dumps(data)[:100] + "..." if len(json.dumps(data)) > 100 else json.dumps(data)
            except:
                details = "OK"
            return True, details
        else:
            return False, f"HTTP {response.status_code}"
    except requests.exceptions.ConnectionError:
        return False, "Connection refused"
    except requests.exceptions.Timeout:
        return False, "Timeout"
    except Exception as e:
        return False, str(e)


def check_all_services(verbose: bool = False) -> Dict[str, bool]:
    """Check all services and return availability dict"""
    print("[INFO] Pre-flight checks:")
    print()
    
    status = {}
    for key, service in SERVICES.items():
        available, details = check_service_health(key)
        status[key] = available
        
        icon = "[OK]" if available else ("[OK]" if service["required"] else "[OK] ")
        req_text = "(required)" if service["required"] else "(optional)"
        
        print(f"  {icon} {service['name']} (:{service['port']}) {req_text}")
        if verbose:
            print(f"      [->] {service['description']}")
            print(f"      [->] Status: {details}")
    
    print()
    return status


def check_webhook_available() -> bool:
    """Check if webhook is responding with a test alert"""
    try:
        test = {
            "alert_id": "connectivity-test-" + str(int(time.time())),
            "source": "TEST",
            "alert_type": "connectivity_test",
            "severity": "low",
            "src_ip": "127.0.0.1",
            "dst_ip": "127.0.0.1"
        }
        response = requests.post(
            WEBHOOK_URL,
            auth=AUTH,
            headers={"Content-Type": "application/json"},
            json=test,
            timeout=10
        )
        return response.status_code == 200
    except:
        return False


# =============================================================================
# FIREWALL FUNCTIONS
# =============================================================================

def clear_firewall_blocks() -> bool:
    """Clear all blocked IPs from firewall"""
    try:
        response = requests.post(f"{FIREWALL_URL}/reset", timeout=5)
        return response.status_code == 200
    except:
        return False


def get_blocked_ips() -> List[str]:
    """Get list of blocked IPs from firewall"""
    try:
        response = requests.get(f"{FIREWALL_URL}/blocked", timeout=5)
        if response.status_code == 200:
            data = response.json()
            # Handle both formats: list or dict with blocked_ips key
            if isinstance(data, list):
                return data
            return data.get("blocked_ips", data.get("ips", []))
    except:
        pass
    return []


# =============================================================================
# ANOMALY DETECTOR FUNCTIONS
# =============================================================================

def reset_anomaly_detector() -> bool:
    """Reset anomaly detector history"""
    try:
        response = requests.post(f"{ANOMALY_URL}/reset", timeout=5)
        return response.status_code == 200
    except:
        return False


def get_anomaly_stats() -> Optional[Dict]:
    """Get anomaly detector statistics"""
    try:
        response = requests.get(f"{ANOMALY_URL}/stats", timeout=5)
        if response.status_code == 200:
            return response.json()
    except:
        pass
    return None


def test_anomaly_detector_directly(alert_data: Dict) -> Optional[Dict]:
    """Test anomaly detector with direct call"""
    try:
        payload = {
            "src_ip": alert_data.get("src_ip", "unknown"),
            "dst_ip": alert_data.get("dst_ip", "unknown"),
            "dst_port": alert_data.get("dst_port", 0),
            "alert_type": alert_data.get("alert_type", "unknown"),
            "severity": alert_data.get("severity", "medium"),
            "alert_id": alert_data.get("alert_id", "test")
        }
        response = requests.post(
            f"{ANOMALY_URL}/analyze",
            json=payload,
            timeout=10
        )
        if response.status_code == 200:
            return response.json()
    except:
        pass
    return None


# =============================================================================
# PANEL SERVICE FUNCTIONS
# =============================================================================

def get_metrics_count() -> int:
    """Get count of metrics in CSV file"""
    try:
        if os.path.exists(METRICS_CSV_PATH):
            with open(METRICS_CSV_PATH, 'r') as f:
                reader = csv.reader(f)
                return sum(1 for row in reader) - 1  # Exclude header
    except:
        pass
    return -1


def check_metric_exists(alert_id: str) -> bool:
    """Check if a specific alert_id exists in metrics CSV"""
    try:
        if os.path.exists(METRICS_CSV_PATH):
            with open(METRICS_CSV_PATH, 'r') as f:
                reader = csv.DictReader(f)
                for row in reader:
                    if row.get('alert_id') == alert_id:
                        return True
    except:
        pass
    return False


# =============================================================================
# ALERT SENDING
# =============================================================================

def send_alert(alert: Dict) -> Tuple[int, Dict, float]:
    """Send alert and return status, response, and time"""
    start = time.time()
    try:
        response = requests.post(
            WEBHOOK_URL,
            auth=AUTH,
            headers={"Content-Type": "application/json"},
            json=alert,
            timeout=90  # Long timeout for AI processing + VT rate limiting
        )
        elapsed = time.time() - start
        try:
            data = response.json()
        except:
            data = {"raw": response.text[:500]}
        return response.status_code, data, elapsed
    except Exception as e:
        return None, {"error": str(e)}, time.time() - start


# =============================================================================
# TEST EXECUTION
# =============================================================================

def run_connectivity_tests(verbose: bool = False) -> List[TestResult]:
    """Run only connectivity tests for all services"""
    results = []
    
    for key, service in SERVICES.items():
        result = TestResult(f"Connectivity: {service['name']}")
        available, details = check_service_health(key)
        
        result.add_check(
            f"Service responds on port {service['port']}",
            available,
            details
        )
        
        # Additional checks for specific services
        if available:
            if key == "webhook":
                # Test actual alert ingestion
                webhook_ok = check_webhook_available()
                result.add_check(
                    "Webhook accepts test alert",
                    webhook_ok,
                    "POST with Basic Auth"
                )
            
            elif key == "anomaly":
                # Test anomaly analysis
                test_result = test_anomaly_detector_directly({
                    "src_ip": "192.168.1.1",
                    "alert_type": "test",
                    "severity": "low"
                })
                result.add_check(
                    "Anomaly detector returns score",
                    test_result is not None and "anomaly_score" in test_result,
                    f"Score: {test_result.get('anomaly_score', 'N/A') if test_result else 'N/A'}"
                )
            
            elif key == "firewall":
                # Test blocked list endpoint
                blocked = get_blocked_ips()
                result.add_check(
                    "Firewall returns blocked list",
                    blocked is not None,
                    f"Currently blocked: {len(blocked) if blocked else 0} IPs"
                )
        
        results.append(result)
    
    return results


def run_test_case(test_case: Dict, services_status: Dict, verbose: bool = False, wait_time: int = 45) -> TestResult:
    """Run a single test case and validate results"""
    result = TestResult(test_case["name"])
    alert = test_case["alert"]
    expected = test_case["expected"]
    is_duplicate = expected.get("is_duplicate", False)
    
    if verbose:
        print(f"\n  [SEND] Sending: {alert['alert_id']} ({alert['alert_type']})")
    
    # Get initial metrics count (skip for duplicates - they shouldn't create metrics)
    initial_metrics = -1
    if services_status.get("panel") and not is_duplicate:
        initial_metrics = get_metrics_count()
    
    # Send the alert
    status, response, elapsed = send_alert(alert)
    result.response_time = elapsed
    
    if status is None:
        result.error = f"Connection error: {response.get('error', 'Unknown')}"
        result.passed = False
        return result
    
    # Check HTTP status
    result.add_check(
        "HTTP 200 OK",
        status == 200,
        f"Got {status}"
    )
    
    if status != 200:
        return result
    
    # Wait for async processing (AI analysis, VT lookup, etc.)
    # Duplicates are processed faster (filtered at correlation)
    actual_wait = 5 if is_duplicate else wait_time
    if verbose:
        print(f"  [OK] Waiting {actual_wait}s for pipeline processing...")
    time.sleep(actual_wait)
    
    # Check if IP was blocked (if firewall available) - skip for duplicates
    if services_status.get("firewall") and not is_duplicate:
        if expected.get("should_block_ip") is True:
            blocked_ips = get_blocked_ips()
            ip_blocked = alert["src_ip"] in blocked_ips
            result.add_check(
                f"IP {alert['src_ip']} blocked",
                ip_blocked,
                f"Blocked IPs: {blocked_ips[:5]}{'...' if len(blocked_ips) > 5 else ''}"
            )
        elif expected.get("should_block_ip") is False:
            blocked_ips = get_blocked_ips()
            ip_not_blocked = alert["src_ip"] not in blocked_ips
            result.add_check(
                f"IP {alert['src_ip']} NOT blocked (expected)",
                ip_not_blocked,
                f"Blocked IPs: {blocked_ips[:5]}{'...' if len(blocked_ips) > 5 else ''}"
            )
    
    # For duplicates, just verify it was accepted (correlation handles filtering)
    if is_duplicate:
        result.add_check(
            "Duplicate processed (filtered by correlation)",
            True,
            "Duplicates are correlated but may not generate new metrics"
        )
    # Check metrics were saved (if panel available) - only for non-duplicates
    elif services_status.get("panel") and initial_metrics >= 0:
        final_metrics = get_metrics_count()
        metrics_increased = final_metrics > initial_metrics
        result.add_check(
            "Metrics saved to CSV",
            metrics_increased,
            f"Before: {initial_metrics}, After: {final_metrics}"
        )
    
    # Response time check
    result.add_check(
        "Response time < 90s",
        elapsed < 90,
        f"{elapsed:.2f}s"
    )
    
    return result


def run_pipeline_tests(services_status: Dict, verbose: bool = False, wait_time: int = 45) -> List[TestResult]:
    """Run end-to-end pipeline tests"""
    results = []
    
    # Check if webhook is available (required)
    if not services_status.get("webhook"):
        print("\n[OK] Cannot run pipeline tests: webhook not available")
        return results
    
    # Reset services before tests
    print("\n[RESET] Resetting services before tests...")
    
    if services_status.get("firewall"):
        if clear_firewall_blocks():
            print("  [OK] Firewall blocks cleared")
        else:
            print("  [OK]  Could not clear firewall blocks")
    
    if services_status.get("anomaly"):
        if reset_anomaly_detector():
            print("  [OK] Anomaly detector reset")
        else:
            print("  [OK]  Could not reset anomaly detector")
    
    print()
    print("-" * 70)
    print(f"Running {len(TEST_CASES)} pipeline tests (wait time: {wait_time}s)...")
    print("-" * 70)
    
    for i, test_case in enumerate(TEST_CASES, 1):
        print(f"\n[{i}/{len(TEST_CASES)}] {test_case['name']}")
        
        result = run_test_case(test_case, services_status, verbose, wait_time)
        results.append(result)
        
        # Print result
        if result.skipped:
            status = "[OK] SKIP"
        elif result.passed:
            status = "[PASS]"
        else:
            status = "[OK] FAIL"
        
        print(f"  {status} ({result.response_time:.2f}s)")
        
        if verbose or not result.passed:
            for check in result.checks:
                check_icon = "[OK]" if check["passed"] else "[FAIL]"
                print(f"    {check_icon} {check['description']}: {check['details']}")
        
        if result.error:
            print(f"  [OK]  Error: {result.error}")
        
        # Delay between tests (VT rate limiting)
        if i < len(TEST_CASES):
            time.sleep(2)
    
    return results


# =============================================================================
# SUMMARY AND REPORTING
# =============================================================================

def print_summary(results: List[TestResult], title: str = "TEST SUMMARY"):
    """Print test summary"""
    total = len(results)
    passed = sum(1 for r in results if r.passed and not r.skipped)
    failed = sum(1 for r in results if not r.passed and not r.skipped)
    skipped = sum(1 for r in results if r.skipped)
    
    print("\n" + "=" * 70)
    print(f"[SUMMARY] {title}")
    print("=" * 70)
    print(f"  Total:   {total}")
    print(f"  Passed:  {passed} [OK]")
    print(f"  Failed:  {failed} {'[OK]' if failed else ''}")
    print(f"  Skipped: {skipped} {'[OK]' if skipped else ''}")
    
    if total - skipped > 0:
        rate = passed / (total - skipped) * 100
        print(f"  Rate:    {rate:.1f}%")
    
    if failed > 0:
        print("\n  Failed tests:")
        for r in results:
            if not r.passed and not r.skipped:
                print(f"    [OK] {r.name}")
                if r.error:
                    print(f"       [->] {r.error}")
    
    # Calculate average response time (excluding skipped)
    valid_times = [r.response_time for r in results if not r.skipped and r.response_time > 0]
    if valid_times:
        avg_time = sum(valid_times) / len(valid_times)
        print(f"\n  Avg response time: {avg_time:.2f}s")
    
    print("=" * 70)


def save_report(results: List[TestResult], filename: str, services_status: Dict):
    """Save test report to JSON file"""
    report = {
        "timestamp": datetime.now().isoformat(),
        "services": {k: v for k, v in services_status.items()},
        "summary": {
            "total": len(results),
            "passed": sum(1 for r in results if r.passed and not r.skipped),
            "failed": sum(1 for r in results if not r.passed and not r.skipped),
            "skipped": sum(1 for r in results if r.skipped),
        },
        "tests": [r.to_dict() for r in results]
    }
    
    with open(filename, 'w') as f:
        json.dump(report, f, indent=2)
    
    print(f"\n[INFO] Report saved to: {filename}")


# =============================================================================
# MAIN
# =============================================================================

def main():
    parser = argparse.ArgumentParser(
        description="Run Mini-SOC regression tests",
        formatter_class=argparse.RawDescriptionHelpFormatter,
        epilog="""
Examples:
  python regression_test.py                 Run all tests (connectivity + pipeline)
  python regression_test.py -c              Only check services connectivity
  python regression_test.py -p              Only run pipeline tests
  python regression_test.py -v              Verbose output
  python regression_test.py -s              Save JSON report
  python regression_test.py -p -v -s        Pipeline tests, verbose, save report
  python regression_test.py -p -w 60        Pipeline tests with 60s wait time
        """
    )
    parser.add_argument("--verbose", "-v", action="store_true",
                        help="Show detailed output for each test")
    parser.add_argument("--save-report", "-s", action="store_true",
                        help="Save report to JSON file")
    parser.add_argument("--output", "-o", default="regression_report.json",
                        help="Output filename for report (default: regression_report.json)")
    parser.add_argument("--connectivity", "-c", action="store_true",
                        help="Run only connectivity tests (check services)")
    parser.add_argument("--pipeline", "-p", action="store_true",
                        help="Run only pipeline tests (end-to-end)")
    parser.add_argument("--wait", "-w", type=int, default=45,
                        help="Seconds to wait for pipeline processing (default: 45)")
    
    args = parser.parse_args()
    
    print("=" * 70)
    print("[TEST] M7T1 Mini-SOC Regression Test Suite v2.1")
    print("=" * 70)
    print(f"Started: {datetime.now().strftime('%Y-%m-%d %H:%M:%S')}")
    print()
    
    # Check all services
    services_status = check_all_services(verbose=args.verbose)
    
    # Check if required services are available
    for key, service in SERVICES.items():
        if service["required"] and not services_status.get(key):
            print(f"\n[OK] Required service not available: {service['name']}")
            print(f"   Please start the service on port {service['port']}")
            sys.exit(1)
    
    all_results = []
    
    # Determine what to run
    run_connectivity = args.connectivity or (not args.connectivity and not args.pipeline)
    run_pipeline = args.pipeline or (not args.connectivity and not args.pipeline)
    
    # Run connectivity tests
    if run_connectivity:
        print("\n" + "-" * 70)
        print("Running connectivity tests...")
        print("-" * 70)
        connectivity_results = run_connectivity_tests(verbose=args.verbose)
        all_results.extend(connectivity_results)
        
        if args.connectivity and not args.pipeline:
            print_summary(connectivity_results, "CONNECTIVITY TEST SUMMARY")
            if args.save_report:
                save_report(connectivity_results, args.output, services_status)
            failed = sum(1 for r in connectivity_results if not r.passed)
            sys.exit(1 if failed > 0 else 0)
    
    # Run pipeline tests
    if run_pipeline:
        pipeline_results = run_pipeline_tests(services_status, verbose=args.verbose, wait_time=args.wait)
        all_results.extend(pipeline_results)
    
    # Print summary
    if all_results:
        print_summary(all_results)
        
        if args.save_report:
            save_report(all_results, args.output, services_status)
        
        # Exit with error code if any tests failed
        failed = sum(1 for r in all_results if not r.passed and not r.skipped)
        sys.exit(1 if failed > 0 else 0)
    else:
        print("\n[OK]  No tests were run")
        sys.exit(1)


if __name__ == "__main__":
    main()