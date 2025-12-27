#!/usr/bin/env python3
"""
Mock Firewall Service v2.0
Simula un firewall capaz de bloquear IPs mediante API REST
Incluye verificación de efectividad y rollback para Mini-SOC M7T1

Endpoints:
  GET  /health          - Health check
  POST /block           - Bloquear una IP
  GET  /verify/<ip>     - Verificar efectividad del bloqueo
  GET  /check/<ip>      - Verificar si una IP está bloqueada
  GET  /blocked         - Listar todas las IPs bloqueadas
  POST /unblock         - Desbloquear una IP (rollback)
  POST /reset           - Resetear todas las IPs bloqueadas

Autor: Carlos - M7T1 MIACS
Versión: 2.0 (con soporte rollback)
"""

from flask import Flask, request, jsonify
from datetime import datetime
import logging
import random

app = Flask(__name__)

# Configurar logging detallado
logging.basicConfig(
    level=logging.INFO,
    format='%(asctime)s [%(levelname)s] %(message)s',
    datefmt='%Y-%m-%d %H:%M:%S'
)
logger = logging.getLogger(__name__)

# Almacenamiento en memoria (se pierde al reiniciar)
blocked_ips = {}  # {ip: {"timestamp": "...", "reason": "...", "alert_id": "...", ...}}
action_log = []   # Historial de acciones para auditoría


def log_action(action_type, ip, details=None):
    """Registrar acción para auditoría"""
    entry = {
        "timestamp": datetime.now().isoformat() + "Z",
        "action": action_type,
        "ip": ip,
        "details": details or {}
    }
    action_log.append(entry)
    # Limitar historial a últimas 500 acciones
    if len(action_log) > 500:
        action_log.pop(0)
    return entry


@app.route('/health', methods=['GET'])
def health():
    """Health check endpoint"""
    return jsonify({
        "status": "healthy",
        "service": "mock-firewall",
        "version": "2.0",
        "blocked_count": len(blocked_ips),
        "uptime_check": datetime.now().isoformat() + "Z"
    }), 200


@app.route('/block', methods=['POST'])
def block_ip():
    """
    Bloquear una IP
    
    Body esperado:
    {
        "ip": "192.168.1.100",
        "reason": "Brute force attack detected",
        "alert_id": "alert-123",
        "threat_level": 85,
        "mitre_technique": "T1110"
    }
    
    Response:
    {
        "status": "success",
        "action": "blocked",
        "ip": "192.168.1.100",
        "rule_id": "rule-xxxx",
        "timestamp": "2025-01-01T12:00:00Z"
    }
    """
    data = request.get_json()
    
    if not data or 'ip' not in data:
        return jsonify({
            "status": "error",
            "error": "Missing required field: ip"
        }), 400
    
    ip = data['ip']
    reason = data.get('reason', 'No reason provided')
    alert_id = data.get('alert_id', 'unknown')
    threat_level = data.get('threat_level', 0)
    mitre_technique = data.get('mitre_technique', 'unknown')
    
    # Generar rule_id nico
    rule_id = f"rule-{datetime.now().strftime('%Y%m%d%H%M%S')}-{random.randint(1000, 9999)}"
    
    # Bloquear IP
    blocked_ips[ip] = {
        "rule_id": rule_id,
        "timestamp": datetime.now().isoformat() + "Z",
        "reason": reason,
        "alert_id": alert_id,
        "threat_level": threat_level,
        "mitre_technique": mitre_technique,
        "status": "active",
        "verified": False,
        "effectiveness": None
    }
    
    # Registrar acción
    log_action("BLOCK", ip, {
        "rule_id": rule_id,
        "reason": reason,
        "alert_id": alert_id
    })
    
    logger.info(f"BLOCKED IP: {ip} | Rule: {rule_id} | Reason: {reason} | Alert: {alert_id}")
    
    return jsonify({
        "status": "success",
        "action": "blocked",
        "ip": ip,
        "rule_id": rule_id,
        "timestamp": blocked_ips[ip]["timestamp"]
    }), 200


@app.route('/verify/<ip>', methods=['GET'])
def verify_block(ip):
    """
    Verificar efectividad del bloqueo de una IP
    Simula la verificación de que el tráfico malicioso ha sido reducido
    
    GET /verify/192.168.1.100
    
    Response (éxito):
    {
        "ip": "192.168.1.100",
        "is_blocked": true,
        "effectiveness": 0.92,
        "traffic_reduced": true,
        "status": "effective",
        "verified_at": "2025-01-01T12:01:00Z",
        "recommendation": "maintain_block"
    }
    
    Response (baja efectividad - requiere rollback):
    {
        "ip": "192.168.1.100",
        "is_blocked": true,
        "effectiveness": 0.35,
        "traffic_reduced": false,
        "status": "ineffective",
        "verified_at": "2025-01-01T12:01:00Z",
        "recommendation": "rollback"
    }
    """
    if ip not in blocked_ips:
        return jsonify({
            "ip": ip,
            "is_blocked": False,
            "effectiveness": 0,
            "traffic_reduced": False,
            "status": "not_found",
            "error": "IP not in blocklist",
            "recommendation": "no_action"
        }), 404
    
    # Simular efectividad del bloqueo
    # En un sistema real, esto mediría la reducción de tráfico malicioso
    # Para la simulación:
    # - 85% de las veces: efectividad alta (0.75-1.0)
    # - 10% de las veces: efectividad media (0.5-0.75)
    # - 5% de las veces: efectividad baja (0.2-0.5) - trigger rollback
    
    rand = random.random()
    if rand < 0.85:
        effectiveness = random.uniform(0.75, 1.0)
    elif rand < 0.95:
        effectiveness = random.uniform(0.5, 0.75)
    else:
        effectiveness = random.uniform(0.2, 0.5)
    
    effectiveness = round(effectiveness, 2)
    traffic_reduced = effectiveness >= 0.5
    
    # Determinar estado y recomendacin
    if effectiveness >= 0.75:
        status = "highly_effective"
        recommendation = "maintain_block"
    elif effectiveness >= 0.5:
        status = "effective"
        recommendation = "maintain_block"
    else:
        status = "ineffective"
        recommendation = "rollback"
    
    # Actualizar registro del bloqueo
    blocked_ips[ip]["verified"] = True
    blocked_ips[ip]["effectiveness"] = effectiveness
    blocked_ips[ip]["verified_at"] = datetime.now().isoformat() + "Z"
    blocked_ips[ip]["status"] = status
    
    # Registrar acción
    log_action("VERIFY", ip, {
        "effectiveness": effectiveness,
        "status": status,
        "recommendation": recommendation
    })
    
    logger.info(f"VERIFIED: {ip} | Effectiveness: {effectiveness:.0%} | Status: {status}")
    
    return jsonify({
        "ip": ip,
        "is_blocked": True,
        "effectiveness": effectiveness,
        "traffic_reduced": traffic_reduced,
        "status": status,
        "verified_at": blocked_ips[ip]["verified_at"],
        "recommendation": recommendation,
        "rule_id": blocked_ips[ip].get("rule_id")
    }), 200


@app.route('/check/<ip>', methods=['GET'])
def check_ip(ip):
    """
    Verificar si una IP está bloqueada
    GET /check/192.168.1.100
    """
    is_blocked = ip in blocked_ips
    
    response = {
        "ip": ip,
        "is_blocked": is_blocked
    }
    
    if is_blocked:
        response["block_info"] = blocked_ips[ip]
    
    return jsonify(response), 200


@app.route('/blocked', methods=['GET'])
def list_blocked():
    """
    Listar todas las IPs bloqueadas
    GET /blocked
    """
    return jsonify({
        "total": len(blocked_ips),
        "blocked_ips": list(blocked_ips.keys()),
        "details": blocked_ips
    }), 200


@app.route('/unblock', methods=['POST'])
def unblock_ip():
    """
    Desbloquear una IP (rollback)
    
    Body esperado:
    {
        "ip": "192.168.1.100",
        "reason": "Low effectiveness - rollback",
        "rollback": true
    }
    
    Response:
    {
        "status": "success",
        "action": "unblocked",
        "ip": "192.168.1.100",
        "was_blocked_for": "120 seconds",
        "rollback": true,
        "reason": "Low effectiveness - rollback"
    }
    """
    data = request.get_json()
    
    if not data or 'ip' not in data:
        return jsonify({
            "status": "error",
            "error": "Missing required field: ip"
        }), 400
    
    ip = data['ip']
    reason = data.get('reason', 'Manual unblock')
    is_rollback = data.get('rollback', False)
    
    if ip not in blocked_ips:
        return jsonify({
            "status": "not_found",
            "message": f"IP {ip} was not blocked"
        }), 404
    
    # Calcular duración del bloqueo
    block_info = blocked_ips[ip]
    blocked_at = datetime.fromisoformat(block_info["timestamp"].replace("Z", ""))
    now = datetime.now()
    duration_seconds = int((now - blocked_at).total_seconds())
    
    # Registrar acción antes de eliminar
    log_action("UNBLOCK" if not is_rollback else "ROLLBACK", ip, {
        "reason": reason,
        "was_blocked_for_seconds": duration_seconds,
        "original_alert_id": block_info.get("alert_id"),
        "original_rule_id": block_info.get("rule_id"),
        "effectiveness_before_rollback": block_info.get("effectiveness")
    })
    
    # Eliminar de la lista
    del blocked_ips[ip]
    
    action_type = "ROLLBACK" if is_rollback else "UNBLOCK"
    emoji = "ï¸" if is_rollback else ""
    logger.info(f"{action_type}: {ip} | Duration: {duration_seconds}s | Reason: {reason}")
    
    return jsonify({
        "status": "success",
        "action": "unblocked",
        "ip": ip,
        "was_blocked_for_seconds": duration_seconds,
        "was_blocked_for": f"{duration_seconds} seconds",
        "rollback": is_rollback,
        "reason": reason
    }), 200


@app.route('/reset', methods=['POST'])
def reset():
    """
    Resetear todas las IPs bloqueadas (para testing)
    POST /reset
    """
    count = len(blocked_ips)
    blocked_ips.clear()
    
    log_action("RESET", "ALL", {"cleared_count": count})
    logger.info(f"RESET: Cleared {count} blocked IPs")
    
    return jsonify({
        "status": "success",
        "action": "reset",
        "cleared_count": count
    }), 200


@app.route('/logs', methods=['GET'])
def get_logs():
    """
    Obtener historial de acciones para auditoría
    GET /logs
    GET /logs?limit=50
    """
    limit = request.args.get('limit', default=100, type=int)
    return jsonify({
        "total": len(action_log),
        "showing": min(limit, len(action_log)),
        "logs": action_log[-limit:]
    }), 200


@app.route('/stats', methods=['GET'])
def get_stats():
    """
    Obtener estadísticas del firewall
    GET /stats
    """
    # Contar acciones por tipo
    action_counts = {}
    for entry in action_log:
        action = entry["action"]
        action_counts[action] = action_counts.get(action, 0) + 1
    
    # Calcular efectividad promedio de bloqueos verificados
    verified_blocks = [b for b in blocked_ips.values() if b.get("verified")]
    avg_effectiveness = 0
    if verified_blocks:
        avg_effectiveness = sum(b.get("effectiveness", 0) for b in verified_blocks) / len(verified_blocks)
    
    return jsonify({
        "blocked_ips_count": len(blocked_ips),
        "total_actions": len(action_log),
        "actions_by_type": action_counts,
        "verified_blocks": len(verified_blocks),
        "average_effectiveness": round(avg_effectiveness, 2),
        "rollbacks": action_counts.get("ROLLBACK", 0)
    }), 200


if __name__ == '__main__':
    print("\n" + "="*65)
    print("   MOCK FIREWALL SERVICE v2.0 (with Rollback Support)")
    print("="*65)
    print(f"  Running on: http://localhost:5000")
    print("-"*65)
    print("  Available Endpoints:")
    print("   GET  /health        - Health check")
    print("   POST /block         - Block an IP")
    print("   GET  /verify/<ip>   - Verify block effectiveness")
    print("   GET  /check/<ip>    - Check if IP is blocked")
    print("   GET  /blocked       - List all blocked IPs")
    print("   POST /unblock       - Unblock IP (rollback)")
    print("   POST /reset         - Reset all blocks")
    print("   GET  /logs          - View action history")
    print("   GET  /stats         - View statistics")
    print("="*65 + "\n")
    
    app.run(
        host='0.0.0.0',
        port=5000,
        debug=False
    )