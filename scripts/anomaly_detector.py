#!/usr/bin/env python3
# =====================================================
# ANOMALY DETECTOR SERVICE v1.0
# Isolation Forest para detección de IPs anómalas
# Puerto: 5002
# =====================================================

from flask import Flask, request, jsonify
from sklearn.ensemble import IsolationForest
import numpy as np
from datetime import datetime
from collections import defaultdict
import logging

# =====================================================
# CONFIGURACION
# =====================================================

app = Flask(__name__)
logging.basicConfig(
    level=logging.INFO,
    format='%(asctime)s [%(levelname)s] %(message)s',
    datefmt='%Y-%m-%d %H:%M:%S'
)

# Parámetros del modelo
CONTAMINATION = 0.1        # Esperamos ~10% de anomalías
ANOMALY_THRESHOLD = 0.6    # Score > 0.6 = anomalía

# =====================================================
# ALMACENAMIENTO DE HISTORIAL DE IPs
# =====================================================

# Historial de actividad por IP
ip_history = defaultdict(lambda: {
    "first_seen": None,
    "last_seen": None,
    "alert_count": 0,
    "alert_types": defaultdict(int),
    "target_ips": set(),
    "target_ports": set(),
    "severities": [],
    "vt_scores": [],
    "timestamps": []
})

# Datos de entrenamiento acumulados
training_data = []

# =====================================================
# FUNCIONES DE FEATURES
# =====================================================

def extract_features(ip, alert_data, history):
    """
    Convierte una alerta + historial en un vector numérico de features.
    
    Features:
    0. request_frequency: Alertas por hora desde esta IP
    1. unique_targets: Número de IPs destino diferentes
    2. unique_ports: Número de puertos diferentes
    3. severity_avg: Severidad promedio (critical=4, high=3, medium=2, low=1)
    4. vt_malicious_ratio: Ratio de detecciones maliciosas en VT
    5. attack_diversity: Número de tipos de ataque diferentes
    6. time_concentration: Qué tan concentradas están las alertas en el tiempo
    """
    
    # Feature 0: Request frequency (alertas/hora)
    if history["first_seen"] and history["last_seen"] and history["first_seen"] != history["last_seen"]:
        time_span_hours = max((history["last_seen"] - history["first_seen"]).total_seconds() / 3600, 0.1)
        request_frequency = history["alert_count"] / time_span_hours
    else:
        request_frequency = 1
    
    # Feature 1: Unique targets
    unique_targets = len(history["target_ips"])
    
    # Feature 2: Unique ports
    unique_ports = len(history["target_ports"])
    
    # Feature 3: Severity average
    severity_map = {"critical": 4, "high": 3, "medium": 2, "low": 1}
    if history["severities"]:
        severity_avg = np.mean([severity_map.get(s.lower() if isinstance(s, str) else s, 2) for s in history["severities"]])
    else:
        severity_avg = severity_map.get(str(alert_data.get("severity", "medium")).lower(), 2)
    
    # Feature 4: VT malicious ratio
    vt_rep = alert_data.get("vt_reputation", {})
    if isinstance(vt_rep, dict):
        malicious = vt_rep.get("malicious_detections", 0) or 0
        total = vt_rep.get("total_engines", 70) or 70
    else:
        malicious = 0
        total = 70
    vt_malicious_ratio = malicious / max(total, 1)
    
    # Feature 5: Attack diversity
    attack_diversity = len(history["alert_types"])
    if attack_diversity == 0:
        attack_diversity = 1
    
    # Feature 6: Time concentration (regularidad de intervalos)
    if len(history["timestamps"]) > 2:
        intervals = []
        sorted_ts = sorted(history["timestamps"])
        for i in range(1, len(sorted_ts)):
            interval = (sorted_ts[i] - sorted_ts[i-1]).total_seconds()
            intervals.append(interval)
        if intervals and np.std(intervals) > 0:
            time_concentration = 1 / (np.std(intervals) + 1)
        else:
            time_concentration = 1.0  # Intervalos muy regulares = sospechoso
    else:
        time_concentration = 0.5
    
    return np.array([
        min(request_frequency, 1000),  # Cap para evitar outliers extremos
        min(unique_targets, 100),
        min(unique_ports, 500),
        severity_avg,
        vt_malicious_ratio,
        min(attack_diversity, 20),
        time_concentration
    ])

# =====================================================
# MODELO ISOLATION FOREST
# =====================================================

def generate_baseline_data(n_samples=500):
    """
    Genera datos sintéticos de tráfico "NORMAL" para entrenar el modelo inicial.
    
    Estos valores representan comportamiento típico legítimo:
    - Pocas alertas por hora
    - Pocos destinos
    - Pocos puertos
    - Severidad variada
    - Bajo score en VT
    """
    np.random.seed(42)
    
    # Distribución de tráfico "normal"
    normal_data = np.column_stack([
        np.abs(np.random.exponential(3, n_samples)),       # request_frequency: ~3/hora
        np.random.poisson(2, n_samples) + 1,               # unique_targets: ~2
        np.random.poisson(3, n_samples) + 1,               # unique_ports: ~3
        np.clip(np.random.normal(2, 0.5, n_samples), 1, 4),# severity_avg: ~medium
        np.random.beta(2, 10, n_samples),                  # vt_malicious_ratio: bajo (~0.17)
        np.random.poisson(1, n_samples) + 1,               # attack_diversity: ~1
        np.random.uniform(0.3, 0.7, n_samples)             # time_concentration: variado
    ])
    
    return normal_data


def create_model():
    """Crea y entrena el modelo Isolation Forest con datos baseline."""
    logging.info("Entrenando modelo Isolation Forest...")
    
    baseline_data = generate_baseline_data()
    
    model = IsolationForest(
        contamination=CONTAMINATION,  # 10% esperado de anomalías
        n_estimators=100,             # 100 árboles en el bosque
        max_samples='auto',           # Muestras por árbol
        random_state=42,              # Reproducibilidad
        n_jobs=-1                     # Usar todos los CPUs
    )
    
    model.fit(baseline_data)
    logging.info(f"Modelo entrenado con {len(baseline_data)} muestras baseline")
    
    return model


# Inicializar modelo al arrancar
model = create_model()

# =====================================================
# FUNCION DE PREDICCION
# =====================================================

def predict_anomaly(features):
    """
    Predice si un vector de features es anómalo.
    
    Returns:
        anomaly_score: 0.0 (muy normal) a 1.0 (muy anómalo)
        is_anomaly: True si supera el umbral
    """
    features_2d = features.reshape(1, -1)
    
    # decision_function devuelve score: negativo = anómalo, positivo = normal
    raw_score = model.decision_function(features_2d)[0]
    
    # Convertir a escala 0-1 donde 1 = más anómalo
    # El rango típico de raw_score es aproximadamente [-0.5, 0.5]
    anomaly_score = 0.5 - raw_score  # Invertir
    anomaly_score = np.clip(anomaly_score, 0, 1)  # Mantener en [0, 1]
    
    is_anomaly = anomaly_score > ANOMALY_THRESHOLD
    
    return float(anomaly_score), bool(is_anomaly)


def identify_anomaly_factors(features, history):
    """
    Identifica QUÉ hace que esta IP sea anómala.
    Compara cada feature con los valores "normales" esperados.
    """
    factors = []
    
    # Umbrales de lo que consideramos "normal" vs "sospechoso"
    thresholds = {
        "request_frequency": (10, features[0]),     # Más de 10/hora es sospechoso
        "unique_targets": (5, features[1]),         # Más de 5 targets es sospechoso
        "unique_ports": (10, features[2]),          # Más de 10 puertos es sospechoso
        "severity_avg": (3.5, features[3]),         # Promedio > high es sospechoso
        "vt_malicious_ratio": (0.15, features[4]),  # >15% detecciones es sospechoso
        "attack_diversity": (3, features[5]),       # >3 tipos de ataque es sospechoso
    }
    
    if features[0] > thresholds["request_frequency"][0]:
        factors.append(f"High request frequency ({features[0]:.1f}/hour vs normal <10/hour)")
    
    if features[1] > thresholds["unique_targets"][0]:
        factors.append(f"Multiple targets ({int(features[1])} unique IPs vs normal <5)")
    
    if features[2] > thresholds["unique_ports"][0]:
        factors.append(f"Port scanning behavior ({int(features[2])} ports vs normal <10)")
    
    if features[3] > thresholds["severity_avg"][0]:
        factors.append(f"High severity pattern (avg {features[3]:.1f}/4 - mostly critical/high)")
    
    if features[4] > thresholds["vt_malicious_ratio"][0]:
        factors.append(f"Known malicious IP ({features[4]*100:.1f}% VT detections)")
    
    if features[5] > thresholds["attack_diversity"][0]:
        factors.append(f"Diverse attack patterns ({int(features[5])} different attack types)")
    
    # Si hay intervalos muy regulares (posible bot)
    if features[6] > 0.8:
        factors.append("Highly regular timing pattern (possible automated attack)")
    
    if len(factors) == 0:
        factors.append("Subtle anomaly detected in overall behavior pattern")
    
    return factors

# =====================================================
# ENDPOINTS DE LA API
# =====================================================

@app.route('/health', methods=['GET'])
def health():
    """Health check del servicio."""
    return jsonify({
        "status": "healthy",
        "service": "anomaly_detector",
        "version": "1.0",
        "model_ready": model is not None,
        "ips_tracked": len(ip_history),
        "contamination": CONTAMINATION,
        "threshold": ANOMALY_THRESHOLD
    })


@app.route('/analyze', methods=['POST'])
def analyze():
    """
    Analiza una alerta y devuelve el score de anomalía.
    
    Input esperado:
    {
        "src_ip": "185.220.101.99",
        "dst_ip": "10.0.1.50",
        "dst_port": 22,
        "alert_type": "brute_force",
        "severity": "critical",
        "vt_reputation": {
            "malicious_detections": 10,
            "total_engines": 70,
            ...
        }
    }
    """
    data = request.get_json()
    
    if not data or "src_ip" not in data:
        return jsonify({"error": "src_ip is required"}), 400
    
    src_ip = data["src_ip"]
    now = datetime.now()
    
    # Actualizar historial de esta IP
    history = ip_history[src_ip]
    
    if history["first_seen"] is None:
        history["first_seen"] = now
    history["last_seen"] = now
    history["alert_count"] += 1
    history["timestamps"].append(now)
    
    # Registrar tipo de alerta
    alert_type = data.get("alert_type", "unknown")
    history["alert_types"][alert_type] += 1
    
    # Registrar target IP
    if "dst_ip" in data and data["dst_ip"]:
        history["target_ips"].add(data["dst_ip"])
    
    # Registrar puerto
    if "dst_port" in data and data["dst_port"]:
        history["target_ports"].add(int(data["dst_port"]))
    
    # Registrar severidad
    if "severity" in data:
        history["severities"].append(data["severity"])
    
    # Registrar VT score
    vt_rep = data.get("vt_reputation", {})
    if isinstance(vt_rep, dict) and vt_rep.get("malicious_detections") is not None:
        history["vt_scores"].append(vt_rep.get("malicious_detections", 0))
    
    # Extraer features
    features = extract_features(src_ip, data, history)
    
    # Predecir anomalía
    anomaly_score, is_anomaly = predict_anomaly(features)
    
    # Identificar factores de anomalía
    anomaly_factors = identify_anomaly_factors(features, history)
    
    # Guardar para posible re-entrenamiento
    training_data.append(features)
    
    # Log
    status_emoji = "[!]" if is_anomaly else "[OK]"
    logging.info(f"{status_emoji} IP: {src_ip} | Score: {anomaly_score:.2f} | Anomaly: {is_anomaly} | Alerts: {history['alert_count']}")
    
    return jsonify({
        "ip": src_ip,
        "anomaly_score": round(anomaly_score, 3),
        "is_anomaly": is_anomaly,
        "anomaly_factors": anomaly_factors,
        "features": {
            "request_frequency": round(float(features[0]), 2),
            "unique_targets": int(features[1]),
            "unique_ports": int(features[2]),
            "severity_avg": round(float(features[3]), 2),
            "vt_malicious_ratio": round(float(features[4]), 3),
            "attack_diversity": int(features[5]),
            "time_concentration": round(float(features[6]), 3)
        },
        "history_summary": {
            "total_alerts": history["alert_count"],
            "first_seen": history["first_seen"].isoformat() if history["first_seen"] else None,
            "last_seen": history["last_seen"].isoformat() if history["last_seen"] else None,
            "unique_targets": len(history["target_ips"]),
            "unique_ports": len(history["target_ports"]),
            "attack_types": dict(history["alert_types"])
        }
    })


@app.route('/ip/<ip>', methods=['GET'])
def get_ip_info(ip):
    """Obtiene información histórica de una IP específica."""
    if ip not in ip_history:
        return jsonify({"error": f"IP {ip} not found in history"}), 404
    
    history = ip_history[ip]
    
    return jsonify({
        "ip": ip,
        "total_alerts": history["alert_count"],
        "first_seen": history["first_seen"].isoformat() if history["first_seen"] else None,
        "last_seen": history["last_seen"].isoformat() if history["last_seen"] else None,
        "unique_targets": len(history["target_ips"]),
        "unique_ports": len(history["target_ports"]),
        "attack_types": dict(history["alert_types"]),
        "severity_distribution": {
            s: history["severities"].count(s) 
            for s in set(history["severities"])
        } if history["severities"] else {}
    })


@app.route('/stats', methods=['GET'])
def stats():
    """Estadísticas del detector."""
    total_ips = len(ip_history)
    total_alerts = sum(h["alert_count"] for h in ip_history.values())
    
    # Calcular IPs más activas
    top_ips = sorted(
        [(ip, h["alert_count"]) for ip, h in ip_history.items()],
        key=lambda x: x[1],
        reverse=True
    )[:10]
    
    return jsonify({
        "total_ips_tracked": total_ips,
        "total_alerts_processed": total_alerts,
        "training_samples_collected": len(training_data),
        "model_contamination": CONTAMINATION,
        "anomaly_threshold": ANOMALY_THRESHOLD,
        "top_10_ips": [{"ip": ip, "alerts": count} for ip, count in top_ips]
    })


@app.route('/reset', methods=['POST'])
def reset():
    """Resetea el historial de IPs y datos de entrenamiento."""
    global ip_history, training_data
    
    ip_history = defaultdict(lambda: {
        "first_seen": None,
        "last_seen": None,
        "alert_count": 0,
        "alert_types": defaultdict(int),
        "target_ips": set(),
        "target_ports": set(),
        "severities": [],
        "vt_scores": [],
        "timestamps": []
    })
    training_data = []
    
    logging.info("IP history and training data reset")
    return jsonify({"status": "reset", "message": "IP history and training data cleared"})


@app.route('/retrain', methods=['POST'])
def retrain():
    """Re-entrena el modelo con los datos acumulados."""
    global model
    
    if len(training_data) < 50:
        return jsonify({
            "error": "Not enough data for retraining",
            "samples_collected": len(training_data),
            "minimum_required": 50
        }), 400
    
    logging.info(f"Re-entrenando modelo con {len(training_data)} muestras...")
    
    # Combinar baseline con datos reales
    baseline = generate_baseline_data(n_samples=200)
    combined_data = np.vstack([baseline, np.array(training_data)])
    
    model = IsolationForest(
        contamination=CONTAMINATION,
        n_estimators=100,
        max_samples='auto',
        random_state=42,
        n_jobs=-1
    )
    model.fit(combined_data)
    
    logging.info(f"Modelo re-entrenado con {len(combined_data)} muestras totales")
    
    return jsonify({
        "status": "retrained",
        "baseline_samples": 200,
        "real_samples": len(training_data),
        "total_samples": len(combined_data)
    })

# =====================================================
# INICIAR SERVICIO
# =====================================================

if __name__ == '__main__':
    print("=" * 60)
    print(" ANOMALY DETECTOR SERVICE v1.0 (Isolation Forest)")
    print("=" * 60)
    print(f" Running on: http://localhost:5002")
    print("-" * 60)
    print(" Available Endpoints:")
    print("   GET  /health        - Health check")
    print("   POST /analyze       - Analyze alert for anomalies")
    print("   GET  /ip/<ip>       - Get IP history")
    print("   GET  /stats         - View statistics")
    print("   POST /reset         - Reset IP history")
    print("   POST /retrain       - Retrain model with collected data")
    print("-" * 60)
    print(f" Contamination: {CONTAMINATION} | Threshold: {ANOMALY_THRESHOLD}")
    print("=" * 60)
    
    app.run(host='0.0.0.0', port=5002, debug=False)