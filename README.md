# Proyecto - M7T1 Mini-SOC

**Master en IA Aplicada a Ciberseguridad (MIACS)**  
**Módulo 7 - Tarea 1: Mini-SOC con capacidades SOAR**  
**Fecha: Diciembre 2025**

---

## Autor

**Carlos Val Souto**

---

## Descripción

Sistema Mini-SOC que implementa un pipeline SOAR (Security Orchestration, Automation and Response) completo. Integra orquestación con n8n, análisis de seguridad con Claude AI, detección de anomalías con Machine Learning (Isolation Forest), y respuesta automatizada mediante bloqueo de IPs y creación de tickets en Jira.

---

## Arquitectura

```
                    ┌─────────────────────────────────────┐
                    │        FUENTES EXTERNAS             │
                    │  ┌─────────────┐  ┌─────────────┐   │
                    │  │ Generadores │  │   SIEMs /   │   │
                    │  │  (scripts)  │  │  Sensores   │   │
                    │  └──────┬──────┘  └──────┬──────┘   │
                    └─────────┼────────────────┼──────────┘
                              │                │
                              ▼                ▼
┌─────────────────────────────────────────────────────────────────────────┐
│                              n8n (puerto 5678)                          │
│  ┌─────────────────────────────────────────────────────────────────┐   │
│  │                         INGESTA (Triggers)                       │   │
│  │            ┌─────────────┐         ┌─────────────┐              │   │
│  │            │   Webhook   │         │    IMAP     │              │   │
│  │            │ (Basic Auth)│         │  (Gmail)    │              │   │
│  │            └──────┬──────┘         └──────┬──────┘              │   │
│  │                   └───────────┬───────────┘                      │   │
│  └───────────────────────────────┼──────────────────────────────────┘   │
│                                  ▼                                      │
│   ┌─────────────────────────────────────────────────────────────────┐  │
│   │  Normalizar → Enriquecer → Correlacionar → Analizar → Ejecutar  │  │
│   └─────────────────────────────────────────────────────────────────┘  │
│          │              │              │              │                 │
│          ▼              ▼              ▼              ▼                 │
│   ┌───────────┐  ┌───────────┐  ┌───────────┐  ┌───────────┐          │
│   │ VirusTotal│  │  Anomaly  │  │  Claude   │  │   Jira    │          │
│   │   (API)   │  │  Detector │  │  Haiku 3  │  │  Cloud    │          │
│   │           │  │  (5002)   │  │   (API)   │  │   (API)   │          │
│   └───────────┘  └───────────┘  └───────────┘  └───────────┘          │
│                                                      │                  │
│          ┌───────────────────────────────────────────┘                  │
│          ▼                                                              │
│   ┌───────────┐  ┌───────────┐                                         │
│   │  Firewall │  │   Panel   │                                         │
│   │  (5000)   │  │  (5001)   │                                         │
│   └───────────┘  └───────────┘                                         │
└─────────────────────────────────────────────────────────────────────────┘
```

---

## Estructura del Proyecto

```
~/modulo7/m7t1-minisoc/
├── .env                        # Variables de entorno (NO subir a git)
├── env.example                 # Plantilla de variables de entorno
├── compose.yml                 # Docker Compose para n8n
├── requirements.txt            # Dependencias Python
├── README.md                   # Este archivo
├── scripts/
│   ├── mock_firewall.py        # Servicio firewall (puerto 5000)
│   ├── panel_service.py        # Servicio métricas (puerto 5001)
│   ├── anomaly_detector.py     # Servicio ML (puerto 5002)
│   ├── alert_generator.py      # Generador alertas webhook
│   ├── email_alert_generator.py# Generador alertas email
│   ├── inject_dataset.py       # Inyector de datasets
│   └── regression_test.py      # Tests automatizados (v2.1)
├── data/
│   ├── datasets/               # Alertas de prueba JSON
│   ├── db/                     # Base de datos SQLite (correlation.db)
│   ├── logs/                   # Auditoría (JSON Lines)
│   └── metrics/                # CSV y dashboard HTML
├── workflows/                  # Workflow n8n exportado
├── docs/                       # Documentación adicional
└── screenshots/                # Capturas para el informe
```

---

## Servicios Flask

| Servicio | Puerto | Descripción |
|----------|--------|-------------|
| n8n | 5678 | Orquestador de workflows |
| Mock Firewall | 5000 | Bloqueo/desbloqueo de IPs |
| Panel Service | 5001 | Métricas y dashboard |
| Anomaly Detector | 5002 | Scoring ML (Isolation Forest) |

### mock_firewall.py (puerto 5000)

Simula un firewall empresarial para pruebas sin afectar infraestructura real.

| Método | Endpoint | Descripción |
|--------|----------|-------------|
| GET | `/health` | Health check del servicio |
| POST | `/block` | Añade IP a lista de bloqueo (body: `{"ip": "x.x.x.x"}`) |
| POST | `/unblock` | Elimina IP de lista (rollback) |
| GET | `/verify/<ip>` | Devuelve efectividad simulada (0.0-1.0) |
| GET | `/check/<ip>` | Verifica si IP está bloqueada |
| GET | `/blocked` | Lista todas las IPs bloqueadas |
| POST | `/reset` | Elimina todas las reglas |
| GET | `/logs` | Historial de acciones |
| GET | `/stats` | Estadísticas de bloqueos |

### panel_service.py (puerto 5001)

Gestiona almacenamiento de métricas y generación del dashboard HTML.

| Método | Endpoint | Descripción |
|--------|----------|-------------|
| GET | `/health` | Health check del servicio |
| POST | `/save-and-generate` | Guarda métrica en CSV y regenera dashboard |

**Archivos generados:**
- `soc_metrics.csv` - Métricas por alerta
- `panel_metricas.html` - Dashboard interactivo con gráficos Plotly.js

### anomaly_detector.py (puerto 5002)

Implementa detección de anomalías con Isolation Forest.

| Método | Endpoint | Descripción |
|--------|----------|-------------|
| GET | `/health` | Health check del servicio |
| POST | `/analyze` | Analiza alerta, retorna anomaly_score (0.0-1.0) |
| GET | `/ip/<ip>` | Historial de una IP específica |
| GET | `/stats` | Estadísticas del modelo |
| POST | `/reset` | Resetea historial de IPs |
| POST | `/retrain` | Re-entrena el modelo |

---

## Detección de Anomalías (Isolation Forest)

El servicio `anomaly_detector.py` utiliza el algoritmo Isolation Forest para detectar comportamientos anómalos basándose en 7 características:

| # | Feature | Descripción |
|---|---------|-------------|
| 1 | `request_frequency` | Alertas por hora desde esta IP |
| 2 | `unique_targets` | Número de IPs destino diferentes |
| 3 | `unique_ports` | Número de puertos diferentes |
| 4 | `severity_avg` | Severidad promedio (critical=4, high=3, medium=2, low=1) |
| 5 | `vt_malicious_ratio` | Ratio de detecciones maliciosas en VirusTotal |
| 6 | `attack_diversity` | Número de tipos de ataque diferentes |
| 7 | `time_concentration` | Concentración temporal de las alertas |

**Interpretación del anomaly_score:**

- `< 0.4`: Comportamiento normal (LOW)
- `0.4 - 0.6`: Ligeramente anómalo (MEDIUM)
- `0.6 - 0.8`: Moderadamente anómalo (HIGH)
- `> 0.8`: Altamente anómalo (CRITICAL)

---

## Generadores de Alertas Sintéticas

### alert_generator.py

Genera alertas y las envía al webhook HTTP para probar el sistema.

```bash
python scripts/alert_generator.py           # 1 alerta cada 5s, infinito
python scripts/alert_generator.py 3 5       # Cada 3s, durante 5 min
python scripts/alert_generator.py 5 10 --burst  # Con ráfagas
```

**Características:**
- Tipos de alerta: brute_force, sql_injection, malware, ransomware, data_exfiltration, ddos, port_scan, phishing
- Severidades: critical, high, medium, low (distribución realista)
- Pool de IPs atacantes conocidas + IPs aleatorias

### email_alert_generator.py

Genera alertas y las envía por email al buzón IMAP monitorizado.

```bash
python scripts/email_alert_generator.py             # 1 email cada 10s
python scripts/email_alert_generator.py 10 --count 5  # 5 emails
```

---

## Fórmula de Riesgo (threat_level)

El `threat_level` (0-100) se calcula combinando severidad y tipo de alerta:

```
threat_level = baseScore(severity) × multiplier(alert_type)
```

**Base Score por Severidad:**

| Severidad | Base Score |
|-----------|------------|
| critical | 90 |
| high | 70 |
| medium | 50 |
| low | 30 |

**Multiplicadores por Tipo:**

| Tipo | Multiplicador |
|------|---------------|
| ransomware | 1.15 |
| malware | 1.10 |
| data_exfiltration | 1.10 |
| privilege_escalation | 1.05 |
| ddos | 1.00 |
| sql_injection | 1.00 |
| brute_force | 0.95 |
| false_positive | 0.50 |

**Ejemplo:** ransomware + critical = 90 × 1.15 = 100 (limitado al máximo)

---

## MITRE ATT&CK Integration

El sistema clasifica alertas usando el framework MITRE ATT&CK y asigna automáticamente equipos según la táctica detectada:

| Táctica | Equipo Asignado |
|---------|-----------------|
| Initial Access | Network Security |
| Lateral Movement | Network Security |
| Execution | Endpoint Security |
| Persistence | Endpoint Security |
| Privilege Escalation | Identity & Access |
| Credential Access | Identity & Access |
| Defense Evasion | Threat Intelligence |
| Command and Control | Threat Intelligence |
| Reconnaissance | Threat Intelligence |
| Resource Development | Threat Intelligence |
| Collection | Data Protection |
| Exfiltration | Data Protection |
| Impact | Incident Response |
| Discovery | SOC Tier 1 |
| (otros) | SOC Tier 1 |

---

## Políticas de Mitigación

### Decisiones del Agente IA

| Decisión | Acción | Rol Humano |
|----------|--------|------------|
| `block_ip = true` | Bloqueo automático + Ticket Jira | Revisión post-ejecución |
| `block_ip = false` | Solo Ticket (MONITOR) | Analista decide si bloquear |
| `create_ticket = false` | Descarta (DISMISS) | Sin intervención |

### Criterios para Bloqueo Automático

El agente establece `block_ip = true` cuando:
- `reputation_status = 'malicious'` en VirusTotal
- `malicious_detections > 5` en VirusTotal
- Ataque activo identificado (brute_force, ddos, ransomware)
- `occurrence_count > 3` (atacante persistente)

### Verificación y Rollback

Después de bloquear una IP:
1. **Bloqueo** → POST /block al firewall mock
2. **Wait 30s** → Tiempo para que surta efecto
3. **Verify** → GET /verify/<ip> consulta efectividad (0.0-1.0)
4. **Rollback** → Si `effectiveness < 0.5`, desbloquea automáticamente

---

## Métricas y Trazabilidad

### CSV de Trazabilidad (soc_metrics.csv)

Cada alerta procesada genera una fila con 16 campos para auditoría:

| Campo | Descripción |
|-------|-------------|
| timestamp_processed | Fecha/hora de procesamiento |
| alert_id | Identificador único |
| alert_type | Tipo de amenaza |
| severity | Severidad original |
| priority | Prioridad asignada por IA |
| src_ip | IP origen del atacante |
| threat_level | Puntuación de riesgo (0-100) |
| is_duplicate | Si es alerta correlacionada |
| occurrence_count | Ocurrencias en ventana de correlación |
| vt_status | Estado de reputación VirusTotal |
| vt_malicious | Detecciones maliciosas en VT |
| mitre_technique | Técnica MITRE ATT&CK |
| create_ticket | Si se creó ticket Jira |
| block_ip | Si se bloqueó la IP |
| MTTA_seconds | Tiempo hasta reconocimiento |
| MTTR_seconds | Tiempo hasta resolución |

### Dashboard Interactivo

**Ubicación:** `data/metrics/panel_metricas.html`

El dashboard se regenera automáticamente con cada alerta y muestra:
- KPIs: Total alertas, MTTA/MTTR promedio, tickets, IPs bloqueadas
- Gráfico pastel: Distribución por severidad
- Gráfico pastel: Distribución por prioridad IA
- Gráfico barras: Top 5 técnicas MITRE ATT&CK
- Gráfico barras: Top 5 IPs atacantes
- Tabla: Últimas 20 alertas procesadas

---

## Base de Datos de Correlación

El archivo `data/db/correlation.db` es una base de datos SQLite que n8n utiliza para persistir el estado de correlación entre ejecuciones mediante `$getWorkflowStaticData('global')`.

**Propósito:** Recordar qué alertas se han visto en los últimos 10 minutos para detectar duplicados y ataques persistentes.

**Datos almacenados por correlation_hash:**
- Primera y última aparición
- Contador de ocurrencias
- IDs de alertas relacionadas
- threat_level máximo observado

---

## Instalación y Uso

### 1. Crear volumen Docker (solo primera vez)

```bash
docker volume create minisoc-n8n_n8n_data
```

### 2. Arrancar n8n (Docker)

```bash
cd ~/modulo7/m7t1-minisoc
docker compose up -d
```

### 3. Configurar variables de entorno

```bash
cp env.example .env
nano .env  # Editar con tus credenciales
```

### 4. Activar entorno virtual e instalar dependencias

```bash
source venv/bin/activate
pip install -r requirements.txt
```

### 5. Arrancar los 3 servicios Python (en terminales separadas)

```bash
python scripts/mock_firewall.py      # Terminal 1
python scripts/panel_service.py      # Terminal 2
python scripts/anomaly_detector.py   # Terminal 3
```

### 6. Verificar que todo está arriba

```bash
python scripts/regression_test.py -c
```

---

## Scripts de Testing

### regression_test.py (v2.1)

```bash
python scripts/regression_test.py           # Todos los tests
python scripts/regression_test.py -c        # Solo conectividad
python scripts/regression_test.py -p        # Solo pipeline
python scripts/regression_test.py -p -v     # Pipeline + verbose
python scripts/regression_test.py -s        # Guardar reporte JSON
```

### inject_dataset.py

```bash
python scripts/inject_dataset.py data/datasets/alerts_complete_30.json      # Con delay 5s
python scripts/inject_dataset.py data/datasets/alerts_complete_30.json 0    # Sin delay
```

---

## Verificación Rápida

```bash
# 1. Verificar servicios
curl http://localhost:5678/healthz    # n8n
curl http://localhost:5000/health     # Firewall
curl http://localhost:5001/health     # Panel
curl http://localhost:5002/health     # Anomaly

# 2. Ejecutar tests completos
python scripts/regression_test.py

# 3. Ver IPs bloqueadas
curl http://localhost:5000/blocked

# 4. Resetear firewall
curl -X POST http://localhost:5000/reset
```

---

## Troubleshooting

### Error: "Connection refused" en puerto 5678

```bash
docker ps | grep n8n
docker compose up -d
docker compose logs -f n8n
```

### Error: "ModuleNotFoundError"

```bash
source venv/bin/activate
pip install -r requirements.txt
```

### VirusTotal devuelve error 429

La API gratuita tiene límite de 4 requests/minuto. Aumentar delay entre alertas.


---

*Documento actualizado: Diciembre 2025*
