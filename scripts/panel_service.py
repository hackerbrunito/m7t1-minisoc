#!/usr/bin/env python3
"""
Panel Service - Servicio Flask que guarda métricas y genera panel HTML
Endpoints:
  POST /save-and-generate - Recibe datos de alerta, guarda en CSV, genera panel
  GET /health - Health check
"""

from flask import Flask, request, jsonify
import pandas as pd
import os
from datetime import datetime
import csv

app = Flask(__name__)

# Rutas
CSV_PATH = os.path.expanduser("~/modulo7/m7t1-minisoc/data/metrics/soc_metrics.csv")
OUTPUT_PATH = os.path.expanduser("~/modulo7/m7t1-minisoc/data/metrics/panel_metricas.html")

# Cabecera del CSV
CSV_HEADER = ['timestamp_processed', 'alert_id', 'alert_type', 'severity', 'priority', 
              'src_ip', 'threat_level', 'is_duplicate', 'occurrence_count', 'vt_status',
              'vt_malicious', 'mitre_technique', 'create_ticket', 'block_ip', 
              'MTTA_seconds', 'MTTR_seconds']

@app.route('/health', methods=['GET'])
def health():
    return jsonify({"status": "healthy", "service": "panel-service"}), 200

@app.route('/save-and-generate', methods=['POST'])
def save_and_generate():
    """Recibe datos de alerta, guarda en CSV y genera panel"""
    
    try:
        data = request.get_json()
        
        if not data:
            return jsonify({"status": "error", "message": "No data received"}), 400
        
        # Calcular MTTA/MTTR
        # MTTA = Mean Time To Acknowledge (tiempo hasta reconocimiento/procesamiento)
        # MTTR = Mean Time To Resolve (tiempo hasta resolución/mitigación completa)
        now = datetime.now()
        timestamp_received = data.get('timestamp_received', now.isoformat())
        try:
            received_dt = datetime.fromisoformat(timestamp_received.replace('Z', '+00:00'))
            mtta_seconds = int((now - received_dt.replace(tzinfo=None)).total_seconds())
        except:
            mtta_seconds = 0
        
        # MTTR incluye tiempo adicional según las acciones tomadas:
        # - Si se bloque IP: +30s (wait) + ~5s (verificación)
        # - Si se cre ticket: +2s (tiempo de creación en Jira)
        # - Si es duplicado: tiempo reducido (acción ya en curso)
        mttr_additional = 0
        if data.get('block_ip'):
            mttr_additional += 35  # Wait 30s + verificación 5s
        if data.get('create_ticket'):
            mttr_additional += 2   # Tiempo de creación de ticket
        if data.get('is_duplicate') and data.get('occurrence_count', 1) > 1:
            mttr_additional = max(0, mttr_additional - 10)  # Reduccin por acción ya en curso
        
        mttr_seconds = mtta_seconds + mttr_additional
        
        # Preparar fila para CSV
        row = {
            'timestamp_processed': now.isoformat(),
            'alert_id': data.get('alert_id', 'unknown'),
            'alert_type': data.get('alert_type', 'unknown'),
            'severity': data.get('severity', 'unknown'),
            'priority': data.get('priority', 'unknown'),
            'src_ip': data.get('src_ip', 'unknown'),
            'threat_level': data.get('threat_level', 0),
            'is_duplicate': data.get('is_duplicate', False),
            'occurrence_count': data.get('occurrence_count', 1),
            'vt_status': data.get('vt_reputation', {}).get('reputation_status', 'unknown') if isinstance(data.get('vt_reputation'), dict) else 'unknown',
            'vt_malicious': data.get('vt_reputation', {}).get('malicious_detections', 0) if isinstance(data.get('vt_reputation'), dict) else 0,
            'mitre_technique': data.get('mitre_technique', 'unknown'),
            'create_ticket': data.get('create_ticket', False),
            'block_ip': data.get('block_ip', False),
            'MTTA_seconds': mtta_seconds,
            'MTTR_seconds': mttr_seconds
        }
        
        # Crear directorio si no existe
        os.makedirs(os.path.dirname(CSV_PATH), exist_ok=True)
        
        # Escribir en CSV
        file_exists = os.path.exists(CSV_PATH)
        with open(CSV_PATH, 'a', newline='') as f:
            writer = csv.DictWriter(f, fieldnames=CSV_HEADER)
            if not file_exists:
                writer.writeheader()
            writer.writerow(row)
        
        print(f"[OK] Metrica guardada: {row['alert_id']} | MTTA: {mtta_seconds}s")
        
        # Generar panel
        panel_result = generate_panel_html()
        
        # Devolver los datos originales + info de métricas
        response_data = data.copy()
        response_data['metrics_saved'] = True
        response_data['mtta_seconds'] = mtta_seconds
        response_data['panel_generated'] = panel_result
        
        return jsonify(response_data), 200
        
    except Exception as e:
        print(f"[ERROR]: {str(e)}")
        return jsonify({"status": "error", "message": str(e)}), 500

def generate_panel_html():
    """Genera el panel HTML a partir del CSV"""
    
    if not os.path.exists(CSV_PATH):
        return False
    
    try:
        df = pd.read_csv(CSV_PATH)
        
        if len(df) == 0:
            return False
        
        # Calcular métricas
        total_alerts = len(df)
        mtta_avg = df['MTTA_seconds'].mean()
        mttr_avg = df['MTTR_seconds'].mean()
        
        # Volumen por severidad
        severity_counts = df['severity'].value_counts().to_dict()
        
        # Volumen por prioridad
        priority_counts = df['priority'].value_counts().to_dict() if 'priority' in df.columns else {}
        
        # Alertas duplicadas vs nuevas
        duplicates = int(df['is_duplicate'].sum()) if 'is_duplicate' in df.columns else 0
        new_alerts = total_alerts - duplicates
        
        # IPs bloqueadas
        blocked = int(df['block_ip'].sum()) if 'block_ip' in df.columns else 0
        
        # Tickets creados
        tickets = int(df['create_ticket'].sum()) if 'create_ticket' in df.columns else 0
        
        # Top técnicas MITRE
        mitre_counts = df['mitre_technique'].value_counts().head(5).to_dict() if 'mitre_technique' in df.columns else {}
        
        # Top IPs atacantes
        top_ips = df['src_ip'].value_counts().head(5).to_dict() if 'src_ip' in df.columns else {}
        
        # Generar HTML
        html = generate_html(df, total_alerts, mtta_avg, mttr_avg, severity_counts,
                           priority_counts, new_alerts, duplicates, blocked, tickets,
                           mitre_counts, top_ips)
        
        with open(OUTPUT_PATH, 'w', encoding='utf-8') as f:
            f.write(html)
        
        print(f"[OK] Panel actualizado: {total_alerts} alertas | MTTA: {mtta_avg:.1f}s")
        return True
        
    except Exception as e:
        print(f"[ERROR] Error generando panel: {str(e)}")
        return False

def generate_html(df, total_alerts, mtta_avg, mttr_avg, severity_counts,
                  priority_counts, new_alerts, duplicates, blocked, tickets,
                  mitre_counts, top_ips):
    """Genera el HTML del panel"""
    
    # Filas de la tabla
    table_rows = ""
    for _, row in df.tail(20).iloc[::-1].iterrows():
        table_rows += f"""
        <tr>
            <td>{str(row.get('timestamp_processed', ''))[:19]}</td>
            <td>{row.get('alert_id', '')}</td>
            <td>{row.get('alert_type', '')}</td>
            <td>{row.get('severity', '')}</td>
            <td>{row.get('src_ip', '')}</td>
            <td>{row.get('mitre_technique', '')}</td>
            <td>{row.get('MTTA_seconds', '')}s</td>
            <td>{'' if row.get('create_ticket', False) else ''}</td>
            <td>{'' if row.get('block_ip', False) else ''}</td>
        </tr>
        """
    
    html = f"""
<!DOCTYPE html>
<html lang="es">
<head>
    <meta charset="UTF-8">
    <meta name="viewport" content="width=device-width, initial-scale=1.0">
    <title>Mini-SOC Dashboard - M7T1</title>
    <script src="https://cdn.plot.ly/plotly-latest.min.js"></script>
    <style>
        * {{ margin: 0; padding: 0; box-sizing: border-box; }}
        body {{
            font-family: 'Segoe UI', Tahoma, Geneva, Verdana, sans-serif;
            background: linear-gradient(135deg, #1a1a2e 0%, #16213e 100%);
            color: #eee;
            min-height: 100vh;
            padding: 20px;
        }}
        .header {{
            text-align: center;
            padding: 20px;
            margin-bottom: 30px;
        }}
        .header h1 {{
            font-size: 2.5em;
            color: #00d4ff;
            text-shadow: 0 0 10px rgba(0, 212, 255, 0.5);
        }}
        .header p {{ color: #888; margin-top: 10px; }}
        .metrics-grid {{
            display: grid;
            grid-template-columns: repeat(auto-fit, minmax(200px, 1fr));
            gap: 20px;
            margin-bottom: 30px;
        }}
        .metric-card {{
            background: rgba(255, 255, 255, 0.1);
            border-radius: 15px;
            padding: 25px;
            text-align: center;
            backdrop-filter: blur(10px);
            border: 1px solid rgba(255, 255, 255, 0.1);
            transition: transform 0.3s;
        }}
        .metric-card:hover {{ transform: translateY(-5px); }}
        .metric-value {{
            font-size: 2.5em;
            font-weight: bold;
            color: #00d4ff;
        }}
        .metric-label {{
            font-size: 0.9em;
            color: #888;
            margin-top: 10px;
            text-transform: uppercase;
        }}
        .metric-card.critical .metric-value {{ color: #ff4757; }}
        .metric-card.success .metric-value {{ color: #2ed573; }}
        .metric-card.warning .metric-value {{ color: #ffa502; }}
        .charts-grid {{
            display: grid;
            grid-template-columns: repeat(auto-fit, minmax(400px, 1fr));
            gap: 20px;
            margin-bottom: 30px;
        }}
        .chart-container {{
            background: rgba(255, 255, 255, 0.05);
            border-radius: 15px;
            padding: 20px;
            border: 1px solid rgba(255, 255, 255, 0.1);
        }}
        .chart-title {{
            font-size: 1.2em;
            margin-bottom: 15px;
            color: #00d4ff;
        }}
        table {{
            width: 100%;
            border-collapse: collapse;
            margin-top: 20px;
        }}
        th, td {{
            padding: 12px;
            text-align: left;
            border-bottom: 1px solid rgba(255, 255, 255, 0.1);
        }}
        th {{
            background: rgba(0, 212, 255, 0.2);
            color: #00d4ff;
        }}
        tr:hover {{ background: rgba(255, 255, 255, 0.05); }}
        .footer {{
            text-align: center;
            padding: 20px;
            color: #666;
            margin-top: 30px;
        }}
    </style>
</head>
<body>
    <div class="header">
        <h1>ï¸ Mini-SOC Dashboard</h1>
        <p>M7T1 - Orquestación defensiva con IA y n8n</p>
        <p>Generado: {datetime.now().strftime('%Y-%m-%d %H:%M:%S')}</p>
    </div>

    <div class="metrics-grid">
        <div class="metric-card">
            <div class="metric-value">{total_alerts}</div>
            <div class="metric-label">Total Alertas</div>
        </div>
        <div class="metric-card success">
            <div class="metric-value">{mtta_avg:.1f}s</div>
            <div class="metric-label">MTTA Promedio</div>
        </div>
        <div class="metric-card success">
            <div class="metric-value">{mttr_avg:.1f}s</div>
            <div class="metric-label">MTTR Promedio</div>
        </div>
        <div class="metric-card warning">
            <div class="metric-value">{tickets}</div>
            <div class="metric-label">Tickets Jira</div>
        </div>
        <div class="metric-card critical">
            <div class="metric-value">{blocked}</div>
            <div class="metric-label">IPs Bloqueadas</div>
        </div>
        <div class="metric-card">
            <div class="metric-value">{new_alerts}/{duplicates}</div>
            <div class="metric-label">Nuevas/Duplicadas</div>
        </div>
    </div>

    <div class="charts-grid">
        <div class="chart-container">
            <div class="chart-title">Distribución por Severidad</div>
            <div id="severity-chart"></div>
        </div>
        <div class="chart-container">
            <div class="chart-title">Distribución por Prioridad (IA)</div>
            <div id="priority-chart"></div>
        </div>
        <div class="chart-container">
            <div class="chart-title">Técnicas MITRE ATT&CK</div>
            <div id="mitre-chart"></div>
        </div>
        <div class="chart-container">
            <div class="chart-title">Top IPs Atacantes</div>
            <div id="ips-chart"></div>
        </div>
    </div>

    <div class="chart-container">
        <div class="chart-title"> Últimas Alertas Procesadas</div>
        <table>
            <thead>
                <tr>
                    <th>Timestamp</th>
                    <th>Alert ID</th>
                    <th>Tipo</th>
                    <th>Severidad</th>
                    <th>IP Origen</th>
                    <th>MITRE</th>
                    <th>MTTA</th>
                    <th>Ticket</th>
                    <th>Bloqueado</th>
                </tr>
            </thead>
            <tbody>
                {table_rows}
            </tbody>
        </table>
    </div>

    <div class="footer">
        <p>Mini-SOC M7T1 | MIACS - Máster en IA Aplicada a la Ciberseguridad</p>
    </div>

    <script>
        var severityData = [{{
            values: {list(severity_counts.values())},
            labels: {list(severity_counts.keys())},
            type: 'pie',
            marker: {{ colors: ['#ff4757', '#ffa502', '#2ed573', '#1e90ff'] }}
        }}];
        Plotly.newPlot('severity-chart', severityData, {{
            paper_bgcolor: 'rgba(0,0,0,0)',
            plot_bgcolor: 'rgba(0,0,0,0)',
            font: {{ color: '#eee' }},
            showlegend: true,
            legend: {{ orientation: 'h', y: -0.1 }}
        }});

        var priorityData = [{{
            values: {list(priority_counts.values()) if priority_counts else [1]},
            labels: {list(priority_counts.keys()) if priority_counts else ['N/A']},
            type: 'pie',
            marker: {{ colors: ['#ff4757', '#ffa502', '#2ed573', '#1e90ff'] }}
        }}];
        Plotly.newPlot('priority-chart', priorityData, {{
            paper_bgcolor: 'rgba(0,0,0,0)',
            plot_bgcolor: 'rgba(0,0,0,0)',
            font: {{ color: '#eee' }},
            showlegend: true,
            legend: {{ orientation: 'h', y: -0.1 }}
        }});

        var mitreData = [{{
            x: {list(mitre_counts.keys()) if mitre_counts else ['N/A']},
            y: {list(mitre_counts.values()) if mitre_counts else [0]},
            type: 'bar',
            marker: {{ color: '#00d4ff' }}
        }}];
        Plotly.newPlot('mitre-chart', mitreData, {{
            paper_bgcolor: 'rgba(0,0,0,0)',
            plot_bgcolor: 'rgba(0,0,0,0)',
            font: {{ color: '#eee' }},
            xaxis: {{ tickangle: -45 }},
            yaxis: {{ title: 'Ocurrencias' }}
        }});

        var ipsData = [{{
            x: {list(top_ips.keys()) if top_ips else ['N/A']},
            y: {list(top_ips.values()) if top_ips else [0]},
            type: 'bar',
            marker: {{ color: '#ff4757' }}
        }}];
        Plotly.newPlot('ips-chart', ipsData, {{
            paper_bgcolor: 'rgba(0,0,0,0)',
            plot_bgcolor: 'rgba(0,0,0,0)',
            font: {{ color: '#eee' }},
            xaxis: {{ tickangle: -45 }},
            yaxis: {{ title: 'Alertas' }}
        }});
    </script>
</body>
</html>
"""
    return html

if __name__ == '__main__':
    print("\n" + "="*60)
    print(" PANEL SERVICE STARTED")
    print("="*60)
    print(" Running on: http://localhost:5001")
    print(" Health check: http://localhost:5001/health")
    print(" Save & Generate: POST http://localhost:5001/save-and-generate")
    print("="*60 + "\n")
    
    app.run(host='0.0.0.0', port=5001, debug=False)
