#!/usr/bin/env python3
"""
Alert Dataset Injector
Inyecta alertas desde un dataset JSON al webhook de n8n
Usado para testing del workflow del Mini-SOC M7T1

Requiere archivo .env con:
  N8N_WEBHOOK_USER=soc-admin
  N8N_WEBHOOK_PASSWORD=tu_password
"""

import os
from dotenv import load_dotenv
import json
import requests
import time
import argparse
from datetime import datetime
from pathlib import Path

# Cargar variables de entorno desde .env
load_dotenv()

# Configuración
WEBHOOK_URL = "http://localhost:5678/webhook/alert-ingest"
WEBHOOK_USER = os.environ.get('N8N_WEBHOOK_USER', 'soc-admin')
WEBHOOK_PASS = os.environ.get('N8N_WEBHOOK_PASSWORD', '')
DATASET_PATH = "../data/datasets/alerts_complete_30.json"

# Verificar que el password está configurado
if not WEBHOOK_PASS:
    print("ERROR: N8N_WEBHOOK_PASSWORD no está configurado en .env")
    print("Copia env.example a .env y configura tu password")
    exit(1)

def load_dataset(dataset_path):
    """Cargar dataset JSON"""
    try:
        with open(dataset_path, 'r') as f:
            alerts = json.load(f)
        print(f"[OK] Dataset cargado: {len(alerts)} alertas")
        return alerts
    except FileNotFoundError:
        print(f"[FAIL] Error: No se encontró el archivo {dataset_path}")
        exit(1)
    except json.JSONDecodeError as e:
        print(f"[FAIL] Error al parsear JSON: {e}")
        exit(1)

def send_alert(alert, webhook_url, auth):
    """Enviar una alerta al webhook"""
    try:
        response = requests.post(
            webhook_url,
            json=alert,
            auth=auth,
            timeout=10
        )
        
        if response.status_code == 200:
            return True, None
        else:
            return False, f"HTTP {response.status_code}"
    
    except requests.exceptions.RequestException as e:
        return False, str(e)

def inject_dataset(
    dataset_path,
    webhook_url,
    delay=0.5,
    batch_size=None,
    verbose=False
):
    """
    Inyectar dataset completo al webhook
    
    Args:
        dataset_path: Ruta al archivo JSON
        webhook_url: URL del webhook de n8n
        delay: Segundos entre alertas (default 0.5)
        batch_size: Número de alertas a enviar (None = todas)
        verbose: Mostrar detalles de cada alerta
    """
    
    # Cargar dataset
    alerts = load_dataset(dataset_path)
    
    # Limitar a batch_size si se especifica
    if batch_size:
        alerts = alerts[:batch_size]
        print(f"[FAIL]  Modo batch: Enviando solo {batch_size} alertas")
    
    # Credenciales
    auth = (WEBHOOK_USER, WEBHOOK_PASS)
    
    # Estadisticas
    total = len(alerts)
    success_count = 0
    failed_count = 0
    start_time = time.time()
    
    print(f"\n{'='*60}")
    print(f"INICIANDO INYECCIÓN DE ALERTAS")
    print(f"{'='*60}")
    print(f" Webhook: {webhook_url}")
    print(f"Total alertas: {total}")
    print(f"[FAIL]  Delay: {delay}s entre alertas")
    print(f"{'='*60}\n")
    
    # Enviar alertas
    for i, alert in enumerate(alerts, 1):
        alert_id = alert.get('alert_id', f'alert-{i}')
        alert_type = alert.get('alert_type', 'unknown')
        severity = alert.get('severity', 'unknown')
        src_ip = alert.get('src_ip', 'unknown')
        
        # Enviar alerta
        success, error = send_alert(alert, webhook_url, auth)
        
        if success:
            success_count += 1
            status = "[OK]"
            msg = "OK"
        else:
            failed_count += 1
            status = "[FAIL]"
            msg = f"FAIL: {error}"
        
        # Mostrar progreso
        if verbose:
            print(f"[{i:03d}/{total}] {status} {alert_id} | {alert_type:20s} | {severity:8s} | {src_ip:15s} | {msg}")
        else:
            # Barra de progreso simple
            if i % 5 == 0 or i == total:
                print(f"[{i:03d}/{total}] {status} Enviadas: {success_count} | Fallidas: {failed_count}")
        
        # Delay entre alertas (excepto la última)
        if i < total:
            time.sleep(delay)
    
    # Estadisticas finales
    elapsed = time.time() - start_time
    rate = total / elapsed if elapsed > 0 else 0
    
    print(f"\n{'='*60}")
    print(f"RESUMEN DE INYECCIÓN")
    print(f"{'='*60}")
    print(f"Total enviadas: {total}")
    print(f"Exitosas:       {success_count}")
    print(f"Fallidas:       {failed_count} [FAIL]")
    print(f"Tiempo:         {elapsed:.2f}s")
    print(f"Rate:           {rate:.2f} alertas/seg")
    print(f"{'='*60}\n")
    
    if failed_count > 0:
        print("[FAIL]   Algunas alertas fallaron. Revisa:")
        print("   1. Esta n8n corriendo? (http://localhost:5678)")
        print("   2. Esta el workflow activado?")
        print("   3. Son correctas las credenciales del webhook?")
    else:
        print("[OK] TODAS LAS ALERTAS ENVIADAS CORRECTAMENTE")
    
    return success_count, failed_count

def main():
    parser = argparse.ArgumentParser(
        description='Inyectar alertas desde dataset JSON al webhook de n8n',
        formatter_class=argparse.RawDescriptionHelpFormatter,
        epilog="""
Ejemplos:
  # Inyectar todas las alertas con delay de 0.5s
  python3 inject_dataset.py
  
  # Inyectar solo 10 alertas para testing rápido
  python3 inject_dataset.py --batch 10
  
  # Inyectar todas sin delay (más rápido)
  python3 inject_dataset.py --delay 0
  
  # Modo verbose (mostrar cada alerta)
  python3 inject_dataset.py --verbose
  
  # Dataset personalizado
  python3 inject_dataset.py --dataset ./mi_dataset.json
        """
    )
    
    parser.add_argument(
        '--dataset',
        default=DATASET_PATH,
        help=f'Ruta al dataset JSON (default: {DATASET_PATH})'
    )
    
    parser.add_argument(
        '--webhook',
        default=WEBHOOK_URL,
        help=f'URL del webhook (default: {WEBHOOK_URL})'
    )
    
    parser.add_argument(
        '--delay',
        type=float,
        default=0.5,
        help='Segundos entre alertas (default: 0.5)'
    )
    
    parser.add_argument(
        '--batch',
        type=int,
        default=None,
        help='Enviar solo N alertas (default: todas)'
    )
    
    parser.add_argument(
        '--verbose',
        action='store_true',
        help='Mostrar detalles de cada alerta'
    )
    
    args = parser.parse_args()
    
    # Ejecutar inyección
    inject_dataset(
        dataset_path=args.dataset,
        webhook_url=args.webhook,
        delay=args.delay,
        batch_size=args.batch,
        verbose=args.verbose
    )

if __name__ == '__main__':
    main()