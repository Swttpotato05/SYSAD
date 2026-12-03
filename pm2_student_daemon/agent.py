"""
SYSAD Client-Side Background Telemetry Agent (Python Edition)
Lightweight alternative to the Node.js agent.
Reads host hardware metrics (CPU, RAM, Disk, Hostname, MAC) and reports to central server.
Compatible with PM2: pm2 start agent.py --interpreter python --name "StudentTelemetry"
"""

import os
import sys
import time
import socket
import uuid
import platform
import json
import urllib.request
from datetime import datetime

SERVER_HOST = os.environ.get("SYSAD_SERVER_HOST", "127.0.0.1")
SERVER_PORT = int(os.environ.get("SYSAD_SERVER_PORT", "8000"))
REPORT_URL = f"http://{SERVER_HOST}:{SERVER_PORT}/api/telemetry/report"
INTERVAL_SECONDS = 5
STUDENT_USERNAME = os.environ.get("STUDENT_USER", "")

try:
    import psutil
except ImportError:
    psutil = None


def get_mac_address():
    mac = ':'.join(['{:02x}'.format((uuid.getnode() >> ele) & 0xff) for ele in range(0, 8*6, 8)][::-1])
    return mac

def collect_metrics():
    hostname = socket.gethostname()
    mac = get_mac_address()
    os_info = f"{platform.system()} {platform.release()} ({platform.machine()})"

    cpu_load = psutil.cpu_percent(interval=0.5)
    mem = psutil.virtual_memory()
    ram_total = round(mem.total / (1024 * 1024), 1)
    ram_used = round(mem.used / (1024 * 1024), 1)
    ram_pct = round(mem.percent, 1)

    disk = psutil.disk_usage('/')
    disk_total = round(disk.total / (1024 * 1024 * 1024), 1)
    disk_used = round(disk.used / (1024 * 1024 * 1024), 1)
    disk_pct = round(disk.percent, 1)

    return {
        "hostname": hostname,
        "mac_address": mac,
        "student_username": STUDENT_USERNAME,
        "os_platform": os_info,
        "cpu_load": cpu_load,
        "ram_used_mb": ram_used,
        "ram_total_mb": ram_total,
        "ram_usage_pct": ram_pct,
        "disk_used_gb": disk_used,
        "disk_total_gb": disk_total,
        "disk_usage_pct": disk_pct,
        "timestamp": datetime.now().isoformat()
    }

def transmit(payload):
    data = json.dumps(payload).encode('utf-8')
    req = urllib.request.Request(
        REPORT_URL,
        data=data,
        headers={"Content-Type": "application/json", "X-SYSAD-Agent-Key": os.environ.get("SYSAD_AGENT_KEY", "")}
    )
    try:
        with urllib.request.urlopen(req, timeout=3) as resp:
            report = json.load(resp)
            user = report.get("signed_in_user")
            if "signed_in_user" not in report:
                account_status = "Unavailable"
            elif user is None:
                account_status = "Signed out"
            else:
                account_status = f"{user['username']} ({user['role']})"
            print(f"[{datetime.now().strftime('%H:%M:%S')}] Heartbeat sent to {REPORT_URL} - Status: {resp.status} | "
                  f"Portal user: {account_status}", flush=True)
    except Exception as e:
        print(f"[{datetime.now().strftime('%H:%M:%S')}] Heartbeat notice: {e}")

def main():
    if psutil is None:
        raise SystemExit("Install psutil to run the Python telemetry agent, or use the Node.js agent.")
    print("====================================================")
    print("  SYSAD PYTHON TELEMETRY AGENT (STUDENT PC DAEMON)  ")
    print("====================================================")
    print(f"Server Target: {REPORT_URL}")
    print(f"Reporting every {INTERVAL_SECONDS} seconds...")
    print("Press Ctrl+C to terminate.")
    print("----------------------------------------------------")
    while True:
        try:
            m = collect_metrics()
            print(f"Telemetry Harvested: CPU={m['cpu_load']}%, RAM={m['ram_usage_pct']}%, Disk={m['disk_usage_pct']}%")
            transmit(m)
        except Exception as e:
            print(f"Agent error: {e}")
        time.sleep(INTERVAL_SECONDS)

if __name__ == "__main__":
    main()

