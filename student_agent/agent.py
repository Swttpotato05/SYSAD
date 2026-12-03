"""
SYSAD Client-Side Background Telemetry Agent (Python Edition)
Lightweight alternative to the Node.js agent.
Reads host hardware metrics (CPU, RAM, Disk, Hostname, MAC) and reports to central server.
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
    try:
        data = json.dumps(payload).encode('utf-8')
        req = urllib.request.Request(
            REPORT_URL,
            data=data,
            headers={"Content-Type": "application/json", "X-SYSAD-Agent-Key": os.environ.get("SYSAD_AGENT_KEY", "")}
        )
        with urllib.request.urlopen(req, timeout=3) as resp:
            if resp.status == 200:
                report = json.load(resp)
                user = report.get("signed_in_user")
                if "signed_in_user" not in report:
                    account_status = "Unavailable"
                elif user is None:
                    account_status = "Signed out"
                else:
                    account_status = f"{user['username']} ({user['role']})"
                print(f"[TRANSMIT OK] Server accepted heartbeat ({resp.status}) | Portal user: {account_status}", flush=True)
    except Exception as e:
        print(f"[TRANSMIT ERROR] {e}")

def main():
    if psutil is None:
        raise SystemExit("Install psutil to run the Python telemetry agent, or use the Node.js agent.")
    print("====================================================")
    print("  SYSAD CLIENT-SIDE TELEMETRY AGENT (PYTHON)")
    print("====================================================")
    print(f"Target Server: {REPORT_URL}")
    print(f"Reporting every {INTERVAL_SECONDS} seconds. Press Ctrl+C to stop.\n")

    while True:
        payload = collect_metrics()
        print("-" * 52)
        print(f"[VERIFICATION] Telemetry at {datetime.now().strftime('%H:%M:%S')}")
        print(f"  * Hostname : {payload['hostname']}")
        print(f"  * MAC      : {payload['mac_address']}")
        print(f"  * CPU Load : {payload['cpu_load']}%")
        print(f"  * RAM Usage: {payload['ram_used_mb']} MB / {payload['ram_total_mb']} MB ({payload['ram_usage_pct']}%)")
        print(f"  * Disk     : {payload['disk_used_gb']} GB / {payload['disk_total_gb']} GB ({payload['disk_usage_pct']}%)")
        print("-" * 52)
        transmit(payload)
        time.sleep(INTERVAL_SECONDS)

if __name__ == "__main__":
    main()

