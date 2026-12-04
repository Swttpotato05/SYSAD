"""
Centralized Portal Web Server & REST API.
Implements the 4 processes from the SYSAD Data Flow Diagram and guarantees all
6 Expected Outcomes:
  1. Automated Account Management
  2. Enhanced Network Security (Granular RBAC)
  3. Proactive Threat Prevention (Aging profiles, Inactive alerts, Credential rotation)
  4. Accelerated Incident Resolution (Prioritized ticket queue & Permission change audit trail)
  5. High Infrastructure Reliability (Hardware telemetry & Rapid backup recovery)
  6. Optimized IT Operations (Server configuration & Firewall rule management)
"""

import ast
import errno
import http.client
import http.server
import html
import hashlib
import hmac
import ipaddress
import json
import math
import os
import re
import secrets
import select
import shutil
import socket
import sqlite3
import subprocess
import sys
import tempfile
import threading
import time
import urllib.parse
import uuid
import webbrowser
from datetime import datetime, timedelta
from contextlib import closing
from pathlib import Path

try:
    import psutil
except ImportError:
    psutil = None

from database import (
    SUPPORTED_ROLES,
    ensure_password_reset_table,
    ensure_session_location,
    USER_ROLES_DB_PATH,
    AUDIT_TICKET_DB_PATH,
    BACKUP_DIR,
    get_db_connection,
    hash_password,
    init_databases,
    log_audit_event,
    remove_retired_faculty_role
)

PORT = 8000
BASE_DIR = os.path.dirname(os.path.abspath(__file__))
PORTAL_INSTANCE = hashlib.sha256(os.path.normcase(os.path.realpath(USER_ROLES_DB_PATH)).encode("utf-8")).hexdigest()
STAFF_ROLES = ("Administrator", "IT Staff")
PASSWORD_RESET_EXPIRY_MINUTES = 15
PASSWORD_RESET_MAX_ATTEMPTS = 5
TELEMETRY_HEARTBEAT_TIMEOUT_SECONDS = 25
TELEMETRY_AUDIT_ACTOR = "Telemetry Agent"
TELEMETRY_AUDIT_ROLE = "System"
BROWSER_EXTENSION_ID = "eklgbldlbkchcdljfonghpjdhpbpmbad"
BROWSER_EXTENSION_ORIGIN = f"chrome-extension://{BROWSER_EXTENSION_ID}"
BROWSER_RULES_PATH = "/api/browser-extension/rules"
BROWSER_BLOCK_PATH = "/api/browser-extension/blocked"
BROWSER_EXTENSION_HEADERS = {
    "Access-Control-Allow-Origin": BROWSER_EXTENSION_ORIGIN,
    "Access-Control-Allow-Credentials": "true",
    "Access-Control-Allow-Methods": "GET, POST, OPTIONS",
    "Access-Control-Allow-Headers": "Content-Type, X-SYSAD-Extension, X-SYSAD-Extension-Key",
    "Cache-Control": "no-store",
    "Vary": "Origin",
}
RUNTIME_SETTINGS = {
    "session_timeout_minutes": (1, 1440, "Lifetime in minutes for newly issued sessions"),
    "credential_rotation_days": (1, 3650, "Maximum password age in days"),
    "max_failed_logins": (1, 100, "Failed sign-ins before an administrator must reactivate the account"),
}
READ_PERMISSIONS = {
    "/api/rbac/roles": "can_manage_users",
    "/api/rbac/user-permissions": "can_manage_users",
    "/api/directory/users": "can_manage_users",
    "/api/monitoring/telemetry": "can_view_telemetry",
    "/api/monitoring/alerts": "can_view_telemetry",
    "/api/monitoring/permission-audit-trail": "can_view_audit_logs",
    "/api/monitoring/audit-logs": "can_view_audit_logs",
    "/api/operations/firewall": "can_manage_firewall",
    "/api/operations/server-config": "can_manage_firewall",
    "/api/network/forbidden-urls": "can_manage_firewall",
}
WRITE_PERMISSIONS = {
    "/api/directory/issue-password-reset": "can_manage_users",
    "/api/directory/provision": "can_manage_users",
    "/api/directory/batch-onboard": "can_manage_users",
    "/api/directory/lifecycle-status": "can_manage_users",
    "/api/directory/approve-student": "can_manage_users",
    "/api/directory/reject-student": "can_manage_users",
    "/api/directory/auto-cleanup": "can_manage_users",
    "/api/directory/delete-user": "can_manage_users",
    "/api/security/enforce-credential-rotation": "can_manage_users",
    "/api/monitoring/scan-aging": "can_manage_users",
    "/api/tickets/triage": "can_triage_tickets",
    "/api/monitoring/backup": "can_manage_backups",
    "/api/monitoring/restore-backup": "can_manage_backups",
    "/api/operations/firewall/toggle": "can_manage_firewall",
    "/api/operations/server-config/update": "can_manage_firewall",
    "/api/network/forbidden-urls/create": "can_manage_firewall",
    "/api/network/forbidden-urls/update": "can_manage_firewall",
    "/api/network/forbidden-urls/toggle-status": "can_manage_firewall",
    "/api/network/forbidden-urls/delete": "can_manage_firewall",
}


def has_staff_permission(user, permission):
    return bool(user and user["role"] in STAFF_ROLES and user["permissions"].get(permission))


def session_reference(token):
    return hashlib.sha256(token.encode("utf-8")).hexdigest()


def hash_recovery_code(code, salt):
    digest = hashlib.pbkdf2_hmac("sha256", code.encode("ascii"), salt.encode("ascii"), 600_000)
    return f"{salt}:{digest.hex()}"


def copy_sqlite_snapshot(source, destination):
    with closing(sqlite3.connect(source)) as live, closing(sqlite3.connect(destination)) as snapshot:
        live.backup(snapshot)

def is_launcher_workstation(hostname, ip_address):
    launcher_host = os.environ.get("SYSAD_LOCAL_WORKSTATION", "")
    return bool(launcher_host and hostname.casefold() == launcher_host.casefold()
                and ip_address in ("127.0.0.1", "::1"))


def telemetry_heartbeat_age(timestamp, now):
    try:
        return max(0, (now - datetime.fromisoformat(timestamp)).total_seconds())
    except (TypeError, ValueError):
        return float("inf")


def active_portal_sessions(conn, now):
    return conn.execute("""
        SELECT u.username, u.role, s.client_is_local
        FROM sessions s JOIN users u ON u.id = s.user_id
        WHERE s.expires_at > ? AND u.status IN ('Active', 'Aging')
        ORDER BY s.created_at DESC
    """, (now.isoformat(),)).fetchall()


def latest_local_portal_user(sessions):
    return next(({"username": session["username"], "role": session["role"]}
                 for session in sessions if session["client_is_local"]), None)


def get_session_user(token: str, client_ip=None):
    """Verifies token against sessions table in User & Roles Database."""
    if not token:
        return None
    with get_db_connection(USER_ROLES_DB_PATH) as conn:
        cursor = conn.cursor()
        cursor.execute("""
            SELECT s.user_id, s.client_is_local, u.username, u.role, u.full_name, u.email, u.status, u.department,
                   u.year_level, u.must_rotate_password, u.password_changed_at
            FROM sessions s
            JOIN users u ON s.user_id = u.id
            WHERE s.token = ? AND s.expires_at > ? AND u.status IN ('Active', 'Aging')
        """, (token, datetime.now().isoformat()))
        row = cursor.fetchone()
        if row:
            if row["client_is_local"] is None and client_ip is not None:
                cursor.execute("""
                    UPDATE sessions SET client_is_local = ?
                    WHERE token = ? AND client_is_local IS NULL
                """, (int(ipaddress.ip_address(client_ip).is_loopback), token))
            # Check permissions for this role (Granular RBAC - Outcome 2)
            cursor.execute("SELECT * FROM roles WHERE role_name = ?", (row["role"],))
            role_info = cursor.fetchone()
            perms = dict(role_info) if role_info else {}

            user_data = dict(row)
            user_data.pop("client_is_local")
            if user_data["status"] == "Aging":
                user_data["must_rotate_password"] = 1
            # Check if there are single-account permission overrides (Single Account RBAC Enforcement)
            cursor.execute("SELECT * FROM user_permissions WHERE user_id = ?", (row["user_id"],))
            user_override = cursor.fetchone()
            if user_override:
                u_dict = dict(user_override)
                for k, v in u_dict.items():
                    if k not in ("user_id", "username", "updated_at") and v is not None:
                        perms[k] = v
                user_data["has_custom_permissions"] = True
            else:
                user_data["has_custom_permissions"] = False

            if user_data.get("full_name"):
                user_data["full_name"] = re.sub(r'\s*\(SysAdmin\)', '', str(user_data["full_name"]), flags=re.IGNORECASE).strip()
            user_data["permissions"] = perms
            return user_data
    return None

def normalize_url_or_domain(text: str) -> str:
    cleaned = text.lower().strip()
    try:
        hostname = urllib.parse.urlsplit(cleaned if "://" in cleaned else f"//{cleaned}").hostname
    except ValueError:
        return ""
    return (hostname or "").rstrip(".").removeprefix("www.")


def browser_filter_pattern(text):
    try:
        pattern = normalize_url_or_domain(text).encode("idna").decode("ascii")
    except UnicodeError:
        return ""
    return pattern if re.fullmatch(r"[a-z0-9][a-z0-9.-]{0,252}", pattern) else ""


def browser_rule_feed(conn):
    rules = conn.execute("""
        SELECT id, domain_pattern FROM forbidden_websites WHERE status = 'ACTIVE' ORDER BY id
    """)
    feed = []
    for rule in rules:
        pattern = browser_filter_pattern(rule["domain_pattern"])
        if pattern:
            feed.append({"id": rule["id"], "pattern": pattern})
    return {"rules": feed}


def publish_browser_rule_snapshot():
    configured_path = os.environ.get("SYSAD_EXTENSION_RULES_FILE")
    if configured_path:
        snapshot = Path(configured_path)
    elif Path(AUDIT_TICKET_DB_PATH).resolve() == (Path(BASE_DIR) / "data" / "audit_ticket_logs.db").resolve():
        snapshot = Path(BASE_DIR) / "browser_extension" / "rules_snapshot.json"
    else:
        return None

    temporary_path = None
    try:
        with get_db_connection(AUDIT_TICKET_DB_PATH) as conn:
            # Keep concurrent saves from publishing revisions in reverse order.
            conn.execute("BEGIN IMMEDIATE")
            content = json.dumps(browser_rule_feed(conn), indent=2) + "\n"
            if snapshot.is_file() and snapshot.read_bytes() == content.encode("utf-8"):
                return True
            with tempfile.NamedTemporaryFile(mode="w", encoding="utf-8", newline="\n", dir=snapshot.parent,
                                             prefix=".rules-", suffix=".tmp", delete=False) as handle:
                temporary_path = Path(handle.name)
                handle.write(content)
            temporary_path.replace(snapshot)
        return True
    except (OSError, sqlite3.Error) as error:
        print(f"Could not update the extension rule snapshot: {error}", file=sys.stderr)
        return False
    finally:
        if temporary_path:
            try:
                temporary_path.unlink(missing_ok=True)
            except OSError:
                pass

def check_forbidden_target(target_url: str):
    raw_target = (target_url or "").lower().strip()
    clean_target = normalize_url_or_domain(raw_target)

    if not clean_target:
        return None
    with get_db_connection(AUDIT_TICKET_DB_PATH) as conn:
        db_rules = conn.execute(
            "SELECT domain_pattern, category FROM forbidden_websites WHERE status = 'ACTIVE' ORDER BY id"
        ).fetchall()
    for rule in db_rules:
        pattern = normalize_url_or_domain(rule["domain_pattern"] or "")
        if not pattern:
            continue
        if "." in pattern:
            if clean_target == pattern or clean_target.endswith("." + pattern):
                return rule["category"]
        elif pattern in raw_target:
            return rule["category"]
    return None

def get_gateway_actor(current_user=None):
    if current_user:
        return current_user
    return {
        "username": "guest",
        "full_name": "Guest",
        "role": "Unauthenticated"
    }


def open_public_web_socket(hostname, port):
    for family, kind, protocol, _, address in socket.getaddrinfo(hostname, port, type=socket.SOCK_STREAM):
        ip = ipaddress.ip_address(address[0])
        if not ip.is_global or ip.is_multicast:
            continue
        upstream = socket.socket(family, kind, protocol)
        try:
            upstream.settimeout(5)
            upstream.connect(address)
            return upstream
        except OSError:
            upstream.close()
    raise OSError("No public web address could be reached")


def relay_https_tunnel(client, upstream):
    peers = {client: upstream, upstream: client}
    while peers:
        readable, _, _ = select.select(list(peers), [], [], 90)
        if not readable:
            return
        for source in readable:
            destination = peers[source]
            chunk = source.recv(65536)
            if chunk:
                destination.sendall(chunk)
            else:
                del peers[source]
                destination.shutdown(socket.SHUT_WR)


def proxy_headers(headers, extra=()):
    ignored = {"connection", "keep-alive", "proxy-connection", "proxy-authenticate",
               "proxy-authorization", "te", "trailer", "transfer-encoding", "upgrade", *extra}
    for value in headers.get_all("Connection", []):
        ignored.update(field.strip().lower() for field in value.split(","))
    return [(name, value) for name, value in headers.items() if name.lower() not in ignored]


def render_gateway_block_page(target_url, matched_reason, student_username, student_fullname, client_ip, incident_code):
    return f"""<!DOCTYPE html>
<html lang="en">
<head>
  <meta charset="UTF-8">
  <title>403 Forbidden - Campus Network Security Gateway</title>
  <meta name="viewport" content="width=device-width, initial-scale=1.0">
  <link rel="stylesheet" href="/static/css/style.css">
  <style>
    body {{ display:flex; align-items:center; justify-content:center; min-height:100vh; padding:1.5rem; background:#070b14; }}
    .gateway-box {{ max-width:640px; width:100%; background:var(--card-bg); border:2px solid var(--accent-rose); border-radius:var(--radius-md); padding:2rem; box-shadow:0 0 40px rgba(244, 63, 94, 0.35); }}
    .gateway-pill {{ display:inline-block; padding:0.25rem 0.75rem; border-radius:999px; font-size:0.75rem; font-weight:700; text-transform:uppercase; background:rgba(244,63,94,0.2); color:var(--accent-rose); border:1px solid var(--accent-rose); }}
    .kv-row {{ display:flex; justify-content:space-between; padding:0.45rem 0; border-bottom:1px solid var(--border-color); font-size:0.85rem; }}
    .kv-label {{ color:var(--text-muted); }}
    .kv-val {{ font-weight:600; color:var(--text-main); font-family:monospace; }}
  </style>
</head>
<body>
  <div class="gateway-box">
    <div style="display:flex; justify-content:space-between; align-items:center; margin-bottom:1rem;">
      <span class="gateway-pill">BLOCKED BY GATEWAY POLICY</span>
      <span style="font-size:0.75rem; color:var(--text-muted); font-family:monospace;">FW-RULE-06 ACTIVE</span>
    </div>

    <h2 style="color:var(--accent-rose); margin-bottom:0.5rem; font-size:1.5rem;">403 Forbidden: Content Denied</h2>
    <p style="color:var(--text-muted); font-size:0.88rem; line-height:1.5; margin-bottom:1.25rem;">
      Your request to access this destination was intercepted and dropped by the Campus Perimeter Firewall Gateway in accordance with university network security policies.
    </p>

    <div style="background:#0a0f1d; padding:1rem; border-radius:var(--radius-sm); border:1px solid var(--border-color); margin-bottom:1.25rem;">
      <div class="kv-row"><span class="kv-label">Attempted Destination</span><span class="kv-val" style="color:var(--accent-cyan); word-break:break-all;">{html.escape(target_url)}</span></div>
      <div class="kv-row"><span class="kv-label">Violation Category</span><span class="kv-val" style="color:var(--accent-rose);">{html.escape(matched_reason)}</span></div>
      <div class="kv-row"><span class="kv-label">Authenticated Student</span><span class="kv-val">{html.escape(student_fullname)} ({html.escape(student_username)})</span></div>
      <div class="kv-row"><span class="kv-label">Firewall Rule Enforced</span><span class="kv-val">FW-RULE-06 (Deny Outbound Prohibited Protocols)</span></div>
      <div class="kv-row"><span class="kv-label">Governing Policy</span><span class="kv-val">Campus Acceptable Use Policy § 4.2</span></div>
      <div class="kv-row"><span class="kv-label">Client IP Address</span><span class="kv-val">{html.escape(client_ip)}</span></div>
      <div class="kv-row" style="border-bottom:none;"><span class="kv-label">Security Incident ID</span><span class="kv-val" style="color:var(--accent-amber);">{html.escape(incident_code)}</span></div>
    </div>

    <div style="background:rgba(244, 63, 94, 0.1); border-left:4px solid var(--accent-rose); padding:0.75rem 1rem; border-radius:var(--radius-sm); font-size:0.8rem; color:#fca5a5; margin-bottom:1.5rem; line-height:1.4;">
      <strong>Security Notice:</strong> This incident has been permanently recorded in the Campus Security Audit Database and transmitted in real time to Campus IT Staff and Network Administrators for monitoring.
    </div>

    <div style="display:flex; justify-content:space-between; align-items:center;">
      <a href="/" class="btn btn-primary" style="text-decoration:none; display:inline-block;">Return to Student Portal</a>
      <span style="font-size:0.75rem; color:var(--text-muted);">Campus Network Edge Gateway v2.4</span>
    </div>
  </div>
</body>
</html>"""

def render_gateway_allowed_page(target_url, student_username, student_fullname):
    return f"""<!DOCTYPE html>
<html lang="en">
<head>
  <meta charset="UTF-8">
  <title>200 OK - Campus Gateway Authorized</title>
  <meta name="viewport" content="width=device-width, initial-scale=1.0">
  <link rel="stylesheet" href="/static/css/style.css">
  <style>
    body {{ display:flex; align-items:center; justify-content:center; min-height:100vh; padding:1.5rem; background:#070b14; }}
    .gateway-box {{ max-width:600px; width:100%; background:var(--card-bg); border:1px solid var(--accent-green); border-radius:var(--radius-md); padding:2rem; }}
    .gateway-pill {{ display:inline-block; padding:0.25rem 0.75rem; border-radius:999px; font-size:0.75rem; font-weight:700; text-transform:uppercase; background:rgba(16,185,129,0.2); color:var(--accent-green); border:1px solid var(--accent-green); }}
    .kv-row {{ display:flex; justify-content:space-between; padding:0.45rem 0; border-bottom:1px solid var(--border-color); font-size:0.85rem; }}
    .kv-label {{ color:var(--text-muted); }}
    .kv-val {{ font-weight:600; color:var(--text-main); font-family:monospace; }}
  </style>
</head>
<body>
  <div class="gateway-box">
    <div style="display:flex; justify-content:space-between; align-items:center; margin-bottom:1rem;">
      <span class="gateway-pill">CONNECTION PERMITTED</span>
      <span style="font-size:0.75rem; color:var(--text-muted); font-family:monospace;">FW-RULE-01 ACTIVE</span>
    </div>

    <h2 style="color:var(--accent-green); margin-bottom:0.5rem; font-size:1.5rem;">200 OK: Destination Authorized</h2>
    <p style="color:var(--text-muted); font-size:0.88rem; line-height:1.5; margin-bottom:1.25rem;">
      The requested destination is permitted under campus network acceptable use policies.
    </p>

    <div style="background:#0a0f1d; padding:1rem; border-radius:var(--radius-sm); border:1px solid var(--border-color); margin-bottom:1.5rem;">
      <div class="kv-row"><span class="kv-label">Destination</span><span class="kv-val" style="color:var(--accent-cyan); word-break:break-all;">{html.escape(target_url)}</span></div>
      <div class="kv-row"><span class="kv-label">Category</span><span class="kv-val">Permitted Standard / Academic Web Traffic</span></div>
      <div class="kv-row"><span class="kv-label">Firewall Rule</span><span class="kv-val">FW-RULE-01 (Campus Web Traffic Allow)</span></div>
      <div class="kv-row" style="border-bottom:none;"><span class="kv-label">Student</span><span class="kv-val">{html.escape(student_fullname)} ({html.escape(student_username)})</span></div>
    </div>

    <div style="display:flex; justify-content:space-between; align-items:center;">
      <a href="/" class="btn btn-secondary" style="text-decoration:none;">Back to Portal</a>
      <a href="{html.escape(target_url)}" class="btn btn-primary" style="text-decoration:none;" target="_blank">Proceed to Website &rarr;</a>
    </div>
  </div>
</body>
</html>"""

class SysadRequestHandler(http.server.BaseHTTPRequestHandler):
    
    def log_message(self, format, *args):
        if self.path.split("?", 1)[0] == "/api/health":
            return
        sys.stderr.write(f"[{datetime.now().strftime('%H:%M:%S')}] {args[0]} - {args[1]}\n")

    def send_json(self, data, status=200, headers=None):
        response_bytes = json.dumps(data, default=str).encode('utf-8')
        self.send_response(status)
        self.send_header('Content-Type', 'application/json; charset=utf-8')
        self.send_header('Content-Length', str(len(response_bytes)))
        response_headers = {
            'Access-Control-Allow-Origin': '*',
            'Access-Control-Allow-Methods': 'GET, POST, PUT, DELETE, OPTIONS',
            'Access-Control-Allow-Headers': 'Content-Type, Authorization',
        }
        response_headers.update(headers or {})
        for name, value in response_headers.items():
            self.send_header(name, value)
        self.end_headers()
        self.wfile.write(response_bytes)

    def send_error_json(self, message, status=400):
        self.send_json({"error": message, "success": False}, status=status)

    def do_OPTIONS(self):
        if self.path in (BROWSER_RULES_PATH, BROWSER_BLOCK_PATH):
            if not self.allow_browser_extension(preflight=True):
                return
            self.send_response(204)
            for name, value in BROWSER_EXTENSION_HEADERS.items():
                self.send_header(name, value)
            self.end_headers()
            return
        self.send_response(204)
        self.send_header('Access-Control-Allow-Origin', '*')
        self.send_header('Access-Control-Allow-Methods', 'GET, POST, PUT, DELETE, OPTIONS')
        self.send_header('Access-Control-Allow-Headers', 'Content-Type, Authorization')
        self.end_headers()

    def allow_browser_extension(self, preflight=False):
        origin = self.headers.get("Origin")
        is_local = ipaddress.ip_address(self.client_address[0]).is_loopback and self.headers.get("Host") == f"127.0.0.1:{self.server.server_port}"
        remote_key = os.environ.get("SYSAD_EXTENSION_KEY")
        if preflight:
            allowed = (is_local or bool(remote_key)) and origin == BROWSER_EXTENSION_ORIGIN
        else:
            provided_key = self.headers.get("X-SYSAD-Extension-Key", "")
            authorized = is_local or bool(remote_key and hmac.compare_digest(
                provided_key.encode("utf-8"), remote_key.encode("utf-8")
            ))
            allowed = (authorized and origin in (None, BROWSER_EXTENSION_ORIGIN)
                       and self.headers.get("X-SYSAD-Extension") == BROWSER_EXTENSION_ID)
        if not allowed:
            self.send_json({"error": "SYSAD rejected the extension connection. Check the server address and web filter key."}, 403,
                           headers=BROWSER_EXTENSION_HEADERS)
        return allowed

    def send_browser_rules(self):
        with get_db_connection(AUDIT_TICKET_DB_PATH) as conn:
            feed = browser_rule_feed(conn)
        self.send_json(feed, headers=BROWSER_EXTENSION_HEADERS)

    def send_browser_rule_change(self, message):
        updated = publish_browser_rule_snapshot()
        if updated is False:
            message += ". SYSAD saved the rule, but could not update the extension folder."
        self.send_json({"success": True, "message": message, "snapshot_updated": updated})

    def record_browser_block(self, body):
        rule_id = body.get("rule_id")
        hostname = body.get("hostname")
        if type(rule_id) is not int or not 1 <= rule_id <= 2147483647 or not isinstance(hostname, str):
            self.send_json({"error": "A rule and hostname are required."}, 400, headers=BROWSER_EXTENSION_HEADERS)
            return
        hostname = hostname.lower().rstrip(".")
        if not re.fullmatch(r"[a-z0-9][a-z0-9.-]{0,252}", hostname):
            self.send_json({"error": "Invalid hostname."}, 400, headers=BROWSER_EXTENSION_HEADERS)
            return
        with get_db_connection(AUDIT_TICKET_DB_PATH) as conn:
            rule = conn.execute("""
                SELECT domain_pattern, category FROM forbidden_websites WHERE id = ? AND status = 'ACTIVE'
            """, (rule_id,)).fetchone()
        pattern = browser_filter_pattern(rule["domain_pattern"]) if rule else ""
        if not pattern or not (
            (hostname == pattern or hostname.endswith("." + pattern)) if "." in pattern else pattern in hostname
        ):
            self.send_json({"error": "This block rule is no longer active for this site."}, 409,
                           headers=BROWSER_EXTENSION_HEADERS)
            return
        account = get_session_user(self.get_auth_token())
        user = get_gateway_actor(account)
        incident = f"SEC-INC-{uuid.uuid4().hex[:6].upper()}"
        policy_rule = "FW-RULE-06"
        client_ip = self.client_address[0]
        log_audit_event("WEB_FILTER_BLOCKED", user["username"], user["role"],
                        f"SYSAD browser extension blocked Target '{hostname}' (Category: {rule['category']}). "
                        f"Policy Rule {policy_rule}. Incident: {incident}", client_ip)
        self.send_json({
            "incident": incident,
            "category": rule["category"],
            "policy_rule": policy_rule,
            "client_ip": client_ip,
            "account": {"username": account["username"], "full_name": account["full_name"]} if account else None,
        }, headers=BROWSER_EXTENSION_HEADERS)

    def check_browser_proxy(self, target, hostname):
        client_ip = self.client_address[0]
        if not ipaddress.ip_address(client_ip).is_loopback:
            self.send_error(403, "SYSAD browser proxy accepts local connections only")
            return False
        matched_reason = check_forbidden_target(target)
        if matched_reason:
            incident_code = f"SEC-INC-{uuid.uuid4().hex[:6].upper()}"
            log_audit_event("WEB_FILTER_BLOCKED", "guest", "Unauthenticated",
                            f"Browser proxy blocked target '{hostname}' (Category: {matched_reason}). "
                            f"Policy Rule FW-RULE-06. Incident: {incident_code}", client_ip)
            self.send_error(403, "Blocked by the SYSAD web filter",
                            f"{hostname} is blocked by campus policy. Incident: {incident_code}.")
            return False
        return True

    def do_CONNECT(self):
        try:
            destination = urllib.parse.urlsplit("//" + self.path)
            hostname = destination.hostname
            if not hostname or destination.port != 443 or destination.netloc != self.path or destination.username is not None:
                raise ValueError("Expected a hostname and HTTPS port")
        except ValueError:
            self.send_error(400, "Only standard HTTPS destinations are supported")
            return
        if not self.check_browser_proxy(hostname, hostname):
            return

        try:
            upstream = open_public_web_socket(hostname, 443)
        except OSError:
            self.send_error(502, "Could not connect to the destination")
            return
        with closing(upstream):
            self.close_connection = True
            self.connection.settimeout(10)
            upstream.settimeout(10)
            try:
                self.send_response(200, "Connection Established")
                self.end_headers()
                relay_https_tunnel(self.connection, upstream)
            except OSError:
                return

    def forward_browser_http(self, destination):
        try:
            hostname = destination.hostname
            if not hostname or destination.port not in (None, 80) or destination.username is not None:
                raise ValueError("Invalid HTTP destination")
        except ValueError:
            self.send_error(400, "Only standard HTTP destinations are supported")
            return
        if not self.check_browser_proxy(self.path, hostname):
            return
        if self.command not in ("GET", "HEAD"):
            self.send_error(405, "Use HTTPS for this request method")
            return

        path = urllib.parse.urlunsplit(("", "", destination.path or "/", destination.query, ""))
        with closing(http.client.HTTPConnection(hostname, 80, timeout=10)) as upstream:
            try:
                upstream.sock = open_public_web_socket(hostname, 80)
                upstream.putrequest(self.command, path, skip_accept_encoding=True)
                for name, value in proxy_headers(self.headers, ("host", "content-length")):
                    upstream.putheader(name, value)
                upstream.putheader("Connection", "close")
                upstream.endheaders()
                response = upstream.getresponse()
            except (OSError, ValueError, http.client.HTTPException):
                self.send_error(502, "Could not connect to the destination")
                return

            self.close_connection = True
            try:
                self.send_response_only(response.status, response.reason)
                extra = ("content-length",) if response.chunked else ()
                for name, value in proxy_headers(response.headers, extra):
                    self.send_header(name, value)
                self.send_header("Connection", "close")
                self.end_headers()
                if self.command != "HEAD":
                    shutil.copyfileobj(response, self.wfile, length=65536)
            except (OSError, http.client.HTTPException):
                return

    def do_HEAD(self):
        if not self.handle_absolute_browser_request():
            self.send_error(405, "HEAD is available only for proxied HTTP pages")

    def handle_absolute_browser_request(self):
        if not self.path.lower().startswith(("http://", "https://")):
            return False
        try:
            destination = urllib.parse.urlsplit(self.path)
        except ValueError:
            self.send_error(400, "Invalid proxy URL")
            return True
        if destination.scheme != "http":
            self.send_error(400, "HTTPS requires CONNECT")
        else:
            self.forward_browser_http(destination)
        return True

    def get_auth_token(self):
        auth_header = self.headers.get('Authorization', '')
        if auth_header.startswith('Bearer '):
            return auth_header[7:].strip()
        cookie = self.headers.get('Cookie', '')
        if 'token=' in cookie:
            for part in cookie.split(';'):
                if part.strip().startswith('token='):
                    return part.strip().split('=', 1)[1]
        return None

    def read_json_body(self):
        content_length = int(self.headers.get('Content-Length', 0))
        if not 0 <= content_length <= 1024 * 1024:
            raise ValueError("Invalid request body length")
        body = json.loads(self.rfile.read(content_length)) if content_length else {}
        if not isinstance(body, dict):
            raise ValueError("Expected a JSON object")
        return body

    # -------------------------------------------------------------
    # GET Request Dispatcher
    # -------------------------------------------------------------
    def do_GET(self):
        if self.handle_absolute_browser_request():
            return
        parsed_url = urllib.parse.urlparse(self.path)
        path = parsed_url.path
        if path == BROWSER_RULES_PATH:
            if self.allow_browser_extension():
                self.send_browser_rules()
            return
        query_params = urllib.parse.parse_qs(parsed_url.query)

        # ---------------------------------------------------------
        # Campus Security Gateway & Web Filter (External Browser Inspection)
        # ---------------------------------------------------------
        host_header = self.headers.get("Host", "").split(":")[0].lower().strip()
        # A wildcard listener still has a concrete destination on each accepted connection.
        local_hosts = {"localhost", "127.0.0.1", "0.0.0.0", "::1", self.connection.getsockname()[0]}

        # Check if URL path is direct domain navigation (e.g. localhost:8000/youtube.com or /roblox.com)
        clean_path = path.lstrip('/')
        is_direct_domain_path = bool(
            clean_path and '.' in clean_path 
            and not clean_path.startswith(('api/', 'static/')) 
            and not clean_path.endswith(('.html', '.js', '.css', '.png', '.jpg', '.ico', '.svg', '.json', '.map'))
        )

        is_external_host = bool(host_header and host_header not in local_hosts and not parsed_url.scheme)
        is_gateway_req = path in ["/gateway", "/browse", "/search", "/proxy"] or path.startswith(("/gateway/", "/browse/", "/search/"))

        if is_direct_domain_path or is_external_host or is_gateway_req:
            try:
                if is_external_host:
                    target_url = f"http://{host_header}{self.path}"
                elif is_direct_domain_path:
                    target_url = clean_path
                else:
                    target_url = query_params.get("url", [""])[0] or query_params.get("q", [""])[0]
                    if not target_url:
                        for pfx in ["/gateway/", "/browse/", "/search/"]:
                            if path.startswith(pfx):
                                target_url = path[len(pfx):]
                                break
                    if not target_url:
                        target_url = "https://torrent-tracker.org"

                token = self.get_auth_token()
                user = get_session_user(token)
                student = get_gateway_actor(user)

                matched_reason = check_forbidden_target(target_url)

                if matched_reason:
                    incident_code = f"SEC-INC-{uuid.uuid4().hex[:6].upper()}"
                    client_ip = self.client_address[0] if hasattr(self, 'client_address') and self.client_address else "127.0.0.1"
                    incident_details = (
                        f"Campus Firewall BLOCKED external browser access by student '{student['username']}': "
                        f"Target '{target_url}' (Category: {matched_reason}). Policy Rule FW-RULE-06 enforced. Gateway request denied."
                    )
                    log_audit_event("WEB_FILTER_BLOCKED", student["username"], student["role"],
                                    f"{incident_details} Incident: {incident_code}", client_ip)
                    print(f"[CAMPUS GATEWAY FIREWALL] BLOCKED external browser access: '{target_url}' by student '{student['username']}' ({incident_code})")

                    html_resp = render_gateway_block_page(
                        target_url, matched_reason, student["username"], student["full_name"], client_ip, incident_code
                    ).encode("utf-8")

                    self.send_response(403)
                    self.send_header("Content-Type", "text/html; charset=utf-8")
                    self.send_header("Content-Length", str(len(html_resp)))
                    self.end_headers()
                    self.wfile.write(html_resp)
                    return
                else:
                    html_resp = render_gateway_allowed_page(
                        target_url, student["username"], student["full_name"]
                    ).encode("utf-8")

                    self.send_response(200)
                    self.send_header("Content-Type", "text/html; charset=utf-8")
                    self.send_header("Content-Length", str(len(html_resp)))
                    self.end_headers()
                    self.wfile.write(html_resp)
                    return
            except Exception as e:
                print(f"[GATEWAY ERROR] {e}")
                err_page = f"<h1>Gateway Error</h1><p>{html.escape(str(e))}</p>".encode("utf-8")
                self.send_response(500)
                self.send_header("Content-Type", "text/html; charset=utf-8")
                self.send_header("Content-Length", str(len(err_page)))
                self.end_headers()
                self.wfile.write(err_page)
                return

        # Static assets
        if path == "/" or path == "/index.html":
            self.serve_file(os.path.join(BASE_DIR, "templates", "index.html"), "text/html")
            return
        elif path.startswith("/static/"):
            rel_path = path[8:]
            static_dir = os.path.realpath(os.path.join(BASE_DIR, "static"))
            local_path = os.path.realpath(os.path.join(static_dir, rel_path))
            if local_path.startswith(static_dir + os.sep) and os.path.isfile(local_path):
                content_type = "text/plain"
                if local_path.endswith(".css"): content_type = "text/css"
                elif local_path.endswith(".js"): content_type = "application/javascript"
                elif local_path.endswith(".png"): content_type = "image/png"
                elif local_path.endswith(".svg"): content_type = "image/svg+xml"
                self.serve_file(local_path, content_type)
                return
            else:
                self.send_response(404)
                self.end_headers()
                return

        # API Routes
        token = self.get_auth_token()
        current_user = get_session_user(token, self.client_address[0])

        if current_user and current_user["must_rotate_password"] and path != "/api/auth/session":
            self.send_error_json("Update your password before continuing.", 403)
            return
        permission = READ_PERMISSIONS.get(path)
        if (permission or path in ("/api/monitoring/maintenance", "/api/auth/active-sessions")) and not current_user:
            self.send_error_json("Authentication required", 401)
            return
        if permission and not has_staff_permission(current_user, permission):
            self.send_error_json("Permission denied", 403)
            return
        if path == "/api/monitoring/maintenance" and not has_staff_permission(current_user, "can_manage_backups"):
            self.send_error_json("Permission denied", 403)
            return

        # Process 1.0: RBAC Policy Engine & Session Check
        if path == "/api/health":
            self.send_json({"service": "SYSAD", "instance": PORTAL_INSTANCE},
                           headers={"Cache-Control": "no-store"})
            return

        if path == "/api/auth/session":
            if current_user:
                self.send_json({"authenticated": True, "user": current_user})
            else:
                self.send_json({"authenticated": False, "user": None})
            return

        elif path == "/api/rbac/roles":
            with get_db_connection(USER_ROLES_DB_PATH) as conn:
                cursor = conn.cursor()
                cursor.execute("SELECT * FROM roles")
                roles = [dict(r) for r in cursor.fetchall()]

                # Granular RBAC: Return single student accounts with override state
                cursor.execute("""
                    SELECT u.id, u.username, u.full_name, u.email, u.department, u.year_level, u.status,
                           p.can_submit_tickets, p.can_view_own_tickets, p.can_manage_users,
                           p.can_triage_tickets, p.can_view_telemetry, p.can_manage_backups,
                           p.can_manage_firewall, p.can_view_audit_logs,
                           p.updated_at
                    FROM users u
                    LEFT JOIN user_permissions p ON u.id = p.user_id
                    WHERE u.role = 'Student'
                    ORDER BY u.full_name ASC
                """)
                student_accounts = []
                for s in cursor.fetchall():
                    s_dict = dict(s)
                    s_dict["has_custom_permissions"] = (s_dict["updated_at"] is not None)
                    student_accounts.append(s_dict)

                self.send_json({
                    "success": True,
                    "roles": roles,
                    "student_accounts": student_accounts
                })
            return

        elif path == "/api/rbac/user-permissions":
            username = query_params.get("username", [None])[0]
            if not username:
                self.send_error_json("Username query parameter required")
                return

            with get_db_connection(USER_ROLES_DB_PATH) as conn:
                cursor = conn.cursor()
                cursor.execute("SELECT id, username, full_name, role FROM users WHERE username = ?", (username,))
                u = cursor.fetchone()
                if not u:
                    self.send_error_json("User not found", 404)
                    return

                # Get role defaults
                cursor.execute("SELECT * FROM roles WHERE role_name = ?", (u["role"],))
                role_info = cursor.fetchone()
                perms = dict(role_info) if role_info else {}

                # Check if single account override exists
                cursor.execute("SELECT * FROM user_permissions WHERE user_id = ?", (u["id"],))
                user_override = cursor.fetchone()
                is_custom = False
                if user_override:
                    is_custom = True
                    for k, v in dict(user_override).items():
                        if k not in ("user_id", "username", "updated_at") and v is not None:
                            perms[k] = v

                self.send_json({
                    "success": True,
                    "username": u["username"],
                    "full_name": u["full_name"],
                    "role": u["role"],
                    "is_custom": is_custom,
                    "permissions": perms
                })
            return

        # Process 2.0: Identity Directory Manager (Outcome 1: Automated Account Management)
        elif path == "/api/directory/users":
            status_filter = query_params.get("status", [None])[0]
            role_filter = query_params.get("role", [None])[0]
            search = query_params.get("search", [None])[0]

            with get_db_connection(USER_ROLES_DB_PATH) as conn:
                cursor = conn.cursor()
                query = "SELECT id, username, full_name, email, role, status, department, year_level, last_login, created_at, password_changed_at, must_rotate_password FROM users WHERE 1=1"
                params = []
                if status_filter and status_filter != "All":
                    query += " AND status = ?"
                    params.append(status_filter)
                if role_filter and role_filter != "All":
                    query += " AND role = ?"
                    params.append(role_filter)
                if search:
                    query += " AND (username LIKE ? OR full_name LIKE ? OR email LIKE ?)"
                    params.extend([f"%{search}%", f"%{search}%", f"%{search}%"])
                query += " ORDER BY id ASC"
                cursor.execute(query, params)
                users = [dict(u) for u in cursor.fetchall()]
                self.send_json({"success": True, "users": users})
            return

        # Process 3.0: Troubleshooting Ledger (Outcome 4: Accelerated Incident Resolution)
        elif path == "/api/tickets":
            if not current_user:
                self.send_error_json("Authentication required", 401)
                return
            with get_db_connection(AUDIT_TICKET_DB_PATH) as conn:
                cursor = conn.cursor()
                if not has_staff_permission(current_user, "can_triage_tickets"):
                    # Check single-account / role permission
                    if not current_user["permissions"].get("can_view_own_tickets"):
                        self.send_json({"success": True, "tickets": [], "restricted": True})
                        return

                    cursor.execute("""
                        SELECT * FROM tickets
                        WHERE submitted_by_id = ?
                        ORDER BY id DESC
                    """, (current_user["user_id"],))
                else:
                    # Prioritized Ticket Queue: Critical > High > Medium > Low
                    cursor.execute("""
                        SELECT * FROM tickets
                        ORDER BY 
                            CASE priority
                                WHEN 'Critical' THEN 1
                                WHEN 'High' THEN 2
                                WHEN 'Medium' THEN 3
                                WHEN 'Low' THEN 4
                                ELSE 5
                            END ASC,
                            CASE status
                                WHEN 'Open' THEN 1
                                WHEN 'In Triage' THEN 2
                                WHEN 'In Progress' THEN 3
                                WHEN 'Resolved' THEN 4
                                WHEN 'Closed' THEN 5
                                ELSE 6
                            END ASC,
                            id DESC
                    """)
                tickets = [dict(t) for t in cursor.fetchall()]
                self.send_json({"success": True, "tickets": tickets})
            return

        # Process 4.0: Security & Performance Monitoring (Outcome 5: High Infrastructure Reliability)
        elif path == "/api/monitoring/telemetry":
            total_disk, used_disk, free_disk = shutil.disk_usage(".")
            disk_pct = round((used_disk / total_disk) * 100, 1)

            cpu_percent = psutil.cpu_percent(interval=0.2) if psutil else None
            ram_percent = psutil.virtual_memory().percent if psutil else None

            now_iso = datetime.now().isoformat()
            try:
                with get_db_connection(USER_ROLES_DB_PATH) as uconn:
                    ucur = uconn.cursor()
                    ucur.execute("SELECT COUNT(*) FROM sessions WHERE expires_at > ?", (now_iso,))
                    active_auth_sessions = ucur.fetchone()[0]
            except Exception:
                active_auth_sessions = 0

            active_conns = active_auth_sessions

            with get_db_connection(AUDIT_TICKET_DB_PATH) as conn:
                cursor = conn.cursor()
                cursor.execute("SELECT COUNT(*) FROM tickets WHERE priority='Critical' AND status IN ('Open', 'In Triage')")
                critical_count = cursor.fetchone()[0]

            sys_status = "Optimal"
            if critical_count > 0:
                sys_status = "Attention Required"

            telemetry_data = {
                "cpu_percent": cpu_percent,
                "ram_percent": ram_percent,
                "disk_percent": disk_pct,
                "disk_free_gb": round(free_disk / (1024**3), 1),
                "disk_total_gb": round(total_disk / (1024**3), 1),
                "active_connections": active_conns,
                "system_status": sys_status,
                "critical_tickets_count": critical_count,
                "timestamp": datetime.now().strftime("%H:%M:%S")
            }
            self.send_json({"success": True, "telemetry": telemetry_data})
            return

        # Outcome 3: Proactive Threat Prevention (Aging accounts & Inactive Alerts)
        elif path == "/api/monitoring/alerts":
            alerts = []
            
            with get_db_connection(USER_ROLES_DB_PATH) as conn:
                cursor = conn.cursor()
                # Check Aging accounts
                cursor.execute("SELECT COUNT(*), GROUP_CONCAT(username) FROM users WHERE status = 'Aging'")
                aging_count, aging_names = cursor.fetchone()
                if aging_count and aging_count > 0:
                    alerts.append({
                        "id": "ALERT-AGE-01",
                        "severity": "Warning",
                        "category": "Inactive Accounts",
                        "title": f"{aging_count} Inactive / Aging Account(s) Detected",
                        "message": f"Accounts exceeding 90-day threshold: {aging_names}. Proactive Threat Prevention enforces credential rotation or suspension.",
                        "timestamp": datetime.now().strftime("%Y-%m-%d %H:%M:%S")
                    })

                # Check pending Credential Rotations
                cursor.execute("SELECT COUNT(*) FROM users WHERE must_rotate_password = 1")
                rot_count = cursor.fetchone()[0]
                if rot_count > 0:
                    alerts.append({
                        "id": "ALERT-CRED-ROT",
                        "severity": "Warning",
                        "category": "Credential Rotation",
                        "title": f"{rot_count} Profile(s) Require Credential Rotation",
                        "message": "Enforced password renewal policy active for orphaned or stale accounts.",
                        "timestamp": datetime.now().strftime("%Y-%m-%d %H:%M:%S")
                    })

                # Check pending Student Registrations awaiting Admin/IT Staff Confirmation
                cursor.execute("SELECT COUNT(*), GROUP_CONCAT(username) FROM users WHERE status = 'Pending Approval'")
                pending_count, pending_names = cursor.fetchone()
                if pending_count and pending_count > 0:
                    alerts.append({
                        "id": "ALERT-REG-PENDING",
                        "severity": "Warning",
                        "category": "Student Registration",
                        "title": f"{pending_count} Student Registration(s) Awaiting Confirmation",
                        "message": f"New student accounts requiring IT verification: {pending_names}. Approve or reject in User Directory.",
                        "timestamp": datetime.now().strftime("%Y-%m-%d %H:%M:%S")
                    })

            # Check critical unassigned incidents
            with get_db_connection(AUDIT_TICKET_DB_PATH) as conn:
                cursor = conn.cursor()
                cursor.execute("SELECT COUNT(*), ticket_code, title FROM tickets WHERE priority='Critical' AND status='Open'")
                crit_row = cursor.fetchone()
                if crit_row and crit_row[0] > 0:
                    alerts.append({
                        "id": "ALERT-CRIT-02",
                        "severity": "Critical",
                        "category": "Incident Queue",
                        "title": f"Critical Ticket Pending Triage: {crit_row[1]}",
                        "message": f"{crit_row[2]} requires immediate triage and dispatch.",
                        "timestamp": datetime.now().strftime("%Y-%m-%d %H:%M:%S")
                    })

                # Check recent blocked forbidden website attempts (Threat Detections)
                cursor.execute("""
                    SELECT id, actor_username, details, timestamp 
                    FROM audit_logs 
                    WHERE event_type = 'WEB_FILTER_BLOCKED' 
                    ORDER BY id DESC LIMIT 25
                """)
                blocked_rows = cursor.fetchall()
                for brow in blocked_rows:
                    alerts.append({
                        "id": f"ALERT-NET-BLOCK-{brow['id']}",
                        "severity": "Critical",
                        "category": "Firewall Violation",
                        "title": f"Security Alert: Blocked Forbidden Site by {brow['actor_username']}",
                        "message": brow['details'],
                        "timestamp": brow['timestamp']
                    })

            total_disk, used_disk, free_disk = shutil.disk_usage(".")
            disk_pct = round((used_disk / total_disk) * 100, 1)
            if disk_pct > 80:
                alerts.append({
                    "id": "ALERT-DISK-03",
                    "severity": "Warning",
                    "category": "Storage Telemetry",
                    "title": "High Disk Volume Utilization",
                    "message": f"Primary volume capacity at {disk_pct}%. Rapid recovery snapshots available.",
                    "timestamp": datetime.now().strftime("%Y-%m-%d %H:%M:%S")
                })

            self.send_json({"success": True, "alerts": alerts})
            return

        elif path == "/api/monitoring/maintenance":
            with get_db_connection(AUDIT_TICKET_DB_PATH) as conn:
                cursor = conn.cursor()
                cursor.execute("SELECT * FROM maintenance_tasks ORDER BY id DESC")
                tasks = [dict(t) for t in cursor.fetchall()]
                self.send_json({"success": True, "maintenance_tasks": tasks})
            return

        # Outcome 4: Audited Trail of Permission & System Changes
        elif path == "/api/monitoring/permission-audit-trail":
            with get_db_connection(AUDIT_TICKET_DB_PATH) as conn:
                cursor = conn.cursor()
                cursor.execute("""
                    SELECT * FROM audit_logs 
                    WHERE event_type IN ('PERMISSION_CHANGE', 'RBAC_POLICY_UPDATE', 'FIREWALL_CHANGE', 'LIFECYCLE_STATUS_CHANGE', 'AUTH_DENIED')
                    ORDER BY id DESC LIMIT 30
                """)
                logs = [dict(l) for l in cursor.fetchall()]
                self.send_json({"success": True, "permission_audits": logs})
            return

        elif path == "/api/monitoring/audit-logs":
            with get_db_connection(AUDIT_TICKET_DB_PATH) as conn:
                cursor = conn.cursor()
                try:
                    limit = min(200, max(1, int(query_params.get("limit", [50])[0])))
                except ValueError:
                    self.send_error_json("Limit must be an integer")
                    return
                cursor.execute("SELECT * FROM audit_logs ORDER BY id DESC LIMIT ?", (limit,))
                logs = [dict(l) for l in cursor.fetchall()]
                for entry in logs:
                    if entry["event_type"] == "HIGH_RESOURCE_USAGE":
                        show_telemetry_audit_actor(entry)
                self.send_json({"success": True, "audit_logs": logs})
            return

        # Outcome 6: Optimized IT Operations (Firewall & Server Config)
        elif path == "/api/operations/firewall":
            with get_db_connection(AUDIT_TICKET_DB_PATH) as conn:
                cursor = conn.cursor()
                cursor.execute("SELECT * FROM firewall_rules ORDER BY id ASC")
                rules = [dict(r) for r in cursor.fetchall()]
                self.send_json({"success": True, "firewall_rules": rules})
            return

        elif path == "/api/operations/server-config":
            with get_db_connection(AUDIT_TICKET_DB_PATH) as conn:
                cursor = conn.cursor()
                cursor.execute("SELECT * FROM server_config ORDER BY category, key")
                configs = [
                    {**dict(row), "description": RUNTIME_SETTINGS[row["key"]][2]}
                    for row in cursor.fetchall() if row["key"] in RUNTIME_SETTINGS
                ]
                self.send_json({"success": True, "server_configs": configs})
            return

        # Client-Side Student Workstations Telemetry (Outcome 5 & Client Agent)
        elif path == "/api/telemetry/student-workstations":
            if not current_user:
                self.send_error_json("Authentication required", 401)
                return
            query = "SELECT * FROM student_pc_telemetry"
            params = ()
            staff_view = has_staff_permission(current_user, "can_view_telemetry")
            if not staff_view:
                if current_user["role"] != "Student":
                    self.send_error_json("Permission denied", 403)
                    return
                query += """
                    WHERE student_username = ?
                       OR (hostname = ? COLLATE NOCASE AND ip_address IN ('127.0.0.1', '::1'))
                """
                params = (current_user["username"], os.environ.get("SYSAD_LOCAL_WORKSTATION", ""))
            with get_db_connection(AUDIT_TICKET_DB_PATH) as conn:
                rows = [dict(row) for row in conn.execute(query + " ORDER BY last_heartbeat DESC", params)]
            now = datetime.now()
            with get_db_connection(USER_ROLES_DB_PATH) as conn:
                sessions = active_portal_sessions(conn, now)
            signed_in_students = {session["username"] for session in sessions if session["role"] == "Student"}
            local_user = latest_local_portal_user(sessions)
            visible_rows = []
            for row in rows:
                launcher_workstation = is_launcher_workstation(row["hostname"], row["ip_address"])
                if launcher_workstation:
                    row["signed_in_username"] = local_user["username"] if local_user else None
                    row["signed_in_role"] = local_user["role"] if local_user else None
                    row["student_username"] = local_user["username"] if local_user and local_user["role"] == "Student" else ""
                has_active_user = bool(local_user) if launcher_workstation else row["student_username"] in signed_in_students
                if not staff_view and row["student_username"] != current_user["username"]:
                    continue
                row.pop("mac_address", None)
                heartbeat_age = telemetry_heartbeat_age(row["last_heartbeat"], now)
                row["seconds_ago"] = int(heartbeat_age) if math.isfinite(heartbeat_age) else None
                if not has_active_user:
                    row["status"] = "INACTIVE"
                else:
                    row["status"] = "ONLINE" if heartbeat_age <= TELEMETRY_HEARTBEAT_TIMEOUT_SECONDS else "OFFLINE"
                visible_rows.append(row)

            self.send_json({"success": True, "workstations": visible_rows})
            return

        # Query User Web Filter Violations (for Student Security Notice & Incident Ledger)
        elif path == "/api/network/user-violations":
            if not current_user:
                self.send_error_json("Unauthorized", 401)
                return

            with get_db_connection(AUDIT_TICKET_DB_PATH) as conn:
                cursor = conn.cursor()
                cursor.execute("""
                    SELECT id, event_type, actor_role, details, ip_address, timestamp 
                    FROM audit_logs 
                    WHERE event_type = 'WEB_FILTER_BLOCKED' AND actor_username = ?
                    ORDER BY id DESC
                """, (current_user["username"],))
                rows = cursor.fetchall()

            violations = []
            for r in rows:
                item = dict(r)
                details_text = item.get("details", "")

                # Extract target domain, category, and policy rule from details
                target_match = re.search(r"Target ['\"]([^'\"]+)['\"]", details_text)
                cat_match = re.search(r"\(Category: ([^)]+)\)", details_text)
                rule_match = re.search(r"(FW-RULE-\d+)", details_text)

                item["target"] = target_match.group(1) if target_match else "Restricted Target"
                item["category"] = cat_match.group(1) if cat_match else "Policy Violation"
                item["policy_rule"] = rule_match.group(1) if rule_match else "FW-RULE-06"
                violations.append(item)

            self.send_json({
                "success": True,
                "violations": violations,
                "count": len(violations)
            })
            return

        # Query Forbidden Websites List (Admin URL Filter Management)
        elif path == "/api/network/forbidden-urls":
            with get_db_connection(AUDIT_TICKET_DB_PATH) as conn:
                cursor = conn.cursor()
                cursor.execute("SELECT * FROM forbidden_websites ORDER BY id DESC")
                rules = [dict(r) for r in cursor.fetchall()]
            self.send_json({"success": True, "rules": rules})
            return

        # Active Authenticated Sessions List (Admin / IT Staff Governance)
        elif path == "/api/auth/active-sessions":
            if not has_staff_permission(current_user, "can_manage_users"):
                self.send_error_json("Unauthorized: Administrator or IT Staff privileges required", 403)
                return

            with get_db_connection(USER_ROLES_DB_PATH) as conn:
                cursor = conn.cursor()
                cursor.execute("""
                    SELECT s.token, s.user_id, s.username, s.role, s.created_at, s.expires_at,
                           u.full_name, u.department, u.status as account_status
                    FROM sessions s
                    JOIN users u ON s.user_id = u.id
                    WHERE (? = 'Administrator' OR u.role != 'Administrator')
                    ORDER BY s.created_at DESC
                """, (current_user["role"],))
                rows = [dict(r) for r in cursor.fetchall()]

            now_iso = datetime.now().isoformat()
            for r in rows:
                r["is_active"] = r["expires_at"] > now_iso and r["account_status"] in ("Active", "Aging")
                raw_token = r.pop("token")
                r["session_reference"] = session_reference(raw_token)
                r["is_current"] = raw_token == token
                r["token_masked"] = f"{raw_token[:12]}…{raw_token[-6:]}" if len(raw_token) > 24 else "••••"

            self.send_json({"success": True, "sessions": rows})
            return

        self.send_error_json(f"Endpoint not found: {path}", 404)

    def handle_user_permissions_update(self, current_user, body):
        username = body.get("username")
        if not username:
            self.send_error_json("Missing target username")
            return

        with get_db_connection(USER_ROLES_DB_PATH) as conn:
            cursor = conn.cursor()
            cursor.execute("SELECT id, username, full_name, role FROM users WHERE username = ?", (username,))
            target_user = cursor.fetchone()
            if not target_user:
                self.send_error_json(f"Target account '{username}' not found", 404)
                return

            fields = [
                "can_submit_tickets", "can_view_own_tickets", "can_manage_users",
                "can_triage_tickets", "can_view_telemetry", "can_manage_backups",
                "can_manage_firewall", "can_view_audit_logs"
            ]

            cursor.execute("SELECT * FROM roles WHERE role_name = ?", (target_user["role"],))
            role_defaults = dict(cursor.fetchone() or {})

            now_str = datetime.now().isoformat()
            perm_values = {"updated_at": now_str}
            changes_desc = []
            for f in fields:
                val = 1 if body.get(f, role_defaults.get(f, 0)) else 0
                perm_values[f] = val
                changes_desc.append(f"{f}={val}")

            cursor.execute("""
                INSERT INTO user_permissions (user_id, username, can_submit_tickets, can_view_own_tickets, can_manage_users,
                                             can_triage_tickets, can_view_telemetry, can_manage_backups,
                                             can_manage_firewall, can_view_audit_logs, updated_at)
                VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
                ON CONFLICT(user_id) DO UPDATE SET
                    username = excluded.username,
                    can_submit_tickets = excluded.can_submit_tickets,
                    can_view_own_tickets = excluded.can_view_own_tickets,
                    can_manage_users = excluded.can_manage_users,
                    can_triage_tickets = excluded.can_triage_tickets,
                    can_view_telemetry = excluded.can_view_telemetry,
                    can_manage_backups = excluded.can_manage_backups,
                    can_manage_firewall = excluded.can_manage_firewall,
                    can_view_audit_logs = excluded.can_view_audit_logs,
                    updated_at = excluded.updated_at
            """, (
                target_user["id"], target_user["username"],
                perm_values["can_submit_tickets"], perm_values["can_view_own_tickets"], perm_values["can_manage_users"],
                perm_values["can_triage_tickets"], perm_values["can_view_telemetry"], perm_values["can_manage_backups"],
                perm_values["can_manage_firewall"], perm_values["can_view_audit_logs"],
                now_str
            ))
            conn.commit()

        log_audit_event("PERMISSION_CHANGE", current_user["username"], current_user["role"],
                        f"Granular single-account policy enforced on student '{target_user['username']}': {', '.join(changes_desc)}")

        self.send_json({
            "success": True,
            "message": f"Single-account policy enforced successfully for '{target_user['username']}'"
        })

    def handle_user_permissions_reset(self, current_user, username):
        with get_db_connection(USER_ROLES_DB_PATH) as conn:
            cursor = conn.cursor()
            cursor.execute("SELECT id FROM users WHERE username = ?", (username,))
            u = cursor.fetchone()
            if u:
                cursor.execute("DELETE FROM user_permissions WHERE user_id = ?", (u["id"],))
                conn.commit()

        log_audit_event("PERMISSION_CHANGE", current_user["username"], current_user["role"],
                        f"Reverted single student account '{username}' permissions to default Student role policy")
        self.send_json({
            "success": True,
            "message": f"Permissions for '{username}' successfully reset to Student role defaults"
        })

    # -------------------------------------------------------------
    # POST Request Dispatcher
    # -------------------------------------------------------------
    def do_POST(self):
        if self.handle_absolute_browser_request():
            return
        parsed_url = urllib.parse.urlparse(self.path)
        path = parsed_url.path
        if path == BROWSER_BLOCK_PATH and not self.allow_browser_extension():
            return
        try:
            body = self.read_json_body()
        except (ValueError, UnicodeError):
            self.send_json({"error": "Request body must be a valid JSON object"}, 400,
                           headers=BROWSER_EXTENSION_HEADERS if path == BROWSER_BLOCK_PATH else None)
            return
        if path == BROWSER_BLOCK_PATH:
            self.record_browser_block(body)
            return
        token = self.get_auth_token()
        current_user = get_session_user(token, self.client_address[0])
        if current_user and current_user["must_rotate_password"] and path not in (
            "/api/auth/login", "/api/auth/logout", "/api/auth/password-update", "/api/auth/register-student",
            "/api/auth/reset-password"
        ):
            self.send_error_json("Update your password before continuing.", 403)
            return
        permission = WRITE_PERMISSIONS.get(path)
        if permission and not has_staff_permission(current_user, permission):
            self.send_error_json("Permission denied", 403)
            return

        # ---------------------------------------------------------
        # Process 1.0: RBAC Policy Engine
        # ---------------------------------------------------------
        if path == "/api/auth/login":
            username = body.get("username", "").strip()
            password = body.get("password", "")

            if not username or not password:
                self.send_error_json("Username and password are required")
                return

            with get_db_connection(USER_ROLES_DB_PATH) as conn:
                conn.execute("BEGIN IMMEDIATE")
                cursor = conn.cursor()
                cursor.execute("SELECT * FROM users WHERE username = ?", (username,))
                user_row = cursor.fetchone()

                if not user_row:
                    log_audit_event("AUTH_FAILED", username, "Unknown", "Failed login: Identity not found in User & Roles DB")
                    self.send_error_json("Invalid credentials", 401)
                    return

                # Proactive Threat Prevention: Deny Suspended/Orphaned Accounts
                if user_row["status"] == "Suspended":
                    log_audit_event("AUTH_DENIED", username, user_row["role"], "Access denied: Account lifecycle status is Suspended")
                    self.send_error_json("Access Denied: Your account has been suspended by IT Administration.", 403)
                    return

                # Deny Accounts Pending Approval by IT Staff / Administrator
                if user_row["status"] == "Pending Approval":
                    log_audit_event("AUTH_PENDING", username, user_row["role"], "Login blocked: Student registration pending IT confirmation")
                    self.send_error_json("Registration Pending: Your student account is awaiting confirmation from IT Staff or Administrator. Please check back shortly.", 403)
                    return

                # Retrieve max_failed_logins policy from server_config (Outcome 6: Optimized IT Operations)
                max_failed_logins = 5
                timeout_mins = 60
                rotation_days = 90
                try:
                    with get_db_connection(AUDIT_TICKET_DB_PATH) as cfg_conn:
                        cfg_cur = cfg_conn.cursor()
                        cfg_cur.execute("SELECT key, value FROM server_config")
                        for k, val in cfg_cur.fetchall():
                            if k not in RUNTIME_SETTINGS or not val.strip().isdigit():
                                continue
                            number = int(val)
                            minimum, maximum, _ = RUNTIME_SETTINGS[k]
                            if not minimum <= number <= maximum:
                                continue
                            if k == "max_failed_logins":
                                max_failed_logins = number
                            elif k == "session_timeout_minutes":
                                timeout_mins = number
                            elif k == "credential_rotation_days":
                                rotation_days = number
                except Exception:
                    pass

                hashed = hash_password(password)
                if user_row["password_hash"] != hashed:
                    current_failed = (user_row["failed_attempts"] or 0) + 1
                    
                    if current_failed >= max_failed_logins:
                        # Lock out account: transition status to Suspended and kill sessions
                        cursor.execute("""
                            UPDATE users 
                            SET status = 'Suspended', failed_attempts = ? 
                            WHERE id = ?
                        """, (current_failed, user_row["id"]))
                        cursor.execute("DELETE FROM sessions WHERE user_id = ?", (user_row["id"],))
                        conn.commit()

                        log_audit_event("ACCOUNT_LOCKOUT", username, user_row["role"],
                                        f"Account locked: Exceeded {max_failed_logins} failed login attempts (Brute-force protection: max_failed_logins policy enforced).")

                        self.send_error_json(
                            f"Account Locked: You have exceeded the maximum allowed failed login attempts ({max_failed_logins}). Your account has been suspended for security. Please contact IT Administration.",
                            403
                        )
                        return
                    else:
                        cursor.execute("UPDATE users SET failed_attempts = ? WHERE id = ?", (current_failed, user_row["id"]))
                        conn.commit()

                        remaining = max_failed_logins - current_failed
                        log_audit_event("AUTH_FAILED", username, user_row["role"],
                                        f"Failed login attempt ({current_failed}/{max_failed_logins}): Password mismatch")
                        self.send_error_json(f"Invalid credentials. Warning: {remaining} attempt(s) remaining before account lockout.", 401)
                        return

                # Password matched!
                # Issue Token & Enforce RBAC
                new_token = f"SYSAD-TOKEN-{uuid.uuid4().hex}"
                now = datetime.now()
                now_str = now.isoformat()
                expires_str = (now + timedelta(minutes=timeout_mins)).isoformat()
                rotation_cutoff = (now - timedelta(days=rotation_days)).isoformat()
                password_date = user_row["password_changed_at"] or user_row["created_at"]
                rotation_notice = (
                    user_row["status"] == "Aging" or bool(user_row["must_rotate_password"])
                    or password_date < rotation_cutoff
                )

                cursor.execute("""
                    INSERT INTO sessions (token, user_id, username, role, created_at, expires_at, client_is_local)
                    VALUES (?, ?, ?, ?, ?, ?, ?)
                """, (new_token, user_row["id"], user_row["username"], user_row["role"], now_str, expires_str,
                      int(ipaddress.ip_address(self.client_address[0]).is_loopback)))

                cursor.execute(
                    "UPDATE users SET failed_attempts = 0, last_login = ?, must_rotate_password = ? WHERE id = ?",
                    (now_str, int(rotation_notice), user_row["id"])
                )
                conn.commit()

            log_audit_event("AUTH_SUCCESS", user_row["username"], user_row["role"], f"Session established with token {new_token[:15]}...")

            user_data = get_session_user(new_token)
            self.send_json({
                "success": True,
                "message": "Authentication successful",
                "token": new_token,
                "user": user_data,
                "requires_credential_rotation": rotation_notice
            }, headers={"Set-Cookie": f"token={new_token}; Path=/; SameSite=Lax; HttpOnly"})
            return

        # Student Self-Registration (Process 1.0 Account Lifecycle)
        elif path == "/api/auth/register-student":
            full_name = body.get("full_name", "").strip()
            username = body.get("username", "").strip().lower()
            email = body.get("email", "").strip().lower()
            password = body.get("password", "").strip()
            department = body.get("department", "Information Technology").strip()
            year_level = body.get("year_level", "1st Year").strip()

            if not full_name:
                self.send_error_json("Full Name is required", 400)
                return
            if not username:
                self.send_error_json("Username is required", 400)
                return
            if not email:
                email = f"{username}@campus.edu"
            if not year_level:
                year_level = "1st Year"
            if len(password) < 6:
                self.send_error_json("Password must be at least 6 characters", 400)
                return

            role = "Student"  # strictly locked to Student role for self-registration

            try:
                with get_db_connection(USER_ROLES_DB_PATH) as conn:
                    cursor = conn.cursor()
                    cursor.execute("SELECT id FROM users WHERE username = ?", (username,))
                    if cursor.fetchone():
                        self.send_error_json("Username already registered. Please choose another username.", 409)
                        return

                    now_str = datetime.now().isoformat()
                    # Registration starts in 'Pending Approval' status awaiting Admin or IT Staff confirmation
                    cursor.execute("""
                        INSERT INTO users (username, password_hash, full_name, email, role, status, department, year_level, last_login, created_at, password_changed_at, must_rotate_password)
                        VALUES (?, ?, ?, ?, ?, 'Pending Approval', ?, ?, ?, ?, ?, 0)
                    """, (username, hash_password(password), full_name, email, role, department, year_level, now_str, now_str, now_str))
                    new_user_id = cursor.lastrowid
                    conn.commit()

                # Audit logging
                log_audit_event("STUDENT_REGISTRATION_SUBMITTED", username, "Student",
                                f"New student account registered: {full_name} ({department}, {year_level}, {email}). Awaiting IT Staff / Administrator approval.")

                self.send_json({
                    "success": True,
                    "requires_approval": True,
                    "message": f"Registration submitted for {full_name}! Your student account is pending confirmation by IT Staff or Administrator. You will be able to log in once approved.",
                    "username": username
                })
            except Exception as e:
                self.send_error_json(f"Registration failed: {str(e)}", 500)
            return

        elif path == "/api/auth/logout":
            if token:
                with get_db_connection(USER_ROLES_DB_PATH) as conn:
                    cursor = conn.cursor()
                    cursor.execute("DELETE FROM sessions WHERE token = ?", (token,))
                    conn.commit()
                if current_user:
                    log_audit_event("AUTH_LOGOUT", current_user["username"], current_user["role"], "User logged out")
            self.send_json({"success": True, "message": "Logged out successfully"},
                           headers={"Set-Cookie": "token=; Path=/; Expires=Thu, 01 Jan 1970 00:00:00 GMT"})
            return

        elif path == "/api/auth/reset-password":
            username = body.get("username", "")
            code = body.get("code", "")
            new_password = body.get("new_password", "")
            if not isinstance(new_password, str) or not 6 <= len(new_password) <= 128:
                self.send_error_json("New password must be between 6 and 128 characters.")
                return
            invalid_message = "Invalid or expired recovery code. Ask IT for a new one."
            if not isinstance(username, str) or not isinstance(code, str) or not re.fullmatch(r"[0-9]{6}", code.strip()):
                self.send_error_json(invalid_message)
                return

            with get_db_connection(USER_ROLES_DB_PATH) as conn:
                conn.execute("BEGIN IMMEDIATE")
                now = datetime.now().isoformat()
                account = conn.execute("""
                    SELECT u.id, u.username, u.role, u.password_hash, c.code_hash, c.failed_attempts
                    FROM users u JOIN password_reset_codes c ON c.user_id = u.id
                    WHERE u.username = ? AND u.status IN ('Active', 'Aging') AND c.expires_at > ?
                """, (username.strip(), now)).fetchone()
                if not account:
                    self.send_error_json(invalid_message)
                    return
                salt, separator, _ = account["code_hash"].partition(":")
                if not separator or not hmac.compare_digest(account["code_hash"], hash_recovery_code(code.strip(), salt)):
                    attempts = account["failed_attempts"] + 1
                    if attempts >= PASSWORD_RESET_MAX_ATTEMPTS:
                        conn.execute("DELETE FROM password_reset_codes WHERE user_id = ?", (account["id"],))
                    else:
                        conn.execute("UPDATE password_reset_codes SET failed_attempts = ? WHERE user_id = ?",
                                     (attempts, account["id"]))
                    conn.commit()
                    self.send_error_json(invalid_message)
                    return
                new_hash = hash_password(new_password)
                if hmac.compare_digest(account["password_hash"], new_hash):
                    self.send_error_json("Choose a password different from your previous password.")
                    return

                conn.execute("""
                    UPDATE users SET password_hash = ?, password_changed_at = ?,
                                     must_rotate_password = 0, failed_attempts = 0,
                                     status = CASE WHEN status = 'Aging' THEN 'Active' ELSE status END
                    WHERE id = ?
                """, (new_hash, now, account["id"]))
                conn.execute("DELETE FROM password_reset_codes WHERE user_id = ?", (account["id"],))
                conn.execute("DELETE FROM sessions WHERE user_id = ?", (account["id"],))

            log_audit_event("PASSWORD_RESET_COMPLETED", account["username"], account["role"],
                            "Password reset using a one-time recovery code.", self.client_address[0])
            self.send_json({"success": True, "message": "Password reset. Sign in with your new password."})
            return

        elif path == "/api/auth/password-update":
            if not current_user:
                self.send_error_json("Unauthorized", 401)
                return

            old_pass = body.get("old_password", "")
            new_pass = body.get("new_password", "")

            if not isinstance(old_pass, str) or not isinstance(new_pass, str) or len(new_pass) < 6:
                self.send_error_json("New password must be at least 6 characters long")
                return
            if old_pass == new_pass:
                self.send_error_json("Choose a password different from your current password")
                return

            with get_db_connection(USER_ROLES_DB_PATH) as conn:
                conn.execute("BEGIN IMMEDIATE")
                cursor = conn.cursor()
                cursor.execute("SELECT password_hash FROM users WHERE id = ?", (current_user["user_id"],))
                current_hash = cursor.fetchone()[0]

                if current_hash != hash_password(old_pass):
                    self.send_error_json("Existing password incorrect", 400)
                    return

                new_hashed = hash_password(new_pass)
                now_str = datetime.now().isoformat()
                # Clear must_rotate_password on successful rotation
                cursor.execute("""
                    UPDATE users 
                    SET password_hash = ?, password_changed_at = ?, must_rotate_password = 0,
                        status = CASE WHEN status = 'Aging' THEN 'Active' ELSE status END
                    WHERE id = ?
                """, (new_hashed, now_str, current_user["user_id"]))
                cursor.execute("DELETE FROM sessions WHERE user_id = ? AND token != ?", (current_user["user_id"], token))
                cursor.execute("DELETE FROM password_reset_codes WHERE user_id = ?", (current_user["user_id"],))
                conn.commit()

            log_audit_event("CREDENTIAL_ROTATION", current_user["username"], current_user["role"], "Credential rotated and password hash updated")
            self.send_json({"success": True, "message": "Password successfully updated. Credential rotation recorded."})
            return

        elif path == "/api/rbac/roles/update":
            # Outcome 2: Enhanced Network Security & Define Roles
            if not current_user or current_user["role"] not in ["Administrator"]:
                log_audit_event("UNAUTHORIZED_ACCESS_ATTEMPT", current_user["username"] if current_user else "Anon", "Forbidden", "Denied unauthorized RBAC policy change attempt")
                self.send_error_json("Unauthorized: Administrator privilege required to modify RBAC policy", 403)
                return

            # Support single account updates sent to roles/update as fallback
            if body.get("username"):
                if body.get("reset"):
                    return self.handle_user_permissions_reset(current_user, body.get("username"))
                return self.handle_user_permissions_update(current_user, body)

            role_name = body.get("role_name")
            if role_name not in SUPPORTED_ROLES:
                self.send_error_json("Choose a supported role")
                return

            fields = [
                "can_submit_tickets", "can_view_own_tickets", "can_manage_users",
                "can_triage_tickets", "can_view_telemetry", "can_manage_backups",
                "can_manage_firewall", "can_view_audit_logs"
            ]

            updates = []
            vals = []
            changes_desc = []
            for f in fields:
                if f in body:
                    val = 1 if body[f] else 0
                    updates.append(f"{f} = ?")
                    vals.append(val)
                    changes_desc.append(f"{f}={val}")

            if updates:
                vals.append(role_name)
                with get_db_connection(USER_ROLES_DB_PATH) as conn:
                    cursor = conn.cursor()
                    cursor.execute(f"UPDATE roles SET {', '.join(updates)} WHERE role_name = ?", vals)
                    conn.commit()

                # Outcome 4: Log detailed permission change to Audit DB for troubleshooting
                log_audit_event("PERMISSION_CHANGE", current_user["username"], current_user["role"], 
                                f"Granular permission update on role '{role_name}': {', '.join(changes_desc)}")

            self.send_json({"success": True, "message": f"Granular permissions updated for role '{role_name}'"})
            return

        elif path == "/api/rbac/user-permissions/update":
            # Granular Single Account Enforcement (Enforce Role for Student on Single Accounts)
            if not current_user or current_user["role"] not in ["Administrator"]:
                log_audit_event("UNAUTHORIZED_ACCESS_ATTEMPT", current_user["username"] if current_user else "Anon", "Forbidden", "Denied unauthorized single-account RBAC policy change attempt")
                self.send_error_json("Unauthorized: Administrator privilege required to modify single-account permissions", 403)
                return

            return self.handle_user_permissions_update(current_user, body)

        elif path == "/api/rbac/user-permissions/reset" or path == "/api/rbac/roles/reset":
            if not current_user or current_user["role"] not in ["Administrator"]:
                self.send_error_json("Unauthorized", 403)
                return

            username = body.get("username")
            if not username:
                self.send_error_json("Missing target username")
                return

            return self.handle_user_permissions_reset(current_user, username)

        # ---------------------------------------------------------
        # Process 2.0: Identity Directory Manager (Outcome 1: Automated Account Management)
        # ---------------------------------------------------------
        elif path == "/api/directory/issue-password-reset":
            user_id = body.get("user_id")
            if type(user_id) is not int or user_id < 1:
                self.send_error_json("A valid user ID is required.")
                return

            with get_db_connection(USER_ROLES_DB_PATH) as conn:
                conn.execute("BEGIN IMMEDIATE")
                target = conn.execute("SELECT username, role, status FROM users WHERE id = ?", (user_id,)).fetchone()
                if not target:
                    self.send_error_json("Account not found.", 404)
                    return
                if user_id == current_user["user_id"] or (
                    current_user["role"] == "IT Staff" and target["role"] != "Student"
                ):
                    self.send_error_json("You cannot issue a recovery code for this account.", 403)
                    return
                if target["status"] not in ("Active", "Aging"):
                    self.send_error_json("The account must be active or aging before issuing a recovery code.", 409)
                    return

                previous = conn.execute("SELECT code_hash FROM password_reset_codes WHERE user_id = ?", (user_id,)).fetchone()
                previous_hash = previous["code_hash"] if previous else ""
                salt = previous_hash.split(":", 1)[0] if ":" in previous_hash else secrets.token_hex(16)
                while True:
                    code = f"{secrets.randbelow(1_000_000):06d}"
                    code_hash = hash_recovery_code(code, salt)
                    if code_hash != previous_hash:
                        break
                expires_at = (datetime.now() + timedelta(minutes=PASSWORD_RESET_EXPIRY_MINUTES)).isoformat()
                conn.execute("""
                    INSERT INTO password_reset_codes (user_id, code_hash, expires_at)
                    VALUES (?, ?, ?)
                    ON CONFLICT(user_id) DO UPDATE SET code_hash = excluded.code_hash,
                                                      expires_at = excluded.expires_at,
                                                      failed_attempts = 0
                """, (user_id, code_hash, expires_at))

            log_audit_event("PASSWORD_RESET_ISSUED", current_user["username"], current_user["role"],
                            f"Issued a one-time recovery code for '{target['username']}'.", self.client_address[0])
            self.send_json({"success": True, "code": code, "expires_in_minutes": PASSWORD_RESET_EXPIRY_MINUTES},
                           headers={"Cache-Control": "no-store"})
            return

        elif path == "/api/directory/provision":
            if not current_user or current_user["role"] not in ["IT Staff", "Administrator"]:
                self.send_error_json("Unauthorized: Privileged role required", 403)
                return

            username = body.get("username", "").strip()
            full_name = body.get("full_name", "").strip()
            email = body.get("email", "").strip()
            role = body.get("role", "Student")
            department = body.get("department", "General")
            password = body.get("password", "Welcome2026!")

            if not username or not full_name or not email:
                self.send_error_json("Username, Full Name, and Email are required")
                return
            if role not in SUPPORTED_ROLES:
                self.send_error_json("Choose an existing role")
                return
            if current_user["role"] != "Administrator" and role in STAFF_ROLES:
                self.send_error_json("Only an Administrator may provision staff accounts", 403)
                return

            try:
                with get_db_connection(USER_ROLES_DB_PATH) as conn:
                    cursor = conn.cursor()
                    now_str = datetime.now().isoformat()
                    cursor.execute("""
                        INSERT INTO users (username, password_hash, full_name, email, role, status, department, last_login, created_at, password_changed_at, must_rotate_password)
                        VALUES (?, ?, ?, ?, ?, 'Active', ?, ?, ?, ?, 0)
                    """, (username, hash_password(password), full_name, email, role, department, now_str, now_str, now_str))
                    conn.commit()
            except sqlite3.IntegrityError:
                self.send_error_json(f"Username '{username}' already exists in directory")
                return

            log_audit_event("PROVISIONING", current_user["username"], current_user["role"], 
                            f"Automated account provisioning: {username} ({full_name}) as {role}")
            self.send_json({"success": True, "message": f"Account '{username}' successfully provisioned as {role}"})
            return

        # Outcome 1: Automated Batch Onboarding Workflow
        elif path == "/api/directory/batch-onboard":
            if not current_user or current_user["role"] not in ["IT Staff", "Administrator"]:
                self.send_error_json("Unauthorized", 403)
                return

            cohort_name = body.get("cohort", "CS2026_Lab_Group")
            count = body.get("count", 5)
            if not isinstance(cohort_name, str) or not cohort_name.strip() or type(count) is not int or not 1 <= count <= 100:
                self.send_error_json("Enter a cohort name and a count between 1 and 100")
                return
            created_accounts = []

            with get_db_connection(USER_ROLES_DB_PATH) as conn:
                cursor = conn.cursor()
                now_str = datetime.now().isoformat()
                for i in range(1, count + 1):
                    uid = uuid.uuid4().hex[:10]
                    uname = f"std_{cohort_name.lower()[:6]}_{uid}"
                    fname = f"Cohort Student {uid.upper()}"
                    mail = f"{uname}@campus.edu"
                    cursor.execute("""
                        INSERT INTO users (username, password_hash, full_name, email, role, status, department, last_login, created_at, password_changed_at, must_rotate_password)
                        VALUES (?, ?, ?, ?, 'Student', 'Active', 'Computer Science', ?, ?, ?, 0)
                    """, (uname, hash_password("Cohort2026!"), fname, mail, now_str, now_str, now_str))
                    created_accounts.append(uname)
                conn.commit()

            log_audit_event("BATCH_PROVISIONING", current_user["username"], current_user["role"],
                            f"Automated batch onboarding: Generated {len(created_accounts)} accounts for cohort '{cohort_name}'")

            self.send_json({
                "success": True,
                "message": f"Successfully automated onboarding of {len(created_accounts)} student accounts!",
                "created_accounts": created_accounts
            })
            return

        elif path == "/api/directory/lifecycle-status":
            if not current_user or current_user["role"] not in ["IT Staff", "Administrator"]:
                self.send_error_json("Unauthorized: Privileged role required", 403)
                return

            user_id = body.get("user_id")
            new_status = body.get("status")

            if new_status not in ["Active", "Aging", "Suspended", "Pending Approval"]:
                self.send_error_json("Status must be Active, Aging, Suspended, or Pending Approval")
                return

            with get_db_connection(USER_ROLES_DB_PATH) as conn:
                cursor = conn.cursor()
                cursor.execute("SELECT username, role, status FROM users WHERE id = ?", (user_id,))
                target = cursor.fetchone()
                if not target:
                    self.send_error_json("Target user not found", 404)
                    return

                old_status = target["status"]
                if target["role"] == "Administrator" and (
                    current_user["role"] != "Administrator" or user_id == current_user["user_id"]
                ):
                    self.send_error_json("This administrator status cannot be changed from this account", 403)
                    return
                if new_status == "Active":
                    cursor.execute("UPDATE users SET status = ?, failed_attempts = 0 WHERE id = ?", (new_status, user_id))
                elif new_status == "Aging":
                    cursor.execute("UPDATE users SET status = ?, must_rotate_password = 1 WHERE id = ?", (new_status, user_id))
                else:
                    cursor.execute("UPDATE users SET status = ? WHERE id = ?", (new_status, user_id))
                
                # Proactive Threat Prevention: Revoke all active sessions on suspension or aging
                if new_status in ["Suspended", "Aging", "Pending Approval"]:
                    cursor.execute("DELETE FROM sessions WHERE user_id = ?", (user_id,))
                conn.commit()

            log_audit_event("LIFECYCLE_STATUS_CHANGE", current_user["username"], current_user["role"],
                            f"Changed lifecycle status of '{target['username']}' from '{old_status}' to '{new_status}' (Revoked orphaned sessions)")
            self.send_json({"success": True, "message": f"Status of {target['username']} updated to {new_status}"})
            return

        # Outcome 1: Approve Student Registration (IT Staff / Administrator Confirmation)
        elif path == "/api/directory/approve-student":
            if not current_user or current_user["role"] not in ["IT Staff", "Administrator"]:
                self.send_error_json("Unauthorized: IT Staff or Administrator privileges required", 403)
                return

            user_id = body.get("user_id")
            if not user_id:
                self.send_error_json("User ID is required", 400)
                return

            with get_db_connection(USER_ROLES_DB_PATH) as conn:
                cursor = conn.cursor()
                cursor.execute("SELECT username, full_name, role, status FROM users WHERE id = ?", (user_id,))
                target = cursor.fetchone()
                if not target:
                    self.send_error_json("Student account not found", 404)
                    return
                if target["role"] != "Student" or target["status"] != "Pending Approval":
                    self.send_error_json("Only pending student registrations can be approved", 409)
                    return

                cursor.execute("UPDATE users SET status = 'Active', failed_attempts = 0 WHERE id = ?", (user_id,))
                conn.commit()

            log_audit_event("STUDENT_REGISTRATION_APPROVED", current_user["username"], current_user["role"],
                            f"{current_user['role']} '{current_user['username']}' confirmed & approved student registration for '{target['username']}' ({target['full_name']})")

            self.send_json({
                "success": True,
                "message": f"Student '{target['username']}' ({target['full_name']}) successfully approved and activated!"
            })
            return

        # Outcome 1: Reject Student Registration
        elif path == "/api/directory/reject-student":
            if not current_user or current_user["role"] not in ["IT Staff", "Administrator"]:
                self.send_error_json("Unauthorized: IT Staff or Administrator privileges required", 403)
                return

            user_id = body.get("user_id")
            if not user_id:
                self.send_error_json("User ID is required", 400)
                return

            with get_db_connection(USER_ROLES_DB_PATH) as conn:
                cursor = conn.cursor()
                cursor.execute("SELECT username, full_name, role, status FROM users WHERE id = ?", (user_id,))
                target = cursor.fetchone()
                if not target:
                    self.send_error_json("Student account not found", 404)
                    return
                if target["role"] != "Student" or target["status"] != "Pending Approval":
                    self.send_error_json("Only pending student registrations can be rejected", 409)
                    return

                cursor.execute("DELETE FROM users WHERE id = ?", (user_id,))
                cursor.execute("DELETE FROM sessions WHERE user_id = ?", (user_id,))
                conn.commit()

            log_audit_event("STUDENT_REGISTRATION_REJECTED", current_user["username"], current_user["role"],
                            f"{current_user['role']} '{current_user['username']}' rejected registration for student '{target['username']}' ({target['full_name']})")

            self.send_json({
                "success": True,
                "message": f"Student registration for '{target['username']}' was rejected and removed."
            })
            return

        # Outcome 1: Automated Orphan Account Cleanup
        elif path == "/api/directory/auto-cleanup":
            if not current_user or current_user["role"] not in ["IT Staff", "Administrator"]:
                self.send_error_json("Unauthorized", 403)
                return

            cleanup_threshold = (datetime.now() - timedelta(days=120)).isoformat()
            suspended_list = []

            with get_db_connection(USER_ROLES_DB_PATH) as conn:
                cursor = conn.cursor()
                # Find inactive accounts older than 120 days that are still Active or Aging
                cursor.execute("""
                    SELECT id, username FROM users
                    WHERE COALESCE(last_login, created_at) < ?
                      AND status IN ('Active', 'Aging') AND role = 'Student'
                """, (cleanup_threshold,))
                orphaned = cursor.fetchall()
                for u in orphaned:
                    cursor.execute("UPDATE users SET status = 'Suspended' WHERE id = ?", (u["id"],))
                    cursor.execute("DELETE FROM sessions WHERE user_id = ?", (u["id"],))
                    suspended_list.append(u["username"])
                conn.commit()

            log_audit_event("ORPHAN_CLEANUP", current_user["username"], current_user["role"],
                            f"Automated cleanup: Suspended {len(suspended_list)} orphaned profile(s) inactive >120 days")

            self.send_json({
                "success": True,
                "message": f"Orphan cleanup completed. Automatically suspended {len(suspended_list)} stale profile(s).",
                "suspended_accounts": suspended_list
            })
            return

        elif path == "/api/directory/delete-user":
            if not current_user or current_user["role"] not in ["Administrator"]:
                self.send_error_json("Unauthorized: Only Administrators can delete accounts", 403)
                return

            user_id = body.get("user_id")
            with get_db_connection(USER_ROLES_DB_PATH) as conn:
                cursor = conn.cursor()
                cursor.execute("SELECT username, role FROM users WHERE id = ?", (user_id,))
                target = cursor.fetchone()
                if not target:
                    self.send_error_json("User not found", 404)
                    return
                cursor.execute("DELETE FROM sessions WHERE user_id = ?", (user_id,))
                cursor.execute("DELETE FROM users WHERE id = ?", (user_id,))
                conn.commit()

            log_audit_event("ACCOUNT_DELETION", current_user["username"], current_user["role"],
                            f"Deleted user account: {target['username']} (Role: {target['role']})")
            self.send_json({"success": True, "message": f"User {target['username']} permanently removed"})
            return

        # ---------------------------------------------------------
        # Process 3.0: Troubleshooting Ledger (Outcome 4: Accelerated Incident Resolution)
        # ---------------------------------------------------------
        elif path == "/api/tickets/create":
            if not current_user:
                self.send_error_json("Authentication required to submit ticket", 401)
                return

            # Enforce single account & role RBAC permissions
            perms = current_user.get("permissions", {})
            if not perms.get("can_submit_tickets"):
                log_audit_event("UNAUTHORIZED_ACCESS_ATTEMPT", current_user["username"], current_user["role"],
                                f"Account '{current_user['username']}' attempted to submit ticket but has been denied by RBAC policy")
                self.send_error_json("Permission Denied: Your account is restricted from submitting tickets by Administrator RBAC policy.", 403)
                return

            title = body.get("title", "").strip()
            description = body.get("description", "").strip()
            category = body.get("category", "General")
            priority = body.get("priority", "Medium")

            if not title or not description:
                self.send_error_json("Title and description are required")
                return

            if priority not in ("Critical", "High", "Medium", "Low"):
                self.send_error_json("Invalid ticket priority")
                return
            ticket_code = f"TICK-{uuid.uuid4().hex[:12].upper()}"
            now_str = datetime.now().isoformat()

            with get_db_connection(AUDIT_TICKET_DB_PATH) as conn:
                cursor = conn.cursor()
                cursor.execute("""
                    INSERT INTO tickets (ticket_code, title, description, category, priority, status,
                                         submitted_by_id, submitted_by_name, assigned_to, resolution_notes,
                                         created_at, updated_at)
                    VALUES (?, ?, ?, ?, ?, 'Open', ?, ?, 'Unassigned', '', ?, ?)
                """, (ticket_code, title, description, category, priority, current_user["user_id"], current_user["full_name"], now_str, now_str))
                conn.commit()

            log_audit_event("INCIDENT_REPORTED", current_user["username"], current_user["role"],
                            f"New incident logged: [{ticket_code}] {title} (Priority: {priority}, Cat: {category})")

            self.send_json({
                "success": True,
                "message": f"Trouble ticket {ticket_code} created successfully",
                "ticket_code": ticket_code
            })
            return

        elif path == "/api/tickets/triage":
            # Accelerated Incident Resolution & Triage
            if not current_user or current_user["role"] not in ["IT Staff", "Administrator"]:
                self.send_error_json("Unauthorized: IT Staff triage privilege required", 403)
                return

            ticket_id = body.get("ticket_id")
            new_status = body.get("status")
            new_priority = body.get("priority")
            assigned_to = body.get("assigned_to", "Unassigned")
            resolution_notes = body.get("resolution_notes", "")
            if new_status not in ("Open", "In Triage", "In Progress", "Resolved", "Closed"):
                self.send_error_json("Invalid ticket status")
                return
            if new_priority not in ("Critical", "High", "Medium", "Low"):
                self.send_error_json("Invalid ticket priority")
                return

            with get_db_connection(AUDIT_TICKET_DB_PATH) as conn:
                cursor = conn.cursor()
                cursor.execute("SELECT * FROM tickets WHERE id = ?", (ticket_id,))
                t = cursor.fetchone()
                if not t:
                    self.send_error_json("Ticket not found", 404)
                    return

                if t["status"] in ["Resolved", "Closed"]:
                    self.send_error_json("Policy Violation: This ticket has already been resolved and can no longer be edited.", 400)
                    return

                now_str = datetime.now().isoformat()
                cursor.execute("""
                    UPDATE tickets
                    SET status = ?, priority = ?, assigned_to = ?, resolution_notes = ?, updated_at = ?
                    WHERE id = ?
                """, (new_status, new_priority, assigned_to, resolution_notes, now_str, ticket_id))
                conn.commit()

            log_audit_event("TICKET_TRIAGE", current_user["username"], current_user["role"],
                            f"Triage update on {t['ticket_code']}: Status={new_status}, Priority={new_priority}, Assignee={assigned_to}")

            self.send_json({"success": True, "message": f"Ticket {t['ticket_code']} updated successfully"})
            return

        # ---------------------------------------------------------
        # Outcome 3: Proactive Threat Prevention Actions
        # ---------------------------------------------------------
        elif path == "/api/security/enforce-credential-rotation":
            if not current_user or current_user["role"] not in ["IT Staff", "Administrator"]:
                self.send_error_json("Unauthorized", 403)
                return

            target_user = body.get("username", None)
            with get_db_connection(USER_ROLES_DB_PATH) as conn:
                cursor = conn.cursor()
                if target_user:
                    cursor.execute("UPDATE users SET must_rotate_password = 1 WHERE username = ?", (target_user,))
                    msg = f"Enforced credential rotation for '{target_user}'"
                else:
                    # Enforce across all aging accounts
                    cursor.execute("UPDATE users SET must_rotate_password = 1 WHERE status = 'Aging'")
                    msg = "Enforced mandatory credential rotation across all aging profiles"
                conn.commit()

            log_audit_event("ENFORCE_CRED_ROTATION", current_user["username"], current_user["role"], msg)
            self.send_json({"success": True, "message": msg})
            return

        elif path == "/api/monitoring/scan-aging":
            if not current_user or current_user["role"] not in ["IT Staff", "Administrator"]:
                self.send_error_json("Unauthorized", 403)
                return

            rot_days = 90
            try:
                with get_db_connection(AUDIT_TICKET_DB_PATH) as cfg_conn:
                    cfg_cur = cfg_conn.cursor()
                    cfg_cur.execute("SELECT value FROM server_config WHERE key = 'credential_rotation_days'")
                    cfg_row = cfg_cur.fetchone()
                    if cfg_row and cfg_row[0].strip().isdigit():
                        rot_days = int(cfg_row[0].strip())
            except Exception:
                pass
            aging_threshold = (datetime.now() - timedelta(days=rot_days)).isoformat()
            updated_accounts = []

            with get_db_connection(USER_ROLES_DB_PATH) as conn:
                cursor = conn.cursor()
                cursor.execute("""
                    SELECT id, username, last_login, status
                    FROM users
                    WHERE last_login < ? AND status = 'Active'
                """, (aging_threshold,))
                aging_users = cursor.fetchall()

                for u in aging_users:
                    # Mark aging and set credential rotation required
                    cursor.execute("UPDATE users SET status = 'Aging', must_rotate_password = 1 WHERE id = ?", (u["id"],))
                    # Revoke active sessions
                    cursor.execute("DELETE FROM sessions WHERE user_id = ?", (u["id"],))
                    updated_accounts.append(u["username"])

                conn.commit()

            if updated_accounts:
                log_audit_event("AGING_ACCOUNT_SCAN", current_user["username"], current_user["role"],
                                f"Aging scan flagged {len(updated_accounts)} inactive account(s): {', '.join(updated_accounts)} (Enforced credential rotation & revoked sessions)")
            else:
                log_audit_event("AGING_ACCOUNT_SCAN", current_user["username"], current_user["role"],
                                "Aging scan completed: All active accounts verified within 90-day threshold")

            self.send_json({
                "success": True,
                "message": f"Scan completed. Flagged {len(updated_accounts)} aging account(s) and revoked orphaned sessions.",
                "aging_accounts": updated_accounts
            })
            return

        # ---------------------------------------------------------
        # Outcome 5: High Infrastructure Reliability (Backups & Rapid Recovery)
        # ---------------------------------------------------------
        elif path == "/api/monitoring/backup":
            if not current_user or current_user["role"] not in ["IT Staff", "Administrator"]:
                self.send_error_json("Unauthorized", 403)
                return

            timestamp_str = datetime.now().strftime("%Y%m%d_%H%M%S_%f")
            backup_user_db = os.path.join(BACKUP_DIR, f"user_roles_{timestamp_str}.bak")
            backup_audit_db = os.path.join(BACKUP_DIR, f"audit_tickets_{timestamp_str}.bak")

            try:
                copy_sqlite_snapshot(AUDIT_TICKET_DB_PATH, backup_audit_db)
                copy_sqlite_snapshot(USER_ROLES_DB_PATH, backup_user_db)
            except sqlite3.Error:
                for filename in (backup_user_db, backup_audit_db):
                    if os.path.isfile(filename):
                        os.unlink(filename)
                self.send_error_json("Could not create the database snapshots", 500)
                return

            title = f"Automated Identity Snapshot ({timestamp_str})"
            details = f"Archived DBs to {os.path.basename(backup_user_db)} and {os.path.basename(backup_audit_db)}"

            with get_db_connection(AUDIT_TICKET_DB_PATH) as conn:
                cursor = conn.cursor()
                now_str = datetime.now().isoformat()
                cursor.execute("""
                    INSERT INTO maintenance_tasks (task_type, title, status, details, created_by, scheduled_at, executed_at)
                    VALUES ('BACKUP', ?, 'Completed', ?, ?, ?, ?)
                """, (title, details, current_user["username"], now_str, now_str))
                conn.commit()

            log_audit_event("BACKUP_EXECUTED", current_user["username"], current_user["role"],
                            f"System snapshot created: {details}")

            self.send_json({
                "success": True,
                "message": "Identity and audit database snapshots created.",
                "backup_files": [os.path.basename(backup_user_db), os.path.basename(backup_audit_db)]
            })
            return

        # Outcome 5: Rapid Recovery / Restore Backup
        elif path == "/api/monitoring/restore-backup":
            if not current_user or current_user["role"] not in ["Administrator"]:
                self.send_error_json("Unauthorized: Administrator required for rapid recovery restore", 403)
                return

            backup_file = body.get("backup_file", "")
            snapshot_name = r"user_roles_(\d{8}_\d{6}(?:_\d{6})?)\.bak"
            if not backup_file:
                # Find most recent user backup
                backups = sorted(
                    name for name in os.listdir(BACKUP_DIR)
                    if re.fullmatch(snapshot_name, name)
                    and os.path.isfile(os.path.join(BACKUP_DIR, name.replace("user_roles_", "audit_tickets_", 1)))
                )
                if not backups:
                    self.send_error_json("No database snapshots found in backup repository")
                    return
                backup_file = backups[-1]

            if not isinstance(backup_file, str) or not re.fullmatch(snapshot_name, backup_file):
                self.send_error_json("Choose a valid identity snapshot filename")
                return
            target_path = os.path.join(BACKUP_DIR, backup_file)
            if not os.path.isfile(target_path) or os.path.islink(target_path):
                self.send_error_json("Snapshot file not found", 404)
                return

            try:
                with closing(sqlite3.connect(":memory:")) as staged:
                    source_uri = Path(target_path).resolve().as_uri()
                    with closing(sqlite3.connect(source_uri + "?mode=ro", uri=True)) as snapshot:
                        snapshot.backup(staged)
                    if staged.execute("PRAGMA quick_check").fetchone()[0] != "ok":
                        raise sqlite3.DatabaseError("Invalid database integrity")
                    staged.execute("SELECT must_rotate_password, failed_attempts, year_level FROM users LIMIT 1").fetchone()
                    staged.execute("SELECT 1 FROM roles LIMIT 1").fetchone()
                    staged.execute("SELECT 1 FROM user_permissions LIMIT 1").fetchone()
                    remove_retired_faculty_role(staged)
                    staged.execute("DELETE FROM sessions")
                    ensure_session_location(staged)
                    ensure_password_reset_table(staged)
                    staged.execute("DELETE FROM password_reset_codes")
                    with closing(sqlite3.connect(USER_ROLES_DB_PATH)) as live:
                        old_sequence = live.execute("SELECT seq FROM sqlite_sequence WHERE name = 'users'").fetchone()
                        if old_sequence:
                            staged.execute("UPDATE sqlite_sequence SET seq = MAX(seq, ?) WHERE name = 'users'", old_sequence)
                        staged.commit()
                        staged.backup(live)
            except sqlite3.Error:
                self.send_error_json("Could not restore the selected identity snapshot")
                return
            log_audit_event("RAPID_RECOVERY_RESTORE", current_user["username"], current_user["role"],
                            f"Rapid recovery executed: Restored User & Roles DB from snapshot {backup_file}")

            self.send_json({
                "success": True,
                "message": f"Identity restored from '{backup_file}'. Sign in again to continue."
            })
            return

        # ---------------------------------------------------------
        # Outcome 6: Optimized IT Operations (Firewall & Server Config)
        # ---------------------------------------------------------
        elif path == "/api/operations/firewall/toggle":
            if not current_user or current_user["role"] not in ["Administrator", "IT Staff"]:
                self.send_error_json("Unauthorized", 403)
                return

            rule_id = body.get("rule_id")
            with get_db_connection(AUDIT_TICKET_DB_PATH) as conn:
                cursor = conn.cursor()
                cursor.execute("SELECT * FROM firewall_rules WHERE id = ?", (rule_id,))
                rule = cursor.fetchone()
                if not rule:
                    self.send_error_json("Firewall rule not found", 404)
                    return

                new_status = 'DISABLED' if rule["status"] == 'ACTIVE' else 'ACTIVE'
                now_str = datetime.now().isoformat()
                cursor.execute("UPDATE firewall_rules SET status = ?, last_modified = ? WHERE id = ?", (new_status, now_str, rule_id))
                conn.commit()

            log_audit_event("FIREWALL_CHANGE", current_user["username"], current_user["role"],
                            f"Firewall policy modified: Rule '{rule['rule_name']}' toggled to {new_status}")

            self.send_json({"success": True, "message": f"Firewall rule '{rule['rule_name']}' is now {new_status}"})
            return

        elif path == "/api/operations/server-config/update":
            if not current_user or current_user["role"] not in ["Administrator", "IT Staff"]:
                self.send_error_json("Unauthorized: Administrator or IT Staff privileges required", 403)
                return

            configs = body.get("configs", [body])
            if not isinstance(configs, list) or not configs:
                self.send_error_json("Provide at least one server setting")
                return

            settings = {}
            for item in configs:
                if not isinstance(item, dict):
                    self.send_error_json("Invalid server setting")
                    return
                key = item.get("key")
                value = str(item.get("value", "")).strip()
                if not isinstance(key, str) or key not in RUNTIME_SETTINGS:
                    self.send_error_json("Unknown or unsupported runtime setting")
                    return
                minimum, maximum, _ = RUNTIME_SETTINGS[key]
                if not value.isascii() or not value.isdecimal() or len(value) > 4 or not minimum <= int(value) <= maximum:
                    self.send_error_json(f"{key} must be an integer from {minimum} to {maximum}")
                    return
                settings[key] = str(int(value))

            now_str = datetime.now().isoformat()
            with get_db_connection(AUDIT_TICKET_DB_PATH) as conn:
                conn.executemany("""
                    INSERT INTO server_config (key, value, category, description, updated_at)
                    VALUES (?, ?, 'Security', ?, ?)
                    ON CONFLICT(key) DO UPDATE SET value = excluded.value, updated_at = excluded.updated_at
                """, [(key, value, RUNTIME_SETTINGS[key][2], now_str) for key, value in settings.items()])

            log_audit_event("SERVER_CONFIG_CHANGE", current_user["username"], current_user["role"],
                            f"Updated runtime settings: {', '.join(settings)}")
            self.send_json({"success": True, "count": len(settings), "message": "Runtime settings saved."})
            return

        # ---------------------------------------------------------
        # Campus Web Filter & Forbidden Website Enforcement
        # ---------------------------------------------------------
        elif path == "/api/network/web-filter-check":
            if not current_user:
                self.send_error_json("Unauthorized", 401)
                return

            target_url = body.get("url", "").lower().strip()
            if not target_url:
                self.send_error_json("Destination website URL or domain is required")
                return

            if not normalize_url_or_domain(target_url):
                self.send_error_json("Enter a valid destination domain")
                return
            matched_reason = check_forbidden_target(target_url)

            if matched_reason:
                incident_details = (
                    f"Campus Firewall BLOCKED forbidden web access by {current_user['role']} '{current_user['username']}': "
                    f"Target '{target_url}' (Category: {matched_reason}). Policy Rule FW-RULE-06 enforced. Gateway request denied."
                )
                log_audit_event("WEB_FILTER_BLOCKED", current_user["username"], current_user["role"], incident_details)

                self.send_json({
                    "success": True,
                    "blocked": True,
                    "status_code": 403,
                    "url": target_url,
                    "category": matched_reason,
                    "policy_rule": "FW-RULE-06 (Deny Outbound Prohibited Protocols)",
                    "enforced_policy": "Campus Network Acceptable Use Policy § 4.2",
                    "action_taken": "DENY_GATEWAY_REQUEST_AND_LOG_INCIDENT",
                    "message": f"Access Blocked (403 Forbidden): The website '{target_url}' violates campus network security policies ({matched_reason}). The portal gateway denied the test request and recorded an audit event."
                })
            else:
                self.send_json({
                    "success": True,
                    "blocked": False,
                    "status_code": 200,
                    "url": target_url,
                    "category": "Permitted Academic / Standard Web Traffic",
                    "policy_rule": "FW-RULE-01 (Campus Web Traffic Allow)",
                    "action_taken": "ALLOW_CONNECTION",
                    "message": f"Connection Permitted: '{target_url}' is authorized under campus web security policies."
                })
            return

        # ---------------------------------------------------------
        # Client-Side Student PC Telemetry Agent Ingestion
        # ---------------------------------------------------------
        elif path == "/api/telemetry/report":
            agent_key = os.environ.get("SYSAD_AGENT_KEY")
            if agent_key:
                provided_key = self.headers.get("X-SYSAD-Agent-Key", "")
                trusted = hmac.compare_digest(provided_key.encode("utf-8"), agent_key.encode("utf-8"))
            else:
                trusted = ipaddress.ip_address(self.client_address[0]).is_loopback
            if not trusted:
                self.send_error_json("A configured telemetry agent key is required", 403)
                return

            hostname = body.get("hostname", "")
            if not isinstance(hostname, str) or not hostname.strip():
                self.send_error_json("Workstation hostname is required")
                return
            hostname = hostname.strip()
            mac_address = body.get("mac_address", "00:00:00:00:00:00")
            ip_address = self.client_address[0]
            student_username = body.get("student_username") or ""
            os_platform = body.get("os_platform", "Windows")
            if not isinstance(student_username, str):
                self.send_error_json("Student username must be text")
                return
            automatic_assignment = is_launcher_workstation(hostname, ip_address)
            student_username = "" if automatic_assignment else student_username.strip()
            try:
                cpu_load = float(body.get("cpu_load", 0.0))
                ram_used_mb = float(body.get("ram_used_mb", 0.0))
                ram_total_mb = float(body.get("ram_total_mb", 0.0))
                ram_usage_pct = float(body.get("ram_usage_pct", 0.0))
                disk_used_gb = float(body.get("disk_used_gb", 0.0))
                disk_total_gb = float(body.get("disk_total_gb", 0.0))
                disk_usage_pct = float(body.get("disk_usage_pct", 0.0))
            except (TypeError, ValueError, OverflowError):
                self.send_error_json("Telemetry metrics must be numeric")
                return
            if not all(0 <= metric <= 100 for metric in (cpu_load, ram_usage_pct, disk_usage_pct)) or not all(
                math.isfinite(metric) and metric >= 0
                for metric in (ram_used_mb, ram_total_mb, disk_used_gb, disk_total_gb)
            ):
                self.send_error_json("Telemetry metrics are outside their valid ranges")
                return
            now = datetime.now()
            now_iso = now.isoformat()

            signed_in_user = None
            local_user = ""
            if automatic_assignment:
                with get_db_connection(USER_ROLES_DB_PATH) as conn:
                    signed_in_user = latest_local_portal_user(active_portal_sessions(conn, now))
                local_user = f" | {format_portal_user(signed_in_user)}"
            print(f"[TELEMETRY AGENT] Heartbeat from {hostname} | CPU: {cpu_load:.1f}% | "
                  f"RAM: {ram_usage_pct:.1f}% | Disk: {disk_usage_pct:.1f}%{local_user}", flush=True)

            with get_db_connection(AUDIT_TICKET_DB_PATH) as conn:
                cursor = conn.cursor()
                cursor.execute("""
                    INSERT INTO student_pc_telemetry (
                        hostname, mac_address, ip_address, student_username, os_platform,
                        cpu_load, ram_used_mb, ram_total_mb, ram_usage_pct,
                        disk_used_gb, disk_total_gb, disk_usage_pct, last_heartbeat, status
                    )
                    VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, 'ONLINE')
                    ON CONFLICT(hostname) DO UPDATE SET
                        mac_address=excluded.mac_address,
                        ip_address=excluded.ip_address,
                        student_username=CASE WHEN ? THEN excluded.student_username
                            ELSE COALESCE(NULLIF(excluded.student_username, ''), student_pc_telemetry.student_username) END,
                        os_platform=excluded.os_platform,
                        cpu_load=excluded.cpu_load,
                        ram_used_mb=excluded.ram_used_mb,
                        ram_total_mb=excluded.ram_total_mb,
                        ram_usage_pct=excluded.ram_usage_pct,
                        disk_used_gb=excluded.disk_used_gb,
                        disk_total_gb=excluded.disk_total_gb,
                        disk_usage_pct=excluded.disk_usage_pct,
                        last_heartbeat=excluded.last_heartbeat,
                        status='ONLINE'
                """, (
                    hostname, mac_address, ip_address, student_username, os_platform,
                    cpu_load, ram_used_mb, ram_total_mb, ram_usage_pct,
                    disk_used_gb, disk_total_gb, disk_usage_pct, now_iso, automatic_assignment
                ))
                conn.commit()

            # High Resource Warning Check
            if cpu_load > 85.0 or ram_usage_pct > 90.0:
                details = (f"Workstation '{hostname}' exceeded safe threshold: "
                           f"CPU {cpu_load:.1f}%, RAM {ram_usage_pct:.1f}%{local_user}")
                log_audit_event("HIGH_RESOURCE_USAGE", TELEMETRY_AUDIT_ACTOR, TELEMETRY_AUDIT_ROLE,
                                details, ip_address)

            response = {
                "success": True,
                "message": f"Telemetry heartbeat recorded for '{hostname}'",
                "student_username": student_username,
                "timestamp": now_iso
            }
            # Only expose account presence to local native clients.
            local_hosts = ("127.0.0.1", "localhost", "[::1]")
            host = self.headers.get("Host", "").lower()
            if automatic_assignment and self.headers.get("Origin") is None and host in (
                *local_hosts, *(f"{name}:{self.server.server_port}" for name in local_hosts)
            ):
                response["signed_in_user"] = signed_in_user
            self.send_json(response)
            return

        # ---------------------------------------------------------
        # Dynamic Workstation Binding (When student opens dashboard)
        # ---------------------------------------------------------
        elif path == "/api/telemetry/bind-student":
            if not current_user or current_user["role"] != "Student":
                self.send_error_json("Student account required", 403)
                return
            username = current_user["username"]
            with get_db_connection(AUDIT_TICKET_DB_PATH) as conn:
                conn.execute("""
                    UPDATE student_pc_telemetry
                    SET student_username = ?
                    WHERE ip_address = ? AND COALESCE(student_username, '') = ''
                """, (username, self.client_address[0]))
            self.send_json({"success": True, "student_username": username})
            return

        # ---------------------------------------------------------
        # Admin Forbidden Websites Management
        # ---------------------------------------------------------
        elif path in ("/api/network/forbidden-urls/create", "/api/network/forbidden-urls/update"):
            if not current_user or current_user["role"] != "Administrator":
                self.send_error_json("Access Denied: Only Administrators can configure forbidden web filter rules", 403)
                return

            updating = path.endswith("/update")
            rule_id = body.get("id")
            raw_input = body.get("domain_pattern", "")
            category = body.get("category", "Restricted Web Content")
            reason = body.get("reason", "Prohibited by Administrator")

            if updating and (type(rule_id) is not int or not 1 <= rule_id <= 2147483647):
                self.send_error_json("Valid rule ID is required")
                return
            if not all(isinstance(value, str) for value in (raw_input, category, reason)):
                self.send_error_json("Domain or keyword, category, and reason must be text")
                return
            domain_pattern = browser_filter_pattern(raw_input)
            if not domain_pattern:
                self.send_error_json("Enter a valid website domain, URL, or keyword")
                return
            category = category.strip() or "Restricted Web Content"
            reason = reason.strip()

            now_str = datetime.now().isoformat()
            try:
                with get_db_connection(AUDIT_TICKET_DB_PATH) as conn:
                    if updating:
                        conn.execute("BEGIN IMMEDIATE")
                        previous = conn.execute(
                            "SELECT domain_pattern, category, reason FROM forbidden_websites WHERE id = ?", (rule_id,)
                        ).fetchone()
                        if previous is None:
                            self.send_error_json("Rule not found", 404)
                            return
                        conn.execute("""
                            UPDATE forbidden_websites SET domain_pattern = ?, category = ?, reason = ?, updated_at = ?
                            WHERE id = ?
                        """, (domain_pattern, category, reason, now_str, rule_id))
                    else:
                        conn.execute("""
                            INSERT INTO forbidden_websites (domain_pattern, category, reason, status, added_by, created_at, updated_at)
                            VALUES (?, ?, ?, 'ACTIVE', ?, ?, ?)
                        """, (domain_pattern, category, reason, current_user["username"], now_str, now_str))
            except sqlite3.IntegrityError:
                self.send_error_json(f"Rule for '{domain_pattern}' already exists", 400)
                return

            if updating:
                log_audit_event("FORBIDDEN_URL_UPDATED", current_user["username"], "Administrator",
                                f"Updated rule #{rule_id}: domain {previous['domain_pattern']!r} to {domain_pattern!r}, "
                                f"category {previous['category']!r} to {category!r}, "
                                f"reason {previous['reason']!r} to {reason!r}")
                self.send_browser_rule_change(f"Updated rule for '{domain_pattern}'")
            else:
                log_audit_event("FORBIDDEN_URL_ADDED", current_user["username"], "Administrator",
                                f"Added prohibited web filter rule: '{domain_pattern}' (Category: {category})")
                self.send_browser_rule_change(f"Added '{domain_pattern}' to the active web filter")
            return

        elif path == "/api/network/forbidden-urls/toggle-status":
            if not current_user or current_user["role"] != "Administrator":
                self.send_error_json("Access Denied: Only Administrators can suspend or activate web filter rules", 403)
                return

            rule_id = body.get("id")
            new_status = body.get("status", "").strip().upper()
            if not rule_id or new_status not in ["ACTIVE", "SUSPENDED"]:
                self.send_error_json("Valid rule ID and status ('ACTIVE' or 'SUSPENDED') are required")
                return

            now_str = datetime.now().isoformat()
            with get_db_connection(AUDIT_TICKET_DB_PATH) as conn:
                cursor = conn.cursor()
                cursor.execute("SELECT domain_pattern, status FROM forbidden_websites WHERE id = ?", (rule_id,))
                rule_row = cursor.fetchone()
                if not rule_row:
                    self.send_error_json("Rule not found", 404)
                    return

                cursor.execute("UPDATE forbidden_websites SET status = ?, updated_at = ? WHERE id = ?", (new_status, now_str, rule_id))
                conn.commit()

            log_audit_event("FORBIDDEN_URL_STATUS_CHANGED", current_user["username"], "Administrator",
                            f"Rule '{rule_row['domain_pattern']}' transitioned to {new_status}")
            self.send_browser_rule_change(f"Rule for '{rule_row['domain_pattern']}' is now {new_status}")
            return

        elif path == "/api/network/forbidden-urls/delete":
            if not current_user or current_user["role"] != "Administrator":
                self.send_error_json("Access Denied: Only Administrators can delete web filter rules", 403)
                return

            rule_id = body.get("id")
            if not rule_id:
                self.send_error_json("Rule ID is required")
                return

            with get_db_connection(AUDIT_TICKET_DB_PATH) as conn:
                cursor = conn.cursor()
                cursor.execute("SELECT domain_pattern FROM forbidden_websites WHERE id = ?", (rule_id,))
                rule_row = cursor.fetchone()
                if not rule_row:
                    self.send_error_json("Rule not found", 404)
                    return

                cursor.execute("DELETE FROM forbidden_websites WHERE id = ?", (rule_id,))
                conn.commit()

            log_audit_event("FORBIDDEN_URL_DELETED", current_user["username"], "Administrator",
                            f"Deleted prohibited web filter rule: '{rule_row['domain_pattern']}'")
            self.send_browser_rule_change(f"Deleted rule for '{rule_row['domain_pattern']}'")
            return

        # Outcome 3: Revoke Session Token (Immediate Token Invalidation)
        elif path == "/api/auth/revoke-session":
            if not current_user or current_user["role"] not in ["Administrator", "IT Staff"]:
                self.send_error_json("Unauthorized: Admin or IT Staff role required", 403)
                return

            reference = body.get("session_reference", "")
            if not isinstance(reference, str) or not re.fullmatch(r"[a-f0-9]{64}", reference):
                self.send_error_json("Session reference is required", 400)
                return

            with get_db_connection(USER_ROLES_DB_PATH) as conn:
                cursor = conn.cursor()
                conn.create_function("session_reference", 1, session_reference)
                cursor.execute("""
                    SELECT s.token, u.username, u.role
                    FROM sessions s JOIN users u ON s.user_id = u.id
                    WHERE session_reference(s.token) = ?
                      AND (? = 'Administrator' OR u.role != 'Administrator')
                """, (reference, current_user["role"]))
                target_session = cursor.fetchone()
                if not target_session:
                    self.send_error_json("Session not found or already terminated", 404)
                    return

                cursor.execute("DELETE FROM sessions WHERE token = ?", (target_session["token"],))
                conn.commit()

            log_audit_event("TOKEN_REVOKED", current_user["username"], current_user["role"],
                            f"Revoked active session token for user '{target_session['username']}' ({target_session['role']})")

            self.send_json({"success": True, "message": f"Session for '{target_session['username']}' revoked successfully."})
            return

        self.send_error_json(f"POST route not found: {path}", 404)

    def serve_file(self, filepath, content_type):
        try:
            with open(filepath, 'rb') as f:
                content = f.read()
            self.send_response(200)
            self.send_header('Content-Type', content_type)
            self.send_header('Content-Length', str(len(content)))
            self.end_headers()
            self.wfile.write(content)
        except Exception as e:
            self.send_error_json(f"Error serving file: {str(e)}", 500)

class ReusableThreadingServer(http.server.ThreadingHTTPServer):
    allow_reuse_address = os.name != "nt"
    daemon_threads = True

    def server_bind(self):
        if os.name == "nt":
            self.socket.setsockopt(socket.SOL_SOCKET, socket.SO_EXCLUSIVEADDRUSE, 1)
        super().server_bind()

def running_portal(host, port):
    for _ in range(5):
        with closing(http.client.HTTPConnection(host, port, timeout=0.4)) as connection:
            try:
                connection.request("GET", "/api/health")
                response = connection.getresponse()
                payload = json.loads(response.read(4096)) if response.status == 200 else None
                if isinstance(payload, dict) and payload.get("service") == "SYSAD":
                    return payload
            except (OSError, ValueError, http.client.HTTPException):
                pass
        time.sleep(0.2)
    return None


def open_portal(url):
    if not os.environ.get("SYSAD_NO_BROWSER"):
        webbrowser.open(url)


def local_agent_status():
    hostname = os.environ.get("SYSAD_LOCAL_WORKSTATION") or socket.gethostname()
    database_uri = Path(AUDIT_TICKET_DB_PATH).resolve().as_uri() + "?mode=ro"
    try:
        with closing(sqlite3.connect(database_uri, uri=True, timeout=1)) as conn:
            heartbeat = conn.execute("""
                SELECT last_heartbeat, cpu_load, ram_usage_pct, disk_usage_pct
                FROM student_pc_telemetry
                WHERE hostname = ? COLLATE NOCASE AND ip_address IN ('127.0.0.1', '::1')
            """, (hostname,)).fetchone()
    except sqlite3.Error:
        return "Telemetry agent: heartbeat status unavailable"
    if not heartbeat:
        return f"Telemetry agent ({hostname}): waiting for its first heartbeat"

    timestamp, cpu, ram, disk = heartbeat
    age = telemetry_heartbeat_age(timestamp, datetime.now())
    if not math.isfinite(age):
        return f"Telemetry agent ({hostname}): heartbeat time unavailable"
    if age > TELEMETRY_HEARTBEAT_TIMEOUT_SECONDS:
        return f"Telemetry agent ({hostname}): no recent heartbeat (last seen {int(age)}s ago)"
    return (f"Telemetry agent ({hostname}): reporting | heartbeat {int(age)}s ago | "
            f"CPU {cpu:.1f}% | RAM {ram:.1f}% | Disk {disk:.1f}%")


def local_portal_user_status():
    database_uri = Path(USER_ROLES_DB_PATH).resolve().as_uri() + "?mode=ro"
    try:
        with closing(sqlite3.connect(database_uri, uri=True, timeout=1)) as conn:
            conn.row_factory = sqlite3.Row
            sessions = active_portal_sessions(conn, datetime.now())
    except sqlite3.Error:
        return "Portal user: status unavailable"
    return format_portal_user(latest_local_portal_user(sessions))


def format_portal_user(user):
    if user is None:
        return "Portal user: signed out"
    return f"Portal user: {user['username']!r} ({user['role']})"


def show_telemetry_audit_actor(entry):
    # The stored record identifies the alert source. Display the captured
    # account in the audit table when the heartbeat recorded one.
    captured = None
    if (entry["actor_username"], entry["actor_role"]) == (TELEMETRY_AUDIT_ACTOR, TELEMETRY_AUDIT_ROLE):
        captured = re.fullmatch(
            r"(Workstation '[^\r\n]*' exceeded safe threshold: CPU \d+\.\d%, RAM \d+\.\d%)"
            r""" \| Portal user: ('(?:[^'\\]|\\.)*'|"(?:[^"\\]|\\.)*") \((Student|IT Staff|Administrator)\)""",
            entry["details"],
        )
    if captured:
        metrics, username, role = captured.groups()
        try:
            entry["actor_username"] = ast.literal_eval(username)
        except (SyntaxError, ValueError):
            return
        entry["actor_role"] = role
        entry["details"] = f"{metrics} | Alert source: {TELEMETRY_AUDIT_ACTOR}"
    elif entry["actor_role"] == "Student":
        # Older telemetry alerts used a student label without a confirmed session.
        entry["actor_username"] = TELEMETRY_AUDIT_ACTOR
        entry["actor_role"] = TELEMETRY_AUDIT_ROLE


def watch_running_portal(host, port):
    print("Watching the running portal. Press Ctrl+C to close this window.", flush=True)
    try:
        while True:
            print(f"[{datetime.now():%H:%M:%S}] SYSAD is running | {local_portal_user_status()} | "
                  f"{local_agent_status()}", flush=True)
            time.sleep(10)
            existing = running_portal(host, port)
            if not existing or existing.get("instance") != PORTAL_INSTANCE:
                print("This SYSAD instance is no longer responding.")
                return
    except KeyboardInterrupt:
        print("\nStatus monitor closed. SYSAD is still running in its original process.")


def start_local_agent():
    node = shutil.which("node")
    command = (
        [node, os.path.join(BASE_DIR, "student_agent", "agent.js")] if node
        else [sys.executable, "-B", os.path.join(BASE_DIR, "student_agent", "agent.py")]
    )
    return subprocess.Popen(command, cwd=BASE_DIR, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL,
                            creationflags=getattr(subprocess, "CREATE_NO_WINDOW", 0))


def stop_local_portal(port=PORT):
    host = os.environ.get("SYSAD_HOST", "127.0.0.1")
    if host == "0.0.0.0":
        host = "127.0.0.1"
    portal = running_portal(host, port)
    if not portal:
        print(f"No SYSAD portal responded at http://{host}:{port}.")
        return 0

    profiles = {PORTAL_INSTANCE}
    for data_dir in ("data", os.path.join(".sysad-demo", "data")):
        path = os.path.normcase(os.path.realpath(os.path.join(BASE_DIR, data_dir, "user_roles.db")))
        profiles.add(hashlib.sha256(path.encode("utf-8")).hexdigest())
    if portal.get("instance") not in profiles:
        print("The running SYSAD portal belongs to a different project or data profile.", file=sys.stderr)
        return 1
    if os.name != "nt":
        print("Use Ctrl+C in the SYSAD server terminal to stop it.", file=sys.stderr)
        return 1

    try:
        address = socket.gethostbyname(host)
        result = subprocess.run(
            ["powershell.exe", "-NoProfile", "-NonInteractive", "-Command", r"""
$ErrorActionPreference = 'Stop'
$listeners = @(Get-NetTCPConnection -LocalPort ([int]$env:SYSAD_STOP_PORT) -State Listen -ErrorAction SilentlyContinue |
    Where-Object { $_.LocalAddress -in @($env:SYSAD_STOP_ADDRESS, '0.0.0.0') })
if ($listeners.Count -ne 1) {
    Write-Error 'Could not identify a single local SYSAD listener.'
}
$owner = Get-CimInstance Win32_Process -Filter "ProcessId = $($listeners[0].OwningProcess)"
if (!$owner -or $owner.CommandLine -notmatch '(?:^|\s)(?:app\.py|"app\.py")\s+--launch(?:\s+--watch)?\s*$') {
    Write-Error 'The listener was not started by start_system.bat.'
}
& "$env:SystemRoot\System32\taskkill.exe" /PID $owner.ProcessId /T /F
exit $LASTEXITCODE
"""],
            env={**os.environ, "SYSAD_STOP_PORT": str(port), "SYSAD_STOP_ADDRESS": address},
            check=False,
        )
    except OSError as error:
        print(f"Could not stop SYSAD: {error}", file=sys.stderr)
        return 1
    if result.returncode:
        return result.returncode
    if running_portal(host, port):
        print(f"SYSAD is still responding at http://{host}:{port}.", file=sys.stderr)
        return 1
    print("SYSAD and its launcher processes stopped.")
    return 0


def run_server(host=None, port=PORT, launch=False, watch=False):
    bind_host = host or os.environ.get("SYSAD_HOST", "127.0.0.1")
    browser_host = "127.0.0.1" if bind_host == "0.0.0.0" else bind_host
    portal_url = f"http://{browser_host}:{port}"
    try:
        server = ReusableThreadingServer((bind_host, port), SysadRequestHandler)
    except OSError as error:
        port_in_use = error.errno == errno.EADDRINUSE or getattr(error, "winerror", None) in (10013, 10048)
        if not port_in_use:
            print(f"Could not start SYSAD at {portal_url}: {error}", file=sys.stderr)
            return 1
        existing = running_portal(browser_host, port)
        if existing and existing.get("instance") == PORTAL_INSTANCE:
            print(f"SYSAD is already running at {portal_url}.")
            if launch:
                open_portal(portal_url)
                if watch:
                    watch_running_portal(browser_host, port)
            return 0
        if existing:
            print(f"Another SYSAD profile is using port {port}. Close it before starting this profile.", file=sys.stderr)
        else:
            print(f"Port {port} is in use or has not been released yet. Close the previous server and try again.",
                  file=sys.stderr)
        return 1

    with server:
        init_databases()
        publish_browser_rule_snapshot()
        agent = None
        try:
            if launch:
                try:
                    agent = start_local_agent()
                    print("Local telemetry agent started. Waiting for its first heartbeat.", flush=True)
                except OSError as error:
                    print(f"SYSAD is running, but the local telemetry agent could not start: {error}", file=sys.stderr)
                open_portal(portal_url)
            print(f"SYSAD is running at {portal_url}. Press Ctrl+C to stop it.", flush=True)
            if launch:
                print(local_portal_user_status(), flush=True)
            server.serve_forever()
        except KeyboardInterrupt:
            print("\nSYSAD stopped.")
        finally:
            if agent and agent.poll() is None:
                agent.terminate()
                agent.wait()
    return 0

if __name__ == "__main__":
    if sys.argv[1:] == ["--stop"]:
        raise SystemExit(stop_local_portal())
    raise SystemExit(run_server(launch="--launch" in sys.argv[1:], watch="--watch" in sys.argv[1:]))
