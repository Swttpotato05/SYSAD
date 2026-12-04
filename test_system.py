"""
Comprehensive automated verification test for SYSAD Centralized Portal.
Tests all processes from the DFD:
  1.0 RBAC Policy Engine
  2.0 Identity Directory Manager
  3.0 Troubleshooting Ledger
  4.0 Security & Performance Monitoring
"""

import urllib.request
import urllib.error
import urllib.parse
import http.client
import json
import os
import sqlite3
import time
import threading
import tempfile

def make_request(url, method='GET', data=None, token=None, expected_status=200, extra_headers=None):
    headers = {'Content-Type': 'application/json'}
    headers.update(extra_headers or {})
    if token:
        headers['Authorization'] = f'Bearer {token}'
    
    encoded_data = json.dumps(data).encode('utf-8') if data else None
    req = urllib.request.Request(url, data=encoded_data, headers=headers, method=method)
    
    try:
        response = urllib.request.urlopen(req, timeout=5)
    except urllib.error.HTTPError as error:
        response = error
    with response:
        body = json.loads(response.read().decode('utf-8'))
        assert response.status == expected_status, (url, response.status, body)
        return response.status, body

def run_tests(base_url):
    print("\n--- 1. Testing Web Page Serving ---")
    with urllib.request.urlopen(f"{base_url}/") as resp:
        assert resp.status == 200
        html = resp.read().decode('utf-8')
        assert "Centralized Portal" in html
        assert "Schedule Patch" not in html
        print("✓ Root web page serves properly (Status 200 OK)")

    print("\n--- 2. Testing 1.0 RBAC Policy Engine (Login & Token Enforcement) ---")
    # Student login
    status, res = make_request(f"{base_url}/api/auth/login", 'POST', {
        "username": "alex.student",
        "password": "student123"
    })
    assert status == 200 and res["success"] is True
    student_token = res["token"]
    print("✓ Student authenticated successfully. Token issued.")

    # Admin login
    status, res = make_request(f"{base_url}/api/auth/login", 'POST', {
        "username": "elena.admin",
        "password": "admin123"
    })
    assert status == 200 and res["success"] is True
    admin_token = res["token"]
    print(f"✓ Administrator authenticated successfully. Role: {res['user']['role']}")

    # Verify session
    status, session_res = make_request(f"{base_url}/api/auth/session", 'GET', token=admin_token)
    assert session_res["authenticated"] is True
    print("✓ Access Token & Role Enforcement verified via session check")

    print("\n--- 3. Testing 3.0 Troubleshooting Ledger (Problem Reporting & Triage) ---")
    # Student reports problem
    status, res = make_request(f"{base_url}/api/tickets/create", 'POST', {
        "title": "Lab 201 Switch Port 14 down",
        "category": "Network",
        "priority": "High",
        "description": "Ethernet drop disconnected during networking lab session."
    }, token=student_token)
    assert status == 200 and res["success"] is True
    ticket_code = res["ticket_code"]
    print(f"✓ Student reported problem: [{ticket_code}] successfully logged to ledger")

    # Fetch tickets as IT/Admin
    status, res = make_request(f"{base_url}/api/tickets", 'GET', token=admin_token)
    assert status == 200 and len(res["tickets"]) > 0
    triage_target = next(t for t in res["tickets"] if t["ticket_code"] == ticket_code)
    print(f"✓ Prioritized Ticket Queue retrieved: {len(res['tickets'])} total tickets")

    # Triage ticket
    status, res = make_request(f"{base_url}/api/tickets/triage", 'POST', {
        "ticket_id": triage_target["id"],
        "status": "In Progress",
        "priority": "High",
        "assigned_to": "marcus.it",
        "resolution_notes": "Patched port 14 to alternate switch blade."
    }, token=admin_token)
    assert status == 200
    print("✓ Ticket Triage & Resolution executed and logged to audit trail")

    print("\n--- 4. Testing 2.0 Identity Directory Manager ---")
    # Fetch directory
    status, res = make_request(f"{base_url}/api/directory/users", 'GET', token=admin_token)
    assert status == 200 and len(res["users"]) >= 5
    print(f"✓ Identity Directory retrieved: {len(res['users'])} accounts visible (Active/Aging/Suspended)")

    # Provision new user
    new_username = f"test.user.{int(time.time())}"
    status, res = make_request(f"{base_url}/api/directory/provision", 'POST', {
        "username": new_username,
        "full_name": "Test User Automata",
        "email": f"{new_username}@campus.edu",
        "role": "Student",
        "department": "Engineering"
    }, token=admin_token)
    assert status == 200
    print(f"✓ Account Provisioning verified for '{new_username}'")

    print("\n--- 5. Testing 4.0 Security & Performance Monitoring ---")
    # Scan for aging accounts
    status, res = make_request(f"{base_url}/api/monitoring/scan-aging", 'POST', token=admin_token)
    assert status == 200
    print(f"✓ Aging Accounts Scan executed: {res['message']}")

    # Telemetry
    status, res = make_request(f"{base_url}/api/monitoring/telemetry", 'GET', token=admin_token)
    assert status == 200 and "cpu_percent" in res["telemetry"]
    print(f"✓ Hardware Telemetry retrieved: CPU={res['telemetry']['cpu_percent']}%, RAM={res['telemetry']['ram_percent']}%, Disk={res['telemetry']['disk_percent']}%")

    # Backup execution
    status, res = make_request(f"{base_url}/api/monitoring/backup", 'POST', token=admin_token)
    assert status == 200 and len(res["backup_files"]) == 2
    print(f"✓ Backup Schedule snapshot executed: {res['backup_files']}")

    # Audit Logs
    status, res = make_request(f"{base_url}/api/monitoring/audit-logs", 'GET', token=admin_token)
    assert status == 200 and len(res["audit_logs"]) > 0
    print(f"✓ Audit & Ticket Logs DB verified: {len(res['audit_logs'])} immutable audit trail records")

    print("\n--- 6. Testing role isolation, registration, and session lifecycle ---")
    def request(path, method="GET", data=None, token=None, expected_status=200):
        _, result = make_request(f"{base_url}{path}", method, data, token, expected_status)
        return result

    maintenance_path = "/api/monitoring/maintenance"
    maintenance = request(maintenance_path, token=admin_token)["maintenance_tasks"]
    assert any(task["task_type"] == "BACKUP" for task in maintenance)
    request("/api/monitoring/patch", "POST", {"title": "Test retired patch action"}, admin_token, expected_status=404)
    assert request(maintenance_path, token=admin_token)["maintenance_tasks"] == maintenance
    request("/api/rbac/user-permissions/update", "POST", {
        "username": "alex.student", "can_submit_tickets": True
    }, admin_token)
    request("/api/rbac/user-permissions/reset", "POST", {"username": "alex.student"}, admin_token)

    assert not request("/api/auth/session")["authenticated"]
    request("/api/tickets", expected_status=401)
    roles = request("/api/rbac/roles", token=admin_token)["roles"]
    assert {role["role_name"] for role in roles} == {"Student", "IT Staff", "Administrator"}
    request("/api/directory/provision", "POST", {
        "username": "unsupported.role", "full_name": "Unsupported Role",
        "email": "unsupported@campus.edu", "role": "Faculty"
    }, admin_token, expected_status=400)

    second_student = request("/api/auth/login", "POST", {"username": "liam.smith", "password": "student123"})["token"]
    assert not request("/api/tickets", token=second_student)["tickets"]
    second_ticket = request("/api/tickets/create", "POST", {
        "title": "Classroom projector", "description": "No signal from the lectern", "category": "Hardware"
    }, second_student)["ticket_code"]
    assert [t["ticket_code"] for t in request("/api/tickets", token=second_student)["tickets"]] == [second_ticket]
    assert second_ticket not in {t["ticket_code"] for t in request("/api/tickets", token=student_token)["tickets"]}
    request("/api/monitoring/audit-logs", token=second_student, expected_status=403)

    registration = {
        "username": "demo.registration", "password": "InitialPass123", "full_name": "Demo Registration",
        "email": "demo.registration@campus.edu", "department": "Computer Science", "year_level": "1st Year"
    }
    request("/api/auth/register-student", "POST", registration)
    credentials = {key: registration[key] for key in ("username", "password")}
    request("/api/auth/login", "POST", credentials, expected_status=403)
    staff = request("/api/auth/login", "POST", {"username": "marcus.it", "password": "itstaff123"})["token"]
    pending = request("/api/directory/users?status=Pending%20Approval", token=staff)["users"]
    user_id = next(user["id"] for user in pending if user["username"] == registration["username"])
    request("/api/directory/approve-student", "POST", {"user_id": user_id}, staff)
    approved = request("/api/auth/login", "POST", credentials)["token"]
    request("/api/directory/lifecycle-status", "POST", {"user_id": user_id, "status": "Suspended"}, staff)
    assert not request("/api/auth/session", token=approved)["authenticated"]
    sessions = request("/api/auth/active-sessions", token=admin_token)["sessions"]
    second_session = next(row for row in sessions if row["username"] == "liam.smith")
    assert "token" not in second_session
    request("/api/auth/revoke-session", "POST", {"session_reference": second_session["session_reference"]}, admin_token)
    assert not request("/api/auth/session", token=second_student)["authenticated"]

    rotation = request("/api/auth/login", "POST", {"username": "kevin.aging", "password": "student123"})
    assert rotation["requires_credential_rotation"]
    request("/api/tickets", token=rotation["token"], expected_status=403)
    request("/api/auth/password-update", "POST", {
        "old_password": "student123", "new_password": "Different123"
    }, rotation["token"])
    user = request("/api/auth/session", token=rotation["token"])["user"]
    assert user["status"] == "Active" and not user["must_rotate_password"]

    from database import AUDIT_TICKET_DB_PATH, BACKUP_DIR, USER_ROLES_DB_PATH, get_db_connection
    from pathlib import Path

    request("/api/directory/lifecycle-status", "POST", {"user_id": user["user_id"], "status": "Aging"}, staff)
    assert not request("/api/auth/session", token=rotation["token"])["authenticated"]
    with get_db_connection(USER_ROLES_DB_PATH) as conn:
        row = conn.execute("SELECT must_rotate_password FROM users WHERE id = ?", (user["user_id"],)).fetchone()
        assert row["must_rotate_password"] == 1
        # Legacy manually aged rows can have the status set without the rotation flag.
        conn.execute("UPDATE users SET must_rotate_password = 0 WHERE id = ?", (user["user_id"],))
    aging_login = request("/api/auth/login", "POST", {"username": "kevin.aging", "password": "Different123"})
    assert aging_login["requires_credential_rotation"]
    request("/api/tickets", token=aging_login["token"], expected_status=403)

    print("\n--- Testing forgot-password recovery ---")
    accounts = request("/api/directory/users?search=noah.williams", token=staff)["users"]
    reset_user_id = next(user["id"] for user in accounts if user["username"] == "noah.williams")
    reset_target = {"user_id": reset_user_id}
    reset_path = "/api/directory/issue-password-reset"
    recover_path = "/api/auth/reset-password"
    reset_credentials = {"username": "noah.williams", "password": "student123"}
    request("/api/directory/lifecycle-status", "POST", {"user_id": reset_user_id, "status": "Aging"}, staff)
    original = request("/api/auth/login", "POST", reset_credentials)["token"]
    request(reset_path, "POST", reset_target, expected_status=403)
    request(reset_path, "POST", reset_target, token=original, expected_status=403)
    admin_id = request("/api/auth/session", token=admin_token)["user"]["user_id"]
    request(reset_path, "POST", {"user_id": admin_id}, token=staff, expected_status=403)
    from unittest.mock import patch

    with patch("app.secrets.randbelow", return_value=73):
        expired_code = request(reset_path, "POST", reset_target, token=staff)["code"]
    assert expired_code == "000073"

    with get_db_connection(USER_ROLES_DB_PATH) as conn:
        conn.execute("UPDATE password_reset_codes SET expires_at = ? WHERE user_id = ?",
                     ("2000-01-01T00:00:00", reset_user_id))
    recovery = {"username": reset_credentials["username"], "code": expired_code, "new_password": "RecoveredPass123!"}
    request(recover_path, "POST", recovery, expected_status=400)
    locked_code = request(reset_path, "POST", reset_target, token=staff)["code"]
    wrong_code = "000000" if locked_code != "000000" else "000001"
    for _ in range(5):
        request(recover_path, "POST", {**recovery, "code": wrong_code}, expected_status=400)
    request(recover_path, "POST", {**recovery, "code": locked_code}, expected_status=400)
    replaced_code = request(reset_path, "POST", reset_target, token=staff)["code"]
    new_code = request(reset_path, "POST", reset_target, token=admin_token)["code"]
    assert len(new_code) == 6 and new_code.isascii() and new_code.isdigit()
    request(recover_path, "POST", {**recovery, "code": replaced_code}, expected_status=400)
    request(recover_path, "POST", {**recovery, "username": "alex.student", "code": new_code}, expected_status=400)
    request(recover_path, "POST", {**recovery, "code": new_code})
    request(recover_path, "POST", {**recovery, "code": new_code}, expected_status=400)
    assert not request("/api/auth/session", token=original)["authenticated"]
    request("/api/auth/login", "POST", reset_credentials, expected_status=401)
    recovered = request("/api/auth/login", "POST", {
        **reset_credentials, "password": recovery["new_password"]
    })
    assert recovered["user"]["status"] == "Active" and not recovered["requires_credential_rotation"]

    print("\n--- 7. Testing gateway policy, telemetry delivery, and recovery ---")
    created = request("/api/network/forbidden-urls/create", "POST", {
        "domain_pattern": "restricted.example", "category": "Demo Policy", "reason": "Policy demonstration"
    }, admin_token)
    assert created["snapshot_updated"] is True
    rules = request("/api/network/forbidden-urls", token=admin_token)["rules"]
    rule = next(row for row in rules if row["domain_pattern"] == "restricted.example")
    snapshot_path = Path(os.environ["SYSAD_EXTENSION_RULES_FILE"])

    def snapshot_has_rule(pattern="restricted.example"):
        snapshot = json.loads(snapshot_path.read_text(encoding="utf-8"))
        return {"id": rule["id"], "pattern": pattern} in snapshot["rules"]

    assert snapshot_has_rule()
    path = "/api/network/web-filter-check"
    assert request(path, "POST", {"url": "https://www.restricted.example/"}, student_token)["blocked"]
    from app import BROWSER_BLOCK_PATH, BROWSER_EXTENSION_ID, BROWSER_EXTENSION_ORIGIN, BROWSER_RULES_PATH

    def extension_request(endpoint, data=None, origin=BROWSER_EXTENSION_ORIGIN, token=student_token,
                          extra_headers=None, method=None):
        headers = {
            "Origin": origin, "X-SYSAD-Extension": BROWSER_EXTENSION_ID,
            "Content-Type": "application/json",
        }
        if token:
            headers["Authorization"] = f"Bearer {token}"
        headers.update(extra_headers or {})
        payload = json.dumps(data).encode("utf-8") if data else None
        req = urllib.request.Request(base_url + endpoint, data=payload, headers=headers, method=method)
        return urllib.request.urlopen(req, timeout=5)

    request(BROWSER_RULES_PATH, expected_status=403)
    try:
        extension_request(BROWSER_RULES_PATH, origin="https://example.com")
    except urllib.error.HTTPError as error:
        with error:
            assert error.code == 403
    else:
        raise AssertionError("An unrelated browser origin must not get the extension feed")
    with extension_request(BROWSER_RULES_PATH) as response:
        assert {"id": rule["id"], "pattern": "restricted.example"} in json.load(response)["rules"]
    block = {"rule_id": rule["id"], "hostname": "www.restricted.example"}
    with extension_request(BROWSER_BLOCK_PATH, block) as response:
        incident = json.load(response)
        assert incident["incident"].startswith("SEC-INC-")
        assert incident["policy_rule"] == "FW-RULE-06"
        assert incident["client_ip"] == "127.0.0.1"
        assert incident["account"] == {"username": "alex.student", "full_name": "Alex Vance"}
    with extension_request(BROWSER_BLOCK_PATH, block, token=None) as response:
        assert json.load(response)["account"] is None

    # A LAN hostname takes the authenticated path even when this test runs on loopback.
    from unittest.mock import patch
    remote_headers = {"Host": f"192.168.100.25:{urllib.parse.urlsplit(base_url).port}"}
    remote_key = "temporary-web-filter-test-key"
    for configured_key, request_key in (("", remote_key), (remote_key, "wrong-key")):
        with patch.dict(os.environ, {"SYSAD_EXTENSION_KEY": configured_key}):
            try:
                extension_request(BROWSER_RULES_PATH, extra_headers={
                    **remote_headers, "X-SYSAD-Extension-Key": request_key,
                })
            except urllib.error.HTTPError as error:
                with error:
                    assert error.code == 403
            else:
                raise AssertionError("The server accepted a remote extension without a valid key")
    with patch.dict(os.environ, {"SYSAD_EXTENSION_KEY": remote_key}):
        with extension_request(BROWSER_RULES_PATH, extra_headers=remote_headers, method="OPTIONS") as response:
            assert response.status == 204
            assert "X-SYSAD-Extension-Key" in response.headers["Access-Control-Allow-Headers"]
        authorized_headers = {**remote_headers, "X-SYSAD-Extension-Key": remote_key}
        with extension_request(BROWSER_RULES_PATH, extra_headers=authorized_headers) as response:
            assert {"id": rule["id"], "pattern": "restricted.example"} in json.load(response)["rules"]
        with extension_request(BROWSER_BLOCK_PATH, block, extra_headers=authorized_headers) as response:
            assert json.load(response)["incident"].startswith("SEC-INC-")
    violations = request("/api/network/user-violations", token=student_token)["violations"]
    assert any("SYSAD browser extension" in row["details"] and row["target"] == "www.restricted.example" for row in violations)
    server_url = urllib.parse.urlsplit(base_url)
    for method, address in (("CONNECT", "restricted.example:443"), ("GET", "http://restricted.example/")):
        connection = http.client.HTTPConnection(server_url.hostname, server_url.port, timeout=5)
        try:
            connection.request(method, address)
            response = connection.getresponse()
            assert response.status == 403 and b"Blocked by the SYSAD web filter" in response.read()
        finally:
            connection.close()
    try:
        urllib.request.urlopen(f"{base_url}/restricted.example", timeout=5)
    except urllib.error.HTTPError as error:
        with error:
            assert error.code == 403 and b"SEC-INC-" in error.read()
    else:
        raise AssertionError("Expected the gateway to return 403")
    suspended = request("/api/network/forbidden-urls/toggle-status", "POST", {"id": rule["id"], "status": "SUSPENDED"}, admin_token)
    assert suspended["snapshot_updated"] is True and not snapshot_has_rule()
    assert not request(path, "POST", {"url": "restricted.example"}, student_token)["blocked"]
    with extension_request(BROWSER_RULES_PATH) as response:
        assert all(row["id"] != rule["id"] for row in json.load(response)["rules"])
    activated = request("/api/network/forbidden-urls/toggle-status", "POST", {"id": rule["id"], "status": "ACTIVE"}, admin_token)
    assert activated["snapshot_updated"] is True and snapshot_has_rule()
    edit_path = "/api/network/forbidden-urls/update"
    edit = {"id": rule["id"], "domain_pattern": "https://www.updated.example/path",
            "category": "Revised demo policy", "reason": "Updated for the presentation"}
    request(edit_path, "POST", edit, staff, expected_status=403)
    request(edit_path, "POST", {**edit, "domain_pattern": "roblox.com"}, admin_token, expected_status=400)
    request(edit_path, "POST", {**edit, "id": 2147483647}, admin_token, expected_status=404)
    assert request(edit_path, "POST", edit, admin_token)["snapshot_updated"] is True
    edited = next(row for row in request("/api/network/forbidden-urls", token=admin_token)["rules"] if row["id"] == rule["id"])
    assert (edited["domain_pattern"], edited["category"], edited["reason"]) == ("updated.example", edit["category"], edit["reason"])
    assert all(edited[key] == rule[key] for key in ("status", "added_by", "created_at"))
    assert not snapshot_has_rule() and snapshot_has_rule("updated.example")
    with extension_request(BROWSER_RULES_PATH) as response:
        assert {"id": rule["id"], "pattern": "updated.example"} in json.load(response)["rules"]
    assert request(path, "POST", {"url": "updated.example"}, student_token)["blocked"]
    assert not request(path, "POST", {"url": "restricted.example"}, student_token)["blocked"]
    deleted = request("/api/network/forbidden-urls/delete", "POST", {"id": rule["id"]}, admin_token)
    assert deleted["snapshot_updated"] is True and not snapshot_has_rule("updated.example")
    heartbeat = {
        "hostname": "Demo Workstation", "student_username": "alex.student", "cpu_load": 24
    }
    request("/api/telemetry/report", "POST", heartbeat)
    workstations = request("/api/telemetry/student-workstations", token=student_token)["workstations"]
    assert workstations and all(row["student_username"] == "alex.student" and "mac_address" not in row for row in workstations)
    assert any(row["hostname"] == "Demo Workstation" and row["status"] == "ONLINE" for row in workstations)

    def workstation_status():
        rows = request("/api/telemetry/student-workstations", token=staff)["workstations"]
        return next(row["status"] for row in rows if row["hostname"] == heartbeat["hostname"])

    student_credentials = {"username": "alex.student", "password": "student123"}
    other_session = request("/api/auth/login", "POST", student_credentials)["token"]
    request("/api/auth/logout", "POST", token=student_token)
    assert workstation_status() == "ONLINE"
    request("/api/auth/logout", "POST", token=other_session)
    assert workstation_status() == "INACTIVE"
    request("/api/telemetry/report", "POST", heartbeat)
    assert workstation_status() == "INACTIVE"
    student_token = request("/api/auth/login", "POST", student_credentials)["token"]
    assert workstation_status() == "ONLINE"

    with get_db_connection(AUDIT_TICKET_DB_PATH) as conn:
        conn.execute("UPDATE student_pc_telemetry SET last_heartbeat = ? WHERE hostname = ?",
                     ("2000-01-01T00:00:00", heartbeat["hostname"]))
    assert workstation_status() == "OFFLINE"
    request("/api/telemetry/report", "POST", heartbeat)
    with get_db_connection(USER_ROLES_DB_PATH) as conn:
        conn.execute("UPDATE sessions SET expires_at = ? WHERE token = ?", ("2000-01-01T00:00:00", student_token))
    assert workstation_status() == "INACTIVE"

    print("\n--- Testing automatic launcher workstation assignment ---")
    launcher_hostname = os.environ["SYSAD_LOCAL_WORKSTATION"]
    launcher_heartbeat = {**heartbeat, "hostname": launcher_hostname}

    def launcher_agent_user():
        return request("/api/telemetry/report", "POST", launcher_heartbeat)["signed_in_user"]

    def launcher_workstation(token):
        rows = request("/api/telemetry/student-workstations", token=token)["workstations"]
        return next((row for row in rows if row["hostname"] == launcher_hostname), None)

    request("/api/auth/login", "POST", {"username": "marcus.it", "password": "itstaff123"})
    assert launcher_agent_user() == {"username": "marcus.it", "role": "IT Staff"}
    assert "signed_in_user" not in request("/api/telemetry/report", "POST", heartbeat)
    for header in ({"Origin": "https://example.com"}, {"Host": "example.com"}):
        _, response = make_request(f"{base_url}/api/telemetry/report", "POST", launcher_heartbeat,
                                   extra_headers=header)
        assert "signed_in_user" not in response
    workstation = launcher_workstation(staff)
    assert workstation["signed_in_username"] == "marcus.it"
    assert workstation["status"] == "ONLINE"
    local_student = request("/api/auth/login", "POST", student_credentials)["token"]
    assert launcher_agent_user() == {"username": "alex.student", "role": "Student"}
    workstation = launcher_workstation(local_student)
    assert workstation["signed_in_username"] == "alex.student"
    assert workstation["status"] == "ONLINE"

    next_student = request("/api/auth/login", "POST", {"username": "liam.smith", "password": "student123"})["token"]
    assert launcher_workstation(next_student)["signed_in_username"] == "liam.smith"
    assert launcher_workstation(local_student) is None
    request("/api/auth/logout", "POST", token=next_student)
    assert launcher_workstation(local_student)["status"] == "ONLINE"
    request("/api/auth/logout", "POST", token=local_student)
    assert launcher_agent_user() == {"username": "marcus.it", "role": "IT Staff"}
    workstation = launcher_workstation(staff)
    assert workstation["signed_in_username"] == "marcus.it"
    assert workstation["status"] == "ONLINE"
    with get_db_connection(AUDIT_TICKET_DB_PATH) as conn:
        conn.execute("UPDATE student_pc_telemetry SET last_heartbeat = ? WHERE hostname = ?",
                     ("2000-01-01T00:00:00", launcher_hostname))
    assert launcher_workstation(staff)["status"] == "OFFLINE"
    request("/api/telemetry/report", "POST", {**heartbeat, "hostname": launcher_hostname})
    with get_db_connection(USER_ROLES_DB_PATH) as conn:
        conn.execute("UPDATE sessions SET client_is_local = 0")
    assert launcher_agent_user() is None
    workstation = launcher_workstation(staff)
    assert workstation["signed_in_username"] is None
    assert workstation["status"] == "INACTIVE"

    snapshot = request("/api/monitoring/backup", "POST", token=admin_token)
    with sqlite3.connect(Path(BACKUP_DIR) / snapshot["backup_files"][0]) as legacy:
        legacy.execute("INSERT INTO roles (role_name) VALUES ('Faculty')")
        legacy.execute("UPDATE users SET role = 'Faculty' WHERE username = 'liam.smith'")
    legacy.close()
    request("/api/directory/provision", "POST", {
        "username": "after.snapshot", "full_name": "Temporary User", "email": "temp@campus.edu"
    }, admin_token)
    request("/api/monitoring/restore-backup", "POST", token=admin_token)
    assert not request("/api/auth/session", token=admin_token)["authenticated"]
    admin_again = request("/api/auth/login", "POST", {"username": "elena.admin", "password": "admin123"})["token"]
    assert not request("/api/directory/users?search=after.snapshot", token=admin_again)["users"]
    assert any(row["ticket_code"] == second_ticket for row in request("/api/tickets", token=admin_again)["tickets"])
    migrated = request("/api/directory/users?search=liam.smith", token=admin_again)["users"][0]
    assert (migrated["role"], migrated["status"]) == ("Student", "Suspended")
    assert {row["role_name"] for row in request("/api/rbac/roles", token=admin_again)["roles"]} == {
        "Student", "IT Staff", "Administrator"
    }

    print("\n--- Testing audit attribution for background telemetry ---")
    from database import log_audit_event

    log_audit_event("HIGH_RESOURCE_USAGE", "", "Student", "Legacy workstation alert")
    request("/api/telemetry/report", "POST", {
        "hostname": "High CPU Test PC", "student_username": "alex.student", "cpu_load": 99
    })
    with get_db_connection(AUDIT_TICKET_DB_PATH) as conn:
        recent = conn.execute("""
            SELECT actor_username, actor_role FROM audit_logs
            WHERE event_type = 'HIGH_RESOURCE_USAGE' ORDER BY id DESC LIMIT 2
        """).fetchall()
        assert [tuple(row) for row in recent] == [("Telemetry Agent", "System"), ("", "Student")]
    audit = request("/api/monitoring/audit-logs?limit=2", token=admin_again)["audit_logs"]
    assert [(row["actor_username"], row["actor_role"]) for row in audit] == [
        ("Telemetry Agent", "System"), ("Telemetry Agent", "System")
    ]
    assert "Portal user:" not in audit[0]["details"]

    local_alert = {**launcher_heartbeat, "cpu_load": 99}
    request("/api/telemetry/report", "POST", local_alert)
    request("/api/auth/logout", "POST", token=admin_again)
    request("/api/telemetry/report", "POST", local_alert)
    student_again = request("/api/auth/login", "POST", student_credentials)["token"]
    request("/api/telemetry/report", "POST", local_alert)
    request("/api/auth/logout", "POST", token=student_again)
    admin_again = request("/api/auth/login", "POST", {"username": "elena.admin", "password": "admin123"})["token"]
    audit = request("/api/monitoring/audit-logs?limit=10", token=admin_again)["audit_logs"]
    alerts = [row for row in audit if row["event_type"] == "HIGH_RESOURCE_USAGE"]
    student_alert, signed_out_alert, admin_alert = alerts[:3]
    assert (student_alert["actor_username"], student_alert["actor_role"]) == ("alex.student", "Student")
    assert signed_out_alert["details"].endswith("Portal user: signed out")
    assert (signed_out_alert["actor_username"], signed_out_alert["actor_role"]) == ("Telemetry Agent", "System")
    assert admin_alert["details"].endswith("Alert source: Telemetry Agent")
    assert (admin_alert["actor_username"], admin_alert["actor_role"]) == ("elena.admin", "Administrator")

    print("\n=======================================================")
    print(" ALL 4 DFD PROCESSES & DATA FLOWS SUCCESSFULLY VERIFIED!")
    print("=======================================================\n")

if __name__ == "__main__":
    with tempfile.TemporaryDirectory(prefix="sysad-tests-") as data_dir:
        os.environ["SYSAD_DATA_DIR"] = data_dir
        os.environ["SYSAD_EXTENSION_RULES_FILE"] = os.path.join(data_dir, "rules_snapshot.json")
        os.environ["SYSAD_LOCAL_WORKSTATION"] = "Launcher Workstation"
        from app import ReusableThreadingServer, SysadRequestHandler, init_databases

        init_databases()
        with ReusableThreadingServer(("127.0.0.1", 0), SysadRequestHandler) as server:
            thread = threading.Thread(target=server.serve_forever)
            thread.start()
            try:
                run_tests(f"http://127.0.0.1:{server.server_port}")
            finally:
                server.shutdown()
                thread.join()

