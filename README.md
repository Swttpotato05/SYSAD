# SYSAD Centralized User Lifecycle & Access Control Portal

A Systems Administration (SYSAD) and IT Service Management portal with four DFD processes, three roles, and two SQLite data stores.

## Presentation walkthrough

From the project folder on Windows, run:

```powershell
.\start_system.bat demo
```

Open `http://127.0.0.1:8000` if the browser does not open automatically. This mode uses the dedicated `.sysad-demo/data` directory and starts a local agent. The workstation shows the most recently signed-in SYSAD account on the launcher machine. The demo database keeps changes between launches. To start a separate fresh rehearsal, close the demo and rename `.sysad-demo` before starting again.

From another PowerShell window in the project folder, run `.\start_system.bat stop` to shut down the local server and its telemetry agent. Use the same command for the standard and demo profiles.

1. Sign in as **Student** and report a Hardware or Network problem. With **SYSAD Web Filter** synced and the rule active, open `https://www.roblox.com/` in the browser to show the block page and incident notice.
2. Sign in as **IT Staff**, find the ticket in the ledger, and assign or resolve it. For onboarding, register a student from the sign-in page and approve them from the IT directory.
3. Sign in as **Administrator**. Open **Roles and Permissions**, then **Reliability & Recovery** for measured hardware and snapshot backup. Use **Operations & Web Policy** to add or suspend a prohibited website rule and show the three active runtime security settings.
4. To demonstrate mandatory password rotation, use the Aging Account below. Its password changes during that rehearsal. To demonstrate recovery, create a snapshot first and sign in again after restoring it.

### Architecture reference and demo limits

| Area | What to show |
| --- | --- |
| Web filter | The portal gateway evaluates policy and records audit events. The direct gateway page returns HTTP 403 for a blocked domain. The firewall register records desired policy for IT staff to apply on network equipment. |
| Maintenance | The backup action exports SQLite snapshots of both stores. Rapid Recovery restores the identity store and clears its sessions while retaining current tickets and audit history. |
| Runtime configuration | Session lifetime, failed-login limit, and credential rotation days take effect for subsequent sign-ins. |
| Deployment | This walkthrough uses the local Windows launcher. Docker and Windows Server deployment files are placeholders. The Linux deployment script referenced by the architecture PDF is absent. |

---

## Verification of the 6 Expected Outcomes

The system has been specifically architected and verified to achieve the expected outcomes:

### 1.  Automated Account Management
* **Automated Batch Onboarding**: Generates a student cohort in a single action (`POST /api/directory/batch-onboard`).
* **Automated Orphan Account Cleanup**: Scans for accounts inactive for >120 days and automatically transitions them to `Suspended` (`POST /api/directory/auto-cleanup`), reducing administrative burden.
* **Full CRUD Operations**: Immediate automated provisioning, modification, and deletion.

### 2.  Enhanced Network Security (Granular RBAC)
* **RBAC Policy Engine**: Granular permissions (Ticket Submission, Triage, User Management, Firewall Rules, Telemetry, Snapshot Recovery, Audit Logs) dynamically enforced per role.
* **Network & Endpoint Isolation**: Students can only view their own tickets and cannot access administrative tools.

### 3.  Proactive Threat Prevention
* **Aging Profile Tracking**: Scans for accounts inactive >90 days, flagging them with warning alerts before they become security liabilities.
* **Mandatory Credential Rotation**: Automatically flags aging or stale profiles with `must_rotate_password = 1`, enforcing password updates upon login.
* **Forgot Password**: IT Staff can use **Issue Reset Code** on student accounts in the directory. Administrators can issue codes for other accounts. The user enters the privately shared six-digit code under **Forgot password?** and sets a new password. A code expires after 15 minutes, one use, or five incorrect attempts. Successful recovery signs out the account's existing sessions.
* **Session Invalidation**: Suspended accounts lose access immediately. The portal also enforces expiration and supports manual revocation from the active sessions ledger.

### 4.  Accelerated Incident Resolution
* **Ticket Prioritization**: Troubleshooting Ledger organizes tickets by urgency (`Critical > High > Medium > Low`), ensuring system outages and classroom blocks are triaged first.
* **Audited Trail of Permission Changes**: Technicians can directly review a specialized audit trail of recent permission, RBAC, and firewall modifications (`GET /api/monitoring/permission-audit-trail`) to instantly correlate outages with configuration drift.

### 5. High Infrastructure Reliability
* **Continuous Hardware Telemetry**: Live performance monitoring of CPU load, RAM memory usage, Disk storage capacity, and active sessions with threshold alerts.
* **Database Snapshots**: IT Staff and Administrators can create timestamped snapshots of both SQLite databases.
* **Rapid Recovery**: Administrators can restore the identity database from a validated snapshot through the portal.

### 6.  Optimized IT Operations
* **Campus Firewall Policy Register**: Maintains network policy records and logs changes.
* **Prohibited URL & Domain Governance**: Add, suspend, or delete blocked domains and keywords. The portal gateway uses saved rules immediately.
* **Runtime Security Settings**: Configure session lifetime, password age, and the failed-login limit.

---

##  Default Test Accounts

| Actor | Username | Password | Role | Primary Operational Capabilities |
| :--- | :--- | :--- | :--- | :--- |
| **Student** | `alex.student` | `student123` | **Student** | Reports user-driven problems, monitors live ticket status, updates credentials |
| **IT Staff** | `marcus.it` | `itstaff123` | **IT Staff** | Prioritized triage queue, automated batch onboarding, firewall toggling, telemetry |
| **Administrator** | `elena.admin` | `admin123` | **Administrator** | RBAC matrix, identity restore, runtime settings, and audit logs |
| *Aging Account* | `kevin.aging` | `student123` | **Aging Student** | Inactive >90 days, flagged for mandatory credential rotation |

---

##  Running the System

### 1. Start the server

Install the Python telemetry dependency on a new workstation:

```powershell
python -m pip install --target .sysad-deps -r requirements.txt
```

* Double-click `start_system.bat` to open the existing local data. The first terminal runs the server and shows telemetry heartbeats and the current local SYSAD user. If SYSAD is already running, a new terminal shows the current user and agent status every ten seconds. Pressing Ctrl+C in the status terminal closes that monitor and leaves the server running.
* To start the web server by itself, run:
  ```powershell
  $env:PYTHONPATH = (Resolve-Path .sysad-deps).Path
  python -B app.py
  ```
Navigate to **`http://127.0.0.1:8000`** in your browser.

### Filter URLs directly in the browser

#### Browser extension for Edge, Chrome, and Opera

1. Start SYSAD with `start_system.bat`.
2. Open `edge://extensions` in Edge, `chrome://extensions` in Google Chrome, or `opera:extensions` in Opera. Turn on **Developer mode**, click **Load unpacked**, and select this project's `browser_extension` folder.
3. Click the **SYSAD Web Filter** extension and choose **Sync rules now**. Type an active prohibited domain, such as `https://roblox.com`, into the address bar.

The extension normally checks for active domain and hostname keyword rules about every 30 seconds. If it cannot retrieve the rules, it pauses website blocking and resumes after the next successful sync. Closing the portal tab leaves blocking active as long as the SYSAD server is running. Open the extension popup or click **Sync rules now** to check immediately. The custom block page reports the hostname and matched rule to **Audit Logs** when SYSAD is reachable. Install the extension in each browser profile where you want the filter.

Starting SYSAD with the Windows launcher also writes `browser_extension/rules_snapshot.json` for the running profile. SYSAD refreshes this file when an administrator adds, edits, suspends, activates, or deletes a rule. The extension applies rules from the live portal.

#### Connect an extension on a second PC

1. On the server laptop, open PowerShell in the project folder and start SYSAD with:

   ```powershell
   $env:SYSAD_HOST = '0.0.0.0'
   $env:SYSAD_EXTENSION_KEY = Read-Host 'Enter a private web filter key'
   .\start_system.bat
   ```

   Use the regular launcher and scope TCP port 8000 to your trusted lab network. The web filter key is separate from `SYSAD_AGENT_KEY`. Use demo accounts on the HTTP lab connection.
2. On the second PC, load or reload the updated extension. Open its popup, enter the laptop's SYSAD URL, such as `http://192.168.100.25:8000`, and enter the same web filter key. Click **Save server & sync**.
3. Test a site on the active prohibited list. The second PC pauses blocking at the next check after the server stops and resumes after the server restarts with the same key. The extension popup's **Sync rules now** button checks immediately.

#### Optional proxy browser demo

1. Start SYSAD with `start_system.bat`.
2. Run `test_edge_chrome_block.bat`. It opens a separate Edge or Chrome profile that uses the local SYSAD proxy, without changing the Windows proxy.
3. Type a URL directly into that window's address bar. Check that an active prohibited domain is blocked, then try a permitted domain.

The proxy forwards allowed HTTPS traffic with its original encryption. HTTPS decisions use the destination hostname and Edge displays its own connection error when the proxy denies the connection. Open `http://127.0.0.1:8000/gateway?url=roblox.com` to view the detailed gateway response directly. The administrator can review blocked proxy requests in the audit log.

### 2. Run the Verification Test Suite
Both test commands use disposable databases. The HTTP suite starts its own loopback server.
```powershell
python -B -X utf8 unit_test.py
python -B -X utf8 test_system.py
```

---

##  Client-Side Telemetry Agent (Student PC Monitoring)

Due to browser security sandboxing, web browsers cannot directly query physical CPU, RAM, or Disk metrics from the operating system. To satisfy this requirement, a standalone **Client-Side Telemetry Agent** is deployed in the [`student_agent/`](file:///c:/Users/ivan/Desktop/SYSAD%20System/student_agent) folder:

### 1. Structure
* `student_agent/package.json`: Configures the agent project and dependencies (`systeminformation`).
* `student_agent/agent.js`: Node.js background program that gathers:
  - **CPU Load**: via `si.currentLoad()` / `os.cpus()`
  - **RAM Consumption**: via `si.mem()` / `os.totalmem()` & `os.freemem()`
  - **Storage Volume**: via `si.fsSize()` / `fs.statfsSync()`
  - **Unique Identifier**: Machine Hostname and MAC address
* `student_agent/run_agent.bat`: Double-click batch launcher for students.
* `student_agent/agent.py`: Optional lightweight Python equivalent.

### 2. How to Run the Agent
1. Open a terminal in the `student_agent` directory:
   ```cmd
   cd student_agent
   npm install
   node agent.js
   ```
   *(Or simply double-click `run_agent.bat`)*
2. The agent reports to `http://127.0.0.1:8000/api/telemetry/report` every five seconds. The Windows launcher pairs its workstation with the latest active SYSAD sign-in through `127.0.0.1` or `localhost` on that machine. For standalone agents on a trusted lab network, set `STUDENT_USER` for the assigned student, configure `SYSAD_HOST` on the server and `SYSAD_SERVER_HOST` on the agent, and use the same `SYSAD_AGENT_KEY` on both.
3. Log in as **`marcus.it`** (IT Staff) or **`elena.admin`** (Administrator) to monitor the live-updating fleet under **Connected Student Workstations**.
   **ONLINE** requires an active portal session and a heartbeat within 25 seconds. The launcher accepts any SYSAD role on the local PC. A standalone agent follows its assigned student. **INACTIVE** means there is no active session for the workstation. **OFFLINE** means the agent's heartbeat is overdue while a qualifying user is signed in.
