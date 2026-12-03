# SYSAD System: Full End-to-End Operational Workflow

This document provides comprehensive operational documentation and system architecture flowcharts for the **SYSAD Centralized Portal & Infrastructure Governance System**. It details each subsystem, state transition, and role-based operational path across the application.

---

## 1. Master System Architecture Flowchart

```mermaid
flowchart TD
    classDef student fill:#0f172a,stroke:#38bdf8,stroke-width:2px,color:#f8fafc;
    classDef staff fill:#0f172a,stroke:#818cf8,stroke-width:2px,color:#f8fafc;
    classDef admin fill:#0f172a,stroke:#f43f5e,stroke-width:2px,color:#f8fafc;
    classDef engine fill:#1e293b,stroke:#06b6d4,stroke-width:2px,color:#f8fafc;
    classDef db fill:#182238,stroke:#10b981,stroke-width:2px,color:#f8fafc;

    User["User Portal Access (http://127.0.0.1:8000)"] --> BranchRole{"Authentication & Role Verification"}

    BranchRole -->|"New Student"| WF1["1. Student Self-Registration (Email & Year Level)"]
    BranchRole -->|"Existing Account"| WF2["2. Authentication & Brute-Force Lockout Engine"]

    WF2 -->|"Role: Student"| StudentDash["Student Academic IT Dashboard"]
    WF2 -->|"Role: IT Staff"| ITDash["IT Staff Operations Console"]
    WF2 -->|"Role: Administrator"| AdminDash["Executive Administrator Infrastructure Console"]

    StudentDash --> WF3["3. Personal Hardware Telemetry Streaming"]
    StudentDash --> WF4["4. Web Filter Inspection & Security Notices"]
    StudentDash --> WF5["5. Incident Trouble Ticket Submission"]

    ITDash & AdminDash --> WF1Approve["Approve / Reject Student Registrations"]
    ITDash & AdminDash --> WF5Triage["Triage & Resolve Urgent Outage Tickets"]
    ITDash & AdminDash --> WF3Fleet["Monitor Connected Student Workstations Fleet"]
    ITDash & AdminDash --> WF6["6. Proactive Threat Prevention & Inactive Governance"]
    ITDash & AdminDash --> WF7["7. High Reliability: Snapshots & Rapid Recovery"]
    BackgroundEngine["Automated Policy Daemon"] --> WF8["8. Autonomous Firewall Engine & Server Configuration"]

    WF1 & WF2 & WF6 --> DB1[("Data Store D1: user_roles.db")]
    WF3 & WF4 & WF5 & WF7 & WF8 --> DB2[("Data Store D2: audit_ticket_logs.db")]

    class User,StudentDash student;
    class ITDash staff;
    class AdminDash admin;
    class BranchRole,WF1,WF2,WF3,WF4,WF5,WF6,WF7,WF8,WF1Approve,WF5Triage,WF3Fleet,BackgroundEngine engine;
    class DB1,DB2 db;
```

---

## 2. Workflow 1: Student Registration & Verification Lifecycle

```mermaid
flowchart TD
    classDef proc fill:#1e293b,stroke:#06b6d4,stroke-width:2px,color:#f8fafc;
    classDef decision fill:#1e293b,stroke:#f59e0b,stroke-width:2px,color:#f8fafc;
    classDef success fill:#064e3b,stroke:#10b981,stroke-width:2px,color:#f8fafc;
    classDef danger fill:#4c0519,stroke:#f43f5e,stroke-width:2px,color:#f8fafc;

    Start["Student Submits Registration Form<br>(Full Name, Username, Email, Dept, Year Level: 1st-4th)"] --> CreatePending["Account Created in user_roles.db<br>Status: 'Pending Approval'"]

    CreatePending --> Gating["Login Gated: Access Blocked<br>HTTP 403: 'Pending IT Approval'"]
    CreatePending --> AlertBanner["Pending Alert Notification<br>Posted to Admin & IT Staff Feeds"]

    AlertBanner --> Review["Admin / IT Staff Reviews Pending Student<br>(Academic Details, Email, Year Level)"]

    Review --> Choice{"Action Decision"}

    Choice -->|"Click Approve"| Approved["Status Changed to 'Active'<br>+ Audit Event Recorded"]
    Choice -->|"Click Reject"| Rejected["Application Purged from Database<br>+ Audit Event Recorded"]

    Approved --> ActiveStudent["Student Can Now Sign In Normally"]
    Rejected --> EndState["Application Permanently Purged"]

    class Start,CreatePending,Gating,AlertBanner,Review proc;
    class Choice decision;
    class Approved,ActiveStudent success;
    class Rejected,EndState danger;
```

### Operational Details:
1. **Student Registration Input**:
   - **Full Name**: Student legal name.
   - **Username**: Unique academic login identifier.
   - **Email Address**: Institutional contact address (e.g., `jordan.student@campus.edu`).
   - **Academic Department**: `Information Technology` or `Computer Science`.
   - **Year Level**: Dropdown selection with accessible black text styling (`1st Year`, `2nd Year`, `3rd Year`, `4th Year`).
   - **Password & Confirmation**: Verified against 6+ character minimum complexity.
2. **Account Gating**: Stored in `user_roles.db` with `status = 'Pending Approval'`. Immediate login attempts are blocked with HTTP 403.
3. **Staff Triage Feed**: Displayed in the Pending Approval banner and Directory filter. IT Staff and Administrators can approve or reject with one click.
4. **Audit Logging**: Logs `STUDENT_REGISTRATION_SUBMITTED`, `STUDENT_REGISTRATION_APPROVED`, or `STUDENT_REGISTRATION_REJECTED` in `audit_logs`.

---

## 3. Workflow 2: Authentication, Granular RBAC & Brute-Force Mitigation

```mermaid
flowchart TD
    classDef proc fill:#1e293b,stroke:#06b6d4,stroke-width:2px,color:#f8fafc;
    classDef decision fill:#1e293b,stroke:#f59e0b,stroke-width:2px,color:#f8fafc;
    classDef success fill:#064e3b,stroke:#10b981,stroke-width:2px,color:#f8fafc;
    classDef danger fill:#4c0519,stroke:#f43f5e,stroke-width:2px,color:#f8fafc;

    LoginInput["User Enters Username & Password"] --> Lookup["Query user_roles.db"]

    Lookup --> CheckUser{"User Exists?"}
    CheckUser -->|"No"| FailAuth["Return 401 Unauthorized"]

    CheckUser -->|"Yes"| CheckSuspended{"Account Suspended?"}
    CheckSuspended -->|"Yes"| BlockSuspended["Deny Login: Account Suspended"]

    CheckSuspended -->|"No"| CheckPending{"Status == Pending Approval?"}
    CheckPending -->|"Yes"| BlockPending["Deny Login: Awaiting IT Approval"]

    CheckPending -->|"No"| VerifyHash{"Password Match?"}

    VerifyHash -->|"Invalid"| IncAttempts["Increment failed_attempts (+1)"]
    IncAttempts --> CheckThreshold{"failed_attempts >= max_failed_logins?"}
    CheckThreshold -->|"Yes (Policy Limit)"| Lockout["Lock Account: Set Status = 'Suspended'<br>Log ACCOUNT_LOCKOUT Audit Event"]
    CheckThreshold -->|"No"| ReturnError["Return 401 (Remaining Attempts Shown)"]

    VerifyHash -->|"Valid"| ResetFailures["Reset failed_attempts = 0<br>Generate Secure Bearer Session Token"]
    ResetFailures --> DynamicBinding["Dynamically Bind Workstation Telemetry<br>(student_pc_telemetry.student_username = user)"]
    DynamicBinding --> CheckRotation{"must_rotate_password == 1?"}
    CheckRotation -->|"Yes"| ForceRotate["Route to Mandatory Password Change Modal"]
    CheckRotation -->|"No"| GrantSession["Route to Role-Specific Dashboard<br>(Granular RBAC Enforced)"]

    class LoginInput,Lookup,IncAttempts,ResetFailures,DynamicBinding proc;
    class CheckUser,CheckSuspended,CheckPending,VerifyHash,CheckThreshold,CheckRotation decision;
    class GrantSession,ForceRotate success;
    class FailAuth,BlockSuspended,BlockPending,Lockout,ReturnError danger;
```

### Operational Details:
- **Brute-Force Protection**: Tracks `failed_attempts` against `max_failed_logins` policy (default: 5). Exceeding the limit automatically transitions the account to `Suspended` and revokes all active session tokens.
- **Session Tokens Ledger**: Authenticated sessions are stored in `sessions` table. Administrators can open the **Active User Sessions & Access Tokens Ledger** modal and revoke tokens on demand.
- **Granular RBAC & Single-Account Policy Enforcement**:
  - **Global Role Matrix**: Enforces baseline capabilities across `Student`, `IT Staff`, and `Administrator` through the primary Roles and Permissions table. Editing the `Student` role defines the universal default for all enrolled students.
  - **Single Student Account Policy Enforcement Ledger**: Situated directly below the global matrix, this ledger lists every enrolled student along with their academic department, year level, policy status (`Inherited (Role Default)` vs. `Single Account Override Active`), and granted permission badges.
  - **Dedicated Policy Configuration Modal (`modal-student-policy`)**: Clicking **Enforce Permissions** on any student opens an immediate pop-up modal displaying all 8 granular capabilities. Administrators can check or uncheck individual privileges (e.g., granting student assistant triage/telemetry access, or restricting ticket creation) without altering other students.
  - **Dual-Route Backend Persistence**: Saves granular overrides to the `user_permissions` table in `user_roles.db` via `POST /api/rbac/user-permissions/update` with automatic fallback to `POST /api/rbac/roles/update`.
  - **1-Click Reset to Global Default**: Clicking **Reset to Global Default** safely removes the single-account override row, immediately reverting the student back to global Student role inheritance.
  - **Immediate Platform Enforcement**: If `can_submit_tickets` is revoked on a single student account, the student portal dynamically disables the problem submission form with a policy restriction banner, and the backend HTTP endpoint (`/api/tickets/create`) returns HTTP 403.
- **Header Cleanliness**: User greeting banners cleanly display identity without redundant username suffixes (e.g., `Logged in as Elena Rostova`).

```mermaid
flowchart TD
    classDef proc fill:#1e293b,stroke:#06b6d4,stroke-width:2px,color:#f8fafc;
    classDef decision fill:#1e293b,stroke:#f59e0b,stroke-width:2px,color:#f8fafc;
    classDef success fill:#064e3b,stroke:#10b981,stroke-width:2px,color:#f8fafc;
    classDef modal fill:#1e1b4b,stroke:#818cf8,stroke-width:2px,color:#f8fafc;

    AdminView["Administrator Opens 'Roles and Permissions' Tab"] --> Split{"Action Scope"}

    Split -->|"Global Baseline"| GlobalSave["Edit Roles and Permissions Table<br>(Student / IT Staff / Administrator)"]
    GlobalSave --> SaveGlobalDB["Update roles Table in user_roles.db<br>+ Broadcast Universal Defaults"]

    Split -->|"Single Student Override"| Ledger["Search / Select Student in<br>Single Student Account Policy Enforcement Ledger"]
    Ledger --> ClickEnforce["Click 'Enforce Permissions' Button"]
    ClickEnforce --> OpenModal["Pop-up 'Enforce Student Account Permissions' Modal<br>(Displays Student Info & Active Status)"]

    OpenModal --> TogglePerms["Admin Checks / Unchecks Any of 8 Capabilities:<br>- Submit Tickets, View Own, Telemetry, Triage<br>- Manage Users, Backups, Patches, Audit Logs"]

    TogglePerms --> Choice{"Action Decision"}

    Choice -->|"Save & Enforce on Account"| PersistSingle["INSERT / UPDATE user_permissions in user_roles.db<br>+ Log PERMISSION_CHANGE Audit Event"]
    Choice -->|"Reset to Global Default"| ResetSingle["DELETE from user_permissions<br>+ Revert to Global Student Role"]

    PersistSingle & ResetSingle --> RefreshUI["Instant Ledger & Audit Refresh<br>+ Real-time Student Session Resolution"]

    class AdminView,Ledger,ClickEnforce,TogglePerms,PersistSingle,ResetSingle proc;
    class Split,Choice decision;
    class GlobalSave,SaveGlobalDB,RefreshUI success;
    class OpenModal modal;
```

---

## 4. Workflow 3: Automated Startup & Real-Time Hardware Telemetry Pipeline

```mermaid
flowchart TD
    classDef host fill:#0f172a,stroke:#38bdf8,stroke-width:2px,color:#f8fafc;
    classDef server fill:#1e293b,stroke:#06b6d4,stroke-width:2px,color:#f8fafc;
    classDef ui fill:#0f172a,stroke:#10b981,stroke-width:2px,color:#f8fafc;

    subgraph Host Startup & Ingestion
        Batch["start_system.bat Launch"] --> Srv["Python Web Server (app.py:8000)"]
        Batch --> DelayedBrowser["Browser Opens (http://127.0.0.1:8000)"]
        Batch --> AgentBg["Background Telemetry Agent (agent.py)"]
        AgentBg --> Sample["Sample Metrics every 5s:<br>- Hostname & OS Platform<br>- CPU Load %<br>- RAM Used / Total MB<br>- Storage Volume GB & %"]
    end

    Sample -->|"POST /api/telemetry/report"| Heartbeat["Backend Ingestion Endpoint"]

    subgraph Central Server Processing
        Heartbeat --> ResolveUser{"Resolve Workstation Owner"}
        ResolveUser -->|"Active Session"| BindSession["Assign Logged-In Student Username"]
        ResolveUser -->|"Recent Login"| BindRecent["Assign Most Recent Student Account"]
        ResolveUser -->|"OS Environment"| BindOS["Fallback to process.env.USERNAME"]

        BindSession & BindRecent & BindOS --> Upsert["Upsert student_pc_telemetry Record<br>Update Status: 'ONLINE'<br>Update last_heartbeat Timestamp"]
    end

    Upsert --> APIGet["GET /api/telemetry/student-workstations"]

    subgraph Client Dashboards
        APIGet -->|"Student Role"| StudentCard["My Student PC Hardware Telemetry Agent<br>- Hostname (e.g. LAPTOP-KRCB63UR)<br>- Live CPU, RAM, & Storage Bars<br>- Real-Time Polling every 4s"]
        APIGet -->|"Admin / IT Staff Role"| FleetTable["Connected Student Workstations Table<br>- Paginated Fleet Grid (10 per Page)<br>- Online/Offline Status Indicators<br>- Resource Consumption Breakdown"]
    end

    class Batch,Srv,DelayedBrowser,AgentBg,Sample host;
    class Heartbeat,ResolveUser,BindSession,BindRecent,BindOS,Upsert,APIGet server;
    class StudentCard,FleetTable ui;
```

### Operational Details:
- **Automated Dual-Launch**: Double-clicking `start_system.bat` initializes the server, provides socket reuse (`ReusableThreadingServer`), waits 800ms before launching the browser to prevent `Failed to fetch`, and launches the telemetry agent invisibly.
- **Dynamic Identity Binding**: The backend maps the physical machine (`LAPTOP-KRCB63UR`) to the student authenticated in the portal (`ivan`), ensuring the fleet ledger and student widget remain synchronized.
- **Cleaned Display**: Hostname headers display only the machine's name (`LAPTOP-KRCB63UR`) without cluttered parentheses.

---

## 5. Workflow 4: Campus Firewall & Prohibited Web Access Gateway

```mermaid
flowchart TD
    classDef proc fill:#1e293b,stroke:#06b6d4,stroke-width:2px,color:#f8fafc;
    classDef decision fill:#1e293b,stroke:#f59e0b,stroke-width:2px,color:#f8fafc;
    classDef success fill:#064e3b,stroke:#10b981,stroke-width:2px,color:#f8fafc;
    classDef danger fill:#4c0519,stroke:#f43f5e,stroke-width:2px,color:#f8fafc;

    StudentBrowser["Student Navigates or Tests URL<br>(e.g. pirate-bay.org, proxy-vpn.net)"] --> Gateway["Campus Perimeter Gateway<br>(POST /api/network/web-filter-check)"]

    Gateway --> QueryFilters["Check Active Rules in forbidden_websites<br>& firewall_rules (FW-RULE-06 / 07)"]

    QueryFilters --> CheckMatch{"URL Matches Prohibited Pattern?"}

    CheckMatch -->|"Permitted"| AllowTraffic["Allow Connection<br>HTTP 200: Traffic Allowed"]

    CheckMatch -->|"Blocked Category"| DropTraffic["Drop Outbound Packets<br>Generate Campus Security 403 Block Page"]

    DropTraffic --> LogSecurityAudit["Log 'SECURITY_ALERT' in audit_logs<br>Record Incident in Student Violations Ledger"]
    DropTraffic --> StudentBanner["Display Real-Time Security Notice Banner<br>on Student Dashboard"]

    class StudentBrowser,Gateway,QueryFilters,LogSecurityAudit,StudentBanner proc;
    class CheckMatch decision;
    class AllowTraffic success;
    class DropTraffic danger;
```

---

## 6. Workflow 5: Accelerated Incident Resolution & Outage Ledger

```mermaid
flowchart TD
    classDef proc fill:#1e293b,stroke:#06b6d4,stroke-width:2px,color:#f8fafc;
    classDef success fill:#064e3b,stroke:#10b981,stroke-width:2px,color:#f8fafc;

    StudentTicket["Student Submits Trouble Ticket<br>(Category, Urgency, Description)"] --> QueueEngine["Priority Dispatch Engine<br>(Critical > High > Medium > Low)"]

    QueueEngine --> StaffLedger["Outage Ledger Table<br>Urgent & Critical Tickets Ranked at Top"]

    StaffLedger --> OpenModal["IT Technician Opens Ticket Resolution Modal"]
    OpenModal --> CorrelateAudit["Correlate Permission Audits<br>(Examine recent firewall & RBAC changes)"]

    CorrelateAudit --> IdentifyRootCause["Root Cause Identified & Remediated"]
    IdentifyRootCause --> CloseTicket["Submit Diagnostic & Resolution Notes<br>Assign Operator & Set Status: 'Resolved'"]

    CloseTicket --> ReadOnlyLock["Ticket Locked (Read-Only Banner Enforced)"]
    ReadOnlyLock --> StudentNotified["Student Dashboard Updates Ticket Status to 'RESOLVED'"]

    class StudentTicket,QueueEngine,StaffLedger,OpenModal,CorrelateAudit,IdentifyRootCause proc;
    class CloseTicket,ReadOnlyLock,StudentNotified success;
```

---

## 7. Workflow 6: Proactive Threat Prevention & Identity Lifecycle Governance

```mermaid
flowchart TD
    classDef proc fill:#1e293b,stroke:#06b6d4,stroke-width:2px,color:#f8fafc;
    classDef decision fill:#1e293b,stroke:#f59e0b,stroke-width:2px,color:#f8fafc;
    classDef danger fill:#4c0519,stroke:#f43f5e,stroke-width:2px,color:#f8fafc;
    classDef success fill:#064e3b,stroke:#10b981,stroke-width:2px,color:#f8fafc;

    AgingScan["Aging Accounts Scanner<br>(Triggered Manually or on Schedule)"] --> ScanDB["Query users WHERE last_login < Inactivity Threshold"]

    ScanDB --> Evaluate{"Inactivity Age"}

    Evaluate -->|"> 90 Days"| FlagAging["Transition Status to 'Aging'<br>Set must_rotate_password = 1"]
    Evaluate -->|"> 120 Days"| AutoSuspend["Automated Orphan Cleanup:<br>Transition Status to 'Suspended'"]

    FlagAging --> ThreatFeed["Post Warning Card in Alerts Feed<br>(Paginated 4 per view with Prev/Next)"]
    AutoSuspend --> RevokeSessions["Revoke Orphaned Session Tokens:<br>DELETE FROM sessions WHERE user_id = u.id"]

    RevokeSessions --> AuditCleanup["Record AUDIT_ORPHAN_CLEANUP Event"]

    FlagAging --> StudentLogin["Student Attempts Login -> Force Password Rotation Modal"]
    StudentLogin --> Rotated["Password Updated -> Status 'Active'<br>must_rotate_password = 0"]

    class AgingScan,ScanDB,ThreatFeed,RevokeSessions,AuditCleanup proc;
    class Evaluate decision;
    class FlagAging,AutoSuspend danger;
    class StudentLogin,Rotated success;
```

---

## 8. Workflow 7: High Reliability: Snapshot Backups & Rapid Recovery

```mermaid
flowchart TD
    classDef proc fill:#1e293b,stroke:#06b6d4,stroke-width:2px,color:#f8fafc;
    classDef success fill:#064e3b,stroke:#10b981,stroke-width:2px,color:#f8fafc;
    classDef warning fill:#78350f,stroke:#f59e0b,stroke-width:2px,color:#f8fafc;

    AdminBackup["Admin Clicks 'Backup Snapshot'"] --> BackupRoutine["Point-in-Time Database Archival Pipeline"]

    BackupRoutine --> WriteFile["Create timestamped snapshot archive:<br>data/backups/user_roles_recovery_TIMESTAMP.bak"]
    WriteFile --> RecordMaintenance["Insert 'BACKUP' record in maintenance table<br>Log 'BACKUP_CREATED' in audit ledger"]

    Incident["Catastrophic Incident / Database Corruption"] --> AdminRestore["Admin Clicks 'Rapid Recovery'"]

    AdminRestore --> LocateSnapshot["Locate Latest Verified Snapshot Archive"]
    LocateSnapshot --> ReplaceActiveDB["Replace Active SQLite Database with Snapshot File"]

    ReplaceActiveDB --> VerifyIntegrity["Execute SQLite Integrity Verification (PRAGMA integrity_check)"]
    VerifyIntegrity --> SystemRestored["System Restored to Verified Health State<br>Zero Data Loss on Identity Records"]

    class AdminBackup,BackupRoutine,WriteFile,RecordMaintenance,AdminRestore,LocateSnapshot,ReplaceActiveDB proc;
    class Incident warning;
    class VerifyIntegrity,SystemRestored success;
```

### UI Features:
- **Clean Button Controls**: Grouped under `High Reliability: Backup Snapshots & Rapid Recovery` with consistent padding (`gap: 0.65rem`), no misaligned icon emojis, and responsive wrapping.
- **Instant Rollback**: Automatically safeguards database integrity before major patch deployments or bulk directory modifications.

---

## 9. Workflow 8: Autonomous Server Configuration & Perimeter Firewall Engine

The Campus Firewall and Core System Parameters run autonomously as persistent background infrastructure engines. They enforce perimeter filtering, account security policies, and automated backup schedules continuously without requiring manual daily frontend intervention.

```mermaid
flowchart TD
    classDef proc fill:#1e293b,stroke:#06b6d4,stroke-width:2px,color:#f8fafc;
    classDef success fill:#064e3b,stroke:#10b981,stroke-width:2px,color:#f8fafc;
    classDef daemon fill:#1e1e38,stroke:#a855f7,stroke-width:2px,color:#f8fafc;

    Daemon["Background Daemon & Policy Engine<br>(app.py HTTP Server & Worker Threads)"] --> ReadPolicies["Load Active Firewall Rules & Server Config<br>(from audit_ticket_logs.db)"]

    ReadPolicies --> Check1["1. Brute-Force Defense: Enforce max_failed_logins (5 attempts)"]
    ReadPolicies --> Check2["2. Session Hygiene: Auto-expire inactive tokens (session_timeout_minutes)"]
    ReadPolicies --> Check3["3. Firewall Filtering: Drop outbound proxy, P2P, and Telnet packets"]
    ReadPolicies --> Check4["4. Prohibited Domain Filter: Intercept and log student browser visits"]
    ReadPolicies --> Check5["5. Automated Recovery: Execute database snapshots every interval"]

    Check1 & Check2 & Check3 & Check4 & Check5 --> LogAudit["Autonomous Audit Ledger Logging<br>(Recorded in audit_logs table)"]

    class Daemon daemon;
    class ReadPolicies,Check1,Check2,Check3,Check4,Check5 proc;
    class LogAudit success;
```

### Operational Details:
- **Background Autonomy**: Firewall policies (blocking Telnet port 23, external databases, P2P torrenting, and evasive VPNs) and server configuration parameters (lockout threshold, session timeout, backup intervals) execute directly within the backend request pipeline and scheduled daemon routines.
- **Zero UI Clutter**: Unnecessary manual management cards have been removed from the IT Staff and Administrator dashboards, preventing accidental tampering while ensuring 100% active defense in the background.

---

## 10. Summary Matrix of Roles & Permissions

| Subsystem / Capability | Student | IT Staff | Administrator |
|---|:---:|:---:|:---:|
| **Self-Registration (Pending Gating with Email & Year Level)** | ✓ | N/A | N/A |
| **Approve / Reject Student Registrations** | ✗ | ✓ | ✓ |
| **Submit Incident Outage Tickets** | ✓ | ✓ | ✓ |
| **View Own Submitted Tickets & Updates** | ✓ | ✓ | ✓ |
| **Triage & Resolve Urgent Outages** | ✗ | ✓ | ✓ |
| **Correlate Permission Audits** | ✗ | ✓ | ✓ |
| **Personal Workstation Telemetry Streaming** | ✓ | ✓ | ✓ |
| **Monitor Complete Telemetry Workstation Fleet** | ✗ | ✓ | ✓ |
| **Campus Firewall Perimeter Enforcement** | Auto (Background Engine) | Auto (Background Engine) | Auto (Background Engine) |
| **Server Configuration & Policy Daemon** | Auto (Background Engine) | Auto (Background Engine) | Auto (Background Engine) |
| **Account Lifecycle (Aging Scans & Inactive Cleanup)** | ✗ | ✓ | ✓ |
| **Point-in-Time Snapshot Backup & Rapid Recovery** | ✗ | ✓ | ✓ |
| **Define Global RBAC Permission Matrix** | ✗ | ✗ | ✓ |
| **Enforce Single-Account Student Permissions** | ✗ | ✗ | ✓ |
| **Permanent Account Deletion** | ✗ | ✗ | ✓ |
| **Revoke Active User Session Tokens** | ✗ | ✓ | ✓ |

---

## 11. Quick Execution Reference

| Task | Execution Command / Script | Notes |
|---|---|---|
| **Start Full System** | `start_system.bat` | Starts server on `:8000`, launches browser, and starts telemetry agent. |
| **Manage PM2 Daemon** | `pm2_student_daemon\manage_service.bat` | Interactive menu to view status, inspect logs, restart, or stop daemon. |
| **Manual Agent Test** | `student_agent\run_agent.bat` | Runs Node.js hardware harvester directly in foreground terminal. |
| **Database Inspect** | `python database.py` | Initializes or validates schemas for `user_roles.db` and `audit_ticket_logs.db`. |

