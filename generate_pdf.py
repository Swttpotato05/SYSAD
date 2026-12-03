import os
from reportlab.lib.pagesizes import letter
from reportlab.lib import colors
from reportlab.lib.styles import getSampleStyleSheet, ParagraphStyle
from reportlab.platypus import (
    SimpleDocTemplate, Paragraph, Spacer, Table, TableStyle, PageBreak
)
from reportlab.pdfgen import canvas

class NumberedCanvas(canvas.Canvas):
    def __init__(self, *args, **kwargs):
        super(NumberedCanvas, self).__init__(*args, **kwargs)
        self._saved_page_states = []

    def showPage(self):
        self._saved_page_states.append(dict(self.__dict__))
        self._startPage()

    def save(self):
        num_pages = len(self._saved_page_states)
        for state in self._saved_page_states:
            self.__dict__.update(state)
            self.draw_page_number(num_pages)
            canvas.Canvas.showPage(self)
        canvas.Canvas.save(self)

    def draw_page_number(self, page_count):
        self.saveState()
        self.setFont("Helvetica", 8)
        self.setFillColor(colors.HexColor("#64748b"))
        
        # Header (pages > 1)
        if self._pageNumber > 1:
            self.drawString(36, 11 * 72 - 25, "SYSAD Portal - Architecture & Feature Specification")
            self.drawRightString(8.5 * 72 - 36, 11 * 72 - 25, "Confidential - Systems Administration")
            self.setStrokeColor(colors.HexColor("#cbd5e1"))
            self.setLineWidth(0.5)
            self.line(36, 11 * 72 - 28, 8.5 * 72 - 36, 11 * 72 - 28)

        # Footer
        self.setStrokeColor(colors.HexColor("#cbd5e1"))
        self.setLineWidth(0.5)
        self.line(36, 35, 8.5 * 72 - 36, 35)
        self.drawString(36, 24, "SYSAD Centralized Management & Access Control Portal | Generated Documentation")
        self.drawRightString(8.5 * 72 - 36, 24, f"Page {self._pageNumber} of {page_count}")
        self.restoreState()

def build_pdf(filename="SYSAD_System_Architecture_and_Functions.pdf"):
    pdf_path = os.path.abspath(filename)
    doc = SimpleDocTemplate(
        pdf_path,
        pagesize=letter,
        leftMargin=36,
        rightMargin=36,
        topMargin=42,
        bottomMargin=42
    )

    styles = getSampleStyleSheet()

    # Custom typography styles
    title_style = ParagraphStyle(
        'DocTitle',
        parent=styles['Normal'],
        fontName='Helvetica-Bold',
        fontSize=20,
        leading=24,
        textColor=colors.HexColor("#0f172a"),
        spaceAfter=4
    )

    subtitle_style = ParagraphStyle(
        'DocSubtitle',
        parent=styles['Normal'],
        fontName='Helvetica',
        fontSize=10.5,
        leading=14,
        textColor=colors.HexColor("#0284c7"),
        spaceAfter=12
    )

    meta_style = ParagraphStyle(
        'DocMeta',
        parent=styles['Normal'],
        fontName='Helvetica',
        fontSize=8.5,
        leading=12,
        textColor=colors.HexColor("#64748b")
    )

    h1_style = ParagraphStyle(
        'Heading1_Custom',
        parent=styles['Normal'],
        fontName='Helvetica-Bold',
        fontSize=12.5,
        leading=16,
        textColor=colors.HexColor("#0f172a"),
        spaceBefore=12,
        spaceAfter=6,
        keepWithNext=True
    )

    body_style = ParagraphStyle(
        'Body_Custom',
        parent=styles['Normal'],
        fontName='Helvetica',
        fontSize=8.5,
        leading=12,
        textColor=colors.HexColor("#334155")
    )

    bullet_style = ParagraphStyle(
        'Bullet_Custom',
        parent=styles['Normal'],
        fontName='Helvetica',
        fontSize=8.2,
        leading=11.5,
        textColor=colors.HexColor("#334155"),
        leftIndent=12,
        firstLineIndent=-8,
        spaceAfter=3
    )

    table_header_style = ParagraphStyle(
        'TableHeader',
        parent=styles['Normal'],
        fontName='Helvetica-Bold',
        fontSize=8.5,
        leading=11,
        textColor=colors.white
    )

    table_cell_bold = ParagraphStyle(
        'TableCellBold',
        parent=styles['Normal'],
        fontName='Helvetica-Bold',
        fontSize=8,
        leading=11,
        textColor=colors.HexColor("#0f172a")
    )

    table_cell_body = ParagraphStyle(
        'TableCellBody',
        parent=styles['Normal'],
        fontName='Helvetica',
        fontSize=7.8,
        leading=10.5,
        textColor=colors.HexColor("#334155")
    )

    story = []

    # Title Banner Box
    title_data = [
        [
            Paragraph("SYSAD Centralized Management & Access Control Portal", title_style),
        ],
        [
            Paragraph("System Architecture, Core Functions, and DFD Alignment", subtitle_style),
        ],
        [
            Paragraph("4 DFD processes | 2 SQLite data stores | 3 portal roles | 6 expected outcomes | Updated December 2026", meta_style),
        ]
    ]
    title_table = Table(title_data, colWidths=[540])
    title_table.setStyle(TableStyle([
        ('BACKGROUND', (0,0), (-1,-1), colors.HexColor("#f8fafc")),
        ('BOX', (0,0), (-1,-1), 1, colors.HexColor("#e2e8f0")),
        ('PADDING', (0,0), (-1,-1), 10),
        ('BOTTOMPADDING', (0,-1), (-1,-1), 10),
    ]))
    story.append(title_table)
    story.append(Spacer(1, 10))

    # SECTION 1: DFD Process Alignment
    story.append(Paragraph("1. Architectural Foundation & DFD Process Alignment", h1_style))
    story.append(Paragraph("The browser portal, Python server, local telemetry agent, and browser extension implement four processes backed by two SQLite databases.", body_style))
    story.append(Spacer(1, 4))

    dfd_data = [
        [
            Paragraph("DFD Component", table_header_style),
            Paragraph("Type / Scope", table_header_style),
            Paragraph("Functional Implementation & Capabilities", table_header_style)
        ],
        [
            Paragraph("<b>1.0 RBAC Policy Engine</b>", table_cell_bold),
            Paragraph("Process (Auth)", table_cell_body),
            Paragraph("Authenticates users and enforces rights for Student, IT Staff, and Administrator. Administrators configure role permissions and per-account overrides. Sessions expire and can be revoked.", table_cell_body)
        ],
        [
            Paragraph("<b>2.0 Identity Directory</b>", table_cell_bold),
            Paragraph("Process (Lifecycle)", table_cell_body),
            Paragraph("Handles student registration and approval, staff provisioning, cohort onboarding, and account lifecycle changes. Cleanup can suspend accounts inactive for over 120 days.", table_cell_body)
        ],
        [
            Paragraph("<b>3.0 Trouble Ledger</b>", table_cell_bold),
            Paragraph("Process (Ticketing)", table_cell_body),
            Paragraph("Students submit and track their own tickets. Authorized staff triage by urgency, assign work, record notes, and update resolution status.", table_cell_body)
        ],
        [
            Paragraph("<b>4.0 Security & Performance</b>", table_cell_bold),
            Paragraph("Process (Monitoring)", table_cell_body),
            Paragraph("Displays server and workstation metrics, account alerts, maintenance history, and security incidents. Supports backups, identity recovery, and browser web-filter rules.", table_cell_body)
        ],
        [
            Paragraph("<b>D1: User & Roles DB</b>", table_cell_bold),
            Paragraph("user_roles.db", table_cell_body),
            Paragraph("Stores users, credential hashes, roles, permissions, sessions, and hashed one-time password-reset codes.", table_cell_body)
        ],
        [
            Paragraph("<b>D2: Audit & Ticket Logs DB</b>", table_cell_bold),
            Paragraph("audit_ticket_logs.db", table_cell_body),
            Paragraph("Stores audit events, tickets, backup history, runtime security settings, workstation telemetry, and prohibited website rules.", table_cell_body)
        ]
    ]

    t_dfd = Table(dfd_data, colWidths=[130, 95, 315], repeatRows=1)
    t_dfd.setStyle(TableStyle([
        ('BACKGROUND', (0,0), (-1,0), colors.HexColor("#1e293b")),
        ('GRID', (0,0), (-1,-1), 0.5, colors.HexColor("#cbd5e1")),
        ('VALIGN', (0,0), (-1,-1), 'TOP'),
        ('PADDING', (0,0), (-1,-1), 5),
        ('ROWBACKGROUNDS', (0,1), (-1,-1), [colors.white, colors.HexColor("#f8fafc")]),
    ]))
    story.append(t_dfd)
    story.append(Spacer(1, 10))

    # SECTION 2: 6 Expected Outcomes
    story.append(Paragraph("2. Verification of the 6 Expected Outcomes", h1_style))
    story.append(Paragraph("The portal supports the following systems administration workflows.", body_style))
    story.append(Spacer(1, 4))

    outcomes_data = [
        [
            Paragraph("Expected Outcome", table_header_style),
            Paragraph("Operational Mechanisms & Technical Capabilities", table_header_style)
        ],
        [
            Paragraph("<b>Outcome 1:<br/>Automated Account Management</b>", table_cell_bold),
            Paragraph("Provision individuals or student cohorts, approve pending registrations, and review aging or suspended accounts.", table_cell_body)
        ],
        [
            Paragraph("<b>Outcome 2:<br/>Enhanced Network Security</b>", table_cell_bold),
            Paragraph("Role permissions govern each protected action. Students see their own tickets, and suspended accounts lose portal access.", table_cell_body)
        ],
        [
            Paragraph("<b>Outcome 3:<br/>Proactive Threat Prevention</b>", table_cell_bold),
            Paragraph("Review aging accounts and enforce password rotation. Authorized staff issue six-digit recovery codes for the <b>Forgot password?</b> form. Codes expire after 15 minutes, one use, or five incorrect attempts.", table_cell_body)
        ],
        [
            Paragraph("<b>Outcome 4:<br/>Accelerated Incident Resolution</b>", table_cell_bold),
            Paragraph("The queue ranks Critical, High, Medium, and Low tickets. Staff can review triage changes and permission events in the audit trail.", table_cell_body)
        ],
        [
            Paragraph("<b>Outcome 5:<br/>High Infrastructure Reliability</b>", table_cell_bold),
            Paragraph("<b>Backup Snapshot</b> archives both databases. <b>Rapid Recovery</b> restores Users &amp; Roles from a snapshot, invalidates sessions and recovery codes, and keeps current tickets and audit history.", table_cell_body)
        ],
        [
            Paragraph("<b>Outcome 6:<br/>Optimized IT Operations</b>", table_cell_bold),
            Paragraph("Administrators manage prohibited websites and configure session lifetime, password age, and the failed-login limit.", table_cell_body)
        ]
    ]

    t_outcomes = Table(outcomes_data, colWidths=[150, 390], repeatRows=1)
    t_outcomes.setStyle(TableStyle([
        ('BACKGROUND', (0,0), (-1,0), colors.HexColor("#0f172a")),
        ('GRID', (0,0), (-1,-1), 0.5, colors.HexColor("#cbd5e1")),
        ('VALIGN', (0,0), (-1,-1), 'TOP'),
        ('PADDING', (0,0), (-1,-1), 5),
        ('ROWBACKGROUNDS', (0,1), (-1,-1), [colors.white, colors.HexColor("#f8fafc")]),
    ]))
    story.append(t_outcomes)
    story.append(PageBreak())

    sections = [
        ("3. Client-Side Hardware Telemetry Agent", [
            "<b>Heartbeat:</b> The launcher starts the Node.js agent or a Python fallback using psutil. "
            "The agent reports hostname, CPU, memory, and storage to <font face='Courier'>/api/telemetry/report</font> about every five seconds.",
            "<b>Account and status:</b> The local launcher workstation shows the latest active SYSAD account on that machine. "
            "The dashboard shows Online for a recent heartbeat with an active account, Offline after 25 seconds without a heartbeat while an account is active, "
            "and Inactive when the account is signed out and no other local session remains.",
            "<b>Audit:</b> For resource alerts with a recorded account, the audit view shows that username and role, with Telemetry Agent identified as the source. "
            "The fleet table omits workstation MAC addresses.",
        ]),
        ("4. Campus Web Filter &amp; Prohibited Website Rules", [
            "<b>Rule management:</b> Administrators can add, edit, activate, suspend, or delete a rule. Edit changes the domain or keyword, "
            "category, and reason while preserving the rule's status. SYSAD records changes in the audit log.",
            "<b>Browser enforcement:</b> SYSAD Web Filter 1.1.5 uses Chromium dynamic rules in each installed browser profile. "
            "It redirects matched address-bar navigations to a blocked page with the destination, category, matched rule, and the incident ID when SYSAD records the event.",
            "<b>Sync:</b> <b>Save &amp; Sync</b> refreshes the extension in the current browser immediately. "
            "The extension normally checks about every 30 seconds and pauses blocking when the local portal is unavailable. "
            "It resumes after a successful sync. Closing only the portal tab leaves the server running.",
        ]),
        ("5. Browser Testing", [
            "<b>Address bar:</b> Load the project extension in Edge, Chrome, or Opera. Sync active rules and open a prohibited domain in the same profile. "
            "Reload an already-open website after applying a change.",
            "<b>Portal check:</b> In the Student dashboard, open <b>Campus Web Filter Test</b> and choose <b>Test in Portal</b> or <b>Open Gateway Page</b>.",
        ]),
        ("6. Windows Launcher &amp; Data Profiles", [
            "<b>Start:</b> Run <font face='Courier'>start_system.bat</font> for the standard profile or "
            "<font face='Courier'>start_system.bat demo</font> for the separate <font face='Courier'>.sysad-demo/data</font> profile. "
            "The default portal address is <font face='Courier'>http://127.0.0.1:8000/</font>.",
            "<b>Stop:</b> Double-click <font face='Courier'>stop_system.bat</font> or run <font face='Courier'>start_system.bat stop</font>. "
            "The stop launcher identifies the local SYSAD server, shuts it down with its telemetry agent, and displays the result.",
        ]),
        ("7. Implementation &amp; Verification", [
            "<b>Source files:</b> <font face='Courier'>app.py</font> serves the UI and APIs. "
            "<font face='Courier'>database.py</font> initializes the data stores. The extension and agent live in "
            "<font face='Courier'>browser_extension/</font> and <font face='Courier'>student_agent/</font>.",
            "<b>Tests:</b> <font face='Courier'>test_system.py</font> and <font face='Courier'>unit_test.py</font> cover workflows including "
            "role isolation, ticket triage, recovery, telemetry, and website rules. The Windows launcher is the presentation setup.",
        ]),
    ]
    for heading, paragraphs in sections:
        story.append(Paragraph(heading, h1_style))
        story.extend(Paragraph(paragraph, bullet_style, bulletText="-") for paragraph in paragraphs)

    # Build Document
    doc.build(story, canvasmaker=NumberedCanvas)
    print(f"[OK] Successfully generated PDF at: {pdf_path}")
    return pdf_path

if __name__ == "__main__":
    build_pdf()

