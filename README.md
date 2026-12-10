# WebSec – Web-Based Security Assessment Platform

An integrated academic web application security assessment and penetration testing framework built with **React**, **Spring Boot**, and **MySQL**.

> **Academic & Ethical Testing Notice:** WebSec is developed strictly for academic coursework and authorized security testing against intentionally vulnerable lab applications (such as OWASP Juice Shop or DVWA) or systems for which explicit authorization has been granted. Target authorization confirmations record the user's declaration only and do not independently verify legal authorization.

---

## Project Overview

Security coursework and lab assessments often require juggling multiple tools—running network scans, testing endpoints for SQL injection, capturing network traffic, uploading scanner exports, tracking findings across spreadsheets, and compiling final reports.

**WebSec** consolidates that workflow into a single local workspace:
- **What it does:** Registers authorized web application targets, organizes tool-based security assessments, supports controlled Local Lab execution for **Nmap** and **SQLmap**, safely stores and parses scanner exports, tracks imported and analyst-entered findings, and exports consolidated **PDF** and **CSV** reports.
- **Who can use it:** Cybersecurity students, instructors, and academic researchers running authorized assessments against local test labs.
- **How assessments and evidence are organized:** Every finding and evidence artifact links back to a registered `Target` and `Assessment` stored in MySQL (`websec_db`), preserving execution history (`assessment_executions`), uploaded or generated reports (`reports`), and triaged findings (`findings`) with strict foreign-key deletion protections.

---

## Key Features

- **Target Management:** Register, edit, list, and delete targets (`Local Lab`, `Staging`, `Production`) with HTTP/HTTPS URL validation, duplicate URL checks, and authorization declaration tracking.
- **Assessment Creation & Management:** Link registered targets with approved security tools, dynamically filter permitted workflows (`Direct Execution` vs `Report Import`), update metadata, and track status (`Pending`, `Running`, `Completed`, `Failed`, `Cancelled`).
- **Authorized Local Lab Scanning:** Launch controlled **Nmap** (`-sV -T3 --top-ports 100`) and **SQLmap** (WSL2 `--batch --risk=1 --level=1 --ignore-redirects`) scans strictly against validated `Local Lab` targets with launch-time authorization confirmation.
- **Security-Tool Execution History & Cancellation:** Asynchronous background workers monitor execution status, exit codes, timestamps (`createdAt`, `startedAt`, `completedAt`), sanitized summaries, and support safe process cancellation (`destroyForcibly()`).
- **Scanner Report Import & Parsing:** Upload `.xml` (Nmap, Burp Suite, OpenVAS), `.json` (SQLmap), and `.pcap`/`.pcapng` (Wireshark) files with size caps, magic-byte/syntax validation, XXE protection, and automatic deduplicated finding extraction.
- **Findings Management:** Unified workspace for imported and analyst-entered manual findings with severity breakdown cards, search, filters (assessment, report, severity, status, source type, category), detail modal, and triage status updates (`Open`, `Confirmed`, `False Positive`, `Fixed`, `Accepted Risk`).
- **Evidence Management:** Download original report files safely by ID, review parsing status (`Parsed`, `Partial`, `Failed`, `Not Applicable`), and prevent accidental deletion of evidence linked to findings or execution records (`409 Conflict`).
- **PDF Report Generation:** Download multi-page academic PDF reports (powered by OpenPDF `3.0.7`) containing cover page, executive summary, severity/status tables, assessment & target timestamps, evidence artifacts, findings with remediation notes, and scope disclaimers.
- **Assessment Summary CSV Export:** Download an RFC 4180 CSV overview (`websec-assessment-<id>-summary.csv`) containing target/assessment metadata, timestamps, severity/status counts, and evidence artifacts—remaining complete and informative even when zero vulnerability findings exist.
- **Findings CSV Export:** Download an RFC 4180 CSV export (`websec-assessment-<id>-findings.csv`) of vulnerability findings with formula-injection neutralization (`=`, `+`, `-`, `@`, tab, CR, LF).

---

## Technology Stack

Verified against [`backend/pom.xml`](backend/pom.xml), [`frontend/package.json`](frontend/package.json), and backend properties:

| Layer | Technology / Version | Purpose |
| :--- | :--- | :--- |
| **Backend Runtime** | Java `23`, Spring Boot `4.2.0` | REST API (`spring-boot-starter-webmvc`, `spring-boot-starter-validation`, `spring-boot-starter-data-jpa`) |
| **Database** | MySQL `8.0.46` (`mysql-connector-j`) | Persistent relational storage (`websec_db`) |
| **PDF Generation** | OpenPDF `3.0.7` | Multi-page PDF assessment report generation |
| **Build Tooling** | Maven Wrapper (`mvnw.cmd` / `mvnw`) | Backend builds & tests without global Maven |
| **Frontend** | React `19.3.1`, Vite `8.4.0`, Tailwind CSS `4.3.5` | Single-page security dashboard UI (`oxlint` `1.94.0` for linting) |
| **Integrated Tools** | Nmap `7.993` (+ `Npcap 1.90`), SQLmap `1.10.12.28#dev`, Burp Suite Community `2026.11.3`, Wireshark `5.0.0`, OpenVAS / Greenbone | Security scanning, report import, packet evidence, and manual triage |

---

## Security Tools Integration

Only **Nmap** and **SQLmap** currently support direct execution from the platform; the remaining tools use report/evidence import and manual finding workflows.

| Tool | Integration | Notes & Limitations |
| :--- | :--- | :--- |
| **Nmap** | Direct execution and XML report import | Direct execution runs fixed `-sV -T3 --top-ports 100` against verified `Local Lab` hosts; parser extracts `<nmaprun>` open ports (`Informational`) and vulnerable NSE scripts (`Medium`). |
| **SQLmap** | Direct execution and JSON report import | Direct execution runs via controlled `Ubuntu-D` WSL2 bridge (`--batch --risk=1 --level=1 --ignore-redirects`) against verified `Local Lab` URLs; parser reads SQLmap `--report-json` and supported JSON exports. |
| **Burp Suite Community** | XML report import and manual findings | Parses Burp XML issue exports (`<issues>`). Direct unattended execution is not offered because Burp Community lacks Pro/Enterprise headless scan automation and REST APIs. |
| **Wireshark** | PCAP/PCAPNG evidence upload and manual findings | Validates `.pcap`/`.pcapng` capture headers and stores files as evidence (`Not Applicable` auto-parsing). Analysts record findings manually after packet inspection. |
| **OpenVAS** | XML report import and manual findings | Parses OpenVAS/Greenbone XML exports (`<report>` / `<get_reports_response>`). Direct execution via GMP is not implemented. |

---

## Architecture

The React frontend communicates with the Spring Boot REST API (`/api/**`), which validates inputs, persists entities to MySQL, safely handles uploaded/generated files on local disk (`uploads/reports`), and delegates controlled tool runs to `Nmap` (Windows `ProcessBuilder`) or `SQLmap` (Windows-to-WSL2 `ProcessBuilder`).

```mermaid
flowchart LR
    UI["React 19 + Vite UI<br/>(localhost:5173)"] -->|REST JSON & Blob Downloads| API["Spring Boot 4.2.0 API<br/>(localhost:8080 /api/**)"]
    API --> SVC["Validation, Report & Finding Services"]
    SVC --> DB[("MySQL 8.0.46<br/>websec_db")]
    SVC --> STORE["UUID Report Storage<br/>(uploads/reports)"]
    SVC --> PARSER["Safe SAX/JSON Parsers<br/>(XXE Disabled)"]
    SVC -->|Local Lab Only<br/>Fixed Profile| NMAP["Nmap Binary<br/>(ProcessBuilder)"]
    SVC -->|Local Lab Only<br/>WSL2 Bridge| SQLMAP["WSL2 Ubuntu-D<br/>python3 sqlmap.py"]
    PARSER --> SVC
```

For database table relationships and parser/deduplication internals, see [docs/architecture.md](docs/architecture.md).

---

## Project Folder Structure

```text
WebSec-Assessment-Platform/
├── backend/
│   ├── .env.example
│   ├── mvnw / mvnw.cmd
│   ├── pom.xml
│   └── src/
│       ├── main/
│       │   ├── java/com/websec/platform/
│       │   │   ├── config/       # CorsConfig.java (frontend origin allowlist on /api/**)
│       │   │   ├── controller/   # Health, Target, Assessment, NmapExecution, SqlmapExecution, Report, Finding, AssessmentReport
│       │   │   ├── dto/          # Request/response records and @ValidHttpUrl URL validation
│       │   │   ├── entity/       # Target, Assessment, AssessmentExecution, Report, Finding, and status/tool enums
│       │   │   ├── exception/    # GlobalExceptionHandler and typed domain exceptions (400/404/409/503)
│       │   │   ├── parser/       # NmapReportParser, BurpReportParser, OpenVasReportParser, SqlmapReportParser, ReportParserService
│       │   │   ├── repository/   # Spring Data JPA repositories for websec_db
│       │   │   └── service/      # CRUD, Nmap/SQLmap validators & runners, report validation/storage, PDF & CSV exporters
│       │   └── resources/
│       │       ├── application.properties       # Ports, CORS, upload limits, Nmap & SQLmap config keys
│       │       └── application-mysql.properties # Env-var MySQL DataSource and JPA update config
│       └── test/java/com/websec/platform/       # JUnit/MockMvc controller, parser, and validator test suites
├── docs/
│   ├── architecture.md           # Backend layers, MySQL foreign keys, and parser/deduplication rules
│   ├── SECURITY.md               # Implemented authorization, DNS, process, XXE, and CSV protections
│   └── SETUP.md                  # Detailed Windows + MySQL + WSL2 setup and troubleshooting guide
├── frontend/
│   ├── package.json
│   ├── vite.config.js
│   └── src/
│       ├── components/           # Target, Assessment, Nmap/SQLmap modals & panels, ReportManager, Findings & Report preview
│       ├── pages/                # DashboardOverview, TargetsPage, AssessmentPage, FindingsPage
│       ├── services/             # Shared apiClient.js and per-module API clients (target, assessment, nmap, sqlmap, report, finding)
│       └── utils/                # Tool workflow rules, format rules, URL query masking, and status badge styles
├── .gitignore
└── README.md
```

---

## Prerequisites

### Required Core Components
- **Windows** (or compatible OS; WSL2 SQLmap bridge defaults to Windows `wsl.exe`)
- **Java JDK 23** (`JAVA_HOME` configured)
- **Node.js 24+** and **npm 11+**
- **MySQL Server 8.0.46** (or MySQL 8.x running locally)
- **Maven Wrapper** (included inside `backend/` as `mvnw.cmd` and `mvnw`)

### Optional Security Tools (Required Only for Direct Execution)
- **Nmap** (tested with `7.993` + `Npcap 1.90` at `D:\Nmap\nmap.exe`) for direct Nmap execution
- **WSL2 (`Ubuntu-D`) + Python 3 + SQLmap** (`/home/ravindra/sqlmap/sqlmap.py`) for direct SQLmap execution

*(The platform still starts cleanly without Nmap or SQLmap installed; `/api/tools/*/status` reports unavailability while manual report import, findings triage, PDF export, and CSV exports continue working.)*

---

## Installation and Setup

1. **Clone the repository:**
   ```powershell
   git clone <your-github-repository-url>
   cd WebSec-Assessment-Platform
   ```

2. **Create the MySQL database and dedicated user** (in MySQL Workbench or CLI):
   ```sql
   CREATE DATABASE IF NOT EXISTS websec_db
     CHARACTER SET utf8mb4
     COLLATE utf8mb4_unicode_ci;

   CREATE USER IF NOT EXISTS 'websec_app'@'localhost'
     IDENTIFIED BY 'YOUR_STRONG_PASSWORD';

   GRANT ALL PRIVILEGES ON websec_db.* TO 'websec_app'@'localhost';
   FLUSH PRIVILEGES;
   ```

3. **Set environment variables** in PowerShell (do not hardcode or commit passwords; see [`backend/.env.example`](backend/.env.example)):
   ```powershell
   $env:SPRING_PROFILES_ACTIVE = "mysql"
   $env:DB_URL = "jdbc:mysql://localhost:3306/websec_db?createDatabaseIfNotExist=true&useSSL=false&allowPublicKeyRetrieval=true&serverTimezone=UTC"
   $env:DB_USERNAME = "websec_app"
   $env:DB_PASSWORD = "YOUR_STRONG_PASSWORD"
   ```

4. **Optional tool configuration** (if running direct Nmap or SQLmap scans):
   ```powershell
   $env:NMAP_EXECUTABLE = "D:\Nmap\nmap.exe"
   $env:SQLMAP_WSL_EXECUTABLE = "wsl.exe"
   $env:SQLMAP_WSL_DISTRO = "Ubuntu-D"
   $env:SQLMAP_PYTHON_EXECUTABLE = "python3"
   $env:SQLMAP_SCRIPT_PATH = "/home/ravindra/sqlmap/sqlmap.py"
   ```

5. **Install frontend dependencies:**
   ```powershell
   cd frontend
   npm install
   cd ..
   ```

6. **Start the backend** (see exact commands below) and **verify health:**
   ```powershell
   Invoke-RestMethod http://localhost:8080/api/health
   ```

7. **Start the frontend** and open `http://localhost:5173` in your browser.

For troubleshooting and full configuration reference, see [docs/SETUP.md](docs/SETUP.md).

---

## Running the Project

Start the backend and frontend in two separate PowerShell terminals:

**Backend (`http://localhost:8080`, requires `SPRING_PROFILES_ACTIVE=mysql` and `DB_*` env vars):**
```powershell
cd D:\Cybersecurity-Projects\WebSec-Assessment-Platform\backend
.\mvnw.cmd spring-boot:run "-Dspring.profiles.active=mysql"
```

**Frontend (`http://localhost:5173`):**
```powershell
cd D:\Cybersecurity-Projects\WebSec-Assessment-Platform\frontend
npm run dev
```

---

## Security and Authorization Safeguards

All safeguards below are implemented in source code and detailed in [docs/SECURITY.md](docs/SECURITY.md):

- **Local Lab Restriction:** Direct execution for both Nmap and SQLmap is blocked unless the assessment's target has `EnvironmentType.LOCAL_LAB` (`Local Lab`). `Staging` and `Production` targets return `400 Bad Request`.
- **Host/IP & URL Validation (`NmapTargetValidator` / `SqlmapTargetValidator`):** Enforces `http`/`https` only, rejects userinfo credentials, whitespace, wildcards, commas, semicolons, shell metacharacters, CIDR paths (`/24`), and IP ranges; resolves DNS before queueing and revalidates immediately prior to process launch to permit only loopback (`127.0.0.0/8`, `::1`), RFC 1918 site-local (`10.0.0.0/8`, `172.16.0.0/12`, `192.168.0.0/16`), and IPv6 ULA (`fc00::/7`). Public IPs, public DNS, mixed DNS answers, `0.0.0.0`, multicast, and link-local/cloud metadata (`169.254.0.0/16`) are rejected.
- **Explicit Authorization Confirmation:** Registering a target, creating an assessment, and launching Nmap or SQLmap each require explicit confirmation (`authorizationConfirmed = true`), recorded strictly as a user declaration.
- **SQLmap Scan & Privacy Restrictions:** Runs via `wsl.exe` discrete argv list with fixed `--batch --risk=1 --level=1 --ignore-redirects --flush-session --disable-coloring --timeout=10 --retries=1`. External HTTP redirects are ignored, database enumeration/dumping/OS shells are excluded, arbitrary user flags are disallowed, target query strings are hidden in the SQLmap UI, and `SqlmapExecutionService.sanitizeOutput` redacts query values, cookies/tokens, and temp paths from stored summaries.
- **Process Execution Safeguards:** Both Nmap and SQLmap use `ProcessBuilder` without invoking `cmd.exe`, `powershell.exe`, or `bash -c`, enforce per-assessment concurrency locks (`409 Conflict`), cap captured output bytes (`65536` default), enforce configurable execution timeouts (`300s` default), and support forcible process cancellation.

---

## Reports and Exports

From **Assessment Management → View Report** (backed by [`AssessmentReportController`](backend/src/main/java/com/websec/platform/controller/AssessmentReportController.java)):

- **PDF Assessment Report (`GET /api/assessments/{id}/export/pdf`):** Generates `websec-assessment-<id>-report.pdf` with cover page, executive summary, severity & status tables, target & assessment metadata (`Created At`, `Started At`, `Completed At`, `Last Updated` or `"Not available"`), wrapped evidence artifacts table (`ID`, `Filename`, `Format`, `Recorded At`, `Parse Status`, `Finding Count`, `Notes`), findings list, and scope/disclaimer notes.
- **Assessment Summary CSV (`GET /api/assessments/{id}/export/summary/csv`):** Generates `websec-assessment-<id>-summary.csv` containing target details, assessment metadata, timestamps, severity/status counts, and all evidence artifact rows with RFC 4180 escaping and formula neutralization. Useful even when zero findings exist (explicitly records `Total Findings,0` and lists parsed artifacts or `"No evidence artifacts recorded"`).
- **Findings CSV (`GET /api/assessments/{id}/export/csv`):** Generates `websec-assessment-<id>-findings.csv` with 11 columns (`Finding ID`, `Title`, `Severity`, `Status`, `Category`, `Description`, `Evidence`, `Remediation`, `Source Type`, `Report ID`, `Created At`). Returns a valid CSV header row when an assessment has zero findings.

---

## Testing

**Latest verified results:**
- **Backend (`.\mvnw.cmd clean test "-Dspring.profiles.active=mysql"`):** 40 run, 0 failures, 0 errors, 0 skipped
- **Frontend lint (`npm run lint` / `oxlint`):** 0 warnings, 0 errors (33 files)
- **Frontend production build (`npm run build` / `vite build`):** Succeeded in `1.18s`

**Backend (requires `SPRING_PROFILES_ACTIVE=mysql` and `DB_*` env vars):**
```powershell
cd D:\Cybersecurity-Projects\WebSec-Assessment-Platform\backend
.\mvnw.cmd clean test "-Dspring.profiles.active=mysql"
```

**Frontend lint & production build:**
```powershell
cd D:\Cybersecurity-Projects\WebSec-Assessment-Platform\frontend
npm run lint
npm run build
```

*(Note: Backend execution controller tests mock `NmapProcessRunner` and `SqlmapProcessRunner` so external security tools are never run against live targets during automated test execution.)*

---

## Known Limitations

- Only **Nmap** and **SQLmap** support direct execution from the application, and only against verified `Local Lab` targets with fixed conservative profiles.
- **Burp Suite Community** and **OpenVAS** use XML report import and manual finding workflows rather than direct execution.
- **Wireshark** supports `.pcap`/`.pcapng` packet-capture evidence uploads and manual analyst findings rather than automated capture or automated packet-to-CVE classification.
- Automated scanner findings (such as open Nmap ports or SQLmap potential injection indicators) do not automatically prove exploitability and require analyst verification.
- WebSec has no user authentication or multi-user RBAC; it is intended as a single-analyst academic testing workspace.

---

## Screenshots

No verified application screenshots are committed in this repository yet. Add real UI captures under `docs/screenshots/` later if desired:

- `[Placeholder] Dashboard Overview` — Target, assessment, severity breakdown, and `/api/health` status cards.
- `[Placeholder] Target & Assessment Management` — Target registration, tool workflow filtering, and Run Nmap / Run SQLmap Local Lab controls.
- `[Placeholder] Findings Management & Report Preview` — Findings triage filters, details modal, and PDF / Summary CSV / Findings CSV export view.

---

## Future Improvements

- Controlled `tshark` / `dumpcap` Local Lab packet-capture workflow for Wireshark evidence collection.
- Enhanced Burp Suite integration options (if using Burp Suite Professional / Enterprise APIs).
- OpenVAS / Greenbone Management Protocol (GMP) integration.
- Multi-user authentication, roles, and expanded assessment analytics.

---

## License and Contribution

- **License:** No open-source `LICENSE` file is currently declared in this repository. All rights remain reserved by the author unless a license is added.
- **Contributing:** Issues, bug fixes, and documentation improvements are welcome via pull request. Never submit real target credentials, live target scan data, or non-authorized targets.
- **Disclaimer:** Use this platform solely against authorized lab environments or systems for which you have explicit written testing permission.
