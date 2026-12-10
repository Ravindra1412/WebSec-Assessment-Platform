# Architecture Overview

## Monorepo Layout

- `backend/` — Java 23 + Spring Boot 4.2.0 REST API using Maven Wrapper (`mvnw.cmd` / `mvnw`)
- `frontend/` — React 19 + JavaScript + Vite 8 + Tailwind CSS 4 web interface
- `docs/` — Architecture, setup, and security documentation

## Backend Layered Structure (`com.websec.platform`)

- `config/` — [`CorsConfig`](../backend/src/main/java/com/websec/platform/config/CorsConfig.java) allowing React frontend calls (`GET`, `POST`, `PUT`, `PATCH`, `DELETE`, `OPTIONS`) under `/api/**`
- `controller/` — REST endpoints:
  - `HealthController` (`/api/health`)
  - `TargetController` (`/api/targets`)
  - `AssessmentController` (`/api/assessments`)
  - `NmapExecutionController` (`/api/tools/nmap/status`, `/api/assessments/{id}/nmap-executions`, `/api/nmap-executions/{id}`)
  - `SqlmapExecutionController` (`/api/tools/sqlmap/status`, `/api/assessments/{id}/sqlmap-executions`, `/api/sqlmap-executions/{id}`)
  - `ReportController` (`/api/assessments/{id}/reports`, `/api/reports/{id}`)
  - `FindingController` (`/api/findings`, `/api/assessments/{id}/findings`, `/api/reports/{id}/findings`)
  - `AssessmentReportController` (`/api/assessments/{id}/summary`, `/export/pdf`, `/export/csv`, `/export/summary/csv`)
- `dto/` — Validated request and sanitized response DTOs (never exposes storage keys or filesystem paths)
- `entity/` — MySQL JPA entities (`Target`, `Assessment`, `AssessmentExecution`, `Report`, `Finding`) and domain enums
- `repository/` — Spring Data JPA repositories with indexed queries and entity graphs
- `service/` — Business logic (`TargetService`, `AssessmentService`, `AssessmentReportService`, `AssessmentPdfExportService`, `AssessmentCsvExportService`, `NmapExecutionService`, `NmapTargetValidator`, `SystemNmapProcessRunner`, `SqlmapExecutionService`, `SqlmapTargetValidator`, `SystemSqlmapProcessRunner`, `ReportService`, `ReportContentValidator`, `FindingService`, `FingerprintUtils`)
- `parser/` — Safe, bounded report parser adapters (`NmapReportParser`, `BurpReportParser`, `OpenVasReportParser`, `SqlmapReportParser`, `ReportParserService`)
- `exception/` — `GlobalExceptionHandler` with server-side SLF4J error logging and sanitized JSON error responses

## Database Relationships (`websec_db`)

- `targets` ← `assessments` (`fk_assessments_target`, no cascade delete)
- `assessments` ← `reports` (`fk_reports_assessment`, no cascade delete)
- `assessments` ← `findings` (`fk_findings_assessment`, no cascade delete)
- `reports` ← `findings` (`fk_findings_report`, optional for `MANUAL` findings, no cascade delete; deletion of a report with linked findings is blocked with `409 Conflict`)
- `assessments` ← `assessment_executions` (`fk_executions_assessment`, no cascade delete)
- `reports` ← `assessment_executions` (`fk_executions_report`, optional, no cascade delete; preserves generated report evidence trail)

## Parsing, Severity, and Duplicate-Handling Rules

1. **XXE & Resource Bounds:** All XML parsers use `SAXParserFactory` with `FEATURE_SECURE_PROCESSING`, `external-general-entities=false`, `external-parameter-entities=false`, `load-external-dtd=false`, `XIncludeAware=false`, and a no-op `EntityResolver`. Extracted findings are bounded by `app.reports.max-findings-per-report` (default `500`), `app.reports.max-field-length` (`2000`), and `app.reports.max-evidence-length` (`4000`).
2. **Severity Classification:**
   - **Nmap:** Open ports are recorded as `Informational` exposure items; NSE scripts containing `State: VULNERABLE` are classified as `Medium` for manual triage.
   - **Burp Suite:** Maps `<severity>` directly (`Critical`, `High`, `Medium`, `Low`, `Informational`).
   - **OpenVAS:** Maps numeric CVSS `<severity>` (`>=9.0` Critical, `>=7.0` High, `>=4.0` Medium, `>0.0` Low, `0.0` Informational) or falls back to `<threat>`.
   - **SQLmap:** Uses explicit severity when supplied; otherwise classifies injection entries with concrete payload/title evidence as `High` with `Open` status requiring manual confirmation. Passive metadata entries (such as `TARGET` or `DBMS_FINGERPRINT`) are ignored.
   - **Wireshark:** Packet captures (`PCAP`/`PCAPNG`) are never auto-parsed into vulnerability findings; status is `NOT_APPLICABLE`, and analysts can attach manual findings as evidence.
3. **Duplicate Prevention:** Imported findings compute a deterministic SHA-256 `fingerprint` over normalized `(IMPORTED, tool, externalFindingId, category, title, affectedAsset, evidence)` scoped to `(assessment_id, report_id)` (`uk_findings_report_fingerprint`). Manual findings compute `fingerprint` over `(MANUAL, category, title, affectedAsset, evidence)`.
4. **Controlled Direct Executions:** Direct execution is permitted only for `NMAP` (Windows `ProcessBuilder` with fixed `-sV -T3 --top-ports 100`) and `SQLMAP` (WSL2 `Ubuntu-D` bridge with fixed `--batch --risk=1 --level=1 --ignore-redirects`), strictly against validated `LOCAL_LAB` targets with explicit launch-time authorization confirmation.
