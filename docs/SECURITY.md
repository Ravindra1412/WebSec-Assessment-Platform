# Security Model & Safeguards

WebSec is built strictly for coursework and authorized testing against intentionally vulnerable local lab applications (such as OWASP Juice Shop or DVWA). The following safeguards are enforced directly in the backend and frontend source code.

---

## 1. Local Lab Execution Scope (`NmapTargetValidator` & `SqlmapTargetValidator`)

Direct execution is restricted exclusively to:
- Assessments configured with tool `Nmap` or `SQLmap`
- Targets whose `environmentType` is `Local Lab` (`EnvironmentType.LOCAL_LAB`)

All requests against `Staging`, `Production`, or public targets are rejected with HTTP `400 Bad Request`.

---

## 2. Target URL & DNS Resolution Validation

Before queuing an execution and again immediately prior to launching an OS process (`revalidateBeforeLaunch`), both [`NmapTargetValidator`](../backend/src/main/java/com/websec/platform/service/NmapTargetValidator.java) and [`SqlmapTargetValidator`](../backend/src/main/java/com/websec/platform/service/SqlmapTargetValidator.java) enforce:

- **Protocol restriction:** Only `http` and `https` schemes are accepted.
- **Input character filtering:** Rejects userinfo credentials (`user:pass@`), whitespace, control characters, wildcards (`*`), commas, semicolons, backticks, `$`, `<`, `>`, `\`, leading `-`, CIDR ranges (`/24`), and IP ranges (`127.0.0.1-10`).
- **Address allowlist (`isAllowedLocalLabAddress`):** Resolves all DNS records for the target host and allows only:
  - Loopback (`127.0.0.0/8`, `::1`)
  - RFC 1918 site-local addresses (`10.0.0.0/8`, `172.16.0.0/12`, `192.168.0.0/16`)
  - IPv6 Unique Local Addresses (`fc00::/7`)
- **Explicitly blocked addresses:** Public IPv4/IPv6 addresses, mixed private/public DNS answers, `0.0.0.0`, multicast addresses, and link-local/cloud metadata ranges (`169.254.0.0/16`, `fe80::/10`).
- **Redirect prevention (SQLmap):** Fixed SQLmap execution includes `--ignore-redirects` so HTTP `3xx` responses cannot pivot scans to external hosts.

---

## 3. Explicit User Authorization Declarations

- Registering a target, creating an assessment, and launching either Nmap or SQLmap each require explicit confirmation (`authorizationConfirmed = true`).
- The UI and exported reports explicitly state that authorization confirmation records the **user's declaration** and is not an independently verified authorization check.
- Creating a target or assessment never automatically launches any scan.

---

## 4. Process & Command Execution Controls

- **No OS Shell Invocation:** [`SystemNmapProcessRunner`](../backend/src/main/java/com/websec/platform/service/SystemNmapProcessRunner.java) and [`SystemSqlmapProcessRunner`](../backend/src/main/java/com/websec/platform/service/SystemSqlmapProcessRunner.java) invoke `ProcessBuilder` with discrete argument tokens (never `cmd.exe`, `powershell.exe`, or `bash -c`).
- **Fixed Scan Profiles (No User Flags):**
  - **Nmap:** `-sV -T3 --top-ports 100 -oX <serverTempXml> <resolvedLocalIp>` (no NSE vulnerability/exploit scripts, brute-force, OS detection, or custom flags)
  - **SQLmap (via WSL `Ubuntu-D`):** `-u <validatedUrl> --batch --risk=1 --level=1 --ignore-redirects --flush-session --disable-coloring --timeout=10 --retries=1 --output-dir <wslTempDir> --report-json <wslTempJson>` (no `--dbs`, `--tables`, `--dump`, `--os-shell`, `--sql-shell`, or file-system flags)
- **Concurrency, Timeouts & Cancellation:** One active execution per assessment (`409 Conflict` on duplicates), configurable process timeout (`300s` default) with `destroyForcibly()`, and user cancellation endpoints.
- **Output Redaction & Bounded Buffers:** Capture streams are capped (`65536` bytes default). SQLmap UI displays mask query strings via `formatUrlWithoutQuery`, `AssessmentExecution.targetHost` stores only the hostname, and `SqlmapExecutionService.sanitizeOutput` redacts query values, cookies/auth tokens, and temporary filesystem paths.

---

## 5. Report Upload, XML/JSON Parsing & Export Safety

- **Upload Validation ([`ReportContentValidator`](../backend/src/main/java/com/websec/platform/service/ReportContentValidator.java)):** Enforces tool-specific extension allowlists, 10 MB size cap, filename sanitization, XML well-formedness, streaming JSON syntax validation, and binary magic-byte checks for PCAP/PCAPNG.
- **Path Traversal Protection:** Files are written under `app.reports.storage-dir` using server-generated UUID filenames (`storageKey`), which are never returned in API DTOs or PDF/CSV reports.
- **XXE Protection ([`ParserUtils`](../backend/src/main/java/com/websec/platform/parser/ParserUtils.java)):** XML parsers disable `external-general-entities`, `external-parameter-entities`, `load-external-dtd`, and XInclude, and enforce max findings/field lengths.
- **CSV Formula-Injection Neutralization ([`AssessmentCsvExportService`](../backend/src/main/java/com/websec/platform/service/AssessmentCsvExportService.java)):** Prefixes cells starting with `=`, `+`, `-`, `@`, tab, CR, or LF with `'` and applies RFC 4180 quoting.
- **Evidence Preservation:** Deleting reports or assessments referenced by findings or executions is blocked with `409 Conflict`.

---

## 6. Known Security Scope Boundaries

- WebSec does not currently include multi-user authentication or role-based access control; it is intended as a single-analyst local academic workspace.
- Scanner results require manual verification and should not be treated as proof of exploitability without analyst review.
