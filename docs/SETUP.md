# Detailed Setup Guide

This guide walks through setting up **WebSec** locally on Windows (the primary tested environment for Java, MySQL, Nmap, and WSL2 SQLmap).

---

## 1. Install Core Prerequisites

1. **Java JDK 23:** Verify with `java -version`. Ensure `JAVA_HOME` points to your JDK 23 directory.
2. **Node.js 24+ and npm 11+:** Verify with `node -v` and `npm -v`.
3. **MySQL Server 8.0.46:** Ensure the `MySQL80` Windows service is running.
4. **Optional Direct-Execution Tools:**
   - **Nmap:** Install Nmap for Windows (tested with `7.993` and `Npcap 1.90` at `D:\Nmap\nmap.exe`).
   - **SQLmap (WSL2):** Enable WSL2 with an `Ubuntu-D` distribution containing Python 3 and SQLmap at `/home/ravindra/sqlmap/sqlmap.py` (or override the distro/path with environment variables).

---

## 2. Configure MySQL (`websec_db`)

Run the following SQL in MySQL Workbench or the MySQL CLI as an administrator (replace `YOUR_STRONG_PASSWORD` with your own password):

```sql
CREATE DATABASE IF NOT EXISTS websec_db
  CHARACTER SET utf8mb4
  COLLATE utf8mb4_unicode_ci;

CREATE USER IF NOT EXISTS 'websec_app'@'localhost'
  IDENTIFIED BY 'YOUR_STRONG_PASSWORD';

GRANT ALL PRIVILEGES ON websec_db.* TO 'websec_app'@'localhost';
FLUSH PRIVILEGES;
```

Hibernate (`spring.jpa.hibernate.ddl-auto=update` in `application-mysql.properties`) creates and updates the `targets`, `assessments`, `assessment_executions`, `reports`, and `findings` tables automatically on backend startup.

---

## 3. Configure Environment Variables

Never store real passwords in `application.properties` or commit a `.env` file. Set these environment variables in your PowerShell session (or Windows User environment variables):

```powershell
$env:SPRING_PROFILES_ACTIVE = "mysql"
$env:DB_URL = "jdbc:mysql://localhost:3306/websec_db?createDatabaseIfNotExist=true&useSSL=false&allowPublicKeyRetrieval=true&serverTimezone=UTC"
$env:DB_USERNAME = "websec_app"
$env:DB_PASSWORD = "YOUR_STRONG_PASSWORD"
```

Optional overrides (shown with defaults from `backend/src/main/resources/application.properties`):

```powershell
$env:SERVER_PORT = "8080"
$env:CORS_ALLOWED_ORIGINS = "http://localhost:5173"
$env:REPORT_STORAGE_DIR = "./uploads/reports"

# Nmap direct execution
$env:NMAP_EXECUTABLE = "D:\Nmap\nmap.exe"
$env:NMAP_TIMEOUT_SECONDS = "300"

# SQLmap direct execution via WSL2
$env:SQLMAP_WSL_EXECUTABLE = "wsl.exe"
$env:SQLMAP_WSL_DISTRO = "Ubuntu-D"
$env:SQLMAP_PYTHON_EXECUTABLE = "python3"
$env:SQLMAP_SCRIPT_PATH = "/home/ravindra/sqlmap/sqlmap.py"
$env:SQLMAP_TIMEOUT_SECONDS = "300"
```

Note: A reference template is available in [`backend/.env.example`](../backend/.env.example).

---

## 4. Start the Platform

### Start the Backend (Terminal 1)

```powershell
cd backend
.\mvnw.cmd spring-boot:run
```

Verify the health endpoint once startup completes:

```powershell
Invoke-RestMethod http://localhost:8080/api/health
```

Expected response: `status: "UP"`.

### Start the Frontend (Terminal 2)

```powershell
cd frontend
npm install
npm run dev
```

Open `http://localhost:5173` in your browser.

---

## 5. Run Verification Suites

### Backend Tests

Requires `SPRING_PROFILES_ACTIVE=mysql` and `DB_*` variables:

```powershell
cd backend
.\mvnw.cmd clean test "-Dspring.profiles.active=mysql"
```

Automated execution controller tests mock `NmapProcessRunner` and `SqlmapProcessRunner` so no real scans run during testing.

### Frontend Lint & Build

```powershell
cd frontend
npm run lint
npm run build
```

---

## 6. Troubleshooting

- **Backend fails to start without DB profile:** Ensure `$env:SPRING_PROFILES_ACTIVE = "mysql"` is set along with `DB_URL`, `DB_USERNAME`, and `DB_PASSWORD`.
- **Nmap or SQLmap shows unavailable:** Check `GET /api/tools/nmap/status` or `GET /api/tools/sqlmap/status`. Verify `NMAP_EXECUTABLE` or your WSL distro (`SQLMAP_WSL_DISTRO`) and script path (`SQLMAP_SCRIPT_PATH`). The web platform still starts and supports all import/manual/reporting features without external tools installed.
- **SQLmap reaching Windows-hosted targets from WSL2:** Depending on your WSL2 networking mode (mirrored vs NAT), `127.0.0.1` inside WSL may refer to the WSL loopback rather than the Windows host loopback unless mirrored networking is enabled.
