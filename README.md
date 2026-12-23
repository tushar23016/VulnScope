# VulnScope — Network Vulnerability Assessment System

**VulnScope** is a Windows desktop application built with **Python** and **PySide6** that combines network discovery, service detection, CVE lookup, risk assessment, scan history, and report generation in one graphical interface.

Instead of switching between separate command-line tools and vulnerability websites, VulnScope integrates **Nmap** for network scanning, the **National Vulnerability Database (NVD) API** for publicly documented CVE records, **SQLite** for local data storage, and **ReportLab** for PDF/CSV reports.

## Contents

- [Key Features](#key-features)
- [Tech Stack](#tech-stack)
- [Project Structure](#project-structure)
- [Installation Guide](#installation-guide)
  - [1. Prerequisites](#1-prerequisites)
  - [2. Download VulnScope (Git or ZIP)](#2-download-vulnscope-git-or-zip)
  - [3. Create and Activate a Virtual Environment](#3-create-and-activate-a-virtual-environment)
  - [4. Install Python Dependencies](#4-install-python-dependencies)
  - [5. Configure Environment Variables (Optional)](#5-configure-environment-variables-optional)
  - [6. Run VulnScope](#6-run-vulnscope)
  - [7. Verify Nmap Path in Settings](#7-verify-nmap-path-in-settings)
- [Troubleshooting](#troubleshooting)
- [Updating VulnScope](#updating-vulnscope)
- [How to Use](#how-to-use)
- [Security & Ethical Use](#security--ethical-use)
- [Limitations](#limitations)
- [License](#license)

---

## Key Features

- **Network Scanning (Nmap):** Supports **Basic Scan** (`-T3`), **Service Detection** (`-sV -T3`), and **Quick Scan** (`-T4`) profiles with custom port ranges.
- **Responsive Desktop GUI (`PySide6` + `QThread`):** Runs scans on a background worker thread so the interface stays responsive, with progress updates and cancellation support.
- **Service Analysis:** Extracts and normalizes detected service names, product names, and software versions (such as Apache HTTP Server, OpenSSH, vsftpd, BIND, Postfix, and Samba).
- **CVE Retrieval (NVD API):** Fetches publicly documented CVE IDs, descriptions, CVSS scores, severities, vectors, dates, references, and weakness data.
- **Vulnerability & Risk Assessment:** Evaluates potential matches against detected services and calculates risk scores across Critical, High, Medium, Low, and Informational severities.
- **Local Database (`SQLite`):** Stores scan history, hosts, discovered services, vulnerability records, and report metadata locally in `database/vulnscope.db`.
- **Dashboard & Scan History:** Displays live assessment statistics, severity distribution, discovered hosts, and filterable past scans.
- **Report Generation (`PDF` & `CSV`):** Exports structured assessment reports for documentation, presentations, or spreadsheet analysis.
- **Configurable Settings:** Lets you adjust the Nmap executable path, scan timeout (10–3600 seconds; default 300), database path, and output directories in `settings/user_settings.json`.

> **Important:** A CVE match based on a product or service version is an indicator for further review—not proof that the scanned host is vulnerable or exploitable. Always confirm exact versions, configurations, and vendor advisories.

---

## Tech Stack

| Component | Technology |
| :--- | :--- |
| **Language** | Python |
| **Desktop GUI** | PySide6 (Qt) |
| **Scanning Engine** | Nmap (`python-nmap` + XML output parsing) |
| **Vulnerability Source** | NVD CVE API (`requests`) |
| **Database** | SQLite |
| **Reports** | ReportLab (PDF), CSV |
| **Configuration** | `python-dotenv`, JSON (`settings/user_settings.json`) |

---

## Project Structure

```text
VulnScope/
├── app.py
├── main.py
├── config.py
├── requirements.txt
├── structure.md
├── backend/
│   └── __init__.py
├── core/
│   ├── database/
│   │   ├── db_manager.py
│   │   └── models.py
│   ├── services/
│   │   ├── scanner.py
│   │   ├── scan_orchestrator.py
│   │   ├── service_analyzer.py
│   │   ├── cve_service.py
│   │   ├── vulnerability_engine.py
│   │   ├── risk_engine.py
│   │   ├── report_generator.py
│   │   └── settings_manager.py
│   └── utils/
│       └── __init__.py
├── gui/
│   ├── main_window.py
│   ├── dialogs/
│   ├── pages/
│   │   ├── dashboard.py
│   │   ├── scanner.py
│   │   ├── hosts.py
│   │   ├── vulnerabilities.py
│   │   ├── Scan_history.py
│   │   ├── reports.py
│   │   └── settings.py
│   ├── widgets/
│   └── workers/
│       └── scan_worker.py
├── database/          # Local SQLite DB (created locally, gitignored)
├── reports/
│   ├── pdf/           # Generated PDF reports (gitignored)
│   └── csv/           # Generated CSV reports (gitignored)
├── settings/          # Local user_settings.json (gitignored)
└── logs/              # Application logs (gitignored)
```

---

## Installation Guide

These steps are written for **Windows 10 / 11** using **PowerShell**.

### 1. Prerequisites

Install these tools before setting up VulnScope:

1. **Python 3 (with `pip`):**
   - Download from [python.org/downloads](https://www.python.org/downloads/).
   - During setup, check **"Add Python to PATH"** before clicking **Install Now**.
   - Verify in PowerShell:
     ```powershell
     python --version
     pip --version
     ```

2. **Nmap (Required for scanning):**
   - Download and install the Windows installer from [nmap.org/download.html](https://nmap.org/download.html).
   - Default installation path on Windows:
     ```text
     C:\Program Files (x86)\Nmap\nmap.exe
     ```
   - Restart PowerShell after installing and verify:
     ```powershell
     nmap --version
     ```

3. **Git (Optional — recommended for cloning and updates):**
   - Download from [git-scm.com](https://git-scm.com/).
   - Verify in PowerShell:
     ```powershell
     git --version
     ```

---

### 2. Download VulnScope (Git or ZIP)

**Option A — Clone using Git (Recommended):**
```powershell
git clone [https://github.com/tushar23016/VulnScope.git](https://github.com/tushar23016/VulnScope.git)
cd VulnScope
```

**Option B — Download as ZIP (No Git required):**
1. Open `https://github.com/tushar23016/VulnScope`.
2. Click **Code** → **Download ZIP**.
3. Extract the ZIP folder to a convenient location (for example, `C:\Projects\VulnScope`).
4. Open PowerShell inside that extracted folder:
   ```powershell
   cd "C:\path\to\VulnScope"
   ```

---

### 3. Create and Activate a Virtual Environment

Creating a virtual environment keeps VulnScope's dependencies isolated from the rest of your system.

```powershell
python -m venv venv
.\venv\Scripts\Activate.ps1
```

If activation succeeded, your PowerShell prompt will begin with **`(venv)`**.

> **If PowerShell blocks script execution**, run this once and then re-run `.\venv\Scripts\Activate.ps1`:
> ```powershell
> Set-ExecutionPolicy -ExecutionPolicy RemoteSigned -Scope CurrentUser
> ```

---

### 4. Install Python Dependencies

With `(venv)` active, upgrade `pip` and install the required packages:

```powershell
python -m pip install --upgrade pip
pip install -r requirements.txt
```

---

### 5. Configure Environment Variables (Optional)

VulnScope uses `python-dotenv` to load local environment variables from a `.env` file if present.

- Inspect `config.py` (and `core/services/cve_service.py` if using an NVD API key) to see which environment variable names your version reads.
- If you want to customize those values locally, create a file named **`.env`** in the `VulnScope` root folder and add your keys there.
- **Never commit or upload `.env` to GitHub.** It is already excluded by `.gitignore`.

---

### 6. Run VulnScope

With `(venv)` active in the `VulnScope` folder, launch the app:

```powershell
python main.py
```

The VulnScope desktop window should open to the main interface.

---

### 7. Verify Nmap Path in Settings

1. Inside VulnScope, open the **Settings** page from the sidebar.
2. Confirm the **Nmap executable path** points to your actual installation (typically `C:\Program Files (x86)\Nmap\nmap.exe`).
3. Adjust your scan timeout or output paths if needed, then save your settings (stored locally in `settings/user_settings.json`).

---

## Troubleshooting

| Issue | Fix |
| :--- | :--- |
| **`python` is not recognized** | Re-run the Python installer and enable **"Add Python to PATH"**, then restart PowerShell. |
| **`nmap` is not recognized** | Install Nmap from [nmap.org/download.html](https://nmap.org/download.html), restart PowerShell, or manually set `C:\Program Files (x86)\Nmap\nmap.exe` in VulnScope's **Settings** page. |
| **`Activate.ps1` cannot be loaded (running scripts is disabled)** | Run `Set-ExecutionPolicy -ExecutionPolicy RemoteSigned -Scope CurrentUser`, then run `.\venv\Scripts\Activate.ps1` again. |
| **`ModuleNotFoundError` when running `python main.py`** | Confirm `(venv)` is active in your prompt and re-run `pip install -r requirements.txt`. |
| **Scan finds no vulnerabilities or API fails** | Check your internet connection and NVD API availability/rate limits. Scan results are still saved in SQLite even if NVD lookup fails. |
| **Changed database path shows no old scans** | Changing the database path in Settings opens or creates a separate SQLite file—it does not automatically migrate existing records. |

---

## Updating VulnScope

If you cloned the repository with Git, pull the latest changes and refresh dependencies inside your project folder:

```powershell
git pull
.\venv\Scripts\Activate.ps1
pip install -r requirements.txt
```

---

## How to Use

1. Open the **Scanner** page from the sidebar.
2. Enter an **authorized** target IP address or hostname (for example, `127.0.0.1` or your own local lab machine).
3. Enter a **port range** (e.g., `1-1000`) and select a **scan profile**.
4. Click **Start Scan** and wait for the background scan to complete (use **Stop Scan** to cancel).
5. Review results across:
   - **Dashboard** — Overview statistics and recent activity.
   - **Hosts** — Discovered IP addresses, hostnames, and timestamps.
   - **Vulnerabilities** — Potential CVE matches, CVSS scores, severity, and evidence status.
   - **Scan History** — Previous scans and statuses.
6. Open **Reports** to generate and access **PDF** or **CSV** reports.

---

## Security & Ethical Use

VulnScope is intended strictly for **authorized network assessment, education, and defensive security**.

Only scan:
- Systems and networks you own.
- Systems for which you have explicit permission.
- Authorized testing labs (such as local virtual machines or `scanme.nmap.org` strictly within its published usage rules).

Do not use VulnScope for unauthorized scanning, exploitation, or denial-of-service testing.

---

## Limitations

- Scan results depend on network reachability, firewall filtering, and Nmap's ability to detect exact software versions.
- CVE matching may produce false positives and does not confirm exploitability.
- NVD API uptime and rate limits can affect vulnerability lookups.
- Data is stored in a local single-user SQLite database.

---

## License

Add your chosen license here (for example, MIT License).