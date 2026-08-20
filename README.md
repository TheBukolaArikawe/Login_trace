# LOGIN//TRACE — Authentication Threat Workbench

**NextGen Portfolio Phase — Cybersecurity Track (CS-09: Suspicious Login Log Analysis)**

LOGIN//TRACE is an AI-assisted Security Operations Center (SOC) dashboard designed to detect, analyze, and triage authentication threats within enterprise identity systems. Built to address the challenge of attacks hiding in complex logs, this tool normalizes authentication telemetry, correlates suspicious activity into high-fidelity alerts, and provides a centralized workbench for deep investigation and remediation.

---

## 🎯 Nigerian Problem Context & MVP Scope
**CS-09 Brief:** "Attacks hide in logs. Analyse logs to detect suspicious logins (lab)."

This project models enterprise/fintech authentication infrastructure across major Nigerian commercial centers (Lagos, Port Harcourt, Abuja). It provides a full analysis pipeline—from raw log ingestion to automated indicator detection—allowing analysts to quickly identify threats like impossible travel, credential stuffing, and brute force attacks.

### Core Capabilities:
* **Log Review & Telemetry:** Dynamic charting of authentication trends across regional access points.
* **Indicators of Compromise (IOCs):** Automated detection of four distinct attack vectors.
* **Alert Triage Console:** Filterable alert management with calculated severity and risk scoring.
* **AI-Assisted Investigation:** Generates evidence traceability, analyst summaries, and hardening recommendations (with a deterministic heuristic fallback for environments without LLM API keys).

---

## 🛡️ Safe-Lab & Data Strategy

**Safety & Compliance Statement:**
All cybersecurity work for this project was performed in a safe, isolated local environment (`localhost:8501`). No live or third-party targets were used.

**Data Generation Methodology (Method 3 Compliant):**
Due to the sensitive nature of enterprise logs, LOGIN//TRACE utilizes a custom synthetic data generation engine (`src/utils/generate_logs.py`).
* **RFC 5737 Compliance:** All IP addresses strictly use non-routable documentation blocks (`192.0.2.x`, `198.51.100.x`, `203.0.113.x`) to guarantee zero risk to production networks.
* **Localized Context:** Synthetic logs model realistic user behaviors and anomalies across Nigerian geolocation nodes.
* **Log Structure:** Normalized JSON/CSV records containing `event_id`, `timestamp`, `username`, `source_ip`, `country`, `city`, `latitude`, `longitude`, `device`, `user_agent`, and authentication `status`.

---

## 🔍 Detection Engine Logic

The core correlation engine (`src/pipeline.py`) evaluates normalized logs against the following behavioral rules:

1. **Brute Force Attack (Severity: HIGH)**
   * **Trigger:** >= 5 failed login attempts from a single source IP targeting the same user account within a 10-minute sliding window.
2. **Password Spraying (Severity: CRITICAL)**
   * **Trigger:** >= 5 failed login attempts from a single source IP targeting distinct user accounts within a 10-minute sliding window.
3. **Successful Login After Repeated Failures (Severity: CRITICAL)**
   * **Trigger:** A successful login event that immediately follows a brute force or password spraying threshold breach (indicates potential account compromise).
4. **Impossible-Travel Indicator (Severity: HIGH)**
   * **Trigger:** A single user successfully logging in from two geographically distant locations (e.g., Lagos and Abuja) within an impossibly short timeframe (e.g., < 2 hours).

---

## 🚀 Setup & Execution

### Prerequisites
* Python 3.9+
* PowerShell (for Windows environments)

### 1. Environment Setup
Clone the repository and install required dependencies:
```bash
pip install -r requirements.txt