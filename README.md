<div align="center">

# 🛡️ Mini SOC Lab
### Lightweight Web Security Monitoring, Threat Detection & Instant Gmail Alerting

[![Python](https://img.shields.io/badge/Python-3.9+-3776AB?style=for-the-badge&logo=python&logoColor=white)](https://www.python.org/)
[![Flask](https://img.shields.io/badge/Flask-Backend-000000?style=for-the-badge&logo=flask&logoColor=white)](https://flask.palletsprojects.com/)
[![SQLite](https://img.shields.io/badge/SQLite-Database-003B57?style=for-the-badge&logo=sqlite&logoColor=white)](https://www.sqlite.org/)
[![Frontend](https://img.shields.io/badge/HTML%20|%20CSS%20|%20JS-Frontend-F7DF1E?style=for-the-badge&logo=javascript&logoColor=black)](#)
[![Gmail Alerts](https://img.shields.io/badge/Gmail-SMTP%20Alerts-EA4335?style=for-the-badge&logo=gmail&logoColor=white)](#)

*A beginner-friendly Security Operations Center (SOC) lab that monitors a web portal in real time, catches suspicious logins and web attacks, auto-blocks brute-force IPs, and sends instant alerts straight to Gmail.*

[Features](#-key-features) • [Architecture](#-how-it-works) • [Detections](#-threat-detection-matrix) • [Quick Start](#-quick-start) • [Roadmap](#-future-enhancements)

</div>

---

## 📌 Overview

**Mini SOC Lab** simulates the real-world **Detect → Log → Alert → Respond** workflow used by SOC analysts. It pairs a monitored login portal with a live security dashboard—all in one lightweight Python + HTML/CSS/JS application that runs locally in minutes.

> 💡 **Tip:** Take screenshots of your Login Page and SOC Dashboard, save them in a `screenshots/` folder, and replace the placeholder links below to make your repository stand out even more!

<!-- Uncomment after adding your screenshots:
<div align="center">
  <img src="screenshots/dashboard.png" alt="Mini SOC Lab Dashboard" width="85%" />
</div>
-->

---

## ✨ Key Features

- 🔐 **Monitored Login Portal** — Tracks every login attempt, flags unknown usernames, and logs source IP and browser metadata.
- 🚨 **Instant Gmail Alerts** — Sends real-time security notifications via Gmail SMTP (`STARTTLS`) whenever high or critical threats occur.
- 🧱 **Auto-Block Firewall** — Automatically blocks IP addresses that exceed the configurable failed-login threshold, with 1-click unblocking from the dashboard.
- 🍯 **Built-in Honeypot Traps** — Hidden bait routes (`/admin-secret`, `/wp-login.php`, `/phpmyadmin`, `/.env-backup`) that instantly catch scanners and bots.
- ⚡ **1-Click Attack Simulator** — Safely test unknown logins, SQL Injection, brute-force blocks, and honeypot alerts without locking yourself out.
- 📊 **Live SOC Dashboard** — Auto-refreshes every 5 seconds with severity badges (`LOW`, `HIGH`, `CRITICAL`), live stats, settings controls, and **CSV log export**.

---

## 🏗️ How It Works

```mermaid
flowchart LR
    A[Visitor / Attacker] --> B[Protected Login Portal]
    B --> C[Flask Detection Engine]
    C --> D[(SQLite Database)]
    C --> E[Live SOC Dashboard]
    C --> F[Instant Gmail Alert]
```

---

## 🔍 Threat Detection Matrix

| Threat Type | What Triggers It | Severity | Automated Action |
| :--- | :--- | :---: | :--- |
| **Unknown Source Login** | Login attempt with an unrecognized username | 🟠 `HIGH` | Logged + Gmail Alert |
| **Brute-Force Attack** | Failed logins reach the configured limit (default: `3`) | 🔴 `CRITICAL` | **IP Auto-Blocked** + Gmail Alert |
| **SQL Injection (SQLi)** | Payloads like `' OR 1=1 --`, `UNION`, `SELECT` in form or URL | 🔴 `CRITICAL` | Request Blocked + Gmail Alert |
| **XSS Attempt** | Script tags or handlers like `<script>` or `onerror=` | 🔴 `CRITICAL` | Request Blocked + Gmail Alert |
| **Honeypot Triggered** | Visiting trap URLs (`/admin-secret`, `/wp-login.php`, etc.) | 🔴 `CRITICAL` | `403 Forbidden` + Gmail Alert |
| **Successful Login** | Valid analyst credentials | 🟢 `LOW` | Logged in Audit Trail |

---

## 📁 Project Structure

```text
mini-soc-lab/
├── app.py                  # Flask backend, detection rules, SQLite & Gmail SMTP
├── requirements.txt        # Python dependencies
├── .gitignore              # Keeps .env, virtual environment, and DB off GitHub
├── .env                    # Local secrets (never committed)
├── templates/
│   ├── login.html          # Monitored target login page
│   └── dashboard.html      # Live SOC dashboard & settings panel
└── static/
    ├── style.css           # Dark-mode SOC UI styling
    └── app.js              # Live polling, simulator & dashboard actions
```

---

## 🚀 Quick Start

### 1. Clone the Repository
```bash
git clone [https://github.com/YOUR_USERNAME/mini-soc-lab.git](https://github.com/YOUR_USERNAME/mini-soc-lab.git)
cd mini-soc-lab
```

### 2. Create & Activate a Virtual Environment
```bash
python -m venv .venv
```
- **Windows (PowerShell):** `.\.venv\Scripts\Activate.ps1`
- **Mac / Linux:** `source .venv/bin/activate`

### 3. Install Dependencies
```bash
pip install -r requirements.txt
```

### 4. Configure Environment Variables
Create a `.env` file in the project root and add your details (use a 16-character [Google App Password](https://myaccount.google.com/apppasswords) with 2-Step Verification enabled):

```env
FLASK_SECRET_KEY=change-this-to-any-random-secret
ADMIN_USER=admin
ADMIN_PASS=admin123
GMAIL_USER=your_email@gmail.com
GMAIL_APP_PASSWORD=your16charapppassword
ALERT_RECEIVER=your_email@gmail.com
```

### 5. Run the App
```bash
python app.py
```
Open **`http://127.0.0.1:5000`** in your browser.
- **Default Login:** `admin` / `admin123`
- **Test Alerts:** Try a fake username, click `/admin-secret`, or use the **1-Click Attack Simulator** and **Send Test Gmail** buttons inside the dashboard.

---

## 🛠️ Tech Stack

| Layer | Technologies |
| :--- | :--- |
| **Frontend** | HTML5, CSS3 (Dark SOC Theme), Vanilla JavaScript (Fetch API) |
| **Backend** | Python 3, Flask, Werkzeug Password Hashing |
| **Database** | SQLite3 |
| **Alerting** | Python `smtplib` + Gmail SMTP (`STARTTLS` on Port 587) |

---

## 🗺️ Future Enhancements

- [ ] Connect a separate standalone target website sending logs via API
- [ ] Add IP geolocation lookup (country & ISP tracking)
- [ ] Add File Integrity Monitoring (FIM) for sensitive files
- [ ] Integrate Telegram / Discord webhook alerts alongside Gmail

---

## ⚠️ Disclaimer

This project is built strictly for **educational and defensive cybersecurity lab purposes**. Always test security tools only on systems you own or have explicit permission to monitor.

---

<div align="center">

Built with curiosity for defensive cybersecurity by **Your Name**  
⭐ If you found this project helpful, feel free to star the repo!

</div>
