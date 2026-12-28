# Mini SOC Lab

A simple full-stack Security Operations Center (SOC) lab built with **HTML, CSS, JavaScript, Python (Flask), and SQLite**. It monitors a protected login page, detects suspicious activity in real time, blocks brute-force attackers, and sends instant security alerts to Gmail.

## Live Demo
* **Public URL:** `https://nischalbu.pythonanywhere.com`
* **Safe Test:** Try entering a wrong username/password or visiting `/admin-secret` to trigger a live SOC alert.

## Key Features
* **Login Monitoring:** Tracks all login attempts and flags unknown usernames or failed logins.
* **Brute-Force Protection:** Automatically blocks an IP address after repeated failed login attempts.
* **Attack Detection:** Inspects login inputs and URLs for **SQL Injection (SQLi)** and **Cross-Site Scripting (XSS)** patterns.
* **Honeypot Traps:** Hidden decoy routes (`/admin-secret`, `/wp-login.php`, `/phpmyadmin`, `/.env-backup`) that trigger immediate `CRITICAL` alerts.
* **Instant Gmail Alerts:** Sends automated email notifications with timestamp, severity, IP address, and event details.
* **Live SOC Dashboard:** Auto-refreshes every 5 seconds with severity stats, IP unblocking, a 1-click Attack Simulator, settings controls, and CSV log export.

## Tech Stack
* **Frontend:** HTML, CSS, JavaScript
* **Backend:** Python, Flask
* **Database:** SQLite (`soc.db`)
* **Alerting:** Gmail SMTP (TLS / App Password)

## Project Structure
```text
mini-soc-lab/
├── app.py              # Flask backend, detection rules, and Gmail alerts
├── requirements.txt    # Python dependencies
├── .gitignore          # Protects .env and local database from GitHub
├── templates/
│   ├── login.html      # Monitored target login portal
│   └── dashboard.html  # Live SOC dashboard & settings
└── static/
    ├── style.css       # Dark-theme UI styling
    └── app.js          # Auto-refresh dashboard logic
```

## How to Run Locally

1. **Clone the repository**
   ```bash
   git clone [https://github.com/YOUR_GITHUB_USERNAME/Mini_soc.git](https://github.com/YOUR_GITHUB_USERNAME/Mini_soc.git)
   cd Mini_soc
   ```

2. **Create a virtual environment and install packages**
   ```bash
   python -m venv .venv
   # Windows PowerShell:
   .\.venv\Scripts\Activate.ps1
   # Mac / Linux:
   source .venv/bin/activate

   pip install -r requirements.txt
   ```

3. **Create a `.env` file in the root folder**
   ```env
   FLASK_SECRET_KEY=change-this-secret-key
   ADMIN_USER=admin
   ADMIN_PASS=YourStrongPassword123!
   GMAIL_USER=your_email@gmail.com
   GMAIL_APP_PASSWORD=your16charapppassword
   ALERT_RECEIVER=your_email@gmail.com
   ```

4. **Start the server**
   ```bash
   python app.py
   ```
   Open `http://127.0.0.1:5000` in your browser.

## Note
This project is built for educational and defensive cybersecurity practice. Never upload your `.env` file or real credentials to GitHub.
